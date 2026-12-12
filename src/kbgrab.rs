//! System-shortcut capture for the in-app VM screen.
//!
//! While the VM screen holds keyboard focus the desktop must not act on Super, Alt+Tab, Super+L
//! etc. — those keys belong to the guest. Without this, pressing Super on GNOME opened the host's
//! Activities overview *and* the guest's menu.
//!
//! - Wayland: `zwp_keyboard_shortcuts_inhibit_manager_v1` on our window surface (GNOME asks the
//!   user once whether to allow it; KDE/wlroots grant it directly). The compositor drops the
//!   inhibitor by itself while the window is unfocused and re-activates it on focus.
//! - X11: an active `XGrabKeyboard` on our window (own x11rb connection; window ids are global).
//! - Other platforms: no-op (TODO: low-level keyboard hook on Windows, CGEventTap on macOS).
//!
//! Everything here is best effort: on failure the screen still works, the desktop just keeps its
//! shortcuts. State lives in a thread-local because Slint's window is UI-thread only.

use std::cell::RefCell;

thread_local! {
    static GRAB: RefCell<Option<imp::Grabber>> = const { RefCell::new(None) };
}

/// Capture (`on == true`) or release system shortcuts for `window`. Cheap and idempotent.
pub fn set(window: &slint::Window, on: bool) {
    GRAB.with(|g| {
        let mut g = g.borrow_mut();
        if g.is_none() {
            if !on {
                return;
            }
            *g = imp::Grabber::new(window);
        }
        if let Some(gr) = g.as_mut() {
            gr.set(on);
        }
    });
}

#[cfg(target_os = "linux")]
mod imp {
    use raw_window_handle::{HasDisplayHandle, HasWindowHandle, RawDisplayHandle, RawWindowHandle};
    use slint::winit_030::WinitWindowAccessor;

    pub enum Grabber {
        Wayland(wl::Inhibit),
        X11(x11::Grab),
    }

    impl Grabber {
        pub fn new(window: &slint::Window) -> Option<Self> {
            let handles = window.with_winit_window(|w| {
                let d = w.display_handle().ok()?.as_raw();
                let h = w.window_handle().ok()?.as_raw();
                Some((d, h))
            });
            let Some(Some(handles)) = handles else {
                eprintln!("vmforge: keyboard shortcut capture unavailable: no native window handle");
                return None;
            };
            let r = match handles {
                (RawDisplayHandle::Wayland(d), RawWindowHandle::Wayland(h)) => {
                    wl::Inhibit::new(d.display.as_ptr(), h.surface.as_ptr()).map(Grabber::Wayland)
                }
                (_, RawWindowHandle::Xlib(h)) => x11::Grab::new(h.window as u32).map(Grabber::X11),
                (_, RawWindowHandle::Xcb(h)) => x11::Grab::new(h.window.get()).map(Grabber::X11),
                _ => Err("unsupported window system".into()),
            };
            match r {
                Ok(g) => Some(g),
                Err(e) => {
                    eprintln!("vmforge: keyboard shortcut capture unavailable: {e}");
                    None
                }
            }
        }

        pub fn set(&mut self, on: bool) {
            match self {
                Grabber::Wayland(w) => w.set(on),
                Grabber::X11(x) => x.set(on),
            }
        }
    }

    mod wl {
        use std::ffi::c_void;
        use wayland_client::backend::{Backend, ObjectId};
        use wayland_client::globals::{registry_queue_init, GlobalListContents};
        use wayland_client::protocol::{wl_registry, wl_seat, wl_surface};
        use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle};
        use wayland_protocols::wp::keyboard_shortcuts_inhibit::zv1::client::{
            zwp_keyboard_shortcuts_inhibit_manager_v1::ZwpKeyboardShortcutsInhibitManagerV1 as Manager,
            zwp_keyboard_shortcuts_inhibitor_v1::ZwpKeyboardShortcutsInhibitorV1 as Inhibitor,
        };

        pub struct State;

        pub struct Inhibit {
            conn: Connection,
            queue: EventQueue<State>,
            manager: Manager,
            seat: wl_seat::WlSeat,
            surface: wl_surface::WlSurface,
            active: Option<Inhibitor>,
        }

        impl Inhibit {
            /// `display` / `surface` are winit's live libwayland objects; the window outlives us
            /// (the app has one window for its whole life).
            pub fn new(display: *mut c_void, surface: *mut c_void) -> Result<Self, String> {
                // SAFETY: winit's wl_display stays valid while the window exists; a foreign
                // backend never closes it. We use our own event queue, not winit's.
                let backend = unsafe { Backend::from_foreign_display(display.cast()) };
                let conn = Connection::from_backend(backend);
                let (globals, queue) =
                    registry_queue_init::<State>(&conn).map_err(|e| e.to_string())?;
                let qh = queue.handle();
                let manager: Manager = globals
                    .bind(&qh, 1..=1, ())
                    .map_err(|_| "compositor lacks keyboard-shortcuts-inhibit".to_string())?;
                let seat: wl_seat::WlSeat = globals.bind(&qh, 1..=1, ()).map_err(|e| e.to_string())?;
                // SAFETY: pointer to winit's live wl_surface of our window.
                let id = unsafe { ObjectId::from_ptr(wl_surface::WlSurface::interface(), surface.cast()) }
                    .map_err(|e| e.to_string())?;
                let surface = wl_surface::WlSurface::from_id(&conn, id).map_err(|e| e.to_string())?;
                Ok(Self { conn, queue, manager, seat, surface, active: None })
            }

            pub fn set(&mut self, on: bool) {
                match (on, self.active.is_some()) {
                    (true, false) => {
                        let qh = self.queue.handle();
                        self.active = Some(self.manager.inhibit_shortcuts(&self.surface, &self.seat, &qh, ()));
                    }
                    (false, true) => {
                        if let Some(i) = self.active.take() {
                            i.destroy();
                        }
                    }
                    _ => {}
                }
                let _ = self.conn.flush();
                let _ = self.queue.dispatch_pending(&mut State);
            }
        }

        impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for State {
            fn event(_: &mut Self, _: &wl_registry::WlRegistry, _: wl_registry::Event, _: &GlobalListContents, _: &Connection, _: &QueueHandle<Self>) {}
        }
        impl Dispatch<wl_seat::WlSeat, ()> for State {
            fn event(_: &mut Self, _: &wl_seat::WlSeat, _: wl_seat::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {}
        }
        impl Dispatch<Manager, ()> for State {
            fn event(_: &mut Self, _: &Manager, _: <Manager as Proxy>::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {}
        }
        impl Dispatch<Inhibitor, ()> for State {
            // active / inactive: the compositor toggles these with window focus; nothing to do.
            fn event(_: &mut Self, _: &Inhibitor, _: <Inhibitor as Proxy>::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {}
        }
    }

    mod x11 {
        use x11rb::connection::Connection;
        use x11rb::protocol::xproto::{ConnectionExt, GrabMode, GrabStatus};
        use x11rb::rust_connection::RustConnection;
        use x11rb::CURRENT_TIME;

        pub struct Grab {
            conn: RustConnection,
            window: u32,
            active: bool,
        }

        impl Grab {
            pub fn new(window: u32) -> Result<Self, String> {
                let (conn, _) = x11rb::connect(None).map_err(|e| e.to_string())?;
                Ok(Self { conn, window, active: false })
            }

            pub fn set(&mut self, on: bool) {
                if on == self.active {
                    return;
                }
                if on {
                    let ok = self
                        .conn
                        .grab_keyboard(false, self.window, CURRENT_TIME, GrabMode::ASYNC, GrabMode::ASYNC)
                        .ok()
                        .and_then(|c| c.reply().ok())
                        .is_some_and(|r| r.status == GrabStatus::SUCCESS);
                    self.active = ok;
                } else {
                    let _ = self.conn.ungrab_keyboard(CURRENT_TIME);
                    self.active = false;
                }
                let _ = self.conn.flush();
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    pub struct Grabber;
    impl Grabber {
        pub fn new(_: &slint::Window) -> Option<Self> {
            None
        }
        pub fn set(&mut self, _: bool) {}
    }
}
