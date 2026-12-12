//! Slint backend/renderer selection with an automatic GPU → software fallback.
//!
//! Order of precedence:
//! 1. `SLINT_BACKEND` set by the user: Slint picks it up itself, we do not interfere.
//! 2. `VMFORGE_RENDERER_FALLBACK` (set by us when re-executing after a GPU failure): software,
//!    and the reason is remembered in the prefs so the next `auto` start skips the GPU attempt.
//! 3. prefs: `software` → software; `gpu` → FemtoVG; `auto` → software in low-power mode or
//!    after a remembered GPU failure, otherwise FemtoVG.
//!
//! FemtoVG creates its GL context lazily when the event loop starts, so a missing GL/EGL shows
//! up as an error from `run()`. If that happens before the first frame was set up, the process
//! re-executes itself in software mode (see [`fallback_after_run`]).

use crate::prefs::{self, Prefs, Renderer};
use std::cell::Cell;
use std::rc::Rc;

const FALLBACK_ENV: &str = "VMFORGE_RENDERER_FALLBACK";

/// What is actually driving the window (as far as we know before the first frame).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Active {
    Gpu = 0,
    Software = 1,
    /// `SLINT_BACKEND` from the environment.
    Env = 2,
}

/// Why software is used although GPU was possible/requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    None = 0,
    /// The user chose software.
    Chosen = 1,
    /// `auto` + low-power mode.
    LowPower = 2,
    /// GPU initialisation failed (now or on an earlier start); see `reason`.
    GpuFailed = 3,
}

#[derive(Debug, Clone)]
pub struct Selection {
    pub active: Active,
    pub why: Why,
    /// `SLINT_BACKEND` value or the GPU error text.
    pub detail: String,
    /// The GPU renderer is being tried; a failure before the first frame triggers the fallback.
    gpu_attempt: bool,
    gpu_ready: Rc<Cell<bool>>,
}

fn select_winit(renderer: &str) -> Result<(), slint::PlatformError> {
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name(renderer.into())
        .select()
}

/// Selects the Slint platform. Must run before the first window is created.
/// May update `prefs.gpu_error` (and persist it) when coming back from a GPU fallback.
pub fn select(p: &mut Prefs) -> Selection {
    let mut sel = Selection {
        active: Active::Software,
        why: Why::None,
        detail: String::new(),
        gpu_attempt: false,
        gpu_ready: Rc::new(Cell::new(false)),
    };
    if let Some(v) = std::env::var("SLINT_BACKEND").ok().filter(|v| !v.trim().is_empty()) {
        sel.active = Active::Env;
        sel.detail = v;
        return sel;
    }
    if let Some(reason) = std::env::var(FALLBACK_ENV).ok().filter(|v| !v.is_empty()) {
        std::env::remove_var(FALLBACK_ENV);
        if p.gpu_error.as_deref() != Some(reason.as_str()) {
            p.gpu_error = Some(reason.clone());
            if let Err(e) = prefs::save(p) {
                eprintln!("vmforge: cannot save prefs: {e}");
            }
        }
        sel.why = Why::GpuFailed;
        sel.detail = reason;
    } else {
        match p.renderer {
            Renderer::Software => sel.why = Why::Chosen,
            Renderer::Auto if p.low_power => sel.why = Why::LowPower,
            Renderer::Auto if p.gpu_error.is_some() => {
                sel.why = Why::GpuFailed;
                sel.detail = p.gpu_error.clone().unwrap_or_default();
            }
            Renderer::Auto | Renderer::Gpu => match select_winit("femtovg") {
                Ok(()) => {
                    sel.active = Active::Gpu;
                    sel.gpu_attempt = true;
                    return sel;
                }
                Err(e) => {
                    sel.why = Why::GpuFailed;
                    sel.detail = e.to_string();
                }
            },
        }
    }
    if let Err(e) = select_winit("software") {
        // Leave it to Slint's default selection; window creation will report the real error.
        eprintln!("vmforge: cannot select the software renderer: {e}");
    }
    sel
}

impl Selection {
    /// Arms the "GPU came up" detector on the main window (no-op unless GPU is being tried).
    pub fn watch(&self, window: &slint::Window) {
        if !self.gpu_attempt {
            return;
        }
        let ready = self.gpu_ready.clone();
        let _ = window.set_rendering_notifier(move |state, _| {
            if matches!(state, slint::RenderingState::RenderingSetup | slint::RenderingState::AfterRendering) {
                ready.set(true);
            }
        });
    }
}

/// Call after `run()` returned and the app cleaned up. If the GPU renderer failed before it ever
/// rendered, re-executes the program with the software renderer (does not return on success).
pub fn fallback_after_run(sel: &Selection, result: &Result<(), slint::PlatformError>) {
    let Err(err) = result else { return };
    if !sel.gpu_attempt || sel.gpu_ready.get() {
        return;
    }
    let reason = err.to_string();
    eprintln!("vmforge: GPU renderer failed ({reason}); restarting with the software renderer");
    let Ok(exe) = std::env::current_exe() else { return };
    use std::os::unix::process::CommandExt;
    let e = std::process::Command::new(exe)
        .args(std::env::args_os().skip(1))
        .env(FALLBACK_ENV, &reason)
        .exec();
    eprintln!("vmforge: re-exec failed: {e}");
}

// ---- preferences <-> UI glue -------------------------------------------------------------

use crate::prefs::{Intervals, Lang, Theme as ThemeMode};
use crate::{AppPrefs, AppWindow, Theme, Tr};
use slint::ComponentHandle;
use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static VNC_FRAME_US: AtomicU64 = AtomicU64::new(16_000);

/// Current VNC frame-delivery interval (frame-rate cap); thread-safe, follows low-power mode.
pub fn vnc_frame_interval() -> Duration {
    Duration::from_micros(VNC_FRAME_US.load(Ordering::Relaxed))
}

/// Live preferences bound to the window: saves on change and reports cadence changes.
pub struct PrefsUi {
    prefs: RefCell<Prefs>,
    on_intervals: RefCell<Vec<Box<dyn Fn(Intervals)>>>,
}

impl PrefsUi {
    pub fn intervals(&self) -> Intervals {
        self.prefs.borrow().intervals()
    }
    /// `f` runs whenever low-power mode toggles (timers, frame caps, ...).
    pub fn on_intervals(&self, f: impl Fn(Intervals) + 'static) {
        self.on_intervals.borrow_mut().push(Box::new(f));
    }
}

/// Applies `p` to the window's globals and saves preference edits made in the UI.
pub fn bind(app: &AppWindow, p: Prefs, sel: &Selection) -> Rc<PrefsUi> {
    let th = app.global::<Theme>();
    th.set_dark(p.theme == ThemeMode::Dark);
    th.set_accent_index(p.accent as i32);
    th.set_low_power(p.low_power);
    app.global::<Tr>().set_lang(if p.language == Lang::En { 1 } else { 0 });
    let ap = app.global::<AppPrefs>();
    ap.set_renderer(p.renderer.index());
    ap.set_renderer_at_start(p.renderer.index());
    ap.set_active(sel.active as i32);
    ap.set_why(sel.why as i32);
    ap.set_detail(if sel.active == Active::Env { sel.detail.clone() } else { short_reason(&sel.detail) }.as_str().into());
    VNC_FRAME_US.store(p.intervals().vnc_frame.as_micros() as u64, Ordering::Relaxed);

    let ui = Rc::new(PrefsUi { prefs: RefCell::new(p), on_intervals: Default::default() });
    let weak = app.as_weak();
    let state = Rc::downgrade(&ui);
    ap.on_changed(move || {
        let (Some(app), Some(ui)) = (weak.upgrade(), state.upgrade()) else { return };
        let th = app.global::<Theme>();
        let mut n = ui.prefs.borrow().clone();
        n.theme = if th.get_dark() { ThemeMode::Dark } else { ThemeMode::Light };
        n.accent = th.get_accent_index().max(0) as u32;
        n.low_power = th.get_low_power();
        n.language = if app.global::<Tr>().get_lang() == 1 { Lang::En } else { Lang::Ru };
        n.renderer = Renderer::from_index(app.global::<AppPrefs>().get_renderer());
        let old = ui.prefs.replace(n.clone());
        if n.renderer != old.renderer {
            n.gpu_error = None; // an explicit choice retries the GPU
            ui.prefs.borrow_mut().gpu_error = None;
        }
        if n.low_power != old.low_power {
            let iv = n.intervals();
            VNC_FRAME_US.store(iv.vnc_frame.as_micros() as u64, Ordering::Relaxed);
            for f in ui.on_intervals.borrow().iter() {
                f(iv);
            }
        }
        if n != old {
            if let Err(e) = prefs::save(&n) {
                eprintln!("vmforge: cannot save {}: {e}", prefs::path().display());
            }
        }
    });
    ui
}

/// GPU errors from winit/glutin embed `Debug` dumps of display handles
/// (`Some(DisplayHandle { raw: Xlib(XlibDisplayHandle { display: Some(0x…), screen: 0 }) })`).
/// For the Settings page keep the message: drop `{…}` groups and the empty wrappers they leave,
/// first line only, at most 160 characters. The full text stays in prefs.toml.
pub fn short_reason(s: &str) -> String {
    let line = s.lines().find(|l| !l.trim().is_empty()).unwrap_or("").trim();
    let mut out = String::with_capacity(line.len());
    let mut depth = 0u32;
    for c in line.chars() {
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    // "Some(DisplayHandle )" / "Xlib(XlibDisplayHandle )" → drop identifier( ) wrappers left empty.
    loop {
        let before = out.len();
        let mut res = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(i) = rest.find('(') {
            let close = rest[i..].find(')').map(|j| i + j);
            let inner = close.map(|j| &rest[i + 1..j]);
            if let (Some(j), Some(inner)) = (close, inner) {
                if inner.trim().chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ' ') && !inner.contains('(') {
                    // identifier directly before '(' belongs to the wrapper
                    let head = &rest[..i];
                    let keep = head.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == ':');
                    let only_type = inner.trim().split_whitespace().count() <= 1;
                    if only_type && keep.len() < head.len() {
                        res.push_str(keep);
                        rest = &rest[j + 1..];
                        continue;
                    }
                }
            }
            res.push_str(&rest[..=i]);
            rest = &rest[i + 1..];
        }
        res.push_str(rest);
        out = res;
        if out.len() == before {
            break;
        }
    }
    let mut out = out.split_whitespace().collect::<Vec<_>>().join(" ");
    out = out.replace(" :", ":").replace(" ,", ",").trim_end_matches([',', ':', ' ']).to_string();
    if out.chars().count() > 160 {
        out = out.chars().take(159).collect::<String>() + "…";
    }
    out
}

#[cfg(test)]
mod tests {
    use super::short_reason;

    #[test]
    fn gpu_error_is_shortened() {
        let raw = "Failed to create a GL context for Some(DisplayHandle { raw: Xlib(XlibDisplayHandle { display: Some(0x5612), screen: 0 }) }): \
                   EGL error BadAccess (0x3002)\nmore details";
        let s = short_reason(raw);
        assert!(!s.contains('{') && !s.contains("DisplayHandle") && !s.contains("more details"), "{s}");
        assert!(s.starts_with("Failed to create a GL context for") && s.contains("EGL error BadAccess (0x3002)"), "{s}");
        assert_eq!(short_reason("plain"), "plain");
        assert!(short_reason(&"x".repeat(500)).chars().count() <= 160);
    }
}
