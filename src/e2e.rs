//! Scripted end-to-end run of the real GUI (cargo feature `e2e`, off by default).
//!
//! `VMFORGE_E2E=<out dir> VMFORGE_E2E_ISO=<iso> cargo run --features e2e` drives the app through
//! its real callbacks/properties and real Slint input events from a timer-based state machine,
//! saves numbered window snapshots (`NN-name.png`) and a property log (`e2e.log`) into the out
//! dir, then quits. Use a throw-away `XDG_DATA_HOME`: the scenario creates (and leaves) a VM.

use crate::{AppWindow, Dev, Theme, Tr, VmSettings};
use slint::platform::{PointerEventButton, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, Model, SharedString, Timer, TimerMode};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

const TICK: Duration = Duration::from_millis(40);

enum Poll {
    Done,
    Pending,
    Fail(String),
}

type Body = Box<dyn FnMut(&AppWindow, &mut Run) -> Poll>;

struct Step {
    name: String,
    timeout: Duration,
    /// Timing out is not a failure (the step only waits "up to" `timeout`).
    soft: bool,
    body: Body,
}

struct Run {
    out: PathBuf,
    log: std::fs::File,
    shot: u32,
    step_start: Instant,
    /// Pending synthetic input for the current step (one item per tick).
    keys: VecDeque<(SharedString, bool)>,
    failures: Vec<String>,
    /// Scratch values shared between steps.
    vm_id: String,
    frames_seen: u32,
    last_frame_size: (i32, i32),
    last_toast: SharedString,
    last_page: i32,
}

impl Run {
    fn log(&mut self, s: impl AsRef<str>) {
        let line = format!("[{:>7.1}s] {}", START.with(|t| t.elapsed().as_secs_f32()), s.as_ref());
        eprintln!("e2e: {line}");
        let _ = writeln!(self.log, "{line}");
    }

    fn snapshot(&mut self, app: &AppWindow, name: &str) -> Result<PathBuf, String> {
        self.shot += 1;
        let path = self.out.join(format!("{:02}-{name}.png", self.shot));
        let buf = app.window().take_snapshot().map_err(|e| format!("take_snapshot: {e}"))?;
        write_png(&path, buf.width(), buf.height(), buf.as_bytes()).map_err(|e| format!("png: {e}"))?;
        let st = state(app);
        self.log(format!("SNAP {} ({}x{})\n{st}", path.display(), buf.width(), buf.height()));
        Ok(path)
    }
}

thread_local! {
    static START: Instant = Instant::now();
}

fn write_png(path: &Path, w: u32, h: u32, rgba: &[u8]) -> Result<(), String> {
    let f = std::fs::File::create(path).map_err(|e| e.to_string())?;
    let mut enc = png::Encoder::new(std::io::BufWriter::new(f), w, h);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut wr = enc.write_header().map_err(|e| e.to_string())?;
    wr.write_image_data(rgba).map_err(|e| e.to_string())
}

/// Human-readable dump of the properties the scenario cares about.
fn state(a: &AppWindow) -> String {
    let mut s = String::new();
    let vms: Vec<String> = a.get_vms().iter().map(|v| format!("{}[{}] st={} cpu={} ram={} disk={}", v.name, v.id, v.state, v.cpus, v.ram_mb, v.disk_gb)).collect();
    let _ = writeln!(s, "  page={} selected={} lang={} wizard_open={} vms={vms:?}", a.get_page(), a.get_selected(), a.global::<Tr>().get_lang(), a.get_wizard_open());
    let _ = writeln!(s, "  toast={:?}", a.get_toast().as_str());
    if a.get_wizard_open() {
        let _ = writeln!(
            s,
            "  wiz: step={} iso={:?} os={:?} family={} name={:?} rec_cpus={} rec_ram={} cpus={} ram={} disk={} uefi={} sb={} tpm={} virtio={} busy={} error={:?}",
            a.get_wiz_step(), a.get_wiz_iso().as_str(), a.get_wiz_os().as_str(), a.get_wiz_family(), a.get_wiz_name().as_str(),
            a.get_wiz_rec_cpus(), a.get_wiz_rec_ram(), a.get_wiz_cpus(), a.get_wiz_ram(), a.get_wiz_disk(),
            a.get_wiz_uefi(), a.get_wiz_sb(), a.get_wiz_tpm(), a.get_wiz_virtio(), a.get_wiz_busy(), a.get_wiz_error().as_str()
        );
    }
    if a.get_page() == 4 {
        let _ = writeln!(
            s,
            "  screen: connected={} status={:?} fb={}x{} frame={:?} cursor={}x{} hot=({},{}) scale={} fullscreen={}",
            a.get_screen_connected(), a.get_screen_status().as_str(), a.get_screen_fb_width(), a.get_screen_fb_height(),
            a.get_screen_frame().size(), a.get_screen_cursor_w(), a.get_screen_cursor_h(),
            a.get_screen_cursor_hot_x(), a.get_screen_cursor_hot_y(), a.get_screen_scale(), a.get_screen_fullscreen()
        );
    }
    if a.get_page() == 3 {
        let st = a.get_settings();
        let l = a.get_locks();
        let lim = a.get_limits();
        let _ = writeln!(s, "  settings: {}", fmt_settings(&st));
        let _ = writeln!(
            s,
            "  locks: cpus={:?} ram={:?} balloon={:?} balloon_target={:?} disk={:?} gpu={:?} vram={:?} display={:?} uefi={:?} sb={:?} tpm={:?} cpu_cap={:?} pin={:?} net={:?} hugepages={:?} gpu_hint={:?} disp_hint={:?} net_hint={:?}",
            l.cpus.as_str(), l.ram.as_str(), l.balloon.as_str(), l.balloon_target.as_str(), l.disk.as_str(), l.gpu.as_str(), l.vram.as_str(),
            l.display.as_str(), l.uefi.as_str(), l.secure_boot.as_str(), l.tpm.as_str(), l.cpu_cap.as_str(), l.pin.as_str(), l.net.as_str(),
            l.hugepages.as_str(), l.gpu_modes_hint.as_str(), l.display_modes_hint.as_str(), l.net_modes_hint.as_str()
        );
        let rt = a.get_runtime();
        let _ = writeln!(s, "  runtime: net={:?} cpu={:?} topology={:?} advanced={}", rt.net.as_str(), rt.cpu.as_str(), lim.topology.as_str(), a.get_detail_advanced());
        let _ = writeln!(
            s,
            "  limits: cpus<={} ram {}..{} rec {}..{} disk {}..{} balloon_min={} apply_busy={}",
            lim.cpus_max, lim.ram_min, lim.ram_max, lim.ram_rec_lo, lim.ram_rec_hi, lim.disk_min, lim.disk_max, lim.balloon_min, a.get_apply_busy()
        );
        let m: Vec<String> = a.get_metrics().iter().map(|m| format!("{}={} {}", m.title, m.value, m.hint)).collect();
        let _ = writeln!(s, "  metrics: {m:?}");
        let _ = write!(s, "{}", dev_state(a));
    }
    s
}

fn fmt_settings(st: &VmSettings) -> String {
    format!(
        "name={:?} cpus={} ram={} balloon={} target={} disk={} gpu={} vram={} display={} uefi={} sb={} tpm={} net={} bridge={:?} cap={} pin={} huge={}",
        st.name.as_str(), st.cpus, st.ram_mb, st.balloon, st.balloon_target_mb, st.disk_gb, st.gpu_mode, st.vram_mb,
        st.display_mode, st.uefi, st.secure_boot, st.tpm, st.net_mode, st.net_bridge.as_str(), st.cpu_cap, st.pin_vcpus, st.hugepages
    )
}

// ---- step constructors -------------------------------------------------------------------

fn step(name: &str, timeout_s: u64, body: impl FnMut(&AppWindow, &mut Run) -> Poll + 'static) -> Step {
    Step { name: name.into(), timeout: Duration::from_secs(timeout_s), soft: false, body: Box::new(body) }
}

/// Run `f` once.
fn act(name: &str, mut f: impl FnMut(&AppWindow, &mut Run) + 'static) -> Step {
    step(name, 5, move |a, r| {
        f(a, r);
        Poll::Done
    })
}

/// Wait for `cond` (hard failure on timeout).
fn wait(name: &str, timeout_s: u64, mut cond: impl FnMut(&AppWindow, &mut Run) -> bool + 'static) -> Step {
    step(name, timeout_s, move |a, r| if cond(a, r) { Poll::Done } else { Poll::Pending })
}

/// Wait up to `secs` for `cond`; time running out is fine.
fn wait_soft(name: &str, secs: u64, cond: impl FnMut(&AppWindow, &mut Run) -> bool + 'static) -> Step {
    Step { soft: true, ..wait(name, secs, cond) }
}

fn sleep(ms: u64) -> Step {
    step(&format!("sleep {ms}ms"), ms / 1000 + 5, move |_, r| {
        if r.step_start.elapsed() >= Duration::from_millis(ms) { Poll::Done } else { Poll::Pending }
    })
}

/// Let animations settle, then save a snapshot.
fn snap(name: &str) -> Step {
    let n = name.to_string();
    step(&format!("snapshot {name}"), 10, move |a, r| {
        if r.step_start.elapsed() < Duration::from_millis(700) {
            return Poll::Pending;
        }
        match r.snapshot(a, &n) {
            Ok(_) => Poll::Done,
            Err(e) => Poll::Fail(e),
        }
    })
}

/// Check a condition right now; a failure is recorded but the scenario continues.
fn check(name: &str, mut cond: impl FnMut(&AppWindow, &mut Run) -> Result<(), String> + 'static) -> Step {
    let n = name.to_string();
    act(name, move |a, r| match cond(a, r) {
        Ok(()) => r.log(format!("CHECK ok: {n}")),
        Err(e) => {
            r.log(format!("CHECK FAILED: {n}: {e}"));
            r.failures.push(format!("{n}: {e}"));
        }
    })
}

fn needs_shift(c: char) -> bool {
    c.is_ascii_uppercase() || "~!@#$%^&*()_+{}|:\"<>?".contains(c)
}

/// Real Slint key events (as winit would deliver them) for `text`; `\n` = Return.
fn type_text(name: &str, text: &str) -> Step {
    let mut seq: Vec<(SharedString, bool)> = Vec::new();
    let shift: SharedString = slint::platform::Key::Shift.into();
    for c in text.chars() {
        let t: SharedString = if c == '\n' { slint::platform::Key::Return.into() } else { c.to_string().into() };
        let sh = needs_shift(c);
        if sh {
            seq.push((shift.clone(), true));
        }
        seq.push((t.clone(), true));
        seq.push((t, false));
        if sh {
            seq.push((shift.clone(), false));
        }
    }
    keys(name, seq)
}

fn keys(name: &str, seq: Vec<(SharedString, bool)>) -> Step {
    let mut started = false;
    step(name, 60, move |a, r| {
        if !started {
            started = true;
            r.keys = seq.clone().into();
        }
        match r.keys.pop_front() {
            Some((text, down)) => {
                let ev = if down { WindowEvent::KeyPressed { text } } else { WindowEvent::KeyReleased { text } };
                a.window().dispatch_event(ev);
                Poll::Pending
            }
            None => Poll::Done,
        }
    })
}

fn pointer_move(a: &AppWindow, x: f32, y: f32) {
    a.window().dispatch_event(WindowEvent::PointerMoved { position: LogicalPosition::new(x, y) });
}

fn click(a: &AppWindow, x: f32, y: f32) {
    let position = LogicalPosition::new(x, y);
    pointer_move(a, x, y);
    a.window().dispatch_event(WindowEvent::PointerPressed { position, button: PointerEventButton::Left });
    a.window().dispatch_event(WindowEvent::PointerReleased { position, button: PointerEventButton::Left });
}

fn vm_state(a: &AppWindow) -> i32 {
    a.get_vms().row_data(a.get_selected().max(0) as usize).map_or(-1, |v| v.state)
}

fn vm_toml(id: &str) -> PathBuf {
    crate::vm::config::vms_root().join(id).join("vm.toml")
}

/// Leave the screen page by clicking the toolbar's Back button (real pointer events).
fn leave_screen(a: &AppWindow) {
    click(a, BACK_BTN.0, BACK_BTN.1);
}

/// Scroll the detail page: `ticks` > 0 scrolls down, < 0 up (120 px per tick).
fn scroll(a: &AppWindow, ticks: i32) {
    let p = LogicalPosition::new(700.0, 450.0);
    pointer_move(a, p.x, p.y);
    for _ in 0..ticks.abs() {
        a.window().dispatch_event(WindowEvent::PointerScrolled { position: p, delta_x: 0.0, delta_y: if ticks > 0 { -120.0 } else { 120.0 } });
    }
}

/// Our QEMU process for VM `id` (its argv contains the VM's run dir).
fn qemu_pid(id: &str) -> Option<u32> {
    std::fs::read_dir("/proc").ok()?.flatten().find_map(|e| {
        let pid: u32 = e.file_name().to_str()?.parse().ok()?;
        let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let cmd = String::from_utf8_lossy(&cmd);
        (cmd.contains("qemu-system") && cmd.contains(&format!("/{id}/qmp.sock"))).then_some(pid)
    })
}

fn qemu_cmdline(id: &str) -> Result<String, String> {
    let pid = qemu_pid(id).ok_or("QEMU process not found")?;
    let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&cmd).replace('\0', " "))
}

/// cpu.max of the cgroup QEMU of VM `id` lives in, with the cgroup path.
fn qemu_cpu_max(id: &str) -> Result<(String, String), String> {
    let pid = qemu_pid(id).ok_or("QEMU process not found")?;
    let cg = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).map_err(|e| e.to_string())?;
    let cg = cg.lines().find_map(|l| l.strip_prefix("0::")).ok_or("no cgroup v2 line")?.trim().to_string();
    let max = std::fs::read_to_string(format!("/sys/fs/cgroup{cg}/cpu.max")).map_err(|e| format!("{cg}/cpu.max: {e}"))?;
    Ok((cg, max.trim().to_string()))
}

/// Toolbar "Back" button of the screen page in a 1280px wide window (sidebar 232px).
const BACK_BTN: (f32, f32) = (264.0, 26.0);

// ---- scenario ------------------------------------------------------------------------------

fn scenario(iso: String) -> Vec<Step> {
    let mut s = vec![
        // a. empty machines page
        sleep(1500),
        check("machines list starts empty", |a, _| {
            if a.get_vms().row_count() == 0 { Ok(()) } else { Err(format!("{} VMs in the temp data dir", a.get_vms().row_count())) }
        }),
        snap("machines-empty"),
        // b. wizard
        act("open wizard", |a, _| a.invoke_new_vm()),
        snap("wizard-step0-empty"),
        act("type ISO path", move |a, _| {
            a.set_wiz_iso(iso.as_str().into());
            a.invoke_wiz_iso_typed(iso.as_str().into());
        }),
        wait("ISO detected", 20, |a, _| !a.get_wiz_os().is_empty() || !a.get_wiz_error().is_empty()),
        check("detected Arch Linux / Linux family", |a, _| {
            let (os, fam) = (a.get_wiz_os(), a.get_wiz_family());
            if os.to_lowercase().contains("arch") && fam == 1 && a.get_wiz_error().is_empty() {
                Ok(())
            } else {
                Err(format!("os={os:?} family={fam} error={:?}", a.get_wiz_error()))
            }
        }),
        check("recommended resources sane", |a, _| {
            let (c, r) = (a.get_wiz_rec_cpus(), a.get_wiz_rec_ram());
            if (1..=8).contains(&c) && (1024..=8192).contains(&r) && a.get_wiz_name() == a.get_wiz_os() {
                Ok(())
            } else {
                Err(format!("rec cpus={c} ram={r} name={:?}", a.get_wiz_name()))
            }
        }),
        snap("wizard-step0-detected"),
    ];
    for st in 1..=4 {
        s.push(act(&format!("wizard step {st}"), move |a, _| a.set_wiz_step(st)));
        s.push(snap(&format!("wizard-step{st}")));
    }
    s.extend([
        // c. create & start → the screen opens on its own
        act("create and start", |a, _| a.invoke_wiz_create(true)),
        wait("wizard closed", 60, |a, _| !a.get_wizard_open() || !a.get_wiz_error().is_empty()),
        check("VM created and running", |a, r| {
            let v = a.get_vms().row_data(0).ok_or("no VM row")?;
            r.vm_id = v.id.to_string();
            if v.state == 1 && a.get_wiz_error().is_empty() { Ok(()) } else { Err(format!("state={} error={:?}", v.state, a.get_wiz_error())) }
        }),
        wait("screen page opened", 10, |a, _| a.get_page() == 4),
        wait("screen connected", 20, |a, _| a.get_screen_connected()),
        wait("first frame", 20, |a, _| a.get_screen_fb_width() > 0 && a.get_screen_frame().size().width > 0),
        snap("screen-firmware"),
        // Boot menu (systemd-boot / GRUB) shows up after the firmware splash.
        sleep(6000),
        snap("screen-boot-menu"),
        // The live system autologins as root on tty1.
        wait_soft("wait for the live shell", 75, |_, r| r.step_start.elapsed() > Duration::from_secs(70)),
        snap("screen-shell"),
        // Is the keyboard grabbed? (the screen holds focus after auto-open)
        type_text("type uname -r", "uname -r\n"),
        sleep(1500),
        type_text("type echo Hello_World!", "echo Hello_World! ~/\"Q\"\n"),
        sleep(1500),
        snap("screen-typed"),
        // pointer over the guest image, then click it (grabs input if it was released)
        act("pointer move + click on guest", |a, _| {
            let (w, h) = (a.window().size().to_logical(a.window().scale_factor()).width, a.window().size().to_logical(a.window().scale_factor()).height);
            let (x, y) = (w * 0.6, h * 0.55);
            pointer_move(a, x, y);
            click(a, x + 3.0, y + 3.0);
        }),
        snap("screen-pointer"),
        // scale modes
        act("scale 1:1", |a, _| a.set_screen_scale(1)),
        snap("screen-scale-1to1"),
        act("scale stretch", |a, _| a.set_screen_scale(2)),
        snap("screen-scale-stretch"),
        act("scale fit", |a, _| a.set_screen_scale(0)),
        snap("screen-scale-fit"),
        // pause / resume
        act("pause", |a, _| a.invoke_toggle_run(a.get_selected())),
        wait("paused", 10, |a, _| vm_state(a) == 2),
        snap("screen-paused"),
        act("resume", |a, _| a.invoke_toggle_run(a.get_selected())),
        wait("running again", 10, |a, _| vm_state(a) == 1),
        snap("screen-resumed"),
        // d. detail page while running
        act("back to detail page (toolbar Back button)", |a, _| leave_screen(a)),
        wait("detail page shown", 5, |a, _| a.get_page() == 3),
        snap("detail-running-entered"),
        // Escape on the detail page goes back to the list (main FocusScope must have focus)
        keys("Escape", vec![(slint::platform::Key::Escape.into(), true), (slint::platform::Key::Escape.into(), false)]),
        wait("Escape → machines page", 3, |a, _| a.get_page() == 0),
        snap("machines-running"),
        act("click the VM card", |a, _| click(a, 420.0, 170.0)),
        wait("detail page via card", 3, |a, _| a.get_page() == 3),
        sleep(3500), // a few telemetry samples
        snap("detail-running"),
        check("live locks present", |a, _| {
            let l = a.get_locks();
            let mut errs = vec![];
            if l.cpus.is_empty() { errs.push("cpus not locked while running"); }
            if l.uefi.is_empty() { errs.push("uefi not locked while running"); }
            if !l.balloon_target.is_empty() { errs.push("balloon target locked while running"); }
            if !l.disk.is_empty() { errs.push("disk grow locked while running"); }
            if errs.is_empty() { Ok(()) } else { Err(errs.join(", ")) }
        }),
        check("telemetry live", |a, _| {
            let m: Vec<_> = a.get_metrics().iter().collect();
            if m.first().is_some_and(|m| m.value.ends_with('%')) && m.get(1).is_some_and(|m| m.value.contains('/')) {
                Ok(())
            } else {
                Err(format!("{:?}", m.iter().map(|m| m.value.to_string()).collect::<Vec<_>>()))
            }
        }),
    ]);
    // stage 4 (running, ru): advanced mode, network / CPU sections, live CPU cap
    s.extend([
        act("advanced mode", |a, _| a.set_detail_advanced(true)),
        sleep(2500), // a telemetry sample fills the runtime line
        check("runtime: Auto → passt, vCPUs not pinned by default", |a, _| {
            let rt = a.get_runtime();
            let mut errs = vec![];
            if rt.net != "passt" { errs.push(format!("net={:?}", rt.net)); }
            if !(rt.cpu.starts_with("vCPU не закреплены") && rt.cpu.contains("без лимита")) { errs.push(format!("cpu={:?}", rt.cpu)); }
            if a.get_settings().pin_vcpus { errs.push("pin_vcpus on by default".into()); }
            if a.get_limits().topology.is_empty() { errs.push("no topology".into()); }
            if errs.is_empty() { Ok(()) } else { Err(errs.join(", ")) }
        }),
        check("network metric: — with a reason", |a, _| {
            let m = a.get_metrics().row_data(3).ok_or("no metric 3")?;
            if m.value == "—" && m.hint.contains("passt") { Ok(()) } else { Err(format!("{:?} / {:?}", m.value, m.hint)) }
        }),
        check("stage-4 locks while running", |a, _| {
            let l = a.get_locks();
            let mut errs = vec![];
            if l.net.is_empty() { errs.push("net not locked"); }
            if l.hugepages.is_empty() { errs.push("hugepages not locked"); }
            if !l.cpu_cap.is_empty() { errs.push("cpu cap locked"); }
            if !l.pin.is_empty() { errs.push("pin locked"); }
            if l.disk_iothreads.is_empty() { errs.push("disk iothreads not locked"); }
            if errs.is_empty() { Ok(()) } else { Err(errs.join(", ")) }
        }),
        check("default argv: one disk iothread, num-queues = vCPUs, anon RAM", |a, r| {
            let cmd = qemu_cmdline(&r.vm_id)?;
            let cpus = a.get_settings().cpus;
            let ok = cmd.contains("-object iothread,id=io0 ")
                && !cmd.contains("id=io1")
                && !cmd.contains("iothread-vq-mapping")
                && cmd.contains(&format!("iothread=io0,num-queues={cpus},"))
                && cmd.contains(&format!(",cores={cpus},threads=1"))
                && !cmd.contains("memory-backend")
                && !cmd.contains("vhost-user");
            r.log(format!("argv: {cmd}"));
            if ok { Ok(()) } else { Err(cmd) }
        }),
        check("disk image NOCOW state matches the filesystem", |a, r| {
            let disk = std::path::PathBuf::from(std::env::var("XDG_DATA_HOME").unwrap_or_default()).join("vmforge/vms").join(&r.vm_id).join("disk.qcow2");
            let st = crate::vm::nocow::state(&disk);
            r.log(format!("disk {}: {st:?}", disk.display()));
            if st == crate::vm::nocow::Cow::Cow || a.get_limits().disk_cow { Err(format!("{st:?}, disk_cow={}", a.get_limits().disk_cow)) } else { Ok(()) }
        }),
        act("scroll to memory & CPU", |a, _| scroll(a, 5)),
        snap("detail-running-ru-cpu"),
        act("scroll to network", |a, _| scroll(a, 5)),
        snap("detail-running-ru-network"),
        act("scroll to disk", |a, _| scroll(a, 6)),
        snap("detail-running-ru-disk"),
        act("apply live: CPU cap 50%, pinning on", |a, r| {
            let mut d = a.get_settings();
            d.cpu_cap = 50;
            d.pin_vcpus = true;
            r.log(format!("cpu cap -> 50, cpu.max before: {:?}", qemu_cpu_max(&r.vm_id)));
            a.set_toast("".into());
            a.invoke_apply_settings(a.get_selected(), d);
        }),
        wait("cap apply finished", 30, |a, _| !a.get_apply_busy() && !a.get_toast().is_empty()),
        sleep(2500),
        check("cpu.max of the VM scope follows the cap", |a, r| {
            let t = a.get_toast();
            let (cg, max) = qemu_cpu_max(&r.vm_id)?;
            let cpus = a.get_settings().cpus;
            let want = format!("{} 100000", 50 * cpus * 1000);
            r.log(format!("cgroup {cg} cpu.max={max:?} toast={t:?} runtime={:?}", a.get_runtime().cpu.as_str()));
            if !t.starts_with("Применено") || !t.contains("Лимит CPU: 50 %") || !t.contains("Закрепление vCPU: вкл") {
                return Err(format!("toast {t:?}"));
            }
            if !cg.contains("vmforge-") || max != want {
                return Err(format!("cgroup {cg} cpu.max {max:?}, want {want:?}"));
            }
            if !a.get_runtime().cpu.contains("лимит 50%") {
                return Err(format!("runtime {:?}", a.get_runtime().cpu));
            }
            // one vCPU per physical P-core: first threads only (P0, P2, ...), never siblings/E-cores
            let want: Vec<String> = (0..cpus).map(|i| format!("{i}→P{}", i * 2)).collect();
            let rt = a.get_runtime().cpu.to_string();
            let hybrid = a.get_limits().topology.contains('P');
            if hybrid && cpus <= 4 && !rt.starts_with(&format!("vCPU {}", want.join(", "))) {
                return Err(format!("pinning {rt:?}, want {want:?}"));
            }
            Ok(())
        }),
        snap("detail-running-ru-cap50"),
        act("scroll back up, simple mode", |a, _| {
            scroll(a, -20);
            a.set_detail_advanced(false);
            a.set_toast("".into());
        }),
    ]);
    // stage 5 (running, ru): snapshot with RAM, USB list, PCI section, narrow / light / low-power
    s.extend(stage5_running());
    // scroll the detail page to see the lower sections
    s.extend([
        act("scroll detail page", |a, _| {
            let p = LogicalPosition::new(700.0, 500.0);
            pointer_move(a, p.x, p.y);
            for _ in 0..6 {
                a.window().dispatch_event(WindowEvent::PointerScrolled { position: p, delta_x: 0.0, delta_y: -120.0 });
            }
        }),
        snap("detail-running-scrolled"),
        act("apply live: balloon -1 GB, disk +8 GB", |a, r| {
            let mut d = a.get_settings();
            r.log(format!("saved before: {}", fmt_settings(&d)));
            d.balloon_target_mb = (d.ram_mb - 1024).max(512);
            d.disk_gb += 8;
            a.set_toast("".into());
            a.invoke_apply_settings(a.get_selected(), d);
        }),
        wait("apply finished", 30, |a, _| !a.get_apply_busy() && !a.get_toast().is_empty()),
        snap("detail-applied-live"),
        check("live apply report", |a, _| {
            let t = a.get_toast();
            let st = a.get_settings();
            if t.contains("Не удалось") || t.contains("Failed") {
                return Err(format!("toast reports a failure: {t:?}"));
            }
            if st.balloon_target_mb >= st.ram_mb {
                return Err(format!("balloon target not saved: {}", fmt_settings(&st)));
            }
            Ok(())
        }),
        act("try a locked change (cpus +1) through the callback", |a, r| {
            let mut d = a.get_settings();
            d.cpus += 1;
            a.set_toast("".into());
            r.log(format!("apply while running: cpus -> {}", d.cpus));
            a.invoke_apply_settings(a.get_selected(), d);
        }),
        wait("locked apply answered", 30, |a, _| !a.get_apply_busy() && !a.get_toast().is_empty()),
        snap("detail-locked-apply"),
        check("cpus unchanged while running", |a, r| {
            let toml = std::fs::read_to_string(vm_toml(&r.vm_id)).map_err(|e| e.to_string())?;
            r.log(format!("toast: {:?}\nvm.toml:\n{toml}", a.get_toast().as_str()));
            let st = a.get_settings();
            let row = a.get_vms().row_data(0).ok_or("no row")?;
            if st.cpus == row.cpus { Ok(()) } else { Err(format!("settings.cpus={} row.cpus={}", st.cpus, row.cpus)) }
        }),
        act("dismiss toast", |a, _| a.set_toast("".into())),
        // e. shut down via ACPI while the live system is at its shell (systemd powers off)
        act("shutdown (ACPI)", |a, _| a.invoke_shutdown(a.get_selected())),
        sleep(1500),
        snap("detail-acpi-sent"),
        wait_soft("guest powers off", 60, |a, _| vm_state(a) == 0),
        check("guest honoured ACPI", |a, _| if vm_state(a) == 0 { Ok(()) } else { Err("still running after 60 s".into()) }),
        act("force off if still running", |a, r| {
            if vm_state(a) != 0 {
                r.log("ACPI ignored → forcing off");
                a.invoke_shutdown(a.get_selected());
            }
        }),
        wait("VM off", 30, |a, _| vm_state(a) == 0),
        snap("detail-off"),
        check("everything unlocked while off", |a, _| {
            let l = a.get_locks();
            if l.cpus.is_empty() && l.ram.is_empty() && l.disk.is_empty() && l.net.is_empty() && l.hugepages.is_empty() {
                Ok(())
            } else {
                Err(format!("cpus={:?} ram={:?} disk={:?} net={:?} hugepages={:?}", l.cpus, l.ram, l.disk, l.net, l.hugepages))
            }
        }),
        check("runtime cleared while off", |a, _| {
            let rt = a.get_runtime();
            if rt.net.is_empty() && rt.cpu.is_empty() { Ok(()) } else { Err(format!("{:?} {:?}", rt.net, rt.cpu)) }
        }),
        act("advanced mode (off)", |a, _| a.set_detail_advanced(true)),
        act("scroll to memory & CPU (off)", |a, _| {
            scroll(a, -30);
            scroll(a, 5);
        }),
        snap("detail-off-ru-cpu"),
        act("scroll to network (off)", |a, _| scroll(a, 3)),
        snap("detail-off-ru-network"),
        act("scroll to disk (off)", |a, _| scroll(a, 6)),
        snap("detail-off-ru-disk"),
        act("scroll up (off)", |a, _| scroll(a, -20)),
        act("apply while off: cpus/ram", |a, r| {
            let mut d = a.get_settings();
            d.cpus = if d.cpus >= 3 { d.cpus - 1 } else { d.cpus + 1 };
            d.ram_mb += 512;
            d.disk_multi_iothread = true;
            d.net_mode = 2; // passt, explicitly
            d.hugepages = true; // no pool on the test host → THP + an info note at start
            r.log(format!("apply while off: {}", fmt_settings(&d)));
            a.invoke_apply_settings(a.get_selected(), d);
        }),
        wait("apply finished", 30, |a, _| !a.get_apply_busy() && !a.get_toast().is_empty()),
        snap("detail-off-applied"),
    ]);
    // stage 5 (off, ru): revert rules after the hardware change, add a shared folder, delete the snapshot
    s.extend(stage5_off());
    s.extend([
        check("vm.toml has the new cpus/ram", |a, r| {
            let toml = std::fs::read_to_string(vm_toml(&r.vm_id)).map_err(|e| e.to_string())?;
            r.log(format!("vm.toml after off-apply:\n{toml}"));
            let st = a.get_settings();
            let want_cpus = format!("cpus = {}", st.cpus);
            let want_ram = format!("ram_mb = {}", st.ram_mb);
            let ok = toml.contains(&want_cpus)
                && toml.contains(&want_ram)
                && toml.contains("net = \"passt\"")
                && toml.contains("hugepages = true")
                && toml.contains("disk_multi_iothread = true");
            if ok { Ok(()) } else { Err(format!("missing {want_cpus:?} / {want_ram:?} / net passt / hugepages")) }
        }),
        // f. English
        act("switch to English", |a, _| {
            a.set_toast("".into());
            a.global::<Tr>().set_lang(1);
        }),
        snap("detail-off-en"),
        act("start again from the detail page", |a, _| a.invoke_toggle_run(a.get_selected())),
        wait("running", 20, |a, _| vm_state(a) == 1),
        check("start notes: info toast in English (hugepages fallback)", |a, _| {
            let t = a.get_toast();
            if a.get_toast_info() && t.contains("hugepages") && !t.chars().any(|c| ('\u{400}'..='\u{4ff}').contains(&c)) {
                Ok(())
            } else {
                Err(format!("info={} toast={t:?}", a.get_toast_info()))
            }
        }),
        check("QEMU uses passt + memfd-less RAM", |_, r| {
            let cmd = qemu_cmdline(&r.vm_id)?;
            if cmd.contains("-netdev passt,") && !cmd.contains("hugetlb=on") { Ok(()) } else { Err(cmd) }
        }),
        check("QEMU uses min(vCPUs, 4) disk iothreads (opt-in)", |a, r| {
            let cmd = qemu_cmdline(&r.vm_id)?;
            let n = a.get_settings().cpus.clamp(1, 4);
            let have = (0..8).filter(|i| cmd.contains(&format!("-object iothread,id=io{i} "))).count() as i32;
            let mapped = n == 1 || cmd.contains("iothread-vq-mapping");
            if have == n && mapped { Ok(()) } else { Err(format!("{have} iothreads (want {n}), mapping={mapped}: {cmd}")) }
        }),
        wait("screen auto-opened", 10, |a, _| a.get_page() == 4 && a.get_screen_connected()),
        sleep(2000),
        snap("screen-en-boot"),
        act("back to detail page", |a, _| leave_screen(a)),
        wait("detail page shown", 5, |a, _| a.get_page() == 3),
        sleep(3000),
        snap("detail-running-en"),
        act("dismiss toast (en)", |a, _| a.set_toast("".into())),
    ]);
    // stage 5 (running again, en): virtio-fs share in use, snapshot locked by it
    s.extend(stage5_running_en());
    s.extend([
        act("advanced mode (en)", |a, _| a.set_detail_advanced(true)),
        sleep(1500),
        check("runtime (en): passt in use, cap kept, pinned", |a, _| {
            let rt = a.get_runtime();
            if rt.net == "passt" && rt.cpu.starts_with("vCPU 0→P") && rt.cpu.contains("cap 50%") { Ok(()) } else { Err(format!("{:?} / {:?}", rt.net, rt.cpu)) }
        }),
        act("scroll to memory & CPU (en)", |a, _| scroll(a, 5)),
        snap("detail-running-en-cpu"),
        act("scroll to network (en)", |a, _| scroll(a, 5)),
        snap("detail-running-en-network"),
        act("scroll up (en)", |a, _| {
            scroll(a, -20);
            a.set_detail_advanced(false);
        }),
        check("locks translated", |a, _| {
            let l = a.get_locks();
            let has_cyr = |s: &str| s.chars().any(|c| ('\u{400}'..='\u{4ff}').contains(&c));
            let all = format!("{}{}{}{}{}", l.cpus, l.ram, l.uefi, l.tpm, l.display_modes_hint);
            if !all.is_empty() && !has_cyr(&all) { Ok(()) } else { Err(format!("{all:?}")) }
        }),
        act("machines page (Escape)", |a, _| {
            a.window().dispatch_event(WindowEvent::KeyPressed { text: slint::platform::Key::Escape.into() });
            a.window().dispatch_event(WindowEvent::KeyReleased { text: slint::platform::Key::Escape.into() });
        }),
        wait("machines page", 3, |a, _| a.get_page() == 0),
        snap("machines-running-en"),
        // Settings page (appearance + performance), then low-power mode on
        act("settings page", |a, _| a.set_page(2)),
        snap("settings-en"),
        act("low-power on", |a, _| a.global::<Theme>().set_low_power(true)),
        sleep(500),
        check("VNC frame interval follows low-power", |_, _| {
            let iv = crate::ui_backend::vnc_frame_interval();
            if iv == Duration::from_millis(50) { Ok(()) } else { Err(format!("{iv:?}")) }
        }),
        act("scroll settings", |a, _| scroll(a, 4)),
        snap("settings-en-low-power"),
        act("russian for a moment", |a, _| a.global::<Tr>().set_lang(0)),
        snap("settings-ru-low-power"),
        act("english again, machines page", |a, _| {
            a.global::<Tr>().set_lang(1);
            a.set_page(0);
        }),
        // c (end). Ctrl+Alt+Del from the screen toolbar (in low-power mode): the guest reboots
        act("open screen from the card", |a, _| a.invoke_open_screen(a.get_selected())),
        act("show screen page", |a, _| {
            a.set_page(4);
        }),
        wait("screen reconnected (low-power)", 20, |a, _| a.get_screen_connected() && a.get_screen_fb_width() > 0),
        wait("a frame arrives in low-power mode", 20, |a, _| a.get_screen_frame().size().width > 0),
        wait_soft("guest past the firmware", 30, |_, r| r.step_start.elapsed() > Duration::from_secs(20)),
        act("Ctrl+Alt+Del", |a, _| a.invoke_screen_ctrl_alt_del()),
        sleep(3000),
        snap("screen-after-ctrl-alt-del"),
        wait_soft("reboot back to the boot menu", 30, |_, r| r.step_start.elapsed() > Duration::from_secs(12)),
        snap("screen-rebooted"),
        // force off (first press = ACPI, ignored in the boot menu; second press = force)
        act("shutdown from the screen toolbar", |a, _| a.invoke_shutdown(a.get_selected())),
        sleep(1500),
        act("force off (second press)", |a, _| {
            if vm_state(a) != 0 {
                a.invoke_shutdown(a.get_selected());
            }
        }),
        wait("VM off", 30, |a, _| vm_state(a) == 0),
        sleep(500),
        snap("screen-vm-off"),
        act("back", |a, _| leave_screen(a)),
        act("machines page", |a, _| a.set_page(0)),
        snap("machines-final"),
        act("low-power off", |a, _| a.global::<Theme>().set_low_power(false)),
        check("VNC frame interval back to 16 ms", |_, _| {
            let iv = crate::ui_backend::vnc_frame_interval();
            if iv == Duration::from_millis(16) { Ok(()) } else { Err(format!("{iv:?}")) }
        }),
    ]);
    s
}

// ---- stage 5: snapshots, shared folders, USB, PCI passthrough ------------------------------

fn dev_state(a: &AppWindow) -> String {
    let d = a.global::<Dev>();
    let mut s = String::new();
    let snaps: Vec<String> = d.get_snaps().iter().map(|x| format!("{}|{}|{}|ram={} cur={} pend={} mode={} {:?}", x.name, x.date, x.kind, x.with_ram, x.current, x.pending, x.mode, x.reason.as_str())).collect();
    let _ = writeln!(
        s,
        "  snaps: loaded={} busy={} progress={} op={:?} lock={:?} notes={:?} err={:?} items={snaps:?}",
        d.get_snap_loaded(), d.get_snap_busy(), d.get_snap_progress(), d.get_snap_op().as_str(), d.get_snap_create_lock().as_str(), d.get_snap_notes().as_str(), d.get_snap_error().as_str()
    );
    let shares: Vec<String> = d.get_shares().iter().map(|x| format!("{} tag={} ro={} cmds={:?}", x.host, x.tag, x.readonly, x.cmds.iter().map(|c| c.to_string()).collect::<Vec<_>>())).collect();
    let _ = writeln!(
        s,
        "  shares: backend={:?} live={} add_lock={:?} remove_lock={:?} form={} path={:?} tag={:?} path_err={:?} tag_err={:?} items={shares:?}",
        d.get_share_backend().as_str(), d.get_share_backend_live(), d.get_share_add_lock().as_str(), d.get_share_remove_lock().as_str(), d.get_share_form(),
        d.get_share_path().as_str(), d.get_share_tag().as_str(), d.get_share_path_error().as_str(), d.get_share_tag_error().as_str()
    );
    let usb: Vec<String> = d.get_usb().iter().map(|x| format!("{} [{}] {:?} present={} start={} attached={} warn={} access={}", x.label, x.detail, x.status.as_str(), x.present, x.at_start, x.attached, x.warn, !x.access.is_empty())).collect();
    let _ = writeln!(s, "  usb: loaded={} busy={} rows={usb:?}", d.get_usb_loaded(), d.get_usb_busy());
    let pci: Vec<String> = d.get_pci().iter().map(|x| format!("{} [{}] ok={} added={} err={:?}", x.label, x.info, x.ok, x.added, x.error.as_str())).collect();
    let _ = writeln!(s, "  pci: loaded={} lock={:?} host_cmds={:?} rows={pci:?}", d.get_pci_loaded(), d.get_pci_lock().as_str(), d.get_pci_host_cmds().iter().map(|c| c.to_string()).collect::<Vec<_>>());
    let _ = writeln!(s, "  confirm: open={} title={:?} ok={:?} danger={} snap_dialog={} name={:?}", d.get_confirm_open(), d.get_confirm_title().as_str(), d.get_confirm_ok().as_str(), d.get_confirm_danger(), d.get_snap_dialog(), d.get_snap_name().as_str());
    s
}

/// Scroll the detail page to a stage-5 section (Dev.reveal; "pci" = the bottom of the page).
fn goto_section(a: &AppWindow, name: &str) {
    let d = a.global::<Dev>();
    d.set_reveal(0);
    match name {
        "snapshots" => d.set_reveal(1),
        "shares" => d.set_reveal(2),
        "usb" => d.set_reveal(3),
        _ => scroll(a, 300),
    }
}

fn host_usb_count() -> usize {
    crate::vm::usb::list().len()
}

/// Temp folder for the shared-folder steps (outside the data dir; left behind like the VM).
fn share_dir() -> PathBuf {
    std::env::temp_dir().join(format!("vmforge-e2e-{}", std::process::id())).join("E2E share")
}

/// Resize the window and wait until the compositor applied it (re-requested every tick).
fn resize(name: &str, w: f32, h: f32) -> Step {
    wait(name, 10, move |a, _| {
        let s = a.window().size().to_logical(a.window().scale_factor());
        if (s.width - w).abs() < 1.0 && (s.height - h).abs() < 1.0 {
            return true;
        }
        a.window().set_size(slint::LogicalSize::new(w, h));
        false
    })
}

/// Every few wheel ticks a snapshot (calibration of `section_ticks`, VMFORGE_E2E_SCAN=1).
fn scan(prefix: &str) -> Vec<Step> {
    let mut v = vec![act("scan: top", |a, _| scroll(a, -300))];
    for k in 0..14 {
        let p = format!("{prefix}-scan{k:02}");
        v.push(snap(&p));
        v.push(act("scan: down", |a, _| scroll(a, 3)));
    }
    v
}

fn stage5_running() -> Vec<Step> {
    let mut v = vec![
        act("stage5: top of the detail page", |a, _| {
            scroll(a, -300);
            a.set_toast("".into());
        }),
        wait("stage5: sections loaded", 30, |a, _| {
            let d = a.global::<Dev>();
            d.get_snap_loaded() && d.get_usb_loaded() && d.get_pci_loaded()
        }),
        check("stage5: snapshots empty, creation allowed while running", |a, _| {
            let d = a.global::<Dev>();
            if d.get_snaps().row_count() == 0 && d.get_snap_create_lock().is_empty() && d.get_snap_error().is_empty() {
                Ok(())
            } else {
                Err(dev_state(a))
            }
        }),
        check("stage5: USB rows = host devices (listed only)", |a, _| {
            let d = a.global::<Dev>();
            let (rows, host) = (d.get_usb().row_count(), host_usb_count());
            if rows == host && d.get_usb().iter().all(|u| !u.attached && !u.at_start) { Ok(()) } else { Err(format!("rows={rows} host={host}")) }
        }),
        check("stage5: shared folders available (virtio-fs planned), none yet", |a, _| {
            let d = a.global::<Dev>();
            // running without shares: hot-plug impossible (RAM not shared) → add locked with a reason
            if d.get_shares().row_count() == 0 && !d.get_share_add_lock().is_empty() { Ok(()) } else { Err(dev_state(a)) }
        }),
    ];
    if std::env::var_os("VMFORGE_E2E_SCAN").is_some() {
        v.extend(scan("running"));
    }
    v.extend([
        // header camera button → dialog with the suggested name
        act("stage5: open the snapshot dialog", |a, _| {
            scroll(a, -300);
            a.global::<Dev>().invoke_snap_open_dialog();
        }),
        check("stage5: dialog prefilled with “Снимок 1”", |a, _| {
            let d = a.global::<Dev>();
            if d.get_snap_dialog() && d.get_snap_name() == "Снимок 1" && d.invoke_snap_validate("Снимок 1".into()).is_empty() {
                Ok(())
            } else {
                Err(dev_state(a))
            }
        }),
        check("stage5: name validation", |a, _| {
            let d = a.global::<Dev>();
            let empty = d.invoke_snap_validate("".into());
            let long = d.invoke_snap_validate("x".repeat(80).into());
            if !empty.is_empty() && !long.is_empty() { Ok(()) } else { Err(format!("{empty:?} {long:?}")) }
        }),
        snap("stage5-snap-dialog"),
        act("stage5: create the snapshot", |a, _| {
            let d = a.global::<Dev>();
            d.set_snap_dialog(false);
            d.invoke_snap_create(d.get_snap_name());
        }),
        wait_soft("stage5: job visible", 2, |a, _| a.global::<Dev>().get_snap_busy() && a.global::<Dev>().get_snap_progress() > 0.0),
        act("stage5: to the snapshots section", |a, _| goto_section(a, "snapshots")),
        snap("stage5-snap-progress"),
        wait("stage5: snapshot taken", 300, |a, _| {
            let d = a.global::<Dev>();
            !d.get_snap_busy() && d.get_snaps().row_count() == 1
        }),
        check("stage5: listed with RAM, current, revertable live; toast", |a, _| {
            let d = a.global::<Dev>();
            let s = d.get_snaps().row_data(0).ok_or("no row")?;
            let t = a.get_toast();
            if s.name == "Снимок 1" && s.with_ram && s.current && s.mode == 0 && s.kind.starts_with("С памятью") && t.contains("создан") && a.get_toast_info() {
                Ok(())
            } else {
                Err(format!("toast={t:?}\n{}", dev_state(a)))
            }
        }),
        check("stage5: the VM still runs", |a, _| if vm_state(a) == 1 { Ok(()) } else { Err(format!("state {}", vm_state(a))) }),
        act("stage5: to the snapshots section", |a, _| goto_section(a, "snapshots")),
        snap("stage5-snapshots-running"),
        act("stage5: revert → confirm dialog", |a, _| a.global::<Dev>().invoke_snap_revert(0)),
        check("stage5: revert confirm explains the loss", |a, _| {
            let d = a.global::<Dev>();
            if d.get_confirm_open() && d.get_confirm_danger() && d.get_confirm_text().contains("потеряно") { Ok(()) } else { Err(dev_state(a)) }
        }),
        snap("stage5-revert-confirm"),
        act("stage5: cancel the revert", |a, _| {
            let d = a.global::<Dev>();
            d.set_confirm_open(false);
            d.invoke_confirm_cancel();
            a.set_toast("".into());
        }),
        act("stage5: to the shares section", |a, _| goto_section(a, "shares")),
        snap("stage5-shares-usb-running"),
        act("stage5: to the USB section", |a, _| goto_section(a, "usb")),
        snap("stage5-usb-running"),
        // PCI passthrough (advanced): IOMMU is off on the test host → host steps, every device blocked
        act("stage5: advanced, PCI at the bottom", |a, _| a.set_detail_advanced(true)),
        sleep(300),
        act("stage5: bottom (page grew)", |a, _| goto_section(a, "pci")),
        snap("stage5-pci-running"),
        act("stage5: show every PCI device", |a, _| {
            a.global::<Dev>().set_pci_all(true);
            goto_section(a, "pci");
        }),
        snap("stage5-pci-all-running"),
        act("stage5: collapse the PCI list", |a, _| a.global::<Dev>().set_pci_all(false)),
        check("stage5: PCI host steps with commands, devices blocked, edit locked", |a, _| {
            let d = a.global::<Dev>();
            let host = d.get_pci_host();
            let cmds: Vec<String> = d.get_pci_host_cmds().iter().map(|c| c.to_string()).collect();
            let all_blocked = d.get_pci().iter().all(|p| !p.ok && !p.added);
            if host.contains("IOMMU") && cmds.iter().any(|c| c.contains("grubby")) && all_blocked && d.get_pci().row_count() > 0 && !d.get_pci_lock().is_empty() {
                Ok(())
            } else {
                Err(dev_state(a))
            }
        }),
        // narrow window
        resize("stage5: narrow window", 740.0, 800.0),
        sleep(800),
        act("stage5: bottom (narrow)", |a, _| goto_section(a, "pci")),
        snap("stage5-narrow-pci"),
        act("stage5: snapshots (narrow)", |a, _| goto_section(a, "snapshots")),
        snap("stage5-narrow-snapshots"),
        act("stage5: shares (narrow)", |a, _| goto_section(a, "shares")),
        snap("stage5-narrow-shares"),
        act("stage5: usb (narrow)", |a, _| goto_section(a, "usb")),
        snap("stage5-narrow-usb"),
        act("stage5: header (narrow)", |a, _| scroll(a, -300)),
        snap("stage5-narrow-header"),
        resize("stage5: window back to 1280x800", 1280.0, 800.0),
        sleep(800),
        resize("stage5: window still 1280x800", 1280.0, 800.0),
        // light theme + low-power
        act("stage5: light theme", |a, _| {
            a.global::<Theme>().set_dark(false);
            goto_section(a, "snapshots");
        }),
        snap("stage5-light-snapshots"),
        act("stage5: light, USB", |a, _| goto_section(a, "usb")),
        snap("stage5-light-usb"),
        act("stage5: light, PCI", |a, _| goto_section(a, "pci")),
        snap("stage5-light-pci"),
        act("stage5: dark + low-power", |a, _| {
            a.global::<Theme>().set_dark(true);
            a.global::<Theme>().set_low_power(true);
            goto_section(a, "snapshots");
        }),
        snap("stage5-lowpower-snapshots"),
        act("stage5: low-power off, simple mode, top", |a, _| {
            a.global::<Theme>().set_low_power(false);
            a.set_detail_advanced(false);
            scroll(a, -300);
        }),
    ]);
    v
}

fn stage5_off() -> Vec<Step> {
    vec![
        act("stage5 off: top", |a, _| {
            scroll(a, -300);
            a.set_toast("".into());
        }),
        wait("stage5 off: snapshot listed offline", 20, |a, _| {
            let d = a.global::<Dev>();
            d.get_snap_loaded() && !d.get_snap_busy() && d.get_snaps().row_count() == 1
        }),
        check("stage5 off: RAM snapshot after a CPU/RAM change → disk-only revert with the reason", |a, _| {
            let d = a.global::<Dev>();
            let s = d.get_snaps().row_data(0).ok_or("no row")?;
            if s.with_ram && s.mode == 2 && !s.reason.is_empty() && d.get_snap_create_lock().is_empty() { Ok(()) } else { Err(dev_state(a)) }
        }),
        check("stage5 off: shared folders can be added", |a, _| {
            let d = a.global::<Dev>();
            if d.get_share_add_lock().is_empty() && d.get_share_backend() == "virtio-fs" && !d.get_share_backend_live() { Ok(()) } else { Err(dev_state(a)) }
        }),
        act("stage5 off: to the snapshots section", |a, _| goto_section(a, "snapshots")),
        snap("stage5-snapshots-off"),
        act("stage5 off: revert → confirm (disk only)", |a, _| a.global::<Dev>().invoke_snap_revert(0)),
        check("stage5 off: confirm says only the disk is restored", |a, _| {
            let d = a.global::<Dev>();
            if d.get_confirm_open() && d.get_confirm_text().contains("только диск") { Ok(()) } else { Err(dev_state(a)) }
        }),
        snap("stage5-revert-confirm-off"),
        act("stage5 off: cancel", |a, _| {
            let d = a.global::<Dev>();
            d.set_confirm_open(false);
            d.invoke_confirm_cancel();
        }),
        // shared folder: form, suggested tag, add
        act("stage5 off: share form + folder typed", |a, r| {
            let dir = share_dir();
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::write(dir.join("hello.txt"), "hello from the host\n");
            r.log(format!("share dir {}", dir.display()));
            let d = a.global::<Dev>();
            d.set_share_form(true);
            d.invoke_share_path_edited(dir.display().to_string().into());
            goto_section(a, "shares");
        }),
        check("stage5 off: tag suggested, no errors", |a, _| {
            let d = a.global::<Dev>();
            if d.get_share_tag() == "e2e-share" && d.get_share_path_error().is_empty() && d.get_share_tag_error().is_empty() { Ok(()) } else { Err(dev_state(a)) }
        }),
        check("stage5 off: data dir and bad tags refused inline", |a, _| {
            let d = a.global::<Dev>();
            let path = d.get_share_path();
            d.invoke_share_path_edited(crate::vm::config::data_root().display().to_string().into());
            let data_err = d.get_share_path_error();
            d.invoke_share_path_edited(path);
            d.invoke_share_tag_edited("bad tag!".into());
            let tag_err = d.get_share_tag_error();
            d.invoke_share_tag_edited("e2e-share".into());
            if !data_err.is_empty() && !tag_err.is_empty() && d.get_share_path_error().is_empty() { Ok(()) } else { Err(format!("{data_err:?} {tag_err:?}")) }
        }),
        snap("stage5-share-form"),
        act("stage5 off: add the folder", |a, _| a.global::<Dev>().invoke_share_add()),
        wait("stage5 off: folder added", 30, |a, _| {
            let d = a.global::<Dev>();
            !d.get_share_busy() && d.get_shares().row_count() == 1
        }),
        check("stage5 off: vm.toml has the share, guest commands offered", |a, r| {
            let toml = std::fs::read_to_string(vm_toml(&r.vm_id)).map_err(|e| e.to_string())?;
            let d = a.global::<Dev>();
            let f = d.get_shares().row_data(0).ok_or("no row")?;
            let cmds: Vec<String> = f.cmds.iter().map(|c| c.to_string()).collect();
            if toml.contains("[[shares]]") && toml.contains("tag = \"e2e-share\"") && !d.get_share_form() && cmds.iter().any(|c| c.contains("mount -t virtiofs e2e-share")) {
                Ok(())
            } else {
                Err(format!("{cmds:?}\n{toml}"))
            }
        }),
        act("stage5 off: expand the guest instructions", |a, _| {
            a.global::<Dev>().set_share_open(0);
            goto_section(a, "shares");
        }),
        snap("stage5-shares-off"),
        act("stage5 off: collapse", |a, _| a.global::<Dev>().set_share_open(-1)),
        // delete the snapshot (confirm → accept)
        act("stage5 off: delete → confirm", |a, _| a.global::<Dev>().invoke_snap_delete(0)),
        check("stage5 off: delete confirm", |a, _| {
            let d = a.global::<Dev>();
            if d.get_confirm_open() && d.get_confirm_danger() && d.get_confirm_ok() == "Удалить" { Ok(()) } else { Err(dev_state(a)) }
        }),
        snap("stage5-delete-confirm"),
        act("stage5 off: accept", |a, _| {
            let d = a.global::<Dev>();
            d.set_confirm_open(false);
            d.invoke_confirm_accept();
        }),
        wait("stage5 off: snapshot deleted", 60, |a, _| {
            let d = a.global::<Dev>();
            !d.get_snap_busy() && d.get_snap_loaded() && d.get_snaps().row_count() == 0
        }),
        check("stage5 off: qemu-img sees no snapshot", |_, r| {
            let disk = crate::vm::config::vms_root().join(&r.vm_id).join("disk.qcow2");
            let out = std::process::Command::new("qemu-img").args(["snapshot", "-U", "-l"]).arg(&disk).output().map_err(|e| e.to_string())?;
            let txt = String::from_utf8_lossy(&out.stdout).to_string();
            r.log(format!("qemu-img snapshot -l: {txt:?}"));
            if txt.contains("Снимок 1") { Err(txt) } else { Ok(()) }
        }),
        act("stage5 off: top, dismiss toast", |a, _| {
            scroll(a, -300);
            a.set_toast("".into());
        }),
    ]
}

fn stage5_running_en() -> Vec<Step> {
    vec![
        wait("stage5 en: sections loaded", 20, |a, _| {
            let d = a.global::<Dev>();
            d.get_snap_loaded() && d.get_share_backend_live()
        }),
        check("stage5 en: virtio-fs share live, snapshots locked by it", |a, r| {
            let d = a.global::<Dev>();
            let cmd = qemu_cmdline(&r.vm_id)?;
            let lock = d.get_snap_create_lock();
            let has_cyr = lock.chars().any(|c| ('\u{400}'..='\u{4ff}').contains(&c));
            if d.get_share_backend() == "virtio-fs" && cmd.contains("vhost-user-fs-pci") && cmd.contains("tag=e2e-share") && !lock.is_empty() && !has_cyr {
                Ok(())
            } else {
                Err(format!("{cmd}\n{}", dev_state(a)))
            }
        }),
        act("stage5 en: to the snapshots section", |a, _| goto_section(a, "snapshots")),
        snap("stage5-en-snapshots-locked"),
        act("stage5 en: expand the guest instructions", |a, _| {
            a.global::<Dev>().set_share_open(0);
            goto_section(a, "shares");
        }),
        snap("stage5-en-shares-live"),
        act("stage5 en: collapse, top", |a, _| {
            a.global::<Dev>().set_share_open(-1);
            scroll(a, -300);
        }),
    ]
}

/// VMFORGE_E2E_STAGE5=1: only create + start a VM and run the stage-5 steps (quick iteration).
fn scenario_stage5(iso: String) -> Vec<Step> {
    let mut s = vec![
        sleep(1500),
        act("open wizard", |a, _| a.invoke_new_vm()),
        act("type ISO path", move |a, _| {
            a.set_wiz_iso(iso.as_str().into());
            a.invoke_wiz_iso_typed(iso.as_str().into());
        }),
        wait("ISO detected", 20, |a, _| !a.get_wiz_os().is_empty() || !a.get_wiz_error().is_empty()),
        act("create and start", |a, _| a.invoke_wiz_create(true)),
        wait("wizard closed", 60, |a, _| !a.get_wizard_open() || !a.get_wiz_error().is_empty()),
        check("VM created and running", |a, r| {
            let v = a.get_vms().row_data(0).ok_or("no VM row")?;
            r.vm_id = v.id.to_string();
            if v.state == 1 { Ok(()) } else { Err(format!("state={}", v.state)) }
        }),
        wait("screen page opened", 10, |a, _| a.get_page() == 4),
        sleep(8000),
        act("back to detail page", |a, _| leave_screen(a)),
        wait("detail page shown", 5, |a, _| a.get_page() == 3),
    ];
    s.extend(stage5_running());
    s.extend([
        act("force off", |a, _| a.invoke_shutdown(a.get_selected())),
        sleep(1500),
        act("force off (second press)", |a, _| {
            if vm_state(a) != 0 {
                a.invoke_shutdown(a.get_selected());
            }
        }),
        wait("VM off", 30, |a, _| vm_state(a) == 0),
        act("apply while off: cpus +1", |a, _| {
            let mut d = a.get_settings();
            d.cpus += 1;
            a.invoke_apply_settings(a.get_selected(), d);
        }),
        wait("apply finished", 30, |a, _| !a.get_apply_busy()),
    ]);
    if std::env::var_os("VMFORGE_E2E_SCAN").is_some() {
        s.extend(scan("off"));
    }
    s.extend(stage5_off());
    s.extend([
        act("English", |a, _| a.global::<Tr>().set_lang(1)),
        act("start again", |a, _| a.invoke_toggle_run(a.get_selected())),
        wait("running", 30, |a, _| vm_state(a) == 1),
        wait("screen auto-opened", 10, |a, _| a.get_page() == 4),
        act("back to detail page", |a, _| leave_screen(a)),
        wait("detail page shown", 5, |a, _| a.get_page() == 3),
        act("dismiss toast", |a, _| a.set_toast("".into())),
    ]);
    s.extend(stage5_running_en());
    s.extend([
        act("force off", |a, _| a.invoke_shutdown(a.get_selected())),
        sleep(1500),
        act("force off (second press)", |a, _| {
            if vm_state(a) != 0 {
                a.invoke_shutdown(a.get_selected());
            }
        }),
        wait("VM off", 30, |a, _| vm_state(a) == 0),
    ]);
    s
}

/// Install the scenario if `VMFORGE_E2E` is set. Call after the window exists, before `run()`.
pub fn install(app: &AppWindow) {
    let Some(out) = std::env::var_os("VMFORGE_E2E").map(PathBuf::from) else { return };
    let iso = std::env::var("VMFORGE_E2E_ISO").unwrap_or_else(|_| "/home/akerzoom/Downloads/archlinux-x86_64.iso".into());
    if std::env::var_os("XDG_DATA_HOME").is_none() {
        eprintln!("e2e: refusing to run without a throw-away XDG_DATA_HOME");
        std::process::exit(2);
    }
    std::fs::create_dir_all(&out).expect("e2e out dir");
    let log = std::fs::File::create(out.join("e2e.log")).expect("e2e log");
    START.with(|_| {});
    let run = Rc::new(RefCell::new(Run {
        out,
        log,
        shot: 0,
        step_start: Instant::now(),
        keys: VecDeque::new(),
        failures: vec![],
        vm_id: String::new(),
        frames_seen: 0,
        last_frame_size: (0, 0),
        last_toast: SharedString::default(),
        last_page: 0,
    }));
    let steps = if std::env::var_os("VMFORGE_E2E_STAGE5").is_some() { scenario_stage5(iso) } else { scenario(iso) };
    let steps = Rc::new(RefCell::new(VecDeque::from(steps)));
    let weak = app.as_weak();
    let timer = Box::leak(Box::new(Timer::default()));
    let mut started = false;
    timer.start(TimerMode::Repeated, TICK, move || {
        let Some(a) = weak.upgrade() else { return };
        let mut r = run.borrow_mut();
        // count distinct frames (cheap proxy: size changes are logged)
        let sz = a.get_screen_frame().size();
        let cur = (sz.width as i32, sz.height as i32);
        if cur != r.last_frame_size {
            r.last_frame_size = cur;
            r.frames_seen += 1;
            r.log(format!("frame size -> {}x{}", cur.0, cur.1));
        }
        let page = a.get_page();
        if page != r.last_page {
            r.log(format!("page -> {page}"));
            r.last_page = page;
        }
        let toast = a.get_toast();
        if toast != r.last_toast {
            r.log(format!("toast -> {:?} (info={})", toast.as_str(), a.get_toast_info()));
            r.last_toast = toast;
        }
        let mut steps = steps.borrow_mut();
        let Some(cur) = steps.front_mut() else {
            let ok = r.failures.is_empty();
            let msg = if ok { "E2E PASSED".to_string() } else { format!("E2E FAILED ({}):\n  {}", r.failures.len(), r.failures.join("\n  ")) };
            r.log(msg);
            drop(r);
            let _ = slint::quit_event_loop();
            return;
        };
        if !started {
            started = true;
            r.step_start = Instant::now();
            r.log(format!("STEP {}", cur.name));
        }
        let res = (cur.body)(&a, &mut r);
        let res = match res {
            Poll::Pending if r.step_start.elapsed() > cur.timeout => {
                if cur.soft { Poll::Done } else { Poll::Fail(format!("timeout after {:?}", cur.timeout)) }
            }
            x => x,
        };
        match res {
            Poll::Pending => {}
            Poll::Done | Poll::Fail(_) => {
                if let Poll::Fail(e) = res {
                    let msg = format!("STEP FAILED: {}: {e}\n{}", cur.name, state(&a));
                    r.log(&msg);
                    r.failures.push(format!("{}: {e}", cur.name));
                    let _ = r.snapshot(&a, "failure");
                }
                steps.pop_front();
                if let Some(n) = steps.front() {
                    r.step_start = Instant::now();
                    r.log(format!("STEP {}", n.name));
                }
            }
        }
    });
}
