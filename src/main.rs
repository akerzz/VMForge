// VMForge — stage 2: real VMs (QEMU) + "create from ISO" wizard.
// OS catalog: src/catalog.rs (sources, checksums), src/catalog_ui.rs (page), src/download.rs.
slint::include_modules!();

mod catalog;
mod catalog_ui;
mod devices_ui;
mod download;
#[cfg(feature = "e2e")]
mod e2e;
mod host;
mod iso_detect;
mod kbgrab;
mod prefs;
mod ui_backend;
mod vm;
mod vnc;

use iso_detect::{Arch, IsoInfo, OsFamily};
use slint::{Color, Model, ModelRc, SharedString, Timer, TimerMode, VecModel};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::{rc::Rc, time::Duration};
use vm::config::{DisplayMode, GpuMode, GuestKind, NetMode, VmConfig};
use std::time::Instant;
use vm::manager::{ApplyReport, DiskStats, Manager, ProcStats, RunState};
use vm::net::{Backend, NetStats};
use vm::placement::{PlacementInfo, Topology};
use vm::settings::{self, HostRes, Reason};

const HISTORY: usize = 40;

/// Ring buffer → SVG path commands in a 100x40 viewbox.
fn paths(h: &VecDeque<f32>) -> (SharedString, SharedString) {
    if h.is_empty() {
        return ("".into(), "".into());
    }
    let step = 100.0 / (HISTORY - 1) as f32;
    let off = HISTORY - h.len();
    let mut line = String::with_capacity(h.len() * 14);
    for (i, v) in h.iter().enumerate() {
        let x = (i + off) as f32 * step;
        let y = 39.0 - v.clamp(0.0, 100.0) * 0.38;
        line.push_str(if i == 0 { "M" } else { " L" });
        line.push_str(&format!("{x:.1} {y:.1}"));
    }
    let x0 = off as f32 * step;
    let area = format!("{line} L100 40 L{x0:.1} 40 Z");
    (line.into(), area.into())
}

/// Append a sample to a ring buffer of `HISTORY` values.
fn push(h: &mut VecDeque<f32>, v: f32) {
    if h.len() == HISTORY {
        h.pop_front();
    }
    h.push_back(v);
}

/// Scale a history to 0..100 against its max (at least `floor`), for sparklines of unbounded values.
fn normalized(h: &VecDeque<f32>, floor: f32) -> VecDeque<f32> {
    let top = h.iter().copied().fold(floor, f32::max);
    h.iter().map(|v| v / top * 100.0).collect()
}

fn os_style(cfg: &VmConfig) -> (&'static str, Color) {
    let l = cfg.os_label.to_lowercase();
    let pick = |g, c: u32| (g, Color::from_rgb_u8((c >> 16) as u8, (c >> 8) as u8, c as u8));
    if l.contains("windows") { pick("W", 0x2f7ff0) }
    else if l.contains("fedora") { pick("F", 0x3c6eb4) }
    else if l.contains("ubuntu") { pick("U", 0xe95420) }
    else if l.contains("debian") { pick("D", 0xd70a53) }
    else if l.contains("arch") { pick("A", 0x1793d1) }
    else if l.contains("mint") { pick("M", 0x69b53f) }
    else if l.contains("bsd") { pick("B", 0xab2b28) }
    else { pick("?", 0x7a8194) }
}

fn vm_row(cfg: &VmConfig, state: i32) -> VmData {
    let (g, tint) = os_style(cfg);
    VmData {
        id: cfg.id.clone().into(),
        name: cfg.name.clone().into(),
        os: cfg.os_label.clone().into(),
        glyph: g.into(),
        tint,
        state,
        cpus: cfg.cpus as i32,
        ram_mb: cfg.ram_mb as i32,
        disk_gb: cfg.disk_gb as i32,
        cpu_load: 0.0,
        line: "".into(),
        area: "".into(),
    }
}

fn state_code(s: RunState) -> i32 {
    match s {
        RunState::Off => 0,
        RunState::Running => 1,
        RunState::Paused => 2,
    }
}

fn run_state(code: i32) -> RunState {
    match code {
        1 => RunState::Running,
        2 => RunState::Paused,
        _ => RunState::Off,
    }
}

fn to_settings(c: &VmConfig) -> VmSettings {
    VmSettings {
        name: c.name.as_str().into(),
        cpus: c.cpus as i32,
        ram_mb: c.ram_mb as i32,
        balloon: c.balloon,
        balloon_target_mb: c.balloon_target_mb.unwrap_or(c.ram_mb).min(c.ram_mb) as i32,
        disk_gb: c.disk_gb as i32,
        gpu_mode: match c.gpu {
            GpuMode::None => 0,
            GpuMode::Virtio3d => 1,
            GpuMode::Passthrough => 2,
        },
        vram_mb: c.vram_mb as i32,
        display_mode: match c.display {
            DisplayMode::InApp => 0,
            DisplayMode::Window => 1,
        },
        uefi: c.uefi,
        secure_boot: c.secure_boot,
        tpm: c.tpm,
        net_mode: match c.net {
            NetMode::Auto => 0,
            NetMode::User => 1,
            NetMode::Passt => 2,
            NetMode::Bridge => 3,
        },
        net_bridge: c.net_bridge.as_str().into(),
        cpu_cap: c.cpu_cap_percent as i32,
        pin_vcpus: c.pin_vcpus,
        hugepages: c.hugepages,
        disk_multi_iothread: c.disk_multi_iothread,
    }
}

/// Saved config + the UI draft → the config to hand to `Manager::apply`.
fn from_settings(old: &VmConfig, d: &VmSettings) -> VmConfig {
    let mut c = old.clone();
    c.name = d.name.trim().to_string();
    c.cpus = d.cpus.max(1) as u32;
    c.ram_mb = d.ram_mb.max(64) as u32;
    c.balloon = d.balloon;
    // The UI always sends a target (RAM size = none); keep the stored value unless it was edited.
    if d.balloon_target_mb != to_settings(old).balloon_target_mb {
        let t = d.balloon_target_mb.max(0) as u32;
        c.balloon_target_mb = (t < c.ram_mb).then_some(t);
    }
    c.disk_gb = d.disk_gb.max(1) as u32;
    c.gpu = match d.gpu_mode {
        0 => GpuMode::None,
        2 => GpuMode::Passthrough,
        _ => GpuMode::Virtio3d,
    };
    c.vram_mb = d.vram_mb.max(16) as u32;
    c.display = if d.display_mode == 1 { DisplayMode::Window } else { DisplayMode::InApp };
    c.uefi = d.uefi;
    c.secure_boot = d.uefi && d.secure_boot;
    c.tpm = d.tpm;
    c.net = match d.net_mode {
        1 => NetMode::User,
        2 => NetMode::Passt,
        3 => NetMode::Bridge,
        _ => NetMode::Auto,
    };
    c.net_bridge = d.net_bridge.trim().to_string();
    c.cpu_cap_percent = d.cpu_cap.clamp(1, 100) as u32;
    c.pin_vcpus = d.pin_vcpus;
    c.hugepages = d.hugepages;
    c.disk_multi_iothread = d.disk_multi_iothread;
    c
}

fn reason_text(r: &Option<Reason>, en: bool) -> SharedString {
    r.as_ref().map(|r| r.text(en)).unwrap_or("").into()
}

/// "Option: why" lines for the unavailable options of a selector.
fn options_hint(opts: &[(&str, Option<&Reason>)], en: bool) -> SharedString {
    opts.iter()
        .filter_map(|(n, r)| r.map(|r| format!("{n}: {}", r.text(en))))
        .collect::<Vec<_>>()
        .join("\n")
        .into()
}

fn ui_locks(cfg: &VmConfig, state: RunState, caps: &vm::caps::Caps, en: bool) -> VmLocks {
    let l = settings::locks(cfg, state, caps);
    let off = state == RunState::Off;
    // Secure Boot's own prerequisites, as if UEFI were on (the UI greys it out without UEFI itself).
    let sb = if cfg.uefi { l.secure_boot.clone() } else { settings::locks(&VmConfig { uefi: true, ..cfg.clone() }, state, caps).secure_boot };
    // Turning an already-enabled feature *off* is always allowed while the VM is off.
    let unless_on = |on: bool, r: Option<Reason>| if off && on { None } else { r };
    let gpu_opts = [GpuMode::None, GpuMode::Virtio3d, GpuMode::Passthrough];
    let gpu_names = if en { ["No acceleration", "Virtual 3D", "GPU passthrough"] } else { ["Без ускорения", "Виртуальное 3D", "Проброс GPU"] };
    let opt = |m: GpuMode| match m {
        GpuMode::None => l.gpu_none.as_ref(),
        GpuMode::Virtio3d => l.gpu_virtio3d.as_ref(),
        GpuMode::Passthrough => l.gpu_passthrough.as_ref(),
    };
    let disp_names = if en { ["In the app window", "Separate window"] } else { ["В окне программы", "Отдельное окно"] };
    let disp = [l.display_in_app.as_ref(), l.display_window.as_ref()];
    let net_opts = [NetMode::Auto, NetMode::User, NetMode::Passt, NetMode::Bridge];
    let net_names = if en { ["Auto", "NAT (slirp)", "passt", "Bridge"] } else { ["Авто", "NAT (slirp)", "passt", "Мост"] };
    let net_opt = |m: NetMode| match m {
        NetMode::Auto => None,
        NetMode::User => l.net_user.as_ref(),
        NetMode::Passt => l.net_passt.as_ref(),
        NetMode::Bridge => l.net_bridge.as_ref(),
    };
    let strs = |v: Vec<Option<&Reason>>| -> ModelRc<SharedString> {
        ModelRc::new(VecModel::from(v.into_iter().map(|r| r.map(|r| r.text(en)).unwrap_or("").into()).collect::<Vec<SharedString>>()))
    };
    VmLocks {
        cpus: reason_text(&l.cpus, en),
        ram: reason_text(&l.ram, en),
        balloon: reason_text(&l.balloon, en),
        balloon_target: reason_text(&l.balloon_target, en),
        disk: reason_text(&l.disk, en),
        gpu: reason_text(&l.gpu, en),
        gpu_modes: strs(gpu_opts.iter().map(|&m| opt(m)).collect()),
        gpu_modes_hint: options_hint(&gpu_opts.iter().zip(gpu_names).map(|(&m, n)| (n, opt(m))).collect::<Vec<_>>(), en),
        vram: reason_text(&l.vram, en),
        display: reason_text(&l.display, en),
        display_modes: strs(disp.to_vec()),
        display_modes_hint: options_hint(&disp_names.iter().zip(disp).map(|(n, r)| (*n, r)).collect::<Vec<_>>(), en),
        uefi: reason_text(&unless_on(cfg.uefi, l.uefi.clone()), en),
        secure_boot: reason_text(&unless_on(cfg.secure_boot, sb), en),
        tpm: reason_text(&unless_on(cfg.tpm, l.tpm.clone()), en),
        cpu_cap: reason_text(&l.cpu_cap, en),
        pin: reason_text(&l.pin, en),
        net: reason_text(&l.net, en),
        net_modes: strs(net_opts.iter().map(|&m| net_opt(m)).collect()),
        net_modes_hint: options_hint(&net_opts.iter().zip(net_names).map(|(&m, n)| (n, net_opt(m))).collect::<Vec<_>>(), en),
        hugepages: reason_text(&unless_on(cfg.hugepages, l.hugepages.clone()), en),
        disk_iothreads: reason_text(&unless_on(cfg.disk_multi_iothread, l.disk_iothreads.clone()), en),
    }
}

thread_local! {
    /// Host CPU topology (probed once; used for P/E marks and the topology line).
    static TOPO: Option<Topology> = Topology::probe();
}

/// "4P+4E, 12 потоков" / "8 cores, 16 threads".
fn topology_text(en: bool) -> String {
    TOPO.with(|t| {
        let Some(t) = t else { return if en { "unknown".into() } else { "неизвестно".into() } };
        let cores = |class: u8| {
            let mut v: Vec<usize> = t.cpus.iter().filter(|c| c.class == class).map(|c| c.core).collect();
            v.sort_unstable();
            v.dedup();
            v.len()
        };
        let n = t.cpus.len();
        match (t.hybrid(), en) {
            (true, true) => format!("{}P+{}E, {n} threads", cores(vm::placement::PERF), cores(vm::placement::EFFICIENT)),
            (true, false) => format!("{}P+{}E, {n} потоков", cores(vm::placement::PERF), cores(vm::placement::EFFICIENT)),
            (false, true) => format!("{} cores, {n} threads", cores(vm::placement::PERF)),
            (false, false) => format!("{} ядер, {n} потоков", cores(vm::placement::PERF)),
        }
    })
}

/// Host CPU label for a vCPU line: "P2" / "E9" on hybrid hosts, the plain number otherwise.
fn cpu_mark(cpu: usize) -> String {
    TOPO.with(|t| match t.as_ref().filter(|t| t.hybrid()).and_then(|t| t.cpus.iter().find(|c| c.id == cpu)) {
        Some(c) if c.class == vm::placement::PERF => format!("P{cpu}"),
        Some(_) => format!("E{cpu}"),
        None => cpu.to_string(),
    })
}

/// Compact placement line: "vCPU 0→P0, 1→P2 · лимит 50%".
fn placement_text(p: &PlacementInfo, en: bool) -> String {
    const SHOWN: usize = 6;
    let mut s = if p.pinned {
        let mut v: Vec<String> = p
            .vcpus
            .iter()
            .take(SHOWN)
            .map(|v| match v.host_cpus.as_slice() {
                [one] => format!("{}→{}", v.vcpu, cpu_mark(*one)),
                _ => format!("{}→*", v.vcpu),
            })
            .collect();
        if p.vcpus.len() > SHOWN {
            v.push("…".into());
        }
        format!("vCPU {}", v.join(", "))
    } else if en {
        "vCPUs not pinned".into()
    } else {
        "vCPU не закреплены".into()
    };
    s.push_str(" · ");
    s.push_str(&match (p.cap_percent, en) {
        (Some(c), true) => format!("cap {c}%"),
        (Some(c), false) => format!("лимит {c}%"),
        (None, true) => "no cap".into(),
        (None, false) => "без лимита".into(),
    });
    s
}

/// Network backend of a running VM for the UI.
fn net_text(b: Backend, cfg: &VmConfig, caps: &vm::caps::Caps, en: bool) -> String {
    match b {
        Backend::Bridge => {
            let virtio = cfg.guest != GuestKind::Windows || cfg.virtio_win_iso.is_some();
            let vhost = if caps.net.vhost_net && virtio { " + vhost-net" } else { "" };
            format!("{} {}{vhost}", if en { "bridge" } else { "мост" }, cfg.net_bridge.trim())
        }
        Backend::Passt => "passt".into(),
        Backend::User => "NAT (slirp)".into(),
        Backend::None => if en { "no network" } else { "без сети" }.into(),
    }
}

/// Why bridge `br` cannot be used ("" = fine), with what the start will fall back to.
/// `auto`: Auto mode, where the bridge is only preferred.
fn bridge_problem(caps: &vm::caps::Caps, br: &str, en: bool, auto: bool) -> String {
    let br = br.trim();
    if !settings::bridge_name_ok(br) {
        return if en { "Bridge name: 1–15 characters (letters, digits, - _ .)." } else { "Имя моста: 1–15 символов (латиница, цифры, - _ .)." }.into();
    }
    let fallback = if caps.net.passt_ok() { "passt" } else { "NAT (slirp)" };
    let cap = |s: &str| {
        let mut c = s.chars();
        c.next().map(|f| f.to_uppercase().chain(c).collect::<String>()).unwrap_or_default()
    };
    match caps.net.bridge_status(br) {
        Ok(true) => String::new(),
        Ok(false) => if en {
            "bridge.conf is unreadable — qemu-bridge-helper decides at start whether the bridge is allowed."
        } else {
            "bridge.conf не читается — разрешён ли мост, решит qemu-bridge-helper при запуске."
        }
        .into(),
        Err(r) if auto => {
            if en {
                format!("Auto: {} — {fallback} will be used.", r.text(en))
            } else {
                format!("Авто: {} — будет использован {fallback}.", r.text(en))
            }
        }
        Err(r) => format!("{}{}{fallback}.", cap(r.text(en)), if en { " — the VM will start with " } else { " — при запуске будет использован " }),
    }
}

fn ui_limits(cfg: &VmConfig, host: HostRes, caps: Option<&vm::caps::Caps>, en: bool) -> VmLimits {
    let l = settings::limits(cfg, host);
    // Largest-free hugepage pool (pools are re-read on every refresh: the admin changes them).
    let pool = caps.map(|c| c.perf.hugepage_pools()).unwrap_or_default().into_iter().max_by_key(|p| (p.avail * p.bytes, std::cmp::Reverse(p.bytes)));
    let bridges: Vec<SharedString> = caps.map(|c| c.net.bridges()).unwrap_or_default().into_iter().map(Into::into).collect();
    let presets = [settings::Profile::Saver, settings::Profile::Balanced, settings::Profile::Maximum].map(|p| settings::preset(p, cfg, host));
    let ints = |v: Vec<u32>| ModelRc::new(VecModel::from(v.into_iter().map(|x| x as i32).collect::<Vec<_>>()));
    VmLimits {
        cpus_max: l.cpus.max as i32,
        ram_min: l.ram_mb.min as i32,
        ram_max: l.ram_mb.max as i32,
        ram_rec_lo: l.ram_mb.rec_lo as i32,
        ram_rec_hi: l.ram_mb.rec_hi as i32,
        disk_min: l.disk_gb.min as i32,
        disk_max: l.disk_gb.max as i32,
        vram_min: l.vram_mb.min as i32,
        vram_max: l.vram_mb.max as i32,
        cpus_rec_lo: l.cpus.rec_lo as i32,
        cpus_rec_hi: l.cpus.rec_hi as i32,
        ram_danger: l.ram_mb.danger_from as i32,
        balloon_min: l.balloon_mb.min as i32,
        preset_cpus: ints(presets.iter().map(|p| p.0).collect()),
        preset_ram: ints(presets.iter().map(|p| p.1).collect()),
        cpu_cap_min: l.cpu_cap.min as i32,
        cpu_cap_step: l.cpu_cap.step as i32,
        topology: topology_text(en).into(),
        net_bridges: ModelRc::new(VecModel::from(bridges)),
        huge_page_kb: pool.map_or(0, |p| (p.bytes / 1024) as i32),
        huge_free_mb: pool.map_or(0, |p| (p.avail * p.bytes / (1024 * 1024)) as i32),
        disk_cow: cfg.disk().exists() && vm::nocow::state(&cfg.disk()) == vm::nocow::Cow::Cow,
    }
}

/// Toast text for an apply result, in the UI language.
fn apply_summary(r: &ApplyReport, en: bool) -> String {
    let mut out = Vec::new();
    let mut sect = |title: &str, items: &[Reason]| {
        if !items.is_empty() {
            let list: Vec<&str> = items.iter().map(|r| r.text(en)).collect();
            out.push(format!("{title}: {}", list.join("; ")));
        }
    };
    sect(if en { "Applied" } else { "Применено" }, &r.live);
    sect(if en { "After the next start" } else { "После следующего запуска" }, &r.next_boot);
    sect(if en { "Note" } else { "Примечание" }, &r.notes);
    sect(if en { "Failed" } else { "Не удалось" }, &r.failed);
    if out.is_empty() {
        return if en { "Nothing changed.".into() } else { "Изменений нет.".into() };
    }
    out.join("\n")
}

fn find_virtio_win() -> Option<PathBuf> {
    ["/usr/share/virtio-win/virtio-win.iso"]
        .iter()
        .map(PathBuf::from)
        .chain(std::iter::once(vm::config::data_root().join("virtio-win.iso")))
        .find(|p| p.is_file())
}

/// User-typed path → PathBuf, with `~/` expanded.
fn expand(path: &str) -> PathBuf {
    let p = path.trim();
    match (p.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => PathBuf::from(p),
    }
}

// ---------------------------------------------------------------------------
// UI-thread state

struct Ctx {
    app: slint::Weak<AppWindow>,
    vms: Rc<VecModel<VmData>>,
    /// Parallel to `vms`: row i ↔ cfgs[i].
    cfgs: RefCell<Vec<VmConfig>>,
    mgr: Option<Manager>,
    mgr_err: String,
    host_cpus: u32,
    host_ram_mb: u32,
    /// VM ids with a lifecycle action in flight (start/pause/resume/shutdown).
    pending: RefCell<HashSet<String>>,
    /// Bumped whenever an action completes; stale poll results are dropped.
    epoch: Cell<u64>,
    polling: Cell<bool>,
    /// VMs that already got an ACPI powerdown request; the next "shut down" forces off.
    powerdown: RefCell<HashSet<String>>,
    hist: RefCell<HashMap<String, VecDeque<f32>>>,
    /// A telemetry sample is being collected on a worker thread.
    sampling: Cell<bool>,
    tele: RefCell<Telemetry>,
    metrics: Rc<VecModel<Metric>>,
    /// In-app screen: VM shown on page 4 and its VNC session.
    screen_id: RefCell<Option<String>>,
    screen: RefCell<Option<vnc::VncClient>>,
    /// Bumped on every connect / close; late frames and results of older sessions are dropped.
    screen_gen: Cell<u64>,
    // wizard
    wiz_gen: Cell<u64>,
    auto_name: RefCell<String>,
    picking: Cell<bool>,
    iso_timer: Timer,
    /// Stage 5 detail-page sections (snapshots, shared folders, USB, PCI).
    dev: RefCell<devices_ui::DevState>,
}

thread_local! {
    static CTX: RefCell<Option<Rc<Ctx>>> = const { RefCell::new(None) };
}

fn with_ctx(f: impl FnOnce(&Rc<Ctx>)) {
    let c = CTX.with(|c| c.borrow().clone());
    if let Some(c) = c {
        f(&c);
    }
}

/// Run `work` off the UI thread, then `done` back on it with the UI state.
fn bg<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static, done: impl FnOnce(&Rc<Ctx>, T) + Send + 'static) {
    std::thread::spawn(move || {
        let r = work();
        let _ = slint::invoke_from_event_loop(move || with_ctx(|c| done(c, r)));
    });
}

impl Ctx {
    fn app(&self) -> Option<AppWindow> {
        self.app.upgrade()
    }

    fn en(&self) -> bool {
        self.app().is_some_and(|a| a.global::<Tr>().get_lang() == 1)
    }

    fn tr(&self, ru: &str, en: &str) -> String {
        if self.en() { en.into() } else { ru.into() }
    }

    /// Error / warning toast.
    fn toast(&self, msg: impl AsRef<str>) {
        if let Some(a) = self.app() {
            a.set_toast_info(false);
            a.set_toast(msg.as_ref().into());
        }
    }

    /// Informational toast (neutral styling).
    fn note(&self, msg: impl AsRef<str>) {
        if let Some(a) = self.app() {
            a.set_toast_info(true);
            a.set_toast(msg.as_ref().into());
        }
    }

    /// Start notes (fallbacks QEMU had to use) in the UI language.
    fn notes(&self, notes: &[Reason]) -> String {
        let en = self.en();
        notes.iter().map(|n| n.text(en)).collect::<Vec<_>>().join("\n")
    }

    /// Manager or a toast explaining why there is none.
    fn manager(&self) -> Option<Manager> {
        if self.mgr.is_none() {
            self.toast(&self.mgr_err);
        }
        self.mgr.clone()
    }

    fn index_of(&self, id: &str) -> Option<usize> {
        self.cfgs.borrow().iter().position(|c| c.id == id)
    }

    fn set_state(&self, id: &str, st: i32) {
        let Some(i) = self.index_of(id) else { return };
        let Some(mut row) = self.vms.row_data(i) else { return };
        if row.state == st {
            return;
        }
        row.state = st;
        if st == 0 {
            // The "ACPI request sent, press again to force" hint is moot once the VM is off.
            if self.powerdown.borrow().contains(id) {
                if let Some(a) = self.app().filter(|a| [acpi_msg(false), acpi_msg(true)].contains(&a.get_toast().as_str())) {
                    a.set_toast("".into());
                }
            }
            // The screen page shows "disconnected: connection reset" once QEMU exits; say why instead.
            if self.screen_id.borrow().as_deref() == Some(id) {
                if let Some(a) = self.app() {
                    a.set_screen_connected(false);
                    a.set_screen_status(self.tr("ВМ выключена.", "The VM is powered off.").into());
                }
            }
            row.cpu_load = 0.0;
            row.line = "".into();
            row.area = "".into();
            self.hist.borrow_mut().remove(id);
            // Detail-page charts start over on the next run instead of continuing this one.
            if self.tele.borrow().metrics_for == id {
                *self.tele.borrow_mut() = Telemetry::default();
            }
            self.powerdown.borrow_mut().remove(id);
        }
        self.vms.set_row_data(i, row);
        refresh_settings(self);
    }

    fn finish(&self, id: &str) {
        self.pending.borrow_mut().remove(id);
        self.epoch.set(self.epoch.get() + 1);
    }

    fn uefi_ok(&self) -> bool {
        self.mgr.as_ref().is_none_or(|m| m.caps.ovmf.is_some() || m.caps.ovmf_sb.is_some())
    }

    /// Clamp a recommendation so the host keeps a core and ~2 GB of RAM.
    fn fit_cpus(&self, cpus: u32) -> f32 {
        cpus.min(self.host_cpus.saturating_sub(1).max(1)).max(1) as f32
    }
    fn fit_ram(&self, ram: u32) -> f32 {
        let cap = self.host_ram_mb.saturating_sub(2048).max(1024);
        (ram.min(cap) / 256 * 256).max(512) as f32
    }
}

// ---------------------------------------------------------------------------
// VM lifecycle

fn toggle_run(ctx: &Rc<Ctx>, i: usize) {
    let Some(row) = ctx.vms.row_data(i) else { return };
    let Some(cfg) = ctx.cfgs.borrow().get(i).cloned() else { return };
    let Some(m) = ctx.manager() else { return };
    if !ctx.pending.borrow_mut().insert(cfg.id.clone()) {
        return; // an action for this VM is already running
    }
    let id = cfg.id.clone();
    match row.state {
        // The PCI passthrough check first: its errors carry admin steps in both languages.
        0 => bg(move || m.start_check(&cfg).and_then(|_| m.start(&cfg).map_err(|e| vec![Reason::other(e)])), move |c, r| {
            c.finish(&id);
            match r {
                Ok(notes) => {
                    c.set_state(&id, 1);
                    if !notes.is_empty() {
                        c.note(c.notes(&notes));
                    }
                    screen_after_start(c, &id);
                }
                Err(e) => {
                    let en = c.en();
                    c.toast(e.iter().map(|r| r.text(en)).collect::<Vec<_>>().join("\n\n"));
                }
            }
        }),
        1 => bg({ let id = id.clone(); move || m.pause(&id) }, move |c, r| {
            c.finish(&id);
            match r {
                Ok(()) => c.set_state(&id, 2),
                Err(e) => c.toast(e),
            }
        }),
        _ => bg({ let id = id.clone(); move || m.resume(&id) }, move |c, r| {
            c.finish(&id);
            match r {
                Ok(()) => c.set_state(&id, 1),
                Err(e) => c.toast(e),
            }
        }),
    }
}

fn acpi_msg(en: bool) -> &'static str {
    if en {
        "An ACPI shutdown request was sent to the guest. If it does not respond, press “Shut down” again to force it off."
    } else {
        "Гостевой ОС отправлен сигнал выключения (ACPI). Если она не реагирует, нажмите «Выключить» ещё раз — ВМ будет выключена принудительно."
    }
}

enum Down {
    /// ACPI request sent; the guest decides when to power off.
    Acpi,
    /// Killed; `Some(reason)` if ACPI failed first.
    Forced(Option<String>),
}

fn shutdown(ctx: &Rc<Ctx>, i: usize) {
    let Some(row) = ctx.vms.row_data(i) else { return };
    if row.state == 0 {
        return;
    }
    let Some(id) = ctx.cfgs.borrow().get(i).map(|c| c.id.clone()) else { return };
    let Some(m) = ctx.manager() else { return };
    if !ctx.pending.borrow_mut().insert(id.clone()) {
        return;
    }
    // Second press after an ignored ACPI request → hard power-off.
    let force = ctx.powerdown.borrow().contains(&id);
    let paused = row.state == 2;
    let wid = id.clone();
    bg(
        move || {
            if force {
                let _ = m.force_off(&wid);
                return Down::Forced(None);
            }
            if paused {
                let _ = m.resume(&wid); // a paused guest cannot react to ACPI
            }
            match m.shutdown(&wid) {
                Ok(()) => Down::Acpi,
                Err(e) => {
                    let _ = m.force_off(&wid);
                    Down::Forced(Some(e))
                }
            }
        },
        move |c, r| {
            c.finish(&id);
            match r {
                Down::Acpi => {
                    c.powerdown.borrow_mut().insert(id.clone());
                    if paused {
                        c.set_state(&id, 1);
                    }
                    c.note(acpi_msg(c.en()));
                }
                Down::Forced(reason) => {
                    c.set_state(&id, 0);
                    if let Some(e) = reason {
                        c.toast(format!("{e}\n{}", c.tr("ВМ выключена принудительно.", "The VM was forced off.")));
                    }
                }
            }
        },
    );
}

/// Ask the manager for the real state of every VM we think is on.
fn poll(ctx: &Rc<Ctx>) {
    if ctx.polling.get() {
        return;
    }
    let Some(m) = ctx.mgr.clone() else { return };
    let ids: Vec<String> = {
        let cfgs = ctx.cfgs.borrow();
        let pending = ctx.pending.borrow();
        cfgs.iter()
            .enumerate()
            .filter(|(i, c)| ctx.vms.row_data(*i).is_some_and(|r| r.state != 0) && !pending.contains(&c.id))
            .map(|(_, c)| c.id.clone())
            .collect()
    };
    if ids.is_empty() {
        return;
    }
    ctx.polling.set(true);
    let epoch = ctx.epoch.get();
    bg(
        move || ids.into_iter().map(|id| { let s = m.state(&id); (id, s) }).collect::<Vec<_>>(),
        move |c, res| {
            c.polling.set(false);
            if c.epoch.get() != epoch {
                return; // an action finished meanwhile; its result is fresher
            }
            for (id, s) in res {
                if !c.pending.borrow().contains(&id) {
                    c.set_state(&id, state_code(s));
                }
            }
        },
    );
}

/// Push the selected VM's saved settings, locks and limits to the detail page.
fn refresh_settings(ctx: &Ctx) {
    let Some(a) = ctx.app() else { return };
    let sel = a.get_selected();
    if sel < 0 {
        return;
    }
    let Some(cfg) = ctx.cfgs.borrow().get(sel as usize).cloned() else { return };
    let state = ctx.vms.row_data(sel as usize).map_or(RunState::Off, |r| run_state(r.state));
    let en = ctx.en();
    a.set_settings(to_settings(&cfg));
    a.set_limits(ui_limits(&cfg, HostRes { cpus: ctx.host_cpus, ram_mb: ctx.host_ram_mb }, ctx.mgr.as_ref().map(|m| &*m.caps), en));
    // Runtime facts belong to one running VM; drop them when it stops or another VM is shown.
    if state == RunState::Off || ctx.tele.borrow().runtime_for != cfg.id {
        a.set_runtime(VmRuntime::default());
        ctx.tele.borrow_mut().runtime_for.clear();
    }
    if let Some(m) = &ctx.mgr {
        a.set_locks(ui_locks(&cfg, state, &m.caps, en));
    } else {
        // Without QEMU nothing can be applied anyway; say why on every control.
        let r: SharedString = ctx.mgr_err.as_str().into();
        a.set_locks(VmLocks {
            cpus: r.clone(), ram: r.clone(), balloon: r.clone(), balloon_target: r.clone(), disk: r.clone(),
            gpu: r.clone(), vram: r.clone(), display: r.clone(), uefi: r.clone(), secure_boot: r.clone(),
            tpm: r.clone(), cpu_cap: r.clone(), pin: r.clone(), net: r.clone(), hugepages: r.clone(), disk_iothreads: r, ..Default::default()
        });
    }
    // Snapshots / shared folders / USB / PCI of the VM on the detail page.
    with_ctx(devices_ui::refresh);
}

/// "Apply" on the detail page: validate + apply on a worker thread, then adopt the saved config.
fn apply_settings(ctx: &Rc<Ctx>, i: usize, draft: VmSettings) {
    let Some(a) = ctx.app() else { return };
    if a.get_apply_busy() {
        return;
    }
    let Some(old) = ctx.cfgs.borrow().get(i).cloned() else { return };
    let Some(m) = ctx.manager() else { return };
    if !ctx.pending.borrow_mut().insert(old.id.clone()) {
        ctx.toast(ctx.tr("ВМ сейчас запускается или останавливается — повторите позже.", "The VM is starting or stopping — try again shortly."));
        return;
    }
    let new = from_settings(&old, &draft);
    let id = old.id.clone();
    a.set_apply_busy(true);
    bg(move || m.apply(&old, &new), move |c, r| {
        c.finish(&id);
        if let Some(a) = c.app() {
            a.set_apply_busy(false);
        }
        let en = c.en();
        match r {
            Ok(rep) => {
                if let Some(i) = c.index_of(&id) {
                    if let Some(row) = c.vms.row_data(i) {
                        let fresh = vm_row(&rep.config, row.state);
                        c.vms.set_row_data(i, VmData { cpu_load: row.cpu_load, line: row.line, area: row.area, ..fresh });
                    }
                    c.cfgs.borrow_mut()[i] = rep.config.clone();
                }
                refresh_settings(c);
                if rep.failed.is_empty() {
                    c.note(apply_summary(&rep, en));
                } else {
                    c.toast(apply_summary(&rep, en));
                }
            }
            // The saved settings stay as they were, so the draft keeps the user's edits.
            Err(e) => c.toast(e.text(en)),
        }
    });
}

/// "Optimize disk" on the detail page: rewrite a CoW image on btrfs as NOCOW (VM off).
fn optimize_disk(ctx: &Rc<Ctx>, i: usize) {
    let Some(a) = ctx.app() else { return };
    if a.get_apply_busy() {
        return;
    }
    let Some(cfg) = ctx.cfgs.borrow().get(i).cloned() else { return };
    let Some(m) = ctx.manager() else { return };
    if !ctx.pending.borrow_mut().insert(cfg.id.clone()) {
        ctx.toast(ctx.tr("ВМ сейчас запускается или останавливается — повторите позже.", "The VM is starting or stopping — try again shortly."));
        return;
    }
    let id = cfg.id.clone();
    a.set_apply_busy(true);
    ctx.note(ctx.tr("Оптимизация диска: копирование образа…", "Optimizing the disk: copying the image…"));
    bg(move || m.optimize_disk(&cfg), move |c, r| {
        c.finish(&id);
        if let Some(a) = c.app() {
            a.set_apply_busy(false);
        }
        refresh_settings(c);
        match r {
            Ok(()) => c.note(c.tr("Диск оптимизирован: образ больше не использует копирование при записи btrfs.", "Disk optimized: the image no longer uses btrfs copy-on-write.")),
            Err(e) => c.toast(format!("{}: {e}", c.tr("Не удалось оптимизировать диск", "Could not optimize the disk"))),
        }
    });
}

// ---------------------------------------------------------------------------
// Wizard

fn open_wizard(ctx: &Rc<Ctx>) {
    let Some(a) = ctx.app() else { return };
    if a.get_wizard_open() {
        return;
    }
    ctx.wiz_gen.set(ctx.wiz_gen.get() + 1); // drop in-flight detections
    ctx.iso_timer.stop();
    ctx.auto_name.borrow_mut().clear();
    a.set_wiz_step(0);
    a.set_wiz_iso("".into());
    a.set_wiz_os("".into());
    a.set_wiz_family(3);
    a.set_wiz_name("".into());
    a.set_wiz_rec_cpus(2);
    a.set_wiz_rec_ram(4096);
    a.set_wiz_cpus(ctx.fit_cpus(2));
    a.set_wiz_ram(ctx.fit_ram(4096));
    a.set_wiz_disk(32.0);
    a.set_wiz_uefi(ctx.uefi_ok());
    a.set_wiz_sb(false);
    a.set_wiz_tpm(false);
    a.set_wiz_virtio(false);
    a.set_wiz_busy(false);
    a.set_wiz_error(if ctx.mgr.is_none() { ctx.mgr_err.as_str().into() } else { "".into() });
    a.set_wizard_open(true);
}

fn pick_iso(ctx: &Rc<Ctx>) {
    let Some(a) = ctx.app() else { return };
    if ctx.picking.get() {
        return;
    }
    ctx.picking.set(true);
    let title = ctx.tr("Выберите ISO-образ", "Choose an ISO image");
    let cur = expand(&a.get_wiz_iso());
    let dir = cur
        .parent()
        .filter(|d| d.is_dir())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Downloads")).filter(|d| d.is_dir()));
    bg(
        move || {
            // Blocking dialog (xdg portal) on a worker thread — the UI stays responsive.
            let mut d = rfd::FileDialog::new().set_title(title).add_filter("ISO", &["iso", "ISO"]);
            if let Some(dir) = dir {
                d = d.set_directory(dir);
            }
            d.pick_file()
        },
        |c, file| {
            c.picking.set(false);
            let (Some(p), Some(a)) = (file, c.app()) else { return };
            let s = p.display().to_string();
            a.set_wiz_iso(s.as_str().into());
            detect_iso(c, s);
        },
    );
}

fn iso_typed(ctx: &Rc<Ctx>, text: SharedString) {
    let Some(a) = ctx.app() else { return };
    a.set_wiz_iso(text);
    ctx.wiz_gen.set(ctx.wiz_gen.get() + 1);
    ctx.iso_timer.start(TimerMode::SingleShot, Duration::from_millis(350), || {
        with_ctx(|c| {
            if let Some(a) = c.app() {
                detect_iso(c, a.get_wiz_iso().into());
            }
        })
    });
}

fn detect_iso(ctx: &Rc<Ctx>, path: String) {
    let Some(a) = ctx.app() else { return };
    let gen = ctx.wiz_gen.get() + 1;
    ctx.wiz_gen.set(gen);
    a.set_wiz_error("".into());
    if path.trim().is_empty() {
        a.set_wiz_os("".into());
        return;
    }
    let p = expand(&path);
    bg(
        move || {
            if !p.is_file() {
                return Err(std::io::Error::from(std::io::ErrorKind::NotFound));
            }
            iso_detect::detect(&p)
        },
        move |c, r| {
            if c.wiz_gen.get() == gen {
                apply_iso(c, r);
            }
        },
    );
}

fn apply_iso(ctx: &Rc<Ctx>, r: std::io::Result<IsoInfo>) {
    use std::io::ErrorKind;
    let Some(a) = ctx.app() else { return };
    let info = match r {
        Ok(i) => i,
        Err(e) if matches!(e.kind(), ErrorKind::InvalidData | ErrorKind::UnexpectedEof) => IsoInfo {
            family: OsFamily::Other,
            name: String::new(),
            version: None,
            arch: Arch::Unknown,
            volume_label: String::new(),
        },
        Err(e) => {
            a.set_wiz_os("".into());
            a.set_wiz_family(3);
            a.set_wiz_error(if e.kind() == ErrorKind::NotFound {
                ctx.tr("Файл не найден.", "File not found.")
            } else {
                format!("{}: {e}", ctx.tr("Не удалось прочитать образ", "Could not read the image"))
            }.into());
            return;
        }
    };
    let mut label = info.name.clone();
    if label.is_empty() || label == "Unknown" {
        label = ctx.tr("Неизвестная ОС", "Unknown OS");
    }
    if let Some(v) = info.version.as_deref() {
        if !label.contains(v) {
            label = format!("{label} {v}");
        }
    }
    let family = match info.family {
        OsFamily::Windows => 0,
        OsFamily::Linux => 1,
        OsFamily::Bsd => 2,
        OsFamily::Other => 3,
    };
    let rec = info.recommended();
    let caps = ctx.mgr.as_ref().map(|m| m.caps.clone());
    let uefi = rec.uefi && ctx.uefi_ok();
    a.set_wiz_os(label.as_str().into());
    a.set_wiz_family(family);
    a.set_wiz_rec_cpus(rec.cpus as i32);
    a.set_wiz_rec_ram(rec.ram_mb as i32);
    a.set_wiz_cpus(ctx.fit_cpus(rec.cpus));
    a.set_wiz_ram(ctx.fit_ram(rec.ram_mb));
    a.set_wiz_disk(rec.disk_gb as f32);
    a.set_wiz_uefi(uefi);
    a.set_wiz_sb(uefi && rec.secure_boot && caps.as_ref().is_none_or(|c| c.ovmf_sb.is_some()));
    a.set_wiz_tpm(uefi && rec.tpm && caps.as_ref().is_none_or(|c| c.swtpm.is_some()));
    a.set_wiz_virtio(rec.virtio_win && find_virtio_win().is_some());
    // Suggest a name unless the user typed their own.
    let cur = a.get_wiz_name();
    let mut auto = ctx.auto_name.borrow_mut();
    if cur.is_empty() || cur.as_str() == auto.as_str() {
        a.set_wiz_name(label.as_str().into());
        *auto = label;
    }
}

fn wiz_create(ctx: &Rc<Ctx>, start: bool) {
    let Some(a) = ctx.app() else { return };
    if a.get_wiz_busy() {
        return;
    }
    let Some(m) = ctx.mgr.clone() else {
        a.set_wiz_error(ctx.mgr_err.as_str().into());
        return;
    };
    let name = a.get_wiz_name().trim().to_string();
    if name.is_empty() {
        a.set_wiz_error(ctx.tr("Укажите имя виртуальной машины.", "Enter a name for the virtual machine.").into());
        a.set_wiz_step(1);
        return;
    }
    let iso = expand(&a.get_wiz_iso());
    if !iso.is_file() {
        a.set_wiz_error(ctx.tr("ISO-файл не найден.", "ISO file not found.").into());
        a.set_wiz_step(0);
        return;
    }
    let family = a.get_wiz_family();
    let os = a.get_wiz_os();
    let os_label = if os.is_empty() { ctx.tr("Неизвестная ОС", "Unknown OS") } else { os.into() };
    let (cpus, ram_mb, disk_gb) = (a.get_wiz_cpus().round().max(1.0) as u32, a.get_wiz_ram().round().max(512.0) as u32, a.get_wiz_disk().round().max(1.0) as u32);
    let (uefi, sb, tpm, virtio) = (a.get_wiz_uefi(), a.get_wiz_sb(), a.get_wiz_tpm(), a.get_wiz_virtio());
    a.set_wiz_error("".into());
    a.set_wiz_busy(true);
    bg(
        move || {
            let mut cfg = VmConfig::new(&name);
            cfg.os_label = os_label;
            cfg.guest = match family {
                0 => GuestKind::Windows,
                1 => GuestKind::Linux,
                _ => GuestKind::Other,
            };
            cfg.cpus = cpus;
            cfg.ram_mb = ram_mb;
            cfg.disk_gb = disk_gb;
            cfg.iso = Some(iso);
            cfg.uefi = uefi;
            cfg.secure_boot = uefi && sb;
            cfg.tpm = uefi && tpm;
            cfg.virtio_win_iso = if virtio && family == 0 { find_virtio_win() } else { None };
            // The default "Virtual 3D" is unavailable for many setups (in-app screen, Windows,
            // no virgl); don't create a VM whose saved GPU mode is locked and warns on every start.
            if cfg.gpu == GpuMode::Virtio3d && settings::locks(&cfg, RunState::Off, &m.caps).gpu_virtio3d.is_some() {
                cfg.gpu = GpuMode::None;
            }
            m.create(&cfg)?;
            let started = start.then(|| m.start(&cfg));
            Ok::<_, String>((cfg, started))
        },
        |c, r| {
            let Some(a) = c.app() else { return };
            a.set_wiz_busy(false);
            match r {
                Err(e) => a.set_wiz_error(e.into()),
                Ok((cfg, started)) => {
                    let id = cfg.id.clone();
                    a.set_wizard_open(false);
                    let state = if matches!(started, Some(Ok(_))) { 1 } else { 0 };
                    c.vms.push(vm_row(&cfg, state));
                    c.cfgs.borrow_mut().push(cfg);
                    refresh_settings(c);
                    if matches!(started, Some(Ok(_))) {
                        screen_after_start(c, &id);
                    }
                    match started {
                        Some(Ok(notes)) if !notes.is_empty() => c.note(c.notes(&notes)),
                        Some(Err(e)) => c.toast(format!("{}\n{e}", c.tr("ВМ создана, но не запустилась.", "The VM was created but failed to start."))),
                        _ => {}
                    }
                }
            }
        },
    );
}

// ---------------------------------------------------------------------------
// In-app VM screen (page 4): QEMU VNC on a unix socket → VncClient → Slint image

/// A VM just started: show its screen if it is drawn in-app — either the screen page is
/// already waiting for it, or the user is on the machines list / its detail page.
fn screen_after_start(ctx: &Rc<Ctx>, id: &str) {
    let (Some(a), Some(m)) = (ctx.app(), ctx.mgr.as_ref()) else { return };
    let Some(i) = ctx.index_of(id) else { return };
    let Some(sock) = m.vnc_socket(id) else { return };
    let page = a.get_page();
    let waiting = page == 4 && ctx.screen_id.borrow().as_deref() == Some(id);
    let here = page == 0 || (page == 3 && a.get_selected() == i as i32);
    if waiting {
        connect_screen(ctx, id, sock);
    } else if here && !a.get_wizard_open() {
        a.set_selected(i as i32);
        a.set_page(4);
        *ctx.screen_id.borrow_mut() = Some(id.to_string());
        connect_screen(ctx, id, sock);
    }
}

fn open_screen(ctx: &Rc<Ctx>, i: usize) {
    let Some(a) = ctx.app() else { return };
    close_screen(ctx);
    let Some(cfg) = ctx.cfgs.borrow().get(i).cloned() else { return };
    let state = ctx.vms.row_data(i).map_or(0, |r| r.state);
    let Some(m) = ctx.manager() else {
        a.set_page(3);
        return;
    };
    let window_msg = || {
        ctx.tr(
            "Экран этой ВМ показывается в отдельном окне QEMU (режим «Отдельное окно» в настройках ВМ).",
            "This VM's screen is shown in a separate QEMU window (“Separate window” display mode).",
        )
    };
    if state == 0 {
        if cfg.display == DisplayMode::Window || !m.caps.vnc {
            a.set_page(3);
            ctx.note(window_msg());
            return;
        }
        // Stay on the screen page; its "Start" button (or the card) starts the VM and the
        // screen connects once QEMU is up.
        *ctx.screen_id.borrow_mut() = Some(cfg.id.clone());
        a.set_screen_status(ctx.tr("ВМ выключена.", "The VM is powered off.").into());
        return;
    }
    match m.vnc_socket(&cfg.id) {
        Some(sock) => {
            *ctx.screen_id.borrow_mut() = Some(cfg.id.clone());
            connect_screen(ctx, &cfg.id, sock);
        }
        None => {
            a.set_page(3);
            let mut msg = window_msg();
            if cfg.display == DisplayMode::InApp {
                msg.push_str(&ctx.tr(
                    " ВМ запущена до смены режима — перезапустите её, чтобы видеть экран здесь.",
                    " The VM was started before the mode changed — restart it to see the screen here.",
                ));
            }
            ctx.note(msg);
        }
    }
}

fn connect_screen(ctx: &Rc<Ctx>, id: &str, sock: PathBuf) {
    let Some(a) = ctx.app() else { return };
    *ctx.screen.borrow_mut() = None;
    let gen = ctx.screen_gen.get() + 1;
    ctx.screen_gen.set(gen);
    a.set_screen_connected(false);
    a.set_screen_cursor_w(0);
    a.set_screen_cursor_h(0);
    a.set_screen_status(ctx.tr("Подключение к экрану…", "Connecting to the screen…").into());
    let current = move |c: &Ctx| c.screen_gen.get() == gen;
    let fail = ctx.tr("Не удалось подключиться к экрану ВМ", "Could not connect to the VM screen");
    let id = id.to_string();
    let cid = id.clone();
    bg(
        move || {
            vnc::VncClient::connect(
                &sock,
                Duration::from_secs(15),
                move |f: vnc::Frame| {
                    let _ = slint::invoke_from_event_loop(move || {
                        with_ctx(|c| {
                            let Some(a) = c.app().filter(|_| current(c)) else { return };
                            a.set_screen_fb_width(f.width as i32);
                            a.set_screen_fb_height(f.height as i32);
                            a.set_screen_frame(slint::Image::from_rgba8(f.pixels));
                        })
                    });
                },
                move |reason: String| {
                    let _ = slint::invoke_from_event_loop(move || {
                        with_ctx(|c| {
                            let Some(a) = c.app().filter(|_| current(c)) else { return };
                            *c.screen.borrow_mut() = None;
                            a.set_screen_connected(false);
                            a.set_screen_cursor_w(0);
                            let off = c.index_of(&cid).and_then(|i| c.vms.row_data(i)).is_none_or(|r| r.state == 0);
                            let mut msg = c.tr("Экран отключён", "Screen disconnected");
                            if off {
                                msg = c.tr("ВМ выключена.", "The VM is powered off.");
                            } else if !c.en() && reason != "closed" {
                                msg = format!("{msg}: {reason}");
                            }
                            a.set_screen_status(msg.into());
                        })
                    });
                },
            )
        },
        move |c, r| {
            if !current(c) {
                return; // closed or reconnected meanwhile; dropping the client closes it
            }
            let Some(a) = c.app() else { return };
            match r {
                Ok(client) => {
                    client.set_on_cursor(move |cur: vnc::Cursor| {
                        let _ = slint::invoke_from_event_loop(move || {
                            with_ctx(|c| {
                                let Some(a) = c.app().filter(|_| current(c)) else { return };
                                if cur.width > 0 && cur.height > 0 {
                                    a.set_screen_cursor(slint::Image::from_rgba8(cur.pixels));
                                }
                                a.set_screen_cursor_hot_x(cur.hot_x as i32);
                                a.set_screen_cursor_hot_y(cur.hot_y as i32);
                                a.set_screen_cursor_w(cur.width as i32);
                                a.set_screen_cursor_h(cur.height as i32);
                            })
                        });
                    });
                    let (w, h) = client.size();
                    a.set_screen_fb_width(w as i32);
                    a.set_screen_fb_height(h as i32);
                    a.set_screen_status("".into());
                    a.set_screen_connected(true);
                    *c.screen.borrow_mut() = Some(client);
                }
                Err(e) => {
                    let off = c.index_of(&id).and_then(|i| c.vms.row_data(i)).is_none_or(|r| r.state == 0);
                    a.set_screen_status(if off { c.tr("ВМ выключена.", "The VM is powered off.") } else { format!("{fail}: {e}") }.into());
                }
            }
        },
    );
}

/// Leave the screen page: drop the VNC session (never blocks) and the fullscreen mode.
fn close_screen(ctx: &Ctx) {
    ctx.screen_gen.set(ctx.screen_gen.get() + 1);
    *ctx.screen.borrow_mut() = None;
    *ctx.screen_id.borrow_mut() = None;
    let Some(a) = ctx.app() else { return };
    // the VmScreen is destroyed without a final grab-changed(false)
    kbgrab::set(a.window(), false);
    a.set_screen_connected(false);
    a.set_screen_status("".into());
    a.set_screen_frame(slint::Image::default());
    a.set_screen_fb_width(0);
    a.set_screen_fb_height(0);
    a.set_screen_cursor_w(0);
    if a.get_screen_fullscreen() {
        a.set_screen_fullscreen(false);
        a.window().set_fullscreen(false);
    }
}

fn with_screen(f: impl FnOnce(&vnc::VncClient)) {
    with_ctx(|c| {
        if let Some(s) = c.screen.borrow().as_ref() {
            f(s);
        }
    })
}

// ---------------------------------------------------------------------------
// Telemetry: QEMU process load (/proc) for every running VM, disk I/O (QMP) for the
// VM on the detail page. Sampled on a worker thread; the UI thread only draws.

#[derive(Default)]
struct Telemetry {
    /// cpu %, ram %, disk MB/s, network Mbit/s
    metrics: [VecDeque<f32>; 4],
    metrics_for: String,
    /// Previous cumulative disk counters of `metrics_for`.
    disk_prev: Option<(Instant, DiskStats)>,
    /// Previous cumulative network counters of `metrics_for` (bridge/tap only).
    net_prev: Option<(Instant, NetStats)>,
    /// VM whose `VmRuntime` is currently shown.
    runtime_for: String,
}

/// Detail-page extras for the VM on the detail page.
struct DetailSample {
    id: String,
    disk: Option<(Instant, DiskStats)>,
    net: Option<Backend>,
    net_stats: Option<(Instant, NetStats)>,
    place: Option<PlacementInfo>,
}

struct Sample {
    procs: Vec<(String, ProcStats)>,
    detail: Option<DetailSample>,
}

/// Running VM on the detail page (id, RAM MB), if any.
fn detail_vm(ctx: &Ctx) -> Option<(String, i32)> {
    let a = ctx.app()?;
    let sel = a.get_selected();
    let row = (sel >= 0).then(|| ctx.vms.row_data(sel as usize)).flatten()?;
    (a.get_page() == 3 && row.state == 1).then(|| (row.id.to_string(), row.ram_mb))
}

fn sample(ctx: &Rc<Ctx>) {
    if ctx.sampling.get() {
        return;
    }
    let Some(m) = ctx.mgr.clone() else { return };
    let ids: Vec<String> = (0..ctx.vms.row_count())
        .filter_map(|i| ctx.vms.row_data(i))
        .filter(|r| r.state == 1)
        .map(|r| r.id.to_string())
        .collect();
    if ids.is_empty() {
        return;
    }
    let detail = detail_vm(ctx).map(|d| d.0);
    ctx.sampling.set(true);
    bg(
        move || Sample {
            procs: ids.iter().filter_map(|id| m.process_stats(id).map(|p| (id.clone(), p))).collect(),
            detail: detail.map(|id| DetailSample {
                disk: m.disk_stats(&id).ok().map(|d| (Instant::now(), d)),
                net: m.net_backend(&id),
                net_stats: m.net_stats(&id).map(|n| (Instant::now(), n)),
                place: m.placement_info(&id),
                id,
            }),
        },
        move |c, s| {
            c.sampling.set(false);
            show_sample(c, &mut c.tele.borrow_mut(), &c.metrics, s);
        },
    );
}

fn show_sample(ctx: &Ctx, t: &mut Telemetry, metrics: &VecModel<Metric>, s: Sample) {
    // cards: CPU sparkline per running VM
    {
        let mut hist = ctx.hist.borrow_mut();
        for (id, p) in &s.procs {
            let Some(i) = ctx.index_of(id) else { continue };
            let Some(mut v) = ctx.vms.row_data(i) else { continue };
            if v.state != 1 {
                continue;
            }
            let h = hist.entry(id.clone()).or_default();
            push(h, p.cpu_percent);
            let (l, a) = paths(h);
            v.cpu_load = p.cpu_percent;
            v.line = l;
            v.area = a;
            ctx.vms.set_row_data(i, v);
        }
    }
    // detail page metrics
    let Some((id, ram_mb)) = detail_vm(ctx) else { return };
    let en = ctx.en();
    if id != t.metrics_for {
        *t = Telemetry { metrics_for: id.clone(), ..Default::default() };
        for k in 0..4 {
            metrics.set_row_data(k, Metric { value: "…".into(), ..Default::default() });
        }
    }
    let put_hint = |k: usize, title: &str, value: String, hist: Option<VecDeque<f32>>, hint: String| {
        let (line, area) = hist.as_ref().map(paths).unwrap_or_default();
        metrics.set_row_data(k, Metric { title: title.into(), value: value.into(), line, area, hint: hint.into() });
    };
    let put = |k: usize, title: &str, value: String, hist: Option<VecDeque<f32>>| put_hint(k, title, value, hist, String::new());
    if let Some((_, p)) = s.procs.iter().find(|(i, _)| *i == id) {
        push(&mut t.metrics[0], p.cpu_percent);
        push(&mut t.metrics[1], p.rss_mb as f32 / ram_mb.max(1) as f32 * 100.0);
        put(0, "CPU", format!("{:.0}%", p.cpu_percent), Some(t.metrics[0].clone()));
        let gb = |mb: f32| mb / 1024.0;
        put(
            1,
            if en { "RAM" } else { "ОЗУ" },
            format!("{:.1} / {:.1} {}", gb(p.rss_mb as f32), gb(ram_mb as f32), if en { "GB" } else { "ГБ" }),
            Some(t.metrics[1].clone()),
        );
    }
    let Some(ds) = s.detail.filter(|d| d.id == id) else { return };
    let disk_title = if en { "Disk" } else { "Диск" };
    if let Some((now, d)) = ds.disk {
        if let Some((then, prev)) = t.disk_prev {
            let dt = now.duration_since(then).as_secs_f32().max(0.001);
            let bytes = (d.read_bytes + d.write_bytes).saturating_sub(prev.read_bytes + prev.write_bytes);
            let mbs = bytes as f32 / dt / (1024.0 * 1024.0);
            push(&mut t.metrics[2], mbs);
            let unit = if en { "MB/s" } else { "МБ/с" };
            put(2, disk_title, format!("{mbs:.1} {unit}"), Some(normalized(&t.metrics[2], 10.0)));
        } else {
            put(2, disk_title, "…".into(), None);
        }
        t.disk_prev = Some((now, d));
    }
    // Network: host-side tap counters exist only for the bridge backend.
    let net_title = if en { "Network" } else { "Сеть" };
    match (ds.net, ds.net_stats) {
        (Some(Backend::Bridge), Some((now, n))) => {
            if let Some((then, prev)) = t.net_prev {
                let dt = now.duration_since(then).as_secs_f32().max(0.001);
                let bytes = (n.rx_bytes + n.tx_bytes).saturating_sub(prev.rx_bytes + prev.tx_bytes);
                let mbit = bytes as f32 * 8.0 / dt / 1e6;
                push(&mut t.metrics[3], mbit);
                let unit = if en { "Mbit/s" } else { "Мбит/с" };
                put(3, net_title, format!("{mbit:.1} {unit}"), Some(normalized(&t.metrics[3], 10.0)));
            } else {
                put(3, net_title, "…".into(), None);
            }
            t.net_prev = Some((now, n));
        }
        (b, _) => {
            let hint = match b {
                Some(Backend::Passt) | Some(Backend::User) => {
                    if en { "passt / NAT expose no traffic counters (bridge mode has them)" } else { "passt / NAT не отдают счётчики трафика (они есть в режиме «Мост»)" }
                }
                Some(Backend::None) => if en { "The VM has no network" } else { "У ВМ нет сети" },
                _ => if en { "No counters from the tap device" } else { "Нет счётчиков от tap-устройства" },
            };
            put_hint(3, net_title, "—".into(), None, hint.into());
        }
    }
    // Live placement / backend line for the settings sections.
    let cfg = ctx.index_of(&id).and_then(|i| ctx.cfgs.borrow().get(i).cloned());
    if let (Some(a), Some(cfg), Some(m)) = (ctx.app(), cfg, ctx.mgr.as_ref()) {
        a.set_runtime(VmRuntime {
            net: ds.net.map(|b| net_text(b, &cfg, &m.caps, en)).unwrap_or_default().into(),
            cpu: ds.place.as_ref().map(|p| placement_text(p, en)).unwrap_or_default().into(),
        });
        t.runtime_for = id;
    }
}

fn smoke() {
    let mut caps = vm::caps::Caps::probe().expect("caps");
    caps.display = "none";
    let m = Manager::new(caps);
    let mut c = VmConfig::new("smoke-test");
    c.disk_gb = 1;
    c.tpm = true;
    c.secure_boot = true;
    m.create(&c).expect("create");
    let notes = m.start(&c).expect("start");
    println!("started, notes: {notes:?}, state={:?}", m.state(&c.id));
    // In-app screen: QEMU's VNC socket → first frame.
    match m.vnc_socket(&c.id) {
        Some(sock) => {
            let (tx, rx) = std::sync::mpsc::channel();
            let client = vnc::VncClient::connect(
                &sock,
                Duration::from_secs(10),
                move |f| {
                    let _ = tx.send((f.width, f.height));
                },
                |r| println!("vnc closed: {r}"),
            )
            .expect("vnc connect");
            let (w, h) = rx.recv_timeout(Duration::from_secs(10)).expect("no VNC frame");
            println!("vnc frame {w}x{h}");
            client.pointer(10, 10, 0);
            client.key_slint("a", true);
            client.key_slint("a", false);
        }
        None => println!("no in-app screen (QEMU without VNC)"),
    }
    let _ = m.process_stats(&c.id);
    std::thread::sleep(Duration::from_millis(300));
    println!("stats: {:?} disk: {:?}", m.process_stats(&c.id), m.disk_stats(&c.id));
    println!("net: {:?} counters: {:?}", m.net_backend(&c.id), m.net_stats(&c.id));
    if let Some(p) = m.placement_info(&c.id) {
        println!("placement: {} ({})", placement_text(&p, true), p.topology);
    }
    m.pause(&c.id).unwrap();
    println!("paused: {:?}", m.state(&c.id));
    m.resume(&c.id).unwrap();
    println!("resumed: {:?}", m.state(&c.id));
    m.set_balloon(&c.id, 2048).unwrap();
    m.force_off(&c.id).unwrap();
    println!("off: {:?}", m.state(&c.id));
    m.delete(&c).unwrap();
    println!("SMOKE OK");
}

/// `--print-argv`: the QEMU argv the builder generates for a new 4 vCPU / 4 GiB Linux VM with
/// default settings on this host, one argument per line (first line: the QEMU binary), in the
/// format of tools/bench/bench.py `--argv-file`: `{DISK}`/`{ISO}` placeholders, EFI vars pointing
/// at the firmware template (the harness copies it). Nothing is written.
fn print_argv() {
    let caps = vm::caps::Caps::probe().expect("caps");
    let cfg = VmConfig { id: "argv".into(), name: "Linux".into(), cpus: 4, ram_mb: 4096, iso: Some("{ISO}".into()), ..Default::default() };
    let plan = vm::builder::build_with(&cfg, &caps, &vm::builder::Opts::from_caps(&caps));
    let disk = vm::builder::esc(cfg.disk().display());
    let vars = vm::builder::esc(cfg.efi_vars().display());
    let tmpl = caps.firmware(cfg.secure_boot).map(|f| vm::builder::esc(f.vars.display()));
    println!("{}", caps.qemu.display());
    for a in &plan.args {
        let mut a = a.replace(&disk, "{DISK}");
        if let Some(t) = &tmpl {
            a = a.replace(&vars, t);
        }
        println!("{a}");
    }
}

fn main() -> Result<(), slint::PlatformError> {
    if std::env::args().any(|a| a == "--smoke") {
        smoke();
        return Ok(());
    }
    if std::env::args().any(|a| a == "--print-argv") {
        print_argv();
        return Ok(());
    }
    // App preferences + renderer choice (GPU with software fallback), before any window exists.
    let mut app_prefs = prefs::load();
    let backend = ui_backend::select(&mut app_prefs);
    let app = AppWindow::new()?;
    backend.watch(app.window());
    let prefs_ui = ui_backend::bind(&app, app_prefs, &backend);
    let cadence = prefs_ui.intervals();
    let info = host::probe();

    let h = app.global::<Host>();
    h.set_ram_mb(info.ram_mb as i32);
    h.set_cpus(info.cpus as i32);
    h.set_accel(info.accel.into());
    h.set_accel_ok(info.accel_ok);
    h.set_reason(info.reason.as_deref().unwrap_or("").into());
    h.set_summary(
        format!("Хост: {} CPU · {:.0} ГБ ОЗУ · {}", info.cpus, info.ram_mb as f32 / 1024.0, info.accel).into(),
    );

    let (mgr, mgr_err) = match vm::caps::Caps::probe() {
        Ok(caps) => (Some(Manager::new(caps)), String::new()),
        Err(e) => (None, e),
    };
    if !mgr_err.is_empty() {
        app.set_toast(mgr_err.as_str().into());
    }

    let cfgs = vm::config::load_all();
    let vms = Rc::new(VecModel::from(cfgs.iter().map(|c| vm_row(c, 0)).collect::<Vec<_>>()));
    let metrics = Rc::new(VecModel::from(vec![Metric::default(); 4]));
    app.set_vms(ModelRc::from(vms.clone()));
    app.set_metrics(ModelRc::from(metrics.clone()));

    let ctx = Rc::new(Ctx {
        app: app.as_weak(),
        vms,
        cfgs: RefCell::new(cfgs),
        mgr,
        mgr_err,
        host_cpus: info.cpus as u32,
        host_ram_mb: info.ram_mb as u32,
        pending: Default::default(),
        epoch: Cell::new(0),
        polling: Cell::new(false),
        powerdown: Default::default(),
        hist: Default::default(),
        sampling: Cell::new(false),
        tele: Default::default(),
        metrics,
        screen_id: Default::default(),
        screen: Default::default(),
        screen_gen: Cell::new(0),
        wiz_gen: Cell::new(0),
        auto_name: Default::default(),
        picking: Cell::new(false),
        iso_timer: Timer::default(),
        dev: Default::default(),
    });
    CTX.with(|c| *c.borrow_mut() = Some(ctx.clone()));
    catalog_ui::install(&app);

    app.on_toggle_run(|i| with_ctx(|c| toggle_run(c, i as usize)));
    app.on_shutdown(|i| with_ctx(|c| shutdown(c, i as usize)));
    app.on_new_vm(|| with_ctx(open_wizard));
    app.on_wiz_pick_iso(|| with_ctx(pick_iso));
    app.on_wiz_iso_typed(|t| with_ctx(|c| iso_typed(c, t)));
    app.on_wiz_create(|start| with_ctx(|c| wiz_create(c, start)));
    app.on_open_screen(|i| with_ctx(|c| open_screen(c, i as usize)));
    app.on_close_screen(|_| with_ctx(|c| close_screen(c)));
    app.on_screen_key(|t, down| with_screen(|s| {
        s.key_slint(&t, down);
    }));
    {
        let weak = app.as_weak();
        app.on_screen_grab(move |on| {
            if let Some(a) = weak.upgrade() {
                kbgrab::set(a.window(), on);
            }
        });
    }
    app.on_screen_pointer(|x, y, b| with_screen(|s| s.pointer(x.clamp(0, 65535) as u16, y.clamp(0, 65535) as u16, b as u8)));
    app.on_screen_ctrl_alt_del(|| with_screen(|s| s.send_ctrl_alt_del()));
    {
        let weak = app.as_weak();
        app.on_screen_toggle_fullscreen(move || {
            let Some(a) = weak.upgrade() else { return };
            let on = !a.get_screen_fullscreen();
            a.window().set_fullscreen(on);
            a.set_screen_fullscreen(on);
        });
    }
    app.on_refresh_settings(|| with_ctx(|c| refresh_settings(c)));
    app.on_net_bridge_check(|br, en, auto| {
        let mut out = SharedString::default();
        with_ctx(|c| {
            if let Some(m) = &c.mgr {
                out = bridge_problem(&m.caps, &br, en, auto).into();
            }
        });
        out
    });
    app.on_apply_settings(|i, d| with_ctx(|c| apply_settings(c, i as usize, d)));
    app.on_optimize_disk(|i| with_ctx(|c| optimize_disk(c, i as usize)));
    // USB hotplug: every 2 s while the detail page is shown (4 s in low-power mode).
    let usb_every = |low: bool| Duration::from_secs(if low { 4 } else { 2 });
    let usb_timer = devices_ui::install(&app, usb_every(app.global::<Theme>().get_low_power()));

    // Real run state: QMP roundtrips happen on a worker thread.
    let poll_timer = Rc::new(Timer::default());
    poll_timer.start(TimerMode::Repeated, cadence.poll, || with_ctx(poll));

    refresh_settings(&ctx);

    // Telemetry (1 Hz, 1/3 Hz in low-power mode; sampled off the UI thread).
    let tele_timer = Rc::new(Timer::default());
    tele_timer.start(TimerMode::Repeated, cadence.telemetry, move || {
        with_ctx(sample);
    });
    {
        let (poll_timer, tele_timer) = (Rc::downgrade(&poll_timer), Rc::downgrade(&tele_timer));
        prefs_ui.on_intervals(move |iv| {
            poll_timer.upgrade().inspect(|t| t.set_interval(iv.poll));
            tele_timer.upgrade().inspect(|t| t.set_interval(iv.telemetry));
        });
        let usb_timer = Rc::downgrade(&usb_timer);
        let weak = app.as_weak();
        prefs_ui.on_intervals(move |_| {
            if let (Some(t), Some(a)) = (usb_timer.upgrade(), weak.upgrade()) {
                t.set_interval(usb_every(a.global::<Theme>().get_low_power()));
            }
        });
    }

    #[cfg(feature = "e2e")]
    e2e::install(&app);
    let r = app.run();
    with_ctx(|c| close_screen(c));
    poll_timer.stop();
    tele_timer.stop();
    usb_timer.stop();
    if let Some(m) = &ctx.mgr {
        m.shutdown_all();
    }
    CTX.with(|c| c.borrow_mut().take());
    ui_backend::fallback_after_run(&backend, &r);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_roundtrip_keeps_unedited_balloon_target() {
        let old = VmConfig { id: "x".into(), name: "X".into(), ram_mb: 4096, ..Default::default() };
        let mut d = to_settings(&old);
        assert_eq!(d.balloon_target_mb, 4096);
        // growing RAM must not turn the old RAM size into a balloon target
        d.ram_mb = 8192;
        let new = from_settings(&old, &d);
        assert_eq!((new.ram_mb, new.balloon_target_mb), (8192, None));
        // an edited target below RAM is kept; at RAM size it means "none"
        let mut d = to_settings(&old);
        d.balloon_target_mb = 2048;
        assert_eq!(from_settings(&old, &d).balloon_target_mb, Some(2048));
        d.balloon_target_mb = 4096;
        let with = VmConfig { balloon_target_mb: Some(2048), ..old.clone() };
        assert_eq!(from_settings(&with, &d).balloon_target_mb, None);
        // unchanged draft → identical config
        let same = from_settings(&old, &to_settings(&old));
        assert_eq!(toml::to_string(&same).unwrap(), toml::to_string(&old).unwrap());
    }

    #[test]
    fn apply_summary_languages() {
        let r = ApplyReport {
            live: vec![Reason::new("x", "имя", "name")],
            next_boot: vec![],
            notes: vec![],
            failed: vec![],
            config: VmConfig::default(),
        };
        assert_eq!(apply_summary(&r, true), "Applied: name");
        assert_eq!(apply_summary(&r, false), "Применено: имя");
    }
}
