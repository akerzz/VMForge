//! Resource settings rules: slider limits, which controls are locked (and why), validation.
//! Pure functions — no I/O except `HostRes::probe()` — so every rule is unit-tested.

use super::caps::Caps;
use super::config::{DisplayMode, GpuMode, GuestKind, NetMode, VmConfig};
use super::manager::RunState;
use super::{share, vfio};

/// A human-readable message in both UI languages, plus a stable machine code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason {
    pub code: &'static str,
    pub ru: String,
    pub en: String,
}

impl Reason {
    pub fn new(code: &'static str, ru: impl Into<String>, en: impl Into<String>) -> Self {
        Self { code, ru: ru.into(), en: en.into() }
    }
    /// Text for the UI language (`en == true` → English).
    pub fn text(&self, en: bool) -> &str {
        if en {
            &self.en
        } else {
            &self.ru
        }
    }
    /// Wrap an untranslated (Russian) error, e.g. from qemu-img or QMP.
    pub fn other(msg: impl Into<String>) -> Self {
        let m = msg.into();
        Self { code: "error", en: m.clone(), ru: m }
    }
    pub fn disk_shrink() -> Self {
        Self::new(
            "disk_shrink",
            "Диск можно только увеличить: уменьшение образа уничтожит данные гостя.",
            "The disk can only grow: shrinking the image would destroy guest data.",
        )
    }
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.ru)
    }
}

impl From<String> for Reason {
    fn from(s: String) -> Self {
        Self::other(s)
    }
}

/// Host resources the limits are derived from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostRes {
    pub cpus: u32,
    pub ram_mb: u32,
}

impl HostRes {
    pub fn probe() -> Self {
        let h = crate::host::probe();
        Self { cpus: h.cpus as u32, ram_mb: h.ram_mb.min(u32::MAX as u64) as u32 }
    }
}

/// Slider range. Values in `[rec_lo, rec_hi]` are the green zone, `>= danger_from` the red one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub min: u32,
    pub max: u32,
    pub step: u32,
    pub rec_lo: u32,
    pub rec_hi: u32,
    pub danger_from: u32,
}

impl Range {
    pub fn contains(&self, v: u32) -> bool {
        (self.min..=self.max).contains(&v)
    }
    pub fn clamp(&self, v: u32) -> u32 {
        v.clamp(self.min, self.max)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub cpus: Range,
    pub ram_mb: Range,
    /// `min` is the current size (grow only) or the guest minimum, whichever is larger.
    pub disk_gb: Range,
    pub vram_mb: Range,
    /// Live balloon target (guest-visible RAM); `max` is `ram_mb` of the config.
    pub balloon_mb: Range,
    /// CPU cap in percent of the VM's vCPUs (100 = no cap), live.
    pub cpu_cap: Range,
}

/// Minimum / recommended resources of a guest OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestReq {
    pub min_cpus: u32,
    pub min_ram_mb: u32,
    pub min_disk_gb: u32,
    pub rec_cpus: u32,
    pub rec_ram_mb: u32,
    pub rec_disk_gb: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WinGen {
    Old,
    W10,
    W11,
}

/// Windows generation from the OS label ("Windows 11 Pro", "Windows Server 2019", ...).
/// Unknown labels: TPM enabled means 11-era media (see iso_detect::recommended).
fn win_gen(cfg: &VmConfig) -> WinGen {
    let low = cfg.os_label.to_lowercase();
    let words: Vec<&str> = low.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
    let has = |w: &str| words.contains(&w);
    if has("11") || has("2022") || has("2025") {
        WinGen::W11
    } else if has("10") || has("2016") || has("2019") {
        WinGen::W10
    } else if ["7", "8", "8.1", "vista", "xp", "2008", "2012"].iter().any(|w| has(w)) {
        WinGen::Old
    } else if cfg.tpm {
        WinGen::W11
    } else {
        WinGen::W10
    }
}

pub fn guest_req(cfg: &VmConfig) -> GuestReq {
    let r = |min_cpus, min_ram_mb, min_disk_gb, rec_cpus, rec_ram_mb, rec_disk_gb| GuestReq {
        min_cpus,
        min_ram_mb,
        min_disk_gb,
        rec_cpus,
        rec_ram_mb,
        rec_disk_gb,
    };
    match cfg.guest {
        // Windows 11: 2 cores, 4 GB, 64 GB are hard installer requirements.
        GuestKind::Windows => match win_gen(cfg) {
            WinGen::W11 => r(2, 4096, 64, 4, 8192, 80),
            WinGen::W10 => r(1, 2048, 32, 2, 4096, 64),
            WinGen::Old => r(1, 1024, 20, 2, 2048, 40),
        },
        GuestKind::Linux => r(1, 512, 8, 2, 4096, 32),
        GuestKind::Other => r(1, 256, 1, 1, 1024, 16),
    }
}

/// The builder falls back to emulated devices for Windows without the virtio-win ISO.
fn virtio_ok(cfg: &VmConfig) -> bool {
    cfg.guest != GuestKind::Windows || cfg.virtio_win_iso.is_some()
}

/// Whether QEMU gets a virtio-balloon device for this config (mirrors builder.rs: no balloon
/// with VFIO passthrough, guest RAM is pinned).
pub fn has_balloon_device(cfg: &VmConfig) -> bool {
    cfg.balloon && virtio_ok(cfg) && !vfio::active(cfg)
}

/// Why the "GPU passthrough" mode cannot be picked for this config: it needs a GPU in the PCI
/// passthrough list (host readiness is checked per device there, see `vfio::VfioHost::check`).
pub fn gpu_passthrough_lock(cfg: &VmConfig) -> Option<Reason> {
    (!cfg.pci_passthrough.iter().any(|p| p.is_gpu())).then(|| {
        Reason::new(
            "vfio_no_gpu",
            "Сначала добавьте видеокарту в разделе «Проброс PCI (VFIO)» (нужны IOMMU и драйвер vfio-pci на хосте).",
            "Add a GPU under \"PCI passthrough (VFIO)\" first (needs IOMMU and the vfio-pci driver on the host).",
        )
    })
}

pub const MAX_DISK_GB: u32 = 2048;

/// CPU cap slider: 10..=100 % in steps of 5 (100 = no cap).
pub const CPU_CAP: Range = Range { min: 10, max: 100, step: 5, rec_lo: 50, rec_hi: 100, danger_from: 101 };

/// Linux interface names: 1..=15 bytes, no '/', whitespace or ',' (QEMU option syntax).
pub fn bridge_name_ok(br: &str) -> bool {
    (1..=15).contains(&br.len()) && br.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub fn limits(cfg: &VmConfig, host: HostRes) -> Limits {
    let g = guest_req(cfg);
    let hcpus = host.cpus.max(1);
    let hram = (host.ram_mb / 256 * 256).max(512);

    let cpu_min = g.min_cpus.min(hcpus);
    let cpu_lo = g.rec_cpus.clamp(cpu_min, hcpus);
    let cpus = Range {
        min: cpu_min,
        max: hcpus,
        step: 1,
        rec_lo: cpu_lo,
        rec_hi: (hcpus / 2).clamp(cpu_lo, hcpus),
        danger_from: hcpus, // all host cores: the host UI starves
    };

    let ram_min = g.min_ram_mb.min(hram);
    let ram_lo = g.rec_ram_mb.clamp(ram_min, hram);
    let ram_mb = Range {
        min: ram_min,
        max: hram,
        step: 256,
        rec_lo: ram_lo,
        rec_hi: (host.ram_mb / 2).min(16384).clamp(ram_lo, hram),
        danger_from: hram.saturating_sub(2048).max(ram_min), // host keeps < 2 GB
    };

    let disk_min = g.min_disk_gb.max(cfg.disk_gb).min(MAX_DISK_GB);
    let disk_gb = Range {
        min: disk_min,
        max: MAX_DISK_GB,
        step: 8,
        rec_lo: g.rec_disk_gb.max(disk_min),
        rec_hi: 256.max(g.rec_disk_gb).max(disk_min),
        danger_from: MAX_DISK_GB + 1,
    };

    // Windows without virtio-win gets std VGA (vgamem <= 256), else virtio-gpu (hostmem >= 64).
    let vram_mb = if virtio_ok(cfg) {
        Range { min: 64, max: 512, step: 16, rec_lo: 64, rec_hi: 256, danger_from: 513 }
    } else {
        Range { min: 16, max: 256, step: 16, rec_lo: 32, rec_hi: 256, danger_from: 257 }
    };

    let ram = cfg.ram_mb.max(64);
    let b_min = g.min_ram_mb.max(512).min(ram);
    let balloon_mb = Range { min: b_min, max: ram, step: 256, rec_lo: b_min, rec_hi: ram, danger_from: ram + 1 };

    Limits { cpus, ram_mb, disk_gb, vram_mb, balloon_mb, cpu_cap: CPU_CAP }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Saver,
    Balanced,
    Maximum,
}

impl Profile {
    /// Index of the UI's performance-profile segmented control (3 = custom → None).
    pub fn from_index(i: i32) -> Option<Self> {
        match i {
            0 => Some(Self::Saver),
            1 => Some(Self::Balanced),
            2 => Some(Self::Maximum),
            _ => None,
        }
    }
}

/// (cpus, ram_mb) for a performance profile, always inside `limits()`.
pub fn preset(p: Profile, cfg: &VmConfig, host: HostRes) -> (u32, u32) {
    let l = limits(cfg, host);
    let g = guest_req(cfg);
    let (c, r) = match p {
        Profile::Saver => (2.max(g.min_cpus), 2048.max(g.min_ram_mb)),
        Profile::Balanced => (g.rec_cpus.max(l.cpus.rec_hi.min(4)), g.rec_ram_mb.max(4096)),
        Profile::Maximum => (host.cpus.saturating_sub(1), (host.ram_mb / 2).max(g.rec_ram_mb)),
    };
    (l.cpus.clamp(c), l.ram_mb.clamp(r / 256 * 256))
}

/// `None` = editable, `Some(reason)` = disabled; show the reason next to the control.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Locks {
    pub cpus: Option<Reason>,
    /// RAM size (the maximum; the balloon target is separate).
    pub ram: Option<Reason>,
    /// "Dynamic memory" toggle (adds/removes the balloon device).
    pub balloon: Option<Reason>,
    /// Balloon target slider (live).
    pub balloon_target: Option<Reason>,
    /// Disk size slider (grow only; see `Reason::disk_shrink` and `Limits::disk_gb.min`).
    pub disk: Option<Reason>,
    /// Whole GPU mode selector.
    pub gpu: Option<Reason>,
    /// Individual GPU mode options (shown even when the selector itself is editable).
    pub gpu_none: Option<Reason>,
    pub gpu_virtio3d: Option<Reason>,
    pub gpu_passthrough: Option<Reason>,
    pub vram: Option<Reason>,
    /// Whole display selector (in-app screen vs separate QEMU window).
    pub display: Option<Reason>,
    /// Individual display options.
    pub display_in_app: Option<Reason>,
    pub display_window: Option<Reason>,
    pub uefi: Option<Reason>,
    pub secure_boot: Option<Reason>,
    pub tpm: Option<Reason>,
    /// CPU cap slider (live; locked only when cgroups/systemd cannot enforce it).
    pub cpu_cap: Option<Reason>,
    /// vCPU pinning toggle (live).
    pub pin: Option<Reason>,
    /// Network mode selector + bridge name (cold: QEMU's -netdev).
    pub net: Option<Reason>,
    /// Individual network modes (`NetMode::Auto` is always available).
    pub net_user: Option<Reason>,
    pub net_passt: Option<Reason>,
    pub net_bridge: Option<Reason>,
    /// Hugepage-backed RAM toggle (cold).
    pub hugepages: Option<Reason>,
    /// "Multiple disk I/O threads" toggle (cold: QEMU's -object iothread / -device).
    pub disk_iothreads: Option<Reason>,
    /// PCI passthrough (VFIO) list: only while off (`vfio::edit_lock`).
    pub pci: Option<Reason>,
}

impl Locks {
    /// Lock for a display option (selector lock first).
    pub fn display_mode(&self, d: DisplayMode) -> Option<&Reason> {
        let opt = match d {
            DisplayMode::InApp => &self.display_in_app,
            DisplayMode::Window => &self.display_window,
        };
        self.display.as_ref().or(opt.as_ref())
    }
    /// Lock for a network mode option (selector lock first).
    pub fn net_mode(&self, m: NetMode) -> Option<&Reason> {
        let opt = match m {
            NetMode::Auto => &None,
            NetMode::User => &self.net_user,
            NetMode::Passt => &self.net_passt,
            NetMode::Bridge => &self.net_bridge,
        };
        self.net.as_ref().or(opt.as_ref())
    }
    /// Lock for a GPU mode option (selector lock first).
    pub fn gpu_mode(&self, m: GpuMode) -> Option<&Reason> {
        let opt = match m {
            GpuMode::None => &self.gpu_none,
            GpuMode::Virtio3d => &self.gpu_virtio3d,
            GpuMode::Passthrough => &self.gpu_passthrough,
        };
        self.gpu.as_ref().or(opt.as_ref())
    }
}

fn power_off(code: &'static str, what_ru: &str, what_en: &str) -> Reason {
    Reason::new(code, format!("Выключите ВМ, чтобы изменить {what_ru}."), format!("Power off the VM to change {what_en}."))
}

pub fn locks(cfg: &VmConfig, state: RunState, caps: &Caps) -> Locks {
    let on = state != RunState::Off;
    let off_lock = |code, ru: &str, en: &str| on.then(|| power_off(code, ru, en));
    let mut l = Locks {
        cpus: off_lock("running", "число ядер", "the number of CPU cores"),
        ram: off_lock("running", "объём ОЗУ (на ходу работает balloon)", "the memory size (balloon works live)"),
        balloon: off_lock("running", "динамическое выделение памяти", "dynamic memory"),
        gpu: off_lock("running", "режим видео", "the graphics mode"),
        vram: off_lock("running", "видеопамять", "video memory"),
        display: off_lock("running", "вывод экрана", "the display mode"),
        uefi: off_lock("running", "прошивку", "the firmware"),
        secure_boot: off_lock("running", "Secure Boot", "Secure Boot"),
        tpm: off_lock("running", "TPM", "TPM"),
        net: off_lock("running", "сеть", "networking"),
        hugepages: off_lock("running", "hugepages", "hugepages"),
        disk_iothreads: off_lock("running", "потоки ввода-вывода диска", "the disk I/O threads"),
        ..Default::default()
    };

    if !virtio_ok(cfg) {
        let r = Reason::new(
            "no_virtio_win",
            "Нет virtio-win ISO: Windows не видит устройство balloon. Подключите virtio-win и установите драйверы.",
            "No virtio-win ISO: Windows has no balloon driver. Attach virtio-win and install the drivers.",
        );
        l.balloon.get_or_insert(r.clone());
        l.balloon_target = Some(r);
    } else if !cfg.balloon {
        l.balloon_target = Some(Reason::new(
            "balloon_off",
            "Включите динамическое выделение памяти (virtio-balloon).",
            "Enable dynamic memory (virtio-balloon) first.",
        ));
    }

    if cfg.disk_gb >= MAX_DISK_GB {
        l.disk = Some(Reason::new("disk_max", format!("Достигнут максимум {MAX_DISK_GB} ГБ."), format!("Maximum of {MAX_DISK_GB} GB reached.")));
    }

    // Stage 5: VFIO. The list is cold; passthrough pins guest RAM, so no balloon.
    l.pci = vfio::edit_lock(state);
    if let Some(r) = vfio::blocks(cfg).balloon {
        l.balloon.get_or_insert(r.clone());
        l.balloon_target.get_or_insert(r);
    }
    l.gpu_passthrough = gpu_passthrough_lock(cfg);
    l.gpu_virtio3d = if !caps.virgl {
        Some(Reason::new(
            "no_virgl",
            "Эта сборка QEMU не поддерживает virgl (нет virtio-vga-gl).",
            "This QEMU build has no virgl support (virtio-vga-gl missing).",
        ))
    } else if cfg.guest == GuestKind::Windows {
        Some(Reason::new(
            "virgl_windows",
            "Для Windows нет драйвера virgl — экран без 3D.",
            "Windows has no virgl driver — the screen has no 3D.",
        ))
    } else if cfg.display == DisplayMode::InApp && caps.vnc {
        Some(Reason::new(
            "virgl_inapp",
            "3D-ускорение работает только в отдельном окне QEMU: экран в VMForge идёт через VNC без OpenGL.",
            "3D acceleration only works in a separate QEMU window: the in-app screen uses VNC without OpenGL.",
        ))
    } else if !matches!(caps.display, "gtk" | "sdl") {
        Some(Reason::new(
            "virgl_display",
            "Для 3D нужен дисплей QEMU gtk или sdl, а он не найден.",
            "3D needs a QEMU gtk or sdl display, none was found.",
        ))
    } else {
        None
    };

    if !caps.vnc {
        l.display_in_app = Some(Reason::new(
            "no_vnc",
            "Эта сборка QEMU без VNC — экран ВМ можно показать только в отдельном окне.",
            "This QEMU build has no VNC — the VM screen can only be shown in a separate window.",
        ));
    }
    if !matches!(caps.display, "gtk" | "sdl" | "cocoa") {
        l.display_window = Some(Reason::new(
            "no_qemu_window",
            "В этой сборке QEMU нет оконного дисплея (gtk/sdl).",
            "This QEMU build has no window display (gtk/sdl).",
        ));
    }

    if !on {
        if caps.ovmf.is_none() && caps.ovmf_sb.is_none() {
            l.uefi = Some(Reason::new(
                "no_ovmf",
                "Прошивка UEFI (OVMF) не найдена. Fedora: sudo dnf install edk2-ovmf",
                "UEFI firmware (OVMF) not found. Fedora: sudo dnf install edk2-ovmf",
            ));
        }
        l.secure_boot = if !cfg.uefi {
            Some(Reason::new("needs_uefi", "Secure Boot работает только с UEFI.", "Secure Boot requires UEFI."))
        } else if caps.ovmf_sb.is_none() {
            Some(Reason::new(
                "no_ovmf_sb",
                "Не найдена прошивка OVMF с Secure Boot (secboot).",
                "No OVMF build with Secure Boot (secboot) found.",
            ))
        } else {
            None
        };
        if caps.swtpm.is_none() {
            l.tpm = Some(Reason::new(
                "no_swtpm",
                "Для TPM нужен swtpm. Fedora: sudo dnf install swtpm swtpm-tools",
                "TPM needs swtpm. Fedora: sudo dnf install swtpm swtpm-tools",
            ));
        }
    }

    // Live placement controls: only host support matters, never the run state.
    l.cpu_cap = super::placement::cap_support().err();
    l.pin = super::placement::pin_support().err();

    let n = &caps.net;
    if !n.user {
        l.net_user = Some(Reason::new("net_no_user", "QEMU собран без user-сети (slirp).", "QEMU was built without user networking (slirp)."));
    }
    if !n.passt_ok() {
        l.net_passt = Some(if !n.qemu_passt {
            Reason::new("net_no_qemu_passt", "Нужен QEMU 10.1+ с бэкендом passt.", "Needs QEMU 10.1+ with the passt backend.")
        } else {
            Reason::new("net_no_passt", "passt не установлен (Fedora: sudo dnf install passt).", "passt is not installed (Fedora: sudo dnf install passt).")
        });
    }
    // Bridge: only host facts that do not depend on the bridge name lock the option; a missing
    // or not-allowed bridge is a warning (bridges come and go, the start falls back with a note).
    if let Err(r) = n.bridge_status("").filter_code(&["net_no_helper", "net_no_tap", "net_helper_unprivileged"]) {
        l.net_bridge = Some(r);
    }

    // Hugepages need QEMU's memory-backend-memfd; turning them off is always possible while off.
    if !on && !caps.perf.memfd && !cfg.hugepages {
        l.hugepages = Some(Reason::new(
            "no_memfd",
            "QEMU без memory-backend-memfd — hugepages недоступны.",
            "QEMU lacks memory-backend-memfd — hugepages are unavailable.",
        ));
    }
    // Multiple iothreads need iothread-vq-mapping (QEMU ≥ 9.0); turning it off always works.
    if !on && !caps.perf.blk_vq_mapping && !cfg.disk_multi_iothread {
        l.disk_iothreads = Some(Reason::new(
            "no_vq_mapping",
            "Нужен QEMU 9.0+ (iothread-vq-mapping).",
            "Needs QEMU 9.0+ (iothread-vq-mapping).",
        ));
    }
    l
}

/// Refuse adding / removing shares the locks forbid (an edited entry counts as both).
pub fn check_share_locks(old: &[share::Share], new: &[share::Share], l: &share::Locks) -> Result<(), Reason> {
    let added = new.iter().any(|s| !old.contains(s));
    let removed = old.iter().any(|s| !new.contains(s));
    match (&l.add, &l.remove) {
        (Some(r), _) if added => Err(r.clone()),
        (_, Some(r)) if removed => Err(r.clone()),
        _ => Ok(()),
    }
}

trait FilterCode {
    /// Keep only errors with one of `codes`; others become `Ok`.
    fn filter_code(self, codes: &[&str]) -> Result<(), Reason>;
}

impl<T> FilterCode for Result<T, Reason> {
    fn filter_code(self, codes: &[&str]) -> Result<(), Reason> {
        match self {
            Err(r) if codes.contains(&r.code) => Err(r),
            _ => Ok(()),
        }
    }
}

/// Check that `new` may replace `old` in the given state. Only *changed* fields are checked
/// against locks and ranges, so a VM whose stored values are outside today's limits can still
/// be edited elsewhere.
pub fn validate(old: &VmConfig, new: &VmConfig, state: RunState, caps: &Caps, host: HostRes) -> Result<(), Reason> {
    validate_with(old, new, state, caps, host, None)
}

/// `validate` with the shared-folder locks of the VM (`Manager::share_locks`: the live hot-plug
/// state while running). `None`: while off the static host locks (`share::locks_off`) are used,
/// while running share changes are not lock-checked here (the manager passes the live locks).
pub fn validate_with(
    old: &VmConfig,
    new: &VmConfig,
    state: RunState,
    caps: &Caps,
    host: HostRes,
    share_locks: Option<&share::Locks>,
) -> Result<(), Reason> {
    if old.id != new.id {
        return Err(Reason::new("id", "Идентификатор ВМ менять нельзя.", "The VM id cannot change."));
    }
    if new.name.trim().is_empty() {
        return Err(Reason::new("name_empty", "Имя ВМ не может быть пустым.", "The VM name cannot be empty."));
    }
    let lk = locks(old, state, caps);
    // Option availability that depends on other edited fields (UEFI for Secure Boot, display
    // mode / guest for virgl) is judged on the new config.
    let lk_new = locks(new, state, caps);
    let check = |changed: bool, lock: &Option<Reason>| match (changed, lock) {
        (true, Some(r)) => Err(r.clone()),
        _ => Ok(()),
    };
    check(old.cpus != new.cpus, &lk.cpus)?;
    check(old.ram_mb != new.ram_mb, &lk.ram)?;
    // while off the toggle's prerequisites (virtio-win, no VFIO) are judged on the new config
    check(old.balloon != new.balloon, if state == RunState::Off { &lk_new.balloon } else { &lk.balloon })?;
    check(old.vram_mb != new.vram_mb, &lk.vram)?;
    if old.display != new.display {
        if let Some(r) = lk.display_mode(new.display) {
            return Err(r.clone());
        }
    }
    check(old.uefi != new.uefi, &lk.uefi)?;
    check(old.secure_boot != new.secure_boot && new.secure_boot, &lk_new.secure_boot)?;
    check(old.tpm != new.tpm && new.tpm, &lk.tpm)?;
    if old.gpu != new.gpu {
        if let Some(r) = lk_new.gpu_mode(new.gpu) {
            return Err(r.clone());
        }
    }
    // Turning SB/TPM *off* is allowed even when their prerequisites are missing — unless running.
    if state != RunState::Off {
        check(old.secure_boot != new.secure_boot, &lk.secure_boot)?;
        check(old.tpm != new.tpm, &lk.tpm)?;
        if old.guest != new.guest || old.iso != new.iso || old.virtio_win_iso != new.virtio_win_iso {
            return Err(power_off("running", "оборудование ВМ", "the VM hardware"));
        }
    }
    if new.secure_boot && !new.uefi {
        return Err(Reason::new("needs_uefi", "Secure Boot работает только с UEFI.", "Secure Boot requires UEFI."));
    }

    // Stage 4: placement (live), network and hugepages (cold).
    check(old.cpu_cap_percent != new.cpu_cap_percent, &lk.cpu_cap)?;
    check(old.pin_vcpus != new.pin_vcpus, &lk.pin)?;
    let bridge_changed = old.net_bridge.trim() != new.net_bridge.trim();
    check(old.net != new.net || bridge_changed, &lk.net)?;
    if old.net != new.net {
        if let Some(r) = lk.net_mode(new.net) {
            return Err(r.clone());
        }
    }
    if (bridge_changed || old.net != new.net) && new.net == NetMode::Bridge && !bridge_name_ok(new.net_bridge.trim()) {
        return Err(Reason::new(
            "net_bridge_name",
            "Имя моста: 1–15 символов (латиница, цифры, - _ .).",
            "Bridge name: 1–15 characters (letters, digits, - _ .).",
        ));
    }
    check(old.disk_multi_iothread != new.disk_multi_iothread, &lk.disk_iothreads)?;
    check(old.hugepages != new.hugepages && new.hugepages, &lk.hugepages)?;
    if state != RunState::Off {
        check(old.hugepages != new.hugepages, &lk.hugepages)?;
    }

    // Stage 5: PCI passthrough is cold (QEMU -device at start), addresses must parse.
    if old.pci_passthrough != new.pci_passthrough {
        check(true, &lk.pci)?;
        if let Some(p) = new.pci_passthrough.iter().find(|p| vfio::canon_addr(&p.addr).is_none()) {
            return Err(Reason::new(
                "vfio_bad_addr",
                format!("Неверный адрес PCI: «{}».", p.addr),
                format!("Invalid PCI address: \"{}\".", p.addr),
            ));
        }
    }
    // Shared folders: list rules (count, tags, paths), then add/remove locks.
    if old.shares != new.shares {
        share::validate_change(&old.shares, &new.shares, &super::config::data_root())?;
        let off_locks;
        let sl = match share_locks {
            Some(l) => Some(l),
            None if state == RunState::Off => {
                off_locks = share::locks_off(new, caps);
                Some(&off_locks)
            }
            None => None,
        };
        if let Some(sl) = sl {
            check_share_locks(&old.shares, &new.shares, sl)?;
        }
    }
    // USB attach-at-start list: editable in any state (applies at the next start).

    let lim = limits(new, host);
    let range_err = |what_ru: &str, what_en: &str, unit: &str, r: &Range| {
        Reason::new(
            "range",
            format!("{what_ru}: допустимо от {} до {} {unit}.", r.min, r.max),
            format!("{what_en}: allowed range is {}–{} {unit}.", r.min, r.max),
        )
    };
    if old.cpus != new.cpus && !lim.cpus.contains(new.cpus) {
        return Err(range_err("Ядра процессора", "CPU cores", "", &lim.cpus));
    }
    if old.ram_mb != new.ram_mb && !lim.ram_mb.contains(new.ram_mb) {
        return Err(range_err("Оперативная память", "Memory", "МБ", &lim.ram_mb));
    }
    if old.vram_mb != new.vram_mb && !lim.vram_mb.contains(new.vram_mb) {
        return Err(range_err("Видеопамять", "Video memory", "МБ", &lim.vram_mb));
    }
    if new.disk_gb < old.disk_gb {
        return Err(Reason::disk_shrink());
    }
    if new.disk_gb > old.disk_gb {
        if let Some(r) = &lk.disk {
            return Err(r.clone());
        }
        if new.disk_gb > MAX_DISK_GB {
            return Err(range_err("Размер диска", "Disk size", "ГБ", &lim.disk_gb));
        }
    }
    if old.cpu_cap_percent != new.cpu_cap_percent
        && (!lim.cpu_cap.contains(new.cpu_cap_percent) || new.cpu_cap_percent % lim.cpu_cap.step != 0)
    {
        return Err(Reason::new(
            "range",
            format!("Лимит CPU: от {} до {} % с шагом {}.", lim.cpu_cap.min, lim.cpu_cap.max, lim.cpu_cap.step),
            format!("CPU cap: {}–{} % in steps of {}.", lim.cpu_cap.min, lim.cpu_cap.max, lim.cpu_cap.step),
        ));
    }
    if old.balloon_target_mb != new.balloon_target_mb {
        if let Some(t) = new.balloon_target_mb {
            // a target at/above the RAM size just means "no ballooning" (normalize() drops it)
            if t < new.ram_mb {
                let target_lock = if state == RunState::Off {
                    // while off only the device presence matters (applied at the next start)
                    locks(new, state, caps).balloon_target
                } else {
                    lk.balloon_target.clone()
                };
                if let Some(r) = target_lock {
                    return Err(r);
                }
                if !lim.balloon_mb.contains(t) {
                    return Err(range_err("Память гостя (balloon)", "Guest memory (balloon)", "МБ", &lim.balloon_mb));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::caps::Firmware;

    fn fw(sb: bool) -> Firmware {
        Firmware {
            code: "/c".into(),
            code_format: "raw",
            vars: "/v".into(),
            vars_format: "raw",
            secure_boot: sb,
            requires_smm: sb,
        }
    }

    fn caps() -> Caps {
        Caps {
            qemu: "qemu".into(),
            qemu_img: "qemu-img".into(),
            accel: "kvm",
            cpu_model: "host",
            aio: "io_uring",
            ovmf: Some(fw(false)),
            ovmf_sb: Some(fw(true)),
            swtpm: Some("swtpm".into()),
            display: "gtk",
            vnc: true,
            virtio_vga: true,
            virgl: true,
            audio: "pipewire",
            balloon_fpr: true,
            net: Default::default(),
            perf: Default::default(),
        }
    }

    const HOST: HostRes = HostRes { cpus: 16, ram_mb: 32000 };

    fn cfg() -> VmConfig {
        VmConfig { id: "t".into(), name: "T".into(), ..Default::default() }
    }

    fn win11() -> VmConfig {
        VmConfig {
            guest: GuestKind::Windows,
            os_label: "Windows 11 Pro".into(),
            tpm: true,
            secure_boot: true,
            cpus: 4,
            ram_mb: 8192,
            disk_gb: 80,
            ..cfg()
        }
    }

    #[test]
    fn limits_follow_guest_and_host() {
        let l = limits(&win11(), HOST);
        assert_eq!((l.cpus.min, l.cpus.max, l.cpus.rec_lo, l.cpus.rec_hi), (2, 16, 4, 8));
        assert_eq!((l.ram_mb.min, l.ram_mb.max, l.ram_mb.rec_lo, l.ram_mb.rec_hi), (4096, 32000, 8192, 16000));
        assert_eq!(l.ram_mb.danger_from, 32000 - 2048);
        assert_eq!(l.disk_gb.min, 80); // current size: grow only
        assert_eq!((l.vram_mb.min, l.vram_mb.max), (16, 256)); // no virtio-win → std VGA
        assert_eq!((l.balloon_mb.min, l.balloon_mb.max), (4096, 8192));

        let mut c = cfg();
        c.disk_gb = 4;
        let l = limits(&c, HOST);
        assert_eq!((l.ram_mb.min, l.disk_gb.min, l.vram_mb.min), (512, 8, 64));

        // tiny host: minimum never exceeds maximum
        let l = limits(&win11(), HostRes { cpus: 1, ram_mb: 2000 });
        assert!(l.cpus.min <= l.cpus.max && l.ram_mb.min <= l.ram_mb.max);
        assert!(l.cpus.rec_lo <= l.cpus.rec_hi && l.ram_mb.rec_lo <= l.ram_mb.rec_hi);
    }

    #[test]
    fn windows_generation_from_label() {
        let mut c = win11();
        assert_eq!(guest_req(&c).min_disk_gb, 64);
        c.os_label = "Windows 10".into();
        assert_eq!(guest_req(&c).min_ram_mb, 2048);
        c.os_label = "Windows 7 SP1".into();
        assert_eq!(guest_req(&c).min_ram_mb, 1024);
        c.os_label = "Windows".into();
        c.tpm = false;
        assert_eq!(guest_req(&c).min_ram_mb, 2048);
        c.tpm = true;
        assert_eq!(guest_req(&c).min_ram_mb, 4096);
    }

    #[test]
    fn presets_stay_in_limits() {
        for p in [Profile::Saver, Profile::Balanced, Profile::Maximum] {
            for (c, h) in [(cfg(), HOST), (win11(), HOST), (win11(), HostRes { cpus: 2, ram_mb: 4000 })] {
                let (cpus, ram) = preset(p, &c, h);
                let l = limits(&c, h);
                assert!(l.cpus.contains(cpus) && l.ram_mb.contains(ram), "{p:?} {cpus} {ram}");
            }
        }
        assert_eq!(preset(Profile::Maximum, &cfg(), HOST), (15, 16000 / 256 * 256));
        assert_eq!(preset(Profile::Saver, &win11(), HOST), (2, 4096));
    }

    #[test]
    fn running_locks_cold_settings() {
        let c = caps();
        let l = locks(&cfg(), RunState::Off, &c);
        assert!(l.cpus.is_none() && l.ram.is_none() && l.vram.is_none() && l.tpm.is_none() && l.uefi.is_none());
        assert!(l.balloon_target.is_none() && l.disk.is_none());
        assert_eq!(l.secure_boot, None);
        for st in [RunState::Running, RunState::Paused] {
            let l = locks(&cfg(), st, &c);
            for r in [&l.cpus, &l.ram, &l.gpu, &l.vram, &l.display, &l.uefi, &l.secure_boot, &l.tpm, &l.balloon] {
                let r = r.as_ref().unwrap();
                assert_eq!(r.code, "running");
                assert!(r.ru.starts_with("Выключите ВМ") && r.en.starts_with("Power off"));
            }
            assert!(l.balloon_target.is_none() && l.disk.is_none());
            assert!(l.gpu_mode(GpuMode::None).is_some());
        }
        // CPU cap and pinning are live: never locked by the run state
        let off = locks(&cfg(), RunState::Off, &c);
        let l = locks(&cfg(), RunState::Running, &c);
        assert_eq!(l.cpu_cap, off.cpu_cap);
        assert_eq!(l.pin, off.pin);
        assert!(l.cpu_cap.as_ref().is_none_or(|r| r.code == "cap_unavailable"), "{:?}", l.cpu_cap);
        assert!(l.pin.as_ref().is_none_or(|r| r.code == "pin_unavailable"));
        // network and hugepages are cold
        assert_eq!(l.net.as_ref().unwrap().code, "running");
        assert_eq!(l.hugepages.as_ref().unwrap().code, "running");
        assert_eq!(l.disk_iothreads.as_ref().unwrap().code, "running");
        assert!(off.net.is_none());
        // multiple disk iothreads need iothread-vq-mapping; switching it off is always allowed
        assert_eq!(off.disk_iothreads.as_ref().unwrap().code, "no_vq_mapping");
        let on = VmConfig { disk_multi_iothread: true, ..cfg() };
        assert!(locks(&on, RunState::Off, &c).disk_iothreads.is_none());
        let mut c2 = caps();
        c2.perf.blk_vq_mapping = true;
        assert!(locks(&cfg(), RunState::Off, &c2).disk_iothreads.is_none());
        let mut n = cfg();
        n.disk_multi_iothread = true;
        assert_eq!(validate(&cfg(), &n, RunState::Running, &c2, HOST).unwrap_err().code, "running");
    }

    #[test]
    fn feature_locks() {
        let mut c = caps();
        let mut v = cfg();
        let l = locks(&v, RunState::Off, &c);
        assert_eq!(l.gpu_passthrough.as_ref().unwrap().code, "vfio_no_gpu");
        assert_eq!(l.gpu_virtio3d.as_ref().unwrap().code, "virgl_inapp");
        assert!(l.gpu_mode(GpuMode::None).is_none());
        v.display = DisplayMode::Window;
        assert!(locks(&v, RunState::Off, &c).gpu_virtio3d.is_none());
        c.virgl = false;
        assert_eq!(locks(&v, RunState::Off, &c).gpu_virtio3d.unwrap().code, "no_virgl");
        c.virgl = true;
        let mut inapp = cfg();
        c.vnc = false; // no VNC → QEMU window is used, so 3D is possible
        assert!(locks(&inapp, RunState::Off, &c).gpu_virtio3d.is_none());
        assert_eq!(locks(&inapp, RunState::Off, &c).display_in_app.unwrap().code, "no_vnc");
        inapp.display = DisplayMode::Window;
        let mut n = inapp.clone();
        n.display = DisplayMode::InApp;
        assert_eq!(validate(&inapp, &n, RunState::Off, &c, HOST).unwrap_err().code, "no_vnc");
        c.vnc = true;
        assert_eq!(validate(&inapp, &n, RunState::Off, &c, HOST), Ok(()));
        c.display = "none";
        assert_eq!(locks(&inapp, RunState::Off, &c).display_window.unwrap().code, "no_qemu_window");
        c.display = "gtk";
        assert_eq!(locks(&win11(), RunState::Off, &c).gpu_virtio3d.unwrap().code, "virgl_windows");

        // firmware prerequisites
        c.swtpm = None;
        c.ovmf_sb = None;
        let l = locks(&v, RunState::Off, &c);
        assert_eq!(l.tpm.unwrap().code, "no_swtpm");
        assert_eq!(l.secure_boot.unwrap().code, "no_ovmf_sb");
        v.uefi = false;
        assert_eq!(locks(&v, RunState::Off, &c).secure_boot.unwrap().code, "needs_uefi");
        c.ovmf = None;
        assert_eq!(locks(&v, RunState::Off, &c).uefi.unwrap().code, "no_ovmf");

        // balloon: Windows without virtio-win has no balloon device
        let w = win11();
        let l = locks(&w, RunState::Running, &caps());
        assert_eq!(l.balloon_target.unwrap().code, "no_virtio_win");
        let mut w2 = win11();
        w2.virtio_win_iso = Some("/virtio-win.iso".into());
        assert!(locks(&w2, RunState::Running, &caps()).balloon_target.is_none());
        w2.balloon = false;
        assert_eq!(locks(&w2, RunState::Running, &caps()).balloon_target.unwrap().code, "balloon_off");
        assert!(!has_balloon_device(&w) && has_balloon_device(&cfg()));
    }

    #[test]
    fn validate_rules() {
        let c = caps();
        let old = cfg();
        let ok = |new: &VmConfig, st| validate(&old, new, st, &c, HOST);
        let code = |r: Result<(), Reason>| r.unwrap_err().code;

        // off: cold settings change freely
        let mut n = old.clone();
        n.cpus = 8;
        n.ram_mb = 8192;
        n.disk_gb = 64;
        n.gpu = GpuMode::None;
        n.tpm = true;
        n.secure_boot = true;
        n.name = "Renamed".into();
        assert_eq!(ok(&n, RunState::Off), Ok(()));
        // ... but not while running
        assert_eq!(code(ok(&n, RunState::Running)), "running");

        // running: name, disk growth and balloon target are live
        let mut n = old.clone();
        n.name = "New name".into();
        n.os_label = "Fedora".into();
        n.disk_gb = 40;
        n.balloon_target_mb = Some(2048);
        assert_eq!(ok(&n, RunState::Running), Ok(()));
        assert_eq!(ok(&n, RunState::Paused), Ok(()));

        let mut n = old.clone();
        n.disk_gb = 16;
        assert_eq!(code(ok(&n, RunState::Off)), "disk_shrink");
        n.disk_gb = MAX_DISK_GB + 8;
        assert_eq!(code(ok(&n, RunState::Off)), "range");

        let mut n = old.clone();
        n.gpu = GpuMode::Passthrough;
        assert_eq!(code(ok(&n, RunState::Off)), "vfio_no_gpu");

        let mut n = old.clone();
        n.cpus = 64;
        assert_eq!(code(ok(&n, RunState::Off)), "range");
        n.cpus = old.cpus;
        n.ram_mb = 128;
        assert_eq!(code(ok(&n, RunState::Off)), "range");

        let mut n = old.clone();
        n.balloon_target_mb = Some(100);
        assert_eq!(code(ok(&n, RunState::Running)), "range");
        n.balloon_target_mb = Some(99999); // ≥ ram → no ballooning, fine
        assert_eq!(ok(&n, RunState::Running), Ok(()));

        let mut n = old.clone();
        n.uefi = false;
        n.secure_boot = true;
        assert_eq!(code(ok(&n, RunState::Off)), "needs_uefi");

        let mut n = old.clone();
        n.name = "  ".into();
        assert_eq!(code(ok(&n, RunState::Off)), "name_empty");
        let mut n = old.clone();
        n.id = "other".into();
        assert_eq!(code(ok(&n, RunState::Off)), "id");

        let mut n = old.clone();
        n.iso = None;
        n.virtio_win_iso = Some("/x.iso".into());
        assert_eq!(code(ok(&n, RunState::Running)), "running");

        // Windows without virtio-win: no balloon target, running or not
        let w = win11();
        let mut n = w.clone();
        n.balloon_target_mb = Some(6144);
        assert_eq!(validate(&w, &n, RunState::Running, &c, HOST).unwrap_err().code, "no_virtio_win");
        assert_eq!(validate(&w, &n, RunState::Off, &c, HOST).unwrap_err().code, "no_virtio_win");
        // Win 11 minimum RAM
        let mut n = w.clone();
        n.ram_mb = 2048;
        assert_eq!(validate(&w, &n, RunState::Off, &c, HOST).unwrap_err().code, "range");

        // turning TPM off works even without swtpm; turning it on does not
        let mut c2 = caps();
        c2.swtpm = None;
        let mut n = w.clone();
        n.tpm = false;
        assert_eq!(validate(&w, &n, RunState::Off, &c2, HOST), Ok(()));
        assert_eq!(validate(&n, &w, RunState::Off, &c2, HOST).unwrap_err().code, "no_swtpm");
    }

    #[test]
    fn stage4_rules() {
        let mut c = caps();
        let old = cfg();
        let code = |r: Result<(), Reason>| r.unwrap_err().code;
        let cap_ok = crate::vm::placement::cap_support().is_ok();
        let pin_ok = crate::vm::placement::pin_support().is_ok();

        // CPU cap: live, 10..=100 step 5
        let mut n = old.clone();
        n.cpu_cap_percent = 50;
        for st in [RunState::Off, RunState::Running, RunState::Paused] {
            let r = validate(&old, &n, st, &c, HOST);
            if cap_ok { assert_eq!(r, Ok(())) } else { assert_eq!(code(r), "cap_unavailable") }
        }
        if cap_ok {
            for bad in [5, 0, 101, 53] {
                n.cpu_cap_percent = bad;
                assert_eq!(code(validate(&old, &n, RunState::Running, &c, HOST)), "range", "{bad}");
            }
        }
        assert_eq!(limits(&old, HOST).cpu_cap, CPU_CAP);

        // pinning: live
        let mut n = old.clone();
        n.pin_vcpus = !old.pin_vcpus;
        let r = validate(&old, &n, RunState::Running, &c, HOST);
        if pin_ok { assert_eq!(r, Ok(())) } else { assert_eq!(code(r), "pin_unavailable") }

        // network: cold; per-mode availability; bridge name syntax
        let l = locks(&old, RunState::Off, &c);
        assert!(l.net_mode(NetMode::Auto).is_none() && l.net_mode(NetMode::User).is_none());
        assert_eq!(l.net_mode(NetMode::Passt).unwrap().code, "net_no_qemu_passt");
        assert_eq!(l.net_mode(NetMode::Bridge).unwrap().code, "net_no_helper");
        let mut n = old.clone();
        n.net = NetMode::User;
        assert_eq!(validate(&old, &n, RunState::Off, &c, HOST), Ok(()));
        assert_eq!(code(validate(&old, &n, RunState::Running, &c, HOST)), "running");
        n.net = NetMode::Passt;
        assert_eq!(code(validate(&old, &n, RunState::Off, &c, HOST)), "net_no_qemu_passt");
        c.net.qemu_passt = true;
        assert_eq!(code(validate(&old, &n, RunState::Off, &c, HOST)), "net_no_passt");
        c.net.passt = Some("/usr/bin/passt".into());
        assert_eq!(validate(&old, &n, RunState::Off, &c, HOST), Ok(()));
        n.net = NetMode::Bridge;
        c.net.bridge_helper = Some("/usr/libexec/qemu-bridge-helper".into());
        c.net.tap = true;
        assert_eq!(code(validate(&old, &n, RunState::Off, &c, HOST)), "net_helper_unprivileged");
        c.net.helper_privileged = true;
        // a bridge that does not exist right now is allowed (the start falls back with a note)
        assert_eq!(validate(&old, &n, RunState::Off, &c, HOST), Ok(()));
        for bad in ["", "br/0", "br 0", "a,b", "averyveryverylongname"] {
            n.net_bridge = bad.into();
            assert_eq!(code(validate(&old, &n, RunState::Off, &c, HOST)), "net_bridge_name", "{bad:?}");
        }
        n.net_bridge = "br-lan.10".into();
        assert_eq!(validate(&old, &n, RunState::Off, &c, HOST), Ok(()));
        // bridge name edits while running are cold too
        let mut n = old.clone();
        n.net_bridge = "br0".into();
        assert_eq!(code(validate(&old, &n, RunState::Running, &c, HOST)), "running");

        // hugepages: cold; need memfd to turn on; turning off always works while off
        let mut n = old.clone();
        n.hugepages = true;
        assert_eq!(code(validate(&old, &n, RunState::Off, &c, HOST)), "no_memfd");
        assert_eq!(validate(&n, &old, RunState::Off, &c, HOST), Ok(()));
        c.perf.memfd = true;
        assert_eq!(validate(&old, &n, RunState::Off, &c, HOST), Ok(()));
        assert_eq!(code(validate(&old, &n, RunState::Running, &c, HOST)), "running");
        assert_eq!(code(validate(&n, &old, RunState::Running, &c, HOST)), "running");
    }

    #[test]
    fn stage5_rules() {
        use crate::vm::share::Share;
        use crate::vm::usb::UsbPassthrough;
        use crate::vm::vfio::PciPassthrough;
        let c = caps();
        let old = cfg();
        let code = |r: Result<(), Reason>| r.unwrap_err().code;
        let gpu = PciPassthrough { addr: "0000:01:00.0".into(), vendor: 0x10de, device: 0x25ab, class: 0x030000, ..Default::default() };

        // PCI passthrough list: only while off, addresses must parse
        let mut n = old.clone();
        n.pci_passthrough = vec![gpu.clone()];
        assert_eq!(validate(&old, &n, RunState::Off, &c, HOST), Ok(()));
        for st in [RunState::Running, RunState::Paused] {
            assert_eq!(code(validate(&old, &n, st, &c, HOST)), "running");
            assert_eq!(locks(&old, st, &c).pci.unwrap().code, "running");
        }
        assert!(locks(&old, RunState::Off, &c).pci.is_none());
        let mut bad = n.clone();
        bad.pci_passthrough[0].addr = "0000:01:00.0,x-vga=on".into();
        assert_eq!(code(validate(&old, &bad, RunState::Off, &c, HOST)), "vfio_bad_addr");

        // passthrough → no balloon device; balloon toggle / target locked with the VFIO reason
        assert!(has_balloon_device(&old) && !has_balloon_device(&n));
        let l = locks(&n, RunState::Off, &c);
        assert_eq!(l.balloon.unwrap().code, "vfio_no_balloon");
        assert_eq!(l.balloon_target.unwrap().code, "vfio_no_balloon");
        assert_eq!(locks(&n, RunState::Running, &c).balloon.unwrap().code, "running");
        let mut nb = n.clone();
        nb.balloon_target_mb = Some(2048);
        assert_eq!(code(validate(&n, &nb, RunState::Running, &c, HOST)), "vfio_no_balloon");
        assert_eq!(code(validate(&n, &nb, RunState::Off, &c, HOST)), "vfio_no_balloon");
        // removing passthrough and toggling the balloon in one edit is fine while off
        let mut back = old.clone();
        back.balloon = false;
        assert_eq!(validate(&n, &back, RunState::Off, &c, HOST), Ok(()));

        // GPU passthrough mode needs a GPU in the list (judged on the edited config)
        assert!(locks(&n, RunState::Off, &c).gpu_passthrough.is_none());
        let mut ng = n.clone();
        ng.gpu = GpuMode::Passthrough;
        assert_eq!(validate(&old, &ng, RunState::Off, &c, HOST), Ok(()));
        let mut nic = ng.clone();
        nic.pci_passthrough[0].class = 0x020000;
        assert_eq!(code(validate(&old, &nic, RunState::Off, &c, HOST)), "vfio_no_gpu");

        // USB attach-at-start list: editable in any state
        let mut nu = old.clone();
        nu.usb = vec![UsbPassthrough { vendor: 0xffff, product: 0xfffe, port: None, name: "x".into() }];
        for st in [RunState::Off, RunState::Running, RunState::Paused] {
            assert_eq!(validate(&old, &nu, st, &c, HOST), Ok(()));
        }

        // shares: list rules and the add/remove locks
        let dir = std::env::temp_dir().join(format!("vmf-settings-share-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut ns = old.clone();
        ns.shares = vec![Share { host: dir.clone(), tag: "data".into(), readonly: false }];
        let lk = |add: Option<&str>, remove: Option<&str>| share::Locks {
            add: add.map(|c| Reason::new("share_needs_restart", c, c)),
            remove: remove.map(|c| Reason::new("share_9p_cold", c, c)),
        };
        let v = |o: &VmConfig, n: &VmConfig, l: share::Locks| validate_with(o, n, RunState::Running, &c, HOST, Some(&l));
        assert_eq!(v(&old, &ns, lk(None, None)), Ok(()));
        assert_eq!(code(v(&old, &ns, lk(Some("x"), None))), "share_needs_restart");
        assert_eq!(v(&ns, &old, lk(Some("x"), None)), Ok(())); // removing only
        assert_eq!(code(v(&ns, &old, lk(None, Some("y")))), "share_9p_cold");
        let mut ro = ns.clone();
        ro.shares[0].readonly = true; // an edited entry is remove + add
        assert_eq!(code(v(&ns, &ro, lk(None, Some("y")))), "share_9p_cold");
        let mut badtag = ns.clone();
        badtag.shares[0].tag = "bad tag".into();
        assert!(v(&old, &badtag, lk(None, None)).is_err());
        // running without live locks: list rules only (the manager passes the live locks)
        assert_eq!(validate(&old, &ns, RunState::Running, &c, HOST), Ok(()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reason_text() {
        let r = Reason::disk_shrink();
        assert!(r.text(false).starts_with("Диск") && r.text(true).starts_with("The disk"));
        assert_eq!(r.to_string(), r.ru);
        assert_eq!(Reason::from("x".to_string()).text(true), "x");
    }
}
