//! Stage 5: VM snapshots (internal qcow2 snapshots).
//!
//! - VM off: `qemu-img snapshot -l/-c/-a/-d` on every snapshot-capable image (system disk and
//!   qcow2 EFI vars). Such snapshots hold disks only.
//! - VM running or paused: QMP `snapshot-save` / `snapshot-load` / `snapshot-delete` jobs
//!   (polled until they conclude). Snapshots hold disks *and* RAM/device state (vmstate on the
//!   system disk), the TPM state travels inside the vmstate (tpm-emulator migrates it).
//!
//! The snapshot list comes from the images themselves (`qemu-img info --output=json` when off,
//! QMP `query-block` when running: same `snapshots` array, one parser). A small sidecar
//! (`<vm dir>/snapshots/meta.json`) adds what qcow2 cannot hold: the hardware fingerprint of RAM
//! snapshots (a RAM state only loads into identical hardware), whether a TPM state copy exists,
//! the last created/reverted snapshot and a RAM snapshot to resume at the next start.
//!
//! Blockers and their fixes:
//! - raw EFI vars (`pflash1 is writable but does not support snapshots`): converted to qcow2
//!   while the VM is off (`ensure_vars_qcow2`, called by `Manager::ensure_efi_vars` at every
//!   create/start and by an offline `create`). builder.rs picks the pflash format from the file.
//! - TPM: swtpm state lives outside qcow2. RAM snapshots carry it in the vmstate; additionally
//!   every snapshot keeps a copy of the swtpm state dir, restored on an offline revert.
//! - Non-migratable devices (VFIO, virtiofs, ...) block RAM snapshots: detected up front by QOM
//!   type and from QEMU's error, reported as bilingual `Reason`s; disk snapshots still work off.
//! - A RAM snapshot reverted while the VM is off is resumed at the next start (QEMU started with
//!   `-S`, then QMP `snapshot-load`, see `pending_loadvm` / `resume_pending`), after the disks
//!   were already reverted.

use super::builder;
use super::caps::Caps;
use super::config::VmConfig;
use super::qmp::Qmp;
use super::settings::Reason;
use super::vfio;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// QEMU drive id of the system disk (builder / perf::disk_args: `-drive if=none,id=d0`).
/// Its image holds the vmstate of RAM snapshots.
const SYSTEM_DRIVE: &str = "d0";
/// QEMU drive id of the EFI vars flash (`-drive if=pflash,unit=1`).
const VARS_DRIVE: &str = "pflash1";
pub const MAX_NAME: usize = 64;
/// Upper bound for one snapshot job (a RAM snapshot of a big guest on a slow disk).
const JOB_TIMEOUT: Duration = Duration::from_secs(3600);
const MB: u64 = 1024 * 1024;

/// QMP channel of the running/paused VM, `None` while it is off.
pub type Live<'a> = Option<&'a Mutex<Qmp>>;

/// One snapshot as the UI shows it.
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub name: String,
    /// Creation time, unix seconds (from qcow2).
    pub created: i64,
    /// Size of the saved RAM/device state in bytes, 0 for disk-only snapshots.
    pub vm_state_size: u64,
    /// Guest run time at the snapshot (seconds).
    pub vm_clock_sec: u64,
    /// RAM + device state included (taken while the VM ran).
    pub with_ram: bool,
    /// Present on every snapshot-capable image (system disk, EFI vars, ...).
    pub complete: bool,
    /// A copy of the swtpm state was saved with it.
    pub tpm_saved: bool,
    /// Last snapshot created or reverted to ("you are here").
    pub current: bool,
    /// This RAM snapshot will be resumed at the next start.
    pub pending: bool,
    /// What "Revert" does / why it is disabled.
    pub revert: Revert,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Revert {
    /// Reverts everything right now (live: disks + RAM; off: disks of a disk-only snapshot).
    Full,
    /// VM off, RAM snapshot: disks are reverted now, RAM is restored at the next start.
    Resume,
    /// VM off, RAM snapshot whose RAM state cannot be used: only disks are reverted (reason why).
    DiskOnly(Reason),
    /// Not possible in the current state (button disabled with this reason).
    Blocked(Reason),
}

/// Result of `list`.
#[derive(Debug, Clone, Default)]
pub struct Listing {
    /// Oldest first.
    pub items: Vec<Snapshot>,
    /// The VM runs/is paused: new snapshots include RAM.
    pub live: bool,
    /// Why "Create snapshot" is disabled (None = allowed).
    pub create_blocker: Option<Reason>,
    /// Hints for the snapshot panel (not blocking).
    pub notes: Vec<Reason>,
}

/// Result of create / revert / delete.
#[derive(Debug, Clone, Default)]
pub struct Outcome {
    /// Things to tell the user (e.g. "RAM state is restored at the next start").
    pub notes: Vec<Reason>,
    /// The system disk now has this size (GiB, rounded up) and it differs from `cfg.disk_gb`:
    /// a revert went back to an older disk size. Store it in the config.
    pub disk_gb: Option<u32>,
}

/// Hardware a RAM state depends on. A RAM snapshot only loads into the same machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Fingerprint {
    pub ram_mb: u64,
    pub cpus: u32,
    /// Sorted QOM types of all user-created devices (`-device` / device_add).
    pub devices: Vec<String>,
    /// Shared folders of the config (`tag=path[,ro]`, port order): the vmstate holds the
    /// virtio-fs / 9p devices with their tags. Empty in metadata written before stage 5 wiring.
    #[serde(default)]
    pub shares: Vec<String>,
    /// USB attach-at-start list of the config (`vid:pid[@port]`): usb-host devices are in the
    /// vmstate (live-attached ones show up in `devices` only).
    #[serde(default)]
    pub usb: Vec<String>,
    /// VFIO passthrough addresses (always empty for a RAM snapshot: VFIO blocks them; a config
    /// that gained passthrough cannot load an older RAM state).
    #[serde(default)]
    pub pci: Vec<String>,
}

/// The config-derived parts of a fingerprint (shares, USB list, VFIO list).
fn config_hw(cfg: &VmConfig) -> (Vec<String>, Vec<String>, Vec<String>) {
    let shares = cfg.shares.iter().map(|s| format!("{}={}{}", s.tag, s.host.display(), if s.readonly { ",ro" } else { "" })).collect();
    let usb = cfg
        .usb
        .iter()
        .map(|u| match &u.port {
            Some(p) => format!("{:04x}:{:04x}@{p}", u.vendor, u.product),
            None => format!("{:04x}:{:04x}", u.vendor, u.product),
        })
        .collect();
    let pci = cfg.pci_passthrough.iter().map(|p| p.addr.clone()).collect();
    (shares, usb, pci)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct SnapMeta {
    #[serde(default)]
    created: i64,
    #[serde(default)]
    fingerprint: Option<Fingerprint>,
    #[serde(default)]
    tpm: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct Meta {
    #[serde(default)]
    snaps: BTreeMap<String, SnapMeta>,
    #[serde(default)]
    current: Option<String>,
    #[serde(default)]
    pending_loadvm: Option<String>,
}

/// One snapshot entry of a qcow2 image (qemu-img info / query-block).
#[derive(Debug, Clone, PartialEq, Eq)]
struct RawSnap {
    name: String,
    date_sec: i64,
    vm_state_size: u64,
    vm_clock_sec: u64,
}

/// A writable block node of the running VM (from query-block).
#[derive(Debug, Clone, PartialEq)]
struct Node {
    device: String,
    node: String,
    drv: String,
    file: String,
    virtual_size: u64,
    snaps: Vec<RawSnap>,
}

// ---------------------------------------------------------------------------------------------
// Bilingual texts

fn r_no_disk() -> Reason {
    Reason::new("snap_no_disk", "У ВМ нет системного диска qcow2.", "The VM has no qcow2 system disk.")
}
fn r_efi_raw() -> Reason {
    Reason::new(
        "snap_efi_raw",
        "Переменные UEFI хранятся в формате raw, он не поддерживает снимки. Выключите ВМ и запустите снова — VMForge преобразует их в qcow2.",
        "The UEFI variables are stored as raw, which does not support snapshots. Shut the VM down and start it again — VMForge converts them to qcow2.",
    )
}
fn r_disk_raw(dev: &str) -> Reason {
    Reason::new(
        "snap_disk_raw",
        format!("Диск «{dev}» не в формате qcow2 и не поддерживает снимки."),
        format!("Disk “{dev}” is not qcow2 and does not support snapshots."),
    )
}
fn r_device(kind_ru: &str, kind_en: &str) -> Reason {
    Reason::new(
        "snap_device",
        format!("{kind_ru} не позволяет сохранить состояние памяти. Выключите ВМ, чтобы сделать снимок дисков."),
        format!("{kind_en} does not allow saving the memory state. Shut the VM down to take a disk snapshot."),
    )
}
fn r_no_ram() -> Reason {
    Reason::new(
        "snap_no_ram",
        "Снимок без состояния памяти: откат возможен только при выключенной ВМ.",
        "This snapshot has no memory state: it can only be reverted while the VM is off.",
    )
}
fn r_hw_changed(what_ru: &str, what_en: &str) -> Reason {
    Reason::new(
        "snap_hw_changed",
        format!("Оборудование ВМ изменилось после снимка ({what_ru}) — сохранённое состояние памяти к нему не подходит."),
        format!("The VM hardware changed since the snapshot ({what_en}) — the saved memory state does not fit it."),
    )
}
fn r_incomplete() -> Reason {
    Reason::new(
        "snap_incomplete",
        "Снимок есть не на всех дисках (например, переменные UEFI были сброшены) — состояние памяти восстановить нельзя.",
        "The snapshot is missing on some disks (e.g. the UEFI variables were reset) — the memory state cannot be restored.",
    )
}
fn r_unknown_hw() -> Reason {
    Reason::new(
        "snap_unknown_hw",
        "Снимок создан вне VMForge: неизвестно, подходит ли состояние памяти к оборудованию ВМ.",
        "The snapshot was made outside VMForge: it is unknown whether its memory state fits the VM hardware.",
    )
}
fn r_resume() -> Reason {
    Reason::new(
        "snap_resume",
        "Диски откачены. Состояние памяти будет восстановлено при следующем запуске ВМ.",
        "Disks were reverted. The memory state is restored when the VM is started next time.",
    )
}
fn r_disk_only(why: &Reason) -> Reason {
    Reason::new(
        "snap_disk_only",
        format!("Откачены только диски, ВМ загрузится заново. {}", why.ru),
        format!("Only the disks were reverted, the VM boots from scratch. {}", why.en),
    )
}
fn r_low_space(need_mb: u64, free_mb: u64) -> Reason {
    Reason::new(
        "snap_low_space",
        format!("Мало места на диске: свободно {free_mb} МБ, снимку с памятью может понадобиться до {need_mb} МБ."),
        format!("Low disk space: {free_mb} MB free, a snapshot with memory may need up to {need_mb} MB."),
    )
}
fn r_no_space(free_mb: u64) -> Reason {
    Reason::new(
        "snap_no_space",
        format!("Недостаточно места на диске для снимка (свободно {free_mb} МБ)."),
        format!("Not enough disk space for a snapshot ({free_mb} MB free)."),
    )
}
fn r_not_found(name: &str) -> Reason {
    Reason::new("snap_not_found", format!("Снимок «{name}» не найден."), format!("Snapshot “{name}” not found."))
}
fn r_failed_paused() -> Reason {
    Reason::new(
        "snap_load_failed",
        "Не удалось загрузить снимок — ВМ остановлена в неопределённом состоянии. Выключите её принудительно.",
        "Loading the snapshot failed — the VM is stopped in an undefined state. Force it off.",
    )
}
fn r_tpm_note() -> Reason {
    Reason::new(
        "snap_tpm",
        "Состояние TPM сохраняется вместе со снимком и откатывается вместе с ним.",
        "The TPM state is saved with each snapshot and reverted with it.",
    )
}
fn r_off_note() -> Reason {
    Reason::new(
        "snap_off",
        "ВМ выключена: снимок сохранит только диски. Снимок работающей ВМ включает и память.",
        "The VM is off: a snapshot holds the disks only. A snapshot of a running VM includes its memory too.",
    )
}

/// Turn a qemu-img / QMP error into a bilingual reason.
pub fn explain(msg: &str) -> Reason {
    let low = msg.to_lowercase();
    let has = |k: &[&str]| k.iter().any(|k| low.contains(k));
    if has(&["vfio"]) {
        return r_device("Проброшенное PCI-устройство (VFIO)", "A passed-through PCI device (VFIO)");
    }
    if has(&["vhost-user-fs", "virtiofs", "virtfs"]) {
        return r_device("Общая папка (virtiofs)", "A shared folder (virtiofs)");
    }
    if has(&["virgl", "virtio-gpu-gl", "virtio-vga-gl"]) {
        return r_device("3D-ускорение (virgl)", "3D acceleration (virgl)");
    }
    if has(&["usb-host", "usb host"]) {
        return r_device("Проброшенное USB-устройство", "A passed-through USB device");
    }
    if has(&["non-migratable", "not migratable", "migration is disabled", "doesn't support migration", "migration blocked", "not yet migratable"]) {
        return Reason::new(
            "snap_device",
            format!("Устройство ВМ не позволяет сохранить состояние памяти. Выключите ВМ, чтобы сделать снимок дисков. ({msg})"),
            format!("A VM device does not allow saving the memory state. Shut the VM down to take a disk snapshot. ({msg})"),
        );
    }
    if has(&["pflash1"]) && has(&["does not support snapshots"]) {
        return r_efi_raw();
    }
    if has(&["does not support snapshots", "doesn't support snapshots"]) {
        return Reason::new("snap_unsupported", format!("Образ не поддерживает снимки: {msg}"), format!("An image does not support snapshots: {msg}"));
    }
    if has(&["no space left"]) {
        return Reason::new("snap_no_space", "Недостаточно места на диске для снимка.", "Not enough disk space for the snapshot.");
    }
    if has(&["length mismatch", "unknown savevm section", "section footer", "load of migration failed", "error while loading vmstate", "invalid version", "missing section"]) {
        return Reason::new(
            "snap_incompatible",
            format!("Состояние памяти снимка не подходит к текущему оборудованию ВМ: {msg}"),
            format!("The snapshot's memory state does not fit the current VM hardware: {msg}"),
        );
    }
    if has(&["get \"write\" lock", "get shared \"write\" lock", "failed to get", "is locked"]) && has(&["lock"]) {
        return Reason::new(
            "snap_locked",
            "Образ диска занят другим процессом (ВМ ещё запущена?).",
            "The disk image is in use by another process (is the VM still running?).",
        );
    }
    Reason::new("snap_error", format!("Ошибка снимка: {msg}"), format!("Snapshot error: {msg}"))
}

// ---------------------------------------------------------------------------------------------
// Parsing (pure)

/// `snapshots` array of a qemu-img info / query-block ImageInfo object.
fn parse_snaps(image: &Value) -> Vec<RawSnap> {
    let Some(a) = image.get("snapshots").and_then(|s| s.as_array()) else { return vec![] };
    a.iter()
        .filter_map(|s| {
            Some(RawSnap {
                name: s.get("name")?.as_str()?.to_string(),
                date_sec: s.get("date-sec").and_then(|v| v.as_i64()).unwrap_or(0),
                vm_state_size: s.get("vm-state-size").and_then(|v| v.as_u64()).unwrap_or(0),
                vm_clock_sec: s.get("vm-clock-sec").and_then(|v| v.as_u64()).unwrap_or(0),
            })
        })
        .collect()
}

/// Writable, inserted block devices from `query-block` (read-only CD-ROMs and firmware code skipped).
fn parse_nodes(query_block: &Value) -> Vec<Node> {
    let Some(a) = query_block.as_array() else { return vec![] };
    a.iter()
        .filter_map(|b| {
            let ins = b.get("inserted")?;
            if ins.get("ro").and_then(|v| v.as_bool()).unwrap_or(true) {
                return None;
            }
            let img = ins.get("image").unwrap_or(&Value::Null);
            Some(Node {
                device: b.get("device").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                node: ins.get("node-name")?.as_str()?.to_string(),
                drv: ins.get("drv").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                file: ins.get("file").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                virtual_size: img.get("virtual-size").and_then(|v| v.as_u64()).unwrap_or(0),
                snaps: parse_snaps(img),
            })
        })
        .collect()
}

/// QOM types from a `qom-list` reply (`"type": "child<virtio-blk-pci>"`).
fn parse_qom_types(v: &Value) -> Vec<String> {
    let Some(a) = v.as_array() else { return vec![] };
    a.iter()
        .filter_map(|e| e.get("type")?.as_str()?.strip_prefix("child<")?.strip_suffix('>').map(String::from))
        .collect()
}

/// Device drivers of a QEMU argv (`-device drv,...` or JSON `-device {"driver": ...}`).
fn argv_devices(args: &[String]) -> Vec<String> {
    let mut v: Vec<String> = args
        .windows(2)
        .filter(|w| w[0] == "-device")
        .filter_map(|w| {
            let d = &w[1];
            if d.starts_with('{') {
                serde_json::from_str::<Value>(d).ok()?.get("driver")?.as_str().map(String::from)
            } else {
                d.split(',').next().map(String::from)
            }
        })
        .collect();
    v.sort();
    v
}

/// Snapshot-capable images of a VM while it is off: system disk, EFI vars when qcow2.
fn offline_images(cfg: &VmConfig) -> Vec<PathBuf> {
    let mut v = vec![cfg.disk()];
    let vars = cfg.efi_vars();
    if cfg.uefi && is_qcow2(&vars) {
        v.push(vars);
    }
    v
}

fn is_qcow2(p: &Path) -> bool {
    use std::io::Read;
    let mut m = [0u8; 4];
    std::fs::File::open(p).and_then(|mut f| f.read_exact(&mut m)).is_ok() && m == *b"QFI\xfb"
}

/// Differences between the hardware a RAM state was saved on and the current one.
fn fingerprint_diff(saved: &Fingerprint, now: &Fingerprint) -> Option<(String, String)> {
    let mut ru = vec![];
    let mut en = vec![];
    if saved.ram_mb != now.ram_mb {
        ru.push(format!("память {} → {} МБ", saved.ram_mb, now.ram_mb));
        en.push(format!("memory {} → {} MB", saved.ram_mb, now.ram_mb));
    }
    if saved.cpus != now.cpus {
        ru.push(format!("процессоры {} → {}", saved.cpus, now.cpus));
        en.push(format!("CPUs {} → {}", saved.cpus, now.cpus));
    }
    if saved.devices != now.devices {
        let gone: Vec<&str> = saved.devices.iter().filter(|d| !now.devices.contains(d)).map(String::as_str).collect();
        let new: Vec<&str> = now.devices.iter().filter(|d| !saved.devices.contains(d)).map(String::as_str).collect();
        let mut s = String::new();
        if !gone.is_empty() {
            s.push_str(&format!("−{}", gone.join(", −")));
        }
        if !new.is_empty() {
            if !s.is_empty() {
                s.push_str(", ");
            }
            s.push_str(&format!("+{}", new.join(", +")));
        }
        if s.is_empty() {
            s = "…".into(); // same set, different counts
        }
        ru.push(format!("устройства: {s}"));
        en.push(format!("devices: {s}"));
    }
    let list = |v: &[String]| if v.is_empty() { "—".to_string() } else { v.join(", ") };
    for (a, b, what_ru, what_en) in [
        (&saved.shares, &now.shares, "общие папки", "shared folders"),
        (&saved.usb, &now.usb, "USB при запуске", "USB at start"),
        (&saved.pci, &now.pci, "проброс PCI", "PCI passthrough"),
    ] {
        if a != b {
            ru.push(format!("{what_ru}: {} → {}", list(a), list(b)));
            en.push(format!("{what_en}: {} → {}", list(a), list(b)));
        }
    }
    (!ru.is_empty()).then(|| (ru.join("; "), en.join("; ")))
}

/// What reverting `snap` does. `live`: VM running; `complete`: present on all images;
/// `saved`/`now`: hardware fingerprints (now = running instance or the config's next boot).
fn revert_mode(with_ram: bool, live: bool, complete: bool, saved: Option<&Fingerprint>, now: Option<&Fingerprint>) -> Revert {
    if !with_ram {
        return if live { Revert::Blocked(r_no_ram()) } else { Revert::Full };
    }
    let problem = if !complete {
        Some(r_incomplete())
    } else {
        match (saved, now) {
            (None, _) => Some(r_unknown_hw()),
            (Some(s), Some(n)) => fingerprint_diff(s, n).map(|(ru, en)| r_hw_changed(&ru, &en)),
            (Some(_), None) => None,
        }
    };
    match (problem, live) {
        (None, true) => Revert::Full,
        (None, false) => Revert::Resume,
        (Some(r), true) => Revert::Blocked(r),
        (Some(r), false) => Revert::DiskOnly(r),
    }
}

/// Name check for a new snapshot. Names are QEMU tags: digits-only names would collide with
/// snapshot ids, control characters break the tools.
pub fn validate_name(name: &str, existing: &[Snapshot]) -> Result<(), Reason> {
    let n = name.trim();
    if n.is_empty() {
        return Err(Reason::new("snap_name_empty", "Введите имя снимка.", "Enter a snapshot name."));
    }
    if n != name {
        return Err(Reason::new("snap_name_space", "Имя не должно начинаться или заканчиваться пробелом.", "The name must not start or end with a space."));
    }
    if n.chars().count() > MAX_NAME {
        return Err(Reason::new("snap_name_long", format!("Имя длиннее {MAX_NAME} символов."), format!("The name is longer than {MAX_NAME} characters.")));
    }
    if n.chars().any(char::is_control) {
        return Err(Reason::new("snap_name_chars", "Имя содержит недопустимые символы.", "The name contains invalid characters."));
    }
    if n.chars().all(|c| c.is_ascii_digit()) {
        return Err(Reason::new("snap_name_digits", "Имя не может состоять только из цифр.", "The name cannot consist of digits only."));
    }
    if existing.iter().any(|s| s.name == n) {
        return Err(Reason::new("snap_name_exists", format!("Снимок «{n}» уже есть."), format!("Snapshot “{n}” already exists.")));
    }
    Ok(())
}

/// First free "Снимок N" / "Snapshot N".
pub fn suggest_name(existing: &[Snapshot], en: bool) -> String {
    let base = if en { "Snapshot" } else { "Снимок" };
    (1..).map(|i| format!("{base} {i}")).find(|n| !existing.iter().any(|s| &s.name == n)).unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// Sidecar metadata

fn snap_root(cfg: &VmConfig) -> PathBuf {
    cfg.dir().join("snapshots")
}

fn meta_path(cfg: &VmConfig) -> PathBuf {
    snap_root(cfg).join("meta.json")
}

/// Per-snapshot directory (hex of the name: any name is a safe file name).
fn snap_dir(cfg: &VmConfig, name: &str) -> PathBuf {
    let hex: String = name.bytes().map(|b| format!("{b:02x}")).collect();
    snap_root(cfg).join(hex)
}

fn load_meta(cfg: &VmConfig) -> Meta {
    std::fs::read(meta_path(cfg)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_meta(cfg: &VmConfig, m: &Meta) -> Result<(), Reason> {
    let root = snap_root(cfg);
    std::fs::create_dir_all(&root).map_err(|e| Reason::other(format!("{}: {e}", root.display())))?;
    let tmp = root.join("meta.json.tmp");
    let data = serde_json::to_vec_pretty(m).map_err(|e| Reason::other(e.to_string()))?;
    std::fs::write(&tmp, data).and_then(|_| std::fs::rename(&tmp, meta_path(cfg))).map_err(|e| Reason::other(format!("meta.json: {e}")))
}

/// RAM snapshot to resume at the next start (builder adds `-S`, the manager calls `resume_pending`).
pub fn pending_loadvm(cfg: &VmConfig) -> Option<String> {
    if !meta_path(cfg).exists() {
        return None;
    }
    load_meta(cfg).pending_loadvm
}

/// Call right after QMP connected at start. When a RAM snapshot is pending, builder started
/// QEMU with `-S`: load it (QMP `snapshot-load` with the vmstate on the system disk — `-loadvm`
/// cannot be used, it takes the vmstate from the first snapshot-capable image, which is the
/// EFI vars flash) and continue. One attempt only: on failure the guest is reset and boots
/// cold from the already reverted disks, the returned reason tells the user.
pub fn resume_pending(cfg: &VmConfig, qmp_chan: &mut Qmp) -> Option<Reason> {
    let q = std::cell::RefCell::new(qmp_chan);
    let mut meta = load_meta(cfg);
    let Some(tag) = meta.pending_loadvm.take() else {
        // never leave a VM stuck in prelaunch
        if qmp(&q, "query-status", Value::Null).is_ok_and(|v| v["status"] == "prelaunch") {
            let _ = qmp(&q, "cont", Value::Null);
        }
        return None;
    };
    let _ = save_meta(cfg, &meta);
    let res = (|| {
        if let Some(r) = vfio::blocks(cfg).live_snapshot {
            return Err(r); // passthrough added after the revert: boot from the reverted disks
        }
        let nodes = live_nodes(&q)?;
        let vmstate = nodes
            .iter()
            .find(|n| n.snaps.iter().any(|s| s.name == tag && s.vm_state_size > 0))
            .map(|n| n.node.clone())
            .ok_or_else(r_no_ram)?;
        let devices: Vec<&str> = nodes.iter().filter(|n| n.snaps.iter().any(|s| s.name == tag)).map(|n| n.node.as_str()).collect();
        run_job(&q, "snapshot-load", json!({ "tag": tag, "vmstate": vmstate, "devices": devices }), &mut |_| {})
    })();
    let note = res.err().map(|e| {
        let _ = qmp(&q, "system_reset", Value::Null);
        Reason::new(
            "snap_resume_failed",
            format!("Не удалось восстановить память из снимка «{tag}» — ВМ загружается заново с откаченных дисков. ({})", e.ru),
            format!("Could not restore the memory of snapshot “{tag}” — the VM boots from scratch from the reverted disks. ({})", e.en),
        )
    });
    let _ = qmp(&q, "cont", Value::Null);
    note
}

/// Copy the swtpm state dir (files only, it is flat) into `dst`.
fn copy_tpm(src: &Path, dst: &Path) -> std::io::Result<()> {
    let _ = std::fs::remove_dir_all(dst);
    create_private_dir(dst)?;
    for e in std::fs::read_dir(src)? {
        let e = e?;
        let name = e.file_name();
        if e.file_type()?.is_file() && name != "swtpm.log" {
            std::fs::copy(e.path(), dst.join(&name))?;
        }
    }
    Ok(())
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)
}

/// Replace the VM's swtpm state with a saved copy (VM off).
fn restore_tpm(saved: &Path, tpm_dir: &Path) -> std::io::Result<()> {
    if tpm_dir.exists() {
        for e in std::fs::read_dir(tpm_dir)? {
            let e = e?;
            if e.file_type()?.is_file() && e.file_name() != "swtpm.log" {
                std::fs::remove_file(e.path())?;
            }
        }
    }
    create_private_dir(tpm_dir)?;
    for e in std::fs::read_dir(saved)? {
        let e = e?;
        if e.file_type()?.is_file() {
            std::fs::copy(e.path(), tpm_dir.join(e.file_name()))?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// EFI vars

/// Convert raw EFI vars to qcow2 in place (same file name; builder picks the pflash format from
/// the file's magic). Raw pflash makes `savevm` refuse: "Device 'pflash1' is writable but does
/// not support snapshots". Only while the VM is off — QEMU's image lock makes qemu-img fail
/// otherwise. Returns true when converted.
pub fn ensure_vars_qcow2(qemu_img: &Path, vars: &Path) -> Result<bool, String> {
    if !vars.exists() || is_qcow2(vars) {
        return Ok(false);
    }
    let tmp = vars.with_extension("qcow2.tmp");
    let _ = std::fs::remove_file(&tmp);
    let out = Command::new(qemu_img)
        .args(["convert", "-f", "raw", "-O", "qcow2"])
        .arg(vars)
        .arg(&tmp)
        .output()
        .map_err(|e| format!("qemu-img не запустился: {e}"))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Не удалось преобразовать переменные EFI в qcow2: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, vars).map_err(|e| format!("Не удалось заменить переменные EFI: {e}"))?;
    Ok(true)
}

/// Offline preparation: raw EFI vars → qcow2. VMs created before `efivars.template` existed are
/// accepted by `Manager::ensure_efi_vars` only while their format matches the template, so the
/// marker is written first (same rule the manager uses), otherwise the next start would reset
/// the converted vars.
fn prepare_vars_offline(cfg: &VmConfig, caps: &Caps) -> Result<(), Reason> {
    let vars = cfg.efi_vars();
    if !cfg.uefi || !vars.exists() || is_qcow2(&vars) {
        return Ok(());
    }
    let marker = cfg.dir().join("efivars.template");
    if !marker.exists() {
        if let Some(fw) = caps.firmware(cfg.secure_boot) {
            let len = |p: &Path| std::fs::metadata(p).map(|m| m.len()).ok();
            if fw.vars_format == "raw" && len(&vars) == len(&fw.vars) {
                std::fs::write(&marker, fw.vars.to_string_lossy().as_bytes()).map_err(|e| Reason::other(e.to_string()))?;
            }
        }
    }
    ensure_vars_qcow2(&caps.qemu_img, &vars).map(|_| ()).map_err(|e| explain(&e))
}

// ---------------------------------------------------------------------------------------------
// qemu-img (VM off)

fn qemu_img(caps: &Caps, args: &[&str], img: &Path) -> Result<String, Reason> {
    let out = Command::new(&caps.qemu_img)
        .args(args)
        .arg(img)
        .output()
        .map_err(|e| Reason::other(format!("qemu-img: {e}")))?;
    if !out.status.success() {
        return Err(explain(String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// (snapshots, virtual size) of an image.
fn image_info(caps: &Caps, img: &Path) -> Result<(Vec<RawSnap>, u64), Reason> {
    let s = qemu_img(caps, &["info", "--output=json", "-U"], img)?;
    let v: Value = serde_json::from_str(&s).map_err(|e| Reason::other(format!("qemu-img info: {e}")))?;
    Ok((parse_snaps(&v), v.get("virtual-size").and_then(|x| x.as_u64()).unwrap_or(0)))
}

/// Snapshots per offline image; the system disk first.
fn offline_state(cfg: &VmConfig, caps: &Caps) -> Result<Vec<(PathBuf, Vec<RawSnap>, u64)>, Reason> {
    offline_images(cfg)
        .into_iter()
        .map(|p| image_info(caps, &p).map(|(s, size)| (p, s, size)))
        .collect()
}

/// Hardware the config gives at the next start (same argv the manager will use).
pub fn config_fingerprint(cfg: &VmConfig, caps: &Caps) -> Fingerprint {
    let plan = builder::build(cfg, caps, caps.aio);
    let (shares, usb, pci) = config_hw(cfg);
    Fingerprint { ram_mb: cfg.ram_mb.max(64) as u64, cpus: cfg.cpus.max(1), devices: argv_devices(&plan.args), shares, usb, pci }
}

// ---------------------------------------------------------------------------------------------
// QMP (VM running)

/// A QMP channel: the manager's shared `Mutex<Qmp>` (locked per command, so the manager's
/// state/stats polling keeps working during long jobs) or an exclusively owned `Qmp` at start.
trait Exec {
    fn exec(&self, cmd: &str, args: Value) -> std::io::Result<Value>;
}
impl Exec for Mutex<Qmp> {
    fn exec(&self, cmd: &str, args: Value) -> std::io::Result<Value> {
        self.lock().unwrap_or_else(|e| e.into_inner()).execute(cmd, args)
    }
}
impl Exec for std::cell::RefCell<&mut Qmp> {
    fn exec(&self, cmd: &str, args: Value) -> std::io::Result<Value> {
        self.borrow_mut().execute(cmd, args)
    }
}

fn qmp(q: &dyn Exec, cmd: &str, args: Value) -> Result<Value, Reason> {
    q.exec(cmd, args).map_err(|e| explain(&format!("QMP {cmd}: {e}")))
}

fn live_nodes(q: &dyn Exec) -> Result<Vec<Node>, Reason> {
    Ok(parse_nodes(&qmp(q, "query-block", Value::Null)?))
}

fn live_devices(q: &dyn Exec) -> Result<Vec<String>, Reason> {
    let mut v = vec![];
    for path in ["/machine/peripheral", "/machine/peripheral-anon"] {
        v.extend(parse_qom_types(&qmp(q, "qom-list", json!({ "path": path }))?));
    }
    v.sort();
    Ok(v)
}

/// Hardware of the running instance (RAM, vCPUs, devices from QMP; shares / USB / VFIO lists
/// from the config, which the manager keeps equal to what is attached).
fn live_fingerprint(q: &dyn Exec, cfg: &VmConfig) -> Result<Fingerprint, Reason> {
    let mem = qmp(q, "query-memory-size-summary", Value::Null)?;
    let cpus = qmp(q, "query-cpus-fast", Value::Null)?;
    let (shares, usb, pci) = config_hw(cfg);
    Ok(Fingerprint {
        ram_mb: mem.get("base-memory").and_then(|v| v.as_u64()).unwrap_or(0) / MB,
        cpus: cpus.as_array().map(|a| a.len() as u32).unwrap_or(0),
        devices: live_devices(q)?,
        shares,
        usb,
        pci,
    })
}

/// Devices known to block saving the RAM state (QOM types).
fn device_blocker(devices: &[String]) -> Option<Reason> {
    devices.iter().find_map(|d| match d.as_str() {
        "vfio-pci" | "vfio-pci-nohotplug" => Some(r_device("Проброшенное PCI-устройство (VFIO)", "A passed-through PCI device (VFIO)")),
        "vhost-user-fs-pci" | "vhost-user-fs-device" => Some(r_device("Общая папка (virtiofs)", "A shared folder (virtiofs)")),
        _ => None,
    })
}

/// Why a RAM snapshot cannot be taken from these nodes / devices.
fn live_create_blocker(nodes: &[Node], devices: &[String]) -> Option<Reason> {
    if !nodes.iter().any(|n| n.device == SYSTEM_DRIVE) {
        return Some(r_no_disk());
    }
    if let Some(n) = nodes.iter().find(|n| n.drv != "qcow2") {
        return Some(if n.device == VARS_DRIVE { r_efi_raw() } else { r_disk_raw(if n.device.is_empty() { &n.file } else { &n.device }) });
    }
    device_blocker(devices)
}

/// Free bytes on the file system holding `p` (`df`, no libc dependency).
fn free_bytes(p: &Path) -> Option<u64> {
    let out = Command::new("df").args(["-P", "-B1"]).arg(p).output().ok()?;
    let s = String::from_utf8_lossy(&out.stdout);
    s.lines().nth(1)?.split_whitespace().nth(3)?.parse().ok()
}

/// Run a snapshot job to its end. The QMP lock is taken per command, so state/stats polling of
/// the manager keeps working meanwhile. `progress` gets 0.0–1.0.
fn run_job(q: &dyn Exec, cmd: &str, mut args: Value, progress: &mut dyn FnMut(f32)) -> Result<(), Reason> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let id = format!("vmforge-snap-{}-{}", std::process::id(), SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    args["job-id"] = json!(id);
    qmp(q, cmd, args)?;
    let start = Instant::now();
    loop {
        let jobs = qmp(q, "query-jobs", Value::Null)?;
        let job = jobs.as_array().and_then(|a| a.iter().find(|j| j["id"] == id.as_str())).cloned();
        let Some(job) = job else {
            return Err(Reason::other(format!("QMP {cmd}: job disappeared")));
        };
        let (cur, total) = (job["current-progress"].as_u64().unwrap_or(0), job["total-progress"].as_u64().unwrap_or(0));
        if total > 0 {
            progress((cur as f32 / total as f32).clamp(0.0, 1.0));
        }
        if job["status"] == "concluded" || job["status"] == "null" {
            let _ = qmp(q, "job-dismiss", json!({ "id": id }));
            return match job.get("error").and_then(|e| e.as_str()) {
                Some(e) => Err(explain(e)),
                None => {
                    progress(1.0);
                    Ok(())
                }
            };
        }
        if start.elapsed() > JOB_TIMEOUT {
            let _ = qmp(q, "job-cancel", json!({ "id": id }));
            return Err(Reason::new("snap_timeout", "Операция со снимком не завершилась за час.", "The snapshot operation did not finish within an hour."));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn is_running(q: &dyn Exec) -> bool {
    qmp(q, "query-status", Value::Null).map(|v| v["status"] == "running").unwrap_or(false)
}

// ---------------------------------------------------------------------------------------------
// Public API

/// Snapshots of a VM plus what the snapshot panel may do now.
pub fn list(cfg: &VmConfig, caps: &Caps, live: Live) -> Result<Listing, Reason> {
    let meta = load_meta(cfg);
    let mut l = Listing { live: live.is_some(), ..Default::default() };
    // (system disk snapshots, names present on every image, fingerprint now)
    let (disk, all, now): (Vec<RawSnap>, Box<dyn Fn(&str) -> bool>, Option<Fingerprint>) = match live {
        Some(q) => {
            let nodes = live_nodes(q)?;
            let fp = live_fingerprint(q, cfg)?;
            // VFIO: real hardware state cannot be saved (also caught by QOM type below).
            l.create_blocker = vfio::blocks(cfg).live_snapshot.or_else(|| live_create_blocker(&nodes, &fp.devices));
            if l.create_blocker.is_none() {
                if let Some(free) = free_bytes(&cfg.dir()) {
                    let need = fp.ram_mb * MB + 64 * MB;
                    if free < 256 * MB {
                        l.create_blocker = Some(r_no_space(free / MB));
                    } else if free < need {
                        l.notes.push(r_low_space(need / MB, free / MB));
                    }
                }
            }
            let disk = nodes.iter().find(|n| n.device == SYSTEM_DRIVE).map(|n| n.snaps.clone()).unwrap_or_default();
            let snapshottable: Vec<Vec<String>> =
                nodes.iter().filter(|n| n.drv == "qcow2").map(|n| n.snaps.iter().map(|s| s.name.clone()).collect()).collect();
            (disk, Box::new(move |name: &str| snapshottable.iter().all(|s| s.iter().any(|x| x == name))), Some(fp))
        }
        None => {
            if !cfg.disk().exists() {
                l.create_blocker = Some(Reason::new("snap_no_disk", "У ВМ ещё нет диска.", "The VM has no disk yet."));
                return Ok(l);
            }
            let st = offline_state(cfg, caps)?;
            let disk = st[0].1.clone();
            let sets: Vec<Vec<String>> = st.iter().map(|(_, s, _)| s.iter().map(|x| x.name.clone()).collect()).collect();
            if let Some(free) = free_bytes(&cfg.dir()) {
                if free < 64 * MB {
                    l.create_blocker = Some(r_no_space(free / MB));
                }
            }
            l.notes.push(r_off_note());
            (disk, Box::new(move |name: &str| sets.iter().all(|s| s.iter().any(|x| x == name))), Some(config_fingerprint(cfg, caps)))
        }
    };
    if cfg.tpm {
        l.notes.push(r_tpm_note());
    }
    let mut items: Vec<Snapshot> = disk
        .into_iter()
        .map(|s| {
            let m = meta.snaps.get(&s.name);
            let with_ram = s.vm_state_size > 0;
            let complete = all(&s.name);
            let mut revert = revert_mode(with_ram, live.is_some(), complete, m.and_then(|m| m.fingerprint.as_ref()), now.as_ref());
            // A RAM state never loads into a VM with VFIO passthrough (disks still revert off).
            if let (true, Some(r)) = (with_ram, vfio::blocks(cfg).live_snapshot) {
                revert = if live.is_some() { Revert::Blocked(r) } else { Revert::DiskOnly(r) };
            }
            Snapshot {
                current: meta.current.as_deref() == Some(s.name.as_str()),
                pending: meta.pending_loadvm.as_deref() == Some(s.name.as_str()),
                tpm_saved: m.is_some_and(|m| m.tpm),
                created: if s.date_sec != 0 { s.date_sec } else { m.map(|m| m.created).unwrap_or(0) },
                vm_state_size: s.vm_state_size,
                vm_clock_sec: s.vm_clock_sec,
                with_ram,
                complete,
                revert,
                name: s.name,
            }
        })
        .collect();
    items.sort_by_key(|s| s.created);
    l.items = items;
    Ok(l)
}

/// Create snapshot `name`. VM off: disks only (raw EFI vars are converted to qcow2 first);
/// running/paused: disks + RAM, the VM keeps its run state.
pub fn create(cfg: &VmConfig, caps: &Caps, live: Live, name: &str, progress: &mut dyn FnMut(f32)) -> Result<Outcome, Reason> {
    let mut out = Outcome::default();
    match live {
        None => prepare_vars_offline(cfg, caps)?,
        Some(_) => {}
    }
    let listing = list(cfg, caps, live)?;
    if let Some(b) = listing.create_blocker {
        return Err(b);
    }
    validate_name(name, &listing.items)?;
    let tpm_src = cfg.tpm_dir();
    let tpm = cfg.tpm && tpm_src.is_dir();
    let mut fingerprint = None;
    match live {
        None => {
            let imgs = offline_images(cfg);
            for (i, img) in imgs.iter().enumerate() {
                if let Err(e) = qemu_img(caps, &["snapshot", "-c", name], img) {
                    for done in &imgs[..i] {
                        let _ = qemu_img(caps, &["snapshot", "-d", name], done);
                    }
                    return Err(e);
                }
                progress((i + 1) as f32 / imgs.len() as f32);
            }
        }
        Some(q) => {
            let nodes = live_nodes(q)?;
            fingerprint = Some(live_fingerprint(q, cfg)?);
            let vmstate = nodes.iter().find(|n| n.device == SYSTEM_DRIVE).map(|n| n.node.clone()).ok_or_else(r_no_disk)?;
            let devices: Vec<&str> = nodes.iter().map(|n| n.node.as_str()).collect();
            let r = run_job(q, "snapshot-save", json!({ "tag": name, "vmstate": vmstate, "devices": devices }), progress);
            if let Err(e) = r {
                // A failed save may leave the tag on some images: remove it.
                if let Ok(nodes) = live_nodes(q) {
                    let have: Vec<&str> = nodes.iter().filter(|n| n.snaps.iter().any(|s| s.name == name)).map(|n| n.node.as_str()).collect();
                    if !have.is_empty() {
                        let _ = run_job(q, "snapshot-delete", json!({ "tag": name, "devices": have }), &mut |_| {});
                    }
                }
                return Err(e);
            }
        }
    }
    if tpm {
        if let Err(e) = copy_tpm(&tpm_src, &snap_dir(cfg, name).join("tpm")) {
            out.notes.push(Reason::new(
                "snap_tpm_copy",
                format!("Снимок создан, но состояние TPM не скопировано: {e}"),
                format!("The snapshot was created, but the TPM state was not copied: {e}"),
            ));
        }
    }
    let mut meta = load_meta(cfg);
    let created = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    meta.snaps.insert(name.to_string(), SnapMeta { created, fingerprint, tpm: tpm && out.notes.is_empty() });
    meta.current = Some(name.to_string());
    save_meta(cfg, &meta)?;
    Ok(out)
}

/// Revert to snapshot `name` (see `Snapshot::revert` for what happens in which state).
pub fn revert(cfg: &VmConfig, caps: &Caps, live: Live, name: &str, progress: &mut dyn FnMut(f32)) -> Result<Outcome, Reason> {
    let listing = list(cfg, caps, live)?;
    let snap = listing.items.iter().find(|s| s.name == name).ok_or_else(|| r_not_found(name))?;
    let mut out = Outcome::default();
    let mut meta = load_meta(cfg);
    let size = match live {
        Some(q) => {
            if let Revert::Blocked(r) = &snap.revert {
                return Err(r.clone());
            }
            let nodes = live_nodes(q)?;
            let vmstate = nodes
                .iter()
                .find(|n| n.snaps.iter().any(|s| s.name == name && s.vm_state_size > 0))
                .map(|n| n.node.clone())
                .ok_or_else(r_no_ram)?;
            let devices: Vec<&str> = nodes.iter().filter(|n| n.snaps.iter().any(|s| s.name == name)).map(|n| n.node.as_str()).collect();
            let was_running = is_running(q);
            if let Err(e) = run_job(q, "snapshot-load", json!({ "tag": name, "vmstate": vmstate, "devices": devices }), progress) {
                // QEMU resumes only on success; a stopped VM after a failed load has a broken state.
                if was_running && !is_running(q) {
                    return Err(Reason::new("snap_load_failed", format!("{} ({})", r_failed_paused().ru, e.ru), format!("{} ({})", r_failed_paused().en, e.en)));
                }
                return Err(e);
            }
            meta.pending_loadvm = None;
            live_nodes(q)?.iter().find(|n| n.device == SYSTEM_DRIVE).map(|n| n.virtual_size).unwrap_or(0)
        }
        None => {
            let st = offline_state(cfg, caps)?;
            let imgs: Vec<&PathBuf> = st.iter().filter(|(_, s, _)| s.iter().any(|x| x.name == name)).map(|(p, _, _)| p).collect();
            for (i, img) in imgs.iter().enumerate() {
                qemu_img(caps, &["snapshot", "-a", name], img)?;
                progress((i + 1) as f32 / imgs.len() as f32);
            }
            let saved_tpm = snap_dir(cfg, name).join("tpm");
            if snap.tpm_saved && saved_tpm.is_dir() {
                restore_tpm(&saved_tpm, &cfg.tpm_dir()).map_err(|e| Reason::other(format!("TPM: {e}")))?;
            }
            match &snap.revert {
                Revert::Resume => {
                    meta.pending_loadvm = Some(name.to_string());
                    out.notes.push(r_resume());
                }
                Revert::DiskOnly(why) => {
                    meta.pending_loadvm = None;
                    out.notes.push(r_disk_only(why));
                }
                _ => meta.pending_loadvm = None,
            }
            image_info(caps, &cfg.disk())?.1
        }
    };
    let gb = size.div_ceil(1024 * MB) as u32;
    if size > 0 && gb != cfg.disk_gb {
        out.disk_gb = Some(gb);
    }
    meta.current = Some(name.to_string());
    save_meta(cfg, &meta)?;
    Ok(out)
}

/// Delete snapshot `name` from every image that has it (plus its TPM copy and metadata).
pub fn delete(cfg: &VmConfig, caps: &Caps, live: Live, name: &str, progress: &mut dyn FnMut(f32)) -> Result<Outcome, Reason> {
    match live {
        Some(q) => {
            let nodes = live_nodes(q)?;
            let devices: Vec<&str> = nodes.iter().filter(|n| n.snaps.iter().any(|s| s.name == name)).map(|n| n.node.as_str()).collect();
            if devices.is_empty() {
                return Err(r_not_found(name));
            }
            run_job(q, "snapshot-delete", json!({ "tag": name, "devices": devices }), progress)?;
        }
        None => {
            let st = offline_state(cfg, caps)?;
            let imgs: Vec<&PathBuf> = st.iter().filter(|(_, s, _)| s.iter().any(|x| x.name == name)).map(|(p, _, _)| p).collect();
            if imgs.is_empty() {
                return Err(r_not_found(name));
            }
            for (i, img) in imgs.iter().enumerate() {
                qemu_img(caps, &["snapshot", "-d", name], img)?;
                progress((i + 1) as f32 / imgs.len() as f32);
            }
        }
    }
    let _ = std::fs::remove_dir_all(snap_dir(cfg, name));
    let mut meta = load_meta(cfg);
    meta.snaps.remove(name);
    if meta.current.as_deref() == Some(name) {
        meta.current = None;
    }
    if meta.pending_loadvm.as_deref() == Some(name) {
        meta.pending_loadvm = None;
    }
    save_meta(cfg, &meta)?;
    Ok(Outcome::default())
}

/// Cheap check for the settings page (e.g. a hint that reverting may restore an older disk size).
pub fn has_snapshots(cfg: &VmConfig, caps: &Caps) -> bool {
    image_info(caps, &cfg.disk()).map(|(s, _)| !s.is_empty()).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const INFO: &str = r#"{
        "snapshots": [
            {"vm-clock-nsec": 962089744, "name": "t1", "date-sec": 1797083063, "date-nsec": 93991000,
             "vm-clock-sec": 12, "id": "1", "vm-state-size": 38672921},
            {"vm-clock-nsec": 0, "name": "Перед обновлением", "date-sec": 1797083100, "date-nsec": 0,
             "vm-clock-sec": 0, "id": "2", "vm-state-size": 0}
        ],
        "virtual-size": 67108864, "filename": "d.qcow2", "format": "qcow2"
    }"#;

    #[test]
    fn parses_qemu_img_info() {
        let v: Value = serde_json::from_str(INFO).unwrap();
        let s = parse_snaps(&v);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0], RawSnap { name: "t1".into(), date_sec: 1797083063, vm_state_size: 38672921, vm_clock_sec: 12 });
        assert_eq!((s[1].name.as_str(), s[1].vm_state_size), ("Перед обновлением", 0));
        assert!(parse_snaps(&serde_json::json!({"virtual-size": 1})).is_empty());
    }

    #[test]
    fn parses_query_block_writable_nodes() {
        let qb = serde_json::json!([
            {"device": "pflash0", "inserted": {"ro": true, "node-name": "#b1", "drv": "raw", "file": "/c.fd", "image": {"virtual-size": 1}}},
            {"device": "pflash1", "inserted": {"ro": false, "node-name": "#b2", "drv": "raw", "file": "/v.fd", "image": {"virtual-size": 131072}}},
            {"device": "d0", "inserted": {"ro": false, "node-name": "#b3", "drv": "qcow2", "file": "/d.qcow2",
                "image": {"virtual-size": 2147483648u64, "snapshots": [{"name": "a", "date-sec": 5, "vm-state-size": 9, "vm-clock-sec": 1}]}}},
            {"device": "cd0", "inserted": {"ro": true, "node-name": "#b4", "drv": "raw", "file": "/x.iso"}},
            {"device": "cd1", "removable": true}
        ]);
        let n = parse_nodes(&qb);
        assert_eq!(n.iter().map(|n| n.device.as_str()).collect::<Vec<_>>(), ["pflash1", "d0"]);
        assert_eq!(n[1].snaps.len(), 1);
        assert_eq!(n[1].virtual_size, 2 << 30);
        // raw EFI vars block RAM snapshots with the specific reason
        assert_eq!(live_create_blocker(&n, &[]).unwrap().code, "snap_efi_raw");
        let mut ok = n.clone();
        ok[0].drv = "qcow2".into();
        assert!(live_create_blocker(&ok, &["virtio-blk-pci".into()]).is_none());
        assert_eq!(live_create_blocker(&ok, &["vfio-pci".into()]).unwrap().code, "snap_device");
        assert_eq!(live_create_blocker(&ok[..1], &[]).unwrap().code, "snap_no_disk");
        let mut extra = ok.clone();
        extra.push(Node { device: "d1".into(), node: "#b5".into(), drv: "raw".into(), file: "/e.img".into(), virtual_size: 0, snaps: vec![] });
        let r = live_create_blocker(&extra, &[]).unwrap();
        assert_eq!(r.code, "snap_disk_raw");
        assert!(r.en.contains("d1"));
    }

    #[test]
    fn qom_and_argv_devices_agree_in_shape() {
        let qom = serde_json::json!([
            {"name": "type", "type": "string"},
            {"name": "device[0]", "type": "child<virtio-blk-pci>"},
            {"name": "device[1]", "type": "child<ide-cd>"}
        ]);
        assert_eq!(parse_qom_types(&qom), ["virtio-blk-pci", "ide-cd"]);
        let args: Vec<String> = ["-device", "virtio-blk-pci,drive=d0", "-drive", "x", "-device", r#"{"driver":"virtio-blk-pci","drive":"d1"}"#, "-device", "ide-cd,drive=cd0"]
            .map(String::from)
            .to_vec();
        assert_eq!(argv_devices(&args), ["ide-cd", "virtio-blk-pci", "virtio-blk-pci"]);
    }

    #[test]
    fn revert_rules() {
        let fp = Fingerprint { ram_mb: 1024, cpus: 2, devices: vec!["a".into(), "b".into()], ..Default::default() };
        assert_eq!(revert_mode(false, false, true, None, Some(&fp)), Revert::Full);
        assert!(matches!(revert_mode(false, true, true, None, Some(&fp)), Revert::Blocked(r) if r.code == "snap_no_ram"));
        assert_eq!(revert_mode(true, true, true, Some(&fp), Some(&fp)), Revert::Full);
        assert_eq!(revert_mode(true, false, true, Some(&fp), Some(&fp)), Revert::Resume);
        let mut other = fp.clone();
        other.ram_mb = 2048;
        other.devices = vec!["a".into(), "c".into()];
        let Revert::DiskOnly(r) = revert_mode(true, false, true, Some(&fp), Some(&other)) else { panic!() };
        assert_eq!(r.code, "snap_hw_changed");
        assert!(r.en.contains("memory 1024 → 2048 MB") && r.en.contains("−b, +c"), "{}", r.en);
        assert!(matches!(revert_mode(true, true, true, Some(&fp), Some(&other)), Revert::Blocked(r) if r.code == "snap_hw_changed"));
        assert!(matches!(revert_mode(true, true, false, Some(&fp), Some(&fp)), Revert::Blocked(r) if r.code == "snap_incomplete"));
        assert!(matches!(revert_mode(true, false, true, None, Some(&fp)), Revert::DiskOnly(r) if r.code == "snap_unknown_hw"));
    }

    #[test]
    fn name_rules() {
        let snap = |n: &str| Snapshot {
            name: n.into(),
            created: 0,
            vm_state_size: 0,
            vm_clock_sec: 0,
            with_ram: false,
            complete: true,
            tpm_saved: false,
            current: false,
            pending: false,
            revert: Revert::Full,
        };
        let ex = [snap("Снимок 1"), snap("a")];
        assert!(validate_name("Перед обновлением, v2", &ex).is_ok());
        for (bad, code) in [("", "snap_name_empty"), ("  ", "snap_name_empty"), (" x", "snap_name_space"), ("123", "snap_name_digits"), ("a", "snap_name_exists"), ("a\nb", "snap_name_chars")] {
            assert_eq!(validate_name(bad, &ex).unwrap_err().code, code, "{bad:?}");
        }
        assert_eq!(validate_name(&"я".repeat(MAX_NAME + 1), &ex).unwrap_err().code, "snap_name_long");
        assert!(validate_name(&"я".repeat(MAX_NAME), &ex).is_ok());
        assert_eq!(suggest_name(&ex, false), "Снимок 2");
        assert_eq!(suggest_name(&ex, true), "Snapshot 1");
    }

    #[test]
    fn errors_are_explained() {
        assert_eq!(explain("Device 'pflash1' is writable but does not support snapshots").code, "snap_efi_raw");
        assert_eq!(explain("State blocked by non-migratable device '0000:00:05.0/vfio'").code, "snap_device");
        let r = explain("State blocked by non-migratable device 'foo'");
        assert!(r.code == "snap_device" && r.en.contains("foo"));
        assert!(explain("vhost-user-fs: migration not supported").ru.contains("virtiofs"));
        assert_eq!(explain("Length mismatch: pc.ram: 0x40000000 in != 0x80000000").code, "snap_incompatible");
        assert_eq!(explain("qemu-img: Could not open 'd.qcow2': Failed to get \"write\" lock").code, "snap_locked");
        assert_eq!(explain("No space left on device").code, "snap_no_space");
        let g = explain("weird");
        assert!(g.code == "snap_error" && g.en.contains("weird") && g.ru.contains("weird"));
    }

    #[test]
    fn config_lists_in_fingerprint() {
        use crate::vm::share::Share;
        use crate::vm::usb::UsbPassthrough;
        use crate::vm::vfio::PciPassthrough;
        let mut cfg = VmConfig::default();
        let saved = {
            let (shares, usb, pci) = config_hw(&cfg);
            Fingerprint { ram_mb: 1024, cpus: 2, shares, usb, pci, ..Default::default() }
        };
        cfg.shares = vec![Share { host: "/srv/a".into(), tag: "a".into(), readonly: true }];
        cfg.usb = vec![UsbPassthrough { vendor: 0x046d, product: 0xc53f, port: Some("1-2".into()), name: String::new() }];
        let (shares, usb, pci) = config_hw(&cfg);
        assert_eq!((shares.as_slice(), usb.as_slice()), (["a=/srv/a,ro".to_string()].as_slice(), ["046d:c53f@1-2".to_string()].as_slice()));
        let now = Fingerprint { shares, usb, pci, ..saved.clone() };
        let Revert::DiskOnly(r) = revert_mode(true, false, true, Some(&saved), Some(&now)) else { panic!() };
        assert!(r.en.contains("shared folders: — → a=/srv/a,ro") && r.en.contains("USB at start: — → 046d:c53f@1-2"), "{}", r.en);
        assert!(matches!(revert_mode(true, true, true, Some(&saved), Some(&now)), Revert::Blocked(_)));
        // metadata written before these fields existed still loads
        let old: Fingerprint = serde_json::from_str(r#"{"ram_mb":1,"cpus":1,"devices":[]}"#).unwrap();
        assert!(old.shares.is_empty() && old.usb.is_empty() && old.pci.is_empty());
        // VFIO: live RAM snapshots / reverts are refused up front
        cfg.pci_passthrough = vec![PciPassthrough { addr: "0000:01:00.0".into(), ..Default::default() }];
        assert_eq!(vfio::blocks(&cfg).live_snapshot.unwrap().code, "vfio_no_live_snapshot");
    }

    #[test]
    fn offline_images_cover_every_writable_drive() {
        // every writable -drive of the argv is snapshotted offline (raw/new EFI vars excepted:
        // they are converted to qcow2 before an offline snapshot, see prepare_vars_offline)
        let cfg = VmConfig { id: format!("snapimgs-{}", std::process::id()), iso: Some("/x.iso".into()), ..Default::default() };
        let fw = crate::vm::caps::Firmware {
            code: "/c.fd".into(),
            code_format: "raw",
            vars: "/v.fd".into(),
            vars_format: "raw",
            secure_boot: false,
            requires_smm: false,
        };
        let caps = Caps {
            qemu: "qemu".into(),
            qemu_img: "qemu-img".into(),
            accel: "kvm",
            cpu_model: "host",
            aio: "threads",
            ovmf: Some(fw),
            ovmf_sb: None,
            swtpm: None,
            display: "gtk",
            vnc: true,
            virgl: false,
            virtio_vga: true,
            audio: "none",
            balloon_fpr: true,
            net: Default::default(),
            perf: Default::default(),
        };
        let args = builder::build(&cfg, &caps, "threads").args;
        let writable: Vec<PathBuf> = args
            .windows(2)
            .filter(|w| w[0] == "-drive" && !w[1].contains("readonly=on"))
            .filter_map(|w| w[1].split(',').find_map(|kv| kv.strip_prefix("file=")).map(|f| PathBuf::from(f.replace(",,", ","))))
            .collect();
        let imgs = offline_images(&cfg);
        assert!(imgs.iter().all(|i| writable.contains(i)), "{imgs:?} ⊄ {writable:?}");
        let missing: Vec<&PathBuf> = writable.iter().filter(|w| !imgs.contains(w)).collect();
        assert!(missing.iter().all(|m| **m == cfg.efi_vars()), "not snapshotted: {missing:?}");
    }

    #[test]
    fn meta_roundtrip_and_pending() {
        let mut cfg = VmConfig::default();
        cfg.id = format!("snapmeta-{}", std::process::id());
        let m = Meta {
            snaps: [("x".to_string(), SnapMeta { created: 7, fingerprint: Some(Fingerprint::default()), tpm: true })].into(),
            current: Some("x".into()),
            pending_loadvm: Some("x".into()),
        };
        let s = serde_json::to_string(&m).unwrap();
        let back: Meta = serde_json::from_str(&s).unwrap();
        assert_eq!(back.pending_loadvm.as_deref(), Some("x"));
        assert!(back.snaps["x"].tpm);
        let empty: Meta = serde_json::from_str("{}").unwrap();
        assert!(empty.snaps.is_empty() && empty.current.is_none());
        // no meta file → nothing pending (builder calls this for every VM)
        assert_eq!(pending_loadvm(&cfg), None);
        assert_eq!(snap_dir(&cfg, "a/b").file_name().unwrap(), "612f62");
    }

    // ---------------------------------------------------------------- real QEMU (#[ignore])
    // XDG_DATA_HOME=$(mktemp -d) XDG_CONFIG_HOME=$(mktemp -d) XDG_RUNTIME_DIR=/tmp/vsX \
    //   cargo test --bin vmforge real_snapshot -- --ignored --test-threads=1

    use crate::vm::manager::Manager;

    /// Real-QEMU tests only run against a throw-away data dir, never the user's VMs.
    fn temp_env() -> bool {
        let tmp = std::env::temp_dir();
        let data = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from);
        let ok = data.as_ref().is_some_and(|d| d.starts_with(&tmp) || d.starts_with("/tmp"))
            && std::env::var_os("XDG_RUNTIME_DIR").is_some();
        if !ok {
            eprintln!("refusing to run: set XDG_DATA_HOME to a temp dir (and a short XDG_RUNTIME_DIR)");
        }
        ok
    }

    struct Off(Manager);
    impl Drop for Off {
        fn drop(&mut self) {
            self.0.shutdown_all();
        }
    }

    fn manager(raw_fw: bool) -> Manager {
        let mut caps = Caps::probe().unwrap();
        caps.display = "none";
        if raw_fw {
            // 2M raw OVMF pair: the vars start as raw and must become qcow2.
            caps.ovmf = Some(crate::vm::caps::Firmware {
                code: "/usr/share/edk2/ovmf/OVMF_CODE.fd".into(),
                code_format: "raw",
                vars: "/usr/share/edk2/ovmf/OVMF_VARS.fd".into(),
                vars_format: "raw",
                secure_boot: false,
                requires_smm: false,
            });
            caps.ovmf_sb = None;
        }
        Manager::new(caps)
    }

    fn small_vm(name: &str) -> VmConfig {
        let mut c = VmConfig::new(name);
        c.disk_gb = 1;
        c.ram_mb = 512;
        c.cpus = 1;
        c.guest = crate::vm::config::GuestKind::Other;
        c.display = crate::vm::config::DisplayMode::Window;
        c.gpu = crate::vm::config::GpuMode::None;
        c.net = crate::vm::config::NetMode::User;
        c
    }

    /// qemu-io on an image of a VM that is off; true when a `read -P` pattern matched.
    fn io_off(img: &Path, cmd: &str) -> bool {
        let out = Command::new("qemu-io").args(["-f", "qcow2", "-c", cmd]).arg(img).output().unwrap();
        let s = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
        out.status.success() && !s.contains("verification failed") && !s.contains("rror")
    }

    /// HMP qemu-io on the running VM's system disk.
    fn io_live(m: &Manager, cfg: &VmConfig, cmd: &str) -> bool {
        let r = m
            .snapshot_access(&cfg.id, false, |q| qmp(q.unwrap(), "human-monitor-command", json!({ "command-line": format!("qemu-io d0 \"{cmd}\"") })))
            .unwrap()
            .unwrap();
        let s = r.as_str().unwrap_or("");
        !s.contains("verification failed") && !s.contains("rror")
    }

    fn ls(m: &Manager, cfg: &VmConfig) -> Listing {
        m.snapshot_access(&cfg.id, false, |q| list(cfg, &m.caps, q)).unwrap().unwrap()
    }
    fn op(m: &Manager, cfg: &VmConfig, f: fn(&VmConfig, &Caps, Live, &str, &mut dyn FnMut(f32)) -> Result<Outcome, Reason>, name: &str) -> Result<Outcome, Reason> {
        m.snapshot_access(&cfg.id, true, |q| f(cfg, &m.caps, q, name, &mut |_| {})).unwrap()
    }

    /// UEFI VM (host firmware, qcow2 vars) with TPM: disk snapshots off, RAM snapshots live,
    /// RAM snapshot reverted off and resumed with -loadvm, TPM copy restored, cleanup.
    #[test]
    #[ignore]
    fn real_snapshot_off_and_live() {
        if !temp_env() {
            return;
        }
        let m = manager(false);
        let _off = Off(m.clone());
        let mut c = small_vm("snap-test");
        c.tpm = m.caps.swtpm.is_some();
        m.create(&c).unwrap();
        assert!(c.uefi && is_qcow2(&c.efi_vars()), "UEFI VM with qcow2 vars");

        // --- off: disk-only snapshot on disk + EFI vars, revert restores content
        assert!(io_off(&c.disk(), "write -P 0xaa 0 64k"));
        if c.tpm {
            create_private_dir(&c.tpm_dir()).unwrap();
            std::fs::write(c.tpm_dir().join("tpm2-00.permall"), b"state-A").unwrap();
        }
        let l = ls(&m, &c);
        assert!(!l.live && l.create_blocker.is_none() && l.items.is_empty());
        op(&m, &c, create, "off1").unwrap();
        assert_eq!(op(&m, &c, create, "off1").unwrap_err().code, "snap_name_exists");
        let l = ls(&m, &c);
        let s = &l.items[0];
        assert!(s.name == "off1" && !s.with_ram && s.complete && s.current && s.revert == Revert::Full, "{s:?}");
        assert_eq!(s.tpm_saved, c.tpm);
        assert_eq!(image_info(&m.caps, &c.efi_vars()).unwrap().0.len(), 1, "EFI vars snapshotted too");
        assert!(io_off(&c.disk(), "write -P 0xbb 0 64k"));
        if c.tpm {
            std::fs::write(c.tpm_dir().join("tpm2-00.permall"), b"state-B").unwrap();
        }
        let o = op(&m, &c, revert, "off1").unwrap();
        assert!(o.notes.is_empty() && o.disk_gb.is_none(), "{o:?}");
        assert!(io_off(&c.disk(), "read -P 0xaa 0 64k"), "disk reverted");
        if c.tpm {
            assert_eq!(std::fs::read(c.tpm_dir().join("tpm2-00.permall")).unwrap(), b"state-A");
            std::fs::remove_file(c.tpm_dir().join("tpm2-00.permall")).unwrap(); // let swtpm start fresh
        }

        // --- live: RAM snapshot, live revert, live delete
        m.start(&c).unwrap();
        let l = ls(&m, &c);
        assert!(l.live && l.create_blocker.is_none(), "{:?}", l.create_blocker);
        assert!(matches!(&l.items[0].revert, Revert::Blocked(r) if r.code == "snap_no_ram"));
        std::thread::sleep(Duration::from_secs(1));
        let mut seen = 0.0;
        m.snapshot_access(&c.id, true, |q| create(&c, &m.caps, q, "live1", &mut |p| seen = p)).unwrap().unwrap();
        assert_eq!(seen, 1.0);
        let l = ls(&m, &c);
        let s = l.items.iter().find(|s| s.name == "live1").unwrap();
        assert!(s.with_ram && s.vm_state_size > 0 && s.complete && s.current && s.revert == Revert::Full, "{s:?}");
        assert!(!l.items.iter().find(|s| s.name == "off1").unwrap().current);
        assert!(io_live(&m, &c, "write -P 0xcc 0 64k") && io_live(&m, &c, "read -P 0xcc 0 64k"));
        assert_eq!(op(&m, &c, revert, "off1").unwrap_err().code, "snap_no_ram");
        op(&m, &c, revert, "live1").unwrap();
        assert_eq!(m.state(&c.id), crate::vm::manager::RunState::Running);
        assert!(io_live(&m, &c, "read -P 0xaa 0 64k"), "disk reverted live");
        op(&m, &c, create, "live2").unwrap();
        op(&m, &c, delete, "live2").unwrap();
        assert!(!ls(&m, &c).items.iter().any(|s| s.name == "live2"));
        // paused VM: snapshot keeps it paused
        m.pause(&c.id).unwrap();
        op(&m, &c, create, "paused").unwrap();
        assert_eq!(m.state(&c.id), crate::vm::manager::RunState::Paused);
        op(&m, &c, delete, "paused").unwrap();
        m.force_off(&c.id).unwrap();

        // --- off: the RAM snapshot fits the config → disks now, RAM at next start (-loadvm)
        let l = ls(&m, &c);
        let s = l.items.iter().find(|s| s.name == "live1").unwrap();
        assert_eq!(s.revert, Revert::Resume, "QMP fingerprint == config fingerprint");
        assert!(io_off(&c.disk(), "write -P 0xdd 0 64k"));
        let o = op(&m, &c, revert, "live1").unwrap();
        assert_eq!(o.notes[0].code, "snap_resume");
        assert!(io_off(&c.disk(), "read -P 0xaa 0 64k"));
        assert_eq!(pending_loadvm(&c).as_deref(), Some("live1"));
        assert!(ls(&m, &c).items.iter().find(|s| s.name == "live1").unwrap().pending);
        let args = builder::build(&c, &m.caps, m.caps.aio).args;
        assert!(args.iter().any(|a| a == "-S"));
        let notes = m.start(&c).unwrap();
        assert!(!notes.iter().any(|n| n.code == "snap_resume_failed"), "{notes:?}");
        assert_eq!(pending_loadvm(&c), None, "consumed by a successful start");
        assert_eq!(m.state(&c.id), crate::vm::manager::RunState::Running);
        m.force_off(&c.id).unwrap();

        // --- off: changed hardware → disk-only revert with a reason
        let mut big = c.clone();
        big.ram_mb = 768;
        let l = ls(&m, &big);
        let s = l.items.iter().find(|s| s.name == "live1").unwrap();
        assert!(matches!(&s.revert, Revert::DiskOnly(r) if r.code == "snap_hw_changed" && r.en.contains("512 → 768")), "{:?}", s.revert);
        let o = op(&m, &big, revert, "live1").unwrap();
        assert_eq!(o.notes[0].code, "snap_disk_only");
        assert_eq!(pending_loadvm(&c), None);

        for n in ["off1", "live1"] {
            op(&m, &c, delete, n).unwrap();
        }
        assert_eq!(op(&m, &c, delete, "off1").unwrap_err().code, "snap_not_found");
        assert!(ls(&m, &c).items.is_empty());
        assert!(image_info(&m.caps, &c.efi_vars()).unwrap().0.is_empty());
        assert!(load_meta(&c).snaps.is_empty());
        m.delete(&c).unwrap();
    }

    /// Raw OVMF vars: new VMs get qcow2 vars; a legacy VM with raw vars and no template marker
    /// is converted by an offline snapshot without the manager resetting the vars afterwards;
    /// the live RAM snapshot then covers pflash1 as well.
    #[test]
    #[ignore]
    fn real_snapshot_raw_efi_vars() {
        if !temp_env() || !Path::new("/usr/share/edk2/ovmf/OVMF_VARS.fd").exists() {
            return;
        }
        let m = manager(true);
        let _off = Off(m.clone());
        let c = small_vm("snap-raw");
        m.create(&c).unwrap();
        assert!(is_qcow2(&c.efi_vars()), "ensure_efi_vars converts the raw template copy");

        // legacy VM: raw vars, no marker
        std::fs::copy("/usr/share/edk2/ovmf/OVMF_VARS.fd", c.efi_vars()).unwrap();
        std::fs::remove_file(c.dir().join("efivars.template")).unwrap();
        assert!(!is_qcow2(&c.efi_vars()));
        op(&m, &c, create, "before").unwrap();
        assert!(is_qcow2(&c.efi_vars()));
        assert_eq!(image_info(&m.caps, &c.efi_vars()).unwrap().0.len(), 1);
        assert!(m.ensure_efi_vars(&c).unwrap().is_none(), "no EFI reset after the conversion");
        assert_eq!(image_info(&m.caps, &c.efi_vars()).unwrap().0.len(), 1, "vars kept their snapshot");

        let notes = m.start(&c).unwrap();
        assert!(!notes.iter().any(|n| n.code == "efi_reset"), "{notes:?}");
        std::thread::sleep(Duration::from_millis(500));
        op(&m, &c, create, "live").unwrap();
        let vars_snaps = m
            .snapshot_access(&c.id, false, |q| live_nodes(q.unwrap()))
            .unwrap()
            .unwrap()
            .into_iter()
            .find(|n| n.device == VARS_DRIVE)
            .unwrap()
            .snaps;
        assert_eq!(vars_snaps.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["before", "live"]);
        op(&m, &c, revert, "live").unwrap();
        m.force_off(&c.id).unwrap();
        m.delete(&c).unwrap();
    }
}
