//! Stage 5: shared folders (host directory → guest).
//!
//! Primary backend: **virtio-fs** — one unprivileged `virtiofsd` per share (vhost-user socket in
//! the VM run dir), a `vhost-user-fs-pci` device on its own `pcie-root-port` so it can be
//! hot-plugged / unplugged. vhost-user needs *shared* guest RAM (`memory-backend-memfd,share=on`,
//! vm::perf::memory_args `shared`), and memfd RAM gets no THP here (bench: memlat +33 %), so RAM is
//! only shared while the VM has shares at boot. Hugepage-backed RAM is memfd `share=on` already, so
//! hugepages and virtio-fs combine; the balloon keeps working (discards punch holes in the memfd).
//!
//! Fallback: **virtio-9p** (`-fsdev local,security_model=none`) when virtiofsd is missing/too old,
//! QEMU lacks `vhost-user-fs-pci` or `memory-backend-memfd`, or virtiofsd fails to start. 9p cannot
//! be hot-plugged (QMP has no fsdev_add) and Windows has no 9p driver.
//!
//! Daemon lifetime: started before QEMU (QEMU connects to the socket at startup), exits by itself
//! when QEMU disconnects; `Live::stop` (also on drop) kills + reaps whatever is left. Pid files in
//! the run dir let a later start kill daemons a crashed VMForge left behind.

use super::builder::esc;
use super::caps::Caps;
use super::config::{GuestKind, VmConfig};
use super::settings::Reason;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// At most this many shares per VM (and root ports reserved for them).
pub const MAX_SHARES: usize = 8;
/// virtio-fs tag limit (QEMU rejects longer tags); used for 9p mount tags too.
pub const MAX_TAG: usize = 36;
/// Extra (empty) root ports reserved at boot for shares hot-added later.
pub const HOT_SPARE: usize = 2;
/// `chassis` numbers of our pcie-root-ports are `CHASSIS_BASE + port` (64..=71). Other modules
/// adding root ports (VFIO, USB) must pick chassis numbers outside this range.
pub const CHASSIS_BASE: usize = 64;
/// virtqueue size of vhost-user-fs-pci (virtiofs docs; QEMU's default 128 limits throughput).
const QUEUE_SIZE: u32 = 1024;
/// How long a guest gets to release a hot-unplugged device (Linux pciehp waits 5 s itself).
const UNPLUG_WAIT: Duration = Duration::from_secs(15);

/// One shared folder (persisted in vm.toml as `[[shares]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Share {
    /// Host directory (absolute).
    pub host: PathBuf,
    /// Mount tag the guest uses (`mount -t virtiofs <tag> /mnt/x`).
    pub tag: String,
    /// Guest cannot modify anything.
    pub readonly: bool,
}

/// How the shares reach the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Backend {
    /// No shares (or none possible).
    #[default]
    None,
    Virtiofs,
    NineP,
}

// ------------------------------------------------------------------------------------- Caps

/// Host facts for shared folders. Not part of `Caps` (probed lazily, only for VMs with shares):
/// see `host_caps`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShareCaps {
    /// Rust virtiofsd (≥ 1.0: `--shared-dir`, `--sandbox`); the old C daemon is not used.
    pub virtiofsd: Option<PathBuf>,
    /// `virtiofsd --version`, e.g. "1.15.0".
    pub virtiofsd_version: String,
    /// virtiofsd flags (older releases lack some of them).
    pub vfsd_readonly: bool,
    pub vfsd_inode_fh: bool,
    pub vfsd_announce_submounts: bool,
    pub vfsd_uid_map: bool,
    /// QEMU has `vhost-user-fs-pci`.
    pub vhost_user_fs: bool,
    /// QEMU has `virtio-9p-pci` (and so `-fsdev`).
    pub virtio_9p: bool,
}

/// Where distributions install virtiofsd (Fedora/RHEL, Arch, Debian/Ubuntu, manual builds).
const VIRTIOFSD_PATHS: &[&str] = &[
    "/usr/libexec/virtiofsd",
    "/usr/lib/virtiofsd",
    "/usr/lib/qemu/virtiofsd",
    "/usr/local/libexec/virtiofsd",
    "/usr/local/bin/virtiofsd",
];

fn output(cmd: &Path, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map(|o| {
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            s
        })
        .unwrap_or_default()
}

impl ShareCaps {
    pub fn probe(qemu: &Path) -> Self {
        let mut c = Self::default();
        let mut cands: Vec<PathBuf> = VIRTIOFSD_PATHS.iter().map(PathBuf::from).collect();
        if let Some(p) = std::env::var_os("PATH") {
            cands.extend(std::env::split_paths(&p).map(|d| d.join("virtiofsd")));
        }
        for p in cands.into_iter().filter(|p| p.is_file()) {
            let help = output(&p, &["--help"]);
            if !(help.contains("--shared-dir") && help.contains("--sandbox")) {
                continue; // C virtiofsd (QEMU < 8) or something else
            }
            c.vfsd_readonly = help.contains("--readonly");
            c.vfsd_inode_fh = help.contains("--inode-file-handles");
            c.vfsd_announce_submounts = help.contains("--announce-submounts");
            c.vfsd_uid_map = help.contains("--uid-map");
            c.virtiofsd_version = output(&p, &["--version"]).split_whitespace().nth(1).unwrap_or("").to_string();
            c.virtiofsd = Some(p);
            break;
        }
        let devs = output(qemu, &["-device", "help"]);
        c.vhost_user_fs = devs.contains("\"vhost-user-fs-pci\"");
        c.virtio_9p = devs.contains("\"virtio-9p-pci\"");
        c
    }
}

static CAPS: Mutex<Option<HashMap<PathBuf, ShareCaps>>> = Mutex::new(None);

/// `ShareCaps` for this QEMU, probed once per process (~30 ms, only for VMs that have shares).
pub fn host_caps(qemu: &Path) -> ShareCaps {
    let mut g = CAPS.lock().unwrap_or_else(|e| e.into_inner());
    g.get_or_insert_with(HashMap::new).entry(qemu.to_path_buf()).or_insert_with(|| ShareCaps::probe(qemu)).clone()
}

/// Pre-seed the cache (tests use a fake QEMU path so no probe runs).
pub fn seed_caps(qemu: &Path, c: ShareCaps) {
    CAPS.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new).insert(qemu.to_path_buf(), c);
}

// ------------------------------------------------------------------------------- Validation

/// Tag: 1..=36 bytes of `[A-Za-z0-9_.-]` (QEMU option syntax, fstab, Windows service args).
pub fn validate_tag(tag: &str) -> Result<(), Reason> {
    if tag.is_empty() || tag.len() > MAX_TAG || !tag.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
        return Err(Reason::new(
            "share_tag",
            format!("Метка папки: 1–{MAX_TAG} символов (латиница, цифры, _ - .)."),
            format!("Share tag: 1–{MAX_TAG} characters (letters, digits, _ - .)."),
        ));
    }
    Ok(())
}

/// Host path: existing directory, not `/`, not the VMForge data root (or inside it — the guest
/// could rewrite its own disk image). Returns the canonical path.
pub fn validate_path(p: &Path, data_root: &Path) -> Result<PathBuf, Reason> {
    if !p.is_absolute() {
        return Err(Reason::new("share_path", "Укажите полный путь к папке.", "Use an absolute folder path."));
    }
    let c = std::fs::canonicalize(p).map_err(|_| {
        Reason::new("share_missing", format!("Папка не найдена: {}", p.display()), format!("Folder not found: {}", p.display()))
    })?;
    if !c.is_dir() {
        return Err(Reason::new("share_not_dir", format!("Это не папка: {}", p.display()), format!("Not a folder: {}", p.display())));
    }
    if c.parent().is_none() {
        return Err(Reason::new("share_root", "Нельзя открыть гостю весь корень /.", "The whole root / cannot be shared."));
    }
    let root = std::fs::canonicalize(data_root).unwrap_or_else(|_| data_root.to_path_buf());
    if c.starts_with(&root) {
        return Err(Reason::new(
            "share_data_root",
            "Нельзя открыть гостю папку данных VMForge (диски ВМ).",
            "The VMForge data folder (VM disks) cannot be shared.",
        ));
    }
    Ok(c)
}

/// Check a share list: count, tags (valid, unique), paths. Only entries that are new or changed
/// versus `old` get the filesystem check, so a folder that vanished does not block other edits.
pub fn validate_change(old: &[Share], new: &[Share], data_root: &Path) -> Result<(), Reason> {
    if new.len() > MAX_SHARES {
        return Err(Reason::new(
            "share_count",
            format!("Не больше {MAX_SHARES} общих папок."),
            format!("At most {MAX_SHARES} shared folders."),
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for s in new {
        validate_tag(&s.tag)?;
        if !seen.insert(s.tag.as_str()) {
            return Err(Reason::new(
                "share_tag_dup",
                format!("Метка «{}» уже используется.", s.tag),
                format!("Tag \"{}\" is already used.", s.tag),
            ));
        }
        if !old.contains(s) {
            validate_path(&s.host, data_root)?;
        }
    }
    Ok(())
}

/// A free, valid tag derived from the folder name ("My Docs" → "my-docs", "my-docs-2", …).
pub fn suggest_tag(host: &Path, existing: &[Share]) -> String {
    let name = host.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut base: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '.') { c.to_ascii_lowercase() } else { '-' })
        .collect();
    base = base.split('-').filter(|s| !s.is_empty()).collect::<Vec<_>>().join("-");
    base.truncate(MAX_TAG - 3);
    let base = base.trim_matches(|c| c == '-' || c == '.').to_string();
    let base = if base.is_empty() { "share".to_string() } else { base };
    let taken = |t: &str| existing.iter().any(|s| s.tag == t);
    let mut t = base.clone();
    let mut n = 2;
    while taken(&t) {
        t = format!("{base}-{n}");
        n += 1;
    }
    t
}

// ------------------------------------------------------------------------------------- Plan

/// What the argv contains for the VM's shares (computed identically by builder and manager).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub backend: Backend,
    /// Guest RAM must be `memory-backend-memfd,share=on` (vm::perf::memory_args `shared`).
    pub shared_ram: bool,
    /// pcie-root-ports reserved (virtio-fs only): boot shares + `HOT_SPARE`, ≤ `MAX_SHARES`.
    pub ports: usize,
    /// (port or 9p index, share) for every share in the argv.
    pub items: Vec<(usize, Share)>,
    pub notes: Vec<Reason>,
}

/// Plan for this VM. `force_9p`: virtio-fs failed at this start (manager fallback, `Opts::share_9p`).
pub fn plan(cfg: &VmConfig, caps: &Caps, force_9p: bool) -> Plan {
    if cfg.shares.is_empty() {
        return Plan::default();
    }
    plan_with(cfg, caps.perf.memfd, &host_caps(&caps.qemu), force_9p, &super::config::data_root())
}

/// Backend for a guest, with the reason when it is not virtio-fs.
pub fn choose(guest: GuestKind, memfd: bool, sc: &ShareCaps, any_readonly: bool, force_9p: bool) -> (Backend, Option<Reason>) {
    let why = if force_9p {
        Some(Reason::new(
            "share_virtiofs_failed",
            "virtiofs не запустился",
            "virtiofs failed to start",
        ))
    } else if sc.virtiofsd.is_none() {
        Some(Reason::new(
            "share_no_virtiofsd",
            "virtiofsd не установлен (Fedora: sudo dnf install virtiofsd)",
            "virtiofsd is not installed (Fedora: sudo dnf install virtiofsd)",
        ))
    } else if any_readonly && !sc.vfsd_readonly {
        Some(Reason::new("share_old_virtiofsd", "virtiofsd слишком старый (нет --readonly)", "virtiofsd is too old (no --readonly)"))
    } else if !sc.vhost_user_fs {
        Some(Reason::new("share_no_vhost_user_fs", "QEMU без vhost-user-fs-pci", "QEMU lacks vhost-user-fs-pci"))
    } else if !memfd {
        Some(Reason::new("share_no_memfd", "QEMU без memory-backend-memfd", "QEMU lacks memory-backend-memfd"))
    } else {
        None
    };
    let Some(why) = why else { return (Backend::Virtiofs, None) };
    if guest == GuestKind::Windows {
        return (
            Backend::None,
            Some(Reason::new(
                "share_windows_no_virtiofs",
                format!("Общие папки отключены: {} — а для Windows есть только драйвер virtio-fs", why.ru),
                format!("Shared folders are off: {} — Windows only has a virtio-fs driver", why.en),
            )),
        );
    }
    if sc.virtio_9p {
        return (
            Backend::NineP,
            Some(Reason::new(
                "share_9p",
                format!("{} — общие папки через virtio-9p (медленнее, без подключения на ходу)", why.ru),
                format!("{} — shared folders use virtio-9p (slower, no hot-plug)", why.en),
            )),
        );
    }
    (
        Backend::None,
        Some(Reason::new(
            "share_unavailable",
            format!("Общие папки отключены: {}, а virtio-9p в QEMU нет", why.ru),
            format!("Shared folders are off: {}, and QEMU has no virtio-9p", why.en),
        )),
    )
}

pub fn plan_with(cfg: &VmConfig, memfd: bool, sc: &ShareCaps, force_9p: bool, data_root: &Path) -> Plan {
    let mut p = Plan::default();
    let mut seen = std::collections::HashSet::new();
    let mut valid = Vec::new();
    for s in &cfg.shares {
        let ok = validate_tag(&s.tag).and_then(|_| validate_path(&s.host, data_root).map(|_| ()));
        match ok {
            Ok(()) if valid.len() < MAX_SHARES && seen.insert(s.tag.clone()) => valid.push(s.clone()),
            Ok(()) => p.notes.push(Reason::new(
                "share_skipped",
                format!("Общая папка «{}» пропущена (повтор метки или больше {MAX_SHARES})", s.tag),
                format!("Shared folder \"{}\" skipped (duplicate tag or more than {MAX_SHARES})", s.tag),
            )),
            Err(r) => p.notes.push(Reason::new(
                "share_skipped",
                format!("Общая папка «{}» пропущена: {}", s.tag, r.ru),
                format!("Shared folder \"{}\" skipped: {}", s.tag, r.en),
            )),
        }
    }
    if valid.is_empty() {
        return p;
    }
    let (backend, why) = choose(cfg.guest, memfd, sc, valid.iter().any(|s| s.readonly), force_9p);
    p.notes.extend(why);
    p.backend = backend;
    match backend {
        Backend::Virtiofs => {
            p.shared_ram = true;
            p.ports = (valid.len() + HOT_SPARE).min(MAX_SHARES);
            p.items = valid.into_iter().enumerate().collect();
        }
        Backend::NineP => p.items = valid.into_iter().enumerate().collect(),
        Backend::None => {}
    }
    p
}

/// vhost-user socket of share port `port`.
pub fn socket(run_dir: &Path, port: usize) -> PathBuf {
    run_dir.join(format!("fs{port}.sock"))
}
fn port_id(p: usize) -> String {
    format!("vmf-fsp{p}")
}
fn dev_id(p: usize) -> String {
    format!("vmf-fs{p}")
}
fn chr_id(p: usize) -> String {
    format!("vmf-fschr{p}")
}

/// QEMU args for the plan (memory backend not included: vm::perf::memory_args `shared`).
pub fn args(p: &Plan, run_dir: &Path) -> Vec<String> {
    let mut a = Vec::new();
    match p.backend {
        Backend::Virtiofs => {
            // Root ports first (hot-plug slots), no I/O window: virtio-fs only has MMIO BARs.
            for port in 0..p.ports {
                a.push("-device".into());
                a.push(format!("pcie-root-port,id={},bus=pcie.0,chassis={},io-reserve=0", port_id(port), CHASSIS_BASE + port));
            }
            for (port, s) in &p.items {
                a.push("-chardev".into());
                a.push(format!("socket,id={},path={}", chr_id(*port), esc(socket(run_dir, *port).display())));
                a.push("-device".into());
                a.push(format!(
                    "vhost-user-fs-pci,id={},chardev={},tag={},bus={},queue-size={QUEUE_SIZE}",
                    dev_id(*port),
                    chr_id(*port),
                    s.tag,
                    port_id(*port)
                ));
            }
        }
        Backend::NineP => {
            for (i, s) in &p.items {
                a.push("-fsdev".into());
                a.push(format!(
                    "local,id=vmf-9p{i},path={},security_model=none,multidevs=remap{}",
                    esc(s.host.display()),
                    if s.readonly { ",readonly=on" } else { "" }
                ));
                a.push("-device".into());
                a.push(format!("virtio-9p-pci,id=vmf-9pdev{i},fsdev=vmf-9p{i},mount_tag={}", s.tag));
            }
        }
        Backend::None => {}
    }
    a
}

// ---------------------------------------------------------------------------------- Daemons

/// `--sandbox namespace` failed once in this process (user namespaces disabled) → use `none`.
static NO_NAMESPACE: AtomicBool = AtomicBool::new(false);

fn uid_gid() -> (u32, u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").map(|m| (m.uid(), m.gid())).unwrap_or((0, 0))
    }
    #[cfg(not(unix))]
    (0, 0)
}

/// virtiofsd argv (without the binary).
///
/// Unprivileged: `--sandbox namespace` puts the daemon in a user + mount namespace (pivot_root
/// into the shared dir) — `chroot` needs root, `none` has no jail. Our uid/gid are mapped 1:1
/// into the namespace: without a map every file shows up as `nobody` (65534) in the guest; with
/// `:0:<uid>:1:` they show up as root and a guest user with the host's uid cannot write. With
/// the identity map the guest sees the host owner, and files the guest creates (as any user)
/// belong to the host user. (virtiofsd then logs that it cannot become root — harmless.)
/// `--cache auto`: close-to-open consistency, the host may change files under the guest.
pub fn daemon_args(sc: &ShareCaps, s: &Share, sock: &Path, namespace: bool) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "--shared-dir".into(),
        s.host.display().to_string(),
        "--socket-path".into(),
        sock.display().to_string(),
        "--cache".into(),
        "auto".into(),
        "--log-level".into(),
        "warn".into(),
    ];
    if namespace {
        a.extend(["--sandbox".into(), "namespace".into()]);
        let (uid, gid) = uid_gid();
        if uid != 0 && sc.vfsd_uid_map {
            a.extend(["--uid-map".into(), format!(":{uid}:{uid}:1:"), "--gid-map".into(), format!(":{gid}:{gid}:1:")]);
        }
    } else {
        a.extend(["--sandbox".into(), "none".into()]);
    }
    // Unprivileged daemons cannot open file handles (CAP_DAC_READ_SEARCH); skip the probe + warning.
    if sc.vfsd_inode_fh && uid_gid().0 != 0 {
        a.push("--inode-file-handles=never".into());
    }
    if sc.vfsd_announce_submounts {
        a.push("--announce-submounts".into());
    }
    if s.readonly {
        a.push("--readonly".into());
    }
    a
}

#[cfg(unix)]
fn send_kill(pid: u32) {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    // SAFETY: plain syscall wrapper; pid comes from our own pid file and was checked to be virtiofsd.
    unsafe {
        kill(pid as i32, 9);
    }
}
#[cfg(not(unix))]
fn send_kill(_pid: u32) {}

/// Kill virtiofsd processes a crashed VMForge left for this run dir (pid files `fs<N>.pid`),
/// unless the VM's QEMU still answers on its QMP socket (an orphaned VM keeps its shares).
pub fn kill_stale(run_dir: &Path) {
    let Ok(rd) = std::fs::read_dir(run_dir) else { return };
    #[cfg(unix)]
    if std::os::unix::net::UnixStream::connect(run_dir.join("qmp.sock")).is_ok() {
        return;
    }
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !(name.starts_with("fs") && name.ends_with(".pid")) {
            continue;
        }
        if let Some(pid) = std::fs::read_to_string(e.path()).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
            let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            let cmd = String::from_utf8_lossy(&cmd);
            if cmd.contains("virtiofsd") && cmd.contains(&*run_dir.to_string_lossy()) {
                send_kill(pid);
            }
        }
        let _ = std::fs::remove_file(e.path());
    }
}

fn log_tail(p: &Path) -> String {
    let s = std::fs::read_to_string(p).unwrap_or_default();
    let lines: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(5)..].join("\n")
}

fn wait_or_kill(c: &mut Child, t: Duration) {
    let end = Instant::now() + t;
    while Instant::now() < end {
        match c.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    let _ = c.kill();
    let _ = c.wait();
}

/// Start one virtiofsd and wait for its socket. Falls back from `namespace` to `none` once.
fn spawn_daemon(sc: &ShareCaps, s: &Share, run_dir: &Path, log_dir: &Path, port: usize, notes: &mut Vec<Reason>) -> Result<Child, Reason> {
    let bin = sc.virtiofsd.as_ref().ok_or_else(|| Reason::new("share_no_virtiofsd", "virtiofsd не найден", "virtiofsd not found"))?;
    let sock = socket(run_dir, port);
    let log = log_dir.join(format!("virtiofsd-fs{port}.log"));
    let mut last = String::new();
    for namespace in [true, false] {
        if namespace && NO_NAMESPACE.load(Ordering::Relaxed) {
            continue;
        }
        let _ = std::fs::remove_file(&sock);
        let f = std::fs::File::create(&log).map_err(|e| Reason::other(format!("virtiofsd log: {e}")))?;
        let mut c = Command::new(bin)
            .args(daemon_args(sc, s, &sock, namespace))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(f)
            .spawn()
            .map_err(|e| Reason::other(format!("virtiofsd: {e}")))?;
        let end = Instant::now() + Duration::from_secs(5);
        let mut alive = true;
        while Instant::now() < end {
            if sock.exists() {
                let _ = std::fs::write(run_dir.join(format!("fs{port}.pid")), c.id().to_string());
                return Ok(c);
            }
            if !matches!(c.try_wait(), Ok(None)) {
                alive = false;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if alive {
            let _ = c.kill();
        }
        let _ = c.wait();
        last = log_tail(&log);
        if namespace {
            // user namespaces disabled (sysctl / container): the unsandboxed daemon still only
            // serves the shared dir, but without the mount-namespace jail
            NO_NAMESPACE.store(true, Ordering::Relaxed);
            notes.push(Reason::new(
                "share_no_sandbox",
                "virtiofsd запущен без песочницы (пространства имён пользователя недоступны)",
                "virtiofsd runs without a sandbox (user namespaces are unavailable)",
            ));
        }
    }
    Err(Reason::new(
        "share_daemon_failed",
        format!("virtiofsd не запустился для «{}»: {last}", s.tag),
        format!("virtiofsd failed to start for \"{}\": {last}", s.tag),
    ))
}

// ------------------------------------------------------------------------------------- Live

struct Slot {
    share: Share,
    daemon: Option<Child>,
    /// device_del sent, guest has not released the device yet.
    removing: bool,
}

/// What may change on a VM's shares right now (`None` = allowed).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Locks {
    pub add: Option<Reason>,
    pub remove: Option<Reason>,
}

/// Lock reasons while the VM is off (static host facts only).
pub fn locks_off(cfg: &VmConfig, caps: &Caps) -> Locks {
    let sc = host_caps(&caps.qemu);
    let (b, why) = choose(cfg.guest, caps.perf.memfd, &sc, false, false);
    Locks { add: (b == Backend::None).then(|| why.unwrap_or_else(unavailable)), remove: None }
}

fn unavailable() -> Reason {
    Reason::new("share_unavailable", "Общие папки недоступны.", "Shared folders are unavailable.")
}

/// Shares of a running VM: the backend in use, virtiofsd daemons and hot-plug slots.
pub struct Live {
    pub backend: Backend,
    pub shared_ram: bool,
    /// Index = root port (virtio-fs) or 9p index.
    slots: Vec<Option<Slot>>,
    sc: ShareCaps,
    run_dir: PathBuf,
    log_dir: PathBuf,
    guest: GuestKind,
    /// Notes from starting the daemons (sandbox fallback); see `take_notes`.
    notes: Vec<Reason>,
    /// How long `remove` waits for the guest (`UNPLUG_WAIT`; shorter in tests).
    unplug_wait: Duration,
}

type QmpFn<'a> = dyn FnMut(&str, Value) -> Result<Value, String> + 'a;

impl Live {
    /// No shares.
    pub fn none() -> Self {
        Self {
            backend: Backend::None,
            shared_ram: false,
            slots: Vec::new(),
            sc: ShareCaps::default(),
            run_dir: PathBuf::new(),
            log_dir: PathBuf::new(),
            guest: GuestKind::Linux,
            notes: Vec::new(),
            unplug_wait: UNPLUG_WAIT,
        }
    }

    /// Start the daemons for `plan(cfg, caps, force_9p)` — call before spawning QEMU, after the
    /// run dir exists. Err only when a virtiofsd failed: retry with `force_9p` (the reason is the
    /// note to show).
    pub fn start(cfg: &VmConfig, caps: &Caps, force_9p: bool) -> Result<Self, Reason> {
        let p = plan(cfg, caps, force_9p);
        if p.backend == Backend::None {
            return Ok(Self::none());
        }
        Self::start_plan(&p, &host_caps(&caps.qemu), &cfg.run_dir(), &cfg.dir(), cfg.guest)
    }

    pub fn start_plan(p: &Plan, sc: &ShareCaps, run_dir: &Path, log_dir: &Path, guest: GuestKind) -> Result<Self, Reason> {
        kill_stale(run_dir);
        let mut l = Self {
            backend: p.backend,
            shared_ram: p.shared_ram,
            slots: Vec::new(),
            sc: sc.clone(),
            run_dir: run_dir.to_path_buf(),
            log_dir: log_dir.to_path_buf(),
            guest,
            notes: Vec::new(),
            unplug_wait: UNPLUG_WAIT,
        };
        let n = if p.backend == Backend::Virtiofs { p.ports } else { p.items.len() };
        l.slots.resize_with(n, || None);
        for (i, s) in &p.items {
            let daemon = if p.backend == Backend::Virtiofs {
                Some(spawn_daemon(sc, s, run_dir, log_dir, *i, &mut l.notes)?) // drop(l) kills the others
            } else {
                None
            };
            l.slots[*i] = Some(Slot { share: s.clone(), daemon, removing: false });
        }
        Ok(l)
    }

    pub fn take_notes(&mut self) -> Vec<Reason> {
        std::mem::take(&mut self.notes)
    }

    /// Shares currently attached (in port order).
    pub fn shares(&self) -> Vec<Share> {
        self.slots.iter().flatten().filter(|s| !s.removing).map(|s| s.share.clone()).collect()
    }

    /// Pids of running virtiofsd daemons.
    pub fn daemon_pids(&mut self) -> Vec<u32> {
        self.slots
            .iter_mut()
            .flatten()
            .filter_map(|s| s.daemon.as_mut())
            .filter_map(|c| matches!(c.try_wait(), Ok(None)).then(|| c.id()))
            .collect()
    }

    /// Live-change locks. `paused`: the guest cannot answer hot-plug requests.
    pub fn locks(&self, paused: bool) -> Locks {
        let power_off = |code, ru: &str, en: &str| Some(Reason::new(code, ru, en));
        match self.backend {
            Backend::None if !self.shared_ram => {
                let r = power_off(
                    "share_needs_restart",
                    "Перезапустите ВМ, чтобы подключить первую общую папку: память ВМ должна стать общей (memfd).",
                    "Restart the VM to attach the first shared folder: VM memory has to become shared (memfd).",
                );
                Locks { add: r.clone(), remove: r }
            }
            Backend::NineP => {
                let r = power_off(
                    "share_9p_cold",
                    "Выключите ВМ, чтобы изменить общие папки (virtio-9p не подключается на ходу).",
                    "Power off the VM to change shared folders (virtio-9p cannot be hot-plugged).",
                );
                Locks { add: r.clone(), remove: r }
            }
            _ if paused => {
                let r = power_off(
                    "share_paused",
                    "Возобновите ВМ: гость должен подтвердить подключение/отключение папки.",
                    "Resume the VM: the guest has to acknowledge attaching/detaching a folder.",
                );
                Locks { add: r.clone(), remove: r }
            }
            _ => Locks {
                add: self.free_port().is_none().then(|| {
                    Reason::new(
                        "share_no_port",
                        "Свободные слоты закончились — перезапустите ВМ, чтобы подключить ещё папку.",
                        "No free slots left — restart the VM to attach another folder.",
                    )
                }),
                remove: None,
            },
        }
    }

    fn free_port(&self) -> Option<usize> {
        self.slots.iter().position(|s| s.is_none())
    }

    /// Finish removals the guest has completed since (`removing` slots whose device is gone).
    fn reap_removed(&mut self, qmp: &mut QmpFn) {
        if !self.slots.iter().flatten().any(|s| s.removing) {
            return;
        }
        let present = peripherals(qmp);
        for (port, slot) in self.slots.iter_mut().enumerate() {
            if slot.as_ref().is_some_and(|s| s.removing) && present.as_ref().is_some_and(|p| !p.contains(&dev_id(port))) {
                let _ = qmp("chardev-remove", json!({ "id": chr_id(port) }));
                if let Some(mut c) = slot.take().and_then(|s| s.daemon) {
                    wait_or_kill(&mut c, Duration::from_millis(500));
                }
                let _ = std::fs::remove_file(self.run_dir.join(format!("fs{port}.pid")));
            }
        }
    }

    /// Hot-add a share (virtio-fs only): daemon → chardev-add → device_add, rolled back on error.
    pub fn add(&mut self, s: &Share, qmp: &mut QmpFn) -> Result<(), Reason> {
        self.reap_removed(qmp);
        if let Some(r) = self.locks(false).add {
            return Err(r);
        }
        validate_tag(&s.tag)?;
        if self.slots.iter().flatten().any(|x| x.share.tag == s.tag) {
            return Err(Reason::new("share_tag_dup", format!("Метка «{}» уже используется.", s.tag), format!("Tag \"{}\" is already used.", s.tag)));
        }
        if s.readonly && !self.sc.vfsd_readonly {
            return Err(Reason::new("share_old_virtiofsd", "virtiofsd слишком старый (нет --readonly)", "virtiofsd is too old (no --readonly)"));
        }
        let port = self.free_port().expect("checked by locks");
        let mut daemon = spawn_daemon(&self.sc, s, &self.run_dir, &self.log_dir, port, &mut self.notes)?;
        let sock = socket(&self.run_dir, port);
        let chr = json!({ "id": chr_id(port), "backend": { "type": "socket", "data": {
            "addr": { "type": "unix", "data": { "path": sock.display().to_string() } }, "server": false } } });
        let dev = json!({ "driver": "vhost-user-fs-pci", "id": dev_id(port), "chardev": chr_id(port), "tag": s.tag,
            "bus": port_id(port), "queue-size": QUEUE_SIZE });
        let res = qmp("chardev-add", chr).and_then(|_| {
            qmp("device_add", dev).inspect_err(|_| {
                let _ = qmp("chardev-remove", json!({ "id": chr_id(port) }));
            })
        });
        if let Err(e) = res {
            wait_or_kill(&mut daemon, Duration::ZERO);
            let _ = std::fs::remove_file(self.run_dir.join(format!("fs{port}.pid")));
            return Err(Reason::new("share_hotplug", format!("Не удалось подключить папку: {e}"), format!("Could not attach the folder: {e}")));
        }
        self.slots[port] = Some(Slot { share: s.clone(), daemon: Some(daemon), removing: false });
        Ok(())
    }

    /// Hot-remove a share by tag: device_del, wait for the guest to release the device
    /// (`UNPLUG_WAIT`), then chardev-remove and stop the daemon. On timeout the removal stays
    /// pending (finished by the next add/remove once the guest lets go) and an error is returned.
    /// The guest should unmount the folder first.
    pub fn remove(&mut self, tag: &str, qmp: &mut QmpFn) -> Result<(), Reason> {
        self.reap_removed(qmp);
        if let Some(r) = self.locks(false).remove {
            return Err(r);
        }
        let Some(port) = self.slots.iter().position(|s| s.as_ref().is_some_and(|s| s.share.tag == tag)) else {
            return Ok(());
        };
        if !self.slots[port].as_ref().is_some_and(|s| s.removing) {
            qmp("device_del", json!({ "id": dev_id(port) })).map_err(|e| {
                Reason::new("share_unplug", format!("Не удалось отключить папку: {e}"), format!("Could not detach the folder: {e}"))
            })?;
            if let Some(s) = self.slots[port].as_mut() {
                s.removing = true;
            }
        }
        let end = Instant::now() + self.unplug_wait;
        while Instant::now() < end {
            self.reap_removed(qmp);
            if self.slots[port].is_none() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Err(Reason::new(
            "share_unplug_timeout",
            "Гость не отпустил устройство папки (размонтируйте её в гостевой ОС); отключение завершится, когда гость ответит.",
            "The guest did not release the folder device (unmount it in the guest OS); the removal finishes once the guest responds.",
        ))
    }

    /// Bring the attached shares to `want` (removals first, then additions; a changed path or
    /// read-only flag is remove + add). Returns one error per failed operation.
    pub fn sync(&mut self, want: &[Share], qmp: &mut QmpFn) -> Vec<Reason> {
        let mut errs = Vec::new();
        let have = self.shares();
        for s in have.iter().filter(|s| !want.contains(s)) {
            if let Err(e) = self.remove(&s.tag, qmp) {
                errs.push(e);
            }
        }
        for s in want.iter().filter(|s| !have.contains(s)) {
            if let Err(e) = self.add(s, qmp) {
                errs.push(e);
            }
        }
        errs
    }

    /// Config list after a partial `sync`: `want` order, limited to what is really attached, plus
    /// shares whose removal failed.
    pub fn config_shares(&self, want: &[Share]) -> Vec<Share> {
        let have = self.shares();
        let mut v: Vec<Share> = want.iter().filter(|s| have.contains(s)).cloned().collect();
        v.extend(have.into_iter().filter(|s| !want.contains(s)));
        v
    }

    /// Kill + reap the daemons (after QEMU has exited they are normally gone already).
    pub fn stop(&mut self) {
        for (port, slot) in self.slots.iter_mut().enumerate() {
            if let Some(mut c) = slot.as_mut().and_then(|s| s.daemon.take()) {
                wait_or_kill(&mut c, Duration::from_millis(300));
                let _ = std::fs::remove_file(self.run_dir.join(format!("fs{port}.pid")));
            }
        }
    }

    /// Guest-side instructions for every attached share.
    pub fn guest_help(&self) -> Vec<Reason> {
        self.shares().iter().map(|s| guest_help(self.guest, self.backend, s)).collect()
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Ids under /machine/peripheral (devices with an id), `None` if QMP failed.
fn peripherals(qmp: &mut QmpFn) -> Option<Vec<String>> {
    let v = qmp("qom-list", json!({ "path": "/machine/peripheral" })).ok()?;
    Some(v.as_array()?.iter().filter_map(|e| e["name"].as_str().map(String::from)).collect())
}

// ------------------------------------------------------------------------------ Guest help

/// How to mount a share inside the guest (bilingual, multi-line).
pub fn guest_help(guest: GuestKind, backend: Backend, s: &Share) -> Reason {
    let t = &s.tag;
    let ro = if s.readonly { ",ro" } else { "" };
    let ro_opt = if s.readonly { "-o ro " } else { "" };
    match (guest, backend) {
        (_, Backend::None) => Reason::new(
            "share_help_none",
            "Общие папки для этой ВМ недоступны.",
            "Shared folders are unavailable for this VM.",
        ),
        (GuestKind::Windows, _) => Reason::new(
            "share_help_windows",
            format!(
                "Windows: установите с диска virtio-win драйвер «VirtIO FS» (viofs) и гостевые службы, затем WinFsp \
                 (winfsp.dev). Запустите службу «VirtIO-FS Service» (VirtioFsSvc) — папка «{t}» появится как диск Z:. \
                 Для нескольких папок: virtiofs.exe -t {t} -m Y:"
            ),
            format!(
                "Windows: install the \"VirtIO FS\" driver (viofs) and guest tools from the virtio-win disc, then WinFsp \
                 (winfsp.dev). Start the \"VirtIO-FS Service\" (VirtioFsSvc) — folder \"{t}\" appears as drive Z:. \
                 For several folders: virtiofs.exe -t {t} -m Y:"
            ),
        ),
        (GuestKind::Linux, Backend::Virtiofs) => Reason::new(
            "share_help_linux",
            format!(
                "Linux: sudo mkdir -p /mnt/{t} && sudo mount -t virtiofs {ro_opt}{t} /mnt/{t}\n\
                 Автоматически — строка в /etc/fstab:\n{t} /mnt/{t} virtiofs defaults,nofail{ro} 0 0"
            ),
            format!(
                "Linux: sudo mkdir -p /mnt/{t} && sudo mount -t virtiofs {ro_opt}{t} /mnt/{t}\n\
                 At boot — add to /etc/fstab:\n{t} /mnt/{t} virtiofs defaults,nofail{ro} 0 0"
            ),
        ),
        (GuestKind::Linux, Backend::NineP) => {
            let o = format!("trans=virtio,version=9p2000.L,msize=524288{ro}");
            Reason::new(
                "share_help_linux_9p",
                format!(
                    "Linux: sudo mkdir -p /mnt/{t} && sudo mount -t 9p -o {o} {t} /mnt/{t}\n\
                     Автоматически — строка в /etc/fstab:\n{t} /mnt/{t} 9p {o},nofail 0 0"
                ),
                format!(
                    "Linux: sudo mkdir -p /mnt/{t} && sudo mount -t 9p -o {o} {t} /mnt/{t}\n\
                     At boot — add to /etc/fstab:\n{t} /mnt/{t} 9p {o},nofail 0 0"
                ),
            )
        }
        (GuestKind::Other, b) => {
            let fs = if b == Backend::Virtiofs { "virtiofs" } else { "9p (trans=virtio)" };
            Reason::new(
                "share_help_other",
                format!("Гостю нужен драйвер {fs}; метка папки — «{t}». Гости macOS не поддерживаются."),
                format!("The guest needs a {fs} driver; the folder tag is \"{t}\". macOS guests are not supported."),
            )
        }
    }
}

// ------------------------------------------------------------------------------------ Tests

#[cfg(test)]
mod tests {
    use super::*;

    fn sc() -> ShareCaps {
        ShareCaps {
            virtiofsd: Some("/usr/libexec/virtiofsd".into()),
            virtiofsd_version: "1.15.0".into(),
            vfsd_readonly: true,
            vfsd_inode_fh: true,
            vfsd_announce_submounts: true,
            vfsd_uid_map: true,
            vhost_user_fs: true,
            virtio_9p: true,
        }
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vmforge-share-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn share(host: &Path, tag: &str, ro: bool) -> Share {
        Share { host: host.into(), tag: tag.into(), readonly: ro }
    }

    #[test]
    fn tag_and_path_validation() {
        assert!(validate_tag("data_1.x-y").is_ok());
        assert!(validate_tag(&"a".repeat(36)).is_ok());
        for bad in ["", "a b", "a,b", "тег", &"a".repeat(37)] {
            assert_eq!(validate_tag(bad).unwrap_err().code, "share_tag", "{bad}");
        }
        let root = tmp("root");
        let data = root.join("data");
        let ok = root.join("docs");
        std::fs::create_dir_all(data.join("vms/x")).unwrap();
        std::fs::create_dir_all(&ok).unwrap();
        std::fs::write(root.join("file"), b"x").unwrap();
        assert_eq!(validate_path(&ok, &data).unwrap(), std::fs::canonicalize(&ok).unwrap());
        assert_eq!(validate_path(Path::new("/"), &data).unwrap_err().code, "share_root");
        assert_eq!(validate_path(Path::new("rel/dir"), &data).unwrap_err().code, "share_path");
        assert_eq!(validate_path(&root.join("nope"), &data).unwrap_err().code, "share_missing");
        assert_eq!(validate_path(&root.join("file"), &data).unwrap_err().code, "share_not_dir");
        assert_eq!(validate_path(&data, &data).unwrap_err().code, "share_data_root");
        assert_eq!(validate_path(&data.join("vms/x"), &data).unwrap_err().code, "share_data_root");
        // via a symlink / `..` it is still the data root
        assert_eq!(validate_path(&ok.join("../data"), &data).unwrap_err().code, "share_data_root");
        // the parent of the data root (e.g. $HOME) is allowed
        assert!(validate_path(&root, &data).is_ok());

        let a = share(&ok, "a", false);
        let gone = share(&root.join("gone"), "g", false);
        assert!(validate_change(&[], &[a.clone()], &data).is_ok());
        assert_eq!(validate_change(&[], &[a.clone(), share(&ok, "a", true)], &data).unwrap_err().code, "share_tag_dup");
        // a vanished folder only fails when it is new/changed
        assert_eq!(validate_change(&[], &[gone.clone()], &data).unwrap_err().code, "share_missing");
        assert!(validate_change(&[gone.clone()], &[gone.clone(), a.clone()], &data).is_ok());
        let many: Vec<Share> = (0..9).map(|i| share(&ok, &format!("t{i}"), false)).collect();
        assert_eq!(validate_change(&[], &many, &data).unwrap_err().code, "share_count");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn tag_suggestions() {
        assert_eq!(suggest_tag(Path::new("/home/u/My Docs"), &[]), "my-docs");
        assert_eq!(suggest_tag(Path::new("/home/u/Документы"), &[]), "share");
        let ex = vec![share(Path::new("/a"), "my-docs", false), share(Path::new("/b"), "my-docs-2", false)];
        assert_eq!(suggest_tag(Path::new("/x/my docs"), &ex), "my-docs-3");
        let long = suggest_tag(Path::new(&format!("/x/{}", "y".repeat(80))), &[]);
        assert!(validate_tag(&long).is_ok() && validate_tag(&format!("{long}-99")).is_ok());
    }

    #[test]
    fn virtiofs_plan_and_argv() {
        let root = tmp("plan");
        let (a, b) = (root.join("a,dir"), root.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let data = root.join("data");
        let mut cfg = VmConfig::new("share-plan");
        cfg.shares = vec![share(&a, "alpha", false), share(&b, "beta", true), share(&root.join("missing"), "gamma", false)];
        let p = plan_with(&cfg, true, &sc(), false, &data);
        assert_eq!((p.backend, p.shared_ram, p.ports, p.items.len()), (Backend::Virtiofs, true, 4, 2));
        assert_eq!(p.notes.len(), 1);
        assert_eq!(p.notes[0].code, "share_skipped");
        let run = Path::new("/run/vmf/x");
        let s = args(&p, run).join(" ");
        assert_eq!(
            s,
            format!(
                "-device pcie-root-port,id=vmf-fsp0,bus=pcie.0,chassis=64,io-reserve=0 \
                 -device pcie-root-port,id=vmf-fsp1,bus=pcie.0,chassis=65,io-reserve=0 \
                 -device pcie-root-port,id=vmf-fsp2,bus=pcie.0,chassis=66,io-reserve=0 \
                 -device pcie-root-port,id=vmf-fsp3,bus=pcie.0,chassis=67,io-reserve=0 \
                 -chardev socket,id=vmf-fschr0,path=/run/vmf/x/fs0.sock \
                 -device vhost-user-fs-pci,id=vmf-fs0,chardev=vmf-fschr0,tag=alpha,bus=vmf-fsp0,queue-size=1024 \
                 -chardev socket,id=vmf-fschr1,path=/run/vmf/x/fs1.sock \
                 -device vhost-user-fs-pci,id=vmf-fs1,chardev=vmf-fschr1,tag=beta,bus=vmf-fsp1,queue-size=1024"
            )
        );
        // ports capped at MAX_SHARES
        cfg.shares = (0..8).map(|i| share(&a, &format!("t{i}"), false)).collect();
        assert_eq!(plan_with(&cfg, true, &sc(), false, &data).ports, MAX_SHARES);
        // no shares → nothing, RAM stays anonymous
        cfg.shares.clear();
        assert_eq!(plan_with(&cfg, true, &sc(), false, &data), Plan::default());

        // daemon argv
        let d = daemon_args(&sc(), &share(&a, "alpha", true), &run.join("fs0.sock"), true).join(" ");
        assert!(d.starts_with(&format!("--shared-dir {} --socket-path /run/vmf/x/fs0.sock --cache auto", a.display())), "{d}");
        assert!(d.contains("--sandbox namespace") && d.ends_with("--announce-submounts --readonly"), "{d}");
        if uid_gid().0 != 0 {
            let (u, g) = uid_gid();
            assert!(d.contains(&format!("--uid-map :{u}:{u}:1: --gid-map :{g}:{g}:1:")) && d.contains("--inode-file-handles=never"), "{d}");
        }
        let d = daemon_args(&ShareCaps { vfsd_uid_map: false, vfsd_announce_submounts: false, ..sc() }, &share(&a, "x", false), Path::new("/s"), false).join(" ");
        assert!(d.contains("--sandbox none") && !d.contains("uid-map") && !d.contains("readonly") && !d.contains("announce"), "{d}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn fallbacks_to_9p_and_none() {
        let root = tmp("fb");
        let a = root.join("x,y");
        std::fs::create_dir_all(&a).unwrap();
        let data = root.join("data");
        let mut cfg = VmConfig::new("share-fb");
        cfg.shares = vec![share(&a, "alpha", true), share(&a, "beta", false)];
        let ninep = |c: &VmConfig, sc: &ShareCaps, memfd: bool, force: bool| plan_with(c, memfd, sc, force, &data);
        for (sc_, memfd, force, code) in [
            (ShareCaps { virtiofsd: None, ..sc() }, true, false, "share_no_virtiofsd"),
            (ShareCaps { vhost_user_fs: false, ..sc() }, true, false, "share_no_vhost_user_fs"),
            (ShareCaps { vfsd_readonly: false, ..sc() }, true, false, "share_old_virtiofsd"),
            (sc(), false, false, "share_no_memfd"),
            (sc(), true, true, "share_virtiofs_failed"),
        ] {
            let p = ninep(&cfg, &sc_, memfd, force);
            assert_eq!((p.backend, p.shared_ram, p.ports), (Backend::NineP, false, 0), "{code}");
            assert_eq!(p.notes.len(), 1);
            assert_eq!(p.notes[0].code, "share_9p");
            assert!(p.notes[0].en.contains(&choose(GuestKind::Linux, memfd, &sc_, true, force).1.unwrap().en), "{code}");
            let (_, why) = choose(GuestKind::Linux, memfd, &sc_, true, force);
            assert!(why.is_some_and(|w| w.code == "share_9p"));
        }
        let p = ninep(&cfg, &ShareCaps { virtiofsd: None, ..sc() }, true, false);
        assert_eq!(
            args(&p, Path::new("/r")).join(" "),
            format!(
                "-fsdev local,id=vmf-9p0,path={0},security_model=none,multidevs=remap,readonly=on \
                 -device virtio-9p-pci,id=vmf-9pdev0,fsdev=vmf-9p0,mount_tag=alpha \
                 -fsdev local,id=vmf-9p1,path={0},security_model=none,multidevs=remap \
                 -device virtio-9p-pci,id=vmf-9pdev1,fsdev=vmf-9p1,mount_tag=beta",
                esc(a.display())
            )
        );
        // Windows: no 9p driver → no shares
        cfg.guest = GuestKind::Windows;
        let p = ninep(&cfg, &ShareCaps { virtiofsd: None, ..sc() }, true, false);
        assert_eq!((p.backend, p.items.len(), p.notes[0].code), (Backend::None, 0, "share_windows_no_virtiofs"));
        assert!(args(&p, Path::new("/r")).is_empty());
        // Linux without 9p either
        cfg.guest = GuestKind::Linux;
        let p = ninep(&cfg, &ShareCaps { virtiofsd: None, virtio_9p: false, ..sc() }, true, false);
        assert_eq!((p.backend, p.notes[0].code), (Backend::None, "share_unavailable"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Fake QMP: records commands, `qom-list` shows devices until `release_after` polls.
    struct FakeQmp {
        log: Vec<String>,
        devices: Vec<String>,
        fail: Option<&'static str>,
        /// Polls of qom-list after which a device_del'd device disappears (None = never).
        release_after: Option<usize>,
        pending: Vec<(String, usize)>,
    }
    impl FakeQmp {
        fn call(&mut self, cmd: &str, a: Value) -> Result<Value, String> {
            self.log.push(format!("{cmd} {}", a["id"].as_str().or(a["path"].as_str()).unwrap_or("")));
            if self.fail == Some(cmd) {
                return Err(format!("{cmd} failed"));
            }
            match cmd {
                "device_add" => self.devices.push(a["id"].as_str().unwrap().into()),
                "device_del" => self.pending.push((a["id"].as_str().unwrap().into(), 0)),
                "qom-list" => {
                    for (id, n) in &mut self.pending {
                        *n += 1;
                        if self.release_after.is_some_and(|r| *n > r) {
                            self.devices.retain(|d| d != id);
                        }
                    }
                    return Ok(Value::Array(self.devices.iter().map(|d| json!({ "name": d, "type": "child<x>" })).collect()));
                }
                _ => {}
            }
            Ok(json!({}))
        }
    }

    #[test]
    fn live_locks_hotplug_and_rollback() {
        let root = tmp("live");
        let run = root.join("run");
        std::fs::create_dir_all(&run).unwrap();
        let host = root.join("h");
        std::fs::create_dir_all(&host).unwrap();
        // Fake virtiofsd: creates its --socket-path and sleeps (stands in for the real daemon).
        let fake = root.join("virtiofsd");
        std::fs::write(&fake, "#!/bin/sh\nwhile [ \"$1\" != --socket-path ]; do shift; done\n: > \"$2\"\nexec sleep 30\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let sc = ShareCaps { virtiofsd: Some(fake), ..sc() };
        let mut cfg = VmConfig::new("share-live");
        cfg.shares = vec![share(&host, "boot", false)];
        let p = plan_with(&cfg, true, &sc, false, &root.join("data"));
        let mut l = Live::start_plan(&p, &sc, &run, &root, GuestKind::Linux).unwrap();
        l.unplug_wait = Duration::from_millis(600);
        assert_eq!(l.daemon_pids().len(), 1);
        assert!(run.join("fs0.sock").exists() && run.join("fs0.pid").exists());
        assert_eq!(l.locks(false), Locks::default());
        assert_eq!(l.locks(true).add.unwrap().code, "share_paused");

        let mut q = FakeQmp { log: vec![], devices: vec!["vmf-fs0".into()], fail: None, release_after: Some(1), pending: vec![] };
        let mut f = |c: &str, a: Value| q.call(c, a);
        // hot add into port 1, then port 2; ports are full after that (1 boot + 2 spare)
        l.add(&share(&host, "hot1", true), &mut f).unwrap();
        l.add(&share(&host, "hot2", false), &mut f).unwrap();
        assert_eq!(l.add(&share(&host, "boot", false), &mut f).unwrap_err().code, "share_no_port");
        assert_eq!(l.locks(false).add.unwrap().code, "share_no_port");
        assert_eq!(l.daemon_pids().len(), 3);
        // remove: device_del, guest releases after one poll → chardev-remove, daemon gone
        l.remove("hot1", &mut f).unwrap();
        assert_eq!(l.shares().iter().map(|s| s.tag.as_str()).collect::<Vec<_>>(), ["boot", "hot2"]);
        assert_eq!(l.daemon_pids().len(), 2);
        assert!(!run.join("fs1.pid").exists());
        drop(f);
        assert!(q.log.iter().any(|c| c == "chardev-add vmf-fschr1") && q.log.iter().any(|c| c == "device_add vmf-fs2"));
        assert!(q.log.iter().any(|c| c == "device_del vmf-fs1") && q.log.iter().any(|c| c == "chardev-remove vmf-fschr1"));

        // device_add fails → chardev removed again, daemon killed, slot stays free
        q.fail = Some("device_add");
        let mut f = |c: &str, a: Value| q.call(c, a);
        assert_eq!(l.add(&share(&host, "bad", false), &mut f).unwrap_err().code, "share_hotplug");
        assert_eq!(l.daemon_pids().len(), 2);
        assert!(l.locks(false).add.is_none());
        drop(f);
        assert_eq!(q.log.last().unwrap(), "chardev-remove vmf-fschr1");

        // sync: changed read-only flag = remove + add; config_shares keeps a failed removal
        q.fail = None;
        let mut f = |c: &str, a: Value| q.call(c, a);
        let want = vec![share(&host, "boot", true), share(&host, "hot2", false)];
        assert!(l.sync(&want, &mut f).is_empty());
        assert_eq!(l.config_shares(&want), want);
        drop(f);
        q.release_after = None; // guest never lets go
        let mut f = |c: &str, a: Value| q.call(c, a);
        let t = Instant::now();
        let errs = l.sync(&want[..1], &mut f);
        assert!(t.elapsed() >= l.unplug_wait);
        assert_eq!(errs.iter().map(|e| e.code).collect::<Vec<_>>(), ["share_unplug_timeout"]);
        // pending removal: not listed, but its port is still taken
        assert_eq!(l.config_shares(&want[..1]), want[..1].to_vec());
        let pids = l.daemon_pids();
        assert_eq!(pids.len(), 2);
        drop(f);
        drop(l);
        for pid in pids {
            assert!(!Path::new(&format!("/proc/{pid}")).exists() || std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default().contains(") Z"));
        }

        // 9p and "RAM not shared" locks
        let p9 = Plan { backend: Backend::NineP, items: vec![(0, share(&host, "n", false))], ..Default::default() };
        let l9 = Live::start_plan(&p9, &sc, &run, &root, GuestKind::Linux).unwrap();
        assert_eq!(l9.locks(false).add.unwrap().code, "share_9p_cold");
        assert_eq!(Live::none().locks(false).add.unwrap().code, "share_needs_restart");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Builder glue: shared memfd RAM only with shares, hugepages stay shared, 9p fallback opt.
    #[test]
    fn builder_memory_and_args() {
        use crate::vm::builder::{build_with, Opts};
        use crate::vm::perf::PerfCaps;
        let root = tmp("builder");
        let host = root.join("h");
        std::fs::create_dir_all(&host).unwrap();
        let sys = root.join("sys");
        for (f, v) in [("free_hugepages", "4096"), ("resv_hugepages", "0")] {
            let d = sys.join("kernel/mm/hugepages/hugepages-2048kB");
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join(f), v).unwrap();
        }
        let qemu = root.join("qemu-share-builder-test"); // fake path: seeded caps, never run
        seed_caps(&qemu, sc());
        let caps = Caps {
            qemu: qemu.clone(),
            qemu_img: "qemu-img".into(),
            accel: "kvm",
            cpu_model: "host",
            aio: "io_uring",
            ovmf: None,
            ovmf_sb: None,
            swtpm: None,
            display: "none",
            vnc: true,
            virgl: false,
            virtio_vga: true,
            audio: "none",
            balloon_fpr: true,
            net: Default::default(),
            perf: PerfCaps { memfd: true, sysfs: Some(sys), ..Default::default() },
        };
        let mut c = VmConfig::new("share-builder");
        c.ram_mb = 2048;
        let o = Opts::from_caps(&caps);
        let s = build_with(&c, &caps, &o).args.join(" ");
        assert!(!s.contains("memory-backend") && !s.contains("vmf-fs"), "no shares → anonymous RAM: {s}");
        c.shares = vec![share(&host, "h", false)];
        let s = build_with(&c, &caps, &o).args.join(" ");
        assert!(s.contains("-object memory-backend-memfd,id=pc.ram,size=2048M,share=on -machine memory-backend=pc.ram"), "{s}");
        assert!(s.contains("pcie-root-port,id=vmf-fsp2,") && !s.contains("vmf-fsp3"), "{s}");
        assert!(s.contains("vhost-user-fs-pci,id=vmf-fs0,chardev=vmf-fschr0,tag=h,bus=vmf-fsp0"), "{s}");
        // shares come after the core devices (their PCI addresses stay put) and before -qmp
        assert!(s.find("virtio-blk-pci").unwrap() < s.find("vmf-fsp0").unwrap() && s.find("vmf-fs0").unwrap() < s.find("-qmp").unwrap());
        // hugepages: hugetlb memfd is share=on already → virtio-fs keeps working
        c.hugepages = true;
        let s = build_with(&c, &caps, &o).args.join(" ");
        assert!(s.contains("share=on,hugetlb=on,hugetlbsize=2048K") && s.contains("vhost-user-fs-pci"), "{s}");
        // manager fallback after a virtiofs failure: 9p, anonymous (or hugetlb) RAM untouched
        c.hugepages = false;
        let p = build_with(&c, &caps, &Opts { share_9p: true, ..o });
        let s = p.args.join(" ");
        assert!(!s.contains("memory-backend") && s.contains("virtio-9p-pci,id=vmf-9pdev0,fsdev=vmf-9p0,mount_tag=h"), "{s}");
        assert!(p.notes.iter().any(|n| n.code == "share_9p"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn guest_help_texts() {
        let s = share(Path::new("/h"), "data", true);
        let h = guest_help(GuestKind::Linux, Backend::Virtiofs, &s);
        assert!(h.en.contains("mount -t virtiofs -o ro data /mnt/data") && h.en.contains("data /mnt/data virtiofs defaults,nofail,ro 0 0"), "{}", h.en);
        assert!(h.ru.contains("/etc/fstab"));
        let h = guest_help(GuestKind::Linux, Backend::NineP, &Share { readonly: false, ..s.clone() });
        assert!(h.en.contains("mount -t 9p -o trans=virtio,version=9p2000.L,msize=524288 data /mnt/data"), "{}", h.en);
        let h = guest_help(GuestKind::Windows, Backend::Virtiofs, &s);
        assert!(h.en.contains("WinFsp") && h.en.contains("viofs") && h.ru.contains("VirtioFsSvc"));
        assert!(guest_help(GuestKind::Other, Backend::Virtiofs, &s).en.contains("macOS guests are not supported"));
    }

    #[test]
    fn config_roundtrip_and_old_toml() {
        let mut c = VmConfig::default();
        c.id = "x".into();
        c.shares = vec![share(Path::new("/home/u/a b"), "ab", true), share(Path::new("/srv"), "srv", false)];
        let s = toml::to_string_pretty(&c).unwrap();
        let back: VmConfig = toml::from_str(&s).unwrap();
        assert_eq!(back.shares, c.shares);
        let old: VmConfig = toml::from_str("name = \"old\"\ncpus = 2\n").unwrap();
        assert!(old.shares.is_empty());
    }

    // ------------------------------------------------------------------ real QEMU + guest

    /// Minimal qemu-guest-agent client (archiso starts qemu-ga via udev when the port appears).
    #[cfg(target_os = "linux")]
    struct Qga {
        s: std::os::unix::net::UnixStream,
        buf: Vec<u8>,
    }

    #[cfg(target_os = "linux")]
    impl Qga {
        fn send(&mut self, v: &Value) {
            use std::io::Write;
            let mut b = serde_json::to_vec(v).unwrap();
            b.push(b'\n');
            self.s.write_all(&b).unwrap();
        }
        fn recv(&mut self, deadline: Instant) -> Option<Value> {
            use std::io::Read;
            loop {
                // 0xFF is the guest-sync-delimited marker
                self.buf.retain(|&b| b != 0xff);
                if let Some(p) = self.buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = self.buf.drain(..=p).collect();
                    if let Ok(v) = serde_json::from_slice::<Value>(&line) {
                        return Some(v);
                    }
                    continue;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return None;
                }
                self.s.set_read_timeout(Some(left)).unwrap();
                let mut chunk = [0u8; 65536];
                match self.s.read(&mut chunk) {
                    Ok(0) => return None,
                    Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                    Err(_) => return None,
                }
            }
        }
        /// Wait until the agent answers guest-sync-delimited.
        fn wait(path: &Path, timeout: Duration, alive: &mut dyn FnMut() -> bool) -> Self {
            let end = Instant::now() + timeout;
            let s = loop {
                if let Ok(s) = std::os::unix::net::UnixStream::connect(path) {
                    break s;
                }
                assert!(Instant::now() < end && alive(), "QGA socket did not appear");
                std::thread::sleep(Duration::from_millis(100));
            };
            let mut q = Self { s, buf: Vec::new() };
            let mut id = 1000u64;
            loop {
                assert!(Instant::now() < end, "guest agent did not answer in {timeout:?}");
                assert!(alive(), "QEMU exited during boot");
                id += 1;
                {
                    use std::io::Write;
                    let _ = q.s.write_all(&[0xff]);
                }
                q.send(&json!({"execute": "guest-sync-delimited", "arguments": {"id": id}}));
                let until = Instant::now() + Duration::from_secs(1);
                while let Some(v) = q.recv(until) {
                    if v["return"].as_u64() == Some(id) {
                        return q;
                    }
                }
            }
        }
        fn cmd(&mut self, name: &str, args: Value) -> Value {
            self.send(&json!({"execute": name, "arguments": args}));
            let v = self.recv(Instant::now() + Duration::from_secs(30)).expect("QGA reply");
            assert!(v.get("error").is_none(), "QGA {name}: {v}");
            v["return"].clone()
        }
        /// sh -c script → (exit code, stdout+stderr)
        fn sh(&mut self, script: &str) -> (i64, String) {
            let pid = self.cmd("guest-exec", json!({"path": "/bin/sh", "arg": ["-c", script], "capture-output": true}))["pid"].clone();
            let end = Instant::now() + Duration::from_secs(60);
            loop {
                let st = self.cmd("guest-exec-status", json!({"pid": pid}));
                if st["exited"] == true {
                    let dec = |k: &str| String::from_utf8_lossy(&b64(st[k].as_str().unwrap_or(""))).into_owned();
                    return (st["exitcode"].as_i64().unwrap_or(-1), format!("{}{}", dec("out-data"), dec("err-data")));
                }
                assert!(Instant::now() < end, "guest command timed out: {script}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        fn ok(&mut self, script: &str) -> String {
            let (rc, out) = self.sh(script);
            assert_eq!(rc, 0, "guest: {script}\n{out}");
            out
        }
    }

    #[cfg(target_os = "linux")]
    fn b64(s: &str) -> Vec<u8> {
        let val = |c: u8| match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        };
        let mut out = Vec::new();
        let (mut acc, mut bits) = (0u32, 0);
        for v in s.bytes().filter_map(val) {
            acc = (acc << 6) | v as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        out
    }

    /// virtiofsd daemons whose command line mentions `needle` (leftover check). With
    /// `--sandbox namespace` each daemon is a parent + its sandboxed child; only parents count.
    #[cfg(target_os = "linux")]
    fn daemons_with(needle: &str) -> Vec<u32> {
        let is_vfsd = |pid: u32| {
            let c = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            let c = String::from_utf8_lossy(&c);
            c.contains("virtiofsd") && c.contains(needle)
        };
        let ppid = |pid: u32| {
            let st = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            st.rsplit(')').next().and_then(|r| r.split_whitespace().nth(1)).and_then(|p| p.parse::<u32>().ok()).unwrap_or(0)
        };
        std::fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
            .filter(|&pid| is_vfsd(pid) && !is_vfsd(ppid(pid)))
            .collect()
    }

    /// Real QEMU + archiso guest: the guest mounts virtio-fs shares (rw + ro) and reads/writes
    /// through them, a share is hot-added and hot-removed, then the same over the virtio-9p
    /// fallback. Checked via qemu-guest-agent; no virtiofsd/QEMU left behind.
    ///
    /// XDG_DATA_HOME=$(mktemp -d) XDG_CONFIG_HOME=$(mktemp -d) XDG_RUNTIME_DIR=/tmp/vfsX \
    ///   cargo test --bin vmforge real_qemu_shares -- --ignored --nocapture
    /// (VMFORGE_TEST_ISO overrides /home/akerzoom/Downloads/archlinux-x86_64.iso; opened read-only.)
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore]
    fn real_qemu_shares() {
        use crate::vm::builder::{self, Opts};
        use crate::vm::caps::Caps;
        use crate::vm::config::{data_root, DisplayMode, GpuMode};
        let tmp_root = std::env::temp_dir();
        let temp = |k: &str| std::env::var_os(k).map(PathBuf::from).filter(|p| p.starts_with(&tmp_root) || p.starts_with("/tmp"));
        let (Some(_), Some(_)) = (temp("XDG_DATA_HOME"), temp("XDG_RUNTIME_DIR")) else {
            eprintln!("real_qemu_shares refused: XDG_DATA_HOME and XDG_RUNTIME_DIR must be temp dirs (never the real data dir)");
            return;
        };
        let iso = std::env::var_os("VMFORGE_TEST_ISO")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/home/akerzoom/Downloads/archlinux-x86_64.iso"));
        if !iso.is_file() {
            eprintln!("real_qemu_shares skipped: no ISO at {}", iso.display());
            return;
        }
        let mut caps = Caps::probe().unwrap();
        caps.display = "none";
        let sc = host_caps(&caps.qemu);
        eprintln!("share caps: {sc:?}");
        assert!(sc.virtiofsd.is_some() && sc.vhost_user_fs && sc.virtio_9p, "this test needs virtiofsd + vhost-user-fs + 9p");

        // direct kernel boot (no boot menu); kernel + initrd extracted read-only from the ISO
        let work = data_root().join("share-test");
        // shared dirs outside the data root (sharing the data root is refused)
        let hosts = tmp_root.join(format!("vmforge-share-real-{}", std::process::id()));
        let (rw, ro, hot) = (hosts.join("rw dir,1"), hosts.join("ro"), hosts.join("hot"));
        for d in [&work, &rw, &ro, &hot] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(rw.join("hello.txt"), "hello from host\n").unwrap();
        std::fs::write(ro.join("ro.txt"), "read only\n").unwrap();
        std::fs::write(hot.join("hot.txt"), "hot plugged\n").unwrap();
        let listing = Command::new("isoinfo").args(["-R", "-f", "-i"]).arg(&iso).output().expect("isoinfo (genisoimage)");
        let listing = String::from_utf8_lossy(&listing.stdout).into_owned();
        let uuid = listing
            .lines()
            .find(|l| l.starts_with("/boot/") && l.ends_with(".uuid"))
            .map(|l| l.trim_start_matches("/boot/").trim_end_matches(".uuid").to_string())
            .expect("archiso /boot/*.uuid");
        let (kern, initrd) = (work.join("vmlinuz"), work.join("initrd.img"));
        for (src, dst) in [("/arch/boot/x86_64/vmlinuz-linux", &kern), ("/arch/boot/x86_64/initramfs-linux.img", &initrd)] {
            let f = std::fs::File::create(dst).unwrap();
            assert!(Command::new("isoinfo").args(["-R", "-x", src, "-i"]).arg(&iso).stdout(f).status().unwrap().success());
        }

        let m = crate::vm::manager::Manager::new(caps.clone());
        // kill QEMU/virtiofsd even if an assertion fails
        struct Off(crate::vm::manager::Manager);
        impl Drop for Off {
            fn drop(&mut self) {
                self.0.shutdown_all();
            }
        }
        let _off = Off(m.clone());
        let mut cfg = VmConfig::new("share-real");
        cfg.uefi = false;
        cfg.cpus = 2;
        cfg.ram_mb = 2048;
        cfg.disk_gb = 1;
        cfg.gpu = GpuMode::None;
        cfg.display = DisplayMode::Window;
        cfg.shares = vec![share(&rw, "hostdata", false), share(&ro, "hostro", true)];
        m.create(&cfg).unwrap();
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(cfg.run_dir()).unwrap();
        }
        let run_s = cfg.run_dir().display().to_string();
        let (uid, _) = uid_gid();

        // daemons that QEMU never connected to are killed (parent + sandboxed child) on drop
        let mut l = Live::start(&cfg, &caps, false).unwrap();
        assert_eq!(l.daemon_pids().len(), 2);
        assert_eq!(daemons_with(&run_s).len(), 2);
        drop(l);
        std::thread::sleep(Duration::from_millis(300));
        assert!(daemons_with(&run_s).is_empty(), "virtiofsd survived Live::drop");
        assert!(!cfg.run_dir().join("fs0.pid").exists());
        // pid file of a "crashed" run: kill_stale cleans up before the next start
        let mut l = Live::start(&cfg, &caps, false).unwrap();
        let pids = l.daemon_pids();
        std::mem::forget(std::mem::replace(&mut l.slots, Vec::new())); // simulate a crash: no stop()
        drop(l);
        kill_stale(&cfg.run_dir());
        std::thread::sleep(Duration::from_millis(300));
        // (the forgotten Child handles stay zombies until the test process exits; cmdline is empty)
        assert!(daemons_with(&run_s).is_empty(), "kill_stale left {pids:?}");

        for force_9p in [false, true] {
            eprintln!("=== {} ===", if force_9p { "virtio-9p" } else { "virtio-fs" });
            let mut live = Live::start(&cfg, &caps, force_9p).unwrap();
            assert_eq!(live.backend, if force_9p { Backend::NineP } else { Backend::Virtiofs });
            assert_eq!(live.daemon_pids().len(), if force_9p { 0 } else { 2 });
            let o = Opts { audio: "none", share_9p: force_9p, ..Opts::from_caps(&caps) };
            let plan = builder::build_with(&cfg, &caps, &o);
            let argv = plan.args.join(" ");
            assert_eq!(argv.contains("memory-backend-memfd"), !force_9p, "{argv}");
            let qga_sock = cfg.run_dir().join("qga.sock");
            let mut args = plan.args.clone();
            args.extend(
                [
                    "-drive",
                    &format!("if=none,id=cdx,media=cdrom,readonly=on,file={}", esc(iso.display())),
                    "-device",
                    "ide-cd,drive=cdx,bus=ide.1",
                    "-kernel",
                    &kern.display().to_string(),
                    "-initrd",
                    &initrd.display().to_string(),
                    "-append",
                    &format!("archisobasedir=arch archisosearchuuid={uuid} console=ttyS0,115200 quiet"),
                    "-device",
                    "virtio-serial-pci,id=vser0",
                    "-chardev",
                    &format!("socket,path={},server=on,wait=off,id=qga0", qga_sock.display()),
                    "-device",
                    "virtserialport,bus=vser0.0,chardev=qga0,name=org.qemu.guest_agent.0",
                    "-serial",
                    &format!("file:{}", work.join("serial.log").display()),
                ]
                .map(String::from),
            );
            struct Kill(Child);
            impl Drop for Kill {
                fn drop(&mut self) {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
            let log = std::fs::File::create(cfg.log()).unwrap();
            let mut q = Kill(Command::new(&caps.qemu).args(&args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(log).spawn().unwrap());
            let t0 = Instant::now();
            let mut alive = || matches!(q.0.try_wait(), Ok(None));
            let mut qmp = crate::vm::qmp::Qmp::connect_while(&cfg.qmp_socket(), Duration::from_secs(15), &mut alive)
                .unwrap_or_else(|e| panic!("QMP: {e}\n{}", std::fs::read_to_string(cfg.log()).unwrap_or_default()));
            let mut g = Qga::wait(&qga_sock, Duration::from_secs(180), &mut alive);
            eprintln!("guest agent up after {:.1} s", t0.elapsed().as_secs_f32());

            let (fs, opts) = if force_9p { ("9p", "-o trans=virtio,version=9p2000.L,msize=524288 ") } else { ("virtiofs", "") };
            let out = g.ok(&format!(
                "mkdir -p /mnt/a /mnt/r && mount -t {fs} {opts}hostdata /mnt/a && mount -t {fs} {opts}hostro /mnt/r && \
                 cat /mnt/a/hello.txt && stat -c 'owner=%u' /mnt/a/hello.txt && echo from-guest > /mnt/a/guest.txt && \
                 cat /mnt/r/ro.txt && if touch /mnt/r/x 2>/dev/null; then echo RO_BROKEN; else echo RO_OK; fi && \
                 useradd -m -u {uid} tuser 2>/dev/null; chmod 777 /mnt/a; su tuser -c 'echo user > /mnt/a/user.txt' && echo USER_OK"
            ));
            eprintln!("guest:\n{out}");
            assert!(out.contains("hello from host") && out.contains("read only") && out.contains("RO_OK"), "{out}");
            assert!(out.contains("USER_OK"), "{out}");
            if !force_9p {
                // identity uid map: the guest sees the host owner
                assert!(out.contains(&format!("owner={uid}")), "{out}");
            }
            assert_eq!(std::fs::read_to_string(rw.join("guest.txt")).unwrap(), "from-guest\n");
            {
                use std::os::unix::fs::MetadataExt;
                assert_eq!(std::fs::metadata(rw.join("guest.txt")).unwrap().uid(), uid, "files the guest creates belong to the host user");
                assert_eq!(std::fs::metadata(rw.join("user.txt")).unwrap().uid(), uid);
            }
            assert!(!ro.join("x").exists());
            g.ok("umount /mnt/a /mnt/r");
            std::fs::remove_file(rw.join("guest.txt")).unwrap();
            std::fs::remove_file(rw.join("user.txt")).unwrap();

            let mut qf = |c: &str, a: Value| qmp.execute_timeout(c, a, Duration::from_secs(5)).map_err(|e| e.to_string());
            if force_9p {
                assert_eq!(live.add(&share(&hot, "hot", false), &mut qf).unwrap_err().code, "share_9p_cold");
            } else {
                // balloon still works with shared memfd RAM
                qf("balloon", json!({"value": 1536u64 << 20})).unwrap();
                // snapshot interplay: is savevm blocked by vhost-user-fs? (informational)
                let r = qf("human-monitor-command", json!({"command-line": "savevm sharetest"}));
                eprintln!("savevm with virtiofs: {r:?}");
                let _ = qf("human-monitor-command", json!({"command-line": "delvm sharetest"}));
                // hot add → the guest sees a new virtio-fs device and mounts it
                live.add(&share(&hot, "hot", true), &mut qf).unwrap();
                assert_eq!(live.daemon_pids().len(), 3);
                let out = g.ok(
                    "for i in $(seq 50); do mkdir -p /mnt/h && mount -t virtiofs hot /mnt/h 2>/dev/null && break; sleep 0.2; done; \
                     cat /mnt/h/hot.txt",
                );
                assert!(out.contains("hot plugged"), "{out}");
                // hot remove: unmount in the guest, then device_del + wait for release
                g.ok("umount /mnt/h");
                let t = Instant::now();
                live.remove("hot", &mut qf).unwrap();
                eprintln!("hot remove took {:.1} s", t.elapsed().as_secs_f32());
                assert_eq!(live.daemon_pids().len(), 2);
                assert_eq!(live.shares().len(), 2);
                let (rc, _) = g.sh("mount -t virtiofs hot /mnt/h");
                assert_ne!(rc, 0, "removed share still mountable");
            }

            // quit QEMU: the daemons exit on their own once QEMU disconnects
            let _ = qmp.execute_timeout("quit", Value::Null, Duration::from_secs(5));
            let end = Instant::now() + Duration::from_secs(10);
            while matches!(q.0.try_wait(), Ok(None)) && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(50));
            }
            let end = Instant::now() + Duration::from_secs(3);
            while !live.daemon_pids().is_empty() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(50));
            }
            assert!(live.daemon_pids().is_empty(), "virtiofsd survived QEMU");
            drop(live);
            drop(q);
            assert!(daemons_with(&run_s).is_empty(), "leftover virtiofsd");
        }

        // Manager glue: start with shares (virtio-fs), live add through apply, force off cleans up.
        let notes = m.start(&cfg).unwrap();
        eprintln!("manager start notes: {notes:?}");
        assert_eq!(m.share_backend(&cfg.id), Some(Backend::Virtiofs));
        assert_eq!(daemons_with(&run_s).len(), 2);
        assert_eq!(m.share_locks(&cfg), Locks::default());
        assert_eq!(m.share_help(&cfg).len(), 2);
        let mut n = cfg.clone();
        n.shares.push(share(&hot, "hot", false));
        let r = m.apply(&cfg, &n).unwrap();
        assert!(r.failed.is_empty(), "{r:?}");
        assert_eq!(r.config.shares.len(), 3);
        assert_eq!(daemons_with(&run_s).len(), 3);
        assert_eq!(VmConfig::load(&cfg.dir()).unwrap().shares.len(), 3);
        // invalid share refused before anything happens
        let mut bad = r.config.clone();
        bad.shares.push(share(&data_root(), "data", false));
        assert_eq!(m.apply(&r.config, &bad).unwrap_err().code, "share_data_root");
        m.force_off(&cfg.id).unwrap();
        assert!(daemons_with(&run_s).is_empty(), "leftover virtiofsd after force off");
        assert!(!cfg.run_dir().exists());

        // a VM started without shares has no shared RAM → the first share needs a restart
        let mut plain = VmConfig::load(&cfg.dir()).unwrap();
        plain.shares.clear();
        plain.save().unwrap();
        m.start(&plain).unwrap();
        assert_eq!(m.share_backend(&plain.id), Some(Backend::None));
        assert_eq!(m.share_locks(&plain).add.unwrap().code, "share_needs_restart");
        let mut n = plain.clone();
        n.shares.push(share(&hot, "hot", false));
        assert_eq!(m.apply(&plain, &n).unwrap_err().code, "share_needs_restart");
        m.force_off(&plain.id).unwrap();
        // off: the change is saved for the next boot
        let r = m.apply(&plain, &n).unwrap();
        assert_eq!(r.next_boot.len(), 1);
        m.delete(&plain).unwrap();
        std::fs::remove_dir_all(&work).unwrap();
        std::fs::remove_dir_all(&hosts).unwrap();
    }
}
