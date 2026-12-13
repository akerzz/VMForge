//! VM lifecycle: create, start, pause/resume, shutdown, delete.
//! All blocking work happens off the UI thread (callers spawn a thread).
//!
//! Locking: the global `running` map is only held for bookkeeping, never during QMP I/O;
//! each VM has its own QMP mutex. A background reaper thread collects VMs that exit on
//! their own (guest shutdown, crash) so no zombie processes are left behind.

use super::builder::{self, Opts};
use super::caps::Caps;
use super::config::VmConfig;
use super::net;
use super::nocow;
use super::placement::{self, Placement, PlacementInfo};
use super::qmp::Qmp;
use super::settings::{self, HostRes, Reason};
use super::share;
use super::vfio;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    Off,
    Running,
    Paused,
}

struct Running {
    child: Child,
    tpm: Option<Child>,
    qmp: Arc<Mutex<Qmp>>,
    log: PathBuf,
    run_dir: PathBuf,
    /// Last state seen via QMP; returned when the QMP channel is busy.
    last: RunState,
    /// vCPUs of the running instance (for `process_stats`).
    vcpus: u32,
    /// Previous (time, utime+stime ticks) sample of the QEMU process.
    cpu_prev: Option<(Instant, u64)>,
    /// VNC socket of the in-app screen (`Plan::vnc`); `None` = QEMU shows its own window.
    vnc: Option<PathBuf>,
    /// vCPU pinning / CPU cap state (vm::placement).
    place: Placement,
    /// Network backend in use (vm::net::choose at start).
    net: net::Backend,
    /// Tap device of the Bridge backend, looked up once (`None` = not yet / not a tap).
    tap: Option<String>,
    /// Shared folders: backend, virtiofsd daemons, hot-plug slots (vm::share). Own lock so QMP
    /// hot-plug runs without holding the `running` map.
    shares: Arc<Mutex<share::Live>>,
}

/// What `Manager::apply` did. Messages are bilingual (`Reason::text(en)`).
#[derive(Debug, Clone)]
pub struct ApplyReport {
    /// Applied to the running VM right now (or purely cosmetic, like the name).
    pub live: Vec<Reason>,
    /// Saved; takes effect when the VM is started next time.
    pub next_boot: Vec<Reason>,
    /// Side effects worth telling the user (EFI vars reset, TPM state kept, ...).
    pub notes: Vec<Reason>,
    /// Live changes that failed; they were *not* saved (see `config`).
    pub failed: Vec<Reason>,
    /// The config as saved on disk — replace the UI's copy with it.
    pub config: VmConfig,
}

/// Host-side load of the QEMU process (Linux /proc). Includes emulation + I/O threads.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProcStats {
    /// Busy share of the VM's vCPUs, 0–100 (0 on the first sample).
    pub cpu_percent: f32,
    /// Busy share of the whole host, 0–100.
    pub host_cpu_percent: f32,
    pub rss_mb: u64,
}

/// Cumulative guest disk I/O of the system disk (QMP query-blockstats).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskStats {
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub read_ops: u64,
    pub write_ops: u64,
}

/// QEMU drive id of the system disk (builder.rs: `-drive if=none,id=d0`).
const DISK_ID: &str = "d0";

type Map = Mutex<HashMap<String, Running>>;

#[derive(Clone)]
pub struct Manager {
    pub caps: Arc<Caps>,
    running: Arc<Map>,
    /// VMs being started or stopped right now (blocks concurrent start/delete).
    busy: Arc<Mutex<HashSet<String>>>,
    /// Explanation of the last abnormal exit per VM (see `take_exit_error`).
    exits: Arc<Mutex<HashMap<String, String>>>,
    /// Serialises placement decisions so concurrently started VMs don't pick the same CPUs.
    place_lock: Arc<Mutex<()>>,
}

pub type Res<T> = Result<T, String>;

const QMP_FAST: Duration = Duration::from_secs(2);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Kills (and reaps) the child on drop unless taken.
struct Guard(Option<Child>);
impl Guard {
    fn take(&mut self) -> Option<Child> {
        self.0.take()
    }
    fn alive(&mut self) -> bool {
        self.0.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(c) = self.0.as_mut() {
            kill_reap(c);
        }
    }
}

fn kill_reap(c: &mut Child) -> Option<ExitStatus> {
    let _ = c.kill();
    c.wait().ok()
}

/// Wait up to `t` for the child to exit, then kill it. Always reaps.
fn wait_or_kill(c: &mut Child, t: Duration) -> Option<ExitStatus> {
    let end = Instant::now() + t;
    while Instant::now() < end {
        match c.try_wait() {
            Ok(Some(s)) => return Some(s),
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => break,
        }
    }
    kill_reap(c)
}

fn read_log(p: &Path) -> String {
    let s = std::fs::read(p).unwrap_or_default();
    let s = String::from_utf8_lossy(&s);
    // keep the tail: the last lines carry the actual error
    let t = s.trim();
    let start = t.char_indices().rev().nth(4000).map(|(i, _)| i).unwrap_or(0);
    t[start..].to_string()
}

/// Bookkeeping after QEMU is gone: stop swtpm, remove sockets, remember an error exit.
fn finish(exits: &Mutex<HashMap<String, String>>, id: &str, mut r: Running, status: Option<ExitStatus>, expected: bool) {
    if let Some(t) = r.tpm.as_mut() {
        wait_or_kill(t, Duration::from_millis(500));
    }
    lock(&r.shares).stop(); // virtiofsd exits with QEMU's disconnect; reap / kill leftovers
    let _ = std::fs::remove_dir_all(&r.run_dir);
    // code() is None when killed by a signal (force off); 0 is a normal guest power-off.
    if !expected && status.and_then(|s| s.code()).is_some_and(|c| c != 0) {
        lock(exits).insert(id.to_string(), explain(&read_log(&r.log)));
    }
}

fn reap(running: &Map, exits: &Mutex<HashMap<String, String>>) -> Vec<String> {
    let done: Vec<(String, Running, Option<ExitStatus>)> = {
        let mut map = lock(running);
        let ids: Vec<(String, Option<ExitStatus>)> = map
            .iter_mut()
            .filter_map(|(id, r)| match r.child.try_wait() {
                Ok(Some(s)) => Some((id.clone(), Some(s))),
                Ok(None) => None,
                Err(_) => Some((id.clone(), None)),
            })
            .collect();
        ids.into_iter().filter_map(|(id, s)| map.remove(&id).map(|r| (id, r, s))).collect()
    };
    let mut out = Vec::new();
    for (id, r, s) in done {
        finish(exits, &id, r, s, false);
        out.push(id);
    }
    out
}

/// Create the per-VM socket dir; the parent must be private to us (it may live in /tmp).
fn prepare_run_dir(dir: &Path) -> Res<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        let root = dir.parent().ok_or("bad runtime dir")?;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("Не удалось создать {}: {e}", dir.display()))?;
        let m = std::fs::symlink_metadata(root).map_err(|e| e.to_string())?;
        let me = std::fs::metadata("/proc/self").map(|m| m.uid()).ok();
        if !m.is_dir() || me.is_some_and(|u| u != m.uid()) {
            return Err(format!("Небезопасная папка сокетов: {}", root.display()));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())
}

impl Manager {
    pub fn new(caps: Caps) -> Self {
        let m = Self {
            caps: Arc::new(caps),
            running: Default::default(),
            busy: Default::default(),
            exits: Default::default(),
            place_lock: Default::default(),
        };
        // Reaper: exits when the last Manager clone is dropped.
        let (w, exits): (Weak<Map>, _) = (Arc::downgrade(&m.running), m.exits.clone());
        let _ = std::thread::Builder::new().name("vm-reaper".into()).spawn(move || loop {
            std::thread::sleep(Duration::from_secs(1));
            let Some(running) = w.upgrade() else { break };
            reap(&running, &exits);
        });
        m
    }

    /// Create directory, disk image and EFI vars. Does not start the VM.
    ///
    /// On btrfs the VM directory (and `vms_root()`, so later VMs inherit it) gets the NOCOW
    /// attribute *before* qemu-img creates the image: btrfs only applies it to new, empty files
    /// (vm::nocow; bench: seq write ×6, rand write ×1.9 versus a CoW image).
    pub fn create(&self, cfg: &VmConfig) -> Res<()> {
        let root = super::config::vms_root();
        std::fs::create_dir_all(&root).map_err(|e| format!("Не удалось создать папку ВМ: {e}"))?;
        nocow::set(&root); // no-op when already set or not btrfs
        std::fs::create_dir_all(cfg.dir()).map_err(|e| format!("Не удалось создать папку ВМ: {e}"))?;
        if !cfg.disk().exists() {
            // Only affects files created from now on; an existing image keeps its state.
            nocow::set(&cfg.dir());
        }
        if !cfg.disk().exists() {
            let out = Command::new(&self.caps.qemu_img)
                .args(["create", "-f", "qcow2", "-o", "cluster_size=64k,lazy_refcounts=on,preallocation=metadata"])
                .arg(cfg.disk())
                .arg(format!("{}G", cfg.disk_gb.max(1)))
                .output()
                .map_err(|e| format!("qemu-img не запустился: {e}"))?;
            if !out.status.success() {
                return Err(format!("Не удалось создать диск: {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
        }
        self.ensure_efi_vars(cfg)?;
        cfg.save().map_err(|e| format!("Не удалось сохранить конфигурацию: {e}"))
    }

    /// Make sure the VM's EFI vars come from the same firmware pair the builder will use
    /// (e.g. after toggling Secure Boot or a distro firmware change). Returns a UI note if the
    /// vars had to be reset.
    pub fn ensure_efi_vars(&self, cfg: &VmConfig) -> Res<Option<Reason>> {
        let Some(fw) = (if cfg.uefi { self.caps.firmware(cfg.secure_boot) } else { None }) else {
            return Ok(None);
        };
        let vars = cfg.efi_vars();
        let marker = cfg.dir().join("efivars.template");
        let want = fw.vars.to_string_lossy().into_owned();
        let ok = vars.exists()
            && match std::fs::read_to_string(&marker) {
                Ok(have) => have.trim() == want,
                // VMs created before the marker existed: accept if format (and raw size) match.
                Err(_) => {
                    let fmt = |p: &Path| std::fs::read(p).ok().map(|b| b.starts_with(b"QFI\xfb"));
                    let len = |p: &Path| std::fs::metadata(p).map(|m| m.len()).ok();
                    let same_fmt = fmt(&vars).is_some() && fmt(&vars) == fmt(&fw.vars);
                    same_fmt && (fw.vars_format == "qcow2" || len(&vars) == len(&fw.vars))
                }
            };
        let existed = vars.exists();
        if !ok {
            std::fs::create_dir_all(cfg.dir()).map_err(|e| e.to_string())?;
            std::fs::copy(&fw.vars, &vars).map_err(|e| format!("Не удалось скопировать EFI vars: {e}"))?;
            // templates are often read-only (0444); QEMU must be able to write the copy
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&vars, std::fs::Permissions::from_mode(0o600));
            }
        }
        // Stage 5: raw vars cannot be snapshotted ("pflash1 is writable but does not support
        // snapshots"); keep them as qcow2 (builder picks the format from the file).
        super::snapshot::ensure_vars_qcow2(&self.caps.qemu_img, &vars)?;
        std::fs::write(&marker, &want).map_err(|e| e.to_string())?;
        Ok((!ok && existed).then(|| {
            Reason::new("efi_reset", "Прошивка UEFI изменилась — переменные EFI сброшены", "UEFI firmware changed — EFI variables were reset")
        }))
    }

    pub fn state(&self, id: &str) -> RunState {
        let (qmp, last) = {
            let mut map = lock(&self.running);
            let Some(r) = map.get_mut(id) else { return RunState::Off };
            if !matches!(r.child.try_wait(), Ok(None)) {
                drop(map);
                reap(&self.running, &self.exits);
                return RunState::Off;
            }
            (r.qmp.clone(), r.last)
        };
        // Never block on a busy QMP channel (another command in flight): use the cached state.
        let Ok(mut q) = qmp.try_lock() else { return last };
        let st = match q.execute_timeout("query-status", Value::Null, QMP_FAST) {
            Ok(v) if v["status"] == "paused" => RunState::Paused,
            Ok(_) => RunState::Running,
            Err(_) => last,
        };
        drop(q);
        if let Some(r) = lock(&self.running).get_mut(id) {
            r.last = st;
        }
        st
    }

    /// VNC socket of a running VM shown in-app; `None` when off or shown in a QEMU window.
    pub fn vnc_socket(&self, id: &str) -> Option<PathBuf> {
        lock(&self.running).get(id).and_then(|r| r.vnc.clone())
    }

    /// Error explanation if the VM exited abnormally on its own since the last start.
    pub fn take_exit_error(&self, id: &str) -> Option<String> {
        reap(&self.running, &self.exits);
        lock(&self.exits).remove(id)
    }

    /// Reap VMs that exited on their own; returns their ids. (Also done by a background thread.)
    pub fn reap(&self) -> Vec<String> {
        reap(&self.running, &self.exits)
    }

    fn mark_busy(&self, id: &str) -> Res<BusyMark> {
        let map = lock(&self.running);
        let mut busy = lock(&self.busy);
        if !busy.insert(id.to_string()) {
            return Err("ВМ уже запускается или останавливается".into());
        }
        drop(map);
        Ok(BusyMark(self.busy.clone(), id.to_string()))
    }

    pub fn start(&self, cfg: &VmConfig) -> Res<Vec<Reason>> {
        if lock(&self.running).contains_key(&cfg.id) {
            return Err("ВМ уже запущена".into());
        }
        let _busy = self.mark_busy(&cfg.id)?;
        if lock(&self.running).contains_key(&cfg.id) {
            return Err("ВМ уже запущена".into());
        }
        lock(&self.exits).remove(&cfg.id);
        // Stage 5: VFIO host readiness (bound driver, group node, memlock, ids) before anything
        // is created or spawned; the errors carry the admin's steps.
        let vfio_warnings = self.start_check(cfg).map_err(|errs| errs.iter().map(|r| r.ru.as_str()).collect::<Vec<_>>().join("\n\n"))?;
        if !cfg.disk().exists() {
            self.create(cfg)?;
        }
        let mut notes: Vec<Reason> = self.ensure_efi_vars(cfg)?.into_iter().collect();
        notes.extend(vfio_warnings);
        prepare_run_dir(&cfg.run_dir())?;

        // Fallbacks, applied one at a time based on QEMU's error output.
        let mut o = Opts::from_caps(&self.caps);
        let mut last_err = String::new();
        for _ in 0..5 {
            let _ = std::fs::remove_file(cfg.qmp_socket());
            // virtiofsd daemons before QEMU (it connects to their sockets at startup); restarted
            // for every attempt (they exit when QEMU disconnects). Failure → virtio-9p.
            let mut shares = match share::Live::start(cfg, &self.caps, o.share_9p) {
                Ok(s) => s,
                Err(r) => {
                    o.share_9p = true;
                    notes.push(r);
                    continue;
                }
            };
            notes.extend(shares.take_notes());
            // swtpm runs with --terminate, so it is restarted for every attempt.
            let mut tpm = Guard(if cfg.tpm { Some(self.start_swtpm(cfg)?) } else { None });
            let plan = builder::build_with(cfg, &self.caps, &o);
            // stderr goes straight to a file: an undrained pipe would eventually block QEMU.
            let log = std::fs::File::create(cfg.log()).map_err(|e| format!("Не удалось создать лог: {e}"))?;
            let mut child = Guard(Some(
                Command::new(&self.caps.qemu)
                    .args(&plan.args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(log)
                    .spawn()
                    .map_err(|e| format!("Не удалось запустить QEMU: {e}"))?,
            ));
            match Qmp::connect_while(&cfg.qmp_socket(), Duration::from_secs(15), || child.alive()) {
                Ok(mut qmp) => {
                    // Stage 5: load a RAM snapshot reverted while off (builder added -S), then run.
                    notes.extend(super::snapshot::resume_pending(cfg, &mut qmp));
                    // Persisted balloon target: the device keeps it until the guest driver loads.
                    if let Some(t) = cfg.balloon_target().filter(|_| settings::has_balloon_device(cfg)) {
                        let _ = qmp.execute_timeout("balloon", json!({ "value": t as u64 * MB }), QMP_FAST);
                    }
                    // Pinning + CPU cap (best effort, notes only). Held until the VM is in the map
                    // so a concurrently started VM sees our pinned CPUs.
                    let _pl = lock(&self.place_lock);
                    let pid = child.0.as_ref().map(|c| c.id()).unwrap_or(0);
                    let avoid = self.pinned_cpus(&cfg.id);
                    let place = placement::place(pid, &mut qmp, cfg, &avoid);
                    notes.extend(place.notes.iter().cloned());
                    let r = Running {
                        child: child.take().expect("child"),
                        tpm: tpm.take(),
                        qmp: Arc::new(Mutex::new(qmp)),
                        log: cfg.log(),
                        run_dir: cfg.run_dir(),
                        last: RunState::Running,
                        vcpus: cfg.cpus.max(1),
                        cpu_prev: None,
                        vnc: plan.vnc.clone(),
                        place,
                        net: plan.net,
                        tap: None,
                        shares: Arc::new(Mutex::new(shares)),
                    };
                    lock(&self.running).insert(cfg.id.clone(), r);
                    notes.extend(plan.notes);
                    return Ok(notes);
                }
                Err(e) => {
                    drop(child); // kill + reap before reading the log
                    drop(tpm);
                    last_err = read_log(&cfg.log());
                    if last_err.is_empty() {
                        last_err = e.to_string();
                    }
                    let low = last_err.to_lowercase();
                    // Hugepage pool drained between the free-pages check and QEMU's prealloc.
                    if o.hugepages && cfg.hugepages && ["backing store", "hugetlb", "free host memory pages"].iter().any(|k| low.contains(k)) {
                        o.hugepages = false;
                        notes.push(Reason::new(
                            "no_hugepages",
                            "Не удалось выделить hugepages (пул занят) — используются обычные страницы / THP",
                            "Could not allocate hugepages (pool exhausted) — using regular pages / THP",
                        ));
                    } else if !o.share_9p
                        && !cfg.shares.is_empty()
                        && ["vhost-user", "vhost_user", "vhost-user-fs", "vmf-fs"].iter().any(|k| low.contains(k))
                    {
                        o.share_9p = true;
                        notes.push(Reason::new(
                            "share_virtiofs_failed",
                            "QEMU не подключил virtiofs — общие папки через virtio-9p",
                            "QEMU could not attach virtiofs — shared folders use virtio-9p",
                        ));
                    } else if let Some((aio, note)) = next_aio(o.aio, o.cache, &low) {
                        o.aio = aio;
                        notes.retain(|n| !n.code.starts_with("no_io_uring") && n.code != "no_native_aio");
                        notes.push(note);
                    } else if is_audio_err(&low) && o.audio != "none" {
                        o.audio = "none";
                    } else if o.cache == "none"
                        && (low.contains("o_direct") || (low.contains("disk.qcow2") && low.contains("invalid argument")))
                    {
                        o.cache = "writeback";
                        notes.push(Reason::new("no_o_direct", "ФС не поддерживает O_DIRECT — используется cache=writeback", "The file system has no O_DIRECT — using cache=writeback"));
                    } else {
                        break;
                    }
                }
            }
        }
        let _ = std::fs::remove_dir_all(cfg.run_dir());
        Err(explain(&last_err))
    }

    /// Host checks that must pass before `start` (VFIO passthrough: `VfioHost::check_config`).
    /// `Ok(warnings)` → start may proceed (show them as notes); `Err(errors)` → `start` refuses
    /// with these reasons (bilingual; `start` itself returns their Russian text). With passthrough
    /// it also raises this process's soft memlock limit to the hard one (inherited by QEMU).
    pub fn start_check(&self, cfg: &VmConfig) -> Result<Vec<Reason>, Vec<Reason>> {
        if !vfio::active(cfg) {
            return Ok(Vec::new());
        }
        let _ = vfio::raise_memlock_soft(); // before the probe, so the memlock check sees it
        let e = vfio::VfioHost::probe().check_config(cfg);
        if e.ok() {
            Ok(e.warnings)
        } else {
            Err(e.errors)
        }
    }

    fn start_swtpm(&self, cfg: &VmConfig) -> Res<Child> {
        let swtpm = self.caps.swtpm.as_ref().ok_or("Для TPM нужен swtpm (Fedora: sudo dnf install swtpm swtpm-tools)")?;
        let dir = cfg.tpm_dir();
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let sock = cfg.tpm_socket();
        let _ = std::fs::remove_file(&sock);
        let log_path = dir.join("swtpm.log");
        let log = std::fs::File::create(&log_path).map_err(|e| e.to_string())?;
        let mut child = Guard(Some(
            Command::new(swtpm)
                .args(["socket", "--tpm2", "--terminate", "--tpmstate"])
                .arg(format!("dir={}", dir.display()))
                .arg("--ctrl")
                .arg(format!("type=unixio,path={}", sock.display()))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(log)
                .spawn()
                .map_err(|e| format!("swtpm не запустился: {e}"))?,
        ));
        for _ in 0..100 {
            if sock.exists() {
                return Ok(child.take().expect("child"));
            }
            if !child.alive() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(child);
        let err = read_log(&log_path);
        Err(format!("swtpm не создал сокет{}{}", if err.is_empty() { "" } else { ": " }, err))
    }

    fn qmp(&self, id: &str, cmd: &str, args: Value) -> Res<Value> {
        self.qmp_t(id, cmd, args, super::qmp::DEFAULT_TIMEOUT)
    }

    fn qmp_t(&self, id: &str, cmd: &str, args: Value, t: Duration) -> Res<Value> {
        let q = lock(&self.running).get(id).map(|r| r.qmp.clone()).ok_or("ВМ не запущена")?;
        let res = lock(&q).execute_timeout(cmd, args, t).map_err(|e| format!("QMP {cmd}: {e}"));
        res
    }

    /// Run `f` with the running VM's QMP connection (live operations of other modules, e.g. vm::usb).
    pub fn with_qmp<T>(&self, id: &str, f: impl FnOnce(&mut Qmp) -> T) -> Res<T> {
        let q = lock(&self.running).get(id).map(|r| r.qmp.clone()).ok_or("ВМ не запущена")?;
        let mut g = lock(&q);
        Ok(f(&mut g))
    }

    fn set_last(&self, id: &str, st: RunState) {
        if let Some(r) = lock(&self.running).get_mut(id) {
            r.last = st;
        }
    }

    pub fn pause(&self, id: &str) -> Res<()> {
        self.qmp(id, "stop", Value::Null)?;
        self.set_last(id, RunState::Paused);
        Ok(())
    }
    pub fn resume(&self, id: &str) -> Res<()> {
        self.qmp(id, "cont", Value::Null)?;
        self.set_last(id, RunState::Running);
        Ok(())
    }
    /// ACPI power button — the guest shuts down cleanly (the reaper collects QEMU afterwards).
    pub fn shutdown(&self, id: &str) -> Res<()> {
        self.qmp(id, "system_powerdown", Value::Null).map(|_| ())
    }
    /// Hard power-off. Asks QEMU to quit, kills it after 5 s if it does not.
    pub fn force_off(&self, id: &str) -> Res<()> {
        let _busy = self.mark_busy(id);
        let Some(mut r) = lock(&self.running).remove(id) else { return Ok(()) };
        // Don't wait behind a stuck command: if QMP is busy, go straight to kill.
        if let Ok(mut q) = r.qmp.try_lock() {
            let _ = q.execute_timeout("quit", Value::Null, QMP_FAST);
        }
        let status = wait_or_kill(&mut r.child, Duration::from_secs(5));
        finish(&self.exits, id, r, status, true);
        Ok(())
    }
    pub fn set_balloon(&self, id: &str, mb: u64) -> Res<()> {
        self.qmp(id, "balloon", json!({ "value": mb * MB })).map(|_| ())
    }

    /// RAM the guest currently has (MB) per virtio-balloon; `None` without a balloon device.
    pub fn balloon_info(&self, id: &str) -> Res<Option<u64>> {
        match self.qmp_t(id, "query-balloon", Value::Null, QMP_FAST) {
            Ok(v) => Ok(v["actual"].as_u64().map(|b| b / MB)),
            // "No balloon device has been activated"
            Err(e) if e.to_lowercase().contains("balloon device") => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Cumulative I/O of the system disk since QEMU started.
    pub fn disk_stats(&self, id: &str) -> Res<DiskStats> {
        let v = self.qmp_t(id, "query-blockstats", Value::Null, QMP_FAST)?;
        let e = v
            .as_array()
            .and_then(|a| a.iter().find(|e| e["device"] == DISK_ID))
            .ok_or("query-blockstats: системный диск не найден")?;
        let st = &e["stats"];
        let n = |k: &str| st[k].as_u64().unwrap_or(0);
        Ok(DiskStats {
            read_bytes: n("rd_bytes"),
            write_bytes: n("wr_bytes"),
            read_ops: n("rd_operations"),
            write_ops: n("wr_operations"),
        })
    }

    /// Host CPU and RSS of the QEMU process. Cheap (/proc reads, no QMP); call periodically —
    /// the CPU share is computed against the previous call. `None` if not running / not Linux.
    /// Network counters are separate: see [`Manager::net_stats`].
    pub fn process_stats(&self, id: &str) -> Option<ProcStats> {
        let mut map = lock(&self.running);
        let r = map.get_mut(id)?;
        let (ticks, rss_kb) = proc_sample(r.child.id())?;
        let now = Instant::now();
        let (cpu, host_cpu) = match r.cpu_prev {
            Some((t, prev)) if now > t => {
                let busy_s = ticks.saturating_sub(prev) as f64 / CLK_TCK;
                let dt = now.duration_since(t).as_secs_f64();
                let host = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as f64;
                let pct = |n: f64| (busy_s / dt / n * 100.0).clamp(0.0, 100.0) as f32;
                (pct(r.vcpus as f64), pct(host))
            }
            _ => (0.0, 0.0),
        };
        r.cpu_prev = Some((now, ticks));
        Some(ProcStats { cpu_percent: cpu, host_cpu_percent: host_cpu, rss_mb: rss_kb / 1024 })
    }

    /// Network backend of a running VM (`None` when off).
    pub fn net_backend(&self, id: &str) -> Option<net::Backend> {
        lock(&self.running).get(id).map(|r| r.net)
    }

    /// Cumulative guest network counters of a running VM — only for the Bridge (tap) backend;
    /// passt / user networking expose none (`None`). Cheap (/proc + /sys reads); diff two calls.
    pub fn net_stats(&self, id: &str) -> Option<net::NetStats> {
        let (pid, tap) = {
            let map = lock(&self.running);
            let r = map.get(id).filter(|r| r.net.has_host_stats())?;
            (r.child.id(), r.tap.clone())
        };
        let tap = match tap {
            Some(t) => t,
            None => {
                let t = net::tap_ifname(pid)?;
                if let Some(r) = lock(&self.running).get_mut(id) {
                    r.tap = Some(t.clone());
                }
                t
            }
        };
        net::tap_stats(&tap)
    }

    /// Shared-folder backend of a running VM (`None` when off).
    pub fn share_backend(&self, id: &str) -> Option<share::Backend> {
        let l = lock(&self.running).get(id).map(|r| r.shares.clone())?;
        let b = lock(&l).backend;
        Some(b)
    }

    /// What may change on the VM's shared folders now: static host facts while off, hot-plug
    /// state (backend, shared RAM, free slots, paused) while running.
    pub fn share_locks(&self, cfg: &VmConfig) -> share::Locks {
        let live = lock(&self.running).get(&cfg.id).map(|r| r.shares.clone());
        match live {
            None => share::locks_off(cfg, &self.caps),
            Some(l) => {
                let paused = self.state(&cfg.id) == RunState::Paused;
                let locks = lock(&l).locks(paused);
                locks
            }
        }
    }

    /// Guest-side mount instructions for the VM's shares (backend in use, or planned when off).
    pub fn share_help(&self, cfg: &VmConfig) -> Vec<Reason> {
        let live = lock(&self.running).get(&cfg.id).map(|r| r.shares.clone());
        if let Some(l) = live {
            let help = lock(&l).guest_help();
            return help;
        }
        let p = share::plan(cfg, &self.caps, false);
        p.items.iter().map(|(_, s)| share::guest_help(cfg.guest, p.backend, s)).collect()
    }

    /// Hot-plug the running VM's shares to `want`; returns the list really attached + errors.
    fn sync_shares_live(&self, id: &str, want: &[share::Share]) -> (Vec<share::Share>, Vec<Reason>) {
        let Some((l, q)) = lock(&self.running).get(id).map(|r| (r.shares.clone(), r.qmp.clone())) else {
            return (want.to_vec(), vec![]);
        };
        let mut live = lock(&l);
        let mut f = |cmd: &str, args: Value| lock(&q).execute_timeout(cmd, args, QMP_FAST).map_err(|e| format!("QMP {cmd}: {e}"));
        let errs = live.sync(want, &mut f);
        (live.config_shares(want), errs)
    }

    /// Apply edited settings. Validates against `settings::validate` (locks + ranges), then:
    /// - VM off: grows the disk image (`qemu-img resize`, never shrinks), re-syncs EFI vars when
    ///   UEFI/Secure Boot changed, prepares TPM state, saves the config;
    /// - VM running/paused: only live changes — name/label, disk growth (QMP block_resize),
    ///   balloon target (QMP balloon); anything else is rejected with a reason.
    ///
    /// The id (directory) never changes, so renaming is just a save.
    pub fn apply(&self, old: &VmConfig, new: &VmConfig) -> Result<ApplyReport, Reason> {
        let mut new = new.clone();
        new.normalize();
        let _busy = self.mark_busy(&new.id).map_err(|_| {
            Reason::new("busy", "ВМ сейчас запускается или останавливается — повторите позже.", "The VM is starting or stopping — try again shortly.")
        })?;
        let state = self.state(&new.id);
        // share locks: live hot-plug state while running, static host facts while off
        let share_locks = (old.shares != new.shares).then(|| self.share_locks(&new));
        settings::validate_with(old, &new, state, &self.caps, HostRes::probe(), share_locks.as_ref())?;

        let changes = describe(old, &new);
        let mut rep =
            ApplyReport { live: vec![], next_boot: vec![], notes: vec![], failed: vec![], config: new.clone() };
        if state == RunState::Off {
            if new.disk_gb > old.disk_gb && new.disk().exists() {
                self.grow_image(&new).map_err(Reason::other)?;
            }
            new.save().map_err(|e| Reason::other(format!("Не удалось сохранить конфигурацию: {e}")))?;
            if old.uefi != new.uefi || old.secure_boot != new.secure_boot {
                if let Some(n) = self.ensure_efi_vars(&new).map_err(Reason::other)? {
                    rep.notes.push(n);
                }
            }
            if new.tpm && !old.tpm {
                create_private_dir(&new.tpm_dir()).map_err(Reason::other)?;
            }
            if old.tpm && !new.tpm && new.tpm_dir().exists() {
                rep.notes.push(Reason::new(
                    "tpm_kept",
                    "Состояние TPM сохранено: при повторном включении ключи (BitLocker и др.) вернутся.",
                    "TPM state was kept: re-enabling TPM restores its keys (BitLocker etc.).",
                ));
            }
            for (field, r) in changes {
                if matches!(field, Field::Name | Field::Label) {
                    rep.live.push(r);
                } else {
                    rep.next_boot.push(r);
                }
            }
        } else {
            // validate() guarantees only live fields (name/label/disk/balloon target/CPU cap/
            // pinning/shares) and the USB attach-at-start list differ here.
            let mut saved = new.clone();
            for (field, r) in changes {
                if field == Field::Shares {
                    // hot-plug (vm::share): save what is really attached, report each failure
                    let (kept, errs) = self.sync_shares_live(&new.id, &new.shares);
                    saved.shares = kept;
                    if errs.is_empty() {
                        rep.live.push(r);
                    } else {
                        rep.failed.extend(errs);
                    }
                    continue;
                }
                if field == Field::Usb {
                    rep.next_boot.push(r); // saved below; live attach is usb_attach
                    continue;
                }
                let res = match field {
                    Field::Disk => self.grow_live(&new),
                    Field::BalloonTarget => {
                        let mb = new.balloon_target().unwrap_or(new.ram_mb);
                        self.qmp(&new.id, "balloon", json!({ "value": mb as u64 * MB })).map(|_| ())
                    }
                    Field::CpuCap => self.set_cpu_cap_live(&new),
                    Field::Pin => self.set_pin_live(&new),
                    _ => Ok(()),
                };
                match res {
                    Ok(()) => rep.live.push(r),
                    Err(e) => {
                        match field {
                            Field::Disk => saved.disk_gb = old.disk_gb,
                            Field::BalloonTarget => saved.balloon_target_mb = old.balloon_target_mb,
                            Field::CpuCap => saved.cpu_cap_percent = old.cpu_cap_percent,
                            Field::Pin => saved.pin_vcpus = old.pin_vcpus,
                            _ => {}
                        }
                        rep.failed.push(Reason::new("live_failed", format!("{}: {e}", r.ru), format!("{}: {e}", r.en)));
                    }
                }
            }
            saved.save().map_err(|e| Reason::other(format!("Не удалось сохранить конфигурацию: {e}")))?;
            rep.config = saved;
        }
        Ok(rep)
    }

    /// Virtual size of the disk image in bytes.
    fn image_size(&self, path: &Path) -> Res<u64> {
        let out = Command::new(&self.caps.qemu_img)
            .args(["info", "--output=json", "-U"])
            .arg(path)
            .output()
            .map_err(|e| format!("qemu-img не запустился: {e}"))?;
        if !out.status.success() {
            return Err(format!("qemu-img info: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        let v: Value = serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
        v["virtual-size"].as_u64().ok_or_else(|| "qemu-img info: нет virtual-size".into())
    }

    /// Offline growth. Never shrinks: if the image is already as large, nothing happens.
    fn grow_image(&self, cfg: &VmConfig) -> Res<()> {
        let want = cfg.disk_gb as u64 * GB;
        if self.image_size(&cfg.disk())? >= want {
            return Ok(());
        }
        let out = Command::new(&self.caps.qemu_img)
            .args(["resize", "-f", "qcow2"])
            .arg(cfg.disk())
            .arg(want.to_string())
            .output()
            .map_err(|e| format!("qemu-img не запустился: {e}"))?;
        if !out.status.success() {
            return Err(format!("Не удалось увеличить диск: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        Ok(())
    }

    /// Live growth through QMP (the guest sees the new size immediately; partitions are the
    /// guest's business). Never shrinks.
    fn grow_live(&self, cfg: &VmConfig) -> Res<()> {
        let want = cfg.disk_gb as u64 * GB;
        let blocks = self.qmp(&cfg.id, "query-block", Value::Null)?;
        let cur = blocks
            .as_array()
            .and_then(|a| a.iter().find(|b| b["device"] == DISK_ID))
            .and_then(|b| b["inserted"]["image"]["virtual-size"].as_u64())
            .ok_or("query-block: системный диск не найден")?;
        if cur >= want {
            return Ok(());
        }
        self.qmp(&cfg.id, "block_resize", json!({ "device": DISK_ID, "size": want })).map(|_| ())
    }

    /// Host CPUs pinned by running VMs other than `except`.
    fn pinned_cpus(&self, except: &str) -> Vec<usize> {
        lock(&self.running)
            .iter()
            .filter(|(id, _)| id.as_str() != except)
            .filter_map(|(_, r)| r.place.pin.as_ref())
            .flat_map(|p| p.vcpus.iter().copied())
            .collect()
    }

    /// Run `f` on a copy of the VM's placement (no map lock held during the slow part), then
    /// store the result back.
    fn with_placement(&self, id: &str, f: impl FnOnce(&mut Placement, u32) -> Result<(), Reason>) -> Res<()> {
        let _pl = lock(&self.place_lock);
        let (mut p, pid) = {
            let map = lock(&self.running);
            let r = map.get(id).ok_or("ВМ не запущена")?;
            (r.place.clone(), r.child.id())
        };
        let res = f(&mut p, pid);
        if let Some(r) = lock(&self.running).get_mut(id) {
            r.place = p;
        }
        res.map_err(|r| r.en)
    }

    fn set_cpu_cap_live(&self, cfg: &VmConfig) -> Res<()> {
        let vcpus = lock(&self.running).get(&cfg.id).map(|r| r.vcpus).unwrap_or(cfg.cpus);
        self.with_placement(&cfg.id, |p, pid| placement::set_cap(p, pid, &cfg.id, cfg.cpu_cap_percent, vcpus))
    }

    fn set_pin_live(&self, cfg: &VmConfig) -> Res<()> {
        let avoid = self.pinned_cpus(&cfg.id);
        self.with_placement(&cfg.id, |p, pid| {
            if !cfg.pin_vcpus {
                return placement::unpin(p, pid);
            }
            if p.vcpu_tids.is_empty() {
                return Err(Reason::new("pin_failed", "Нет данных о потоках vCPU.", "vCPU thread ids are unknown."));
            }
            placement::pin(p, pid, &avoid)
        })
    }

    /// Where the VM's vCPUs run, the CPU cap in effect and placement notes (for the UI).
    /// Reads /proc and cgroupfs; cheap, no QMP. `None` when the VM is not running.
    pub fn placement_info(&self, id: &str) -> Option<PlacementInfo> {
        let (p, pid, vcpus) = {
            let map = lock(&self.running);
            let r = map.get(id)?;
            (r.place.clone(), r.child.id(), r.vcpus)
        };
        Some(placement::info(&p, pid, vcpus))
    }

    /// Whether the VM's disk image sits on btrfs without NOCOW (it fragments under random writes;
    /// see `optimize_disk`). Cheap: one statfs + one ioctl.
    pub fn disk_is_cow(&self, cfg: &VmConfig) -> bool {
        cfg.disk().exists() && nocow::state(&cfg.disk()) == nocow::Cow::Cow
    }

    /// Rewrite a CoW disk image on btrfs into a fresh NOCOW file. VM must be off.
    ///
    /// Safe order: sparse copy into `disk.qcow2.nocow-tmp` (+C set while empty, verified), fsync,
    /// verify size + header; hard link the original as `disk.qcow2.cow-old`; atomic rename of the
    /// copy over `disk.qcow2`; fsync the directory; only then drop the old file. Any failure before
    /// the rename leaves the original untouched; the temp file is removed.
    pub fn optimize_disk(&self, cfg: &VmConfig) -> Res<()> {
        let _busy = self.mark_busy(&cfg.id).map_err(|_| "ВМ сейчас запускается или останавливается".to_string())?;
        if lock(&self.running).contains_key(&cfg.id) {
            return Err("Сначала выключите ВМ".into());
        }
        let disk = cfg.disk();
        match nocow::state(&disk) {
            nocow::Cow::Cow => {}
            nocow::Cow::Nocow => return Ok(()),
            nocow::Cow::NotBtrfs => return Err("Диск не на btrfs — оптимизация не нужна".into()),
        }
        // Another QEMU (outside VMForge) holding the image? qemu-img takes the image lock.
        let out = Command::new(&self.caps.qemu_img)
            .args(["info", "--output=json"])
            .arg(&disk)
            .output()
            .map_err(|e| format!("qemu-img не запустился: {e}"))?;
        if !out.status.success() {
            return Err(format!("Диск занят или повреждён: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        #[cfg(unix)]
        let used = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&disk).map(|m| m.blocks() * 512).unwrap_or(0)
        };
        #[cfg(not(unix))]
        let used = std::fs::metadata(&disk).map(|m| m.len()).unwrap_or(0);
        if let Some(free) = nocow::free_bytes(&cfg.dir()) {
            if free < used + 512 * MB {
                return Err(format!("Недостаточно места: нужно {} МБ, свободно {} МБ", (used + 512 * MB) / MB, free / MB));
            }
        }
        // New files in the VM dir (EFI vars after a reset, later images) should be NOCOW too.
        nocow::set(&cfg.dir());
        let tmp = cfg.dir().join("disk.qcow2.nocow-tmp");
        let old = cfg.dir().join("disk.qcow2.cow-old");
        nocow::copy_to_nocow(&disk, &tmp).map_err(|e| format!("Не удалось скопировать диск: {e}"))?;
        let _ = std::fs::remove_file(&old);
        if let Err(e) = std::fs::hard_link(&disk, &old) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("Не удалось сохранить исходный диск: {e}"));
        }
        if let Err(e) = std::fs::rename(&tmp, &disk) {
            let _ = std::fs::remove_file(&tmp);
            let _ = std::fs::remove_file(&old);
            return Err(format!("Не удалось заменить диск: {e}"));
        }
        if let Ok(d) = std::fs::File::open(cfg.dir()) {
            let _ = d.sync_all();
        }
        let _ = std::fs::remove_file(&old);
        if nocow::state(&disk) != nocow::Cow::Nocow {
            return Err("Диск скопирован, но атрибут NOCOW не установлен".into());
        }
        Ok(())
    }

    pub fn delete(&self, cfg: &VmConfig) -> Res<()> {
        let _busy = self.mark_busy(&cfg.id).map_err(|_| "Сначала выключите ВМ".to_string())?;
        if lock(&self.running).contains_key(&cfg.id) {
            return Err("Сначала выключите ВМ".into());
        }
        let _ = std::fs::remove_dir_all(cfg.run_dir());
        std::fs::remove_dir_all(cfg.dir()).map_err(|e| format!("Не удалось удалить: {e}"))
    }

    /// Stage 5 (vm::snapshot): run `f` with the VM's QMP channel while it runs or is paused
    /// (`Some`), `None` while it is off. With `exclusive` the VM is marked busy meanwhile (no
    /// start/delete/apply/second snapshot operation); listing passes `false`.
    pub fn snapshot_access<T>(&self, id: &str, exclusive: bool, f: impl FnOnce(Option<&Mutex<Qmp>>) -> T) -> Result<T, Reason> {
        let _busy = if exclusive {
            Some(self.mark_busy(id).map_err(|_| {
                Reason::new("busy", "ВМ сейчас запускается, останавливается или занята другой операцией — повторите позже.", "The VM is starting, stopping or busy with another operation — try again shortly.")
            })?)
        } else {
            None
        };
        let q = lock(&self.running).get(id).map(|r| r.qmp.clone());
        Ok(f(q.as_deref()))
    }

    pub fn shutdown_all(&self) {
        let ids: Vec<String> = lock(&self.running).keys().cloned().collect();
        for id in ids {
            let _ = self.force_off(&id);
        }
    }
}

const MB: u64 = 1024 * 1024;
const GB: u64 = 1024 * MB;
/// USER_HZ: 100 on every mainstream Linux architecture.
const CLK_TCK: f64 = 100.0;

/// (utime + stime ticks, VmRSS kB) of a process.
#[cfg(target_os = "linux")]
fn proc_sample(pid: u32) -> Option<(u64, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let ticks = parse_stat_ticks(&stat)?;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let rss = status.lines().find(|l| l.starts_with("VmRSS:"))?.split_whitespace().nth(1)?.parse().ok()?;
    Some((ticks, rss))
}
#[cfg(not(target_os = "linux"))]
fn proc_sample(_pid: u32) -> Option<(u64, u64)> {
    None // TODO stage 4: GetProcessTimes / proc_pidinfo
}

/// utime + stime from /proc/<pid>/stat (fields 14 and 15; comm may contain spaces/parens).
fn parse_stat_ticks(stat: &str) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    // rest starts at field 3 (state) → utime is index 11, stime 12
    Some(f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?)
}

fn create_private_dir(dir: &Path) -> Res<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| e.to_string())
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Name,
    Label,
    Disk,
    BalloonTarget,
    /// Applied live (cgroup cpu.max of the VM's scope).
    CpuCap,
    /// Applied live (re-pin / unpin the QEMU threads).
    Pin,
    /// Shared folders: hot-plugged (virtio-fs) or next boot.
    Shares,
    /// USB attach-at-start list: editable while running, takes effect at the next start
    /// (live attach/detach is separate: `usb_attach` / `usb_detach`).
    Usb,
    Other,
}

/// Human-readable list of what differs between two configs.
fn describe(old: &VmConfig, new: &VmConfig) -> Vec<(Field, Reason)> {
    let mut v = Vec::new();
    let onoff = |b: bool| if b { ("вкл", "on") } else { ("выкл", "off") };
    let mut push = |f, ru: String, en: String| v.push((f, Reason::new("change", ru, en)));
    if old.name != new.name {
        push(Field::Name, format!("Имя: {}", new.name), format!("Name: {}", new.name));
    }
    if old.os_label != new.os_label {
        push(Field::Label, format!("ОС: {}", new.os_label), format!("OS: {}", new.os_label));
    }
    if old.cpus != new.cpus {
        push(Field::Other, format!("Ядра: {} → {}", old.cpus, new.cpus), format!("CPU cores: {} → {}", old.cpus, new.cpus));
    }
    if old.ram_mb != new.ram_mb {
        push(Field::Other, format!("ОЗУ: {} → {} МБ", old.ram_mb, new.ram_mb), format!("Memory: {} → {} MB", old.ram_mb, new.ram_mb));
    }
    if old.balloon != new.balloon {
        let (r, e) = onoff(new.balloon);
        push(Field::Other, format!("Динамическая память: {r}"), format!("Dynamic memory: {e}"));
    }
    if old.balloon_target_mb != new.balloon_target_mb {
        let t = new.balloon_target().unwrap_or(new.ram_mb);
        push(Field::BalloonTarget, format!("Память гостя (balloon): {t} МБ"), format!("Guest memory (balloon): {t} MB"));
    }
    if old.disk_gb != new.disk_gb {
        push(Field::Disk, format!("Диск: {} → {} ГБ", old.disk_gb, new.disk_gb), format!("Disk: {} → {} GB", old.disk_gb, new.disk_gb));
    }
    if old.gpu != new.gpu {
        push(Field::Other, format!("Видео: {:?}", new.gpu), format!("Graphics: {:?}", new.gpu));
    }
    if old.vram_mb != new.vram_mb {
        push(Field::Other, format!("Видеопамять: {} МБ", new.vram_mb), format!("Video memory: {} MB", new.vram_mb));
    }
    if old.display != new.display {
        let (r, e) = match new.display {
            super::config::DisplayMode::InApp => ("в окне VMForge", "in the VMForge window"),
            super::config::DisplayMode::Window => ("отдельное окно", "separate window"),
        };
        push(Field::Other, format!("Экран: {r}"), format!("Display: {e}"));
    }
    for (name, a, b) in [("UEFI", old.uefi, new.uefi), ("Secure Boot", old.secure_boot, new.secure_boot), ("TPM", old.tpm, new.tpm)] {
        if a != b {
            let (r, e) = onoff(b);
            push(Field::Other, format!("{name}: {r}"), format!("{name}: {e}"));
        }
    }
    if old.cpu_cap_percent != new.cpu_cap_percent {
        let (r, e) = if new.cpu_cap_percent >= 100 {
            ("без лимита".to_string(), "none".to_string())
        } else {
            (format!("{} %", new.cpu_cap_percent), format!("{} %", new.cpu_cap_percent))
        };
        push(Field::CpuCap, format!("Лимит CPU: {r}"), format!("CPU cap: {e}"));
    }
    if old.pin_vcpus != new.pin_vcpus {
        let (r, e) = onoff(new.pin_vcpus);
        push(Field::Pin, format!("Закрепление vCPU: {r}"), format!("vCPU pinning: {e}"));
    }
    if old.net != new.net || old.net_bridge.trim() != new.net_bridge.trim() {
        let (r, e) = match new.net {
            super::config::NetMode::Auto => ("авто".to_string(), "auto".to_string()),
            super::config::NetMode::User => ("NAT (slirp)".into(), "NAT (slirp)".into()),
            super::config::NetMode::Passt => ("passt".into(), "passt".into()),
            super::config::NetMode::Bridge => (format!("мост {}", new.net_bridge.trim()), format!("bridge {}", new.net_bridge.trim())),
        };
        push(Field::Other, format!("Сеть: {r}"), format!("Network: {e}"));
    }
    if old.hugepages != new.hugepages {
        let (r, e) = onoff(new.hugepages);
        push(Field::Other, format!("Hugepages: {r}"), format!("Hugepages: {e}"));
    }
    if old.disk_multi_iothread != new.disk_multi_iothread {
        let (r, e) = onoff(new.disk_multi_iothread);
        push(Field::Other, format!("Несколько потоков ввода-вывода диска: {r}"), format!("Multiple disk I/O threads: {e}"));
    }
    if old.shares != new.shares {
        let tags = |v: &[share::Share]| v.iter().map(|s| s.tag.as_str()).collect::<Vec<_>>().join(", ");
        let t = if new.shares.is_empty() { "—".to_string() } else { tags(&new.shares) };
        push(Field::Shares, format!("Общие папки: {t}"), format!("Shared folders: {t}"));
    }
    if old.usb != new.usb {
        let names = new.usb.iter().map(|u| if u.name.is_empty() { format!("{:04x}:{:04x}", u.vendor, u.product) } else { u.name.clone() });
        let t = if new.usb.is_empty() { "—".to_string() } else { names.collect::<Vec<_>>().join(", ") };
        push(Field::Usb, format!("USB при запуске: {t}"), format!("USB at start: {t}"));
    }
    if old.pci_passthrough != new.pci_passthrough {
        let t = if new.pci_passthrough.is_empty() {
            "—".to_string()
        } else {
            new.pci_passthrough.iter().map(|p| p.addr.as_str()).collect::<Vec<_>>().join(", ")
        };
        push(Field::Other, format!("Проброс PCI: {t}"), format!("PCI passthrough: {t}"));
    }
    if old.guest != new.guest || old.iso != new.iso || old.virtio_win_iso != new.virtio_win_iso {
        push(Field::Other, "Оборудование ВМ (ISO/тип гостя)".into(), "VM hardware (ISO/guest type)".into());
    }
    v
}

struct BusyMark(Arc<Mutex<HashSet<String>>>, String);
impl Drop for BusyMark {
    fn drop(&mut self) {
        lock(&self.0).remove(&self.1);
    }
}

/// aio fallback after a failed start: io_uring → native (only with cache=none: Linux AIO needs
/// O_DIRECT) → threads. Bench (NOCOW): io_uring ≈ native at QD1, native ahead at QD8, threads
/// −29 % rand read / −32 % rand write at QD1, so threads is the last resort.
/// `low` = QEMU's stderr, lower-cased. `None` = not an aio error (or nothing left to try).
fn next_aio(cur: &str, cache: &str, low: &str) -> Option<(&'static str, Reason)> {
    let uring_err = low.contains("io_uring") || low.contains("io-uring");
    let native_err = ["linux aio", "native aio", "aio=native", "laio", "io_setup", "io_submit"].iter().any(|k| low.contains(k));
    match cur {
        "io_uring" if uring_err && cache == "none" => Some((
            "native",
            Reason::new("no_io_uring", "io_uring недоступен — используется aio=native", "io_uring unavailable — using aio=native"),
        )),
        "io_uring" if uring_err => Some((
            "threads",
            Reason::new("no_io_uring", "io_uring недоступен — используется aio=threads", "io_uring unavailable — using aio=threads"),
        )),
        "native" if native_err || uring_err => Some((
            "threads",
            Reason::new(
                "no_native_aio",
                "io_uring и Linux AIO недоступны — используется aio=threads (медленнее)",
                "io_uring and Linux AIO unavailable — using aio=threads (slower)",
            ),
        )),
        _ => None,
    }
}

fn is_audio_err(low: &str) -> bool {
    ["audiodev", "pipewire", "pulseaudio", "audio driver", "alsa:", "coreaudio", "dsound"].iter().any(|k| low.contains(k))
        || (low.contains("-audiodev") || low.contains("snd0"))
}

/// Turn raw QEMU stderr into an actionable message.
pub fn explain(err: &str) -> String {
    // VFIO errors first (they also mention memory / permissions, which would be misread below).
    if let Some(r) = vfio::explain(err) {
        return format!("{}\n\n{err}", r.ru);
    }
    let low = err.to_lowercase();
    let has = |ks: &[&str]| ks.iter().any(|k| low.contains(k));
    let hint = if low.contains("/dev/kvm") && has(&["permission denied", "no such file"]) || low.contains("could not access kvm") {
        "Нет доступа к KVM. Добавьте пользователя в группу kvm: sudo usermod -aG kvm $USER и перезайдите."
    } else if low.contains("failed to get \"write\" lock") || low.contains("failed to get shared \"write\" lock") {
        "Диск ВМ уже используется другим процессом QEMU."
    } else if low.contains("could not open") && low.contains(".iso") {
        "Не удаётся открыть ISO. Проверьте путь и права на чтение."
    } else if is_audio_err(&low) {
        "Аудио недоступно."
    } else if low.contains("is not a valid device model name") {
        "В этой сборке QEMU нет нужного устройства — доустановите пакет qemu-hw-* с ним (или qemu-desktop / qemu-full)."
    } else if has(&["virgl", "egl", "opengl", "gl=on", "virtio-vga-gl", "glx", "gbm", "rendernode"]) {
        "3D-ускорение не запустилось. Выберите режим видео «Без ускорения»."
    } else if has(&["gtk initialization failed", "could not initialize sdl", "cannot open display", "display backend"]) {
        "Не удалось открыть окно дисплея QEMU (нет графической сессии?)."
    } else if has(&["swtpm", "tpm-emulator", "chrtpm"]) {
        "Не удалось подключить TPM (swtpm)."
    } else if has(&["pflash", "ovmf", "edk2"]) {
        "Ошибка прошивки UEFI (OVMF). Попробуйте отключить Secure Boot или UEFI."
    } else if has(&["cannot allocate memory", "out of memory"]) {
        "Недостаточно памяти на хосте. Уменьшите объём ОЗУ ВМ."
    } else {
        "QEMU завершился с ошибкой."
    };
    if err.is_empty() { hint.into() } else { format!("{hint}\n\n{err}") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explain_is_specific() {
        // "gl" substrings in unrelated errors must not trigger the 3D hint
        assert!(explain("could not open 'global.img': No such file").starts_with("QEMU завершился"));
        assert!(explain("Failed to connect to PipeWire instance: Host is down").starts_with("Аудио"));
        assert!(explain("Could not access KVM kernel module: Permission denied").starts_with("Нет доступа к KVM"));
        assert!(explain("egl: no drm render node available").starts_with("3D"));
        assert!(explain("Could not open '/x/Win11.ISO': Permission denied").starts_with("Не удаётся открыть ISO"));
        assert!(explain("-device virtio-vga-gl: 'virtio-vga-gl' is not a valid device model name").starts_with("В этой сборке QEMU нет"));
        assert_eq!(explain(""), "QEMU завершился с ошибкой.");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn guard_kills_and_reaps() {
        let c = Command::new("sleep").arg("30").spawn().unwrap();
        let pid = c.id();
        drop(Guard(Some(c)));
        // reaped → /proc entry gone (not a zombie)
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    #[test]
    fn wait_or_kill_times_out() {
        let mut c = Command::new("sleep").arg("30").spawn().unwrap();
        let t = Instant::now();
        let s = wait_or_kill(&mut c, Duration::from_millis(200));
        assert!(t.elapsed() < Duration::from_secs(5));
        assert!(s.unwrap().code().is_none());
    }

    #[test]
    fn stat_parsing_handles_odd_comm() {
        let stat = "1234 (qemu (x) y) S 1 1234 1234 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 9 0 100 0 0";
        assert_eq!(parse_stat_ticks(stat), Some(300));
        assert_eq!(parse_stat_ticks("garbage"), None);
    }

    #[test]
    fn aio_fallback_chain() {
        // io_uring → native (cache=none) → threads
        let (a, n) = next_aio("io_uring", "none", "qemu: -drive ...: unable to use io_uring: function not implemented").unwrap();
        assert_eq!((a, n.code), ("native", "no_io_uring"));
        let (a, n) = next_aio("native", "none", "aio=native was specified, but is not supported: linux aio unavailable").unwrap();
        assert_eq!((a, n.code), ("threads", "no_native_aio"));
        // native needs O_DIRECT: with cache=writeback io_uring goes straight to threads
        assert_eq!(next_aio("io_uring", "writeback", "io_uring setup failed").unwrap().0, "threads");
        // nothing left / unrelated errors
        assert!(next_aio("threads", "none", "io_uring failed").is_none());
        assert!(next_aio("io_uring", "none", "could not open disk image").is_none());
        assert!(next_aio("native", "none", "pipewire: host is down").is_none());
    }

    #[test]
    fn describe_lists_changes() {
        let old = VmConfig { id: "a".into(), name: "A".into(), ..Default::default() };
        let mut new = old.clone();
        new.name = "B".into();
        new.disk_gb = 64;
        new.tpm = true;
        let d = describe(&old, &new);
        let fields: Vec<Field> = d.iter().map(|(f, _)| *f).collect();
        assert_eq!(fields, vec![Field::Name, Field::Disk, Field::Other]);
        assert_eq!(d[1].1.en, "Disk: 32 → 64 GB");
        assert_eq!(d[2].1.ru, "TPM: вкл");
        assert!(describe(&old, &old).is_empty());
        // stage 5: USB list (next boot even while running), PCI passthrough (cold)
        let mut new = old.clone();
        new.usb = vec![crate::vm::usb::UsbPassthrough { vendor: 0xffff, product: 0xfffe, port: None, name: String::new() }];
        new.pci_passthrough = vec![crate::vm::vfio::PciPassthrough { addr: "0000:01:00.0".into(), ..Default::default() }];
        let d = describe(&old, &new);
        assert_eq!(d.iter().map(|(f, _)| *f).collect::<Vec<_>>(), vec![Field::Usb, Field::Other]);
        assert_eq!((d[0].1.en.as_str(), d[1].1.en.as_str()), ("USB at start: ffff:fffe", "PCI passthrough: 0000:01:00.0"));
        // VFIO errors are explained before the generic memory / permission hints
        let e = explain("qemu: -device vfio-pci,host=0000:01:00.0: vfio 0000:01:00.0: group 12 is not viable");
        assert!(e.starts_with("QEMU: группа IOMMU не готова"), "{e}");
    }

    /// Real QEMU: settings applied offline (disk growth, TPM, rename) and live
    /// (block_resize, balloon), stats readable, run dir removed on stop.
    /// XDG_DATA_HOME=<tmp> XDG_RUNTIME_DIR=<tmp> cargo test --bin vmforge real_qemu_apply -- --ignored
    #[test]
    #[ignore]
    fn real_qemu_apply() {
        if std::env::var_os("XDG_DATA_HOME").is_none() {
            eprintln!("real_qemu_apply skipped: set XDG_DATA_HOME (and XDG_RUNTIME_DIR) to a temp dir");
            return;
        }
        let mut caps = Caps::probe().unwrap();
        caps.display = "none";
        let m = Manager::new(caps);
        // kill QEMU/swtpm even if an assertion fails
        struct Off(Manager);
        impl Drop for Off {
            fn drop(&mut self) {
                self.0.shutdown_all();
            }
        }
        let _off = Off(m.clone());
        let mut c = VmConfig::new("apply-test");
        c.disk_gb = 1;
        c.ram_mb = 1024;
        c.guest = crate::vm::config::GuestKind::Other;
        c.display = crate::vm::config::DisplayMode::Window;
        m.create(&c).unwrap();
        // btrfs: the VM dir, vms_root and the fresh image are NOCOW (vm::nocow)
        if nocow::is_btrfs(&c.dir()) {
            for p in [crate::vm::config::vms_root(), c.dir(), c.disk()] {
                assert_eq!(nocow::state(&p), nocow::Cow::Nocow, "{}", p.display());
            }
            assert!(!m.disk_is_cow(&c));
        } else {
            eprintln!("not on btrfs: NOCOW not exercised");
        }

        // offline: grow disk, enable TPM, rename (id stays)
        let mut n = c.clone();
        n.name = "Переименована".into();
        n.disk_gb = 2;
        n.tpm = true;
        n.balloon_target_mb = Some(768);
        n.hugepages = true;
        let r = m.apply(&c, &n).unwrap();
        assert!(r.failed.is_empty(), "{r:?}");
        assert_eq!(r.live.len(), 1); // name
        assert_eq!(r.next_boot.len(), 4); // balloon target, disk, TPM, hugepages
        assert_eq!(m.image_size(&c.disk()).unwrap(), 2 * GB);
        assert!(c.tpm_dir().is_dir());
        let saved = VmConfig::load(&c.dir()).unwrap();
        assert_eq!((saved.id.as_str(), saved.name.as_str(), saved.disk_gb), (c.id.as_str(), "Переименована", 2));
        // shrinking is refused
        let mut s = saved.clone();
        s.disk_gb = 1;
        assert_eq!(m.apply(&saved, &s).unwrap_err().code, "disk_shrink");

        let enough_huge = m.caps.perf.memfd && m.caps.perf.hugepage_pools().iter().any(|p| p.avail * p.bytes >= 1024 * MB);
        let notes = m.start(&saved).unwrap();
        assert!(saved.run_dir().is_dir());
        // hugepages: either backed by the pool or a fallback note (never a start failure)
        assert_eq!(notes.iter().any(|n| n.code == "no_hugepages"), !enough_huge, "{notes:?}");
        // network: the backend vm::net picks; host counters only for the bridge (tap)
        let b = m.net_backend(&c.id).unwrap();
        assert_eq!(b, net::choose(&saved, &m.caps, &mut Vec::new()));
        if b != net::Backend::Bridge {
            assert!(m.net_stats(&c.id).is_none());
        }
        // No guest OS → no balloon driver: `actual` stays at full RAM while the target is set.
        assert_eq!(m.balloon_info(&c.id).unwrap(), Some(1024));

        // live: cold change refused, disk growth + balloon applied
        let mut bad = saved.clone();
        bad.cpus = 4;
        assert_eq!(m.apply(&saved, &bad).unwrap_err().code, "running");
        let mut live = saved.clone();
        live.disk_gb = 3;
        live.balloon_target_mb = Some(512);
        let r = m.apply(&saved, &live).unwrap();
        assert!(r.failed.is_empty(), "{r:?}");
        assert_eq!(r.live.len(), 2);
        assert_eq!(r.config.disk_gb, 3);
        let blocks = m.qmp(&c.id, "query-block", Value::Null).unwrap();
        let size = blocks.as_array().unwrap().iter().find(|b| b["device"] == DISK_ID).unwrap()["inserted"]["image"]
            ["virtual-size"]
            .as_u64();
        assert_eq!(size, Some(3 * GB));
        assert_eq!(VmConfig::load(&c.dir()).unwrap().balloon_target_mb, Some(512));
        // balloon back to full RAM
        let mut full = r.config.clone();
        full.balloon_target_mb = None;
        assert!(m.apply(&r.config, &full).unwrap().failed.is_empty());
        assert_eq!(m.balloon_info(&c.id).unwrap(), Some(1024));

        m.disk_stats(&c.id).unwrap(); // counters may still be 0 this early in firmware
        assert!(m.process_stats(&c.id).unwrap().rss_mb > 0);
        std::thread::sleep(Duration::from_millis(500));
        let ps = m.process_stats(&c.id).unwrap();
        assert!((0.0..=100.0).contains(&ps.cpu_percent), "{ps:?}");

        let pid = lock(&m.running)[&c.id].child.id();
        m.force_off(&c.id).unwrap();
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        assert!(!c.run_dir().exists());
        assert_eq!(VmConfig::load(&c.dir()).unwrap().disk_gb, 3);
        m.delete(&c).unwrap();
    }

    /// Real QEMU: vCPU pinning (thread affinity read back from /proc), CPU cap via the transient
    /// scope's cpu.max, live changes of both, a second VM avoiding the first one's CPUs, cleanup.
    /// XDG_DATA_HOME=<tmp> XDG_RUNTIME_DIR=<short tmp> cargo test --bin vmforge real_qemu_placement -- --ignored
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore]
    fn real_qemu_placement() {
        if std::env::var_os("XDG_DATA_HOME").is_none() {
            eprintln!("real_qemu_placement skipped: set XDG_DATA_HOME (and XDG_RUNTIME_DIR) to a temp dir");
            return;
        }
        let mut caps = Caps::probe().unwrap();
        caps.display = "none";
        let m = Manager::new(caps);
        struct Off(Manager);
        impl Drop for Off {
            fn drop(&mut self) {
                self.0.shutdown_all();
            }
        }
        let _off = Off(m.clone());
        let mk = |name: &str| {
            let mut c = VmConfig::new(name);
            c.disk_gb = 1;
            c.ram_mb = 512;
            c.cpus = 2;
            c.balloon = false;
            c.guest = crate::vm::config::GuestKind::Other;
            c.display = crate::vm::config::DisplayMode::Window;
            c.cpu_cap_percent = 50;
            c.pin_vcpus = true;
            m.create(&c).unwrap();
            c
        };
        let cpu_max = |pid: u32| {
            let cg = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
            let cg = cg.lines().find_map(|l| l.strip_prefix("0::")).unwrap().trim().to_string();
            (cg.clone(), std::fs::read_to_string(format!("/sys/fs/cgroup{cg}/cpu.max")).unwrap().trim().to_string())
        };
        let topo = placement::Topology::probe().unwrap();
        let c = mk("place-a");
        let notes = m.start(&c).unwrap();
        let pid = lock(&m.running)[&c.id].child.id();
        let info = m.placement_info(&c.id).unwrap();
        eprintln!("{info:#?}\nstart notes: {notes:?}");
        assert_eq!(info.vcpus.len(), 2);
        let plan = placement::plan_pinning(&topo, 2, &[]).unwrap();
        assert!(info.pinned);
        for (v, want) in info.vcpus.iter().zip(&plan.vcpus) {
            assert_eq!(v.host_cpus, vec![*want], "{v:?}");
        }
        // main thread confined to the housekeeping CPUs
        let st = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let main = st.lines().find(|l| l.starts_with("Cpus_allowed_list:")).unwrap();
        eprintln!("main thread {main}, housekeeping {:?}", plan.housekeeping);
        assert!(info.vcpus.iter().all(|v| !plan.housekeeping.contains(&v.host_cpus[0])));

        let cap_ok = placement::cap_support().is_ok();
        let (cg, max) = cpu_max(pid);
        if cap_ok {
            let scope = info.scope.clone().unwrap();
            assert!(cg.ends_with(&scope), "{cg}");
            assert_eq!(max, "100000 100000"); // 50 % of 2 vCPUs
            assert_eq!((info.cap_quota_percent, info.cap_percent), (Some(100), Some(50)));
        } else {
            eprintln!("cap unsupported here: {:?}", placement::cap_support());
        }

        // second VM: different CPUs
        let c2 = mk("place-b");
        m.start(&c2).unwrap();
        let i2 = m.placement_info(&c2.id).unwrap();
        eprintln!("second VM: {:?}", i2.vcpus);
        if i2.pinned {
            for v in &i2.vcpus {
                assert!(!plan.vcpus.contains(&v.host_cpus[0]), "{v:?}");
            }
        }
        m.force_off(&c2.id).unwrap();

        // live: cap 25 %, then none; pinning off, then on again
        let mut n = c.clone();
        n.cpu_cap_percent = 25;
        let r = m.apply(&c, &n).unwrap();
        assert!(r.failed.is_empty() || !cap_ok, "{r:?}");
        if cap_ok {
            assert_eq!(r.live.len(), 1);
            assert_eq!(cpu_max(pid).1, "50000 100000");
        }
        let mut n2 = r.config.clone();
        n2.cpu_cap_percent = 100;
        n2.pin_vcpus = false;
        let r = m.apply(&r.config, &n2).unwrap();
        assert!(r.failed.is_empty(), "{r:?}");
        if cap_ok {
            assert_eq!(cpu_max(pid).1, "max 100000");
            assert_eq!(m.placement_info(&c.id).unwrap().cap_percent, None);
        }
        let i = m.placement_info(&c.id).unwrap();
        assert!(!i.pinned);
        assert!(i.vcpus.iter().all(|v| v.host_cpus == topo.ids()), "{i:?}");
        let mut n3 = r.config.clone();
        n3.pin_vcpus = true;
        let r = m.apply(&r.config, &n3).unwrap();
        assert!(r.failed.is_empty(), "{r:?}");
        assert!(m.placement_info(&c.id).unwrap().pinned);

        let scope = m.placement_info(&c.id).unwrap().scope;
        m.force_off(&c.id).unwrap();
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        if let Some(scope) = scope {
            // systemd collects the empty scope
            let end = Instant::now() + Duration::from_secs(5);
            let gone = || {
                let out = Command::new("systemctl")
                    .env("XDG_RUNTIME_DIR", format!("/run/user/{}", std::fs::metadata("/proc/self").map(|m| {
                        use std::os::unix::fs::MetadataExt;
                        m.uid()
                    }).unwrap()))
                    .args(["--user", "show", "-p", "ActiveState", &scope])
                    .output()
                    .unwrap();
                String::from_utf8_lossy(&out.stdout).trim() == "ActiveState=inactive"
            };
            while !gone() {
                assert!(Instant::now() < end, "{scope} still active");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        m.delete(&c).unwrap();
        m.delete(&c2).unwrap();
    }

    /// Real qemu-img + QEMU: an existing CoW image on btrfs is rewritten as NOCOW, keeps its
    /// contents and boots. Needs XDG_DATA_HOME on btrfs (e.g. ~/.cache/vmforge-test-…).
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore]
    fn real_optimize_disk() {
        let Some(data) = std::env::var_os("XDG_DATA_HOME") else {
            eprintln!("real_optimize_disk skipped: set XDG_DATA_HOME to a temp dir on btrfs");
            return;
        };
        if !nocow::is_btrfs(Path::new(&data)) {
            eprintln!("real_optimize_disk skipped: XDG_DATA_HOME is not on btrfs");
            return;
        }
        let mut caps = Caps::probe().unwrap();
        caps.display = "none";
        let m = Manager::new(caps);
        let mut c = VmConfig::new("optimize-test");
        c.disk_gb = 2;
        c.ram_mb = 512;
        c.guest = crate::vm::config::GuestKind::Other;
        c.display = crate::vm::config::DisplayMode::Window;
        // an "old" VM: dir without +C, CoW image with some data written by qemu-io
        std::fs::create_dir_all(c.dir()).unwrap();
        let _ = Command::new("chattr").arg("-C").arg(c.dir()).status(); // in case the parent is +C
        let st = Command::new(&m.caps.qemu_img)
            .args(["create", "-q", "-f", "qcow2", "-o", "cluster_size=64k,lazy_refcounts=on,preallocation=metadata"])
            .arg(c.disk())
            .arg("2G")
            .status()
            .unwrap();
        assert!(st.success());
        let qemu_io = m.caps.qemu_img.with_file_name("qemu-io");
        let wrote = Command::new(&qemu_io).args(["-f", "qcow2", "-c", "write -P 0x5a 1M 3M"]).arg(c.disk()).output();
        let have_io = wrote.as_ref().is_ok_and(|o| o.status.success());
        assert_eq!(nocow::state(&c.disk()), nocow::Cow::Cow);
        m.create(&c).unwrap(); // existing image: create() keeps it (and its CoW state)
        assert!(m.disk_is_cow(&c));
        let before = std::fs::read(c.disk()).unwrap();
        m.optimize_disk(&c).unwrap();
        assert_eq!(nocow::state(&c.disk()), nocow::Cow::Nocow);
        assert!(!m.disk_is_cow(&c));
        assert_eq!(std::fs::read(c.disk()).unwrap(), before, "contents changed");
        assert!(!c.dir().join("disk.qcow2.nocow-tmp").exists() && !c.dir().join("disk.qcow2.cow-old").exists());
        let chk = Command::new(&m.caps.qemu_img).args(["check", "-q"]).arg(c.disk()).status().unwrap();
        assert!(chk.success());
        if have_io {
            let r = Command::new(&qemu_io).args(["-f", "qcow2", "-c", "read -P 0x5a 1M 3M"]).arg(c.disk()).output().unwrap();
            assert!(r.status.success() && !String::from_utf8_lossy(&r.stdout).contains("Pattern verification failed"));
        }
        // idempotent, and refused while running
        m.optimize_disk(&c).unwrap();
        m.start(&c).unwrap();
        assert!(m.optimize_disk(&c).is_err());
        m.force_off(&c.id).unwrap();
        m.delete(&c).unwrap();
    }

    /// Real QEMU: VM that quits on its own is reaped (no zombie), sockets cleaned up.
    /// Run alone: XDG_DATA_HOME=<tmp> cargo test --bin vmforge vm::manager -- --ignored
    #[test]
    #[ignore]
    fn real_qemu_self_exit_is_reaped() {
        let mut caps = Caps::probe().unwrap();
        caps.display = "none";
        let m = Manager::new(caps);
        let mut c = VmConfig::new("reap-test");
        c.disk_gb = 1;
        m.create(&c).unwrap();
        m.start(&c).unwrap();
        let pid = lock(&m.running)[&c.id].child.id();
        m.qmp(&c.id, "quit", Value::Null).ok();
        std::thread::sleep(Duration::from_millis(2500)); // reaper runs every second
        assert!(!lock(&m.running).contains_key(&c.id));
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        assert!(!c.run_dir().exists());
        assert_eq!(m.state(&c.id), RunState::Off);
        assert!(m.take_exit_error(&c.id).is_none());
        m.delete(&c).unwrap();
    }
}
