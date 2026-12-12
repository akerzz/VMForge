//! Stage 4: runtime placement of a running VM — vCPU pinning (P-cores first on hybrid CPUs)
//! and a CPU time cap (cgroup v2 `cpu.max` via a transient systemd user scope).
//!
//! Everything here is best effort: any failure turns into a bilingual note and the VM keeps
//! running unpinned / uncapped.
//!
//! **Pinning** (`plan_pinning`, pure; off by default): one vCPU per *physical performance core*
//! (its first free thread), never an SMT sibling of a vCPU core and never an E-core. Non-hybrid
//! hosts: one vCPU per physical core. At least one whole core always stays free of vCPUs (on
//! hybrid hosts the E-cores) for the UI, QEMU's main loop and iothreads; cores used by other
//! running VMs are not reused. If the VM does not fit, it is not pinned at all, with a note
//! (floating is better than doubling up on SMT siblings or E-cores). All non-vCPU QEMU threads
//! (main loop, iothreads, worker pools — new workers inherit the mask) are confined to the free
//! CPUs, preferring whole cores that host no vCPU.
//!
//! Why (tools/bench/results/2026-12-10-baseline.md, i5-13420H, 4 vCPUs): unpinned, the scheduler
//! kept busy vCPUs on P-cores 99.4 % of the time and one-per-P-core pinning measured the same, so
//! pinning is opt-in. Pinning onto HT siblings cost −34 % multi-thread throughput and E-cores
//! up to −58 % (xz), so the planner never does either.
//!
//! **CPU cap**: QEMU is started as usual (so `Child`, pid, stderr log, reaping, force-off and
//! swtpm are untouched) and right after QMP connects it is *adopted* into a transient scope
//! `vmforge-<id>-<pid>.scope` via `StartTransientUnit(PIDs=[pid])` on the user manager
//! (busctl). The cap is `CPUQuota = cap% × vCPUs` (cgroup `cpu.max`). Changing it later is
//! `systemctl --user set-property --runtime`. The scope is created even without a cap so the cap
//! can be set live later; it is garbage-collected by systemd when QEMU exits
//! (`CollectMode=inactive-or-failed`). Why adoption rather than `systemd-run --scope -- qemu`:
//! no change to the spawn path (a systemd-run failure cannot be confused with a QEMU error and
//! needs no retry), a VM started without a cap can get one later, and a missing user session just
//! means "no scope". The price is a few hundred ms uncapped during firmware start.

use super::config::VmConfig;
use super::qmp::Qmp;
use super::settings::Reason;
use serde_json::Value;
#[cfg(target_os = "linux")]
use std::process::Command;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

/// Core class: 0 = performance (P-core or a non-hybrid core), 1 = efficiency (E-core).
pub const PERF: u8 = 0;
pub const EFFICIENT: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostCpu {
    /// Logical CPU number (as used by sched_setaffinity).
    pub id: usize,
    /// Physical core key (CPUs with the same key are SMT siblings).
    pub core: usize,
    pub class: u8,
}

/// Usable host CPUs (online and in our own affinity mask).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Topology {
    pub cpus: Vec<HostCpu>,
}

impl Topology {
    /// Build from `(cpu, core, class)` triples.
    pub fn from_parts(parts: &[(usize, usize, u8)]) -> Self {
        let mut cpus: Vec<HostCpu> = parts.iter().map(|&(id, core, class)| HostCpu { id, core, class }).collect();
        cpus.sort_by_key(|c| c.id);
        cpus.dedup_by_key(|c| c.id);
        Self { cpus }
    }

    pub fn hybrid(&self) -> bool {
        self.cpus.iter().any(|c| c.class == PERF) && self.cpus.iter().any(|c| c.class != PERF)
    }

    pub fn ids(&self) -> Vec<usize> {
        self.cpus.iter().map(|c| c.id).collect()
    }

    /// Read the host topology from sysfs (Linux). `None` if it cannot be determined.
    ///
    /// TODO: `vm::perf::PerfCaps::from_sysfs` reads overlapping sysfs facts (online CPUs, SMT
    /// siblings, cpu_core/cpu_atom). Not merged yet: this probe also honours our own affinity
    /// mask and ARM `cpu_capacity`, is re-read live (CPU hotplug), and PerfCaps is testable
    /// against a fake sysfs root — a shared `HostTopology` should keep all three properties.
    pub fn probe() -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            linux::probe_topology()
        }
        #[cfg(not(target_os = "linux"))]
        None
    }

    /// Short human description, e.g. "4P+4E, 12 threads".
    pub fn describe(&self) -> String {
        let cores = |class: u8| {
            let mut v: Vec<usize> = self.cpus.iter().filter(|c| c.class == class).map(|c| c.core).collect();
            v.sort_unstable();
            v.dedup();
            v.len()
        };
        if self.hybrid() {
            format!("{}P+{}E, {} threads", cores(PERF), cores(EFFICIENT), self.cpus.len())
        } else {
            format!("{} cores, {} threads", cores(PERF), self.cpus.len())
        }
    }
}

/// Where a VM's threads go: `vcpus[i]` is the host CPU of vCPU i.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinPlan {
    pub vcpus: Vec<usize>,
    /// CPUs for QEMU's main loop, iothreads and worker threads (never empty).
    pub housekeeping: Vec<usize>,
}

/// Pinning policy (pure). `avoid` = host CPUs already pinned by other running VMs.
pub fn plan_pinning(topo: &Topology, vcpus: usize, avoid: &[usize]) -> Result<PinPlan, Reason> {
    let n = vcpus.max(1);
    // A core is usable when none of its threads is in our mask's `avoid` list (no sharing a
    // physical core with another VM's vCPU) and it is a performance core.
    let core_busy = |core: usize| topo.cpus.iter().any(|o| o.core == core && avoid.contains(&o.id));
    let mut cores: Vec<usize> = Vec::new();
    for c in &topo.cpus {
        if !cores.contains(&c.core) {
            cores.push(c.core);
        }
    }
    let first_thread = |core: usize| topo.cpus.iter().filter(|c| c.core == core).map(|c| c.id).min();
    let class_of = |core: usize| topo.cpus.iter().find(|c| c.core == core).map_or(PERF, |c| c.class);
    // Free physical P-cores (non-hybrid: all cores), in CPU-number order.
    let mut free_p: Vec<usize> = cores.iter().copied().filter(|&k| class_of(k) == PERF && !core_busy(k)).collect();
    free_p.sort_by_key(|&k| first_thread(k));
    let free_other = cores.iter().filter(|&&k| class_of(k) != PERF && !core_busy(k)).count();
    // Keep one whole core free for the UI / QEMU housekeeping (hybrid: an E-core does that).
    let usable = if free_other > 0 { free_p.len() } else { free_p.len().saturating_sub(1) };
    if n > usable {
        let busy = if avoid.is_empty() {
            (String::new(), String::new())
        } else {
            (" (часть занята другими ВМ)".to_string(), " (some are used by other VMs)".to_string())
        };
        let what = if topo.hybrid() { ("производительных ядер", "performance cores") } else { ("физических ядер", "physical cores") };
        return Err(Reason::new(
            "pin_skipped",
            format!(
                "vCPU не закреплены: {n} vCPU, а свободных {} хоста {}{} (одно ядро остаётся для интерфейса и QEMU). \
                 Закрепление на соседние потоки SMT или E-ядра медленнее, чем без закрепления.",
                what.0, usable, busy.0
            ),
            format!(
                "vCPUs not pinned: {n} vCPUs but only {} free {}{} (one core stays free for the UI and QEMU). \
                 Pinning onto SMT siblings or E-cores is slower than not pinning.",
                usable, what.1, busy.1
            ),
        ));
    }
    let chosen: Vec<usize> = free_p[..n].to_vec();
    let vcpu_ids: Vec<usize> = chosen.iter().filter_map(|&k| first_thread(k)).collect();
    let rest: Vec<&HostCpu> = topo.cpus.iter().filter(|c| !avoid.contains(&c.id) && !vcpu_ids.contains(&c.id)).collect();
    // Prefer whole cores without vCPUs (ours or another VM's): no SMT contention with a guest.
    let whole: Vec<usize> = rest.iter().filter(|c| !chosen.contains(&c.core) && !core_busy(c.core)).map(|c| c.id).collect();
    let housekeeping = if whole.is_empty() { rest.iter().map(|c| c.id).collect() } else { whole };
    if housekeeping.is_empty() {
        return Err(Reason::new("pin_skipped", "vCPU не закреплены: не осталось свободных ядер хоста.", "vCPUs not pinned: no free host CPU left."));
    }
    Ok(PinPlan { vcpus: vcpu_ids, housekeeping })
}

/// systemd `CPUQuota` percentage for a cap of `cap_percent` % of `vcpus` vCPUs.
/// `None` = no cap (100 % or more).
pub fn cap_quota_percent(cap_percent: u32, vcpus: u32) -> Option<u32> {
    (cap_percent < 100).then(|| cap_percent.max(1) * vcpus.max(1))
}

/// The cgroup v2 `cpu.max` line systemd writes for a `CPUQuota` (period 100 ms).
pub fn cpu_max_line(quota_percent: Option<u32>) -> String {
    match quota_percent {
        Some(p) => format!("{} 100000", p as u64 * 1000),
        None => "max 100000".into(),
    }
}

/// Parse `cpu.max` back into a CPUQuota percentage (`None` = unlimited).
pub fn parse_cpu_max(s: &str) -> Option<u32> {
    let mut it = s.split_whitespace();
    let quota: u64 = it.next()?.parse().ok()?;
    let period: u64 = it.next().and_then(|p| p.parse().ok()).unwrap_or(100_000);
    (period > 0).then(|| ((quota * 100 + period / 2) / period) as u32)
}

/// Systemd unit name for a VM's scope (unit names allow `[A-Za-z0-9:_.-]`).
pub fn scope_name(id: &str, pid: u32) -> String {
    let safe: String =
        id.chars().take(120).map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') { c } else { '_' }).collect();
    format!("vmforge-{safe}-{pid}.scope")
}

/// Runtime placement state of one running VM (kept by the manager).
#[derive(Debug, Clone, Default)]
pub struct Placement {
    /// Host thread id of every vCPU (index = cpu-index), from `query-cpus-fast`.
    pub vcpu_tids: Vec<u32>,
    /// Iothread name → thread id, from `query-iothreads`.
    pub iothreads: Vec<(String, u32)>,
    /// Applied pinning, if any.
    pub pin: Option<PinPlan>,
    /// Transient scope the QEMU process lives in, if created.
    pub scope: Option<String>,
    /// CPUQuota (percent of one CPU) set on the scope; `None` = unlimited.
    pub quota: Option<u32>,
    /// Warnings worth showing (pinning skipped, cap unavailable...).
    pub notes: Vec<Reason>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcpuInfo {
    pub vcpu: u32,
    pub tid: u32,
    /// Host CPUs the vCPU thread may run on right now (read back from /proc).
    pub host_cpus: Vec<usize>,
}

/// Snapshot for the UI (`Manager::placement_info`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementInfo {
    pub vcpus: Vec<VcpuInfo>,
    /// Host CPUs of QEMU's main loop / iothreads when pinned (empty = floating).
    pub housekeeping: Vec<usize>,
    pub pinned: bool,
    pub hybrid: bool,
    /// e.g. "4P+4E, 12 threads".
    pub topology: String,
    pub scope: Option<String>,
    /// Effective cap read back from the scope's cpu.max: CPUQuota percent (`None` = none).
    pub cap_quota_percent: Option<u32>,
    /// Same as a share of the VM's vCPUs (what the settings slider shows).
    pub cap_percent: Option<u32>,
    pub notes: Vec<Reason>,
}

fn cap_unavailable(why: &str) -> Reason {
    Reason::new("cap_unavailable", format!("Лимит CPU недоступен: {why}. ВМ работает без лимита."), format!("CPU cap unavailable: {why}. The VM runs uncapped."))
}

/// Whether the CPU cap can be enforced on this host (cached). Err = reason for the settings lock.
pub fn cap_support() -> Result<(), Reason> {
    #[cfg(target_os = "linux")]
    {
        static C: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
        C.get_or_init(linux::cap_probe).clone().map_err(|e| cap_unavailable(&e))
    }
    #[cfg(not(target_os = "linux"))]
    Err(cap_unavailable("only implemented on Linux"))
}

/// Whether vCPU pinning is possible on this host (Linux, topology readable).
pub fn pin_support() -> Result<(), Reason> {
    #[cfg(target_os = "linux")]
    if Topology::probe().is_some_and(|t| t.cpus.len() >= 2) {
        return Ok(());
    }
    Err(Reason::new(
        "pin_unavailable",
        "Закрепление vCPU недоступно на этом хосте.",
        "vCPU pinning is not available on this host.",
    ))
}

/// Query vCPU and iothread thread ids over QMP.
pub fn query_threads(qmp: &mut Qmp) -> Result<(Vec<u32>, Vec<(String, u32)>), String> {
    let v = qmp.execute("query-cpus-fast", Value::Null).map_err(|e| format!("query-cpus-fast: {e}"))?;
    let mut cpus: Vec<(u64, u32)> = v
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|c| Some((c["cpu-index"].as_u64()?, c["thread-id"].as_u64()? as u32)))
                .collect()
        })
        .unwrap_or_default();
    cpus.sort_unstable();
    let io = qmp
        .execute("query-iothreads", Value::Null)
        .ok()
        .and_then(|v| {
            v.as_array().map(|a| {
                a.iter()
                    .filter_map(|t| Some((t["id"].as_str()?.to_string(), t["thread-id"].as_u64()? as u32)))
                    .collect()
            })
        })
        .unwrap_or_default();
    Ok((cpus.into_iter().map(|(_, t)| t).collect(), io))
}

/// Everything to do right after QMP connects: create the scope (+cap), then pin.
/// `avoid` = host CPUs pinned by other VMs. Never fails; problems end up in `notes`.
pub fn place(pid: u32, qmp: &mut Qmp, cfg: &VmConfig, avoid: &[usize]) -> Placement {
    let mut p = Placement::default();
    match query_threads(qmp) {
        Ok((v, io)) => {
            p.vcpu_tids = v;
            p.iothreads = io;
        }
        Err(e) => p.notes.push(pin_failed(&e)),
    }
    if let Err(r) = set_cap(&mut p, pid, &cfg.id, cfg.cpu_cap_percent, cfg.cpus) {
        p.notes.push(r);
    }
    if cfg.pin_vcpus && !p.vcpu_tids.is_empty() {
        if let Err(r) = pin(&mut p, pid, avoid) {
            p.notes.push(r);
        }
    }
    p
}

fn pin_failed(e: &str) -> Reason {
    Reason::new("pin_failed", format!("Не удалось закрепить vCPU: {e}"), format!("Could not pin vCPUs: {e}"))
}

/// Pin vCPU threads (and confine the other QEMU threads) according to `plan_pinning`.
pub fn pin(p: &mut Placement, pid: u32, avoid: &[usize]) -> Result<(), Reason> {
    #[cfg(target_os = "linux")]
    {
        let topo = Topology::probe().ok_or_else(|| pin_failed("topology unknown"))?;
        let mut uniq = p.vcpu_tids.clone();
        uniq.sort_unstable();
        uniq.dedup();
        if uniq.len() != p.vcpu_tids.len() || uniq.is_empty() {
            return Err(Reason::new(
                "pin_skipped",
                "vCPU не закреплены: у vCPU нет отдельных потоков (TCG?).",
                "vCPUs not pinned: vCPUs have no separate threads (TCG?).",
            ));
        }
        let plan = plan_pinning(&topo, p.vcpu_tids.len(), avoid)?;
        let res = linux::apply_plan(pid, &p.vcpu_tids, &plan);
        if let Err(e) = res {
            let _ = linux::unpin_all(pid, &topo.ids());
            p.pin = None;
            return Err(pin_failed(&e));
        }
        p.pin = Some(plan);
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (p, pid, avoid);
        Err(pin_failed("only implemented on Linux"))
    }
}

/// Let every QEMU thread run on all usable host CPUs again.
pub fn unpin(p: &mut Placement, pid: u32) -> Result<(), Reason> {
    #[cfg(target_os = "linux")]
    {
        let topo = Topology::probe().ok_or_else(|| pin_failed("topology unknown"))?;
        linux::unpin_all(pid, &topo.ids()).map_err(|e| pin_failed(&e))?;
        p.pin = None;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        p.pin = None;
        Ok(())
    }
}

/// Set (or clear, `cap_percent >= 100`) the CPU cap. Creates the scope on first use.
pub fn set_cap(p: &mut Placement, pid: u32, id: &str, cap_percent: u32, vcpus: u32) -> Result<(), Reason> {
    let quota = cap_quota_percent(cap_percent, vcpus);
    #[cfg(target_os = "linux")]
    {
        let wanted = quota.is_some();
        if p.scope.is_none() {
            if let Err(e) = linux::cap_probe() {
                return if wanted { Err(cap_unavailable(&e)) } else { Ok(()) };
            }
            let unit = scope_name(id, pid);
            match linux::adopt(&unit, pid, quota) {
                Ok(()) => {
                    p.scope = Some(unit);
                    p.quota = quota;
                    return Ok(());
                }
                Err(e) => return if wanted { Err(cap_unavailable(&e)) } else { Ok(()) },
            }
        }
        if p.quota == quota {
            return Ok(());
        }
        let unit = p.scope.clone().unwrap_or_default();
        linux::set_quota(&unit, quota).map_err(|e| {
            Reason::new("cap_failed", format!("Не удалось изменить лимит CPU: {e}"), format!("Could not change the CPU cap: {e}"))
        })?;
        p.quota = quota;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (p, pid, id);
        if quota.is_some() {
            Err(cap_unavailable("only implemented on Linux"))
        } else {
            Ok(())
        }
    }
}

/// Live snapshot for the UI: actual affinities and cpu.max read back from the kernel.
pub fn info(p: &Placement, pid: u32, vcpus: u32) -> PlacementInfo {
    let topo = Topology::probe().unwrap_or_default();
    #[cfg(target_os = "linux")]
    let (aff, cap) = (|tid: u32| linux::affinity_of(pid, tid).unwrap_or_default(), linux::read_cpu_max(pid));
    #[cfg(not(target_os = "linux"))]
    let (aff, cap) = (|_tid: u32| Vec::<usize>::new(), None::<Option<u32>>);
    let cap_quota = cap.flatten();
    PlacementInfo {
        vcpus: p
            .vcpu_tids
            .iter()
            .enumerate()
            .map(|(i, &tid)| VcpuInfo { vcpu: i as u32, tid, host_cpus: aff(tid) })
            .collect(),
        housekeeping: p.pin.as_ref().map(|x| x.housekeeping.clone()).unwrap_or_default(),
        pinned: p.pin.is_some(),
        hybrid: topo.hybrid(),
        topology: topo.describe(),
        scope: p.scope.clone(),
        cap_quota_percent: cap_quota,
        cap_percent: cap_quota.map(|q| q / vcpus.max(1)),
        notes: p.notes.clone(),
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::path::{Path, PathBuf};

    const SET_WORDS: usize = 16; // 1024 CPUs, glibc's cpu_set_t
    #[repr(C)]
    struct CpuSet([u64; SET_WORDS]);

    extern "C" {
        fn sched_setaffinity(pid: i32, size: usize, mask: *const CpuSet) -> i32;
        fn sched_getaffinity(pid: i32, size: usize, mask: *mut CpuSet) -> i32;
        fn getuid() -> u32;
    }

    pub fn set_affinity(tid: u32, cpus: &[usize]) -> std::io::Result<()> {
        let mut s = CpuSet([0; SET_WORDS]);
        for &c in cpus.iter().filter(|&&c| c < SET_WORDS * 64) {
            s.0[c / 64] |= 1 << (c % 64);
        }
        // SAFETY: valid pointer to a properly sized, initialised mask.
        let r = unsafe { sched_setaffinity(tid as i32, std::mem::size_of::<CpuSet>(), &s) };
        if r == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    fn own_affinity() -> Option<Vec<usize>> {
        let mut s = CpuSet([0; SET_WORDS]);
        // SAFETY: valid pointer to a mask of the size passed.
        let r = unsafe { sched_getaffinity(0, std::mem::size_of::<CpuSet>(), &mut s) };
        (r == 0).then(|| (0..SET_WORDS * 64).filter(|&c| s.0[c / 64] & (1 << (c % 64)) != 0).collect())
    }

    /// "0-3,8,10-11" → [0,1,2,3,8,10,11]
    pub fn parse_list(s: &str) -> Vec<usize> {
        let mut v = Vec::new();
        for part in s.trim().split(',').filter(|p| !p.is_empty()) {
            match part.split_once('-') {
                Some((a, b)) => {
                    if let (Ok(a), Ok(b)) = (a.trim().parse::<usize>(), b.trim().parse::<usize>()) {
                        v.extend(a..=b.min(a + 65536));
                    }
                }
                None => v.extend(part.trim().parse::<usize>().ok()),
            }
        }
        v
    }

    fn read(p: impl AsRef<Path>) -> Option<String> {
        std::fs::read_to_string(p).ok()
    }

    pub fn probe_topology() -> Option<Topology> {
        let sys = Path::new("/sys/devices/system/cpu");
        let online = parse_list(&read(sys.join("online"))?);
        let allowed = own_affinity().unwrap_or_else(|| online.clone());
        // Intel hybrid: PMU devices per core type. Others (ARM big.LITTLE): cpu_capacity.
        let atom = read("/sys/devices/cpu_atom/cpus").map(|s| parse_list(&s)).unwrap_or_default();
        let capacity = |c: usize| read(sys.join(format!("cpu{c}/cpu_capacity"))).and_then(|s| s.trim().parse::<u32>().ok());
        let max_cap = online.iter().filter_map(|&c| capacity(c)).max();
        let mut keys: Vec<String> = Vec::new();
        let mut parts = Vec::new();
        for &c in online.iter().filter(|c| allowed.contains(c)) {
            let t = sys.join(format!("cpu{c}/topology"));
            let key = read(t.join("core_cpus_list"))
                .or_else(|| read(t.join("thread_siblings_list")))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| c.to_string());
            let core = keys.iter().position(|k| *k == key).unwrap_or_else(|| {
                keys.push(key);
                keys.len() - 1
            });
            let small = match (capacity(c), max_cap) {
                (Some(a), Some(m)) => a < m,
                _ => false,
            };
            let class = if atom.contains(&c) || small { EFFICIENT } else { PERF };
            parts.push((c, core, class));
        }
        (!parts.is_empty()).then(|| Topology::from_parts(&parts))
    }

    fn tasks(pid: u32) -> Result<Vec<u32>, String> {
        let rd = std::fs::read_dir(format!("/proc/{pid}/task")).map_err(|e| format!("/proc/{pid}/task: {e}"))?;
        Ok(rd.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect())
    }

    pub fn apply_plan(pid: u32, vcpu_tids: &[u32], plan: &PinPlan) -> Result<(), String> {
        for (&tid, &cpu) in vcpu_tids.iter().zip(&plan.vcpus) {
            set_affinity(tid, &[cpu]).map_err(|e| format!("vCPU thread {tid}: {e}"))?;
        }
        for tid in tasks(pid)?.into_iter().filter(|t| !vcpu_tids.contains(t)) {
            // threads may exit between listing and setting: ignore ESRCH
            match set_affinity(tid, &plan.housekeeping) {
                Err(e) if e.raw_os_error() != Some(3) => return Err(format!("thread {tid}: {e}")),
                _ => {}
            }
        }
        Ok(())
    }

    pub fn unpin_all(pid: u32, all: &[usize]) -> Result<(), String> {
        for tid in tasks(pid)? {
            match set_affinity(tid, all) {
                Err(e) if e.raw_os_error() != Some(3) => return Err(format!("thread {tid}: {e}")),
                _ => {}
            }
        }
        Ok(())
    }

    pub fn affinity_of(pid: u32, tid: u32) -> Option<Vec<usize>> {
        let s = read(format!("/proc/{pid}/task/{tid}/status"))?;
        let l = s.lines().find(|l| l.starts_with("Cpus_allowed_list:"))?;
        Some(parse_list(l.split_once(':')?.1))
    }

    fn cgroup_of(pid: u32) -> Option<String> {
        let s = read(format!("/proc/{pid}/cgroup"))?;
        s.lines().find_map(|l| l.strip_prefix("0::")).map(|s| s.trim().to_string())
    }

    /// cpu.max of the process's cgroup: `Some(None)` = unlimited, `None` = unreadable.
    pub fn read_cpu_max(pid: u32) -> Option<Option<u32>> {
        let cg = cgroup_of(pid)?;
        let s = read(format!("/sys/fs/cgroup{cg}/cpu.max"))?;
        Some(if s.trim_start().starts_with("max") { None } else { parse_cpu_max(&s) })
    }

    fn uid() -> u32 {
        // SAFETY: getuid never fails.
        unsafe { getuid() }
    }

    /// Runtime dir with the user bus. Our own XDG_RUNTIME_DIR may be overridden (tests, short
    /// socket paths); systemctl/busctl need the real one.
    fn user_runtime_dir() -> Option<PathBuf> {
        let cands = [std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from), Some(PathBuf::from(format!("/run/user/{}", uid())))];
        cands.into_iter().flatten().find(|d| d.join("bus").exists() || d.join("systemd/private").exists())
    }

    fn user_cmd(prog: &str) -> Result<Command, String> {
        let rt = user_runtime_dir().ok_or("no systemd user session (user bus not found)")?;
        let mut c = Command::new(prog);
        c.env("XDG_RUNTIME_DIR", &rt);
        if rt.join("bus").exists() {
            c.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={}", rt.join("bus").display()));
        }
        c.arg("--user").stdin(std::process::Stdio::null());
        Ok(c)
    }

    fn run(mut c: Command) -> Result<String, String> {
        let out = c.output().map_err(|e| format!("{:?}: {e}", c.get_program()))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(if err.is_empty() { format!("{:?} failed: {}", c.get_program(), out.status) } else { err })
        }
    }

    /// Can we put a process into a capped user scope? Checks cgroup v2, cpu delegation to the
    /// user manager and that the user manager is reachable.
    pub fn cap_probe() -> Result<(), String> {
        if !Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
            return Err("cgroup v2 is not mounted".into());
        }
        let u = uid();
        let ctl = format!("/sys/fs/cgroup/user.slice/user-{u}.slice/user@{u}.service/cgroup.controllers");
        match read(&ctl) {
            Some(s) if s.split_whitespace().any(|c| c == "cpu") => {}
            Some(_) => return Err("the cpu cgroup controller is not delegated to the systemd user session".into()),
            None => return Err("no systemd user session cgroup".into()),
        }
        user_runtime_dir().map(|_| ()).ok_or_else(|| "no systemd user session (user bus not found)".into())
    }

    /// Move `pid` into a new transient scope with an optional CPUQuota.
    pub fn adopt(unit: &str, pid: u32, quota: Option<u32>) -> Result<(), String> {
        let mut c = user_cmd("busctl")?;
        c.args([
            "call",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "StartTransientUnit",
            "ssa(sv)a(sa(sv))",
            unit,
            "fail",
        ]);
        let usec = quota.map(|q| q as u64 * 10_000).unwrap_or(u64::MAX); // per-second budget
        c.args(["4", "PIDs", "au", "1", &pid.to_string()]);
        c.args(["CPUQuotaPerSecUSec", "t", &usec.to_string()]);
        c.args(["CollectMode", "s", "inactive-or-failed"]);
        c.args(["Description", "s", "VMForge virtual machine"]);
        c.arg("0");
        run(c)?;
        // The job runs asynchronously; wait until the process has actually moved.
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            match cgroup_of(pid) {
                Some(cg) if cg.ends_with(&format!("/{unit}")) => return Ok(()),
                None => return Err("QEMU exited".into()),
                _ if Instant::now() > end => return Err(format!("{unit} did not start in time")),
                _ => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    pub fn set_quota(unit: &str, quota: Option<u32>) -> Result<(), String> {
        let mut c = user_cmd("systemctl")?;
        let v = match quota {
            Some(q) => format!("CPUQuota={q}%"),
            None => "CPUQuota=".into(), // reset = unlimited
        };
        c.args(["set-property", "--runtime", unit, &v]);
        run(c).map(|_| ())
    }

    #[cfg(test)]
    #[test]
    fn list_parsing() {
        assert_eq!(parse_list("0-3,8,10-11\n"), vec![0, 1, 2, 3, 8, 10, 11]);
        assert_eq!(parse_list(""), Vec::<usize>::new());
        assert_eq!(parse_list("5"), vec![5]);
    }

    #[cfg(test)]
    #[test]
    fn host_topology_is_sane() {
        let t = probe_topology().unwrap();
        assert!(!t.cpus.is_empty());
        let mut ids = t.ids();
        ids.dedup();
        assert_eq!(ids.len(), t.cpus.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 4 P-cores with HT (0-1, 2-3, 4-5, 6-7) + 4 E-cores (8-11), like an i5-13420H.
    fn hybrid() -> Topology {
        let mut p = Vec::new();
        for core in 0..4 {
            p.push((core * 2, core, PERF));
            p.push((core * 2 + 1, core, PERF));
        }
        for e in 0..4 {
            p.push((8 + e, 4 + e, EFFICIENT));
        }
        Topology::from_parts(&p)
    }

    /// 8 cores / 16 threads, Linux numbering: siblings are i and i+8.
    fn smt8() -> Topology {
        let p: Vec<_> = (0..16).map(|c| (c, c % 8, PERF)).collect();
        Topology::from_parts(&p)
    }

    #[test]
    fn hybrid_pins_one_vcpu_per_physical_p_core_only() {
        let t = hybrid();
        assert!(t.hybrid());
        assert_eq!(t.describe(), "4P+4E, 12 threads");
        let p = plan_pinning(&t, 4, &[]).unwrap();
        assert_eq!(p.vcpus, vec![0, 2, 4, 6]);
        assert_eq!(p.housekeeping, vec![8, 9, 10, 11]); // whole free cores: the E-cores
        let p = plan_pinning(&t, 2, &[]).unwrap();
        assert_eq!(p.vcpus, vec![0, 2]);
        assert_eq!(p.housekeeping, vec![4, 5, 6, 7, 8, 9, 10, 11]);
        // more vCPUs than physical P-cores: never HT siblings, never E-cores → not pinned
        for n in [5, 6, 8, 10, 11, 12] {
            let e = plan_pinning(&t, n, &[]).unwrap_err();
            assert_eq!(e.code, "pin_skipped");
            assert!(e.en.contains("only 4 free performance cores"), "{}", e.en);
        }
    }

    #[test]
    fn non_hybrid_one_vcpu_per_physical_core_one_core_free() {
        let t = smt8();
        assert!(!t.hybrid());
        let p = plan_pinning(&t, 4, &[]).unwrap();
        assert_eq!(p.vcpus, vec![0, 1, 2, 3]);
        assert_eq!(p.housekeeping, vec![4, 5, 6, 7, 12, 13, 14, 15]);
        let p = plan_pinning(&t, 7, &[]).unwrap();
        assert_eq!(p.vcpus, vec![0, 1, 2, 3, 4, 5, 6]);
        assert_eq!(p.housekeeping, vec![7, 15]); // the one whole core kept free
        let e = plan_pinning(&t, 8, &[]).unwrap_err();
        assert!(e.en.contains("only 7 free physical cores"), "{}", e.en);
        assert!(plan_pinning(&t, 10, &[]).is_err());
        // no SMT: 4 cores → at most 3 vCPUs
        let four = Topology::from_parts(&[(0, 0, PERF), (1, 1, PERF), (2, 2, PERF), (3, 3, PERF)]);
        assert_eq!(plan_pinning(&four, 3, &[]).unwrap(), PinPlan { vcpus: vec![0, 1, 2], housekeeping: vec![3] });
        assert!(plan_pinning(&four, 4, &[]).is_err());
    }

    #[test]
    fn small_hosts() {
        // one core with two threads: nothing left to keep free → no pinning
        let two_threads = Topology::from_parts(&[(0, 0, PERF), (1, 0, PERF)]);
        assert!(plan_pinning(&two_threads, 1, &[]).is_err());
        let one = Topology::from_parts(&[(0, 0, PERF)]);
        assert!(plan_pinning(&one, 1, &[]).is_err());
        let two_cores = Topology::from_parts(&[(0, 0, PERF), (1, 1, PERF)]);
        let p = plan_pinning(&two_cores, 1, &[]).unwrap();
        assert_eq!((p.vcpus, p.housekeeping), (vec![0], vec![1]));
        assert!(plan_pinning(&two_cores, 2, &[]).is_err());
    }

    #[test]
    fn vcpus_beyond_host_are_not_pinned() {
        let e = plan_pinning(&hybrid(), 32, &[]).unwrap_err();
        assert_eq!(e.code, "pin_skipped");
        assert!(e.en.contains("32 vCPUs"), "{}", e.en);
        assert!(e.ru.contains("32 vCPU"), "{}", e.ru);
    }

    #[test]
    fn other_vms_cores_are_avoided() {
        let t = hybrid();
        let a = plan_pinning(&t, 2, &[]).unwrap();
        assert_eq!(a.vcpus, vec![0, 2]);
        // the second VM takes the remaining whole P-cores, never the siblings 1/3
        let b = plan_pinning(&t, 2, &a.vcpus).unwrap();
        assert_eq!(b.vcpus, vec![4, 6]);
        assert_eq!(b.housekeeping, vec![8, 9, 10, 11]);
        let e = plan_pinning(&t, 1, &[0, 2, 4, 6]).unwrap_err();
        assert!(e.en.contains("used by other VMs"), "{}", e.en);
        let first = plan_pinning(&t, 4, &[]).unwrap();
        assert!(plan_pinning(&t, 4, &first.vcpus).is_err());
    }

    #[test]
    fn cap_computation() {
        assert_eq!(cap_quota_percent(100, 4), None);
        assert_eq!(cap_quota_percent(150, 4), None);
        assert_eq!(cap_quota_percent(50, 4), Some(200));
        assert_eq!(cap_quota_percent(25, 1), Some(25));
        assert_eq!(cap_quota_percent(0, 2), Some(2)); // never a zero quota
        assert_eq!(cpu_max_line(Some(200)), "200000 100000");
        assert_eq!(cpu_max_line(None), "max 100000");
        assert_eq!(parse_cpu_max("200000 100000\n"), Some(200));
        assert_eq!(parse_cpu_max("50000 100000"), Some(50));
        assert_eq!(parse_cpu_max("max 100000"), None);
    }

    #[test]
    fn scope_names_are_valid_units() {
        assert_eq!(scope_name("win11-2", 42), "vmforge-win11-2-42.scope");
        assert_eq!(scope_name("Моя ВМ", 7), "vmforge-______-7.scope");
    }
}
