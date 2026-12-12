//! Stage 4: CPU / memory / disk tuning for the QEMU command line (pure argv helpers used by
//! vm::builder) and the host/QEMU facts they need (`PerfCaps`, probed once at app start).
//! Runtime placement — vCPU pinning, CPU cap — lives in vm::placement.
//!
//! Rules (rationale next to each function):
//! - CPU: KVM → `-cpu host` (host-passthrough, migratable=on default, so no `invtsc`: it blocks
//!   savevm/snapshots). Windows adds an explicit, probed Hyper-V enlightenment list (not
//!   `hv-passthrough`). TCG → `-cpu max`, no enlightenments.
//! - Topology: every vCPU is a core (`threads=1`) unless vCPU pairs are pinned to SMT siblings.
//! - Memory: anonymous RAM (QEMU madvises it MADV_HUGEPAGE → THP in `madvise` mode, KSM-mergeable);
//!   hugetlbfs-backed memfd (prealloc) only when asked and enough free hugepages exist.
//! - Disk: virtio-blk with num-queues = vCPUs (≤16), one iothread; opt-in min(vCPUs, 4)
//!   iothreads via `iothread-vq-mapping` (QEMU ≥ 9.0); qcow2 L2 cache sized for disks > 256 GiB.
//!   The aio fallback chain (io_uring → native → threads) lives in vm::manager; NOCOW in vm::nocow.

use super::builder::esc;
use super::settings::Reason;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Transparent huge page mode of a sysfs knob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Thp {
    /// always / within_size / force: every eligible mapping.
    Always,
    /// madvise (anon) / advise (shmem): only mappings marked MADV_HUGEPAGE (QEMU marks guest RAM).
    Madvise,
    #[default]
    Never,
}

/// One hugetlbfs pool (`/sys/kernel/mm/hugepages/hugepages-<size>kB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HugePool {
    pub bytes: u64,
    /// free − reserved: pages a new mapping can still reserve.
    pub avail: u64,
}

/// Performance-relevant host/QEMU facts. All probes are unprivileged and cheap.
#[derive(Debug, Clone, Default)]
pub struct PerfCaps {
    /// Online logical CPUs.
    pub host_cpus: u32,
    /// SMT sibling groups with more than one thread (empty when SMT is off/absent).
    pub smt_groups: Vec<Vec<u32>>,
    /// Intel hybrid: performance cores (`/sys/devices/cpu_core/cpus`), empty if not hybrid.
    pub p_cpus: Vec<u32>,
    /// Intel hybrid: efficiency cores (`/sys/devices/cpu_atom/cpus`).
    pub e_cpus: Vec<u32>,
    /// THP for anonymous memory (`transparent_hugepage/enabled`).
    pub thp: Thp,
    /// THP for shmem/memfd (`transparent_hugepage/shmem_enabled`).
    pub shmem_thp: Thp,
    /// Hyper-V enlightenments KVM supports (`hv-*` names), `None` = not probed (no KVM / probe failed).
    pub hv: Option<Vec<String>>,
    /// virtio-blk-pci has `num-queues`.
    pub blk_num_queues: bool,
    /// virtio-blk-pci has `iothread-vq-mapping` (QEMU ≥ 9.0).
    pub blk_vq_mapping: bool,
    /// `memory-backend-memfd` exists.
    pub memfd: bool,
    /// sysfs root for live reads (free hugepages change at runtime); `None` = no hugepages.
    pub sysfs: Option<PathBuf>,
}

impl PerfCaps {
    pub fn probe(qemu: &Path) -> Self {
        let mut p = Self::from_sysfs(Path::new("/sys"));
        p.probe_qemu(qemu);
        p
    }

    /// Host topology / THP from a sysfs tree (testable with a fake root).
    pub fn from_sysfs(sys: &Path) -> Self {
        let read = |p: &str| std::fs::read_to_string(sys.join(p)).unwrap_or_default();
        let online = parse_cpulist(&read("devices/system/cpu/online"));
        let smt_on = read("devices/system/cpu/smt/active").trim() != "0";
        let mut smt_groups: Vec<Vec<u32>> = Vec::new();
        if smt_on {
            for &c in &online {
                let g = parse_cpulist(&read(&format!("devices/system/cpu/cpu{c}/topology/thread_siblings_list")));
                if g.len() > 1 && !smt_groups.contains(&g) {
                    smt_groups.push(g);
                }
            }
        }
        Self {
            host_cpus: online.len() as u32,
            smt_groups,
            p_cpus: parse_cpulist(&read("devices/cpu_core/cpus")),
            e_cpus: parse_cpulist(&read("devices/cpu_atom/cpus")),
            thp: parse_thp(&read("kernel/mm/transparent_hugepage/enabled")),
            shmem_thp: parse_thp(&read("kernel/mm/transparent_hugepage/shmem_enabled")),
            sysfs: Some(sys.to_path_buf()),
            ..Default::default()
        }
    }

    /// One short-lived QEMU (`-machine none -S`, QMP on stdio, ~50 ms) answers everything:
    /// KVM-supported Hyper-V flags, virtio-blk properties, memory backends.
    fn probe_qemu(&mut self, qemu: &Path) {
        let kvm = cfg!(target_os = "linux") && std::fs::OpenOptions::new().read(true).write(true).open("/dev/kvm").is_ok();
        let mut cmds = vec![
            json!({"execute": "qmp_capabilities", "id": "caps"}),
            json!({"execute": "device-list-properties", "arguments": {"typename": "virtio-blk-pci"}, "id": "blk"}),
            json!({"execute": "qom-list-types", "arguments": {"implements": "memory-backend"}, "id": "mem"}),
        ];
        if kvm {
            cmds.push(json!({"execute": "query-cpu-model-expansion", "id": "cpu",
                "arguments": {"type": "full", "model": {"name": "host", "props": {"hv-passthrough": true}}}}));
        }
        cmds.push(json!({"execute": "quit", "id": "quit"}));
        let replies = qmp_stdio(qemu, if kvm { "kvm" } else { "tcg" }, &cmds, Duration::from_secs(5));
        let ret = |id: &str| replies.iter().find(|v| v["id"] == id).and_then(|v| v.get("return"));
        if let Some(props) = ret("blk").and_then(Value::as_array) {
            let has = |n: &str| props.iter().any(|p| p["name"] == n);
            self.blk_num_queues = has("num-queues");
            self.blk_vq_mapping = has("iothread-vq-mapping");
        }
        if let Some(types) = ret("mem").and_then(Value::as_array) {
            self.memfd = types.iter().any(|t| t["name"] == "memory-backend-memfd");
        }
        if let Some(props) = ret("cpu").and_then(|r| r["model"]["props"].as_object()) {
            // Boolean hv-* props are true when KVM supports them; valued ones (spinlocks) always are.
            let hv = props
                .iter()
                .filter(|(k, v)| k.starts_with("hv-") && *k != "hv-passthrough" && v.as_bool() != Some(false))
                .map(|(k, _)| k.clone())
                .collect();
            self.hv = Some(hv);
        }
    }

    /// Hugetlbfs pools, read live (other VMs/the admin change them at runtime), largest first.
    pub fn hugepage_pools(&self) -> Vec<HugePool> {
        let Some(sys) = &self.sysfs else { return Vec::new() };
        let dir = sys.join("kernel/mm/hugepages");
        let Ok(rd) = std::fs::read_dir(&dir) else { return Vec::new() };
        let num = |p: PathBuf| std::fs::read_to_string(p).ok().and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0);
        let mut v: Vec<HugePool> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let kb: u64 = name.strip_prefix("hugepages-")?.strip_suffix("kB")?.parse().ok()?;
                let free = num(e.path().join("free_hugepages"));
                let resv = num(e.path().join("resv_hugepages"));
                Some(HugePool { bytes: kb * 1024, avail: free.saturating_sub(resv) })
            })
            .collect();
        v.sort_by(|a, b| b.bytes.cmp(&a.bytes));
        v
    }

    // ---------------------------------------------------------------- CPU

    /// `-cpu` value.
    ///
    /// - KVM: `host` (host-passthrough). Nothing else is added for Linux guests: `invtsc` makes
    ///   the VM non-migratable, which also blocks `savevm` (snapshots, stage 5) — kvmclock /
    ///   Hyper-V reference TSC already give guests a stable clock; `host-cache-info=on` would
    ///   describe host cache sharing that contradicts our `threads=1` guest topology.
    /// - Windows on KVM: an explicit Hyper-V enlightenment list filtered by what KVM supports
    ///   (`HV`). Not `hv-passthrough`: it also enables hv-evmcs (masks VMX features, only useful
    ///   for nested Hyper-V) and whatever a future kernel adds, so guest-visible CPUID would
    ///   change across host kernel updates; an explicit list is deterministic.
    /// - TCG: `max` (caller's `cpu_model`), Hyper-V flags are KVM-only.
    pub fn cpu_arg(&self, windows: bool, accel: &str, cpu_model: &str, notes: &mut Vec<Reason>) -> String {
        if !(windows && accel == "kvm" && cpu_model == "host") {
            return cpu_model.to_string();
        }
        let mut on: Vec<&str> = Vec::new();
        let mut missing: Vec<&str> = Vec::new();
        for (flag, base, deps) in HV {
            let name = flag.split('=').next().unwrap_or(flag);
            // Not probed → stage-3 behaviour: the base set only (supported by KVM since Linux 4.x).
            let supported = match &self.hv {
                Some(hv) => hv.iter().any(|h| h == name),
                None => *base,
            };
            if supported && deps.iter().all(|d| on.iter().any(|o| o.starts_with(d))) {
                on.push(flag);
            } else if self.hv.is_some() {
                missing.push(name);
            }
        }
        if !missing.is_empty() {
            let m = missing.join(", ");
            notes.push(Reason::new(
                "hv_partial",
                format!("Ядро не поддерживает часть улучшений Hyper-V для Windows: {m}"),
                format!("The kernel lacks some Hyper-V enlightenments for Windows: {m}"),
            ));
        }
        if on.is_empty() {
            "host".into()
        } else {
            format!("host,{}", on.join(","))
        }
    }

    /// Guest topology `(cores, threads)` for `cpus` vCPUs in one socket.
    ///
    /// `threads=2` tells the guest that vCPU pairs share a physical core. That is only true when
    /// each pair is pinned to one host core's SMT siblings (`smt_pinned`, a vm::placement
    /// decision); unpinned vCPU threads float over all host CPUs — on a hybrid Intel CPU also
    /// over E-cores, which have no SMT at all — so then every vCPU is reported as a core.
    pub fn topology(&self, cpus: u32, smt_pinned: bool) -> (u32, u32) {
        let cpus = cpus.max(1);
        let pairs = self.smt_groups.iter().filter(|g| g.len() == 2).count() as u32;
        if smt_pinned && cpus >= 2 && cpus % 2 == 0 && cpus / 2 <= pairs {
            (cpus / 2, 2)
        } else {
            (cpus, 1)
        }
    }

    // ---------------------------------------------------------------- Memory

    /// `-m` plus, when needed, an explicit RAM backend (`-object …,id=pc.ram` + `-machine
    /// memory-backend=pc.ram`; the id keeps the RAM block named `pc.ram` like plain `-m`, so
    /// snapshots stay loadable when the backend changes).
    ///
    /// - default: plain `-m` = anonymous private RAM. QEMU aligns it to 2 MiB and marks it
    ///   MADV_HUGEPAGE + MADV_MERGEABLE, so THP works in the common `madvise` mode and KSM can
    ///   merge it. A memfd here would be worse: shmem THP is usually `never` (Fedora) and
    ///   shared memory is not KSM-mergeable.
    /// - `hugepages`: memfd with `hugetlb=on` from the largest pool that can hold all RAM,
    ///   `prealloc=on` (faults happen now, not as guest stalls; `reserve` is on by default, so a
    ///   pool that drains between this check and QEMU start fails cleanly at start, no SIGBUS).
    ///   Otherwise fall back to THP with a note.
    /// - `shared` (virtiofs, stage 5): memfd `share=on` (needed by vhost-user devices).
    pub fn memory_args(&self, ram_mb: u32, cpus: u32, hugepages: bool, shared: bool, notes: &mut Vec<Reason>) -> Vec<String> {
        let ram_mb = ram_mb.max(64);
        let bytes = ram_mb as u64 * 1024 * 1024;
        let mut a = vec!["-m".to_string(), format!("{ram_mb}M")];
        let backend = |extra: String| {
            vec![
                "-object".to_string(),
                format!("memory-backend-memfd,id=pc.ram,size={ram_mb}M,share=on{extra}"),
                "-machine".to_string(),
                "memory-backend=pc.ram".to_string(),
            ]
        };
        if hugepages {
            let pools = self.hugepage_pools();
            let pick = pools.iter().find(|p| p.bytes > 4096 && bytes % p.bytes == 0 && p.avail * p.bytes >= bytes);
            match pick.filter(|_| self.memfd) {
                Some(p) => {
                    let threads = cpus.clamp(1, 4);
                    a.extend(backend(format!(
                        ",hugetlb=on,hugetlbsize={}K,prealloc=on,prealloc-threads={threads}",
                        p.bytes / 1024
                    )));
                    return a;
                }
                None => {
                    let free_mb: u64 = pools.iter().map(|p| p.avail * p.bytes / (1024 * 1024)).max().unwrap_or(0);
                    let (ru_fb, en_fb) = match self.thp {
                        Thp::Never => ("обычные страницы", "regular pages"),
                        _ => ("прозрачные huge pages (THP)", "transparent huge pages (THP)"),
                    };
                    notes.push(if !self.memfd {
                        Reason::new(
                            "no_hugepages",
                            format!("QEMU без memory-backend-memfd — hugepages недоступны, используются {ru_fb}"),
                            format!("QEMU lacks memory-backend-memfd — hugepages unavailable, using {en_fb}"),
                        )
                    } else {
                        Reason::new(
                            "no_hugepages",
                            format!("Недостаточно свободных hugepages (нужно {ram_mb} МБ, свободно {free_mb} МБ) — используются {ru_fb}"),
                            format!("Not enough free hugepages (need {ram_mb} MB, {free_mb} MB free) — using {en_fb}"),
                        )
                    });
                }
            }
        }
        if shared && self.memfd {
            if self.shmem_thp == Thp::Never && self.thp != Thp::Never {
                notes.push(Reason::new(
                    "shared_no_thp",
                    "Общая память ВМ (для общих папок) без huge pages: shmem THP выключен в системе",
                    "Shared VM memory (for shared folders) has no huge pages: shmem THP is off on this host",
                ));
            }
            a.extend(backend(String::new()));
        }
        a
    }

    // ---------------------------------------------------------------- Disk

    /// Number of disk iothreads: 1 by default; `multi` (opt-in, `VmConfig::disk_multi_iothread`)
    /// → min(vCPUs, 4) with `iothread-vq-mapping` (QEMU ≥ 9.0).
    ///
    /// Measured (tools/bench/results/2026-12-10-baseline-nocow-disk.md, 4 vCPUs): 4 queues over 4
    /// iothreads equal one iothread at QD1 and win at QD8 (rand read +10 %, rand write +46 %), for
    /// 3 extra threads that adaptively busy-poll next to the vCPUs. Desktop guests mostly run at
    /// QD1–2, so the default stays at one iothread.
    pub fn disk_iothreads(&self, cpus: u32, multi: bool) -> u32 {
        if multi && self.blk_vq_mapping {
            cpus.clamp(1, 4)
        } else {
            1
        }
    }

    /// Disk `-object iothread` / `-drive` / `-device` args for the system disk.
    ///
    /// virtio: num-queues = vCPUs (≤ 16; QEMU's own default, written out so older QEMUs match;
    /// never 1 — bench: `num-queues=1` costs rand write QD1 −21 %). With `multi_iothread` the
    /// queues are spread round-robin over the iothreads with `iothread-vq-mapping` (JSON `-device`
    /// syntax); otherwise (and on QEMU < 9.0) one `iothread=`.
    /// qcow2: QEMU's default L2 cache covers 256 GiB of a 64 KiB-cluster image (32 MiB); larger
    /// disks get `l2-cache-size = disk_gb × 128 KiB` (≤ 128 MiB, allocated lazily).
    /// Non-virtio (Windows without virtio-win): AHCI, unchanged.
    pub fn disk_args(&self, file: &Path, disk_gb: u32, cpus: u32, aio: &str, cache: &str, virtio_ok: bool, multi_iothread: bool) -> Vec<String> {
        let mut a: Vec<String> = Vec::new();
        let l2 = if disk_gb > 256 { format!(",l2-cache-size={}", (disk_gb as u64 * 128 * 1024).min(128 << 20)) } else { String::new() };
        let drive = format!(
            "if=none,id=d0,file={},format=qcow2,cache={cache},aio={aio},discard=unmap,detect-zeroes=unmap{l2}",
            esc(file.display())
        );
        if !virtio_ok {
            // q35 has a built-in AHCI controller even with -nodefaults: ports ide.0..ide.5, one device each.
            a.extend(["-drive".into(), drive, "-device".into(), "ide-hd,drive=d0,bus=ide.0,bootindex=1".into()]);
            return a;
        }
        let n_io = self.disk_iothreads(cpus, multi_iothread);
        for i in 0..n_io {
            a.extend(["-object".into(), format!("iothread,id=io{i}")]);
        }
        a.extend(["-drive".into(), drive]);
        let queues = cpus.clamp(1, 16);
        let dev = if n_io > 1 {
            let map: Vec<Value> = (0..n_io).map(|i| json!({ "iothread": format!("io{i}") })).collect();
            json!({"driver": "virtio-blk-pci", "drive": "d0", "num-queues": queues, "iothread-vq-mapping": map, "bootindex": 1})
                .to_string()
        } else if self.blk_num_queues {
            format!("virtio-blk-pci,drive=d0,iothread=io0,num-queues={queues},bootindex=1")
        } else {
            "virtio-blk-pci,drive=d0,iothread=io0,bootindex=1".into()
        };
        a.extend(["-device".into(), dev]);
        a
    }
}

/// (flag, part of the stage-3 base set, flags it requires). Order matters: deps come first.
const HV: &[(&str, bool, &[&str])] = &[
    ("hv-relaxed", true, &[]),
    ("hv-vapic", true, &[]),
    ("hv-spinlocks=0x1fff", true, &[]),
    ("hv-time", true, &[]),
    ("hv-vpindex", true, &[]),
    ("hv-synic", true, &["hv-vpindex"]),
    ("hv-stimer", true, &["hv-synic", "hv-time"]),
    ("hv-stimer-direct", false, &["hv-stimer"]),
    ("hv-runtime", false, &[]),
    ("hv-reset", false, &[]),
    ("hv-frequencies", false, &[]),
    ("hv-reenlightenment", false, &["hv-frequencies"]),
    ("hv-tlbflush", false, &["hv-vpindex"]),
    ("hv-ipi", false, &["hv-vpindex"]),
];

/// Linux cpulist format: `0-3,8,10-11`.
pub fn parse_cpulist(s: &str) -> Vec<u32> {
    let mut v = Vec::new();
    for part in s.trim().split(',').filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => {
                if let (Ok(a), Ok(b)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
                    v.extend(a..=b.min(a + 4096));
                }
            }
            None => v.extend(part.trim().parse::<u32>().ok()),
        }
    }
    v
}

/// `always [madvise] never` → Madvise.
fn parse_thp(s: &str) -> Thp {
    let sel = s.split_whitespace().find(|w| w.starts_with('[')).unwrap_or("").trim_matches(|c| c == '[' || c == ']');
    match sel {
        "always" | "within_size" | "force" => Thp::Always,
        "madvise" | "advise" => Thp::Madvise,
        _ => Thp::Never,
    }
}

/// Run QEMU paused with QMP on stdio, send `cmds`, collect replies (killed after `timeout`).
fn qmp_stdio(qemu: &Path, accel: &str, cmds: &[Value], timeout: Duration) -> Vec<Value> {
    let child = Command::new(qemu)
        .args(["-machine", "none", "-accel", accel, "-S", "-nodefaults", "-no-user-config", "-display", "none"])
        .args(["-qmp", "stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else { return Vec::new() };
    if let Some(mut stdin) = child.stdin.take() {
        let mut s = String::new();
        for c in cmds {
            s.push_str(&c.to_string());
            s.push('\n');
        }
        let _ = stdin.write_all(s.as_bytes());
    }
    let out = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let Some(out) = out else { return Vec::new() };
        BufReader::new(out).lines().map_while(Result::ok).filter_map(|l| serde_json::from_str::<Value>(&l).ok()).collect()
    });
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }
    reader.join().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test host: i5-13420H-like (4 P-cores with HT + 4 E-cores).
    pub(crate) fn hybrid() -> PerfCaps {
        PerfCaps {
            host_cpus: 12,
            smt_groups: vec![vec![0, 1], vec![2, 3], vec![4, 5], vec![6, 7]],
            p_cpus: (0..8).collect(),
            e_cpus: (8..12).collect(),
            thp: Thp::Madvise,
            shmem_thp: Thp::Never,
            hv: None,
            blk_num_queues: true,
            blk_vq_mapping: true,
            memfd: true,
            sysfs: None,
        }
    }

    fn fake_sysfs(huge: &[(u64, u64, u64)]) -> PathBuf {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("vmforge-perf-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let w = |p: &str, s: &str| {
            let p = d.join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, s).unwrap();
        };
        w("devices/system/cpu/online", "0-11\n");
        w("devices/system/cpu/smt/active", "1\n");
        for c in 0..12u32 {
            let sib = if c < 8 { format!("{}-{}", c & !1, c | 1) } else { c.to_string() };
            w(&format!("devices/system/cpu/cpu{c}/topology/thread_siblings_list"), &sib);
        }
        w("devices/cpu_core/cpus", "0-7\n");
        w("devices/cpu_atom/cpus", "8-11\n");
        w("kernel/mm/transparent_hugepage/enabled", "always [madvise] never\n");
        w("kernel/mm/transparent_hugepage/shmem_enabled", "always within_size advise [never] deny force\n");
        for (kb, free, resv) in huge {
            w(&format!("kernel/mm/hugepages/hugepages-{kb}kB/free_hugepages"), &format!("{free}\n"));
            w(&format!("kernel/mm/hugepages/hugepages-{kb}kB/resv_hugepages"), &format!("{resv}\n"));
        }
        d
    }

    #[test]
    fn sysfs_topology_and_thp() {
        let d = fake_sysfs(&[(2048, 10, 2)]);
        let p = PerfCaps::from_sysfs(&d);
        assert_eq!(p.host_cpus, 12);
        assert_eq!(p.smt_groups, vec![vec![0, 1], vec![2, 3], vec![4, 5], vec![6, 7]]);
        assert_eq!(p.p_cpus, (0..8).collect::<Vec<_>>());
        assert_eq!(p.e_cpus, (8..12).collect::<Vec<_>>());
        assert_eq!((p.thp, p.shmem_thp), (Thp::Madvise, Thp::Never));
        assert_eq!(p.hugepage_pools(), vec![HugePool { bytes: 2 << 20, avail: 8 }]);
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(parse_cpulist("0-2,5,7-8\n"), vec![0, 1, 2, 5, 7, 8]);
        assert_eq!(parse_cpulist(""), Vec::<u32>::new());
    }

    #[test]
    fn topology_rule() {
        let p = hybrid();
        assert_eq!(p.topology(4, false), (4, 1), "unpinned vCPUs are cores");
        assert_eq!(p.topology(4, true), (2, 2));
        assert_eq!(p.topology(8, true), (4, 2), "4 P-core sibling pairs");
        assert_eq!(p.topology(10, true), (10, 1), "more than the SMT pairs → E-cores involved");
        assert_eq!(p.topology(3, true), (3, 1));
        assert_eq!(p.topology(0, false), (1, 1));
        let no_smt = PerfCaps { smt_groups: vec![], ..hybrid() };
        assert_eq!(no_smt.topology(4, true), (4, 1));
    }

    #[test]
    fn cpu_flags() {
        let mut n = Vec::new();
        let mut p = hybrid();
        assert_eq!(p.cpu_arg(false, "kvm", "host", &mut n), "host");
        assert_eq!(p.cpu_arg(true, "tcg", "max", &mut n), "max");
        // not probed → stage-3 base set
        let base = p.cpu_arg(true, "kvm", "host", &mut n);
        assert_eq!(base, "host,hv-relaxed,hv-vapic,hv-spinlocks=0x1fff,hv-time,hv-vpindex,hv-synic,hv-stimer");
        assert!(n.is_empty());
        // probed, everything supported
        p.hv = Some(HV.iter().map(|(f, _, _)| f.split('=').next().unwrap().to_string()).collect());
        let full = p.cpu_arg(true, "kvm", "host", &mut n);
        assert!(full.contains("hv-stimer-direct") && full.contains("hv-ipi") && full.contains("hv-tlbflush"));
        assert!(!full.contains("evmcs") && !full.contains("passthrough") && !full.contains("invtsc"));
        assert!(n.is_empty());
        // no synic → stimer and stimer-direct drop too, with a note
        p.hv.as_mut().unwrap().retain(|h| h != "hv-synic");
        let s = p.cpu_arg(true, "kvm", "host", &mut n);
        assert!(!s.contains("synic") && !s.contains("stimer") && s.contains("hv-ipi"));
        assert_eq!(n.len(), 1);
        assert!(n[0].en.contains("hv-stimer-direct"));
    }

    #[test]
    fn memory_rules() {
        let mut n = Vec::new();
        let mut p = hybrid();
        assert_eq!(p.memory_args(4096, 4, false, false, &mut n), ["-m", "4096M"]);
        assert!(n.is_empty());
        // hugepages wanted, none in pool → THP + note
        let d = fake_sysfs(&[(2048, 1000, 0), (1048576, 0, 0)]);
        p.sysfs = Some(d.clone());
        assert_eq!(p.memory_args(4096, 4, true, false, &mut n), ["-m", "4096M"]);
        assert_eq!(n.len(), 1);
        assert!(n[0].en.contains("THP") && n[0].en.contains("2000 MB free"), "{}", n[0].en);
        // enough 2M pages
        n.clear();
        let a = p.memory_args(1024, 8, true, false, &mut n).join(" ");
        assert_eq!(
            a,
            "-m 1024M -object memory-backend-memfd,id=pc.ram,size=1024M,share=on,hugetlb=on,hugetlbsize=2048K,prealloc=on,prealloc-threads=4 -machine memory-backend=pc.ram"
        );
        assert!(n.is_empty());
        std::fs::remove_dir_all(&d).unwrap();
        // 1G pool preferred when it holds all RAM and RAM is a multiple of 1G; odd size → 2M
        let d = fake_sysfs(&[(2048, 4096, 0), (1048576, 4, 0)]);
        p.sysfs = Some(d.clone());
        assert!(p.memory_args(2048, 2, true, false, &mut n).join(" ").contains("hugetlbsize=1048576K,prealloc=on,prealloc-threads=2"));
        assert!(p.memory_args(1536, 2, true, false, &mut n).join(" ").contains("hugetlbsize=2048K"));
        assert!(n.is_empty());
        std::fs::remove_dir_all(&d).unwrap();
        // shared (virtiofs) → plain memfd, note that shmem THP is off
        let a = p.memory_args(2048, 2, false, true, &mut n).join(" ");
        assert!(a.ends_with("memory-backend-memfd,id=pc.ram,size=2048M,share=on -machine memory-backend=pc.ram"));
        assert_eq!(n.last().unwrap().code, "shared_no_thp");
    }

    #[test]
    fn disk_rules() {
        let p = hybrid();
        let f = Path::new("/vm/a,b/disk.qcow2");
        let s = p.disk_args(f, 32, 2, "io_uring", "none", true, false).join(" ");
        assert_eq!(
            s,
            "-object iothread,id=io0 -drive if=none,id=d0,file=/vm/a,,b/disk.qcow2,format=qcow2,cache=none,aio=io_uring,discard=unmap,detect-zeroes=unmap -device virtio-blk-pci,drive=d0,iothread=io0,num-queues=2,bootindex=1"
        );
        // default: one iothread even with many vCPUs, queues = vCPUs (never 1)
        let s = p.disk_args(f, 512, 6, "io_uring", "none", true, false).join(" ");
        assert!(s.starts_with("-object iothread,id=io0 -drive ") && !s.contains("io1"), "{s}");
        assert!(s.contains(",l2-cache-size=67108864"));
        assert!(s.ends_with("virtio-blk-pci,drive=d0,iothread=io0,num-queues=6,bootindex=1"), "{s}");
        // opt-in: min(vCPUs, 4) iothreads with iothread-vq-mapping
        let a = p.disk_args(f, 512, 6, "io_uring", "none", true, true);
        let s = a.join(" ");
        assert!(s.contains("-object iothread,id=io0 -object iothread,id=io1 -object iothread,id=io2 -object iothread,id=io3 -drive"));
        let dev: Value = serde_json::from_str(a.last().unwrap()).unwrap();
        assert_eq!(dev["num-queues"], 6);
        assert_eq!(dev["iothread-vq-mapping"], json!([{"iothread": "io0"}, {"iothread": "io1"}, {"iothread": "io2"}, {"iothread": "io3"}]));
        assert_eq!(dev["bootindex"], 1);
        assert_eq!(p.disk_iothreads(2, true), 2);
        assert_eq!(p.disk_iothreads(1, true), 1);
        assert_eq!(p.disk_iothreads(8, false), 1);
        // caps: L2 cache ≤ 128 MiB, ≤ 16 queues
        let a = p.disk_args(f, 8192, 32, "threads", "none", true, true);
        assert!(a.join(" ").contains("detect-zeroes=unmap,l2-cache-size=134217728 "));
        let dev: Value = serde_json::from_str(a.last().unwrap()).unwrap();
        assert_eq!(dev["num-queues"], 16);
        assert_eq!(dev["iothread-vq-mapping"].as_array().unwrap().len(), 4);
        // old QEMU: no vq mapping → one iothread even when asked
        let old = PerfCaps { blk_vq_mapping: false, ..hybrid() };
        assert!(old.disk_args(f, 32, 8, "threads", "none", true, true).join(" ").ends_with("iothread=io0,num-queues=8,bootindex=1"));
        // AHCI: no iothread
        let s = p.disk_args(f, 32, 4, "threads", "writeback", false, true).join(" ");
        assert!(s.ends_with("ide-hd,drive=d0,bus=ide.0,bootindex=1") && !s.contains("iothread"));
    }

    /// Real probe against the installed QEMU (skipped when QEMU is missing).
    #[test]
    fn probe_real_qemu() {
        let Some(q) = std::env::var_os("PATH").and_then(|p| {
            std::env::split_paths(&p).map(|d| d.join("qemu-system-x86_64")).find(|p| p.is_file())
        }) else {
            return;
        };
        let t = Instant::now();
        let p = PerfCaps::probe(&q);
        assert!(t.elapsed() < Duration::from_secs(5));
        assert!(p.host_cpus >= 1);
        assert!(p.blk_num_queues, "{p:?}");
    }

    /// Every argv variant the builder generates starts in the real QEMU (`-S`, QMP query-status,
    /// quit). Writes VM dirs under $XDG_DATA_HOME / $XDG_RUNTIME_DIR, so run it with temp ones:
    /// `XDG_DATA_HOME=/tmp/x XDG_RUNTIME_DIR=/tmp/r cargo test real_qemu_variants -- --ignored`
    /// (or a `vmforge-test` dir on the real VM filesystem, e.g. `~/.cache/vmforge-test`, so btrfs
    /// NOCOW and O_DIRECT behave as for real VMs).
    #[test]
    #[ignore]
    fn real_qemu_variants_start() {
        use crate::vm::builder::{build_with, Opts};
        use crate::vm::caps::Caps;
        use crate::vm::config::{DisplayMode, GuestKind, VmConfig};
        use crate::vm::qmp::Qmp;
        let data = std::env::var("XDG_DATA_HOME").expect("set a temp XDG_DATA_HOME");
        assert!(data.starts_with("/tmp/") || data.contains("vmforge-test"), "refusing to write VMs outside /tmp or a vmforge-test dir: {data}");
        let base = Caps::probe().expect("caps");
        eprintln!("perf caps: {:?}", base.perf);
        let iso = PathBuf::from(&data).join("empty.iso");
        std::fs::write(&iso, vec![0u8; 2048 * 16]).unwrap();
        // hugetlb variant: a fake pool makes the builder emit the hugetlb backend; on a host
        // without hugepages QEMU must refuse cleanly at start (what a manager fallback can catch).
        let fake = fake_sysfs(&[(2048, 100_000, 0)]);
        let real_pool = PerfCaps::from_sysfs(Path::new("/sys")).hugepage_pools().iter().any(|p| p.bytes == 2 << 20 && p.avail >= 512);
        type Tweak = fn(&mut VmConfig, &mut Caps);
        let variants: &[(&str, Tweak, Opts<'static>, bool)] = &[
            ("linux-2cpu-bios", |c, _| { c.cpus = 2; c.uefi = false; }, Opts { aio: "io_uring", audio: "none", cache: "none", hugepages: true, share_9p: false }, true),
            ("linux-6cpu-uefi-300g", |c, _| { c.cpus = 6; c.disk_gb = 300; }, Opts { aio: "io_uring", audio: "none", cache: "none", hugepages: true, share_9p: false }, true),
            ("linux-8cpu-hugepages-fallback", |c, _| { c.cpus = 8; c.hugepages = true; }, Opts { aio: "io_uring", audio: "none", cache: "none", hugepages: true, share_9p: false }, true),
            ("linux-4cpu-threads-writeback", |c, _| { c.cpus = 4; }, Opts { aio: "threads", audio: "none", cache: "writeback", hugepages: true, share_9p: false }, true),
            ("linux-4cpu-native", |c, _| { c.cpus = 4; }, Opts { aio: "native", audio: "none", cache: "none", hugepages: true, share_9p: false }, true),
            ("linux-4cpu-multi-iothread", |c, _| { c.cpus = 4; c.disk_multi_iothread = true; }, Opts { aio: "io_uring", audio: "none", cache: "none", hugepages: true, share_9p: false }, true),
            ("linux-8cpu-multi-iothread-native", |c, _| { c.cpus = 8; c.disk_multi_iothread = true; }, Opts { aio: "native", audio: "none", cache: "none", hugepages: true, share_9p: false }, true),
            ("win-virtio-sb-4cpu", |c, _| { c.guest = GuestKind::Windows; c.secure_boot = true; c.cpus = 4; }, Opts { aio: "io_uring", audio: "none", cache: "none", hugepages: true, share_9p: false }, true),
            ("win-ahci-2cpu", |c, _| { c.guest = GuestKind::Windows; c.virtio_win_iso = None; c.cpus = 2; }, Opts { aio: "io_uring", audio: "none", cache: "none", hugepages: true, share_9p: false }, true),
            ("tcg-4cpu", |c, k| { c.cpus = 4; k.accel = "tcg"; k.cpu_model = "max"; }, Opts { aio: "threads", audio: "none", cache: "none", hugepages: true, share_9p: false }, true),
            ("tcg-win", |c, k| { c.guest = GuestKind::Windows; c.cpus = 2; k.accel = "tcg"; k.cpu_model = "max"; }, Opts { aio: "threads", audio: "none", cache: "none", hugepages: true, share_9p: false }, true),
            ("old-qemu-no-vq-mapping", |c, k| { c.cpus = 6; c.disk_multi_iothread = true; k.perf.blk_vq_mapping = false; }, Opts { aio: "io_uring", audio: "none", cache: "none", hugepages: true, share_9p: false }, true),
            ("hugetlb-backend", |c, _| { c.cpus = 2; c.ram_mb = 1024; c.hugepages = true; }, Opts { aio: "io_uring", audio: "none", cache: "none", hugepages: true, share_9p: false }, false),
        ];
        let mut failed = Vec::new();
        for (name, tweak, o, expect_ok) in variants {
            let mut caps = base.clone();
            caps.display = "none";
            let mut c = VmConfig::new(name);
            c.id = name.to_string();
            c.display = DisplayMode::Window;
            c.tpm = false;
            c.iso = Some(iso.clone());
            c.virtio_win_iso = Some(iso.clone());
            c.ram_mb = 1024;
            tweak(&mut c, &mut caps);
            if *name == "hugetlb-backend" {
                caps.perf.sysfs = Some(fake.clone());
            }
            if c.guest != GuestKind::Windows {
                c.virtio_win_iso = None;
            }
            std::fs::create_dir_all(c.dir()).unwrap();
            std::fs::create_dir_all(c.run_dir()).unwrap();
            let _ = std::fs::remove_file(c.disk());
            let st = Command::new(&caps.qemu_img)
                .args(["create", "-q", "-f", "qcow2", "-o", "cluster_size=64k"])
                .arg(c.disk())
                .arg(format!("{}G", c.disk_gb))
                .status()
                .unwrap();
            assert!(st.success());
            if let Some(fw) = if c.uefi { caps.firmware(c.secure_boot) } else { None } {
                std::fs::copy(&fw.vars, c.efi_vars()).unwrap();
            }
            let plan = build_with(&c, &caps, o);
            let _ = std::fs::remove_file(c.qmp_socket());
            let mut child = Command::new(&caps.qemu)
                .args(&plan.args)
                .arg("-S")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut alive = || matches!(child.try_wait(), Ok(None));
            let r = Qmp::connect_while(&c.qmp_socket(), Duration::from_secs(10), &mut alive).and_then(|mut q| {
                let st = q.execute("query-status", Value::Null)?;
                let blk = q.execute("query-block", Value::Null)?;
                let dev = blk.as_array().and_then(|a| a.iter().find(|b| b["device"] == "d0")).map(|b| b["qdev"].clone());
                let queues = dev.and_then(|d| {
                    let path = format!("{}", d.as_str()?);
                    q.execute("qom-get", json!({"path": path, "property": "num-queues"})).ok()
                });
                let _ = q.execute("quit", Value::Null);
                Ok((st["status"].clone(), queues))
            });
            let ok = r.is_ok();
            if !ok {
                let _ = child.kill();
            }
            let out = child.wait_with_output().unwrap();
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            eprintln!("[{name}] ok={ok} {r:?} notes={:?}\n  argv: {}\n  stderr: {err}", plan.notes.iter().map(|n| n.code).collect::<Vec<_>>(), plan.args.join(" "));
            let expect_ok = *expect_ok || real_pool;
            if ok != expect_ok {
                failed.push(format!("{name}: {err}"));
            }
            if !ok && !expect_ok {
                assert!(err.contains("unable to map backing store") || err.contains("Cannot allocate memory"), "{err}");
            }
            let _ = std::fs::remove_dir_all(c.run_dir());
        }
        let _ = std::fs::remove_dir_all(&fake);
        assert!(failed.is_empty(), "{failed:#?}");
    }
}
