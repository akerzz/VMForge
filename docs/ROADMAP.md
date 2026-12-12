# Roadmap
1. [x] Design system + UI with mock data
2. [x] Create/run VM from ISO (QEMU spawn, QMP client, ISO OS detection)
3. [x] Resource settings, in-app VM screen (disable unsupported/live-locked controls with a reason)
4. [x] Per-platform optimisations (io_uring, vhost-net, iothreads, host-passthrough, fallbacks) —
   implemented and in the UI (pinning, CPU cap, hugepages, passt/bridge, NOCOW, low-power); defaults set
   from the baseline benchmark; stage-3 vs stage-4 on AC (`tools/bench/results/2026-12-10-stage3-vs-stage4.md`):
   seq write ×4, rand read/write QD1 +29 % / +36 %, guest→host TCP ×2.7, CPU unchanged; TCP RR latency
   29 → 49 µs (passt vs slirp). Real bridge and hugetlbfs paths untested here (no bridge / no root)
5. [x] OS catalog (resume, SHA256), snapshots, shared folders, USB, VFIO — catalog of 7 distros + a
   Windows 11 link (SHA-256 always from the vendor's checksum file; full Alpine download verified,
   wrong hash rejected); snapshots off (qemu-img) and live with RAM (QMP jobs; UEFI vars as qcow2,
   TPM state kept); shared folders via virtio-fs (unprivileged virtiofsd, hot add/remove) with 9p
   fallback; USB passthrough (sysfs list, udev hint, live attach); VFIO detection + eligibility with
   admin steps (VMForge never rebinds drivers). Keyboard: system shortcuts (Super, Alt+Tab) are
   captured while the VM screen has input (Wayland shortcuts-inhibit / X11 grab)
6. [ ] Benchmarks vs VirtualBox

## Driver policy
Use stock virtio-win / Linux kernel VirtIO. Modify only after profiling + tuning QEMU fail;
show measurements, plan, risks and expected gain and wait for approval first. Test on snapshotted
VMs, keep a switch back to stock drivers, never disable Secure Boot/signature checks on the host.

## Notes / open items
- Stage 5 untested here: live USB attach (no device has access, real devices never passed in
  tests), VFIO add/start (IOMMU off on the dev host), rfd folder pickers, clipboard copy on Wayland,
  live snapshot revert with shares, Windows guests with virtio-fs; no free-space check before ISO
  downloads, no "delete ISO" action; virtiofsd crash recovered only on VM restart; shortcut capture
  is a no-op on Windows/macOS hosts (TODO: keyboard hook / CGEventTap); clippy not installed.
- Decide hosting of QMP: tokio-less (std threads + channels) keeps idle RAM low.
- host.rs: Windows/macOS probes are type-checked only, never built or run on those OSes.
- Stage 3 leftovers: some errors are Russian-only (QEMU start errors, VNC close reason, qemu-img/QMP
  `Reason::other`); guest cursor overlay untested with a graphical guest; no clipboard / SetDesktopSize;
  3D (virgl) only in the separate QEMU window.
- Stage 4 decisions from tools/bench/results/2026-12-10-baseline.md (+ `-nocow-disk.md`), measured
  on battery: NOCOW for VM images on btrfs (seq write ×6, rand write ×1.9, stable over time; costs
  btrfs checksums/compression for the image); vCPU pinning off by default and limited to one vCPU per
  physical P-core (unpinned = P-spread pinning; HT siblings −34 %, E-cores up to −58 %); one disk
  iothread by default, `iothread-vq-mapping` opt-in (QD1 equal, QD8 rand write +46 %); num-queues
  stays = vCPUs (=1 cost −21 %); aio io_uring → native → threads (threads −29/−32 % at QD1);
  anonymous RAM by default, memfd only on demand (no THP for shmem here: memlat +33 %), passt
  vhost-user stays off for that reason.
- Stage 4 open items: final comparison on AC: `tools/bench/compare.sh` (argv files in
  tools/bench/argv/: stage3 reconstructed, stage4 from `vmforge --print-argv`); the "Optimize disk"
  conversion is tested on small images only (no progress bar for large ones); network traffic only for bridged
  VMs (passt/NAT: no counters; a qemu-guest-agent channel would give them); passt vhost-user (needs
  shared guest RAM) not enabled; bridge mode verified only up to the fallback path (no bridge on the
  dev host); hugepage path verified only via the THP fallback (no reserved pool on the dev host);
  host topology is probed twice (vm::perf and vm::placement, see TODO in placement.rs); lower
  CPUWeight for background VMs not done; non-Linux placement/net stubs untested.
- E2E: `cargo build --features e2e`, run with VMFORGE_E2E=<out dir>, VMFORGE_E2E_ISO=<iso> and temp
  XDG_DATA_HOME / XDG_CONFIG_HOME / short XDG_RUNTIME_DIR (WAYLAND_DISPLAY as an absolute path).
