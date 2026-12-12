# tools/bench — VMForge QEMU benchmark harness

Reproducible before/after measurements for the stage-4 optimisations (driver policy: no tuning
claims without numbers). `bench.py` drives QEMU **directly** with explicit argv variants (shape
copied from `src/vm/builder.rs`), boots the Arch Linux live ISO headless and runs workloads inside
the guest through **qemu-guest-agent**. Python 3 stdlib only on the host; nothing is installed.

## Quick start

```sh
# full baseline matrix (~36 min; plug in AC first!), results -> tools/bench/results/<date>-baseline.{md,json}
python3 tools/bench/bench.py

python3 tools/bench/bench.py --list                      # show the matrix
python3 tools/bench/bench.py --only base,aio-native      # a subset
python3 tools/bench/bench.py --only base --reps 1 --secs 2 --boot-reps 1 --tag smoke   # ~1.5 min smoke test

# Re-run with the argv VMForge actually generates (one arg per line, first line may be the binary):
python3 tools/bench/bench.py --argv-file /path/to/vmforge-argv.txt --tag vmforge-final

# Stage 3 vs stage 4 (argv/stage3.txt on a CoW disk, argv/stage4.txt on a NOCOW disk, AC please):
tools/bench/compare.sh            # -> results/<date>-stage3-vs-stage4.md
target/debug/vmforge --print-argv # the current builder's argv for a 4 vCPU / 4 GiB Linux VM
```

Options: `--iso` (default `~/Downloads/archlinux-x86_64.iso`, opened read-only), `--work`
(scratch dir, default `~/.cache/vmforge-bench`; **keep it on the same filesystem as real VM
disks** — here btrfs on `/home`; `/tmp` is tmpfs and would make disk numbers meaningless),
`--reps` (in-boot repetitions, default 3), `--secs` (seconds per timed test, default 4),
`--boot-reps` (cold boots for the boot-time spread, default 3), `--keep-work` (keep logs:
`<work>/run-<variant>/{qemu.log,serial.log}`).

Requirements: `/dev/kvm`, `qemu-system-x86_64`, `qemu-img`, `isoinfo` (genisoimage), `cc` (for the
memory-latency probe, optional), `unshare` + `ip` (tap variants), `passt` (passt variants).
No sudo, no host configuration changes. Everything is cleaned up at the end (QEMU/passt/netserver
process groups, qcow2 files); only `results/` and the cached kernel/initrd + `memlat` binary stay
in the work dir.

## How it works

* **Boot**: kernel + initramfs are extracted from the ISO once (`isoinfo`) and booted with
  `-kernel/-initrd/-append "archisobasedir=arch archisosearchuuid=<from ISO> console=ttyS0 quiet"`;
  the ISO stays attached as the IDE CD-ROM (archiso finds its squashfs there). This skips the
  bootloader menu countdown and gives a serial log for debugging. *Boot time* = QEMU spawn →
  first answer of the guest agent (`guest-sync-delimited`), i.e. userspace up; `net up` = DHCP
  default route visible in the guest (polled).
* **Guest control**: `-device virtio-serial-pci` + `virtserialport name=org.qemu.guest_agent.0` on a
  unix-socket chardev. archiso ships `qemu-guest-agent` and its udev rule starts the agent when the
  port appears. Commands run with `guest-exec` (+ `input-data` for stdin) / `guest-exec-status`;
  files are copied with `guest-file-*`. No keyboard scripting or screen scraping.
* **Workloads** (guest side in `guest/`):
  * `disk` — `guest/gbench.py` (archiso has python3 but no fio/ioping): `O_DIRECT`
    `preadv/pwritev` on the raw bench disk (fresh 8 GiB qcow2 created exactly like VMForge:
    `cluster_size=64k,lazy_refcounts=on,preallocation=metadata`), 1 GiB region, random
    incompressible non-zero data (so `detect-zeroes=unmap` cannot short-circuit writes).
    First a 1 GiB *prefill* (= first-touch allocation write, reported separately), then per rep:
    seq write/read 1 MiB QD1, rand read/write 4 KiB at QD1 (+ p50/p99 latency) and QD8 (8 forked
    synchronous jobs). Python adds ~3–5 µs per I/O: absolute 4k IOPS are understated, but
    variant-to-variant deltas are valid since the overhead is identical.
  * `cpu` — `openssl speed -evp sha256 -bytes 16384` single and `-multi 4`; `xz -T4 -3` on 32 MiB
    base64 data in `/dev/shm`; `memlat` (`guest/memlat.c`, built on the host, copied in): random
    pointer chase over 1 GiB → ns/access, sensitive to host THP/EPT page-walk cost. During the
    cpu workload a host thread samples where the vCPU threads run (`vcpu_on_E_pct` = % of
    running samples on E-cores).
  * `net` — single TCP stream to a host-side peer built into `bench.py` (`DOWN` = host→guest,
    `UP` = guest→host, `RR` = 1-byte ping-pong p50/p99). Peer address per backend:
    slirp `10.0.2.2` → host 127.0.0.1; passt: the guest's default gateway, which passt maps to the
    host loopback by default (`--map-host-loopback`); tap: see below.
  * `mem` — QEMU's `/proc/<pid>/smaps_rollup` + `status` after `--idle` s idle and after the
    workloads: RSS, anon vs shmem, `AnonHugePages` (THP) and `ShmemPmdMapped` (THP on memfd).
* **Rootless tap / vhost-net**: there is no usable bridge (virbr0 down) and no root, so tap
  variants run QEMU inside `unshare -Urn` with a `tap0` (10.77.0.1/24) created in that namespace
  and the peer bound there; the guest gets 10.77.0.2 statically. This measures exactly the
  virtio-net → tap (→ vhost-net) data path a bridged setup would use, minus the bridge itself.
* **Pinning**: vCPU thread ids from QMP `query-cpus-fast`, pinned with `sched_setaffinity`
  (same as `taskset -p`). Emulator/iothreads are left unpinned.

## `--argv-file`

Feed the exact argv `vm::builder` produced (e.g. dumped from the app or a unit test), one argument
per line; `#` lines are ignored; `{DISK}`/`{ISO}` placeholders are substituted. The harness then:
removes `-display/-vnc/-spice/-qmp/-monitor/-serial`, TPM devices (needs swtpm), any guest-agent
port VMForge itself added; strips `bootindex=0` (taken by `-kernel`); replaces the file of drive
`id=d0` with the bench qcow2 (**the VM's real disk is never opened** unless `--keep-disk`); points
CD-ROM drives at the bench ISO; copies writable EFI vars (pflash unit 1) so the original is never
written; then appends its own `-kernel/-initrd/-append`, QMP, guest agent and serial.
Notes about each rewrite are printed in the report. Workloads: `--argv-workloads boot,mem,disk,cpu,net`.
`--argv-file` is repeatable (variant name = file name without extension); `--nocow a,b` puts the
bench disk of those variants into the btrfs `+C` dir, the others into an explicitly CoW (`-C`) dir.
The report notes which one each variant got.

## Reading the results

`results/<date>-<tag>.md` has host info (CPU, governor/EPP, THP settings, QEMU/passt versions,
work-dir filesystem), per-variant tables as **median (min–max)** of the in-boot repetitions, the
host load average at the time of each workload, and the exact argv of every variant.
`results/<date>-<tag>.json` holds all raw samples. `base` runs first and `base-repeat` last: the
gap between them is the drift/noise floor — treat smaller differences between variants as noise.

## Limitations

* **Power state**: unplugging AC switches tuned to `balanced-battery` and EPP to `balance_power`, which cuts
  guest CPU speed by about 40 % and stretches boot from 12 s to 20 s. Before each variant the harness records AC, EPP and a 0.5 s host
  sha256 probe, logs a WARNING and puts a banner in the report if the state changes. Discard such runs
  (example: `results/2026-12-10-baseline-INVALID-ac-unplugged.md`).
* btrfs CoW: random overwrites fragment a CoW qcow2 during the run, so on CoW the first repetition is much
  faster than the later ones. The `nocow-*` variants repeat the disk knobs on a `chattr +C` directory to
  separate aio/queue effects from fragmentation.
* Laptop host: Wi-Fi is irrelevant here (all traffic is local), but thermal/power state
  (`powersave` governor + EPP, turbo budget) and other processes (cargo builds, other VMs) move
  numbers by 5–15 %. Load average is recorded per workload; rerun noisy variants.
* Hybrid CPU: unpinned results depend on the scheduler's P/E placement at that moment.
* One boot per variant (except `boot` reps); disk tests use one 1 GiB region of a fresh image.
* Network numbers are single-stream TCP to a local peer; they show backend overhead, not
  internet throughput. slirp/passt cannot be compared with tap on the *same* peer (namespace).
* Hugetlbfs-backed RAM is not measured: `HugePages_Total=0` and reserving pages needs root.
