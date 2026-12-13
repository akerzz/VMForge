# VMForge

Fast, good-looking QEMU front-end. Rust + Slint (femtovg GPU renderer, software fallback).
Engine: QEMU via QMP. Acceleration: KVM (Linux), WHPX (Windows), HVF (macOS). VirtIO everywhere.

## Build

Prebuilt binaries are not in the repo (`target/` is build output, ~7 GB). Build it yourself:

### 1. Rust toolchain
Install current stable Rust via [rustup](https://rustup.rs):
```
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup update stable
```

### 2. Build dependencies (C compiler, pkg-config, fontconfig, freetype)
| Distro | Command |
|---|---|
| Arch | `sudo pacman -S --needed base-devel pkgconf fontconfig freetype2 libxkbcommon wayland` |
| Debian / Ubuntu | `sudo apt install build-essential pkg-config libfontconfig1-dev libfreetype-dev libxkbcommon-dev libwayland-dev` |
| Fedora | `sudo dnf install gcc pkgconf-pkg-config fontconfig-devel freetype-devel libxkbcommon-devel wayland-devel` |

### 3. Build and run
```
git clone https://github.com/akerzz/VMForge.git
cd VMForge
cargo build --release      # binary: target/release/vmforge
cargo run --release        # or build + run
cargo test                 # optional
```
If you created a `.cargo/config.toml` with a machine-local `PKG_CONFIG_PATH`, it is ignored by git;
only needed when fontconfig/freetype live outside the default pkg-config path.

### 4. Runtime dependencies (to actually run VMs)
| What | Arch | Debian / Ubuntu | Fedora |
|---|---|---|---|
| QEMU (full, incl. virtio-vga, GTK window, audio) | `qemu-desktop` | `qemu-system-x86 qemu-utils` | `qemu-kvm qemu-img` |
| UEFI firmware (OVMF) | `edk2-ovmf` | `ovmf` | `edk2-ovmf` |
| TPM 2.0 (Windows 11, Secure Boot) | `swtpm` | `swtpm swtpm-tools` | `swtpm swtpm-tools` |
| Fast user networking (optional) | `passt` | `passt` | `passt` |
| Shared folders (optional) | `virtiofsd` | `virtiofsd` | `virtiofsd` |

With a minimal QEMU (e.g. Arch `qemu-base`) VMForge still works but falls back to standard VGA and the
in-app (VNC) screen; for the fast virtio-vga screen add `qemu-hw-display-virtio-vga
qemu-hw-display-virtio-gpu`, for a separate QEMU window `qemu-ui-gtk`.

KVM: your user must be able to open `/dev/kvm` (usually group `kvm`: `sudo usermod -aG kvm $USER`,
then log out and back in).

## Status
Stages 1–3 done: create a VM from an ISO (OS detection, recommended resources), run it with QEMU/KVM
via QMP, in-app screen (VNC on a unix socket), resource settings with live/cold locks and reasons.

Stage 4 (per-platform optimisations) is done (stage 3 vs 4 on AC: `tools/bench/results/2026-12-10-stage3-vs-stage4.md`).
Its defaults are set from measurements (`tools/bench/results/2026-12-10-baseline.md`, `…-baseline-nocow-disk.md`):
- CPU: `-cpu host` (Hyper-V enlightenments for Windows), every vCPU a core (`threads=1`), CPU usage
  cap via a transient systemd user scope (`cpu.max`, live slider). vCPU pinning is **off by default**
  (the scheduler already kept vCPUs on P-cores 99.4 % of the time, one-per-P-core pinning measured
  the same); when switched on it pins one vCPU per physical P-core only — HT-sibling pinning cost
  −34 %, E-cores up to −58 % — and leaves the VM unpinned with a note if it does not fit.
- Memory: anonymous RAM with THP by default (memfd RAM got no THP here: memory latency +33 %),
  optional hugepage-backed RAM (pre-reserved pool, falls back to THP with a note).
- Disk: on btrfs the VM directories get NOCOW (`chattr +C` via ioctl) before the image is created —
  the biggest win measured (seq write ×6, random write ×1.9, no slowdown over time); older CoW images
  get a note and an "Optimize disk" action (sparse copy into a NOCOW file while the VM is off).
  virtio-blk with num-queues = vCPUs and one iothread; several iothreads (`iothread-vq-mapping`,
  min(vCPUs, 4)) are an advanced opt-in, they only help at queue depth ≥ 8. aio: io_uring → native →
  threads (threads was −30 % at QD1).
- Network: Auto / NAT (slirp) / passt / bridge (tap + vhost-net via qemu-bridge-helper); the backend
  in use is shown on the detail page, traffic in Mbit/s for bridged VMs (passt/NAT have no counters).
- App: low-power mode (no animations/shadows, slower polling, 20 fps VM screen), GPU renderer with
  automatic software fallback.

Stage 5 is done:
- OS catalog: Fedora, Ubuntu LTS, Debian, Mint, Arch, openSUSE Tumbleweed, Alpine (+ Windows 11
  link). Resumable downloads (pause, resume after restart), SHA-256 from the vendor's checksum file,
  "Create VM" opens the wizard prefilled.
- Snapshots: with RAM while running, disk-only while off; revert/delete with confirmation.
- Shared folders: virtio-fs (9p fallback), guest mount instructions.
- USB passthrough and PCI (VFIO) passthrough with the exact host setup steps when access is missing.
- VM screen: Super, Alt+Tab etc. go to the guest while it has keyboard input (GNOME asks once to
  allow it); Ctrl+Alt+G releases.

See `docs/ROADMAP.md` for open items.
