//! VmConfig + Caps → QEMU argv. Pure function, unit-testable.

use super::caps::Caps;
use super::config::{DisplayMode, GpuMode, GuestKind, VmConfig};
use super::settings::Reason;

pub struct Plan {
    pub args: Vec<String>,
    /// Human-readable fallbacks applied (shown in UI).
    pub notes: Vec<Reason>,
    /// VNC unix socket QEMU will listen on (in-app screen), `None` = QEMU shows its own window
    /// (`DisplayMode::Window`, or the in-app fallback when QEMU lacks VNC).
    pub vnc: Option<std::path::PathBuf>,
    /// Network backend the argv uses (vm::net::choose).
    pub net: super::net::Backend,
}

/// Knobs the manager may change between start attempts (fallbacks).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opts<'a> {
    /// io_uring | native | threads
    pub aio: &'a str,
    /// Audio backend (pipewire | pa | alsa | ... | none).
    pub audio: &'a str,
    /// Disk cache mode: none (O_DIRECT) | writeback (for filesystems without O_DIRECT).
    pub cache: &'a str,
    /// Hugepage-backed RAM allowed (when `cfg.hugepages`); false after QEMU failed to map it.
    pub hugepages: bool,
    /// Shared folders over virtio-9p instead of virtio-fs (vm::share; after virtiofs failed).
    pub share_9p: bool,
}

impl<'a> Opts<'a> {
    pub fn from_caps(caps: &'a Caps) -> Self {
        Self { aio: caps.aio, audio: caps.audio, cache: "none", hugepages: true, share_9p: false }
    }
}

pub const VIRTIO_VGA_INSTALL_RU: &str = "Установите пакеты и перезапустите VMForge (Arch: sudo pacman -S qemu-hw-display-virtio-vga qemu-hw-display-virtio-gpu; Fedora: sudo dnf install qemu-device-display-virtio-vga).";
pub const VIRTIO_VGA_INSTALL_EN: &str = "Install the packages and restart VMForge (Arch: sudo pacman -S qemu-hw-display-virtio-vga qemu-hw-display-virtio-gpu; Fedora: sudo dnf install qemu-device-display-virtio-vga).";

/// Escape a value for QEMU's option syntax (`key=value,key=value`): a literal comma is `,,`.
pub fn esc(v: impl std::fmt::Display) -> String {
    v.to_string().replace(',', ",,")
}

/// Format of an existing EFI vars file (qcow2 magic), else `fallback`.
fn vars_format(path: &std::path::Path, fallback: &'static str) -> &'static str {
    use std::io::Read;
    let mut magic = [0u8; 4];
    match std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut magic)) {
        Ok(()) if magic == *b"QFI\xfb" => "qcow2",
        Ok(()) => "raw",
        Err(_) => fallback,
    }
}

pub fn build(cfg: &VmConfig, caps: &Caps, aio: &str) -> Plan {
    build_with(cfg, caps, &Opts { aio, ..Opts::from_caps(caps) })
}

pub fn build_with(cfg: &VmConfig, caps: &Caps, o: &Opts) -> Plan {
    let mut a: Vec<String> = Vec::with_capacity(64);
    let mut notes = Vec::new();
    let mut push = |s: &[&str]| a.extend(s.iter().map(|x| x.to_string()));
    let win = cfg.guest == GuestKind::Windows;
    let has_virtio_win = cfg.virtio_win_iso.is_some();
    // Windows installer has no virtio drivers → without virtio-win ISO fall back to emulated devices.
    let virtio_ok = !win || has_virtio_win;
    if !virtio_ok {
        notes.push(Reason::new("no_virtio_win", "Нет virtio-win ISO: диск SATA и сеть e1000e (медленнее)", "No virtio-win ISO: SATA disk and e1000e network (slower)"));
    }

    push(&["-name", &format!("guest={},debug-threads=on", esc(&cfg.name)), "-nodefaults", "-no-user-config"]);

    let fw = if cfg.uefi { caps.firmware(cfg.secure_boot) } else { None };
    if cfg.uefi && fw.is_none() {
        notes.push(Reason::new("no_ovmf", "OVMF не найден — загрузка через BIOS", "OVMF not found — booting via BIOS"));
    }
    let sb = fw.is_some_and(|f| f.secure_boot);
    if cfg.uefi && cfg.secure_boot && !sb && fw.is_some() {
        notes.push(Reason::new("no_ovmf_sb", "Secure Boot недоступен: не найдена прошивка OVMF secboot", "Secure Boot unavailable: no OVMF secboot firmware found"));
    }
    let smm = fw.is_some_and(|f| f.requires_smm);
    let machine = format!("q35,accel={}{}", caps.accel, if smm { ",smm=on" } else { "" });
    push(&["-machine", &machine]);
    if smm {
        // SMM-enabled OVMF must only be writable from SMM, otherwise it refuses to boot.
        push(&["-global", "driver=cfi.pflash01,property=secure,value=on"]);
    }
    if caps.accel == "tcg" {
        notes.push(Reason::new("tcg", "Аппаратное ускорение недоступно — режим эмуляции (TCG)", "Hardware acceleration unavailable — emulation mode (TCG)"));
    }
    // CPU / topology / memory rules: vm::perf.
    let cpu = caps.perf.cpu_arg(win, caps.accel, caps.cpu_model, &mut notes);
    push(&["-cpu", &cpu]);
    let cpus = cfg.cpus.max(1);
    // Every vCPU is a core: vm::placement pins at most one vCPU per physical core (never an SMT
    // sibling or E-core), and unpinned vCPUs float, so threads=2 would lie. (Stage 3 used
    // threads=2 for even vCPU counts ≥ 4; bench: following it onto HT siblings costs −34 %.)
    let (cores, threads) = caps.perf.topology(cpus, false);
    push(&["-smp", &format!("{cpus},sockets=1,cores={cores},threads={threads}")]);
    // Shared folders (vm::share): virtio-fs needs shared (memfd) RAM, only when the VM has shares.
    let shares = super::share::plan(cfg, caps, o.share_9p);
    notes.extend(shares.notes.iter().cloned());
    let mem = caps.perf.memory_args(cfg.ram_mb, cpus, cfg.hugepages && o.hugepages, shares.shared_ram, &mut notes);
    push(&mem.iter().map(String::as_str).collect::<Vec<_>>());
    if win {
        push(&["-rtc", "base=localtime,driftfix=slew"]);
    }

    // Firmware: code and vars always from the same pair (see Caps::firmware / Manager::ensure_efi_vars).
    if let Some(fw) = fw {
        push(&["-drive", &format!("if=pflash,format={},unit=0,readonly=on,file={}", fw.code_format, esc(fw.code.display()))]);
        let vf = vars_format(&cfg.efi_vars(), fw.vars_format);
        push(&["-drive", &format!("if=pflash,format={vf},unit=1,file={}", esc(cfg.efi_vars().display()))]);
    }

    // Disk (virtio-blk multiqueue + iothreads, or AHCI): vm::perf.
    let aio = if o.cache != "none" && o.aio == "native" { "threads" } else { o.aio };
    let disk = caps.perf.disk_args(&cfg.disk(), cfg.disk_gb, cpus, aio, o.cache, virtio_ok, cfg.disk_multi_iothread);
    push(&disk.iter().map(String::as_str).collect::<Vec<_>>());

    // Install media
    if let Some(iso) = &cfg.iso {
        push(&["-drive", &format!("if=none,id=cd0,media=cdrom,readonly=on,file={}", esc(iso.display()))]);
        push(&["-device", "ide-cd,drive=cd0,bus=ide.1,bootindex=0"]);
    }
    if let Some(vw) = &cfg.virtio_win_iso {
        push(&["-drive", &format!("if=none,id=cd1,media=cdrom,readonly=on,file={}", esc(vw.display()))]);
        push(&["-device", "ide-cd,drive=cd1,bus=ide.2"]);
    }

    // Network: backend chosen by vm::net (stage 4).
    let net_backend = super::net::choose(cfg, caps, &mut Vec::new());
    let net = super::net::args(cfg, caps, virtio_ok, &mut notes);
    push(&net.iter().map(String::as_str).collect::<Vec<_>>());

    if cfg.balloon && virtio_ok && !super::vfio::active(cfg) {
        push(&["-device", if caps.balloon_fpr { "virtio-balloon-pci,id=balloon0,free-page-reporting=on" } else { "virtio-balloon-pci,id=balloon0" }]);
    }
    push(&["-device", "virtio-rng-pci"]);
    push(&["-device", "qemu-xhci,id=xhci", "-device", "usb-tablet,bus=xhci.0"]);
    // Stage 5: host USB passthrough on the same controller (vm::usb; missing devices → notes).
    let usb = super::usb::start_args(cfg, &mut notes);
    push(&usb.iter().map(String::as_str).collect::<Vec<_>>());
    // Stage 5: VFIO PCI passthrough (vm::vfio; host checks run in the manager before start).
    let vfio = super::vfio::args(cfg, &mut notes);
    push(&vfio.iter().map(String::as_str).collect::<Vec<_>>());
    // Keep the HDA device even without a host backend so guest hardware does not change between runs.
    push(&["-audiodev", &format!("{},id=snd0", o.audio), "-device", "intel-hda", "-device", "hda-duplex,audiodev=snd0"]);
    if o.audio == "none" && caps.audio != "none" {
        notes.push(Reason::new("no_audio", format!("Аудио {} недоступно — звук отключён", caps.audio), format!("Audio {} unavailable — sound is off", caps.audio)));
    }

    // Graphics. In-app screen: QEMU's VNC server on a unix socket, no QEMU window.
    let in_app = cfg.display == DisplayMode::InApp && caps.vnc;
    if cfg.display == DisplayMode::InApp && !caps.vnc {
        notes.push(Reason::new("no_vnc", "QEMU собран без VNC — экран ВМ откроется в отдельном окне", "QEMU has no VNC — the VM screen opens in a separate window"));
    }
    // virgl needs a GL display; VNC would need egl-headless + dmabuf (not supported yet).
    let gl = cfg.gpu == GpuMode::Virtio3d && caps.virgl && !win && !in_app && matches!(caps.display, "gtk" | "sdl");
    if cfg.gpu == GpuMode::Virtio3d && !gl {
        notes.push(if win {
            Reason::new("virgl_windows", "3D для Windows-гостей ограничено — экран без 3D", "3D is limited for Windows guests — the screen has no 3D")
        } else if in_app {
            Reason::new("virgl_inapp", "3D-ускорение пока работает только в отдельном окне QEMU — экран без 3D", "3D acceleration only works in a separate QEMU window for now — the screen has no 3D")
        } else {
            Reason::new("no_virgl", "virgl недоступен — экран без 3D", "virgl unavailable — the screen has no 3D")
        });
    }
    // GPU passthrough (vm::vfio adds the vfio-pci devices above). The emulated screen stays as a
    // secondary display (in-app view of boot/console) unless a passed-through GPU is the
    // primary VGA (x-vga), which conflicts with any emulated VGA.
    let primary_gpu = cfg.pci_passthrough.iter().any(|p| p.x_vga && p.is_vga());
    if cfg.gpu == GpuMode::Passthrough && !cfg.pci_passthrough.iter().any(|p| p.is_gpu()) {
        notes.push(Reason::new(
            "vfio_no_gpu",
            "Режим проброса GPU, но в списке проброса PCI нет видеокарты — используется эмулируемый экран",
            "GPU passthrough mode, but no GPU is in the PCI passthrough list — using the emulated screen",
        ));
    }
    let vram = cfg.vram_mb.clamp(16, 512);
    if primary_gpu {
        // vfio::args already added the vfio_x_vga note
    } else if (win && !has_virtio_win) || (!gl && !caps.virtio_vga) {
        // std VGA is part of every QEMU build. (virtio-vga-gl is no substitute: it needs a GL display.)
        if virtio_ok {
            notes.push(Reason::new(
                "no_virtio_vga",
                format!("В QEMU нет virtio-vga — используется стандартный VGA (медленнее). {VIRTIO_VGA_INSTALL_RU}"),
                format!("QEMU has no virtio-vga — using standard VGA (slower). {VIRTIO_VGA_INSTALL_EN}"),
            ));
        }
        push(&["-device", &format!("VGA,vgamem_mb={}", vram.min(256))]);
    } else {
        // virtio-gpu has no fixed VRAM; max_hostmem caps host memory for guest framebuffers/resources.
        let dev = if gl { "virtio-vga-gl" } else { "virtio-vga" };
        push(&["-device", &format!("{dev},max_hostmem={}M", vram.max(64))]);
    }
    let vnc = in_app.then(|| cfg.vnc_socket());
    if let Some(sock) = &vnc {
        // Input: usb-tablet (above) gives absolute pointer coordinates; the q35 board's
        // built-in i8042 provides the PS/2 keyboard (and a relative mouse before USB is up).
        push(&["-display", "none", "-vnc", &format!("unix:{}", esc(sock.display()))]);
    } else {
        let display = match caps.display {
            "gtk" => format!("gtk,gl={},zoom-to-fit=on", if gl { "on" } else { "off" }),
            "sdl" => format!("sdl,gl={}", if gl { "on" } else { "off" }),
            d => d.to_string(),
        };
        if caps.display == "none" {
            notes.push(Reason::new(
                "no_window_display",
                "В QEMU нет оконного дисплея — окно ВМ не появится. Выберите экран внутри VMForge или установите qemu-ui-gtk.",
                "QEMU has no window display — no VM window will appear. Use the in-app screen or install qemu-ui-gtk.",
            ));
        }
        push(&["-display", &display]);
    }

    // Shared folders (virtiofsd daemons started by manager, vm::share::Live)
    let sh = super::share::args(&shares, &cfg.run_dir());
    push(&sh.iter().map(String::as_str).collect::<Vec<_>>());

    // TPM (socket started by manager)
    if cfg.tpm {
        push(&["-chardev", &format!("socket,id=chrtpm,path={}", esc(cfg.tpm_socket().display()))]);
        push(&["-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-tis,tpmdev=tpm0"]);
    }

    // Stage 5: a RAM snapshot reverted while the VM was off is loaded via QMP before the guest
    // runs (vm::snapshot::resume_pending, called by the manager); start paused until then.
    if super::snapshot::pending_loadvm(cfg).is_some() {
        push(&["-S"]);
    }
    push(&["-qmp", &format!("unix:{},server=on,wait=off", esc(cfg.qmp_socket().display()))]);
    Plan { args: a, notes, vnc, net: net_backend }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::caps::Firmware;
    use std::path::PathBuf;

    fn fw(sb: bool) -> Firmware {
        Firmware {
            code: if sb { "/csb.qcow2".into() } else { "/c.fd".into() },
            code_format: if sb { "qcow2" } else { "raw" },
            vars: if sb { "/vsb.qcow2".into() } else { "/v.fd".into() },
            vars_format: if sb { "qcow2" } else { "raw" },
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
            virgl: true,
            virtio_vga: true,
            audio: "pipewire",
            balloon_fpr: true,
            net: Default::default(),
            perf: Default::default(),
        }
    }

    #[test]
    fn linux_uses_virtio_and_gl() {
        let mut c = VmConfig::new("t");
        c.iso = Some(PathBuf::from("/x.iso"));
        c.display = DisplayMode::Window;
        let plan = build(&c, &caps(), "io_uring");
        assert!(plan.vnc.is_none());
        let p = plan.args.join(" ");
        assert!(p.contains("-display gtk,gl=on") && !p.contains("-vnc"));
        assert!(p.contains("virtio-blk-pci,drive=d0,iothread=io0"));
        assert!(p.contains("aio=io_uring"));
        assert!(p.contains("virtio-vga-gl,max_hostmem=128M"));
        assert!(p.contains("accel=kvm"));
        assert!(!p.contains("smm=on"));
        assert!(p.contains("format=raw,unit=0,readonly=on,file=/c.fd"));
        assert!(p.contains("free-page-reporting=on"));
        assert!(p.contains("pipewire,id=snd0"));
        // Defaults stay on anonymous RAM (THP) and never use passt vhost-user (it needs memfd RAM,
        // which gets no THP here: bench memlat +33 %).
        assert!(!p.contains("memory-backend") && !p.contains("vhost-user"), "{p}");
        assert!(p.contains("-smp 2,sockets=1,cores=2,threads=1"));
        assert!(!p.contains("iothread-vq-mapping") && !p.contains("id=io1"));
    }

    #[test]
    fn win11_secure_boot_tpm_no_virtio_win_falls_back() {
        let mut c = VmConfig::new("w");
        c.guest = GuestKind::Windows;
        c.secure_boot = true;
        c.tpm = true;
        c.cpus = 4;
        let p = build(&c, &caps(), "threads");
        let s = p.args.join(" ");
        assert!(s.contains("smm=on"));
        assert!(s.contains("property=secure,value=on"));
        assert!(s.contains("format=qcow2,unit=0,readonly=on,file=/csb.qcow2"));
        // vars file does not exist yet → format taken from the SB pair
        assert!(s.contains("if=pflash,format=qcow2,unit=1"));
        assert!(s.contains("tpm-tis"));
        assert!(s.contains("ide-hd"));
        assert!(s.contains("e1000e"));
        assert!(s.contains("-smp 4,sockets=1,cores=4,threads=1"));
        assert!(s.contains("-cpu host,hv-relaxed,") && s.contains("hv-stimer"));
        assert!(!s.contains("iothread"), "AHCI disk has no iothread");
        assert!(s.contains("VGA,vgamem_mb=128"));
        assert!(!p.notes.is_empty());
    }

    #[test]
    fn secure_boot_without_sb_firmware_uses_plain_pair() {
        let mut caps = caps();
        caps.ovmf_sb = None;
        let mut c = VmConfig::new("sb");
        c.secure_boot = true;
        let p = build(&c, &caps, "threads");
        let s = p.args.join(" ");
        assert!(s.contains("file=/c.fd") && !s.contains("smm=on") && !s.contains("csb"));
        assert!(p.notes.iter().any(|n| n.ru.contains("Secure Boot")));
        // no firmware at all → no pflash at all
        caps.ovmf = None;
        let s = build(&c, &caps, "threads").args.join(" ");
        assert!(!s.contains("pflash"));
    }

    #[test]
    fn commas_are_escaped_and_fallback_opts_apply() {
        let mut c = VmConfig::new("Name, with comma");
        c.name = "Name, with comma".into();
        c.iso = Some(PathBuf::from("/isos/a,b.iso"));
        let mut caps = caps();
        caps.accel = "tcg";
        caps.cpu_model = "max";
        caps.balloon_fpr = false;
        let o = Opts { aio: "native", audio: "none", cache: "writeback", hugepages: true, share_9p: false };
        let p = build_with(&c, &caps, &o);
        let s = p.args.join(" ");
        assert!(s.contains("guest=Name,, with comma"));
        assert!(s.contains("file=/isos/a,,b.iso"));
        assert!(s.contains("cache=writeback,aio=threads"));
        assert!(s.contains("none,id=snd0"));
        assert!(s.contains("virtio-balloon-pci,id=balloon0 "));
        assert!(!s.contains("hv-") && s.contains("-cpu max "));
    }

    #[test]
    fn in_app_display_uses_vnc_socket_without_gl() {
        let c = VmConfig::new("app");
        assert_eq!(c.display, DisplayMode::InApp);
        let p = build(&c, &caps(), "io_uring");
        let s = p.args.join(" ");
        let sock = c.vnc_socket();
        assert_eq!(p.vnc.as_deref(), Some(sock.as_path()));
        assert!(s.contains(&format!("-display none -vnc unix:{}", sock.display())), "{s}");
        assert!(!s.contains("gtk") && !s.contains("-gl"));
        assert!(s.contains("-device virtio-vga,max_hostmem=128M"));
        assert!(s.contains("usb-tablet"));
        assert!(p.notes.iter().any(|n| n.ru.contains("3D")), "user asked for Virtio3d → note");
        // vnc_socket lives in run_dir, which the manager creates before starting QEMU
        assert_eq!(sock.parent(), Some(c.run_dir().as_path()));

        let mut c2 = c.clone();
        c2.gpu = GpuMode::None;
        let p = build(&c2, &caps(), "io_uring");
        assert!(p.notes.is_empty(), "{:?}", p.notes);
    }

    #[test]
    fn in_app_without_vnc_falls_back_to_window() {
        let c = VmConfig::new("novnc");
        let mut caps = caps();
        caps.vnc = false;
        let p = build(&c, &caps, "io_uring");
        let s = p.args.join(" ");
        assert!(p.vnc.is_none());
        assert!(!s.contains("-vnc"));
        assert!(s.contains("-display gtk,gl=on"));
        assert!(p.notes.iter().any(|n| n.ru.contains("VNC")));
    }

    #[test]
    fn missing_virtio_vga_falls_back_to_std_vga() {
        let c = VmConfig { gpu: GpuMode::Virtio3d, display: DisplayMode::InApp, vram_mb: 512, ..Default::default() };
        let caps = Caps { virtio_vga: false, virgl: false, ..caps() };
        let p = build(&c, &caps, "threads");
        let s = p.args.join(" ");
        assert!(s.contains("-device VGA,vgamem_mb=256") && !s.contains("virtio-vga") && !s.contains("max_hostmem"), "{s}");
        assert!(p.notes.iter().any(|n| n.code == "no_virtio_vga" && n.ru.contains("qemu-hw-display-virtio-vga")));
        // 3D in a QEMU window only needs the -gl device
        let c = VmConfig { display: DisplayMode::Window, ..c };
        let p = build(&c, &Caps { virtio_vga: false, ..self::caps() }, "threads");
        assert!(p.args.join(" ").contains("virtio-vga-gl,") && !p.notes.iter().any(|n| n.code == "no_virtio_vga"));
    }

    #[test]
    fn windows_in_app_keeps_vga_and_vnc() {
        let mut c = VmConfig::new("w");
        c.guest = GuestKind::Windows;
        let p = build(&c, &caps(), "threads");
        let s = p.args.join(" ");
        assert!(s.contains("VGA,vgamem_mb=128") && s.contains("-vnc unix:") && s.contains("-display none"));
    }

    #[test]
    fn passthrough_shares_and_ids_do_not_collide() {
        use crate::vm::share::{seed_caps, Share, ShareCaps};
        use crate::vm::vfio::PciPassthrough;
        let root = std::env::temp_dir().join(format!("vmf-builder-pt-{}", std::process::id()));
        let dir = root.join("shared");
        std::fs::create_dir_all(&dir).unwrap();
        let mut caps = caps();
        caps.qemu = root.join("fake-qemu"); // seeded share caps: no probe runs
        caps.perf.memfd = true;
        seed_caps(
            &caps.qemu,
            ShareCaps { virtiofsd: Some("/usr/libexec/virtiofsd".into()), vhost_user_fs: true, virtio_9p: true, ..Default::default() },
        );
        let mut c = VmConfig::new("pt");
        c.gpu = GpuMode::Passthrough;
        c.shares = (0..3).map(|i| Share { host: dir.clone(), tag: format!("t{i}"), readonly: false }).collect();
        let gpu = |addr: &str, class, x_vga| PciPassthrough { addr: addr.into(), vendor: 0x10de, device: 0x1, class, x_vga, rom_file: None };
        c.pci_passthrough = vec![gpu("0000:01:00.0", 0x030000, false), gpu("0000:01:00.1", 0x040300, false), gpu("0000:03:00.0", 0x020000, false)];
        let p = build(&c, &caps, "io_uring");
        let s = p.args.join(" ");
        let field = |key: &str| -> Vec<String> {
            p.args.iter().flat_map(|a| a.split(',')).filter_map(|kv| kv.strip_prefix(key)).map(str::to_string).collect()
        };
        let (ids, chassis) = (field("id="), field("chassis="));
        let uniq = |v: &[String]| v.iter().collect::<std::collections::HashSet<_>>().len() == v.len();
        assert!(uniq(&ids), "{ids:?}");
        assert!(chassis.len() >= 7 && uniq(&chassis), "{chassis:?}"); // 5 share ports + 2 VFIO slots
        assert!(s.contains("vhost-user-fs-pci") && s.contains("vfio-pci,host=0000:03:00.0"), "{s}");
        // balloon left out with passthrough; secondary virtio-vga kept without x-vga; no stage-5 placeholder
        assert!(!s.contains("virtio-balloon") && s.contains("-device virtio-vga,"), "{s}");
        assert!(!p.notes.iter().any(|n| n.code == "stage5" || n.code == "vfio_no_gpu"), "{:?}", p.notes);
        // x-vga primary GPU: no emulated VGA at all
        c.pci_passthrough[0].x_vga = true;
        let s = build(&c, &caps, "io_uring").args.join(" ");
        assert!(s.contains("x-vga=on") && !s.contains("virtio-vga") && !s.contains("-device VGA"), "{s}");
        // passthrough mode without a GPU in the list → note, emulated screen
        c.pci_passthrough.retain(|p| !p.is_gpu());
        let p = build(&c, &caps, "io_uring");
        assert!(p.notes.iter().any(|n| n.code == "vfio_no_gpu") && p.args.join(" ").contains("virtio-vga"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn perf_rules_on_hybrid_host() {
        use crate::vm::perf::{PerfCaps, Thp};
        let mut caps = caps();
        caps.perf = PerfCaps {
            host_cpus: 12,
            smt_groups: vec![vec![0, 1], vec![2, 3], vec![4, 5], vec![6, 7]],
            thp: Thp::Madvise,
            hv: Some(["hv-relaxed", "hv-vapic", "hv-spinlocks", "hv-time", "hv-vpindex", "hv-synic", "hv-stimer", "hv-ipi"].map(String::from).to_vec()),
            blk_num_queues: true,
            blk_vq_mapping: true,
            memfd: true,
            ..Default::default()
        };
        let mut c = VmConfig::new("perf");
        c.cpus = 6;
        c.ram_mb = 4096;
        c.disk_gb = 300;
        c.hugepages = true; // sysfs: None → no pools → THP + note
        let p = build(&c, &caps, "io_uring");
        let s = p.args.join(" ");
        assert!(s.contains("-cpu host -smp 6,sockets=1,cores=6,threads=1 -m 4096M "), "{s}");
        assert!(!s.contains("memory-backend"));
        assert!(p.notes.iter().any(|n| n.code == "no_hugepages"));
        // default: one iothread, num-queues = vCPUs, anonymous RAM
        assert!(s.contains("-object iothread,id=io0 -drive if=none,id=d0,") && !s.contains("io1"), "{s}");
        assert!(s.contains(",l2-cache-size=39321600 "));
        assert!(s.contains("virtio-blk-pci,drive=d0,iothread=io0,num-queues=6,bootindex=1"), "{s}");
        // opt-in: min(vCPUs, 4) iothreads with iothread-vq-mapping
        c.disk_multi_iothread = true;
        let s = build(&c, &caps, "io_uring").args.join(" ");
        assert!(s.contains("-object iothread,id=io0 -object iothread,id=io1 -object iothread,id=io2 -object iothread,id=io3 -drive if=none,id=d0,"));
        assert!(s.contains(r#"-device {"bootindex":1,"drive":"d0","driver":"virtio-blk-pci","iothread-vq-mapping":[{"iothread":"io0"},{"iothread":"io1"},{"iothread":"io2"},{"iothread":"io3"}],"num-queues":6}"#), "{s}");
        // Windows with virtio-win: probed Hyper-V set, partial support noted
        c.guest = GuestKind::Windows;
        c.virtio_win_iso = Some(PathBuf::from("/virtio-win.iso"));
        let o = Opts { hugepages: false, ..Opts::from_caps(&caps) };
        let p = build_with(&c, &caps, &o);
        let s = p.args.join(" ");
        assert!(s.contains("-cpu host,hv-relaxed,hv-vapic,hv-spinlocks=0x1fff,hv-time,hv-vpindex,hv-synic,hv-stimer,hv-ipi "), "{s}");
        assert!(p.notes.iter().any(|n| n.code == "hv_partial"));
        assert!(!p.notes.iter().any(|n| n.code == "no_hugepages"), "hugepages disabled by Opts → no note");
        assert!(s.contains("iothread-vq-mapping"));
    }
}
