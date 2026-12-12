//! Stage 5: VFIO PCI passthrough — detection, eligibility, QEMU argv.
//!
//! Safety rule: VMForge only *consumes* devices the administrator has already bound to
//! `vfio-pci`. Nothing here writes to sysfs, (un)binds drivers, loads modules or changes host
//! configuration; everything is read-only, and every missing piece of host setup is returned as a
//! bilingual [`Reason`] with the exact steps the admin has to do.
//!
//! All host paths go through [`Sysfs`], whose root can point at a fake tree in tests.

use super::builder::esc;
use super::config::VmConfig;
use super::manager::RunState;
use super::settings::Reason;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

pub const VFIO_DRIVER: &str = "vfio-pci";
const MIB: u64 = 1024 * 1024;
/// Locked memory QEMU needs on top of guest RAM (option ROMs, MMIO BARs mapped for DMA,
/// IOMMU page tables). libvirt uses the same +1 GiB headroom.
pub const MEMLOCK_OVERHEAD_MB: u64 = 1024;

/// One PCI device assigned to a VM (stored in `VmConfig::pci_passthrough`).
/// The ids are remembered so a device that moved to another address (BIOS update, new card in
/// another slot) is detected instead of silently passing whatever sits at the old address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PciPassthrough {
    /// Full address `dddd:bb:dd.f`, e.g. `0000:01:00.0`.
    pub addr: String,
    pub vendor: u16,
    pub device: u16,
    /// 24-bit PCI class code when the device was added (0x030000 = VGA GPU).
    pub class: u32,
    /// Make this GPU the guest's primary VGA (`x-vga=on`). Only for VGA-class GPUs; the
    /// emulated VGA (virtio-vga / VGA) must then be left out.
    pub x_vga: bool,
    /// Optional option ROM (vBIOS) image (`romfile=`), needed by some laptop/primary GPUs.
    pub rom_file: Option<PathBuf>,
}

impl PciPassthrough {
    /// Config entry for a detected device (ids/class copied, options off).
    pub fn from_dev(d: &PciDev) -> Self {
        Self { addr: d.addr.clone(), vendor: d.vendor, device: d.device, class: d.class, ..Default::default() }
    }
    pub fn is_gpu(&self) -> bool {
        self.class >> 16 == 0x03
    }
    pub fn is_vga(&self) -> bool {
        self.class >> 8 == 0x0300
    }
}

/// Parsed PCI address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PciAddr {
    pub domain: u16,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
}

impl PciAddr {
    /// Strict parser: `dddd:bb:dd.f` (domain optional, hex). Anything else (commas, spaces,
    /// paths) is rejected, so a hand-edited vm.toml can never inject QEMU options.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let (rest, func) = s.rsplit_once('.')?;
        let parts: Vec<&str> = rest.split(':').collect();
        let (dom, bus, dev) = match parts.as_slice() {
            [d, b, v] => (*d, *b, *v),
            [b, v] => ("0000", *b, *v),
            _ => return None,
        };
        fn hex(x: &str, max_len: usize) -> Option<&str> {
            (!x.is_empty() && x.len() <= max_len && x.chars().all(|c| c.is_ascii_hexdigit())).then_some(x)
        }
        let domain = u16::from_str_radix(hex(dom, 4)?, 16).ok()?;
        let bus = u8::from_str_radix(hex(bus, 2)?, 16).ok()?;
        let dev = u8::from_str_radix(hex(dev, 2)?, 16).ok()?;
        let func = u8::from_str_radix(hex(func, 1)?, 16).ok()?;
        (dev < 32 && func < 8).then_some(Self { domain, bus, dev, func })
    }
    /// The slot (all functions of one physical device share it).
    pub fn slot(&self) -> (u16, u8, u8) {
        (self.domain, self.bus, self.dev)
    }
}

impl std::fmt::Display for PciAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04x}:{:02x}:{:02x}.{:x}", self.domain, self.bus, self.dev, self.func)
    }
}

/// Canonical form of an address string (`1:0.0` → `0000:01:00.0`), `None` if invalid.
pub fn canon_addr(s: &str) -> Option<String> {
    PciAddr::parse(s).map(|a| a.to_string())
}

// ---------------------------------------------------------------------------------------------
// Host filesystem access

/// Host filesystem root (`/` in production, a temp dir with a fake tree in tests).
#[derive(Debug, Clone)]
pub struct Sysfs {
    root: PathBuf,
}

impl Sysfs {
    pub fn host() -> Self {
        Self { root: PathBuf::from("/") }
    }
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
    /// `rel` is an absolute host path ("/sys/...") or relative to the root.
    pub fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel.trim_start_matches('/'))
    }
    fn read(&self, rel: &str) -> Option<String> {
        std::fs::read_to_string(self.p(rel)).ok()
    }
    fn read_trim(&self, rel: &str) -> Option<String> {
        self.read(rel).map(|s| s.trim().to_string())
    }
    fn list(&self, rel: &str) -> Vec<String> {
        list_dir(&self.p(rel))
    }
}

fn list_dir(p: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(p).map(|rd| rd.flatten().filter_map(|e| e.file_name().into_string().ok()).collect()).unwrap_or_default();
    v.sort();
    v
}

fn read_trim(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

fn hex_u32(s: &str) -> Option<u32> {
    u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok()
}

/// Access to a `/dev/vfio` node for the current user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeAccess {
    Missing,
    /// Exists, but the user cannot open it read-write.
    Denied,
    Ok,
}

fn node_access(p: &Path) -> NodeAccess {
    if std::fs::symlink_metadata(p).is_err() {
        return NodeAccess::Missing;
    }
    if sys::can_rw(p) {
        NodeAccess::Ok
    } else {
        NodeAccess::Denied
    }
}

/// RLIMIT_MEMLOCK of this process in bytes (`None` = unlimited). QEMU inherits it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Memlock {
    pub soft: Option<u64>,
    pub hard: Option<u64>,
}

impl Memlock {
    pub const UNLIMITED: Self = Self { soft: None, hard: None };
    pub fn current() -> Option<Self> {
        sys::memlock()
    }
    /// What QEMU can get: VMForge may raise its own soft limit up to the hard one
    /// ([`raise_memlock_soft`]) before spawning QEMU, so the hard limit is what counts.
    pub fn covers(&self, bytes: u64) -> bool {
        self.hard.is_none_or(|h| h >= bytes)
    }
}

/// Locked memory a VM with VFIO devices needs (guest RAM is pinned whole, plus headroom).
pub fn memlock_needed(ram_mb: u32) -> u64 {
    (ram_mb as u64 + MEMLOCK_OVERHEAD_MB) * MIB
}

/// Raise this process's soft RLIMIT_MEMLOCK to its hard limit (process-local, no privileges,
/// inherited by QEMU). Call before spawning a VM with VFIO devices. Returns the new soft limit.
pub fn raise_memlock_soft() -> std::io::Result<Memlock> {
    sys::raise_memlock()
}

// ---------------------------------------------------------------------------------------------
// Detection

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuVendor {
    Intel,
    Amd,
    Other,
}

/// IOMMU state of the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iommu {
    /// Number of `/sys/kernel/iommu_groups/*` — non-zero means the kernel IOMMU is on.
    pub groups: usize,
    /// `/sys/class/iommu` entries (dmar0, ivhd0, ...).
    pub units: Vec<String>,
    /// ACPI table announcing an IOMMU (`DMAR` Intel VT-d, `IVRS` AMD-Vi): the firmware has it on.
    pub firmware_table: Option<&'static str>,
    /// IOMMU / VFIO related kernel parameters found on the command line.
    pub cmdline: Vec<String>,
    pub cpu: CpuVendor,
}

impl Iommu {
    pub fn enabled(&self) -> bool {
        self.groups > 0
    }
    /// A parameter on the kernel command line that turns the IOMMU off.
    pub fn off_param(&self) -> Option<&str> {
        self.cmdline.iter().map(String::as_str).find(|p| matches!(*p, "intel_iommu=off" | "amd_iommu=off" | "iommu=off"))
    }
    pub fn passthrough_mode(&self) -> bool {
        self.cmdline.iter().any(|p| p == "iommu=pt" || p == "iommu.passthrough=1")
    }
    /// Why passthrough is impossible at the IOMMU level, with the steps to fix it.
    pub fn reason(&self) -> Option<Reason> {
        if self.enabled() {
            return None;
        }
        let (bios_ru, bios_en, param) = match self.cpu {
            CpuVendor::Amd => ("AMD-Vi / IOMMU (SVM и IOMMU)", "AMD-Vi / IOMMU (SVM and IOMMU)", "amd_iommu=on iommu=pt"),
            _ => ("VT-d (Intel Virtualization Technology for Directed I/O)", "VT-d (Intel Virtualization Technology for Directed I/O)", "intel_iommu=on iommu=pt"),
        };
        let grubby = format!("sudo grubby --update-kernel=ALL --args=\"{param}\"");
        let mut ru = String::from("IOMMU выключен — проброс PCI-устройств невозможен. ");
        let mut en = String::from("IOMMU is off — PCI passthrough is impossible. ");
        let mut n = 1;
        if self.firmware_table.is_none() {
            ru += &format!("{n}) Включите в BIOS/UEFI {bios_ru}. ");
            en += &format!("{n}) Enable {bios_en} in the BIOS/UEFI setup. ");
            n += 1;
        } else {
            ru += &format!("Прошивка поддерживает IOMMU (ACPI {}), но ядро его не включило. ", self.firmware_table.unwrap_or(""));
            en += &format!("The firmware supports it (ACPI {}), but the kernel did not enable it. ", self.firmware_table.unwrap_or(""));
        }
        if let Some(off) = self.off_param() {
            ru += &format!("{n}) Уберите параметр ядра {off} (sudo grubby --update-kernel=ALL --remove-args=\"{off}\"). ");
            en += &format!("{n}) Remove the kernel parameter {off} (sudo grubby --update-kernel=ALL --remove-args=\"{off}\"). ");
            n += 1;
        }
        ru += &format!("{n}) Добавьте параметры ядра {param} (Fedora: {grubby}; другие дистрибутивы: GRUB_CMDLINE_LINUX в /etc/default/grub и обновить grub). {}) Перезагрузите компьютер.", n + 1);
        en += &format!("{n}) Add the kernel parameters {param} (Fedora: {grubby}; other distros: GRUB_CMDLINE_LINUX in /etc/default/grub, then regenerate grub). {}) Reboot.", n + 1);
        Some(Reason::new("vfio_iommu_off", ru, en))
    }
}

/// Coarse device kind for the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevKind {
    Gpu,
    Audio,
    Network,
    Storage,
    Usb,
    Bridge,
    Other,
}

impl DevKind {
    pub fn from_class(class: u32) -> Self {
        match class >> 16 {
            0x03 => Self::Gpu,
            0x04 => Self::Audio,
            0x02 => Self::Network,
            0x01 => Self::Storage,
            0x06 => Self::Bridge,
            0x0c if class >> 8 == 0x0c03 => Self::Usb,
            _ => Self::Other,
        }
    }
    pub fn label(&self, en: bool) -> &'static str {
        match (self, en) {
            (Self::Gpu, false) => "Видеокарта",
            (Self::Gpu, true) => "GPU",
            (Self::Audio, false) => "Аудио",
            (Self::Audio, true) => "Audio",
            (Self::Network, false) => "Сеть",
            (Self::Network, true) => "Network",
            (Self::Storage, false) => "Накопитель",
            (Self::Storage, true) => "Storage",
            (Self::Usb, false) => "USB-контроллер",
            (Self::Usb, true) => "USB controller",
            (Self::Bridge, false) => "Мост PCI",
            (Self::Bridge, true) => "PCI bridge",
            (Self::Other, false) => "Устройство",
            (Self::Other, true) => "Device",
        }
    }
}

/// Something on the host that depends on the device right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostUse {
    /// The firmware's boot VGA device (`boot_vga` = 1): the host console/desktop usually runs on it.
    PrimaryGpu,
    /// A display is connected to this GPU (DRM connector status "connected").
    Display(String),
    /// A filesystem on one of its block devices is mounted.
    Mounted { dev: String, at: String },
    /// A block device is held by another device (LVM, LUKS, md RAID).
    Held { dev: String, by: String },
    Swap(String),
    /// A network interface on it is up.
    NetUp(String),
}

impl HostUse {
    pub fn reason(&self, label: &str) -> Reason {
        match self {
            Self::PrimaryGpu => Reason::new(
                "vfio_host_primary_gpu",
                format!("{label} — основная (загрузочная) видеокарта хоста: после привязки к vfio-pci хост может остаться без изображения."),
                format!("{label} is the host's primary (boot) GPU: binding it to vfio-pci can leave the host without a display."),
            ),
            Self::Display(c) => Reason::new(
                "vfio_host_display",
                format!("К {label} подключён дисплей хоста ({c})."),
                format!("A host display is connected to {label} ({c})."),
            ),
            Self::Mounted { dev, at } => Reason::new(
                "vfio_host_mounted",
                format!("{label}: на /dev/{dev} смонтирована файловая система хоста ({at}). Не пробрасывайте этот накопитель."),
                format!("{label}: /dev/{dev} holds a mounted host filesystem ({at}). Do not pass this drive through."),
            ),
            Self::Held { dev, by } => Reason::new(
                "vfio_host_held",
                format!("{label}: /dev/{dev} используется хостом ({by}: LVM/LUKS/RAID)."),
                format!("{label}: /dev/{dev} is in use by the host ({by}: LVM/LUKS/RAID)."),
            ),
            Self::Swap(dev) => Reason::new("vfio_host_swap", format!("{label}: /dev/{dev} — раздел подкачки хоста."), format!("{label}: /dev/{dev} is a host swap device.")),
            Self::NetUp(i) => Reason::new(
                "vfio_host_net",
                format!("{label}: сетевой интерфейс хоста {i} активен — хост потеряет это подключение."),
                format!("{label}: host network interface {i} is up — the host will lose this connection."),
            ),
        }
    }
}

/// One PCI device of the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PciDev {
    pub addr: String,
    pub vendor: u16,
    pub device: u16,
    pub subsys_vendor: u16,
    pub subsys_device: u16,
    pub class: u32,
    pub kind: DevKind,
    pub vendor_name: Option<String>,
    pub device_name: Option<String>,
    /// Bound driver (`None` = no driver).
    pub driver: Option<String>,
    pub group: Option<u32>,
    pub boot_vga: bool,
    /// Host dependencies (only filled while bound to a host driver).
    pub uses: Vec<HostUse>,
}

impl PciDev {
    /// PCI-to-PCI bridge (class 0x0604): may stay on `pcieport` inside a VFIO group.
    pub fn is_pci_bridge(&self) -> bool {
        self.class >> 8 == 0x0604
    }
    /// Any bridge (host bridge, ISA bridge, ...): never assignable.
    pub fn is_bridge(&self) -> bool {
        self.kind == DevKind::Bridge
    }
    /// Bound to vfio-pci (or a vendor vfio-pci variant driver like `mlx5_vfio_pci`).
    pub fn vfio_bound(&self) -> bool {
        self.driver.as_deref().is_some_and(is_vfio_driver)
    }
    /// "NVIDIA Corporation GA107M [...] (0000:01:00.0)" or ids when pci.ids is missing.
    pub fn label(&self) -> String {
        let name = match (&self.vendor_name, &self.device_name) {
            (Some(v), Some(d)) => format!("{v} {d}"),
            (Some(v), None) => format!("{v} [{:04x}:{:04x}]", self.vendor, self.device),
            _ => format!("[{:04x}:{:04x}]", self.vendor, self.device),
        };
        format!("{name} ({})", self.addr)
    }
    pub fn ids(&self) -> String {
        format!("{:04x}:{:04x}", self.vendor, self.device)
    }
}

fn is_vfio_driver(d: &str) -> bool {
    d == VFIO_DRIVER || d.ends_with("-vfio-pci") || d.ends_with("_vfio_pci")
}

/// Drivers that do not use the device for DMA and are allowed inside a VFIO group
/// besides vfio-pci itself (kernel: `driver_managed_dma`).
fn group_ok_driver(d: &DevView) -> bool {
    match d.driver.as_deref() {
        None => true,
        Some(drv) => is_vfio_driver(drv) || drv == "pci-stub" || (d.pci_bridge && drv == "pcieport"),
    }
}

struct DevView<'a> {
    driver: Option<&'a str>,
    pci_bridge: bool,
}

/// Everything VFIO-related detected on the host (read-only snapshot).
#[derive(Debug, Clone)]
pub struct VfioHost {
    pub iommu: Iommu,
    /// Sorted by address.
    pub devices: Vec<PciDev>,
    /// IOMMU group → member addresses.
    pub groups: BTreeMap<u32, Vec<String>>,
    /// `/dev/vfio/vfio` (the container node, created by the vfio module).
    pub container: NodeAccess,
    /// vfio-pci driver registered (`/sys/bus/pci/drivers/vfio-pci`).
    pub vfio_pci_loaded: bool,
    /// `None` when it could not be read (non-Linux).
    pub memlock: Option<Memlock>,
    fs: Sysfs,
}

impl VfioHost {
    /// Probe the real host (read-only; a few ms — cache it, re-probe when the dialog opens).
    pub fn probe() -> Self {
        Self::probe_at(&Sysfs::host(), Memlock::current())
    }

    pub fn probe_at(fs: &Sysfs, memlock: Option<Memlock>) -> Self {
        let mut groups: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        for g in fs.list("/sys/kernel/iommu_groups") {
            if let Ok(id) = g.parse::<u32>() {
                groups.insert(id, fs.list(&format!("/sys/kernel/iommu_groups/{g}/devices")));
            }
        }
        let group_of: HashMap<&str, u32> = groups.iter().flat_map(|(g, m)| m.iter().map(move |a| (a.as_str(), *g))).collect();

        let cmdline = fs.read("/proc/cmdline").unwrap_or_default();
        let cmdline: Vec<String> = cmdline
            .split_whitespace()
            .filter(|t| ["intel_iommu=", "amd_iommu=", "iommu=", "iommu.", "vfio-pci.", "vfio_pci.", "rd.driver.pre="].iter().any(|p| t.starts_with(p)))
            .map(String::from)
            .collect();
        let cpuinfo = fs.read("/proc/cpuinfo").unwrap_or_default();
        let cpu = if cpuinfo.contains("GenuineIntel") {
            CpuVendor::Intel
        } else if cpuinfo.contains("AuthenticAMD") {
            CpuVendor::Amd
        } else {
            CpuVendor::Other
        };
        let firmware_table = ["DMAR", "IVRS"].into_iter().find(|t| fs.p(&format!("/sys/firmware/acpi/tables/{t}")).exists());
        let iommu = Iommu { groups: groups.len(), units: fs.list("/sys/class/iommu"), firmware_table, cmdline, cpu };

        let mounts = parse_mounts(&fs.read("/proc/mounts").unwrap_or_default());
        let swaps: BTreeSet<String> = fs.read("/proc/swaps").unwrap_or_default().lines().skip(1).filter_map(|l| l.split_whitespace().next()?.strip_prefix("/dev/").map(String::from)).collect();

        let mut devices = Vec::new();
        for addr in fs.list("/sys/bus/pci/devices") {
            let dir = fs.p(&format!("/sys/bus/pci/devices/{addr}"));
            let rd = |f: &str| read_trim(&dir.join(f));
            let id = |f: &str| rd(f).and_then(|s| hex_u32(&s)).unwrap_or(0) as u16;
            let class = rd("class").and_then(|s| hex_u32(&s)).unwrap_or(0);
            let driver = std::fs::read_link(dir.join("driver")).ok().and_then(|l| l.file_name().map(|n| n.to_string_lossy().into_owned()));
            let group = group_of.get(addr.as_str()).copied().or_else(|| {
                std::fs::read_link(dir.join("iommu_group")).ok().and_then(|l| l.file_name()?.to_str()?.parse().ok())
            });
            let boot_vga = rd("boot_vga").as_deref() == Some("1");
            let mut d = PciDev {
                vendor: id("vendor"),
                device: id("device"),
                subsys_vendor: id("subsystem_vendor"),
                subsys_device: id("subsystem_device"),
                class,
                kind: DevKind::from_class(class),
                vendor_name: None,
                device_name: None,
                driver,
                group,
                boot_vga,
                uses: Vec::new(),
                addr,
            };
            if !d.vfio_bound() {
                d.uses = host_uses(&dir, &d, &mounts, &swaps);
            }
            devices.push(d);
        }
        // Names from pci.ids (one pass over the file, only for ids present here).
        let wanted: BTreeSet<(u16, u16)> = devices.iter().map(|d| (d.vendor, d.device)).collect();
        if let Some(ids) = ["/usr/share/hwdata/pci.ids", "/usr/share/misc/pci.ids", "/usr/share/pci.ids"].iter().find_map(|p| fs.read(p)) {
            let (vendors, devs) = parse_pci_ids(&ids, &wanted);
            for d in &mut devices {
                d.vendor_name = vendors.get(&d.vendor).cloned();
                d.device_name = devs.get(&(d.vendor, d.device)).cloned();
            }
        }
        let container = node_access(&fs.p("/dev/vfio/vfio"));
        let vfio_pci_loaded = fs.p("/sys/bus/pci/drivers/vfio-pci").exists();
        Self { iommu, devices, groups, container, vfio_pci_loaded, memlock, fs: fs.clone() }
    }

    pub fn device(&self, addr: &str) -> Option<&PciDev> {
        let a = canon_addr(addr)?;
        self.devices.iter().find(|d| d.addr == a)
    }

    /// Other devices in the same IOMMU group (they move to the guest side together).
    pub fn group_peers(&self, addr: &str) -> Vec<&PciDev> {
        let Some(d) = self.device(addr) else { return vec![] };
        let Some(g) = d.group else { return vec![] };
        self.groups.get(&g).into_iter().flatten().filter(|a| **a != d.addr).filter_map(|a| self.device(a)).collect()
    }

    /// Other functions of the same physical slot (GPU + its HDMI audio, ...).
    pub fn slot_siblings(&self, addr: &str) -> Vec<&PciDev> {
        let Some(me) = PciAddr::parse(addr) else { return vec![] };
        self.devices.iter().filter(|d| PciAddr::parse(&d.addr).is_some_and(|a| a.slot() == me.slot() && a != me)).collect()
    }

    /// Devices worth listing in the UI (endpoints; bridges are never assignable).
    pub fn candidates(&self) -> Vec<&PciDev> {
        self.devices.iter().filter(|d| !d.is_bridge()).collect()
    }

    /// Access to `/dev/vfio/<group>` (exists only while the group is bound to vfio-pci).
    pub fn group_node(&self, group: u32) -> NodeAccess {
        node_access(&self.fs.p(&format!("/dev/vfio/{group}")))
    }

    /// Device at another address with the same ids (the stored device moved).
    pub fn relocated(&self, p: &PciPassthrough) -> Option<&PciDev> {
        let mut m = self.devices.iter().filter(|d| d.vendor == p.vendor && d.device == p.device && d.class == p.class);
        let first = m.next()?;
        m.next().is_none().then_some(first) // ambiguous (two identical cards) → no guess
    }

    /// Host-level problems independent of any device (IOMMU, vfio module, memlock for `ram_mb`).
    pub fn host_reasons(&self, ram_mb: u32) -> Vec<Reason> {
        let mut r = Vec::new();
        if let Some(x) = self.iommu.reason() {
            r.push(x);
            return r; // nothing else matters until the IOMMU is on
        }
        if self.container == NodeAccess::Missing || !self.vfio_pci_loaded {
            r.push(Reason::new(
                "vfio_no_module",
                "Модуль vfio-pci не загружен (нет /dev/vfio/vfio). Загрузите его: sudo modprobe vfio-pci; чтобы грузился всегда: echo vfio-pci | sudo tee /etc/modules-load.d/vfio-pci.conf",
                "The vfio-pci module is not loaded (no /dev/vfio/vfio). Load it: sudo modprobe vfio-pci; to load it at every boot: echo vfio-pci | sudo tee /etc/modules-load.d/vfio-pci.conf",
            ));
        } else if self.container == NodeAccess::Denied {
            r.push(Reason::new(
                "vfio_container_denied",
                "Нет доступа к /dev/vfio/vfio на чтение и запись. Он должен иметь права crw-rw-rw- (по умолчанию); проверьте правила udev для подсистемы misc/vfio.",
                "/dev/vfio/vfio is not readable and writable for you. It should be crw-rw-rw- (the default); check the udev rules for misc/vfio.",
            ));
        }
        if let Some(x) = self.memlock.and_then(|m| memlock_reason(m, ram_mb)) {
            r.push(x);
        }
        r
    }

    /// Can `addr` be passed to a VM with `ram_mb` of RAM right now?
    pub fn check(&self, addr: &str, ram_mb: u32) -> Eligibility {
        let mut e = Eligibility { errors: self.host_reasons(ram_mb), warnings: Vec::new() };
        if !self.iommu.enabled() {
            return e;
        }
        self.check_device(addr, &mut e);
        e
    }

    fn check_device(&self, addr: &str, e: &mut Eligibility) {
        let Some(d) = self.device(addr) else {
            e.errors.push(Reason::new("vfio_not_found", format!("PCI-устройство {addr} не найдено на хосте."), format!("PCI device {addr} was not found on the host.")));
            return;
        };
        let label = d.label();
        if d.is_bridge() {
            e.errors.push(Reason::new("vfio_bridge", format!("{label} — мост PCI, его нельзя пробросить."), format!("{label} is a PCI bridge and cannot be passed through.")));
            return;
        }
        let Some(group) = d.group else {
            e.errors.push(Reason::new("vfio_no_group", format!("{label} не входит ни в одну группу IOMMU."), format!("{label} is not in any IOMMU group.")));
            return;
        };
        // Host dependencies of the device itself or anything in its group: the strongest warning.
        let members: Vec<&PciDev> = std::iter::once(d).chain(self.group_peers(addr)).collect();
        for m in &members {
            e.warnings.extend(m.uses.iter().map(|u| u.reason(&m.label())));
        }
        // Whole group (except PCI bridges) must be on vfio-pci (or driverless / pci-stub).
        let bad: Vec<&PciDev> = members.iter().copied().filter(|m| !group_ok_driver(&DevView { driver: m.driver.as_deref(), pci_bridge: m.is_pci_bridge() })).collect();
        let target_unbound = !d.vfio_bound();
        if target_unbound || !bad.is_empty() {
            let mut to_bind: Vec<&PciDev> = members.iter().copied().filter(|m| !m.is_pci_bridge() && !m.vfio_bound()).collect();
            to_bind.sort_by(|a, b| a.addr.cmp(&b.addr));
            e.errors.push(bind_reason(d, group, &to_bind));
            return;
        }
        match self.group_node(group) {
            NodeAccess::Ok => {}
            NodeAccess::Missing => e.errors.push(Reason::new(
                "vfio_no_group_node",
                format!("Нет /dev/vfio/{group}: группа IOMMU {group} не захвачена vfio-pci. Проверьте привязку (lspci -nnk -s {}) и что модуль vfio-pci загружен.", d.addr),
                format!("/dev/vfio/{group} is missing: IOMMU group {group} is not claimed by vfio-pci. Check the binding (lspci -nnk -s {}) and that vfio-pci is loaded.", d.addr),
            )),
            NodeAccess::Denied => e.errors.push(udev_reason(group)),
        }
        if d.boot_vga && !d.uses.contains(&HostUse::PrimaryGpu) {
            e.warnings.push(HostUse::PrimaryGpu.reason(&label));
        }
        if d.class >> 8 == 0x0302 {
            e.warnings.push(Reason::new(
                "vfio_gpu_3d_controller",
                format!("{label} — 3D-контроллер без своих видеовыходов (ноутбук/Optimus): изображение будет только через эмулируемый экран, драйверу гостя может понадобиться vBIOS (romfile)."),
                format!("{label} is a 3D controller without display outputs (laptop/Optimus): the picture stays on the emulated screen, and the guest driver may need the vBIOS (romfile)."),
            ));
        }
    }

    /// Full start-time check of a VM's passthrough list (errors block the start).
    pub fn check_config(&self, cfg: &VmConfig) -> Eligibility {
        if cfg.pci_passthrough.is_empty() {
            return Eligibility::default();
        }
        let mut e = Eligibility { errors: self.host_reasons(cfg.ram_mb), warnings: Vec::new() };
        if !self.iommu.enabled() {
            return e;
        }
        let mut seen = BTreeSet::new();
        for p in &cfg.pci_passthrough {
            let Some(addr) = canon_addr(&p.addr) else {
                e.errors.push(bad_addr(&p.addr));
                continue;
            };
            if !seen.insert(addr.clone()) {
                e.errors.push(Reason::new("vfio_duplicate", format!("Устройство {addr} указано дважды."), format!("Device {addr} is listed twice.")));
                continue;
            }
            match self.device(&addr) {
                Some(d) if d.vendor == p.vendor && d.device == p.device => self.check_device(&addr, &mut e),
                found => {
                    let now = found.map(|d| d.label());
                    let moved = self.relocated(p).filter(|d| d.addr != addr).map(|d| d.addr.clone());
                    let (ru_now, en_now) = match &now {
                        Some(l) => (format!("теперь там {l}"), format!("it now holds {l}")),
                        None => ("там больше нет устройства".to_string(), "no device is there any more".to_string()),
                    };
                    let (ru_mv, en_mv) = match &moved {
                        Some(a) => (format!(" Похоже, оно переехало на {a} — выберите его заново в настройках."), format!(" It seems to have moved to {a} — select it again in the settings.")),
                        None => (" Выберите устройство заново в настройках.".to_string(), " Select the device again in the settings.".to_string()),
                    };
                    e.errors.push(Reason::new(
                        "vfio_id_changed",
                        format!("Адрес {addr} был назначен устройству {:04x}:{:04x}, но {ru_now}.{ru_mv}", p.vendor, p.device),
                        format!("Address {addr} was assigned to device {:04x}:{:04x}, but {en_now}.{en_mv}", p.vendor, p.device),
                    ));
                }
            }
            if let Some(rom) = &p.rom_file {
                if !rom.is_file() {
                    e.errors.push(Reason::new("vfio_no_rom", format!("Файл vBIOS не найден: {}", rom.display()), format!("vBIOS file not found: {}", rom.display())));
                }
            }
            if p.x_vga && !p.is_vga() {
                e.errors.push(Reason::new(
                    "vfio_xvga_not_vga",
                    format!("{addr}: режим основной видеокарты (x-vga) возможен только для VGA-устройства."),
                    format!("{addr}: primary-GPU mode (x-vga) only works for a VGA device."),
                ));
            }
            // GPU without its audio function: works, but the group check already requires it
            // bound; suggest adding it so HDMI audio works and the guest sees the whole card.
            if p.is_gpu() {
                for s in self.slot_siblings(&addr) {
                    if !cfg.pci_passthrough.iter().any(|q| canon_addr(&q.addr).as_deref() == Some(s.addr.as_str())) && s.vfio_bound() {
                        e.warnings.push(Reason::new(
                            "vfio_add_sibling",
                            format!("Добавьте и {} — это часть той же видеокарты (например, HDMI-звук).", s.label()),
                            format!("Also add {} — it is part of the same card (e.g. HDMI audio).", s.label()),
                        ));
                    }
                }
            }
        }
        e
    }
}

/// Result of an eligibility check. `errors` block passthrough; `warnings` are shown next to it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Eligibility {
    pub errors: Vec<Reason>,
    pub warnings: Vec<Reason>,
}

impl Eligibility {
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
}

fn bad_addr(a: &str) -> Reason {
    Reason::new("vfio_bad_addr", format!("Неверный адрес PCI: «{a}»."), format!("Invalid PCI address: \"{a}\"."))
}

fn bind_reason(d: &PciDev, group: u32, to_bind: &[&PciDev]) -> Reason {
    let list_ru: Vec<String> = to_bind.iter().map(|m| format!("{} — драйвер {}", m.label(), m.driver.as_deref().unwrap_or("нет"))).collect();
    let list_en: Vec<String> = to_bind.iter().map(|m| format!("{} — driver {}", m.label(), m.driver.as_deref().unwrap_or("none"))).collect();
    let driverctl: Vec<String> = to_bind.iter().map(|m| format!("sudo driverctl set-override {} vfio-pci", m.addr)).collect();
    let mut ids: Vec<String> = to_bind.iter().map(|m| m.ids()).collect();
    ids.dedup();
    let ids = ids.join(",");
    let gpu_hint = to_bind.iter().any(|m| m.kind == DevKind::Gpu);
    let (gpu_ru, gpu_en) = if gpu_hint {
        (
            " Для видеокарты драйвер vfio-pci должен загрузиться раньше nvidia/amdgpu/i915: добавьте rd.driver.pre=vfio-pci к параметрам ядра.",
            " For a GPU, vfio-pci must load before nvidia/amdgpu/i915: also add rd.driver.pre=vfio-pci to the kernel parameters.",
        )
    } else {
        ("", "")
    };
    Reason::new(
        "vfio_not_bound",
        format!(
            "Все устройства группы IOMMU {group} (кроме мостов PCI) должны быть привязаны к vfio-pci. VMForge сам драйверы не переключает. Сейчас: {}. \
             Вариант 1 (driverctl, сразу и после перезагрузки): {}. \
             Вариант 2 (параметр ядра): sudo grubby --update-kernel=ALL --args=\"vfio-pci.ids={ids}\" и перезагрузка.{gpu_ru} \
             Внимание: после этого хост перестанет использовать эти устройства{}.",
            list_ru.join("; "),
            driverctl.join(" && "),
            if d.boot_vga { " — это ваша основная видеокарта" } else { "" },
        ),
        format!(
            "Every device of IOMMU group {group} (except PCI bridges) must be bound to vfio-pci. VMForge never switches drivers itself. Now: {}. \
             Option 1 (driverctl, immediate and persistent): {}. \
             Option 2 (kernel parameter): sudo grubby --update-kernel=ALL --args=\"vfio-pci.ids={ids}\", then reboot.{gpu_en} \
             Note: the host stops using these devices afterwards{}.",
            list_en.join("; "),
            driverctl.join(" && "),
            if d.boot_vga { " — this is your primary GPU" } else { "" },
        ),
    )
}

fn udev_reason(group: u32) -> Reason {
    let rule = r#"SUBSYSTEM=="vfio", GROUP="kvm", MODE="0660""#;
    Reason::new(
        "vfio_group_denied",
        format!(
            "Нет доступа к /dev/vfio/{group}. Разрешите его группе kvm: echo '{rule}' | sudo tee /etc/udev/rules.d/90-vfio.rules && sudo udevadm control --reload && sudo udevadm trigger --subsystem-match=vfio; \
             добавьте себя в группу: sudo usermod -aG kvm $USER; затем выйдите из сеанса и войдите снова."
        ),
        format!(
            "/dev/vfio/{group} is not accessible. Grant it to the kvm group: echo '{rule}' | sudo tee /etc/udev/rules.d/90-vfio.rules && sudo udevadm control --reload && sudo udevadm trigger --subsystem-match=vfio; \
             add yourself to the group: sudo usermod -aG kvm $USER; then log out and back in."
        ),
    )
}

fn fmt_bytes_mb(b: u64) -> String {
    format!("{} МБ", b / MIB)
}

/// Reason when the memlock limit does not cover a VM of `ram_mb`.
pub fn memlock_reason(m: Memlock, ram_mb: u32) -> Option<Reason> {
    let need = memlock_needed(ram_mb);
    if m.covers(need) {
        return None;
    }
    let have = m.hard.unwrap_or(u64::MAX);
    let file = "/etc/security/limits.d/90-vmforge-memlock.conf";
    Some(Reason::new(
        "vfio_memlock",
        format!(
            "Лимит закреплённой памяти (RLIMIT_MEMLOCK) {} меньше нужных {} (ОЗУ ВМ + 1 ГБ): при пробросе вся память гостя закрепляется. \
             Разрешите: printf '@kvm soft memlock unlimited\\n@kvm hard memlock unlimited\\n' | sudo tee {file} (вы должны быть в группе kvm), затем выйдите из сеанса и войдите снова.",
            fmt_bytes_mb(have),
            fmt_bytes_mb(need)
        ),
        format!(
            "The locked-memory limit (RLIMIT_MEMLOCK) of {} MB is below the {} MB needed (VM RAM + 1 GB): passthrough pins all guest memory. \
             Allow it: printf '@kvm soft memlock unlimited\\n@kvm hard memlock unlimited\\n' | sudo tee {file} (you must be in the kvm group), then log out and back in.",
            have / MIB,
            need / MIB
        ),
    ))
}

fn parse_mounts(s: &str) -> Vec<(String, String)> {
    s.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let dev = it.next()?.strip_prefix("/dev/")?.to_string();
            let at = it.next()?.replace("\\040", " ");
            Some((dev, at))
        })
        .collect()
}

/// Block devices (disks + partitions) and network interfaces below a PCI device directory.
fn walk_children(dir: &Path, depth: u32, blocks: &mut Vec<PathBuf>, nets: &mut Vec<PathBuf>, gpus: &mut Vec<PathBuf>) {
    if depth == 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        // Only real directories: sysfs is full of symlinks back up the tree (driver, subsystem).
        let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
        if !md.is_dir() {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        // Stop at child PCI functions/devices behind a bridge: they are listed separately.
        if PciAddr::parse(&name).is_some() && name.contains(':') {
            continue;
        }
        if name == "net" {
            nets.extend(list_dir(&p).into_iter().map(|i| p.join(i)));
            continue;
        }
        if name == "drm" {
            gpus.push(p);
            continue;
        }
        if p.join("holders").is_dir() && p.join("dev").exists() {
            blocks.push(p.clone());
        }
        walk_children(&p, depth - 1, blocks, nets, gpus);
    }
}

fn host_uses(dir: &Path, d: &PciDev, mounts: &[(String, String)], swaps: &BTreeSet<String>) -> Vec<HostUse> {
    let mut uses = Vec::new();
    if d.boot_vga && d.driver.is_some() {
        uses.push(HostUse::PrimaryGpu);
    }
    if d.driver.is_none() {
        return uses;
    }
    let (mut blocks, mut nets, mut drms) = (Vec::new(), Vec::new(), Vec::new());
    walk_children(dir, 8, &mut blocks, &mut nets, &mut drms);
    for b in blocks {
        let name = b.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if let Some((_, at)) = mounts.iter().find(|(dev, _)| *dev == name) {
            uses.push(HostUse::Mounted { dev: name.clone(), at: at.clone() });
        } else if let Some(h) = list_dir(&b.join("holders")).into_iter().next() {
            uses.push(HostUse::Held { dev: name.clone(), by: h });
        } else if swaps.contains(&name) {
            uses.push(HostUse::Swap(name));
        }
    }
    for n in nets {
        if read_trim(&n.join("operstate")).as_deref() == Some("up") {
            uses.push(HostUse::NetUp(n.file_name().map(|i| i.to_string_lossy().into_owned()).unwrap_or_default()));
        }
    }
    for drm in drms {
        for card in list_dir(&drm).into_iter().filter(|c| c.starts_with("card")) {
            for conn in list_dir(&drm.join(&card)).into_iter().filter(|c| c.starts_with(&format!("{card}-"))) {
                if read_trim(&drm.join(&card).join(&conn).join("status")).as_deref() == Some("connected") {
                    uses.push(HostUse::Display(conn.trim_start_matches(&format!("{card}-")).to_string()));
                }
            }
        }
    }
    uses
}

/// Vendor names and (vendor, device) names from a pci.ids file, only for `wanted` ids.
pub fn parse_pci_ids(s: &str, wanted: &BTreeSet<(u16, u16)>) -> (HashMap<u16, String>, HashMap<(u16, u16), String>) {
    let vendors_wanted: BTreeSet<u16> = wanted.iter().map(|w| w.0).collect();
    let (mut vendors, mut devs) = (HashMap::new(), HashMap::new());
    let mut cur: Option<u16> = None;
    for line in s.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if line.starts_with("C ") {
            break; // class section
        }
        if let Some(rest) = line.strip_prefix('\t') {
            if rest.starts_with('\t') {
                continue; // subsystem
            }
            let Some(v) = cur else { continue };
            if let Some((id, name)) = rest.split_once("  ") {
                if let Ok(id) = u16::from_str_radix(id.trim(), 16) {
                    if wanted.contains(&(v, id)) {
                        devs.insert((v, id), name.trim().to_string());
                    }
                }
            }
        } else if let Some((id, name)) = line.split_once("  ") {
            cur = u16::from_str_radix(id.trim(), 16).ok().filter(|v| vendors_wanted.contains(v));
            if let Some(v) = cur {
                vendors.insert(v, name.trim().to_string());
            }
        }
    }
    (vendors, devs)
}

// ---------------------------------------------------------------------------------------------
// VM-level rules and QEMU argv

/// Whether the VM uses VFIO passthrough.
pub fn active(cfg: &VmConfig) -> bool {
    !cfg.pci_passthrough.is_empty()
}

/// The passthrough list can only be edited while the VM is off (QEMU's -device at start; VFIO
/// hot-plug is not offered).
pub fn edit_lock(state: RunState) -> Option<Reason> {
    (state != RunState::Off).then(|| {
        Reason::new(
            "running",
            "Выключите ВМ, чтобы изменить проброс PCI-устройств.",
            "Power off the VM to change PCI passthrough.",
        )
    })
}

/// Features that VFIO passthrough disables for this VM. `None` = not affected.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Blocks {
    /// Live snapshots / savevm (device state of real hardware cannot be saved).
    pub live_snapshot: Option<Reason>,
    /// Live migration.
    pub migration: Option<Reason>,
    /// virtio-balloon: guest RAM is pinned, freed pages cannot be returned to the host.
    pub balloon: Option<Reason>,
    /// Pause/suspend-to-disk of the VM state (same mechanism as savevm).
    pub save_state: Option<Reason>,
}

pub fn blocks(cfg: &VmConfig) -> Blocks {
    if !active(cfg) {
        return Blocks::default();
    }
    let r = |code, ru: &str, en: &str| Some(Reason::new(code, ru, en));
    Blocks {
        live_snapshot: r(
            "vfio_no_live_snapshot",
            "Снимки работающей ВМ недоступны при пробросе PCI-устройств: состояние реального устройства нельзя сохранить. Делайте снимки диска при выключенной ВМ.",
            "Live snapshots are unavailable with PCI passthrough: the state of real hardware cannot be saved. Take disk snapshots while the VM is off.",
        ),
        migration: r("vfio_no_migration", "Миграция недоступна при пробросе PCI-устройств.", "Migration is unavailable with PCI passthrough."),
        balloon: r(
            "vfio_no_balloon",
            "Динамическая память отключена: при пробросе вся память гостя закреплена и не может быть возвращена хосту.",
            "Dynamic memory is off: with passthrough all guest memory is pinned and cannot be returned to the host.",
        ),
        save_state: r("vfio_no_save_state", "Сохранение состояния ВМ недоступно при пробросе PCI-устройств.", "Saving the VM state is unavailable with PCI passthrough."),
    }
}

/// `chassis` (and PCIe `port`) numbers of the VFIO root ports are `CHASSIS_BASE + slot index`.
/// 64..=71 belong to vm::share (`share::CHASSIS_BASE`), so VFIO starts at 80.
pub const CHASSIS_BASE: usize = 0x50;

/// QEMU argv for the passthrough list (pure; host checks happen in `VfioHost::check_config`).
/// Each physical slot gets its own `pcie-root-port` (guest drivers, NVIDIA's in particular,
/// expect a PCIe link), its functions keep their relative order with `multifunction=on` on the
/// first one.
pub fn args(cfg: &VmConfig, notes: &mut Vec<Reason>) -> Vec<String> {
    let mut slots: BTreeMap<(u16, u8, u8), Vec<(PciAddr, &PciPassthrough)>> = BTreeMap::new();
    for p in &cfg.pci_passthrough {
        match PciAddr::parse(&p.addr) {
            Some(a) => {
                let v = slots.entry(a.slot()).or_default();
                if !v.iter().any(|(b, _)| *b == a) {
                    v.push((a, p));
                }
            }
            None => notes.push(bad_addr(&p.addr)),
        }
    }
    if slots.is_empty() {
        return Vec::new();
    }
    let mut a = Vec::new();
    for (n, funcs) in slots.values_mut().enumerate() {
        funcs.sort_by_key(|(addr, _)| addr.func);
        let port = format!("vfio-rp{n}");
        a.push("-device".to_string());
        a.push(format!("pcie-root-port,id={port},chassis={},port=0x{:x}", CHASSIS_BASE + n, CHASSIS_BASE + n));
        let multi = funcs.len() > 1;
        for (i, (addr, p)) in funcs.iter().enumerate() {
            let mut dev = format!("vfio-pci,host={addr},id=hostpci{n}-{i},bus={port},addr=00.{i}");
            if multi && i == 0 {
                dev += ",multifunction=on";
            }
            if p.x_vga && p.is_vga() {
                dev += ",x-vga=on";
            }
            if let Some(rom) = &p.rom_file {
                dev += &format!(",romfile={}", esc(rom.display()));
            }
            a.push("-device".to_string());
            a.push(dev);
        }
    }
    notes.push(Reason::new(
        "vfio_ram_pinned",
        format!("Проброс PCI: вся память ВМ ({} МБ) закрепляется при запуске — хост не сможет её вытеснить или вернуть до выключения ВМ.", cfg.ram_mb),
        format!("PCI passthrough: all VM memory ({} MB) is pinned at start — the host cannot swap or reclaim it until the VM is off.", cfg.ram_mb),
    ));
    if cfg.balloon {
        notes.push(blocks(cfg).balloon.expect("active"));
    }
    if cfg.pci_passthrough.iter().any(|p| p.x_vga && p.is_vga()) {
        notes.push(Reason::new(
            "vfio_x_vga",
            "Проброшенная видеокарта — основная (x-vga): эмулируемый экран не добавляется, изображение идёт на её выходы.",
            "The passed-through GPU is primary (x-vga): no emulated screen is added, the picture goes to its outputs.",
        ));
    }
    a
}

/// Translate common QEMU VFIO start errors (from qemu.log) into instructions.
pub fn explain(stderr: &str) -> Option<Reason> {
    let s = stderr.to_lowercase();
    if !s.contains("vfio") {
        return None;
    }
    if s.contains("not viable") {
        return Some(Reason::new(
            "vfio_not_viable",
            "QEMU: группа IOMMU не готова — в ней есть устройство, не привязанное к vfio-pci. Привяжите все устройства группы (кроме мостов) к vfio-pci.",
            "QEMU: the IOMMU group is not viable — a device in it is not bound to vfio-pci. Bind every device of the group (except bridges) to vfio-pci.",
        ));
    }
    if s.contains("cannot allocate memory") || s.contains("vfio_dma_map") || s.contains("memlock") {
        return Some(Reason::new(
            "vfio_memlock",
            "QEMU не смог закрепить память гостя для VFIO: увеличьте лимит memlock (см. настройки проброса) или уменьшите ОЗУ ВМ.",
            "QEMU could not pin guest memory for VFIO: raise the memlock limit (see the passthrough settings) or lower the VM RAM.",
        ));
    }
    if s.contains("device or resource busy") {
        return Some(Reason::new(
            "vfio_busy",
            "Устройство уже используется (другой ВМ или процессом): группу IOMMU может открыть только один процесс.",
            "The device is already in use (by another VM or process): only one process can open an IOMMU group.",
        ));
    }
    if s.contains("permission denied") || s.contains("operation not permitted") {
        return Some(Reason::new(
            "vfio_denied",
            "QEMU не получил доступ к /dev/vfio: проверьте права на узел группы (правило udev) и лимит memlock.",
            "QEMU was denied access to /dev/vfio: check the group node permissions (udev rule) and the memlock limit.",
        ));
    }
    if s.contains("no such file or directory") {
        return Some(Reason::new(
            "vfio_missing",
            "Устройство или узел /dev/vfio не найдены: возможно, устройство отвязали от vfio-pci или изменился его адрес.",
            "The device or its /dev/vfio node is missing: it may have been unbound from vfio-pci, or its address changed.",
        ));
    }
    None
}

/// One-line summary of the host for logs / the passthrough dialog header.
pub fn summary(h: &VfioHost) -> String {
    let mut s = format!(
        "IOMMU: {} (groups: {}, units: {:?}, firmware table: {:?}, cmdline: {:?}); /dev/vfio/vfio: {:?}; vfio-pci loaded: {}; memlock: {:?}",
        if h.iommu.enabled() { "on" } else { "off" },
        h.iommu.groups,
        h.iommu.units,
        h.iommu.firmware_table,
        h.iommu.cmdline,
        h.container,
        h.vfio_pci_loaded,
        h.memlock
    );
    for d in &h.devices {
        s += &format!("\n  {} class={:06x} {} drv={} group={:?} uses={:?}", d.label(), d.class, d.ids(), d.driver.as_deref().unwrap_or("-"), d.group, d.uses);
    }
    s
}

// ---------------------------------------------------------------------------------------------
// libc glue (no libc crate in the tree)

#[cfg(target_os = "linux")]
mod sys {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    #[repr(C)]
    struct RLimit {
        cur: u64,
        max: u64,
    }
    const RLIMIT_MEMLOCK: c_int = 8;
    const RLIM_INFINITY: u64 = u64::MAX;
    const R_OK: c_int = 4;
    const W_OK: c_int = 2;

    extern "C" {
        fn getrlimit(res: c_int, rl: *mut RLimit) -> c_int;
        fn setrlimit(res: c_int, rl: *const RLimit) -> c_int;
        fn access(path: *const c_char, mode: c_int) -> c_int;
    }

    fn opt(v: u64) -> Option<u64> {
        (v != RLIM_INFINITY).then_some(v)
    }

    pub fn memlock() -> Option<super::Memlock> {
        let mut r = RLimit { cur: 0, max: 0 };
        // SAFETY: valid pointer to a properly sized struct rlimit (64-bit rlim_t on Linux).
        (unsafe { getrlimit(RLIMIT_MEMLOCK, &mut r) } == 0).then(|| super::Memlock { soft: opt(r.cur), hard: opt(r.max) })
    }

    pub fn raise_memlock() -> std::io::Result<super::Memlock> {
        let mut r = RLimit { cur: 0, max: 0 };
        // SAFETY: as above.
        if unsafe { getrlimit(RLIMIT_MEMLOCK, &mut r) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if r.cur != r.max {
            r.cur = r.max;
            // SAFETY: valid pointer; raising soft to hard needs no privileges.
            if unsafe { setrlimit(RLIMIT_MEMLOCK, &r) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(super::Memlock { soft: opt(r.cur), hard: opt(r.max) })
    }

    pub fn can_rw(p: &Path) -> bool {
        let Ok(c) = CString::new(p.as_os_str().as_bytes()) else { return false };
        // SAFETY: NUL-terminated path.
        unsafe { access(c.as_ptr(), R_OK | W_OK) == 0 }
    }
}

#[cfg(not(target_os = "linux"))]
mod sys {
    use std::path::Path;
    pub fn memlock() -> Option<super::Memlock> {
        None
    }
    pub fn raise_memlock() -> std::io::Result<super::Memlock> {
        Err(std::io::Error::other("VFIO is Linux-only"))
    }
    pub fn can_rw(_: &Path) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::atomic::{AtomicU32, Ordering};

    struct Fake {
        root: PathBuf,
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    impl Fake {
        fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let root = std::env::temp_dir().join(format!("vmforge-vfio-test-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            let f = Self { root };
            f.write("proc/cpuinfo", "vendor_id\t: GenuineIntel\n");
            f.write("proc/cmdline", "BOOT_IMAGE=/vmlinuz ro quiet\n");
            f.write("proc/mounts", "");
            std::fs::create_dir_all(f.root.join("sys/bus/pci/devices")).unwrap();
            f
        }
        fn write(&self, rel: &str, s: &str) {
            let p = self.root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, s).unwrap();
        }
        fn iommu_on(&self) {
            self.write("proc/cmdline", "ro intel_iommu=on iommu=pt vfio-pci.ids=10de:2204\n");
            std::fs::create_dir_all(self.root.join("sys/class/iommu/dmar0")).unwrap();
            self.write("dev/vfio/vfio", "");
            std::fs::create_dir_all(self.root.join("sys/bus/pci/drivers/vfio-pci")).unwrap();
        }
        fn dev(&self, addr: &str, class: u32, vendor: u16, device: u16, driver: Option<&str>, group: Option<u32>) -> PathBuf {
            let d = self.root.join("sys/bus/pci/devices").join(addr);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("class"), format!("0x{class:06x}\n")).unwrap();
            std::fs::write(d.join("vendor"), format!("0x{vendor:04x}\n")).unwrap();
            std::fs::write(d.join("device"), format!("0x{device:04x}\n")).unwrap();
            if let Some(drv) = driver {
                symlink(format!("../../../bus/pci/drivers/{drv}"), d.join("driver")).unwrap();
            }
            if let Some(g) = group {
                std::fs::create_dir_all(self.root.join(format!("sys/kernel/iommu_groups/{g}/devices/{addr}"))).unwrap();
            }
            d
        }
        fn node(&self, group: u32) -> PathBuf {
            let p = self.root.join(format!("dev/vfio/{group}"));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "").unwrap();
            p
        }
        fn probe(&self, m: Memlock) -> VfioHost {
            VfioHost::probe_at(&Sysfs::at(&self.root), Some(m))
        }
    }

    /// GPU + HDMI audio + root port in group 1, NVMe (host disk) in group 2, NIC in group 3.
    fn desktop(f: &Fake) {
        f.iommu_on();
        f.dev("0000:00:00.0", 0x060000, 0x8086, 0xa716, None, Some(0));
        f.dev("0000:00:01.0", 0x060400, 0x8086, 0xa70d, Some("pcieport"), Some(1));
        f.dev("0000:01:00.0", 0x030000, 0x10de, 0x2204, Some("vfio-pci"), Some(1));
        f.dev("0000:01:00.1", 0x040300, 0x10de, 0x1aef, Some("vfio-pci"), Some(1));
        let nvme = f.dev("0000:02:00.0", 0x010802, 0x144d, 0xa80a, Some("nvme"), Some(2));
        for p in ["nvme/nvme0/nvme0n1", "nvme/nvme0/nvme0n1/nvme0n1p1", "nvme/nvme0/nvme0n1/nvme0n1p2"] {
            std::fs::create_dir_all(nvme.join(p).join("holders")).unwrap();
            std::fs::write(nvme.join(p).join("dev"), "259:0\n").unwrap();
        }
        std::fs::create_dir_all(nvme.join("nvme/nvme0/nvme0n1/nvme0n1p2/holders/dm-0")).unwrap();
        f.write("proc/mounts", "/dev/nvme0n1p1 /boot/efi vfat rw 0 0\n/dev/mapper/luks-x / btrfs rw 0 0\n");
        let nic = f.dev("0000:03:00.0", 0x020000, 0x8086, 0x15f3, Some("igc"), Some(3));
        std::fs::create_dir_all(nic.join("net/enp3s0")).unwrap();
        std::fs::write(nic.join("net/enp3s0/operstate"), "up\n").unwrap();
        f.node(1);
        f.write(
            "usr/share/hwdata/pci.ids",
            "# comment\n10de  NVIDIA Corporation\n\t2204  GA102 [GeForce RTX 3090]\n\t\t1043 87b3  Sub\n\t1aef  GA102 High Definition Audio Controller\n8086  Intel Corporation\n\t15f3  Ethernet Controller I225-V\nC 03  Display controller\n\t00  VGA compatible controller\n",
        );
    }

    #[test]
    fn addr_parse_is_strict() {
        assert_eq!(canon_addr("1:00.0").as_deref(), Some("0000:01:00.0"));
        assert_eq!(canon_addr("0000:0A:1f.7").as_deref(), Some("0000:0a:1f.7"));
        for bad in ["", "0000:01:00", "0000:01:00.0,x-vga=on", "0000:01:20.0", "0000:01:00.8", "../../x.0", "00000:01:00.0", " 0000:01:00.0 x"] {
            assert_eq!(canon_addr(bad), None, "{bad}");
        }
    }

    #[test]
    fn iommu_off_reasons_with_steps() {
        let f = Fake::new();
        f.dev("0000:01:00.0", 0x030000, 0x10de, 0x2204, Some("nvidia"), None);
        let h = f.probe(Memlock::UNLIMITED);
        assert!(!h.iommu.enabled());
        let e = h.check("0000:01:00.0", 4096);
        assert_eq!(e.errors.len(), 1);
        let r = &e.errors[0];
        assert_eq!(r.code, "vfio_iommu_off");
        assert!(r.en.contains("Enable VT-d") && r.en.contains("intel_iommu=on iommu=pt") && r.ru.contains("grubby"), "{}", r.en);
        // firmware has VT-d on, kernel turned off explicitly; AMD host
        f.write("sys/firmware/acpi/tables/IVRS", "");
        f.write("proc/cpuinfo", "vendor_id : AuthenticAMD\n");
        f.write("proc/cmdline", "ro amd_iommu=off\n");
        let h = f.probe(Memlock::UNLIMITED);
        let r = h.iommu.reason().unwrap();
        assert!(!r.en.contains("BIOS") && r.en.contains("ACPI IVRS") && r.en.contains("--remove-args=\"amd_iommu=off\"") && r.en.contains("amd_iommu=on"), "{}", r.en);
    }

    #[test]
    fn ready_group_with_bridge_is_eligible() {
        let f = Fake::new();
        desktop(&f);
        let h = f.probe(Memlock::UNLIMITED);
        assert!(h.iommu.enabled() && h.iommu.passthrough_mode());
        assert_eq!(h.groups[&1], vec!["0000:00:01.0", "0000:01:00.0", "0000:01:00.1"]);
        let gpu = h.device("01:00.0").unwrap();
        assert_eq!(gpu.label(), "NVIDIA Corporation GA102 [GeForce RTX 3090] (0000:01:00.0)");
        assert_eq!(gpu.kind, DevKind::Gpu);
        assert!(gpu.vfio_bound() && gpu.uses.is_empty());
        let e = h.check("0000:01:00.0", 8192);
        assert!(e.ok(), "{:?}", e.errors);
        assert!(e.warnings.is_empty(), "{:?}", e.warnings);
        assert!(h.candidates().iter().all(|d| !d.is_bridge()));
        assert_eq!(h.slot_siblings("0000:01:00.0").len(), 1);
    }

    #[test]
    fn group_member_on_host_driver_blocks_with_bind_steps() {
        let f = Fake::new();
        desktop(&f);
        std::fs::remove_file(f.root.join("sys/bus/pci/devices/0000:01:00.1/driver")).unwrap();
        symlink("../../../bus/pci/drivers/snd_hda_intel", f.root.join("sys/bus/pci/devices/0000:01:00.1/driver")).unwrap();
        let h = f.probe(Memlock::UNLIMITED);
        let e = h.check("0000:01:00.0", 4096);
        assert_eq!(e.errors.len(), 1, "{:?}", e.errors);
        let r = &e.errors[0];
        assert_eq!(r.code, "vfio_not_bound");
        assert!(r.en.contains("driver snd_hda_intel"));
        assert!(r.en.contains("sudo driverctl set-override 0000:01:00.1 vfio-pci"));
        assert!(!r.en.contains("set-override 0000:00:01.0"), "bridges stay on pcieport");
        assert!(r.en.contains("vfio-pci.ids=10de:1aef") && r.ru.contains("vfio-pci.ids="));
        // target itself on nvidia → GPU hint about early loading
        std::fs::remove_file(f.root.join("sys/bus/pci/devices/0000:01:00.0/driver")).unwrap();
        symlink("../../../bus/pci/drivers/nvidia", f.root.join("sys/bus/pci/devices/0000:01:00.0/driver")).unwrap();
        let r = &f.probe(Memlock::UNLIMITED).check("0000:01:00.0", 4096).errors[0];
        assert!(r.en.contains("rd.driver.pre=vfio-pci") && r.en.contains("vfio-pci.ids=10de:2204,10de:1aef"), "{}", r.en);
        // driverless group members are fine
        std::fs::remove_file(f.root.join("sys/bus/pci/devices/0000:01:00.0/driver")).unwrap();
        symlink("../../../bus/pci/drivers/vfio-pci", f.root.join("sys/bus/pci/devices/0000:01:00.0/driver")).unwrap();
        std::fs::remove_file(f.root.join("sys/bus/pci/devices/0000:01:00.1/driver")).unwrap();
        assert!(f.probe(Memlock::UNLIMITED).check("0000:01:00.0", 4096).ok());
    }

    #[test]
    fn group_node_and_container_access() {
        let f = Fake::new();
        desktop(&f);
        std::fs::remove_file(f.root.join("dev/vfio/1")).unwrap();
        let e = f.probe(Memlock::UNLIMITED).check("0000:01:00.0", 4096);
        assert_eq!(e.errors.iter().map(|r| r.code).collect::<Vec<_>>(), ["vfio_no_group_node"]);
        let node = f.node(1);
        std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o400)).unwrap();
        let e = f.probe(Memlock::UNLIMITED).check("0000:01:00.0", 4096);
        if !sys::can_rw(&node) {
            let r = &e.errors[0];
            assert_eq!(r.code, "vfio_group_denied");
            assert!(r.en.contains(r#"SUBSYSTEM=="vfio", GROUP="kvm", MODE="0660""#) && r.en.contains("usermod -aG kvm"));
        }
        std::fs::remove_file(f.root.join("dev/vfio/vfio")).unwrap();
        let e = f.probe(Memlock::UNLIMITED).check("0000:01:00.0", 4096);
        assert!(e.errors.iter().any(|r| r.code == "vfio_no_module" && r.en.contains("modprobe vfio-pci")));
    }

    #[test]
    fn memlock_limit() {
        let f = Fake::new();
        desktop(&f);
        let low = Memlock { soft: Some(8 * MIB), hard: Some(8 * MIB) };
        let e = f.probe(low).check("0000:01:00.0", 4096);
        let r = e.errors.iter().find(|r| r.code == "vfio_memlock").expect("memlock");
        assert!(r.en.contains("8 MB") && r.en.contains("5120 MB") && r.en.contains("memlock unlimited"), "{}", r.en);
        // a low soft limit is fine when the hard one covers it (VMForge raises soft itself)
        let raisable = Memlock { soft: Some(8 * MIB), hard: Some(16 * 1024 * MIB) };
        assert!(f.probe(raisable).check("0000:01:00.0", 4096).ok());
        assert!(memlock_reason(raisable, 16 * 1024).is_some());
        assert_eq!(memlock_needed(1024), 2048 * MIB);
    }

    #[test]
    fn host_use_is_detected() {
        let f = Fake::new();
        desktop(&f);
        let igpu = f.dev("0000:00:02.0", 0x030000, 0x8086, 0xa7a8, Some("i915"), Some(4));
        std::fs::write(igpu.join("boot_vga"), "1\n").unwrap();
        std::fs::create_dir_all(igpu.join("drm/card1/card1-eDP-1")).unwrap();
        std::fs::write(igpu.join("drm/card1/card1-eDP-1/status"), "connected\n").unwrap();
        std::fs::create_dir_all(igpu.join("drm/card1/card1-HDMI-A-1")).unwrap();
        std::fs::write(igpu.join("drm/card1/card1-HDMI-A-1/status"), "disconnected\n").unwrap();
        let h = f.probe(Memlock::UNLIMITED);
        let nvme = h.device("0000:02:00.0").unwrap();
        assert!(nvme.uses.contains(&HostUse::Mounted { dev: "nvme0n1p1".into(), at: "/boot/efi".into() }), "{:?}", nvme.uses);
        assert!(nvme.uses.contains(&HostUse::Held { dev: "nvme0n1p2".into(), by: "dm-0".into() }));
        assert_eq!(h.device("0000:03:00.0").unwrap().uses, vec![HostUse::NetUp("enp3s0".into())]);
        assert_eq!(h.device("0000:00:02.0").unwrap().uses, vec![HostUse::PrimaryGpu, HostUse::Display("eDP-1".into())]);
        let e = h.check("0000:02:00.0", 2048);
        assert!(!e.ok() && e.warnings.iter().any(|w| w.code == "vfio_host_mounted"));
        let e = h.check("0000:00:02.0", 2048);
        assert!(e.warnings.iter().any(|w| w.code == "vfio_host_primary_gpu") && e.warnings.iter().any(|w| w.code == "vfio_host_display"));
        // bridges are refused outright
        assert_eq!(h.check("0000:00:01.0", 2048).errors[0].code, "vfio_bridge");
    }

    fn pt(h: &VfioHost, addr: &str) -> PciPassthrough {
        PciPassthrough::from_dev(h.device(addr).unwrap())
    }

    #[test]
    fn config_check_detects_moved_device_and_siblings() {
        let f = Fake::new();
        desktop(&f);
        let h = f.probe(Memlock::UNLIMITED);
        let mut c = VmConfig { ram_mb: 4096, ..Default::default() };
        c.pci_passthrough = vec![pt(&h, "0000:01:00.0")];
        let e = h.check_config(&c);
        assert!(e.ok(), "{:?}", e.errors);
        assert!(e.warnings.iter().any(|w| w.code == "vfio_add_sibling" && w.en.contains("0000:01:00.1")));
        c.pci_passthrough.push(pt(&h, "0000:01:00.1"));
        assert!(h.check_config(&c).warnings.is_empty());
        // the card moved from 01:00 to 05:00
        let mut moved = c.clone();
        moved.pci_passthrough[0].addr = "0000:05:00.0".into();
        let e = h.check_config(&moved);
        let r = e.errors.iter().find(|r| r.code == "vfio_id_changed").unwrap();
        assert!(r.en.contains("no device is there") && r.en.contains("moved to 0000:01:00.0"), "{}", r.en);
        let mut swapped = c.clone();
        swapped.pci_passthrough[0].addr = "0000:03:00.0".into();
        assert!(h.check_config(&swapped).errors[0].en.contains("it now holds Intel Corporation Ethernet"));
        // duplicates, junk addresses, x-vga on a non-VGA function
        let mut bad = c.clone();
        bad.pci_passthrough.push(pt(&h, "0000:01:00.0"));
        bad.pci_passthrough.push(PciPassthrough { addr: "0000:01:00.0,x-vga=on".into(), ..Default::default() });
        bad.pci_passthrough[1].x_vga = true;
        let codes: Vec<_> = h.check_config(&bad).errors.iter().map(|r| r.code).collect();
        assert_eq!(codes, ["vfio_xvga_not_vga", "vfio_duplicate", "vfio_bad_addr"]);
        assert_eq!(h.check_config(&VmConfig::default()), Eligibility::default());
    }

    #[test]
    fn argv_root_ports_multifunction_xvga() {
        let mut c = VmConfig { ram_mb: 8192, ..Default::default() };
        let gpu = PciPassthrough { addr: "0000:01:00.0".into(), vendor: 0x10de, device: 0x2204, class: 0x030000, x_vga: true, rom_file: Some("/roms/a,b.rom".into()) };
        let audio = PciPassthrough { addr: "0000:01:00.1".into(), vendor: 0x10de, device: 0x1aef, class: 0x040300, x_vga: true, ..Default::default() };
        let nic = PciPassthrough { addr: "3:0.0".into(), vendor: 0x8086, device: 0x15f3, class: 0x020000, ..Default::default() };
        let junk = PciPassthrough { addr: "0000:04:00.0,bus=x".into(), ..Default::default() };
        c.pci_passthrough = vec![audio, gpu, nic, junk];
        let mut notes = Vec::new();
        let s = args(&c, &mut notes).join(" ");
        assert_eq!(
            s,
            "-device pcie-root-port,id=vfio-rp0,chassis=80,port=0x50 \
             -device vfio-pci,host=0000:01:00.0,id=hostpci0-0,bus=vfio-rp0,addr=00.0,multifunction=on,x-vga=on,romfile=/roms/a,,b.rom \
             -device vfio-pci,host=0000:01:00.1,id=hostpci0-1,bus=vfio-rp0,addr=00.1 \
             -device pcie-root-port,id=vfio-rp1,chassis=81,port=0x51 \
             -device vfio-pci,host=0000:03:00.0,id=hostpci1-0,bus=vfio-rp1,addr=00.0"
        );
        let codes: Vec<_> = notes.iter().map(|n| n.code).collect();
        assert_eq!(codes, ["vfio_bad_addr", "vfio_ram_pinned", "vfio_no_balloon", "vfio_x_vga"]);
        // no devices → nothing
        let mut n2 = Vec::new();
        assert!(args(&VmConfig::default(), &mut n2).is_empty() && n2.is_empty());
    }

    #[test]
    fn locks_blocks_and_explain() {
        assert!(edit_lock(RunState::Off).is_none());
        assert_eq!(edit_lock(RunState::Paused).unwrap().code, "running");
        let mut c = VmConfig::default();
        assert_eq!(blocks(&c), Blocks::default());
        c.pci_passthrough.push(PciPassthrough { addr: "0000:01:00.0".into(), ..Default::default() });
        let b = blocks(&c);
        assert!(b.live_snapshot.is_some() && b.migration.is_some() && b.balloon.is_some() && b.save_state.is_some());
        assert_eq!(explain("qemu: -device vfio-pci,host=0000:01:00.0: vfio 0000:01:00.0: group 1 is not viable").unwrap().code, "vfio_not_viable");
        assert_eq!(explain("vfio_dma_map(0x5, 0x0, 0x80000000) = -12 (Cannot allocate memory)").unwrap().code, "vfio_memlock");
        assert_eq!(explain("vfio: error opening /dev/vfio/1: Device or resource busy").unwrap().code, "vfio_busy");
        assert!(explain("could not open disk image").is_none());
    }

    #[test]
    fn config_toml_roundtrip() {
        let mut c = VmConfig::default();
        c.pci_passthrough.push(PciPassthrough { addr: "0000:01:00.0".into(), vendor: 0x10de, device: 0x2204, class: 0x030000, ..Default::default() });
        let s = toml::to_string_pretty(&c).unwrap();
        let back: VmConfig = toml::from_str(&s).unwrap();
        assert_eq!(back.pci_passthrough, c.pci_passthrough);
        let old: VmConfig = toml::from_str("name = \"x\"\n").unwrap();
        assert!(old.pci_passthrough.is_empty());
    }

    /// Read-only probe of the real host: `cargo test vfio::tests::real_host -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn real_host() {
        let h = VfioHost::probe();
        println!("{}", summary(&h));
        for d in h.candidates() {
            let e = h.check(&d.addr, 4096);
            println!("{}: ok={} {:?} / {:?}", d.addr, e.ok(), e.errors.iter().map(|r| &r.en).collect::<Vec<_>>(), e.warnings.iter().map(|r| &r.en).collect::<Vec<_>>());
        }
    }
}
