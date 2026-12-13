//! Stage 5: USB host device passthrough (QEMU `usb-host` on the `qemu-xhci` controller).
//!
//! - Host devices are enumerated from sysfs (`/sys/bus/usb/devices`); hubs and root hubs are
//!   skipped. Every path (sysfs, /dev/bus/usb, mounts) is injectable through [`UsbHost`] so the
//!   rules are unit-tested on a fake tree.
//! - QEMU runs as the user and needs read/write access to `/dev/bus/usb/BBB/DDD`; without it the
//!   device gets a bilingual [`Reason`] with the udev rule that fixes it (text only — VMForge
//!   never installs it).
//! - Devices the host itself relies on (keyboard/mouse, mounted storage, the Bluetooth adapter)
//!   carry warnings; [`Manager::usb_attach`] refuses them until the user confirms.
//! - `VmConfig::usb` lists devices attached at start (vendor:product, optionally pinned to a port
//!   path when several identical devices exist). A device missing at start is skipped with a note.
//! - Live attach/detach goes through QMP `device_add`/`device_del` with stable ids
//!   ([`qemu_id`]); QEMU itself re-attaches a `usb-host` device when the host device is unplugged
//!   and plugged back in (same vendor:product, and the same port when the device is bound to one).
//!   [`Attached::attached`] (QOM property) tells whether the host device is connected right now.

use super::config::VmConfig;
use super::manager::Manager;
use super::qmp::Qmp;
use super::settings::Reason;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// QEMU id of the USB controller the builder creates (`-device qemu-xhci,id=xhci`).
pub const BUS: &str = "xhci.0";
/// Prefix of the QEMU ids of passed-through devices (only these are listed / detached).
pub const ID_PREFIX: &str = "usbh-";
const QMP_FAST: Duration = Duration::from_secs(3);

// ---------------------------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------------------------

/// One device to attach at VM start (`VmConfig::usb`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UsbPassthrough {
    /// idVendor, stored as a 4-digit hex string ("046d") in vm.toml.
    #[serde(with = "hex16")]
    pub vendor: u16,
    #[serde(with = "hex16")]
    pub product: u16,
    /// sysfs port path ("1-2.3" = bus 1, port 2.3). `None` = any port (the first matching
    /// device; replugging it anywhere re-attaches it). Set it only to tell identical devices apart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
    /// Label remembered for the UI while the device is not plugged in.
    pub name: String,
}

impl UsbPassthrough {
    /// Config entry for a host device. `pin_port`: bind it to the port it is plugged into.
    pub fn from_device(d: &UsbDevice, pin_port: bool) -> Self {
        Self { vendor: d.vendor, product: d.product, port: pin_port.then(|| d.sysfs_name()), name: d.label() }
    }
    pub fn id_str(&self) -> String {
        format!("{:04x}:{:04x}", self.vendor, self.product)
    }
    /// Stable QEMU id of this entry.
    pub fn qemu_id(&self) -> String {
        qemu_id(self.vendor, self.product, self.port.as_deref())
    }
    /// The label for the UI: remembered name, else vendor:product.
    pub fn label(&self) -> String {
        if self.name.trim().is_empty() {
            self.id_str()
        } else {
            self.name.clone()
        }
    }
}

/// Serde for u16 ids as "046d" (also accepts plain integers from hand-edited files).
mod hex16 {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &u16, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("{v:04x}"))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            S(String),
            N(u16),
        }
        match Raw::deserialize(d)? {
            Raw::N(n) => Ok(n),
            Raw::S(s) => super::parse_hex16(&s).ok_or_else(|| serde::de::Error::custom(format!("bad USB id {s:?}"))),
        }
    }
}

fn parse_hex16(s: &str) -> Option<u16> {
    let s = s.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if s.is_empty() || s.len() > 4 {
        return None;
    }
    u16::from_str_radix(s, 16).ok()
}

/// Stable QEMU device id: `usbh-<vid>-<pid>` or `usbh-<vid>-<pid>-<bus>-<port>` (port path
/// "1-2.3" → `usbh-046d-c52b-1-2.3`; QEMU ids allow letters, digits, '-', '.', '_').
pub fn qemu_id(vendor: u16, product: u16, port: Option<&str>) -> String {
    let mut id = format!("{ID_PREFIX}{vendor:04x}-{product:04x}");
    if let Some(p) = port {
        id.push('-');
        id.extend(p.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' { c } else { '-' }));
    }
    id
}

/// Split a sysfs port path "1-2.3" into (bus 1, port "2.3").
pub fn split_port_path(p: &str) -> Option<(u32, &str)> {
    let (bus, port) = p.split_once('-')?;
    let ok = !port.is_empty() && port.split('.').all(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit()));
    ok.then_some(())?;
    Some((bus.parse().ok()?, port))
}

// ---------------------------------------------------------------------------------------------
// Host enumeration
// ---------------------------------------------------------------------------------------------

/// A USB interface: (class, subclass, protocol) and the host driver bound to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub driver: Option<String>,
}

/// A host USB device that can be passed through.
#[derive(Debug, Clone, PartialEq)]
pub struct UsbDevice {
    pub bus: u32,
    /// Port path below the root hub ("2.3").
    pub port: String,
    pub devnum: u32,
    pub vendor: u16,
    pub product: u16,
    pub manufacturer: Option<String>,
    pub product_name: Option<String>,
    pub serial: Option<String>,
    /// Link speed in Mbit/s as sysfs reports it ("1.5", "12", "480", "5000", "10000", ...).
    pub speed: String,
    /// bDeviceClass (0 = defined per interface).
    pub class: u8,
    pub interfaces: Vec<Interface>,
    /// `/dev/bus/usb/BBB/DDD`.
    pub node: PathBuf,
    /// `None` = QEMU (running as this user) can open the device; else why not and how to fix it.
    pub access: Option<Reason>,
    /// Why passing it through may hurt the host (keyboard/mouse, mounted storage, Bluetooth).
    pub warnings: Vec<Reason>,
}

impl UsbDevice {
    /// sysfs name / port path, "1-2.3".
    pub fn sysfs_name(&self) -> String {
        format!("{}-{}", self.bus, self.port)
    }
    pub fn id_str(&self) -> String {
        format!("{:04x}:{:04x}", self.vendor, self.product)
    }
    /// "Logitech USB Receiver", falling back to the class name and vendor:product.
    pub fn label(&self) -> String {
        let m = self.manufacturer.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let p = self.product_name.as_deref().map(str::trim).filter(|s| !s.is_empty());
        match (m, p) {
            (Some(m), Some(p)) if p.to_lowercase().starts_with(&m.to_lowercase()) => p.to_string(),
            (Some(m), Some(p)) => format!("{m} {p}"),
            (None, Some(p)) => p.to_string(),
            (Some(m), None) => format!("{m} {}", self.id_str()),
            (None, None) => format!("{} {}", self.kind().en, self.id_str()),
        }
    }
    /// Device kind from the device class or, when that is per-interface, the first interface.
    pub fn kind(&self) -> Reason {
        let c = match self.class {
            0x00 | 0xef => self.interfaces.first().map(|i| i.class).unwrap_or(self.class),
            c => c,
        };
        class_name(c)
    }
    /// "USB 2.0 · 480 Mbit/s".
    pub fn speed_label(&self) -> String {
        let gen = match self.speed.as_str() {
            "1.5" | "12" => "USB 1.1",
            "480" => "USB 2.0",
            "5000" => "USB 3.0",
            "10000" => "USB 3.1",
            "20000" => "USB 3.2",
            _ => "USB",
        };
        format!("{gen} · {} Mbit/s", self.speed)
    }
    /// Does this device satisfy a config entry?
    pub fn matches(&self, p: &UsbPassthrough) -> bool {
        self.vendor == p.vendor && self.product == p.product && p.port.as_deref().is_none_or(|pp| pp == self.sysfs_name())
    }
    pub fn has_iface(&self, class: u8) -> bool {
        self.class == class || self.interfaces.iter().any(|i| i.class == class)
    }
    /// QEMU id used for a live attach (always bound to the port: precise, survives replug there).
    pub fn qemu_id(&self) -> String {
        qemu_id(self.vendor, self.product, Some(&self.sysfs_name()))
    }
}

fn class_name(c: u8) -> Reason {
    let (code, ru, en) = match c {
        0x01 => ("audio", "Аудиоустройство", "Audio device"),
        0x02 | 0x0a => ("comm", "Модем / сетевой адаптер", "Modem / network adapter"),
        0x03 => ("hid", "Устройство ввода", "Input device"),
        0x06 => ("imaging", "Камера / сканер", "Camera / scanner"),
        0x07 => ("printer", "Принтер", "Printer"),
        0x08 => ("storage", "Накопитель", "Storage"),
        0x09 => ("hub", "USB-хаб", "USB hub"),
        0x0b => ("smartcard", "Считыватель смарт-карт", "Smart card reader"),
        0x0d => ("security", "Ключ безопасности", "Security key"),
        0x0e => ("video", "Веб-камера", "Webcam"),
        0xdc => ("diagnostic", "Диагностическое устройство", "Diagnostic device"),
        0xe0 => ("wireless", "Беспроводной адаптер (Bluetooth)", "Wireless adapter (Bluetooth)"),
        0xfe => ("app", "Устройство (DFU / IrDA)", "Device (DFU / IrDA)"),
        0xff => ("vendor", "Устройство производителя", "Vendor-specific device"),
        _ => ("usb", "USB-устройство", "USB device"),
    };
    Reason::new(code, ru, en)
}

/// The udev rule that gives the logged-in user access to one device model.
pub fn udev_rule(vendor: u16, product: u16) -> String {
    format!("SUBSYSTEM==\"usb\", ATTR{{idVendor}}==\"{vendor:04x}\", ATTR{{idProduct}}==\"{product:04x}\", TAG+=\"uaccess\"")
}

/// Where the rule goes (must sort before 73-seat-late.rules for `uaccess` to apply).
pub const UDEV_RULE_FILE: &str = "/etc/udev/rules.d/70-vmforge-usb.rules";

/// No read/write access to the device node: explanation + the udev rule (never installed).
pub fn no_access_reason(node: &Path, vendor: u16, product: u16) -> Reason {
    let rule = udev_rule(vendor, product);
    let n = node.display();
    Reason::new(
        "usb_no_access",
        format!(
            "Нет доступа к {n}: QEMU работает от вашего пользователя и не может открыть устройство. \
             Разрешите доступ правилом udev (нужны права администратора) — добавьте в {UDEV_RULE_FILE} строку\n{rule}\n\
             затем выполните «sudo udevadm control --reload && sudo udevadm trigger» и переподключите устройство."
        ),
        format!(
            "No access to {n}: QEMU runs as your user and cannot open the device. \
             Allow it with a udev rule (needs administrator rights) — add this line to {UDEV_RULE_FILE}\n{rule}\n\
             then run \"sudo udevadm control --reload && sudo udevadm trigger\" and replug the device."
        ),
    )
}

fn no_node_reason(node: &Path) -> Reason {
    Reason::new(
        "usb_no_node",
        format!("Нет узла устройства {} — устройство только что отключено?", node.display()),
        format!("Device node {} is missing — was the device just unplugged?", node.display()),
    )
}

/// Paths the enumeration reads; `Default` = the real host.
#[derive(Debug, Clone)]
pub struct UsbHost {
    /// `/sys/bus/usb/devices`
    pub sysfs: PathBuf,
    /// `/dev/bus/usb`
    pub devfs: PathBuf,
    /// `/proc/self/mounts` (to see whether a USB disk is mounted on the host)
    pub mounts: PathBuf,
}

impl Default for UsbHost {
    fn default() -> Self {
        Self { sysfs: "/sys/bus/usb/devices".into(), devfs: "/dev/bus/usb".into(), mounts: "/proc/self/mounts".into() }
    }
}

/// Host USB devices (real sysfs), hubs excluded, sorted by port path. Empty off Linux.
pub fn list() -> Vec<UsbDevice> {
    UsbHost::default().list()
}

fn read_trim(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn read_hex8(p: &Path) -> u8 {
    read_trim(p).and_then(|s| u8::from_str_radix(&s, 16).ok()).unwrap_or(0)
}

/// Read/write access check as the current user (what QEMU will need).
#[cfg(unix)]
fn can_rw(p: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    extern "C" {
        fn access(path: *const std::os::raw::c_char, mode: std::os::raw::c_int) -> std::os::raw::c_int;
    }
    const R_OK: std::os::raw::c_int = 4;
    const W_OK: std::os::raw::c_int = 2;
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else { return false };
    // SAFETY: `c` is a valid NUL-terminated string that outlives the call; access() only reads it.
    unsafe { access(c.as_ptr(), R_OK | W_OK) == 0 }
}
#[cfg(not(unix))]
fn can_rw(p: &Path) -> bool {
    std::fs::OpenOptions::new().read(true).write(true).open(p).is_ok()
}

impl UsbHost {
    /// Enumerate devices. Root hubs (`usbN`), interfaces (`1-2:1.0`) and hubs (class 09) are skipped.
    pub fn list(&self) -> Vec<UsbDevice> {
        let Ok(rd) = std::fs::read_dir(&self.sysfs) else { return vec![] };
        let mounts = std::fs::read_to_string(&self.mounts).unwrap_or_default();
        let mut v: Vec<UsbDevice> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_str()?.to_string();
                self.read_device(&name, &mounts)
            })
            .collect();
        v.sort_by(|a, b| (a.bus, port_key(&a.port)).cmp(&(b.bus, port_key(&b.port))));
        v
    }

    /// One device by sysfs name ("1-2.3"), if present and not a hub.
    pub fn get(&self, sysfs_name: &str) -> Option<UsbDevice> {
        let mounts = std::fs::read_to_string(&self.mounts).unwrap_or_default();
        self.read_device(sysfs_name, &mounts)
    }

    fn read_device(&self, name: &str, mounts: &str) -> Option<UsbDevice> {
        let (bus, port) = split_port_path(name)?; // skips usbN and interfaces (contain ':')
        let dir = self.sysfs.join(name);
        let vendor = parse_hex16(&read_trim(&dir.join("idVendor"))?)?;
        let product = parse_hex16(&read_trim(&dir.join("idProduct"))?)?;
        let class = read_hex8(&dir.join("bDeviceClass"));
        if class == 0x09 {
            return None;
        }
        let devnum: u32 = read_trim(&dir.join("devnum"))?.parse().ok()?;
        let busnum: u32 = read_trim(&dir.join("busnum")).and_then(|s| s.parse().ok()).unwrap_or(bus);
        let mut interfaces = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&dir) {
            let mut names: Vec<String> =
                rd.flatten().filter_map(|e| e.file_name().to_str().map(String::from)).filter(|n| n.starts_with(&format!("{name}:"))).collect();
            names.sort();
            for n in names {
                let d = dir.join(&n);
                interfaces.push(Interface {
                    class: read_hex8(&d.join("bInterfaceClass")),
                    subclass: read_hex8(&d.join("bInterfaceSubClass")),
                    protocol: read_hex8(&d.join("bInterfaceProtocol")),
                    driver: std::fs::read_link(d.join("driver")).ok().and_then(|l| l.file_name()?.to_str().map(String::from)),
                });
            }
        }
        let node = self.devfs.join(format!("{busnum:03}")).join(format!("{devnum:03}"));
        let access = if !node.exists() {
            Some(no_node_reason(&node))
        } else if !can_rw(&node) {
            Some(no_access_reason(&node, vendor, product))
        } else {
            None
        };
        let mut d = UsbDevice {
            bus: busnum,
            port: port.to_string(),
            devnum,
            vendor,
            product,
            manufacturer: read_trim(&dir.join("manufacturer")),
            product_name: read_trim(&dir.join("product")),
            serial: read_trim(&dir.join("serial")),
            speed: read_trim(&dir.join("speed")).unwrap_or_default(),
            class,
            interfaces,
            node,
            access,
            warnings: vec![],
        };
        d.warnings = warnings(&d, &block_devices(&dir), mounts);
        Some(d)
    }
}

/// Numeric sort key for port paths ("2.10" after "2.9").
fn port_key(p: &str) -> Vec<u32> {
    p.split('.').map(|x| x.parse().unwrap_or(0)).collect()
}

/// Block devices (sdb, ...) somewhere below a USB device in sysfs. Symlinks are not followed
/// (sysfs has loops); depth-limited.
fn block_devices(dir: &Path) -> Vec<String> {
    fn walk(d: &Path, depth: u32, out: &mut Vec<String>) {
        if depth > 8 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(d) else { return };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if !ft.is_dir() {
                continue;
            }
            if e.file_name() == "block" {
                if let Ok(b) = std::fs::read_dir(e.path()) {
                    out.extend(b.flatten().filter_map(|x| x.file_name().to_str().map(String::from)));
                }
            } else {
                walk(&e.path(), depth + 1, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, 0, &mut out);
    out.sort();
    out.dedup();
    out
}

/// Mount points of /dev/<disk> and its partitions.
fn mounted(disk: &str, mounts: &str) -> Vec<String> {
    let dev = format!("/dev/{disk}");
    mounts
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let (src, mp) = (f.next()?, f.next()?);
            let rest = src.strip_prefix(&dev)?;
            // /dev/sdb, /dev/sdb1, /dev/nvme0n1p2 — but not /dev/sdbb
            let part = rest.is_empty() || rest.bytes().all(|b| b.is_ascii_digit()) || rest.strip_prefix('p').is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()));
            part.then(|| mp.replace("\\040", " "))
        })
        .collect()
}

fn warnings(d: &UsbDevice, disks: &[String], mounts: &str) -> Vec<Reason> {
    let mut w = Vec::new();
    let kb = d.interfaces.iter().any(|i| i.class == 0x03 && i.protocol == 1);
    let mouse = d.interfaces.iter().any(|i| i.class == 0x03 && i.protocol == 2);
    if kb || mouse {
        let (ru, en) = match (kb, mouse) {
            (true, true) => ("клавиатура/мышь", "keyboard/mouse"),
            (true, false) => ("клавиатура", "keyboard"),
            _ => ("мышь", "mouse"),
        };
        w.push(Reason::new(
            "usb_warn_input",
            format!("Похоже, это {ru} хоста: пока устройство подключено к ВМ, на хосте оно работать не будет. Убедитесь, что у хоста есть другое устройство ввода."),
            format!("This looks like the host's {en}: while it is attached to the VM it stops working on the host. Make sure the host has another input device."),
        ));
    }
    if d.has_iface(0x08) || !disks.is_empty() {
        let mps: Vec<String> = disks.iter().flat_map(|disk| mounted(disk, mounts)).collect();
        if mps.is_empty() {
            w.push(Reason::new(
                "usb_warn_storage",
                "Накопитель: пока он подключён к ВМ, хост его не видит.",
                "Storage device: the host cannot see it while it is attached to the VM.",
            ));
        } else {
            let list = mps.join(", ");
            w.push(Reason::new(
                "usb_warn_storage_mounted",
                format!("Накопитель смонтирован на хосте ({list}): подключение к ВМ может повредить данные. Сначала безопасно извлеките его на хосте."),
                format!("The storage device is mounted on the host ({list}): attaching it to the VM may corrupt data. Safely eject it on the host first."),
            ));
        }
    }
    if d.interfaces.iter().any(|i| i.class == 0xe0 && i.subclass == 0x01 && i.protocol == 0x01) || d.class == 0xe0 {
        w.push(Reason::new(
            "usb_warn_bluetooth",
            "Bluetooth-адаптер хоста: Bluetooth-устройства хоста (наушники, клавиатура) отключатся, пока он подключён к ВМ.",
            "The host's Bluetooth adapter: host Bluetooth devices (headphones, keyboard) disconnect while it is attached to the VM.",
        ));
    }
    w
}

/// Host-side hotplug: what appeared / disappeared between two enumerations (by port path + id).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HostChanges {
    pub added: Vec<UsbDevice>,
    pub removed: Vec<UsbDevice>,
}

pub fn diff(prev: &[UsbDevice], now: &[UsbDevice]) -> HostChanges {
    let key = |d: &UsbDevice| (d.sysfs_name(), d.vendor, d.product, d.devnum);
    let has = |list: &[UsbDevice], d: &UsbDevice| list.iter().any(|x| key(x) == key(d));
    HostChanges {
        added: now.iter().filter(|d| !has(prev, d)).cloned().collect(),
        removed: prev.iter().filter(|d| !has(now, d)).cloned().collect(),
    }
}

// ---------------------------------------------------------------------------------------------
// QEMU argv (start)
// ---------------------------------------------------------------------------------------------

/// `-device usb-host` args for `cfg.usb` against the real host (builder.rs). No sysfs access when
/// the list is empty.
pub fn start_args(cfg: &VmConfig, notes: &mut Vec<Reason>) -> Vec<String> {
    if cfg.usb.is_empty() {
        return vec![];
    }
    if !cfg!(target_os = "linux") {
        notes.push(Reason::new(
            "usb_unsupported",
            "Проброс USB-устройств пока работает только в Linux — устройства не подключены.",
            "USB passthrough only works on Linux for now — devices were not attached.",
        ));
        return vec![];
    }
    start_args_with(&cfg.usb, &list(), notes)
}

/// Pure part of [`start_args`]: missing or inaccessible devices are skipped with a note.
pub fn start_args_with(entries: &[UsbPassthrough], host: &[UsbDevice], notes: &mut Vec<Reason>) -> Vec<String> {
    let mut a = Vec::new();
    let mut ids = Vec::new();
    let mut used: Vec<String> = Vec::new(); // port paths already taken by an earlier entry
    for e in entries {
        let id = e.qemu_id();
        if ids.contains(&id) {
            continue;
        }
        let found: Vec<&UsbDevice> = host.iter().filter(|d| d.matches(e) && !used.contains(&d.sysfs_name())).collect();
        let Some(&d) = found.first() else {
            notes.push(Reason::new(
                "usb_missing",
                format!("USB-устройство «{}» ({}) не подключено к компьютеру — ВМ запущена без него.", e.label(), e.id_str()),
                format!("USB device \"{}\" ({}) is not plugged in — the VM started without it.", e.label(), e.id_str()),
            ));
            continue;
        };
        if let Some(r) = &d.access {
            notes.push(Reason::new(
                "usb_skipped",
                format!("USB-устройство «{}» не подключено. {}", e.label(), r.ru),
                format!("USB device \"{}\" was not attached. {}", e.label(), r.en),
            ));
            continue;
        }
        // Bind to the port when asked to, or when several identical devices are plugged in
        // (vendor:product alone would let QEMU grab any of them).
        let bind = e.port.is_some() || found.len() > 1;
        if e.port.is_none() && found.len() > 1 {
            notes.push(Reason::new(
                "usb_ambiguous",
                format!("Подключено несколько устройств {} — к ВМ подключено то, что в порту {}.", e.id_str(), d.sysfs_name()),
                format!("Several {} devices are plugged in — the one in port {} was attached to the VM.", e.id_str(), d.sysfs_name()),
            ));
        }
        let mut dev = format!("usb-host,id={id},bus={BUS},vendorid=0x{:04x},productid=0x{:04x}", e.vendor, e.product);
        if bind {
            dev.push_str(&format!(",hostbus={},hostport={}", d.bus, d.port));
        }
        a.push("-device".to_string());
        a.push(dev);
        ids.push(id);
        used.push(d.sysfs_name());
    }
    a
}

// ---------------------------------------------------------------------------------------------
// Live attach / detach (QMP)
// ---------------------------------------------------------------------------------------------

/// A passed-through device of a running VM (read back from QEMU's QOM tree).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attached {
    /// QEMU id (`usbh-…`).
    pub id: String,
    pub vendor: u16,
    pub product: u16,
    /// Bound host port path ("1-2.3"), `None` = any port.
    pub port: Option<String>,
    /// The host device is connected to the guest right now (false: unplugged / not openable).
    pub attached: bool,
}

/// What the UI shows for an attached device.
#[derive(Debug, Clone, PartialEq)]
pub enum LinkState {
    /// Passed through and working.
    Connected,
    /// Not plugged into the host; QEMU re-attaches it when it is plugged back in.
    Unplugged,
    /// Plugged in but QEMU could not take it (permission, used by another VM, ...).
    Blocked(Reason),
}

impl Attached {
    pub fn matches(&self, d: &UsbDevice) -> bool {
        self.vendor == d.vendor && self.product == d.product && self.port.as_deref().is_none_or(|p| p == d.sysfs_name())
    }
    pub fn id_str(&self) -> String {
        format!("{:04x}:{:04x}", self.vendor, self.product)
    }
    /// Unplug/replug detection: combine QEMU's `attached` with the host enumeration.
    pub fn state(&self, host: &[UsbDevice]) -> LinkState {
        if self.attached {
            return LinkState::Connected;
        }
        match host.iter().find(|d| self.matches(d)) {
            None => LinkState::Unplugged,
            Some(d) => LinkState::Blocked(d.access.clone().unwrap_or_else(|| {
                Reason::new(
                    "usb_busy",
                    "Устройство подключено к хосту, но QEMU не смог его захватить (возможно, оно занято другой ВМ). Переподключите устройство.",
                    "The device is plugged in but QEMU could not claim it (it may be used by another VM). Replug the device.",
                )
            })),
        }
    }
}

impl LinkState {
    pub fn reason(&self) -> Reason {
        match self {
            LinkState::Connected => Reason::new("usb_connected", "Подключено к ВМ", "Attached to the VM"),
            LinkState::Unplugged => Reason::new(
                "usb_unplugged",
                "Отключено от компьютера — подключится к ВМ снова, как только вы его вставите",
                "Unplugged — it re-attaches to the VM as soon as you plug it back in",
            ),
            LinkState::Blocked(r) => r.clone(),
        }
    }
}

fn qom_get(q: &mut Qmp, path: &str, prop: &str) -> std::io::Result<Value> {
    q.execute_timeout("qom-get", json!({ "path": path, "property": prop }), QMP_FAST)
}

/// `usb-host` devices with our id prefix (`/machine/peripheral`).
pub fn qmp_list(q: &mut Qmp) -> std::io::Result<Vec<Attached>> {
    let items = q.execute_timeout("qom-list", json!({ "path": "/machine/peripheral" }), QMP_FAST)?;
    let mut v = Vec::new();
    for it in items.as_array().into_iter().flatten() {
        let (Some(name), Some(ty)) = (it["name"].as_str(), it["type"].as_str()) else { continue };
        if !name.starts_with(ID_PREFIX) || ty != "child<usb-host>" {
            continue;
        }
        let path = format!("/machine/peripheral/{name}");
        let num = |q: &mut Qmp, p: &str| qom_get(q, &path, p).ok().and_then(|x| x.as_u64()).unwrap_or(0);
        let vendor = num(q, "vendorid") as u16;
        let product = num(q, "productid") as u16;
        let bus = num(q, "hostbus");
        let hostport = qom_get(q, &path, "hostport").ok().and_then(|x| x.as_str().map(String::from)).unwrap_or_default();
        let attached = qom_get(q, &path, "attached").ok().and_then(|x| x.as_bool()).unwrap_or(false);
        let port = (bus != 0 && !hostport.is_empty()).then(|| format!("{bus}-{hostport}"));
        v.push(Attached { id: name.to_string(), vendor, product, port, attached });
    }
    v.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(v)
}

/// QMP `device_add` arguments for a live attach of `d` (bound to its port).
pub fn device_add_args(d: &UsbDevice) -> Value {
    json!({
        "driver": "usb-host",
        "id": d.qemu_id(),
        "bus": BUS,
        "vendorid": d.vendor,
        "productid": d.product,
        "hostbus": d.bus,
        "hostport": d.port,
    })
}

fn map_qmp_err(e: std::io::Error) -> Reason {
    let m = e.to_string();
    let low = m.to_lowercase();
    if low.contains("no free ports") || low.contains("free port") {
        Reason::new(
            "usb_no_ports",
            "У USB-контроллера ВМ не осталось свободных портов — отключите другое устройство.",
            "The VM's USB controller has no free ports left — detach another device.",
        )
    } else if low.contains("duplicate") {
        Reason::new("usb_already", "Это устройство уже подключено к ВМ.", "This device is already attached to the VM.")
    } else if low.contains("not found") {
        Reason::new("usb_not_attached", "Устройство уже отключено от ВМ.", "The device is no longer attached to the VM.")
    } else {
        Reason::new("usb_qmp", format!("QEMU: {m}"), format!("QEMU: {m}"))
    }
}

/// Checks before a live attach; `confirmed` = the user accepted the device's warnings.
pub fn check_attach(d: &UsbDevice, attached: &[Attached], confirmed: bool) -> Result<(), Reason> {
    if attached.iter().any(|a| a.matches(d) || a.id == d.qemu_id()) {
        return Err(Reason::new("usb_already", "Это устройство уже подключено к ВМ.", "This device is already attached to the VM."));
    }
    if let Some(r) = &d.access {
        return Err(r.clone());
    }
    if !confirmed {
        if let Some(w) = d.warnings.first() {
            return Err(w.clone());
        }
    }
    Ok(())
}

/// Live attach through an open QMP connection. Returns the QEMU id.
pub fn qmp_attach(q: &mut Qmp, d: &UsbDevice, confirmed: bool) -> Result<String, Reason> {
    let attached = qmp_list(q).map_err(map_qmp_err)?;
    check_attach(d, &attached, confirmed)?;
    q.execute_timeout("device_add", device_add_args(d), QMP_FAST).map_err(map_qmp_err)?;
    Ok(d.qemu_id())
}

/// Live detach; waits (≤ 3 s) until QEMU dropped the device so the id can be reused at once.
pub fn qmp_detach(q: &mut Qmp, id: &str) -> Result<(), Reason> {
    if !id.starts_with(ID_PREFIX) {
        return Err(Reason::new("usb_not_ours", "Это не проброшенное USB-устройство.", "This is not a passed-through USB device."));
    }
    q.execute_timeout("device_del", json!({ "id": id }), QMP_FAST).map_err(map_qmp_err)?;
    let deadline = Instant::now() + QMP_FAST;
    while Instant::now() < deadline {
        match qmp_list(q) {
            Ok(l) if !l.iter().any(|a| a.id == id) => return Ok(()),
            Ok(_) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(map_qmp_err(e)),
        }
    }
    Err(Reason::new("usb_detach_timeout", "QEMU не отключил устройство вовремя.", "QEMU did not detach the device in time."))
}

impl Manager {
    /// Passed-through devices of a running VM.
    pub fn usb_attached(&self, id: &str) -> Result<Vec<Attached>, Reason> {
        self.with_qmp(id, qmp_list).map_err(Reason::other)?.map_err(map_qmp_err)
    }

    /// Attach a host device to a running VM now (not saved to the config). The device is
    /// re-read from sysfs first, so a stale list entry cannot attach something else. Returns
    /// the device's warning (code `usb_warn_*`) until called with `confirmed = true`.
    pub fn usb_attach(&self, id: &str, dev: &UsbDevice, confirmed: bool) -> Result<String, Reason> {
        let host = UsbHost::default();
        let fresh = host.get(&dev.sysfs_name()).filter(|d| d.vendor == dev.vendor && d.product == dev.product).ok_or_else(|| {
            Reason::new(
                "usb_missing",
                format!("USB-устройство «{}» ({}) не найдено — оно отключено?", dev.label(), dev.id_str()),
                format!("USB device \"{}\" ({}) was not found — is it unplugged?", dev.label(), dev.id_str()),
            )
        })?;
        self.with_qmp(id, |q| qmp_attach(q, &fresh, confirmed)).map_err(Reason::other)?
    }

    /// Detach a passed-through device (QEMU id from `usb_attached`) from a running VM.
    pub fn usb_detach(&self, id: &str, qemu_id: &str) -> Result<(), Reason> {
        self.with_qmp(id, |q| qmp_detach(q, qemu_id)).map_err(Reason::other)?
    }
}

// ---------------------------------------------------------------------------------------------
// UI rows
// ---------------------------------------------------------------------------------------------

/// One line of the USB list in the VM settings: host devices, config entries and live
/// attachments merged.
#[derive(Debug, Clone, PartialEq)]
pub struct UsbRow {
    /// The host device, `None` = configured or attached but not plugged in.
    pub device: Option<UsbDevice>,
    pub label: String,
    /// "046d:c52b"
    pub id_str: String,
    /// Port path ("1-2.3") of the host device or of the config/attachment binding.
    pub port: Option<String>,
    /// Index into `VmConfig::usb` ("attach at start" checkbox), if configured.
    pub config: Option<usize>,
    /// Live attachment of the running VM.
    pub live: Option<Attached>,
    /// Status line (connected / unplugged / no access / warning / free).
    pub status: Reason,
}

/// Merge host devices, `cfg_usb` and (VM running) the live attachments into UI rows.
pub fn rows(host: &[UsbDevice], cfg_usb: &[UsbPassthrough], live: Option<&[Attached]>) -> Vec<UsbRow> {
    let live = live.unwrap_or(&[]);
    let mut used_cfg = vec![false; cfg_usb.len()];
    let mut used_live = vec![false; live.len()];
    let mut out = Vec::new();
    for d in host {
        let ci = cfg_usb.iter().enumerate().position(|(i, c)| !used_cfg[i] && d.matches(c));
        let li = live.iter().enumerate().position(|(i, a)| !used_live[i] && a.matches(d));
        if let Some(i) = ci {
            used_cfg[i] = true;
        }
        if let Some(i) = li {
            used_live[i] = true;
        }
        let la = li.map(|i| live[i].clone());
        let status = match (&la, &d.access) {
            (Some(a), _) => a.state(host).reason(),
            (None, Some(r)) => r.clone(),
            (None, None) => d.warnings.first().cloned().unwrap_or_else(|| d.kind()),
        };
        out.push(UsbRow { device: Some(d.clone()), label: d.label(), id_str: d.id_str(), port: Some(d.sysfs_name()), config: ci, live: la, status });
    }
    for a in live.iter().zip(&used_live).filter(|(_, u)| !**u).map(|(a, _)| a) {
        let ci = cfg_usb.iter().enumerate().position(|(j, c)| !used_cfg[j] && c.qemu_id() == a.id);
        if let Some(j) = ci {
            used_cfg[j] = true;
        }
        let label = ci.map(|j| cfg_usb[j].label()).unwrap_or_else(|| a.id_str());
        out.push(UsbRow { device: None, label, id_str: a.id_str(), port: a.port.clone(), config: ci, live: Some(a.clone()), status: a.state(host).reason() });
    }
    for (i, c) in cfg_usb.iter().enumerate().filter(|(i, _)| !used_cfg[*i]) {
        out.push(UsbRow {
            device: None,
            label: c.label(),
            id_str: c.id_str(),
            port: c.port.clone(),
            config: Some(i),
            live: None,
            status: Reason::new("usb_absent", "Не подключено к компьютеру", "Not plugged in"),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Tree(PathBuf);
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn w(p: &Path, s: &str) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, format!("{s}\n")).unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    fn dev(t: &Path, name: &str, vid: &str, pid: &str, class: &str, devnum: u32, names: Option<(&str, &str)>, ifaces: &[(&str, &str, &str, &str)]) {
        let s = t.join("sys").join(name);
        let bus = name.split('-').next().unwrap();
        w(&s.join("idVendor"), vid);
        w(&s.join("idProduct"), pid);
        w(&s.join("bDeviceClass"), class);
        w(&s.join("busnum"), bus);
        w(&s.join("devnum"), &devnum.to_string());
        w(&s.join("speed"), "480");
        if let Some((m, p)) = names {
            w(&s.join("manufacturer"), m);
            w(&s.join("product"), p);
        }
        for (i, (c, sc, pr, drv)) in ifaces.iter().enumerate() {
            let d = s.join(format!("{name}:1.{i}"));
            w(&d.join("bInterfaceClass"), c);
            w(&d.join("bInterfaceSubClass"), sc);
            w(&d.join("bInterfaceProtocol"), pr);
            fs::create_dir_all(t.join("drivers").join(drv)).unwrap();
            #[cfg(unix)]
            std::os::unix::fs::symlink(t.join("drivers").join(drv), d.join("driver")).unwrap();
            // real sysfs also lists interfaces at the top level
            #[cfg(unix)]
            std::os::unix::fs::symlink(&d, t.join("sys").join(format!("{name}:1.{i}"))).unwrap();
        }
        let node = t.join("dev").join(format!("{:03}", bus.parse::<u32>().unwrap())).join(format!("{devnum:03}"));
        w(&node, "");
    }

    fn chmod(p: &Path, mode: u32) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
        }
    }

    fn is_root() -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            fs::metadata("/proc/self").map(|m| m.uid() == 0).unwrap_or(false)
        }
        #[cfg(not(unix))]
        false
    }

    /// Fake host: root hub, keyboard receiver, hub with a mounted USB disk and a nameless
    /// webcam behind it, Bluetooth adapter without access.
    fn fake() -> (Tree, UsbHost) {
        let t = std::env::temp_dir().join(format!("vmforge-usb-test-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = fs::remove_dir_all(&t);
        // root hub
        let s = t.join("sys/usb1");
        w(&s.join("idVendor"), "1d6b");
        w(&s.join("idProduct"), "0002");
        w(&s.join("bDeviceClass"), "09");
        dev(&t, "1-1", "046d", "c53f", "00", 2, Some(("Logitech", "USB Receiver")), &[("03", "01", "01", "usbhid"), ("03", "01", "02", "usbhid")]);
        dev(&t, "1-2", "05e3", "0610", "09", 3, Some(("GenesysLogic", "USB2.1 Hub")), &[("09", "00", "00", "hub")]);
        dev(&t, "1-2.10", "0781", "5581", "00", 5, Some(("SanDisk", "SanDisk Ultra")), &[("08", "06", "50", "usb-storage")]);
        let blk = t.join("sys/1-2.10/1-2.10:1.0/host6/target6:0:0/6:0:0:0/block/sdb/sdb1");
        fs::create_dir_all(&blk).unwrap();
        dev(&t, "1-2.9", "3277", "0036", "ef", 4, None, &[("0e", "01", "00", "uvcvideo")]);
        dev(&t, "1-10", "8087", "0033", "e0", 6, None, &[("e0", "01", "01", "btusb")]);
        chmod(&t.join("dev/001/006"), 0o444);
        w(&t.join("mounts"), "/dev/nvme0n1p2 / btrfs rw 0 0\n/dev/sdb1 /run/media/u/My\\040Disk vfat rw 0 0\n/dev/sdbb1 /x ext4 rw 0 0");
        let host = UsbHost { sysfs: t.join("sys"), devfs: t.join("dev"), mounts: t.join("mounts") };
        (Tree(t), host)
    }

    #[test]
    fn enumerates_fake_sysfs() {
        let (_t, host) = fake();
        let l = host.list();
        let names: Vec<String> = l.iter().map(|d| d.sysfs_name()).collect();
        // hubs, root hubs and interfaces skipped; numeric port order (2.9 before 2.10, 2 before 10)
        assert_eq!(names, ["1-1", "1-2.9", "1-2.10", "1-10"]);

        let kb = &l[0];
        assert_eq!((kb.vendor, kb.product, kb.devnum, kb.bus), (0x046d, 0xc53f, 2, 1));
        assert_eq!(kb.label(), "Logitech USB Receiver");
        assert_eq!(kb.id_str(), "046d:c53f");
        assert_eq!(kb.speed_label(), "USB 2.0 · 480 Mbit/s");
        assert_eq!(kb.interfaces[0].driver.as_deref(), Some("usbhid"));
        assert_eq!(kb.access, None);
        assert_eq!(kb.warnings.iter().map(|r| r.code).collect::<Vec<_>>(), ["usb_warn_input"]);
        assert!(kb.warnings[0].en.contains("keyboard/mouse"));
        assert_eq!(kb.kind().code, "hid");

        let cam = &l[1];
        assert_eq!(cam.label(), "Webcam 3277:0036");
        assert!(cam.warnings.is_empty());

        let disk = &l[2];
        assert_eq!(disk.label(), "SanDisk Ultra"); // product already starts with the vendor
        assert_eq!(disk.warnings.len(), 1);
        assert_eq!(disk.warnings[0].code, "usb_warn_storage_mounted");
        assert!(disk.warnings[0].en.contains("/run/media/u/My Disk") && !disk.warnings[0].en.contains("/x"), "{:?}", disk.warnings);

        let bt = &l[3];
        assert_eq!(bt.warnings[0].code, "usb_warn_bluetooth");
        if !is_root() {
            let r = bt.access.as_ref().unwrap();
            assert_eq!(r.code, "usb_no_access");
            assert!(r.en.contains("001/006"));
            assert!(r.en.contains(r#"SUBSYSTEM=="usb", ATTR{idVendor}=="8087", ATTR{idProduct}=="0033", TAG+="uaccess""#), "{}", r.en);
            assert!(r.ru.contains("udev") && r.ru.contains(UDEV_RULE_FILE));
        }

        assert_eq!(host.get("1-2.9").unwrap().product, 0x0036);
        assert!(host.get("1-2").is_none(), "hub");
        assert!(host.get("1-7").is_none());
        // missing device node
        fs::remove_file(host.devfs.join("001/004")).unwrap();
        assert_eq!(host.get("1-2.9").unwrap().access.unwrap().code, "usb_no_node");
        // unmounted storage: milder warning
        fs::write(&host.mounts, "").unwrap();
        assert_eq!(host.get("1-2.10").unwrap().warnings[0].code, "usb_warn_storage");
    }

    #[test]
    fn mounts_match_partitions_only() {
        let m = "/dev/sdb /a x 0 0\n/dev/sdb2 /b x 0 0\n/dev/sdbc1 /c x 0 0\n/dev/nvme1n1p1 /d x 0 0\n/dev/nvme1n1 /e x 0 0";
        assert_eq!(mounted("sdb", m), ["/a", "/b"]);
        assert_eq!(mounted("nvme1n1", m), ["/d", "/e"]);
        assert!(mounted("sdc", m).is_empty());
    }

    #[test]
    fn ids_and_ports() {
        assert_eq!(split_port_path("1-2.3"), Some((1, "2.3")));
        assert_eq!(split_port_path("12-4"), Some((12, "4")));
        for bad in ["usb1", "1-2:1.0", "1-", "1-2..3", "x-1"] {
            assert_eq!(split_port_path(bad), None, "{bad}");
        }
        assert_eq!(qemu_id(0x46d, 0xc52b, None), "usbh-046d-c52b");
        assert_eq!(qemu_id(0x46d, 0xc52b, Some("1-2.3")), "usbh-046d-c52b-1-2.3");
        assert_eq!(parse_hex16("0x046D"), Some(0x046d));
        assert_eq!(parse_hex16("12345"), None);
        assert_eq!(parse_hex16(""), None);
    }

    #[test]
    fn config_toml_roundtrip_and_old_files() {
        let mut c = VmConfig::default();
        c.usb = vec![
            UsbPassthrough { vendor: 0x046d, product: 0xc52b, port: None, name: "Mouse".into() },
            UsbPassthrough { vendor: 0x0781, product: 0x5581, port: Some("1-2.10".into()), name: String::new() },
        ];
        let s = toml::to_string_pretty(&c).unwrap();
        assert!(s.contains("vendor = \"046d\"") && s.contains("port = \"1-2.10\""), "{s}");
        let back: VmConfig = toml::from_str(&s).unwrap();
        assert_eq!(back.usb, c.usb);
        // old vm.toml without the field; integer ids from a hand-edited file
        let old: VmConfig = toml::from_str("name = \"x\"\n").unwrap();
        assert!(old.usb.is_empty());
        let hand: VmConfig = toml::from_str("[[usb]]\nvendor = 1133\nproduct = \"0xC52B\"\n").unwrap();
        assert_eq!((hand.usb[0].vendor, hand.usb[0].product, hand.usb[0].label()), (0x046d, 0xc52b, "046d:c52b".into()));
        assert!(toml::from_str::<VmConfig>("[[usb]]\nvendor = \"zz\"\n").is_err());
    }

    fn fake_dev(port: &str, vid: u16, pid: u16) -> UsbDevice {
        let (bus, p) = split_port_path(port).unwrap();
        UsbDevice {
            bus,
            port: p.into(),
            devnum: 7,
            vendor: vid,
            product: pid,
            manufacturer: None,
            product_name: Some("Thing".into()),
            serial: None,
            speed: "12".into(),
            class: 0,
            interfaces: vec![],
            node: "/dev/null".into(),
            access: None,
            warnings: vec![],
        }
    }

    #[test]
    fn start_argv() {
        let a = fake_dev("1-3", 0x1234, 0x5678);
        let b1 = fake_dev("1-4", 0xaaaa, 0x0001);
        let b2 = fake_dev("2-1.2", 0xaaaa, 0x0001);
        let mut locked = fake_dev("1-5", 0xbbbb, 0x0002);
        locked.access = Some(no_access_reason(Path::new("/dev/bus/usb/001/009"), 0xbbbb, 0x0002));
        let host = vec![a, b1, b2, locked];
        let e = |vid, pid, port: Option<&str>| UsbPassthrough { vendor: vid, product: pid, port: port.map(String::from), name: String::new() };
        let mut notes = vec![];
        let args = start_args_with(
            &[
                e(0x1234, 0x5678, None),
                e(0x1234, 0x5678, None), // duplicate: ignored
                e(0xaaaa, 0x0001, Some("2-1.2")),
                e(0xaaaa, 0x0001, None), // the remaining identical one (1-4)
                e(0xdead, 0xbeef, None), // missing
                e(0xbbbb, 0x0002, None), // no access
            ],
            &host,
            &mut notes,
        );
        assert_eq!(
            args,
            [
                "-device",
                "usb-host,id=usbh-1234-5678,bus=xhci.0,vendorid=0x1234,productid=0x5678",
                "-device",
                "usb-host,id=usbh-aaaa-0001-2-1.2,bus=xhci.0,vendorid=0xaaaa,productid=0x0001,hostbus=2,hostport=1.2",
                "-device",
                "usb-host,id=usbh-aaaa-0001,bus=xhci.0,vendorid=0xaaaa,productid=0x0001",
            ]
        );
        let codes: Vec<&str> = notes.iter().map(|n| n.code).collect();
        assert_eq!(codes, ["usb_missing", "usb_skipped"]);
        assert!(notes[0].en.contains("dead:beef"));
        assert!(notes[1].en.contains("udev"));

        // two identical devices, no port in the config → bound to the first one, with a note
        let mut notes = vec![];
        let args = start_args_with(&[e(0xaaaa, 0x0001, None)], &host, &mut notes);
        assert_eq!(args[1], "usb-host,id=usbh-aaaa-0001,bus=xhci.0,vendorid=0xaaaa,productid=0x0001,hostbus=1,hostport=4");
        assert_eq!(notes[0].code, "usb_ambiguous");

        // empty config: nothing, no notes, no sysfs access
        let mut notes = vec![];
        assert!(start_args(&VmConfig::default(), &mut notes).is_empty() && notes.is_empty());
    }

    #[test]
    fn builder_adds_usb_host_on_the_tablet_controller() {
        let mut c = VmConfig::default();
        c.id = "usb-b".into();
        c.usb = vec![UsbPassthrough { vendor: 0xffff, product: 0xfffe, port: None, name: "Nope".into() }];
        let caps = crate::vm::caps::Caps {
            qemu: "qemu".into(),
            qemu_img: "qemu-img".into(),
            accel: "kvm",
            cpu_model: "host",
            aio: "io_uring",
            ovmf: None,
            ovmf_sb: None,
            swtpm: None,
            display: "gtk",
            vnc: true,
            virgl: false,
            virtio_vga: true,
            audio: "pipewire",
            balloon_fpr: true,
            net: Default::default(),
            perf: Default::default(),
        };
        let p = crate::vm::builder::build(&c, &caps, "io_uring");
        let s = p.args.join(" ");
        assert_eq!(s.matches("qemu-xhci").count(), 1, "one controller for tablet + passthrough");
        assert!(!s.contains("usb-host"), "missing device is skipped");
        if cfg!(target_os = "linux") {
            assert!(p.notes.iter().any(|n| n.code == "usb_missing"), "{:?}", p.notes);
        }
    }

    #[test]
    fn live_checks_states_and_rows() {
        let d = fake_dev("1-3", 0x1234, 0x5678);
        let args = device_add_args(&d);
        assert_eq!(args["id"], "usbh-1234-5678-1-3");
        assert_eq!((args["hostbus"].as_u64(), args["hostport"].as_str(), args["bus"].as_str()), (Some(1), Some("3"), Some(BUS)));
        assert_eq!(args["vendorid"], 0x1234);

        let att = Attached { id: "usbh-1234-5678".into(), vendor: 0x1234, product: 0x5678, port: None, attached: true };
        assert_eq!(check_attach(&d, std::slice::from_ref(&att), true).unwrap_err().code, "usb_already");
        let mut warn = d.clone();
        warn.warnings.push(Reason::new("usb_warn_input", "к", "k"));
        assert_eq!(check_attach(&warn, &[], false).unwrap_err().code, "usb_warn_input");
        assert!(check_attach(&warn, &[], true).is_ok());
        let mut locked = d.clone();
        locked.access = Some(no_access_reason(Path::new("/x"), 1, 2));
        assert_eq!(check_attach(&locked, &[], true).unwrap_err().code, "usb_no_access");

        // unplug / replug detection
        let off = Attached { attached: false, ..att.clone() };
        assert_eq!(att.state(&[]), LinkState::Connected);
        assert_eq!(off.state(&[]), LinkState::Unplugged);
        assert_eq!(off.state(std::slice::from_ref(&locked)).reason().code, "usb_no_access");
        assert_eq!(off.state(std::slice::from_ref(&d)).reason().code, "usb_busy");
        let bound = Attached { port: Some("1-9".into()), ..off.clone() };
        assert_eq!(bound.state(std::slice::from_ref(&d)), LinkState::Unplugged, "other port");

        // host hotplug diff
        let e = fake_dev("1-4", 1, 1);
        let ch = diff(&[d.clone(), e.clone()], &[d.clone()]);
        assert_eq!((ch.added.len(), ch.removed[0].sysfs_name().as_str()), (0, "1-4"));
        let mut replugged = e.clone();
        replugged.devnum = 8; // replug gets a new device number
        let ch = diff(&[e], &[replugged]);
        assert_eq!((ch.added.len(), ch.removed.len()), (1, 1));

        // rows: host device attached live + configured, a configured absent device,
        // a live attachment whose device is unplugged, a free device with a warning
        let cfg = vec![
            UsbPassthrough { vendor: 0x1234, product: 0x5678, port: None, name: "A".into() },
            UsbPassthrough { vendor: 0x9999, product: 0x0001, port: None, name: "Gone".into() },
        ];
        let ghost = Attached { id: "usbh-7777-0001-3-1".into(), vendor: 0x7777, product: 1, port: Some("3-1".into()), attached: false };
        let r = rows(&[d.clone(), warn.clone()], &cfg, Some(&[att.clone(), ghost]));
        assert_eq!(r.len(), 4);
        assert_eq!((r[0].config, r[0].live.as_ref().map(|a| a.id.as_str()), r[0].status.code), (Some(0), Some("usbh-1234-5678"), "usb_connected"));
        // the second identical host device is not double-counted as attached/configured
        assert_eq!((r[1].config, r[1].live.is_none(), r[1].status.code), (None, true, "usb_warn_input"));
        assert_eq!((r[2].device.is_none(), r[2].status.code, r[2].port.as_deref()), (true, "usb_unplugged", Some("3-1")));
        assert_eq!((r[3].label.as_str(), r[3].config, r[3].status.code), ("Gone", Some(1), "usb_absent"));
        // VM off: no live column
        let r = rows(std::slice::from_ref(&d), &cfg, None);
        assert_eq!((r[0].config, r[0].status.code), (Some(0), "usb"));
    }

    #[test]
    fn qemu_errors_are_explained() {
        let e = |m: &str| map_qmp_err(std::io::Error::other(m.to_string())).code;
        assert_eq!(e("Warning: tried to attach usb device usb-host to a bus with no free ports"), "usb_no_ports");
        assert_eq!(e("Duplicate device ID 'usbh-1'"), "usb_already");
        assert_eq!(e("Device 'usbh-1' not found"), "usb_not_attached");
        assert_eq!(e("boom"), "usb_qmp");
    }

    /// Real QEMU, never touching a real host USB device: the configured device (ffff:fffe, an id
    /// no real device uses) is missing at start → skipped with a note; a live usb-host for it is
    /// accepted by QEMU but stays unattached (→ "unplugged" state); detach works; attaching a
    /// device that is not plugged in is refused before QEMU sees it.
    /// XDG_DATA_HOME=<tmp> XDG_RUNTIME_DIR=/tmp/vuX cargo test --bin vmforge real_qemu_usb -- --ignored
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore]
    fn real_qemu_usb() {
        let tmp = std::env::temp_dir();
        let data = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from);
        let rt = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
        let in_tmp = |p: &Option<PathBuf>| p.as_ref().is_some_and(|p| p.starts_with(&tmp) || p.starts_with("/tmp"));
        if !in_tmp(&data) || !in_tmp(&rt) {
            eprintln!("real_qemu_usb refused: XDG_DATA_HOME and XDG_RUNTIME_DIR must be temp dirs");
            return;
        }
        const FAKE_V: u16 = 0xffff;
        const FAKE_P: u16 = 0xfffe;
        assert!(!list().iter().any(|d| d.vendor == FAKE_V), "a real device uses the test id — refusing");

        let mut caps = crate::vm::caps::Caps::probe().unwrap();
        caps.display = "none";
        let m = Manager::new(caps);
        struct Off(Manager);
        impl Drop for Off {
            fn drop(&mut self) {
                self.0.shutdown_all();
            }
        }
        let _off = Off(m.clone());
        let mut c = VmConfig::new("usb-test");
        c.disk_gb = 1;
        c.ram_mb = 256;
        c.balloon = false;
        c.uefi = false;
        c.guest = crate::vm::config::GuestKind::Other;
        c.display = crate::vm::config::DisplayMode::Window;
        c.usb = vec![UsbPassthrough { vendor: FAKE_V, product: FAKE_P, port: None, name: "Fake".into() }];
        m.create(&c).unwrap();
        let notes = m.start(&c).unwrap();
        assert!(notes.iter().any(|n| n.code == "usb_missing"), "{notes:?}");
        assert!(m.usb_attached(&c.id).unwrap().is_empty());

        // QEMU-side: a usb-host waiting for a device that never appears (vid:pid only — no
        // bus/port, so it can never match anything else on this host).
        let id = qemu_id(FAKE_V, FAKE_P, None);
        m.with_qmp(&c.id, |q| {
            q.execute(
                "device_add",
                json!({ "driver": "usb-host", "id": id, "bus": BUS, "vendorid": FAKE_V, "productid": FAKE_P }),
            )
        })
        .unwrap()
        .unwrap();
        let l = m.usb_attached(&c.id).unwrap();
        assert_eq!(l, [Attached { id: id.clone(), vendor: FAKE_V, product: FAKE_P, port: None, attached: false }]);
        assert_eq!(l[0].state(&list()), LinkState::Unplugged);
        // duplicate id → explained
        let dup = m
            .with_qmp(&c.id, |q| q.execute("device_add", json!({ "driver": "usb-host", "id": id, "bus": BUS, "vendorid": FAKE_V, "productid": FAKE_P })))
            .unwrap()
            .unwrap_err();
        assert_eq!(map_qmp_err(dup).code, "usb_already");
        m.usb_detach(&c.id, &id).unwrap();
        assert!(m.usb_attached(&c.id).unwrap().is_empty());
        assert_eq!(m.usb_detach(&c.id, &id).unwrap_err().code, "usb_not_attached");
        assert_eq!(m.usb_detach(&c.id, "balloon0").unwrap_err().code, "usb_not_ours");

        // a device that is not plugged in is refused before QEMU sees it
        let ghost = UsbDevice { bus: 99, port: "9".into(), ..fake_dev("99-9", FAKE_V, FAKE_P) };
        assert_eq!(m.usb_attach(&c.id, &ghost, true).unwrap_err().code, "usb_missing");
        assert!(m.usb_attached(&c.id).unwrap().is_empty());

        m.force_off(&c.id).unwrap();
        assert!(m.usb_attached(&c.id).is_err());
        m.delete(&c).unwrap();
    }
}
