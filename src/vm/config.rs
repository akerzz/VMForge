//! Persistent VM definition (TOML on disk).

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum GuestKind {
    Windows,
    #[default]
    Linux,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum GpuMode {
    None,
    #[default]
    Virtio3d,
    Passthrough,
}

/// Where the guest screen is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DisplayMode {
    /// Inside the VMForge window (QEMU VNC server on a unix socket, see `vnc_socket()`).
    #[default]
    InApp,
    /// Separate QEMU window (gtk/sdl/cocoa), as in stage 2.
    Window,
}

/// Guest network backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum NetMode {
    /// Best available: bridge (tap + vhost-net) if configured, else passt, else user (slirp).
    #[default]
    Auto,
    /// QEMU user-mode networking (slirp): always works, slowest.
    User,
    /// passt: unprivileged, faster than slirp.
    Passt,
    /// tap on a host bridge via qemu-bridge-helper, with vhost-net when available.
    Bridge,
}

/// Every field has a default so vm.toml files written by older versions keep loading.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VmConfig {
    /// Directory name under `vms_root()`. Overwritten with the real dir name on load.
    pub id: String,
    pub name: String,
    pub os_label: String,
    pub guest: GuestKind,
    pub cpus: u32,
    pub ram_mb: u32,
    pub balloon: bool,
    pub disk_gb: u32,
    pub iso: Option<PathBuf>,
    pub uefi: bool,
    pub secure_boot: bool,
    pub tpm: bool,
    pub virtio_win_iso: Option<PathBuf>,
    pub gpu: GpuMode,
    pub vram_mb: u32,
    pub display: DisplayMode,
    /// Balloon target (guest-visible RAM) in MB; `None` = full `ram_mb`. Applied live and at start.
    pub balloon_target_mb: Option<u32>,
    /// Stage 4: network backend (see vm::net).
    pub net: NetMode,
    /// Host bridge for `NetMode::Bridge` (via qemu-bridge-helper, must be allowed in /etc/qemu/bridge.conf).
    pub net_bridge: String,
    /// Stage 4: CPU time cap in percent of the VM's vCPUs (100 = no cap), enforced by vm::placement.
    pub cpu_cap_percent: u32,
    /// Stage 4: pin each vCPU thread to its own physical performance core (vm::placement).
    /// Off by default: the scheduler already keeps busy vCPUs on P-cores (bench: 99.4 % of the
    /// time), so pinning gains nothing there (tools/bench/results/2026-12-10-baseline.md).
    pub pin_vcpus: bool,
    /// Stage 4: back guest RAM with hugepages when available (vm::perf), falls back to THP.
    pub hugepages: bool,
    /// Stage 4: spread the virtio-blk queues over min(vCPUs, 4) iothreads (`iothread-vq-mapping`)
    /// instead of one. Only pays off at queue depth ≥ 8 (bench: rand write QD8 +46 %, rand read
    /// +10 %, equal at QD1), so it is opt-in for disk-heavy guests.
    pub disk_multi_iothread: bool,
    /// Stage 5: host USB devices attached at start (vm::usb); missing ones are skipped with a note.
    #[serde(default)]
    pub usb: Vec<super::usb::UsbPassthrough>,
    /// Stage 5: host PCI devices passed through with VFIO (vm::vfio). Only devices the admin
    /// already bound to vfio-pci; the ids detect a device that moved to another address.
    #[serde(default)]
    pub pci_passthrough: Vec<super::vfio::PciPassthrough>,
    /// Stage 5: shared folders host → guest (vm::share: virtio-fs, virtio-9p fallback).
    #[serde(default)]
    pub shares: Vec<super::share::Share>,
}

impl Default for VmConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            os_label: String::new(),
            guest: GuestKind::Linux,
            cpus: 2,
            ram_mb: 4096,
            balloon: true,
            disk_gb: 32,
            iso: None,
            uefi: true,
            secure_boot: false,
            tpm: false,
            virtio_win_iso: None,
            gpu: GpuMode::Virtio3d,
            vram_mb: 128,
            display: DisplayMode::InApp,
            balloon_target_mb: None,
            net: NetMode::Auto,
            net_bridge: "virbr0".into(),
            cpu_cap_percent: 100,
            pin_vcpus: false,
            hugepages: false,
            disk_multi_iothread: false,
            usb: Vec::new(),
            pci_passthrough: Vec::new(),
            shares: Vec::new(),
        }
    }
}

impl VmConfig {
    /// New config with a unique id (unique on disk and among configs created by this process
    /// that have not been saved yet).
    pub fn new(name: &str) -> Self {
        Self { id: unique_id(name, &vms_root()), name: name.into(), ..Default::default() }
    }

    pub fn dir(&self) -> PathBuf {
        vms_root().join(&self.id)
    }
    pub fn disk(&self) -> PathBuf {
        self.dir().join("disk.qcow2")
    }
    /// Per-VM directory for sockets. Lives in $XDG_RUNTIME_DIR because unix socket paths are
    /// limited to 107 bytes and the data dir can be arbitrarily deep.
    pub fn run_dir(&self) -> PathBuf {
        runtime_root().join(&self.id)
    }
    pub fn qmp_socket(&self) -> PathBuf {
        self.run_dir().join("qmp.sock")
    }
    /// QEMU VNC server socket used by the in-app screen (`DisplayMode::InApp`).
    pub fn vnc_socket(&self) -> PathBuf {
        self.run_dir().join("vnc.sock")
    }
    pub fn tpm_socket(&self) -> PathBuf {
        self.run_dir().join("swtpm.sock")
    }
    pub fn efi_vars(&self) -> PathBuf {
        self.dir().join("efivars.fd")
    }
    pub fn tpm_dir(&self) -> PathBuf {
        self.dir().join("tpm")
    }
    /// QEMU stderr of the last run.
    pub fn log(&self) -> PathBuf {
        self.dir().join("qemu.log")
    }

    pub fn save(&self) -> std::io::Result<()> {
        if self.id.is_empty() {
            return Err(std::io::Error::other("VM id is empty"));
        }
        std::fs::create_dir_all(self.dir())?;
        let s = toml::to_string_pretty(self).map_err(std::io::Error::other)?;
        let tmp = self.dir().join("vm.toml.tmp");
        std::fs::write(&tmp, s)?;
        std::fs::rename(tmp, self.dir().join("vm.toml"))
    }

    pub fn load(dir: &Path) -> std::io::Result<Self> {
        let s = std::fs::read_to_string(dir.join("vm.toml"))?;
        let mut c: Self = toml::from_str(&s).map_err(std::io::Error::other)?;
        // The directory is the source of truth for the id (dir may have been copied/renamed).
        if let Some(n) = dir.file_name().and_then(|n| n.to_str()) {
            c.id = n.to_string();
        }
        if c.name.is_empty() {
            c.name = c.id.clone();
        }
        c.normalize();
        Ok(c)
    }

    /// Clamp values a hand-edited or old vm.toml may carry into what the builder accepts.
    pub fn normalize(&mut self) {
        self.cpus = self.cpus.max(1);
        self.ram_mb = self.ram_mb.max(64);
        self.disk_gb = self.disk_gb.max(1);
        self.vram_mb = self.vram_mb.clamp(16, 512);
        if !self.uefi {
            self.secure_boot = false;
        }
        self.net_bridge = self.net_bridge.trim().to_string();
        // 0 (hand-edited) means "no cap"; anything else lands in the UI range 10..=100
        self.cpu_cap_percent = if self.cpu_cap_percent == 0 { 100 } else { self.cpu_cap_percent.clamp(10, 100) };
        // a target at/above the RAM size means "no ballooning"
        self.balloon_target_mb = self.balloon_target_mb.filter(|&t| t < self.ram_mb).map(|t| t.max(64));
    }

    /// Guest RAM the balloon should leave (MB), or `None` for the full `ram_mb`.
    pub fn balloon_target(&self) -> Option<u32> {
        self.balloon_target_mb.filter(|&t| self.balloon && t < self.ram_mb)
    }
}

/// `~/.local/share/vmforge` (app data root; shared files like a downloaded virtio-win.iso live here).
pub fn data_root() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("vmforge")
}

/// `data_root()/vms`. Note: `vms_root().join("../x")` only resolves if `vms/` exists — use `data_root()`.
pub fn vms_root() -> PathBuf {
    data_root().join("vms")
}

/// Root for runtime sockets: $XDG_RUNTIME_DIR/vmforge, else /tmp/vmforge-<uid>.
pub fn runtime_root() -> PathBuf {
    if let Some(d) = std::env::var_os("XDG_RUNTIME_DIR").filter(|s| !s.is_empty()) {
        return PathBuf::from(d).join("vmforge");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(0);
        std::env::temp_dir().join(format!("vmforge-{uid}"))
    }
    #[cfg(not(unix))]
    std::env::temp_dir().join("vmforge")
}

pub fn load_all() -> Vec<VmConfig> {
    let Ok(rd) = std::fs::read_dir(vms_root()) else { return vec![] };
    let mut v: Vec<_> = rd.flatten().filter_map(|e| VmConfig::load(&e.path()).ok()).collect();
    v.sort_by_key(|c| c.name.to_lowercase());
    v
}

/// Ids handed out by this process (so two unsaved configs never share an id).
static RESERVED: Mutex<Option<HashSet<String>>> = Mutex::new(None);

fn unique_id(name: &str, root: &Path) -> String {
    let base = slug(name);
    let mut guard = RESERVED.lock().unwrap_or_else(|e| e.into_inner());
    let reserved = guard.get_or_insert_with(HashSet::new);
    let mut id = base.clone();
    let mut n = 2;
    while reserved.contains(&id) || root.join(&id).exists() {
        id = format!("{base}-{n}");
        n += 1;
    }
    reserved.insert(id.clone());
    id
}

fn translit(c: char) -> Option<&'static str> {
    const RU: &[(char, &str)] = &[
        ('а', "a"), ('б', "b"), ('в', "v"), ('г', "g"), ('д', "d"), ('е', "e"), ('ё', "e"), ('ж', "zh"),
        ('з', "z"), ('и', "i"), ('й', "y"), ('к', "k"), ('л', "l"), ('м', "m"), ('н', "n"), ('о', "o"),
        ('п', "p"), ('р', "r"), ('с', "s"), ('т', "t"), ('у', "u"), ('ф', "f"), ('х', "h"), ('ц', "ts"),
        ('ч', "ch"), ('ш', "sh"), ('щ', "sch"), ('ъ', ""), ('ы', "y"), ('ь', ""), ('э', "e"), ('ю', "yu"),
        ('я', "ya"), ('і', "i"), ('ї', "yi"), ('є', "ye"), ('ґ', "g"), ('ў', "u"),
    ];
    let lc = c.to_lowercase().next()?;
    RU.iter().find(|(k, _)| *k == lc).map(|(_, v)| *v)
}

/// ASCII, filesystem- and QEMU-safe id: [a-z0-9-], at most 40 chars. Cyrillic is transliterated;
/// names with nothing usable get a stable hash suffix instead of all collapsing to "vm".
fn slug(name: &str) -> String {
    let mut s = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            s.push(c.to_ascii_lowercase());
        } else if let Some(t) = translit(c) {
            s.push_str(t);
        } else if !s.ends_with('-') {
            s.push('-');
        }
    }
    let mut s: String = s.trim_matches('-').chars().take(40).collect();
    s = s.trim_end_matches('-').to_string();
    if s.is_empty() {
        // FNV-1a: deterministic, so the same exotic name maps to the same id.
        let h = name.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3));
        s = if name.trim().is_empty() { "vm".into() } else { format!("vm-{:08x}", h as u32) };
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_rules() {
        assert_eq!(slug("Fedora 44 Workstation"), "fedora-44-workstation");
        assert_eq!(slug("Моя ВМ"), "moya-vm");
        assert_eq!(slug("Windows 11 (тест), v2"), "windows-11-test-v2");
        assert_eq!(slug("  "), "vm");
        let a = slug("日本語");
        assert!(a.starts_with("vm-") && a != slug("中文"));
        assert_eq!(a, slug("日本語"));
        assert!(slug(&"x".repeat(200)).len() <= 40);
    }

    #[test]
    fn unsaved_configs_get_distinct_ids() {
        let root = std::env::temp_dir().join("vmforge-test-nonexistent-root");
        let a = unique_id("Same name", &root);
        let b = unique_id("Same name", &root);
        assert_ne!(a, b);
    }

    #[test]
    fn old_toml_with_missing_fields_loads() {
        let d = std::env::temp_dir().join(format!("vmforge-cfg-test-{}/my-vm", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("vm.toml"), "id = \"other\"\nname = \"Old\"\ncpus = 4\n").unwrap();
        let c = VmConfig::load(&d).unwrap();
        assert_eq!(c.id, "my-vm");
        assert_eq!(c.cpus, 4);
        assert_eq!(c.vram_mb, 128);
        assert!(c.uefi);
        assert_eq!(c.balloon_target_mb, None);
        std::fs::remove_dir_all(d.parent().unwrap()).unwrap();
    }

    #[test]
    fn roundtrip() {
        let mut c = VmConfig::default();
        c.id = "x".into();
        c.iso = Some("/a,b.iso".into());
        let s = toml::to_string_pretty(&c).unwrap();
        let back: VmConfig = toml::from_str(&s).unwrap();
        assert_eq!(back.iso, c.iso);
    }

    #[test]
    fn normalize_clamps() {
        let mut c = VmConfig { ram_mb: 2048, balloon_target_mb: Some(4096), vram_mb: 4, uefi: false, secure_boot: true, ..Default::default() };
        c.normalize();
        assert_eq!((c.balloon_target_mb, c.vram_mb, c.secure_boot), (None, 16, false));
        c.balloon_target_mb = Some(1024);
        c.normalize();
        assert_eq!(c.balloon_target(), Some(1024));
        c.balloon = false;
        assert_eq!(c.balloon_target(), None);
    }
}
