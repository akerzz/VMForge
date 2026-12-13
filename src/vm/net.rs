//! Stage 4: guest networking — backend selection (bridge+tap+vhost-net, passt, user) and QEMU argv,
//! plus host-side network counters.
//!
//! Backends (best first):
//! - **Bridge**: `-netdev tap,br=<br>,helper=<qemu-bridge-helper>[,vhost=on]`. The setuid helper
//!   creates a tap, attaches it to the bridge (only if `/etc/qemu/bridge.conf` allows it) and hands
//!   QEMU the fd. The guest sits on the bridge's L2 network (libvirt's virbr0: NAT + DHCP).
//!   `-netdev bridge` would be equivalent but rejects `vhost=`, so `tap,helper=` is used instead.
//!   QEMU forbids `queues=`/`ifname=` together with `helper=`, so this is always single-queue and
//!   the tap name is chosen by the kernel (found later through /proc, see [`tap_ifname`]).
//! - **Passt**: QEMU >= 10.1 native `-netdev passt` (QEMU spawns the passt daemon itself and connects
//!   to it over a socketpair; passt exits when QEMU does). Unprivileged, faster than slirp.
//! - **User**: slirp, always works (if compiled in), slowest.
//!
//! Driver policy: stock virtio drivers only → virtio-net-pci, or e1000e when the guest has none.

use super::builder::esc;
use super::caps::Caps;
use super::config::{NetMode, VmConfig};
use super::settings::Reason;
use serde_json::Value;
use std::path::{Path, PathBuf};

/// `qemu-bridge-helper` ACL (`bridge.conf`, incl. `include`d files). Deny wins over allow,
/// exactly like the helper.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BridgeAcl {
    pub allow_all: bool,
    pub deny_all: bool,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

impl BridgeAcl {
    pub fn allows(&self, br: &str) -> bool {
        let denied = self.deny_all || self.deny.iter().any(|d| d == br);
        let allowed = self.allow_all || self.allow.iter().any(|a| a == br);
        allowed && !denied
    }

    /// Parse `path`; `None` if it (or any included file) cannot be read.
    pub fn load(path: &Path) -> Option<Self> {
        let mut acl = Self::default();
        acl.parse_file(path, 0).then_some(acl)
    }

    fn parse_file(&mut self, path: &Path, depth: u32) -> bool {
        let Ok(text) = std::fs::read_to_string(path) else { return false };
        depth < 8 && self.parse(&text, &mut |inc, acl| acl.parse_file(Path::new(inc), depth + 1))
    }

    /// Parse ACL text; `include` lines are resolved through `include`. False if an include failed.
    fn parse(&mut self, text: &str, include: &mut dyn FnMut(&str, &mut Self) -> bool) -> bool {
        let mut ok = true;
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let mut w = line.split_whitespace();
            match (w.next(), w.next()) {
                (Some("allow"), Some("all")) => self.allow_all = true,
                (Some("allow"), Some(b)) => self.allow.push(b.into()),
                (Some("deny"), Some("all")) => self.deny_all = true,
                (Some("deny"), Some(b)) => self.deny.push(b.into()),
                (Some("include"), Some(f)) => ok &= include(f, self),
                _ => {}
            }
        }
        ok
    }
}

/// What this host/QEMU offers for networking. `Default` = only user-mode networking (no probing).
#[derive(Debug, Clone)]
pub struct NetCaps {
    /// QEMU netdev backends compiled in (`-netdev help`).
    pub user: bool,
    pub qemu_passt: bool,
    pub tap: bool,
    pub stream: bool,
    /// passt binary.
    pub passt: Option<PathBuf>,
    /// `qemu-bridge-helper` and whether it can do its job (setuid root).
    pub bridge_helper: Option<PathBuf>,
    pub helper_privileged: bool,
    /// Parsed bridge.conf; `None` = missing/unreadable (unknown which bridges are allowed).
    pub bridge_acl: Option<BridgeAcl>,
    /// /dev/vhost-net can be opened read-write.
    pub vhost_net: bool,
    /// sysfs net class dir (`/sys/class/net`); bridges are looked up live here because they come
    /// and go (virbr0 exists only while the libvirt network is up). Empty = no bridges.
    pub sys_net: PathBuf,
}

impl Default for NetCaps {
    fn default() -> Self {
        Self {
            user: true,
            qemu_passt: false,
            tap: false,
            stream: false,
            passt: None,
            bridge_helper: None,
            helper_privileged: false,
            bridge_acl: None,
            vhost_net: false,
            sys_net: PathBuf::new(),
        }
    }
}

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(name)).find(|p| p.is_file())
}

#[cfg(unix)]
fn setuid_root(p: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o4000 != 0)
}
#[cfg(not(unix))]
fn setuid_root(_: &Path) -> bool {
    false
}

impl NetCaps {
    /// Cheap and side-effect free: runs `qemu -netdev help`, stats a few files.
    pub fn probe(qemu: &Path) -> Self {
        let out = std::process::Command::new(qemu)
            .args(["-netdev", "help"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let has = |w: &str| out.lines().any(|l| l.trim() == w);
        let linux = cfg!(target_os = "linux");

        let qemu_dir = qemu.parent().unwrap_or(Path::new("/usr/bin"));
        let helper = [
            qemu_dir.join("../libexec/qemu-bridge-helper"),
            "/usr/libexec/qemu-bridge-helper".into(),
            "/usr/lib/qemu/qemu-bridge-helper".into(),
            "/usr/local/libexec/qemu-bridge-helper".into(),
            "/usr/lib/qemu-bridge-helper".into(),
        ]
        .into_iter()
        .find(|p| p.is_file())
        .map(|p| p.canonicalize().unwrap_or(p));
        // the helper reads ${sysconfdir}/qemu/bridge.conf
        let conf = match &helper {
            Some(h) if h.starts_with("/usr/local") => PathBuf::from("/usr/local/etc/qemu/bridge.conf"),
            _ => PathBuf::from("/etc/qemu/bridge.conf"),
        };
        Self {
            user: has("user"),
            qemu_passt: has("passt"),
            tap: linux && has("tap"),
            stream: has("stream"),
            passt: if linux { which("passt") } else { None },
            helper_privileged: helper.as_deref().is_some_and(setuid_root),
            bridge_helper: if linux { helper } else { None },
            bridge_acl: BridgeAcl::load(&conf),
            vhost_net: linux && std::fs::OpenOptions::new().read(true).write(true).open("/dev/vhost-net").is_ok(),
            sys_net: if linux { "/sys/class/net".into() } else { PathBuf::new() },
        }
    }

    /// Host bridges that exist right now (for the settings UI).
    pub fn bridges(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&self.sys_net)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().join("bridge").is_dir())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        v.sort();
        v
    }

    pub fn bridge_exists(&self, br: &str) -> bool {
        !self.sys_net.as_os_str().is_empty()
            && !br.is_empty()
            && !br.contains('/')
            && self.sys_net.join(br).join("bridge").is_dir()
    }

    pub fn passt_ok(&self) -> bool {
        self.qemu_passt && self.passt.is_some()
    }

    /// Can a VM be put on bridge `br`? `Ok(true)` = verified, `Ok(false)` = bridge.conf unreadable,
    /// the helper will decide. `Err` = why not.
    pub fn bridge_status(&self, br: &str) -> Result<bool, Reason> {
        let Some(helper) = &self.bridge_helper else {
            return Err(Reason::new(
                "net_no_helper",
                "qemu-bridge-helper не найден",
                "qemu-bridge-helper not found",
            ));
        };
        if !self.tap {
            return Err(Reason::new("net_no_tap", "QEMU собран без tap", "QEMU was built without tap networking"));
        }
        if !self.helper_privileged {
            return Err(Reason::new(
                "net_helper_unprivileged",
                format!("{} не setuid root (sudo chmod u+s {0})", helper.display()),
                format!("{} is not setuid root (sudo chmod u+s {0})", helper.display()),
            ));
        }
        if !self.bridge_exists(br) {
            return Err(Reason::new(
                "net_no_bridge",
                format!("мост «{br}» не существует (для virbr0: sudo virsh net-start default)"),
                format!("bridge “{br}” does not exist (for virbr0: sudo virsh net-start default)"),
            ));
        }
        match &self.bridge_acl {
            Some(acl) if !acl.allows(br) => Err(Reason::new(
                "net_bridge_denied",
                format!("мост «{br}» не разрешён в /etc/qemu/bridge.conf (нужна строка «allow {br}»)"),
                format!("bridge “{br}” is not allowed in /etc/qemu/bridge.conf (add “allow {br}”)"),
            )),
            Some(_) => Ok(true),
            None => Ok(false),
        }
    }
}

/// Network backend actually used for a VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Bridge,
    Passt,
    User,
    /// Nothing usable (QEMU without slirp/passt/tap) — the VM runs without a NIC.
    None,
}

impl Backend {
    /// Whether [`stats`] can return host-side counters for this backend.
    pub fn has_host_stats(self) -> bool {
        self == Backend::Bridge
    }
}

/// Pick the backend for `cfg.net`, pushing a note whenever an explicitly requested mode is
/// unavailable (Auto falls back silently).
pub fn choose(cfg: &VmConfig, caps: &Caps, notes: &mut Vec<Reason>) -> Backend {
    let n = &caps.net;
    let br = cfg.net_bridge.trim();
    let bridge = n.bridge_status(br);
    let passt_ok = n.passt_ok();
    let fallback = || {
        if passt_ok {
            Backend::Passt
        } else if n.user {
            Backend::User
        } else {
            Backend::None
        }
    };
    let fallback_name = |b: Backend| match b {
        Backend::Passt => "passt",
        Backend::User => "user (slirp)",
        _ => "—",
    };
    let b = match cfg.net {
        NetMode::Auto => match bridge {
            Ok(true) => Backend::Bridge,
            _ => fallback(),
        },
        NetMode::Bridge => match bridge {
            Ok(verified) => {
                if !verified {
                    notes.push(Reason::new(
                        "net_bridge_unverified",
                        format!("Не удалось прочитать bridge.conf: доступ к мосту «{br}» проверит qemu-bridge-helper"),
                        format!("Cannot read bridge.conf: qemu-bridge-helper will decide whether “{br}” is allowed"),
                    ));
                }
                Backend::Bridge
            }
            Err(why) => {
                let b = fallback();
                notes.push(Reason::new(
                    "net_bridge_fallback",
                    format!("Сеть через мост недоступна: {}. Используется {}", why.ru, fallback_name(b)),
                    format!("Bridged networking unavailable: {}. Using {}", why.en, fallback_name(b)),
                ));
                b
            }
        },
        NetMode::Passt if passt_ok => Backend::Passt,
        NetMode::Passt => {
            let b = if n.user { Backend::User } else { Backend::None };
            let (ru, en) = if !n.qemu_passt {
                ("QEMU без passt (нужен QEMU 10.1+)", "QEMU has no passt backend (needs QEMU 10.1+)")
            } else {
                ("passt не установлен (пакет passt)", "passt is not installed (package passt)")
            };
            notes.push(Reason::new(
                "net_passt_fallback",
                format!("{ru}. Используется {}", fallback_name(b)),
                format!("{en}. Using {}", fallback_name(b)),
            ));
            b
        }
        NetMode::User if n.user => Backend::User,
        NetMode::User => {
            let b = if passt_ok { Backend::Passt } else { Backend::None };
            notes.push(Reason::new(
                "net_user_fallback",
                format!("QEMU собран без user-сети (slirp). Используется {}", fallback_name(b)),
                format!("QEMU was built without user networking (slirp). Using {}", fallback_name(b)),
            ));
            b
        }
    };
    if b == Backend::None {
        notes.push(Reason::new(
            "net_none",
            "Нет доступного сетевого бэкенда QEMU — ВМ запущена без сети",
            "No usable QEMU network backend — the VM runs without networking",
        ));
    }
    b
}

/// Stable locally-administered-by-QEMU MAC per VM (52:54:00 + FNV-1a of the id), so the guest keeps
/// its DHCP lease and interface name across restarts.
pub fn mac(id: &str) -> String {
    let h = id.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x0100_0000_01b3));
    let b = h.to_be_bytes();
    format!("52:54:00:{:02x}:{:02x}:{:02x}", b[5], b[6], b[7])
}

/// QEMU device id of the NIC (for QMP `query-rx-filter name=net0`).
pub const NIC_ID: &str = "net0";

/// The NIC's `-netdev`/`-device` args (appended by builder). `virtio_ok`: the guest has virtio drivers.
pub fn args(cfg: &VmConfig, caps: &Caps, virtio_ok: bool, notes: &mut Vec<Reason>) -> Vec<String> {
    let n = &caps.net;
    let netdev = match choose(cfg, caps, notes) {
        Backend::None => return vec![],
        Backend::User => "user,id=n0".to_string(),
        Backend::Passt => {
            let p = n.passt.as_deref().unwrap_or(Path::new("passt"));
            format!("passt,id=n0,path={},quiet=on", esc(p.display()))
        }
        Backend::Bridge => {
            let helper = n.bridge_helper.as_deref().unwrap_or(Path::new("qemu-bridge-helper"));
            let mut s = format!("tap,id=n0,br={},helper={}", esc(cfg.net_bridge.trim()), esc(helper.display()));
            // vhost-net only accelerates virtio-net
            if n.vhost_net && virtio_ok {
                s.push_str(",vhost=on");
            }
            s
        }
    };
    let model = if virtio_ok { "virtio-net-pci" } else { "e1000e" };
    vec![
        "-netdev".into(),
        netdev,
        "-device".into(),
        format!("{model},netdev=n0,id={NIC_ID},mac={}", mac(&cfg.id)),
    ]
}

// ---------------------------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------------------------

/// Cumulative guest network traffic, from the **guest's** point of view (rx = received by guest).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
}

/// Name of the tap device QEMU process `pid` holds (Bridge backend), found through the tun fd's
/// `/proc/<pid>/fdinfo` (`iff:` line). No privileges needed for our own QEMU. Cache the result
/// for the lifetime of the VM; `None` for passt/user (no tun fd) or on non-Linux.
pub fn tap_ifname(pid: u32) -> Option<String> {
    tap_ifname_in(Path::new("/proc"), pid)
}

fn tap_ifname_in(proc: &Path, pid: u32) -> Option<String> {
    let base = proc.join(pid.to_string());
    std::fs::read_dir(base.join("fd")).ok()?.flatten().find_map(|e| {
        let target = std::fs::read_link(e.path()).ok()?;
        if target != Path::new("/dev/net/tun") {
            return None;
        }
        let info = std::fs::read_to_string(base.join("fdinfo").join(e.file_name())).ok()?;
        info.lines().find_map(|l| l.strip_prefix("iff:")).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    })
}

/// Counters of tap `ifname` (/sys/class/net/<ifname>/statistics), converted to the guest's view
/// (the tap's tx is what the guest receives). Works with and without vhost-net.
pub fn tap_stats(ifname: &str) -> Option<NetStats> {
    tap_stats_in(Path::new("/sys/class/net"), ifname)
}

fn tap_stats_in(sys_net: &Path, ifname: &str) -> Option<NetStats> {
    if ifname.is_empty() || ifname.contains('/') {
        return None;
    }
    let dir = sys_net.join(ifname).join("statistics");
    let rd = |f: &str| std::fs::read_to_string(dir.join(f)).ok()?.trim().parse::<u64>().ok();
    Some(NetStats {
        rx_bytes: rd("tx_bytes")?,
        tx_bytes: rd("rx_bytes")?,
        rx_packets: rd("tx_packets")?,
        tx_packets: rd("rx_packets")?,
    })
}

/// Host-side counters of the VM's NIC, given the QEMU pid. Only the Bridge (tap) backend has
/// them; passt and user (slirp) expose none (no QMP/HMP counters, passt is non-dumpable so even
/// its /proc/<pid>/io is unreadable) → `None` — use [`stats_from_guest_agent`] if a guest agent
/// is available. Cheap (a few small /proc + /sys reads); call it periodically and diff.
pub fn stats(qemu_pid: u32) -> Option<NetStats> {
    tap_stats(&tap_ifname(qemu_pid)?)
}

/// Parse the return value of qemu-guest-agent `guest-network-get-interfaces` (needs a
/// `virtio-serial` + `org.qemu.guest_agent.0` channel and the agent in the guest): sum of all
/// non-loopback interfaces' `statistics`. Works for every backend. Already the guest's view.
pub fn stats_from_guest_agent(ret: &Value) -> Option<NetStats> {
    let mut s = NetStats::default();
    let mut any = false;
    for i in ret.as_array()? {
        if i["name"].as_str().is_some_and(|n| n == "lo" || n.starts_with("Loopback")) {
            continue;
        }
        let st = &i["statistics"];
        if !st.is_object() {
            continue;
        }
        let n = |k: &str| st[k].as_u64().unwrap_or(0);
        s.rx_bytes += n("rx-bytes");
        s.tx_bytes += n("tx-bytes");
        s.rx_packets += n("rx-packets");
        s.tx_packets += n("tx-packets");
        any = true;
    }
    any.then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::config::GuestKind;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vmforge-net-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Caps with a fake sysfs containing bridge `virbr0`.
    fn caps(sys: &Path) -> Caps {
        std::fs::create_dir_all(sys.join("virbr0/bridge")).unwrap();
        std::fs::create_dir_all(sys.join("wlo1")).unwrap();
        Caps {
            qemu: "qemu".into(),
            qemu_img: "qemu-img".into(),
            accel: "kvm",
            cpu_model: "host",
            aio: "io_uring",
            ovmf: None,
            ovmf_sb: None,
            swtpm: None,
            display: "none",
            vnc: true,
            virgl: false,
            virtio_vga: true,
            audio: "none",
            balloon_fpr: true,
            net: NetCaps {
                user: true,
                qemu_passt: true,
                tap: true,
                stream: true,
                passt: Some("/usr/bin/passt".into()),
                bridge_helper: Some("/usr/libexec/qemu-bridge-helper".into()),
                helper_privileged: true,
                bridge_acl: Some(BridgeAcl { allow: vec!["virbr0".into()], ..Default::default() }),
                vhost_net: true,
                sys_net: sys.into(),
            },
            perf: Default::default(),
        }
    }

    fn cfg(mode: NetMode) -> VmConfig {
        VmConfig { id: "arch".into(), name: "arch".into(), net: mode, ..Default::default() }
    }

    fn run(c: &VmConfig, caps: &Caps, virtio: bool) -> (String, Vec<Reason>) {
        let mut notes = vec![];
        let a = args(c, caps, virtio, &mut notes);
        (a.join(" "), notes)
    }

    #[test]
    fn acl_parsing_matches_helper() {
        let d = tmp("acl");
        std::fs::write(d.join("inc.conf"), "allow br1\ndeny br2 # no\n").unwrap();
        std::fs::write(d.join("bridge.conf"), format!("# c\nallow virbr0\ninclude {}/inc.conf\nallow br2\n", d.display()))
            .unwrap();
        let acl = BridgeAcl::load(&d.join("bridge.conf")).unwrap();
        assert!(acl.allows("virbr0") && acl.allows("br1"));
        assert!(!acl.allows("br2"), "deny wins");
        assert!(!acl.allows("br9"));
        std::fs::write(d.join("all.conf"), "allow all\ndeny br1\n").unwrap();
        let all = BridgeAcl::load(&d.join("all.conf")).unwrap();
        assert!(all.allows("anything") && !all.allows("br1"));
        // unreadable include → unknown
        std::fs::write(d.join("bad.conf"), "allow virbr0\ninclude /nonexistent/x.conf\n").unwrap();
        assert_eq!(BridgeAcl::load(&d.join("bad.conf")), None);
        assert_eq!(BridgeAcl::load(&d.join("missing.conf")), None);
        // include loop is bounded
        std::fs::write(d.join("loop.conf"), format!("include {}/loop.conf\n", d.display())).unwrap();
        assert_eq!(BridgeAcl::load(&d.join("loop.conf")), None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn auto_prefers_bridge_with_vhost_then_passt_then_user() {
        let d = tmp("auto");
        let mut caps = caps(&d);
        assert_eq!(caps.net.bridges(), vec!["virbr0".to_string()]);
        let c = cfg(NetMode::Auto);
        let (s, notes) = run(&c, &caps, true);
        assert_eq!(
            s,
            format!(
                "-netdev tap,id=n0,br=virbr0,helper=/usr/libexec/qemu-bridge-helper,vhost=on \
                 -device virtio-net-pci,netdev=n0,id=net0,mac={}",
                mac("arch")
            )
        );
        assert!(notes.is_empty());
        // no virtio drivers → e1000e, no vhost
        let (s, _) = run(&c, &caps, false);
        assert!(s.contains("helper=/usr/libexec/qemu-bridge-helper -device e1000e,netdev=n0"), "{s}");
        // no vhost-net → plain tap
        caps.net.vhost_net = false;
        assert!(!run(&c, &caps, true).0.contains("vhost"));
        // bridge missing → passt, silently
        std::fs::remove_dir_all(d.join("virbr0")).unwrap();
        let (s, notes) = run(&c, &caps, true);
        assert!(s.starts_with("-netdev passt,id=n0,path=/usr/bin/passt,quiet=on -device virtio-net-pci"), "{s}");
        assert!(notes.is_empty());
        // unknown ACL: Auto does not gamble
        std::fs::create_dir_all(d.join("virbr0/bridge")).unwrap();
        caps.net.bridge_acl = None;
        assert!(run(&c, &caps, true).0.contains("passt"));
        // no passt binary → user
        caps.net.passt = None;
        let (s, notes) = run(&c, &caps, true);
        assert!(s.starts_with("-netdev user,id=n0 "), "{s}");
        assert!(notes.is_empty());
        // nothing at all → no NIC, with a note
        caps.net.user = false;
        let (s, notes) = run(&c, &caps, true);
        assert_eq!(s, "");
        assert_eq!(notes[0].code, "net_none");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn explicit_modes_fall_back_with_notes() {
        let d = tmp("explicit");
        let mut caps = caps(&d);
        let mut c = cfg(NetMode::Bridge);
        c.net_bridge = "br0".into();
        let (s, notes) = run(&c, &caps, true);
        assert!(s.contains("passt"));
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].code, "net_bridge_fallback");
        assert!(notes[0].en.contains("br0") && notes[0].en.contains("Using passt"), "{}", notes[0].en);
        // exists but not allowed
        std::fs::create_dir_all(d.join("br0/bridge")).unwrap();
        let (_, notes) = run(&c, &caps, true);
        assert!(notes[0].en.contains("not allowed"), "{}", notes[0].en);
        // ACL unreadable → try anyway, with a note
        caps.net.bridge_acl = None;
        let (s, notes) = run(&c, &caps, true);
        assert!(s.starts_with("-netdev tap,id=n0,br=br0,"), "{s}");
        assert_eq!(notes[0].code, "net_bridge_unverified");
        // helper not setuid
        caps.net.helper_privileged = false;
        let (s, notes) = run(&c, &caps, true);
        assert!(s.contains("passt") && notes[0].en.contains("setuid"));

        // passt requested, QEMU too old
        let c = cfg(NetMode::Passt);
        assert!(run(&c, &caps, true).1.is_empty());
        caps.net.qemu_passt = false;
        let (s, notes) = run(&c, &caps, true);
        assert!(s.starts_with("-netdev user,id=n0"));
        assert!(notes[0].en.contains("10.1") && notes[0].en.contains("Using user"));
        caps.net.qemu_passt = true;
        caps.net.passt = None;
        assert!(run(&c, &caps, true).1[0].en.contains("not installed"));

        // user is honoured even when better backends exist
        let c = cfg(NetMode::User);
        let (s, notes) = run(&c, &caps, true);
        assert!(s.starts_with("-netdev user,id=n0 ") && notes.is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn commas_escaped_and_mac_stable() {
        let d = tmp("esc");
        let mut caps = caps(&d);
        caps.net.passt = Some("/opt/a,b/passt".into());
        let c = cfg(NetMode::Passt);
        assert!(run(&c, &caps, true).0.contains("path=/opt/a,,b/passt,quiet=on"));
        let m = mac("arch");
        assert_eq!(m, mac("arch"));
        assert_ne!(m, mac("arch-2"));
        assert!(m.starts_with("52:54:00:") && m.len() == 17);
        // Windows without virtio-win via builder: e1000e with the same MAC
        let mut w = cfg(NetMode::User);
        w.guest = GuestKind::Windows;
        let p = crate::vm::builder::build(&w, &caps, "threads").args.join(" ");
        assert!(p.contains(&format!("e1000e,netdev=n0,id=net0,mac={m}")), "{p}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn tap_stats_from_proc_and_sysfs() {
        let d = tmp("stats");
        let fd = d.join("proc/42/fd");
        std::fs::create_dir_all(&fd).unwrap();
        std::fs::create_dir_all(d.join("proc/42/fdinfo")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/dev/null", fd.join("3")).unwrap();
            std::os::unix::fs::symlink("/dev/net/tun", fd.join("7")).unwrap();
        }
        std::fs::write(d.join("proc/42/fdinfo/7"), "pos:\t0\nflags:\t0104002\nmnt_id:\t26\niff:\ttap3\n").unwrap();
        assert_eq!(tap_ifname_in(&d.join("proc"), 42).as_deref(), Some("tap3"));
        assert_eq!(tap_ifname_in(&d.join("proc"), 43), None);
        let st = d.join("sys/tap3/statistics");
        std::fs::create_dir_all(&st).unwrap();
        for (f, v) in [("rx_bytes", "100"), ("tx_bytes", "2000\n"), ("rx_packets", "1"), ("tx_packets", "20")] {
            std::fs::write(st.join(f), v).unwrap();
        }
        let s = tap_stats_in(&d.join("sys"), "tap3").unwrap();
        assert_eq!(s, NetStats { rx_bytes: 2000, tx_bytes: 100, rx_packets: 20, tx_packets: 1 });
        assert_eq!(tap_stats_in(&d.join("sys"), "../x"), None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn guest_agent_stats() {
        let v: Value = serde_json::json!([
            {"name": "lo", "statistics": {"rx-bytes": 999, "tx-bytes": 999, "rx-packets": 9, "tx-packets": 9}},
            {"name": "enp1s0", "statistics": {"rx-bytes": 10, "tx-bytes": 20, "rx-packets": 1, "tx-packets": 2}},
            {"name": "wg0"}
        ]);
        assert_eq!(
            stats_from_guest_agent(&v),
            Some(NetStats { rx_bytes: 10, tx_bytes: 20, rx_packets: 1, tx_packets: 2 })
        );
        assert_eq!(stats_from_guest_agent(&serde_json::json!([])), None);
    }

    /// Real host probe; prints the argv for every mode (`cargo test real_probe -- --ignored --nocapture`).
    #[test]
    #[ignore]
    fn real_probe() {
        let caps = Caps::probe().unwrap();
        println!("{:#?}", caps.net);
        println!("bridges: {:?}", caps.net.bridges());
        for mode in [NetMode::Auto, NetMode::User, NetMode::Passt, NetMode::Bridge] {
            let (s, notes) = run(&cfg(mode), &caps, true);
            println!("{mode:?}: {s}");
            for n in notes {
                println!("   note: {}", n.en);
            }
        }
    }
}
