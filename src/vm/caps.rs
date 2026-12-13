//! What this host + QEMU build can actually do. Every optional feature has a fallback.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A matched pair of UEFI firmware images. Code and vars templates must come from the same build
/// (same flash size, same format, SB vars only with SB code), otherwise QEMU refuses to start or
/// the guest cannot boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Firmware {
    pub code: PathBuf,
    pub code_format: &'static str, // raw | qcow2
    pub vars: PathBuf,
    pub vars_format: &'static str, // raw | qcow2
    pub secure_boot: bool,
    /// Needs `-machine smm=on` (always true for Secure Boot builds).
    pub requires_smm: bool,
}

#[derive(Debug, Clone)]
pub struct Caps {
    pub qemu: PathBuf,
    pub qemu_img: PathBuf,
    pub accel: &'static str,     // kvm | whpx | hvf | tcg
    pub cpu_model: &'static str, // host | max
    pub aio: &'static str,       // io_uring | native | threads
    /// UEFI firmware without Secure Boot.
    pub ovmf: Option<Firmware>,
    /// UEFI firmware with Secure Boot (MS keys enrolled when available).
    pub ovmf_sb: Option<Firmware>,
    pub swtpm: Option<PathBuf>,
    pub display: &'static str, // gtk | sdl | cocoa | none
    /// VNC server compiled in (needed for the in-app screen, `DisplayMode::InApp`).
    pub vnc: bool,
    pub virgl: bool,
    /// `virtio-vga` is installed (a loadable module in its own package on Arch / Fedora).
    pub virtio_vga: bool,
    /// Preferred audio backend compiled into this QEMU (pipewire | pa | alsa | coreaudio | dsound | none).
    pub audio: &'static str,
    /// virtio-balloon supports `free-page-reporting` (QEMU >= 5.1).
    pub balloon_fpr: bool,
    /// Stage 4 networking facts (vm::net).
    pub net: super::net::NetCaps,
    /// Stage 4 performance facts (vm::perf).
    pub perf: super::perf::PerfCaps,
}

impl Caps {
    /// Firmware to use for a VM. Falls back to non-SB firmware when SB firmware is missing,
    /// so builder (code) and manager (vars template) always agree.
    pub fn firmware(&self, secure_boot: bool) -> Option<&Firmware> {
        if secure_boot {
            self.ovmf_sb.as_ref().or(self.ovmf.as_ref())
        } else {
            self.ovmf.as_ref().or(self.ovmf_sb.as_ref())
        }
    }
}

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(name)).find(|p| p.is_file())
}

fn qemu_help(qemu: &Path, args: &[&str]) -> String {
    Command::new(qemu)
        .args(args)
        .output()
        .map(|o| {
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            s
        })
        .unwrap_or_default()
}

fn has_word(list: &str, word: &str) -> bool {
    list.lines().any(|l| l.split_whitespace().next() == Some(word))
}

fn format_of(p: &Path) -> &'static str {
    if p.extension().is_some_and(|e| e == "qcow2") {
        "qcow2"
    } else {
        "raw"
    }
}

/// Last-resort well-known (code, vars) pairs per distro when no firmware descriptors exist.
const FALLBACK_NOSB: &[(&str, &str)] = &[
    ("/usr/share/edk2/ovmf/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd"), // Fedora (2M raw)
    ("/usr/share/edk2/ovmf/OVMF_CODE_4M.qcow2", "/usr/share/edk2/ovmf/OVMF_VARS_4M.qcow2"), // Fedora 4M
    ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"), // Debian/Ubuntu
    ("/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"),
    ("/usr/share/edk2/x64/OVMF_CODE.4m.fd", "/usr/share/edk2/x64/OVMF_VARS.4m.fd"), // Arch
    ("/usr/share/qemu/edk2-x86_64-code.fd", "/usr/share/qemu/edk2-i386-vars.fd"), // upstream QEMU pairing
];
const FALLBACK_SB: &[(&str, &str)] = &[
    ("/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd", "/usr/share/edk2/ovmf/OVMF_VARS.secboot.fd"),
    ("/usr/share/edk2/ovmf/OVMF_CODE_4M.secboot.qcow2", "/usr/share/edk2/ovmf/OVMF_VARS_4M.secboot.qcow2"),
    ("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd", "/usr/share/OVMF/OVMF_VARS_4M.ms.fd"),
    ("/usr/share/OVMF/OVMF_CODE.secboot.fd", "/usr/share/OVMF/OVMF_VARS.ms.fd"),
    ("/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd", "/usr/share/edk2/x64/OVMF_VARS.4m.fd"),
    ("/usr/share/qemu/edk2-x86_64-secure-code.fd", "/usr/share/qemu/edk2-i386-vars.fd"),
];

fn fallback(pairs: &[(&str, &str)], sb: bool) -> Option<Firmware> {
    pairs.iter().map(|(c, v)| (PathBuf::from(c), PathBuf::from(v))).find(|(c, v)| c.is_file() && v.is_file()).map(
        |(code, vars)| Firmware {
            code_format: format_of(&code),
            vars_format: format_of(&vars),
            code,
            vars,
            secure_boot: sb,
            requires_smm: sb,
        },
    )
}

/// Parse one QEMU firmware descriptor (docs/interop/firmware.json). Returns
/// (firmware, has enrolled keys) if it is a split-flash UEFI build usable on our machine type.
pub(crate) fn parse_descriptor(v: &Value, arch: &str) -> Option<(Firmware, bool)> {
    let strs = |k: &str| -> Vec<&str> {
        v.get(k).and_then(|a| a.as_array()).map(|a| a.iter().filter_map(|s| s.as_str()).collect()).unwrap_or_default()
    };
    if !strs("interface-types").contains(&"uefi") {
        return None;
    }
    let m = v.get("mapping")?;
    if m.get("device")?.as_str()? != "flash" || m.get("mode").and_then(|x| x.as_str()).unwrap_or("split") != "split" {
        return None;
    }
    let target_ok = v.get("targets")?.as_array()?.iter().any(|t| {
        t.get("architecture").and_then(|a| a.as_str()) == Some(arch)
            && (arch != "x86_64"
                || t.get("machines").and_then(|m| m.as_array()).is_some_and(|ms| {
                    ms.iter().filter_map(|s| s.as_str()).any(|s| s.starts_with("pc-q35") || s == "q35" || s == "*")
                }))
    });
    if !target_ok {
        return None;
    }
    let file = |k: &str| -> Option<(PathBuf, &'static str)> {
        let f = m.get(k)?;
        let p = PathBuf::from(f.get("filename")?.as_str()?);
        let fmt = match f.get("format").and_then(|x| x.as_str()).unwrap_or("raw") {
            "raw" => "raw",
            "qcow2" => "qcow2",
            _ => return None,
        };
        p.is_file().then_some((p, fmt))
    };
    let (code, code_format) = file("executable")?;
    let (vars, vars_format) = file("nvram-template")?;
    let f = strs("features");
    let secure_boot = f.contains(&"secure-boot");
    Some((
        Firmware { code, code_format, vars, vars_format, secure_boot, requires_smm: f.contains(&"requires-smm") || secure_boot },
        f.contains(&"enrolled-keys"),
    ))
}

/// Read firmware descriptors the way libvirt does: same file name in a higher-priority dir
/// overrides, then sort by file name.
fn descriptors() -> Vec<Value> {
    let mut dirs = vec![PathBuf::from("/usr/share/qemu/firmware"), PathBuf::from("/etc/qemu/firmware")];
    if let Some(c) = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    {
        dirs.push(c.join("qemu/firmware"));
    }
    let mut files: std::collections::BTreeMap<std::ffi::OsString, PathBuf> = Default::default();
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(d) else { continue };
        for e in rd.flatten() {
            if e.path().extension().is_some_and(|x| x == "json") {
                files.insert(e.file_name(), e.path());
            }
        }
    }
    files
        .values()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .filter_map(|s| serde_json::from_str(&s).ok())
        .collect()
}

pub(crate) fn pick_firmware(descs: &[Value], arch: &str) -> (Option<Firmware>, Option<Firmware>) {
    let parsed: Vec<_> = descs.iter().filter_map(|d| parse_descriptor(d, arch)).collect();
    let nosb = parsed.iter().find(|(f, _)| !f.secure_boot).map(|(f, _)| f.clone());
    let sb = parsed
        .iter()
        .find(|(f, enrolled)| f.secure_boot && *enrolled)
        .or_else(|| parsed.iter().find(|(f, _)| f.secure_boot))
        .map(|(f, _)| f.clone());
    (nosb, sb)
}

impl Caps {
    pub fn probe() -> Result<Self, String> {
        let qemu = which(if cfg!(target_arch = "aarch64") { "qemu-system-aarch64" } else { "qemu-system-x86_64" })
            .ok_or("QEMU не найден. Установите пакет qemu (Fedora: sudo dnf install qemu-kvm).")?;
        let qemu_img = which("qemu-img").ok_or("qemu-img не найден. Установите пакет qemu-img.")?;

        let kvm = cfg!(target_os = "linux")
            && std::fs::OpenOptions::new().read(true).write(true).open("/dev/kvm").is_ok();
        let accel = if kvm {
            "kvm"
        } else if cfg!(target_os = "windows") {
            "whpx"
        } else if cfg!(target_os = "macos") {
            "hvf"
        } else {
            "tcg"
        };
        let cpu_model = if accel == "tcg" { "max" } else { "host" };

        // io_uring is Linux-only and may be compiled out or blocked by seccomp (manager retries)
        let aio = if cfg!(target_os = "linux") { "io_uring" } else { "threads" };

        let displays = qemu_help(&qemu, &["-display", "help"]);
        let display = if has_word(&displays, "gtk") {
            "gtk"
        } else if has_word(&displays, "sdl") {
            "sdl"
        } else if cfg!(target_os = "macos") {
            "cocoa"
        } else {
            "none"
        };
        // `-vnc help` lists the options; a build without VNC errors out instead.
        let vnc = qemu_help(&qemu, &["-vnc", "help"]).contains("vnc options");
        let devs = qemu_help(&qemu, &["-device", "help"]);
        let virtio_vga = devs.contains("\"virtio-vga\"");
        let virgl = devs.contains("\"virtio-vga-gl\"") && cfg!(target_os = "linux");

        let audios = qemu_help(&qemu, &["-audiodev", "help"]);
        let audio = ["pipewire", "pa", "alsa", "coreaudio", "dsound"]
            .into_iter()
            .find(|a| has_word(&audios, a))
            .unwrap_or("none");
        let balloon_fpr = qemu_help(&qemu, &["-device", "virtio-balloon-pci,help"]).contains("free-page-reporting");

        let arch = std::env::consts::ARCH;
        let (mut ovmf, mut ovmf_sb) = pick_firmware(&descriptors(), arch);
        if arch == "x86_64" {
            ovmf = ovmf.or_else(|| fallback(FALLBACK_NOSB, false));
            ovmf_sb = ovmf_sb.or_else(|| fallback(FALLBACK_SB, true));
        }

        let net = super::net::NetCaps::probe(&qemu);
        let perf = super::perf::PerfCaps::probe(&qemu);
        Ok(Self {
            qemu,
            qemu_img,
            accel,
            cpu_model,
            aio,
            ovmf,
            ovmf_sb,
            swtpm: which("swtpm"),
            display,
            vnc,
            virgl,
            virtio_vga,
            audio,
            balloon_fpr,
            net,
            perf,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn desc(code: &Path, vars: &Path, fmt: &str, features: &[&str]) -> Value {
        json!({
            "interface-types": ["uefi"],
            "mapping": {"device": "flash", "mode": "split",
                "executable": {"filename": code, "format": fmt},
                "nvram-template": {"filename": vars, "format": fmt}},
            "targets": [{"architecture": "x86_64", "machines": ["pc-q35-*"]}],
            "features": features,
        })
    }

    #[test]
    fn descriptors_pair_code_and_vars() {
        let d = std::env::temp_dir().join(format!("vmforge-caps-test-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = |n: &str| {
            let p = d.join(n);
            std::fs::write(&p, b"x").unwrap();
            p
        };
        let (c4sb, v4sb, c2, v2, csb_ne, vsb_ne) =
            (f("c4sb.qcow2"), f("v4sb.qcow2"), f("c2.fd"), f("v2.fd"), f("csb.fd"), f("vsb.fd"));
        let descs = vec![
            desc(&csb_ne, &vsb_ne, "raw", &["requires-smm", "secure-boot"]), // SB, keys not enrolled
            desc(&c4sb, &v4sb, "qcow2", &["enrolled-keys", "requires-smm", "secure-boot"]),
            desc(&c2, &v2, "raw", &["acpi-s3"]),
            json!({"interface-types": ["uefi"], "mapping": {"device": "memory", "filename": "/x"}, "targets": []}),
        ];
        let (nosb, sb) = pick_firmware(&descs, "x86_64");
        let nosb = nosb.unwrap();
        assert_eq!((nosb.code.as_path(), nosb.vars.as_path(), nosb.code_format), (c2.as_path(), v2.as_path(), "raw"));
        assert!(!nosb.requires_smm);
        let sb = sb.unwrap();
        assert_eq!((sb.code.as_path(), sb.vars.as_path()), (c4sb.as_path(), v4sb.as_path()));
        assert_eq!((sb.code_format, sb.vars_format), ("qcow2", "qcow2"));
        assert!(sb.requires_smm && sb.secure_boot);
        // wrong arch → nothing
        assert_eq!(pick_firmware(&descs, "aarch64"), (None, None));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn firmware_fallback_is_consistent() {
        let fw = |sb| Firmware {
            code: "/c".into(),
            code_format: "raw",
            vars: "/v".into(),
            vars_format: "raw",
            secure_boot: sb,
            requires_smm: sb,
        };
        let mut c = Caps {
            qemu: "q".into(),
            qemu_img: "qi".into(),
            accel: "kvm",
            cpu_model: "host",
            aio: "threads",
            ovmf: Some(fw(false)),
            ovmf_sb: None,
            swtpm: None,
            display: "none",
            vnc: true,
            virgl: false,
            virtio_vga: true,
            audio: "none",
            balloon_fpr: true,
            net: Default::default(),
            perf: Default::default(),
        };
        assert!(!c.firmware(true).unwrap().secure_boot);
        c.ovmf_sb = Some(fw(true));
        assert!(c.firmware(true).unwrap().secure_boot);
        assert!(!c.firmware(false).unwrap().secure_boot);
    }
}
