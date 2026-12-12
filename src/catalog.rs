//! Built-in OS catalog: where each OS comes from and how its SHA-256 is obtained.
//!
//! Nothing here pins a version or a hash. At download time [`resolve`] fetches the vendor's own
//! checksum file / release index over HTTPS from an official host ([`download::fetch_text`]
//! enforces that, redirects included), picks the newest matching ISO from it and returns the
//! URL together with the expected SHA-256. If the checksum can't be obtained, `resolve` fails —
//! a download is never started unverified.
//!
//! Local state lives in `data_root()/isos`: the ISO itself, its `.part` while downloading, and a
//! small JSON record per entry in `isos/.catalog/<id>.json` (file name, version, hash, size,
//! verified) so a restart can show "ready" or resume the `.part`.

use crate::download::{self, Msg};
use crate::iso_detect::OsFamily;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Recommended VM resources for the new-VM wizard.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rec {
    pub cpus: u32,
    pub ram_mb: u32,
    pub disk_gb: u32,
    pub uefi: bool,
    pub secure_boot: bool,
    pub tpm: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Source {
    Arch,
    Fedora,
    Ubuntu,
    Debian,
    Mint,
    OpenSuse,
    Alpine,
    /// No direct, checksummed URL: open this page in the browser instead.
    Manual(&'static str),
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub id: &'static str,
    pub name: &'static str,
    /// Shown until the first resolve tells the real version ("" = "latest").
    pub version_hint: &'static str,
    pub vendor: &'static str,
    pub glyph: &'static str,
    pub tint: u32,
    pub family: OsFamily,
    /// Label stored in the VM config (`os_label`) / shown in the wizard.
    pub os_label: &'static str,
    pub rec: Rec,
    /// Rough ISO size until the server tells us.
    pub approx_mb: u32,
    pub source: Source,
}

const fn rec(cpus: u32, ram_mb: u32, disk_gb: u32) -> Rec {
    Rec { cpus, ram_mb, disk_gb, uefi: true, secure_boot: false, tpm: false }
}

pub const WINDOWS_URL: &str = "https://www.microsoft.com/software-download/windows11";

pub static ENTRIES: &[Entry] = &[
    Entry { id: "fedora-workstation", name: "Fedora Workstation", version_hint: "", vendor: "fedoraproject.org", glyph: "F", tint: 0x3c6eb4,
        family: OsFamily::Linux, os_label: "Fedora Workstation", rec: rec(2, 4096, 32), approx_mb: 2800, source: Source::Fedora },
    Entry { id: "ubuntu-desktop-lts", name: "Ubuntu Desktop", version_hint: "LTS", vendor: "ubuntu.com", glyph: "U", tint: 0xe95420,
        family: OsFamily::Linux, os_label: "Ubuntu Desktop", rec: rec(2, 4096, 32), approx_mb: 6200, source: Source::Ubuntu },
    Entry { id: "debian-netinst", name: "Debian", version_hint: "netinst", vendor: "debian.org", glyph: "D", tint: 0xd70a53,
        family: OsFamily::Linux, os_label: "Debian", rec: rec(2, 2048, 20), approx_mb: 800, source: Source::Debian },
    Entry { id: "linux-mint", name: "Linux Mint", version_hint: "Cinnamon", vendor: "linuxmint.com", glyph: "M", tint: 0x69b53f,
        family: OsFamily::Linux, os_label: "Linux Mint", rec: rec(2, 4096, 32), approx_mb: 3000, source: Source::Mint },
    Entry { id: "arch", name: "Arch Linux", version_hint: "", vendor: "archlinux.org", glyph: "A", tint: 0x1793d1,
        family: OsFamily::Linux, os_label: "Arch Linux", rec: rec(2, 2048, 20), approx_mb: 1300, source: Source::Arch },
    Entry { id: "opensuse-tumbleweed", name: "openSUSE Tumbleweed", version_hint: "", vendor: "opensuse.org", glyph: "S", tint: 0x73ba25,
        family: OsFamily::Linux, os_label: "openSUSE Tumbleweed", rec: rec(2, 4096, 40), approx_mb: 4600, source: Source::OpenSuse },
    Entry { id: "alpine-virt", name: "Alpine Linux", version_hint: "virt", vendor: "alpinelinux.org", glyph: "Al", tint: 0x0d597f,
        family: OsFamily::Linux, os_label: "Alpine Linux", rec: rec(1, 1024, 8), approx_mb: 70, source: Source::Alpine },
    Entry { id: "windows-11", name: "Windows 11", version_hint: "x64", vendor: "microsoft.com", glyph: "W", tint: 0x2f7ff0,
        family: OsFamily::Windows, os_label: "Windows 11",
        rec: Rec { cpus: 4, ram_mb: 8192, disk_gb: 80, uefi: true, secure_boot: true, tpm: true },
        approx_mb: 7500, source: Source::Manual(WINDOWS_URL) },
];

/// What to download, as found in the vendor's index at this moment.
#[derive(Debug, Clone, PartialEq)]
pub struct Resolved {
    pub version: String,
    /// Bare file name (validated: no path separators), used as the local name too.
    pub file: String,
    pub url: String,
    pub mirrors: Vec<String>,
    pub sha256: String,
    pub size: Option<u64>,
}

// ---------------------------------------------------------------------------
// Parsing (pure, unit-tested offline)

/// Lines of a checksum file → (lowercase sha256, file name). Understands GNU coreutils
/// (`<hash>  name`, `<hash> *name`) and BSD (`SHA256 (name) = <hash>`) styles; PGP armor,
/// comments and other hash types are skipped.
pub fn parse_sums(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some(rest) = l.strip_prefix("SHA256 (") {
            if let Some((name, hash)) = rest.rsplit_once(") = ") {
                if download::is_sha256_hex(hash.trim()) {
                    out.push((hash.trim().to_ascii_lowercase(), name.to_string()));
                }
            }
            continue;
        }
        let Some((hash, name)) = l.split_once(char::is_whitespace) else { continue };
        let name = name.trim_start();
        let name = name.strip_prefix('*').unwrap_or(name).trim();
        if download::is_sha256_hex(hash) && !name.is_empty() {
            out.push((hash.to_ascii_lowercase(), name.to_string()));
        }
    }
    out
}

/// `prefix<version>suffix` where version is digits and dots → version.
fn version_between<'a>(name: &'a str, prefix: &str, suffix: &str) -> Option<&'a str> {
    let v = name.strip_prefix(prefix)?.strip_suffix(suffix)?;
    let ok = !v.is_empty() && v.starts_with(|c: char| c.is_ascii_digit()) && v.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    ok.then_some(v)
}

/// Numeric version key ("24.04.1" → [24, 4, 1]) for "newest" comparisons.
fn ver_key(v: &str) -> Vec<u64> {
    v.split('.').map(|p| p.parse().unwrap_or(0)).collect()
}

/// Newest `(hash, file, version)` among sums entries named `prefix<version>suffix`.
fn newest(sums: &[(String, String)], prefix: &str, suffix: &str) -> Option<(String, String, String)> {
    sums.iter()
        .filter_map(|(h, f)| version_between(f, prefix, suffix).map(|v| (h.clone(), f.clone(), v.to_string())))
        .max_by(|a, b| ver_key(&a.2).cmp(&ver_key(&b.2)))
}

/// Subdirectory names (`href="X/"`) of an HTML directory index that look like versions.
pub fn parse_index_dirs(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in html.split("href=\"").skip(1) {
        let Some(end) = part.find('"') else { continue };
        let Some(dir) = part[..end].strip_suffix('/') else { continue };
        if version_between(dir, "", "").is_some() && !out.iter().any(|d| d == dir) {
            out.push(dir.to_string());
        }
    }
    out
}

#[derive(Deserialize)]
struct FedoraRelease {
    version: String,
    arch: String,
    link: String,
    variant: String,
    #[serde(default)]
    subvariant: String,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    size: String,
}

/// fedoraproject.org/releases.json → newest stable Workstation x86_64 ISO (betas skipped).
pub fn parse_fedora(json: &str) -> Result<Resolved, Msg> {
    let list: Vec<FedoraRelease> = serde_json::from_str(json).map_err(|e| bad_index("releases.json", &e.to_string()))?;
    let best = list
        .into_iter()
        .filter(|r| r.variant == "Workstation" && (r.subvariant.is_empty() || r.subvariant == "Workstation"))
        .filter(|r| r.arch == "x86_64" && r.link.ends_with(".iso") && !r.version.is_empty() && r.version.bytes().all(|b| b.is_ascii_digit()))
        .filter(|r| download::is_sha256_hex(&r.sha256))
        .max_by_key(|r| r.version.parse::<u64>().unwrap_or(0))
        .ok_or_else(|| not_listed("Fedora Workstation"))?;
    let file = safe_name(best.link.rsplit('/').next().unwrap_or(""))?;
    Ok(Resolved {
        version: best.version,
        file,
        url: best.link,
        mirrors: vec![],
        sha256: best.sha256.to_ascii_lowercase(),
        size: best.size.parse().ok(),
    })
}

/// Alpine `latest-releases.yaml` → (version, branch, file, sha256, size) of `flavor`.
/// A tiny line parser: the file is a flat list of `key: value` maps.
pub fn parse_alpine(yaml: &str, flavor: &str) -> Option<(String, String, String, String, Option<u64>)> {
    let mut items: Vec<std::collections::HashMap<String, String>> = Vec::new();
    for line in yaml.lines() {
        if line.trim_start().starts_with('-') && line.trim() == "-" {
            items.push(Default::default());
            continue;
        }
        // Only top-level keys of an item (two-space indent); block scalars are indented deeper.
        let Some(kv) = line.strip_prefix("  ") else { continue };
        if kv.starts_with(' ') {
            continue;
        }
        if let (Some(cur), Some((k, v))) = (items.last_mut(), kv.split_once(':')) {
            cur.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
        }
    }
    let it = items.into_iter().find(|m| m.get("flavor").map(String::as_str) == Some(flavor))?;
    let g = |k: &str| it.get(k).cloned().filter(|v| !v.is_empty());
    let sha = g("sha256").filter(|h| download::is_sha256_hex(h))?.to_ascii_lowercase();
    Some((g("version")?, g("branch")?, g("file")?, sha, g("size").and_then(|s| s.parse().ok())))
}

/// openSUSE metalink → https mirror URLs in preference order.
pub fn parse_metalink(xml: &str, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    for part in xml.split("<url").skip(1) {
        let Some(gt) = part.find('>') else { continue };
        let Some(end) = part[gt + 1..].find('<') else { continue };
        let u = part[gt + 1..gt + 1 + end].trim().replace("&amp;", "&");
        if u.starts_with("https://") && !out.contains(&u) {
            out.push(u);
            if out.len() == max {
                break;
            }
        }
    }
    out
}

/// A file name from a remote index used as a local path component.
fn safe_name(name: &str) -> Result<String, Msg> {
    let ok = !name.is_empty()
        && name.len() <= 200
        && !name.starts_with('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'));
    if ok { Ok(name.to_string()) } else { Err(bad_index(name, "unexpected file name")) }
}

fn bad_index(what: &str, why: &str) -> Msg {
    Msg::new(
        format!("Не удалось разобрать список версий ({what}): {why}"),
        format!("Could not parse the release list ({what}): {why}"),
    )
}

fn not_listed(what: &str) -> Msg {
    Msg::new(
        format!("Образ {what} не найден в официальном файле контрольных сумм — без проверки SHA-256 загрузка невозможна"),
        format!("{what} image not found in the official checksum file — cannot download without SHA-256 verification"),
    )
}

/// Wraps a fetch failure: the checksum is mandatory, so this stops the download.
fn no_checksum(e: Msg) -> Msg {
    Msg::new(
        format!("Не удалось получить официальную контрольную сумму SHA-256, загрузка не начата. {}", e.ru),
        format!("Could not get the official SHA-256 checksum, download not started. {}", e.en),
    )
}

// ---------------------------------------------------------------------------
// Resolution (network)

/// Builds the result for `prefix<version>suffix` from a fetched checksum file.
fn from_sums(sums_text: &str, what: &str, prefix: &str, suffix: &str) -> Result<(String, String, String), Msg> {
    let sums = parse_sums(sums_text);
    let (hash, file, ver) = newest(&sums, prefix, suffix).ok_or_else(|| not_listed(what))?;
    Ok((hash, safe_name(&file)?, ver))
}

/// Looks up the current release of `e` in the vendor's official index. Blocking (network).
pub fn resolve(e: &Entry) -> Result<Resolved, Msg> {
    resolve_with(e, &|u| download::fetch_text(u))
}

fn resolve_with(e: &Entry, fetch: &dyn Fn(&str) -> Result<String, Msg>) -> Result<Resolved, Msg> {
    let fetch = |u: &str| fetch(u).map_err(no_checksum);
    match e.source {
        Source::Arch => {
            let (sha256, file, version) = from_sums(&fetch("https://archlinux.org/iso/latest/sha256sums.txt")?, "Arch Linux", "archlinux-", "-x86_64.iso")?;
            Ok(Resolved {
                url: format!("https://geo.mirror.pkgbuild.com/iso/{version}/{file}"),
                mirrors: vec![format!("https://mirrors.edge.kernel.org/archlinux/iso/{version}/{file}")],
                version, file, sha256, size: None,
            })
        }
        Source::Fedora => parse_fedora(&fetch("https://fedoraproject.org/releases.json")?),
        Source::Ubuntu => {
            let base = "https://releases.ubuntu.com";
            let mut lts: Vec<String> = parse_index_dirs(&fetch(&format!("{base}/"))?)
                .into_iter()
                .filter(|d| version_between(d, "", ".04").and_then(|y| y.parse::<u32>().ok()).is_some_and(|y| y % 2 == 0))
                .collect();
            lts.sort_by_key(|d| std::cmp::Reverse(ver_key(d)));
            // The newest LTS directory may exist before it has desktop images: fall back once.
            let mut last = not_listed("Ubuntu Desktop LTS");
            for dir in lts.iter().take(2) {
                let sums = fetch(&format!("{base}/{dir}/SHA256SUMS"))?;
                match from_sums(&sums, "Ubuntu Desktop", "ubuntu-", "-desktop-amd64.iso") {
                    Ok((sha256, file, version)) => {
                        return Ok(Resolved { url: format!("{base}/{dir}/{file}"), mirrors: vec![], version: format!("{version} LTS"), file, sha256, size: None })
                    }
                    Err(m) => last = m,
                }
            }
            Err(last)
        }
        Source::Debian => {
            let base = "https://cdimage.debian.org/debian-cd/current/amd64/iso-cd";
            let (sha256, file, version) = from_sums(&fetch(&format!("{base}/SHA256SUMS"))?, "Debian netinst", "debian-", "-amd64-netinst.iso")?;
            Ok(Resolved {
                url: format!("{base}/{file}"),
                mirrors: vec![format!("https://cdimage.debian.org/debian-cd/{version}/amd64/iso-cd/{file}")],
                version, file, sha256, size: None,
            })
        }
        Source::Mint => {
            // pub.linuxmint.io is Mint's master server; kernel.org mirrors it and is faster.
            let master = "https://pub.linuxmint.io/stable";
            let mut dirs = parse_index_dirs(&fetch(&format!("{master}/"))?);
            dirs.sort_by_key(|d| std::cmp::Reverse(ver_key(d)));
            let mut last = not_listed("Linux Mint");
            for dir in dirs.iter().take(2) {
                let sums = fetch(&format!("{master}/{dir}/sha256sum.txt"))?;
                match from_sums(&sums, "Linux Mint Cinnamon", "linuxmint-", "-cinnamon-64bit.iso") {
                    Ok((sha256, file, version)) => {
                        return Ok(Resolved {
                            url: format!("https://mirrors.edge.kernel.org/linuxmint/stable/{dir}/{file}"),
                            mirrors: vec![format!("{master}/{dir}/{file}")],
                            version, file, sha256, size: None,
                        })
                    }
                    Err(m) => last = m,
                }
            }
            Err(last)
        }
        Source::OpenSuse => {
            let base = "https://download.opensuse.org/tumbleweed/iso";
            // "-Current" redirects to the snapshot's own checksum file, which names the ISO.
            let (sha256, file, version) = from_sums(
                &fetch(&format!("{base}/openSUSE-Tumbleweed-DVD-x86_64-Current.iso.sha256"))?,
                "openSUSE Tumbleweed", "openSUSE-Tumbleweed-DVD-x86_64-Snapshot", "-Media.iso",
            )?;
            let url = format!("{base}/{file}");
            // The redirector sometimes picks a mirror that lacks the file: keep alternatives.
            // Optional — the checksum above is what matters.
            let mirrors = download::fetch_text(&format!("{url}.metalink")).map(|x| parse_metalink(&x, 6)).unwrap_or_default();
            Ok(Resolved { url, mirrors, version, file, sha256, size: None })
        }
        Source::Alpine => {
            let base = "https://dl-cdn.alpinelinux.org/alpine";
            let yaml = fetch(&format!("{base}/latest-stable/releases/x86_64/latest-releases.yaml"))?;
            let (version, branch, file, sha256, size) = parse_alpine(&yaml, "alpine-virt").ok_or_else(|| not_listed("Alpine virt"))?;
            let file = safe_name(&file)?;
            if version_between(&branch, "v", "").is_none() {
                return Err(bad_index("latest-releases.yaml", "branch"));
            }
            Ok(Resolved { url: format!("{base}/{branch}/releases/x86_64/{file}"), mirrors: vec![], version, file, sha256, size })
        }
        Source::Manual(_) => Err(Msg::new(
            "Этот образ нужно скачать вручную с официального сайта",
            "This image has to be downloaded manually from the official site",
        )),
    }
}

// ---------------------------------------------------------------------------
// Local state

pub fn isos_dir() -> PathBuf {
    crate::vm::config::data_root().join("isos")
}

fn state_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(".catalog").join(format!("{id}.json"))
}

/// Per-entry record next to the ISOs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Saved {
    pub file: String,
    pub version: String,
    pub sha256: String,
    #[serde(default)]
    pub size: Option<u64>,
    /// The file at `isos/<file>` passed the SHA-256 check.
    #[serde(default)]
    pub verified: bool,
}

impl Saved {
    pub fn from_resolved(r: &Resolved) -> Self {
        Saved { file: r.file.clone(), version: r.version.clone(), sha256: r.sha256.clone(), size: r.size, verified: false }
    }
}

pub fn load(dir: &Path, id: &str) -> Option<Saved> {
    let s: Saved = serde_json::from_str(&fs::read_to_string(state_path(dir, id)).ok()?).ok()?;
    safe_name(&s.file).ok()?;
    Some(s)
}

pub fn save(dir: &Path, id: &str, s: &Saved) -> std::io::Result<()> {
    let p = state_path(dir, id);
    fs::create_dir_all(p.parent().unwrap_or(dir))?;
    let tmp = p.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(s).map_err(std::io::Error::other)?)?;
    fs::rename(tmp, p)
}

pub fn forget(dir: &Path, id: &str) {
    let _ = fs::remove_file(state_path(dir, id));
}

/// What is on disk for an entry right now (no network, no hashing).
#[derive(Debug, Clone, PartialEq)]
pub enum Local {
    None,
    /// An interrupted download: `.part` with `done` bytes.
    Partial { saved: Saved, done: u64 },
    /// A verified ISO.
    Ready { saved: Saved, path: PathBuf },
}

pub fn local_state(dir: &Path, id: &str) -> Local {
    let Some(saved) = load(dir, id) else { return Local::None };
    let path = dir.join(&saved.file);
    if saved.verified {
        let len = fs::metadata(&path).ok().filter(|m| m.is_file()).map(|m| m.len());
        if let Some(len) = len {
            if saved.size.is_none_or(|s| s == len) {
                return Local::Ready { saved, path };
            }
        }
        return Local::None;
    }
    match fs::metadata(download::part_path(&path)) {
        Ok(m) => Local::Partial { done: m.len(), saved },
        Err(_) => Local::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H1: &str = "f8afaefe7db7f33017f6b510526f565867b4482977c68e8b2d3b6471f274f468";
    const H2: &str = "9aae9261f3cbbbec396f73ca0173834f0f451e33679ad753f1a80a0dec7eeb0c";

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vmforge-cat-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn sums_gnu_bsd_and_noise() {
        let text = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n# comment\n{H1}  archlinux-2026.12.01-x86_64.iso\n{H1}  archlinux-x86_64.iso\n\
             {} *ubuntu-26.04.1-desktop-amd64.iso\nSHA256 (Fedora-Workstation-Live-45-1.4.x86_64.iso) = {}\n\
             MD5 (x.iso) = d41d8cd98f00b204e9800998ecf8427e\nnot-a-hash  x.iso\n{H2}\n-----BEGIN PGP SIGNATURE-----\n",
            H2.to_uppercase(),
            H2
        );
        let s = parse_sums(&text);
        assert_eq!(s, vec![
            (H1.into(), "archlinux-2026.12.01-x86_64.iso".into()),
            (H1.into(), "archlinux-x86_64.iso".into()),
            (H2.into(), "ubuntu-26.04.1-desktop-amd64.iso".into()),
            (H2.into(), "Fedora-Workstation-Live-45-1.4.x86_64.iso".into()),
        ]);
    }

    #[test]
    fn newest_versioned_file() {
        // Real-world shapes (trimmed): Arch, Ubuntu (several point releases), Debian, Mint, openSUSE.
        let arch = format!("{H1}  archlinux-2026.12.01-x86_64.iso\n{H1}  archlinux-x86_64.iso\n{H2}  archlinux-bootstrap-2026.12.01-x86_64.tar.zst\n");
        assert_eq!(from_sums(&arch, "Arch", "archlinux-", "-x86_64.iso").unwrap(), (H1.into(), "archlinux-2026.12.01-x86_64.iso".into(), "2026.12.01".into()));

        let ubuntu = format!("{H1} *ubuntu-26.04-desktop-amd64.iso\n{H1} *ubuntu-26.04-live-server-amd64.iso\n{H2} *ubuntu-26.04.1-desktop-amd64.iso\n{H1} *ubuntu-26.04.1-wsl-amd64.wsl\n");
        assert_eq!(from_sums(&ubuntu, "U", "ubuntu-", "-desktop-amd64.iso").unwrap().1, "ubuntu-26.04.1-desktop-amd64.iso");

        let debian = format!("{H1}  debian-13.8.0-amd64-netinst.iso\n{H2}  debian-edu-13.8.0-amd64-netinst.iso\n{H2}  debian-mac-13.8.0-amd64-netinst.iso\n");
        assert_eq!(from_sums(&debian, "D", "debian-", "-amd64-netinst.iso").unwrap(), (H1.into(), "debian-13.8.0-amd64-netinst.iso".into(), "13.8.0".into()));

        let mint = format!("{H1} *linuxmint-22.3-cinnamon-64bit.iso\n{H2} *linuxmint-22.3-mate-64bit.iso\n");
        assert_eq!(from_sums(&mint, "M", "linuxmint-", "-cinnamon-64bit.iso").unwrap().2, "22.3");

        let suse = format!("{H1}  openSUSE-Tumbleweed-DVD-x86_64-Snapshot20261209-Media.iso\n");
        assert_eq!(from_sums(&suse, "S", "openSUSE-Tumbleweed-DVD-x86_64-Snapshot", "-Media.iso").unwrap().2, "20261209");

        // Numeric, not lexicographic, ordering; nothing matching → bilingual error.
        let v = format!("{H1}  x-9.iso\n{H2}  x-10.iso\n");
        assert_eq!(from_sums(&v, "X", "x-", ".iso").unwrap().0, H2);
        let e = from_sums(&debian, "Mint", "linuxmint-", "-cinnamon-64bit.iso").unwrap_err();
        assert!(e.ru.contains("SHA-256") && e.en.contains("SHA-256"));
        assert!(version_between("x-1.2-y", "x-", "-y").is_some());
        assert!(version_between("x--y", "x-", "-y").is_none());
        assert!(version_between("x-a1-y", "x-", "-y").is_none());
    }

    #[test]
    fn index_dirs() {
        let html = r#"<a href="?C=N;O=D">Name</a> <a href="14.04/">14.04/</a> <a href="24.04.5/">x</a>
            <a href="26.04/">26.04/</a> <a href="26.04/">dup</a> <a href="noble/">noble/</a> <a href="../">..</a>
            <a href="https://www.ubuntu.com/legal">legal</a> <a href="22.3/">22.3/</a>"#;
        assert_eq!(parse_index_dirs(html), ["14.04", "24.04.5", "26.04", "22.3"]);
    }

    #[test]
    fn fedora_json() {
        let json = format!(r#"[
            {{"version":"45 Beta","arch":"x86_64","link":"https://download.fedoraproject.org/pub/fedora/linux/releases/test/45_Beta/Workstation/x86_64/iso/Fedora-Workstation-Live-45-1.2.x86_64.iso","variant":"Workstation","subvariant":"Workstation","sha256":"{H2}","size":"1"}},
            {{"version":"45","arch":"aarch64","link":"https://download.fedoraproject.org/a.iso","variant":"Workstation","subvariant":"Workstation","sha256":"{H2}","size":"1"}},
            {{"version":"45","arch":"x86_64","link":"https://download.fedoraproject.org/pub/fedora/linux/releases/45/Workstation/x86_64/iso/Fedora-Workstation-Live-45-1.4.x86_64.iso","variant":"Workstation","subvariant":"Workstation","sha256":"{}","size":"2925092864"}},
            {{"version":"45","arch":"x86_64","link":"https://download.fedoraproject.org/x.raw.xz","variant":"Workstation","subvariant":"Workstation","sha256":"{H2}","size":"1"}},
            {{"version":"44","arch":"x86_64","link":"https://download.fedoraproject.org/pub/fedora/linux/releases/44/Workstation/x86_64/iso/Fedora-Workstation-Live-44-1.7.x86_64.iso","variant":"Workstation","subvariant":"Workstation","sha256":"{H2}","size":"2851612672"}},
            {{"version":"45","arch":"x86_64","link":"https://download.fedoraproject.org/kde.iso","variant":"Spins","subvariant":"KDE","sha256":"{H2}","size":"1"}}
        ]"#, H1.to_uppercase());
        let r = parse_fedora(&json).unwrap();
        assert_eq!(r.version, "45");
        assert_eq!(r.file, "Fedora-Workstation-Live-45-1.4.x86_64.iso");
        assert_eq!(r.sha256, H1);
        assert_eq!(r.size, Some(2925092864));
        assert!(parse_fedora("[]").is_err());
        assert!(parse_fedora("<html>").is_err());
    }

    #[test]
    fn alpine_yaml() {
        let yaml = format!("---\n-\n  title: \"Mini root filesystem\"\n  desc: |\n    Minimal root filesystem.\n    flavor: fake\n  branch: v3.25\n  arch: x86_64\n  version: 3.25.0\n  flavor: alpine-minirootfs\n  file: alpine-minirootfs-3.25.0-x86_64.tar.gz\n  sha256: {H2}\n-\n  title: \"Virtual\"\n  desc: |\n    Slimmed down kernel.\n  branch: v3.25\n  arch: x86_64\n  version: 3.25.0\n  flavor: alpine-virt\n  file: alpine-virt-3.25.0-x86_64.iso\n  iso: alpine-virt-3.25.0-x86_64.iso\n  date: 2026-12-03\n  time: 21:13:33\n  size: 71303168\n  sha256: {H1}\n  sha512: abc\n");
        assert_eq!(
            parse_alpine(&yaml, "alpine-virt"),
            Some(("3.25.0".into(), "v3.25".into(), "alpine-virt-3.25.0-x86_64.iso".into(), H1.into(), Some(71303168)))
        );
        assert_eq!(parse_alpine(&yaml, "fake"), None);
        assert_eq!(parse_alpine(&yaml.replace(H1, "zz"), "alpine-virt"), None);
    }

    #[test]
    fn metalink_urls() {
        let xml = r#"<metalink><file name="a.iso"><url type="https" location="AM" preference="100">https://opensuse.ucom.am/a.iso</url>
            <url type="http" preference="99">http://plain.example/a.iso</url><url type="https" preference="98">https://m2.example/a.iso?x=1&amp;y=2</url>
            <url preference="97">https://m3.example/a.iso</url></file></metalink>"#;
        assert_eq!(parse_metalink(xml, 2), ["https://opensuse.ucom.am/a.iso", "https://m2.example/a.iso?x=1&y=2"]);
    }

    #[test]
    fn safe_file_names() {
        assert!(safe_name("archlinux-2026.12.01-x86_64.iso").is_ok());
        for bad in ["", "../x.iso", "a/b.iso", ".hidden", "a b.iso", "a\\b"] {
            assert!(safe_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn resolve_offline_with_fixtures() {
        let entry = |id| ENTRIES.iter().find(|e| e.id == id).unwrap();
        let fx = |u: &str| -> Result<String, Msg> {
            Ok(match u {
                "https://archlinux.org/iso/latest/sha256sums.txt" => format!("{H1}  archlinux-2026.12.01-x86_64.iso\n{H1}  archlinux-x86_64.iso\n"),
                "https://releases.ubuntu.com/" => r#"<a href="24.04/"></a><a href="25.10/"></a><a href="26.04/"></a><a href="28.04/"></a>"#.into(),
                "https://releases.ubuntu.com/28.04/SHA256SUMS" => format!("{H2} *ubuntu-28.04-live-server-amd64.iso\n"),
                "https://releases.ubuntu.com/26.04/SHA256SUMS" => format!("{H1} *ubuntu-26.04-desktop-amd64.iso\n{H2} *ubuntu-26.04.1-desktop-amd64.iso\n"),
                _ => return Err(Msg::new("нет", "offline")),
            })
        };
        let r = resolve_with(entry("arch"), &fx).unwrap();
        assert_eq!(r.url, "https://geo.mirror.pkgbuild.com/iso/2026.12.01/archlinux-2026.12.01-x86_64.iso");
        assert!(download::is_official(&r.url));
        let r = resolve_with(entry("ubuntu-desktop-lts"), &fx).unwrap();
        assert_eq!((r.url.as_str(), r.sha256.as_str(), r.version.as_str()), ("https://releases.ubuntu.com/26.04/ubuntu-26.04.1-desktop-amd64.iso", H2, "26.04.1 LTS"));
        // No checksum → clear bilingual failure, never an unverified download.
        let e = resolve_with(entry("debian-netinst"), &fx).unwrap_err();
        assert!(e.ru.contains("контрольную сумму") && e.en.contains("checksum"), "{e:?}");
        assert!(resolve_with(entry("windows-11"), &fx).is_err());
    }

    #[test]
    fn primary_urls_are_official() {
        // Every URL a resolver can produce as primary (or fetch an index from) must pass the
        // download whitelist; mirrors don't need to (they're checksum-protected).
        for u in [
            "https://archlinux.org/iso/latest/sha256sums.txt", "https://geo.mirror.pkgbuild.com/iso/x/y.iso",
            "https://fedoraproject.org/releases.json", "https://download.fedoraproject.org/pub/x.iso",
            "https://releases.ubuntu.com/26.04/SHA256SUMS", "https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/SHA256SUMS",
            "https://pub.linuxmint.io/stable/", "https://mirrors.edge.kernel.org/linuxmint/stable/22.3/x.iso",
            "https://download.opensuse.org/tumbleweed/iso/x.iso.sha256", "https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/x86_64/x.iso",
        ] {
            assert!(download::is_official(u), "{u}");
        }
    }

    #[test]
    fn local_state_roundtrip() {
        let dir = tmp("local");
        assert_eq!(local_state(&dir, "arch"), Local::None);
        let mut s = Saved { file: "a.iso".into(), version: "1".into(), sha256: H1.into(), size: Some(3), verified: false };
        save(&dir, "arch", &s).unwrap();
        assert_eq!(local_state(&dir, "arch"), Local::None); // record but no .part yet
        fs::write(dir.join("a.iso.part"), b"ab").unwrap();
        assert_eq!(local_state(&dir, "arch"), Local::Partial { saved: s.clone(), done: 2 });
        s.verified = true;
        save(&dir, "arch", &s).unwrap();
        fs::write(dir.join("a.iso"), b"abc").unwrap();
        assert_eq!(local_state(&dir, "arch"), Local::Ready { saved: s.clone(), path: dir.join("a.iso") });
        fs::write(dir.join("a.iso"), b"abcd").unwrap(); // size changed since verification
        assert_eq!(local_state(&dir, "arch"), Local::None);
        // A tampered record can't point outside the folder.
        s.file = "../evil".into();
        save(&dir, "arch", &s).unwrap();
        assert_eq!(local_state(&dir, "arch"), Local::None);
        forget(&dir, "arch");
        assert!(load(&dir, "arch").is_none());
    }
}

/// Network checks against the real vendor servers. Run with
/// `cargo test live_ -- --ignored --nocapture`; they fetch only checksum files / indices and
/// a few MB of one ISO (never a whole image).
#[cfg(test)]
mod live_tests {
    use super::*;
    use crate::download::{Download, Event};
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    #[ignore]
    fn live_resolve_all() {
        for e in ENTRIES.iter().filter(|e| !matches!(e.source, Source::Manual(_))) {
            let r = resolve(e).unwrap_or_else(|m| panic!("{}: {}", e.id, m.en));
            println!("{:22} {:14} {} sha={} mirrors={} size={:?}", e.id, r.version, r.url, &r.sha256[..12], r.mirrors.len(), r.size);
            assert!(download::is_official(&r.url), "{}", r.url);
            assert!(download::is_sha256_hex(&r.sha256));
        }
    }

    /// Full download of the smallest entry (Alpine virt, ~70 MB) through the SHA-256 check and the
    /// rename, then the same file with a wrong expected hash must fail and leave no ISO behind.
    #[test]
    #[ignore]
    fn live_full_download_verified() {
        let e = ENTRIES.iter().find(|e| e.id == "alpine-virt").unwrap();
        let r = resolve(e).unwrap();
        let dir = std::env::temp_dir().join(format!("vmforge-full-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let run = |sha: String, dest: PathBuf| {
            let (tx, rx) = mpsc::channel();
            let _h = download::start(Download { url: r.url.clone(), mirrors: r.mirrors.clone(), dest, sha256: sha }, move |ev| {
                let _ = tx.send(ev);
            });
            loop {
                match rx.recv_timeout(Duration::from_secs(300)).expect("event") {
                    Event::Progress { .. } | Event::Verifying => {}
                    ev => return ev,
                }
            }
        };
        let dest = dir.join(&r.file);
        match run(r.sha256.clone(), dest.clone()) {
            Event::Done(p) => assert_eq!(p, dest),
            ev => panic!("unexpected {ev:?}"),
        }
        let got = download::sha256_file(&dest).unwrap();
        println!("{} {} bytes sha256 {got}", r.file, fs::metadata(&dest).unwrap().len());
        assert!(got.eq_ignore_ascii_case(&r.sha256));
        assert!(!download::part_path(&dest).exists());

        let bad = dir.join(format!("bad-{}", r.file));
        match run("0".repeat(64), bad.clone()) {
            Event::Failed(m) => println!("wrong hash rejected: {}", m.en),
            ev => panic!("unexpected {ev:?}"),
        }
        assert!(!bad.exists(), "a file with a wrong hash must not become an ISO");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Download ≥ 3 MB, pause, then start a *new* download on the same .part (as after an app
    /// restart): it must continue from the .part size, not from 0. Then cancel (deletes .part).
    #[test]
    #[ignore]
    fn live_resume_after_restart() {
        let e = ENTRIES.iter().find(|e| e.id == "arch").unwrap();
        let r = resolve(e).unwrap();
        let dir = std::env::temp_dir().join(format!("vmforge-live-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let dest = dir.join(&r.file);
        let mk = || Download { url: r.url.clone(), mirrors: r.mirrors.clone(), dest: dest.clone(), sha256: r.sha256.clone() };

        let (tx, rx) = mpsc::channel();
        let h = download::start(mk(), move |ev| { let _ = tx.send(ev); });
        let mut total = None;
        loop {
            match rx.recv_timeout(Duration::from_secs(60)).expect("event") {
                Event::Progress { done, total: t, .. } if done >= 3 << 20 => { total = t.or(total); h.pause(); break; }
                Event::Progress { total: t, .. } => total = t.or(total),
                ev => panic!("unexpected {ev:?}"),
            }
        }
        while let Ok(ev) = rx.recv_timeout(Duration::from_secs(60)) {
            if ev == Event::Paused { break; }
        }
        drop(h);
        let part = download::part_path(&dest);
        let have = fs::metadata(&part).unwrap().len();
        println!("paused at {have} of {total:?}");
        assert!(have >= 3 << 20);

        let (tx, rx) = mpsc::channel();
        let h = download::start(mk(), move |ev| { let _ = tx.send(ev); });
        match rx.recv_timeout(Duration::from_secs(60)).expect("event") {
            Event::Progress { done, total: t, .. } => {
                println!("restart resumed at {done}, total {t:?}");
                assert_eq!(done, have, "resumed from the .part size");
                assert_eq!(t, total);
            }
            ev => panic!("unexpected {ev:?}"),
        }
        h.cancel();
        loop {
            match rx.recv_timeout(Duration::from_secs(60)).expect("event") {
                Event::Cancelled => break,
                Event::Progress { .. } => {}
                ev => panic!("unexpected {ev:?}"),
            }
        }
        assert!(!part.exists() && !dest.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
