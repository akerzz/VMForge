//! OS detection from an ISO9660 / UDF image. No external crates; reads only a few hundred KB.
//!
//! Never panics on malformed input: every offset taken from the image is bounds-checked and every
//! read is capped, so a corrupt or hostile ISO can at worst produce `OsFamily::Other` or an error.
#![allow(dead_code)]

use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

const SECTOR: u64 = 2048;
/// Cap for one directory extent (a hostile size field must not make us allocate gigabytes).
const MAX_DIR_BYTES: u64 = 128 * 1024;
/// How many volume descriptors (ISO9660 or UDF VRS) we look at before giving up.
const MAX_DESCRIPTORS: u64 = 32;
/// UDF Anchor Volume Descriptor Pointer location (for 2048-byte sectors).
const UDF_ANCHOR: u64 = 256;
/// Cap for the UDF main volume descriptor sequence.
const MAX_UDF_VDS_SECTORS: u64 = 32;

#[derive(Debug, Clone, PartialEq)]
pub enum OsFamily { Windows, Linux, Bsd, Other }

#[derive(Debug, Clone, PartialEq)]
pub enum Arch { X86_64, Aarch64, Unknown }

#[derive(Debug, Clone, PartialEq)]
pub struct IsoInfo {
    pub family: OsFamily,
    pub name: String,
    pub version: Option<String>,
    pub arch: Arch,
    pub volume_label: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Recommended {
    pub cpus: u32,
    pub ram_mb: u32,
    pub disk_gb: u32,
    pub uefi: bool,
    pub secure_boot: bool,
    pub tpm: bool,
    pub virtio_win: bool,
}

impl IsoInfo {
    pub fn recommended(&self) -> Recommended {
        let r = |cpus, ram_mb, disk_gb, uefi, secure_boot, tpm, virtio_win| Recommended {
            cpus, ram_mb, disk_gb, uefi, secure_boot, tpm, virtio_win,
        };
        match self.family {
            OsFamily::Windows => match self.version.as_deref() {
                Some("7") | Some("8") => r(2, 4096, 40, false, false, false, true),
                Some("10") => r(2, 4096, 64, true, false, false, true),
                // 11, and unknown: current Windows media (CCCOMA_*, ESD-ISO, Server) is 11-era and
                // its installer refuses to run without TPM 2.0 + Secure Boot + UEFI; older Windows
                // versions run fine with them enabled, so this is the safe default.
                _ => r(4, 8192, 80, true, true, true, true),
            },
            OsFamily::Linux => r(2, 4096, 32, true, false, false, false),
            OsFamily::Bsd => r(2, 2048, 20, true, false, false, false),
            OsFamily::Other => r(2, 2048, 20, self.arch == Arch::Aarch64, false, false, false),
        }
    }
}

/// Detect the OS of the ISO at `path`.
pub fn detect(path: &Path) -> io::Result<IsoInfo> {
    let mut f = std::fs::File::open(path)?;
    let file_name = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    detect_reader(&mut f, &file_name)
}

/// What the volume descriptors told us.
#[derive(Default)]
struct Volume {
    label: String,
    /// Root directory record (34 bytes) of the primary volume descriptor, if any.
    root: Option<[u8; 34]>,
}

/// Same as [`detect`] on any seekable reader; `file_name` is only used as a hint.
pub fn detect_reader<R: Read + Seek>(r: &mut R, file_name: &str) -> io::Result<IsoInfo> {
    let vol = read_volume(r)?;
    let label = vol.label;
    let root_entries = match &vol.root {
        Some(rec) => { let (lba, size) = rec_extent(rec); read_entries(r, lba, size).unwrap_or_default() }
        None => Vec::new(),
    };
    let has_root = |n: &str| root_entries.iter().any(|e| e.name == n);
    let mut has_install = false;
    if let Some(src) = root_entries.iter().find(|e| e.is_dir && e.name == "SOURCES") {
        let names = read_entries(r, src.lba, src.size).unwrap_or_default();
        has_install = names.iter().any(|e| matches!(e.name.as_str(), "INSTALL.WIM" | "INSTALL.ESD" | "INSTALL.SWM"));
    }
    let text = format!("{} {}", label, file_name).to_lowercase();
    let arch = detect_arch(&text);
    let windows = |arch: Arch, label: String| {
        let mut version = windows_version(&text);
        // Microsoft never shipped a Windows 10 ARM64 ISO; arm64 install media is 11.
        if version.is_none() && arch == Arch::Aarch64 { version = Some("11".into()); }
        let name = match &version { Some(v) => format!("Windows {v}"), None => "Windows".into() };
        IsoInfo { family: OsFamily::Windows, name, version, arch, volume_label: label }
    };

    // 1. Windows by structure: sources/install.{wim,esd,swm} is unambiguous.
    if has_install {
        return Ok(windows(arch, label));
    }
    // 2. Known Linux / BSD by label or file name.
    for (needle, name, family) in DISTROS {
        if text.contains(needle) {
            let mut version = extract_version(&text, needle);
            if *name == "Arch Linux" {
                // Arch labels are ARCH_YYYYMM -> show as YYYY.MM.
                version = version.map(|v| if v.len() == 6 && !v.contains('.') { format!("{}.{}", &v[..4], &v[4..]) } else { v });
            }
            return Ok(IsoInfo { family: family.clone(), name: (*name).to_string(), version, arch, volume_label: label });
        }
    }
    // 3. Windows by boot manager or label. Modern Windows ISOs are UDF bridge images whose ISO9660
    //    tree holds only README.TXT, so the volume label (CCCOMA_X64FRE_…, ESD-ISO, …) is often the
    //    only hint.
    if has_root("BOOTMGR") || is_windows_text(&text) {
        return Ok(windows(arch, label));
    }
    // 4. Generic Linux live media layout.
    if ["CASPER", "LIVEOS", "ISOLINUX", "SYSLINUX"].iter().any(|n| has_root(n)) {
        let name = if label.is_empty() { "Linux".to_string() } else { label.clone() };
        return Ok(IsoInfo { family: OsFamily::Linux, name, version: None, arch, volume_label: label });
    }
    let name = if label.is_empty() { "Unknown".to_string() } else { label.clone() };
    Ok(IsoInfo { family: OsFamily::Other, name, version: None, arch, volume_label: label })
}

fn is_windows_text(text: &str) -> bool {
    const NEEDLES: &[&str] = &[
        "x64fre", "x86fre", "a64fre", "arm64fre", // CCCOMA_X64FRE_EN-US_DV9, SSS_X64FREE_…, J_CCSA_X64FRE_…
        "cccoma_", "cpba_", "ccsa_", "ccsn_", "cena_", "ctos_",
        "frer_", "frev_", "fre_en", // Windows 7/8 era: GRMCULFRER_EN_DVD, HRM_CENA_X64FREV_EN-US_DV5
        "esd-iso", // Media Creation Tool output
        "windows", "win10", "win11", "win_1", "win7", "win8",
    ];
    NEEDLES.iter().any(|p| text.contains(p))
}

// (lowercase needle, display name, family) — order matters (specific before generic).
const DISTROS: &[(&str, &str, OsFamily)] = &[
    ("linux mint", "Linux Mint", OsFamily::Linux),
    ("linuxmint", "Linux Mint", OsFamily::Linux),
    ("ubuntu", "Ubuntu", OsFamily::Linux),
    ("fedora", "Fedora", OsFamily::Linux),
    ("debian", "Debian", OsFamily::Linux),
    ("arch_", "Arch Linux", OsFamily::Linux),
    ("archlinux", "Arch Linux", OsFamily::Linux),
    ("manjaro", "Manjaro", OsFamily::Linux),
    ("endeavouros", "EndeavourOS", OsFamily::Linux),
    ("opensuse", "openSUSE", OsFamily::Linux),
    ("rocky", "Rocky Linux", OsFamily::Linux),
    ("almalinux", "AlmaLinux", OsFamily::Linux),
    ("centos", "CentOS", OsFamily::Linux),
    ("kali", "Kali Linux", OsFamily::Linux),
    ("pop_os", "Pop!_OS", OsFamily::Linux),
    ("pop-os", "Pop!_OS", OsFamily::Linux),
    ("zorin", "Zorin OS", OsFamily::Linux),
    ("nixos", "NixOS", OsFamily::Linux),
    ("alpine", "Alpine Linux", OsFamily::Linux),
    ("freebsd", "FreeBSD", OsFamily::Bsd),
    ("openbsd", "OpenBSD", OsFamily::Bsd),
    ("netbsd", "NetBSD", OsFamily::Bsd),
];

fn windows_version(text: &str) -> Option<String> {
    let has = |ps: &[&str]| ps.iter().any(|p| text.contains(p));
    if has(&["win11", "windows 11", "windows11", "win_11", "win 11", "windows_11", "windows-11"]) { Some("11".into()) }
    else if has(&["win10", "windows 10", "windows10", "win_10", "win 10", "windows_10", "windows-10"]) { Some("10".into()) }
    else if has(&["win8", "windows 8", "windows8", "windows_8"]) { Some("8".into()) }
    else if has(&["win7", "windows 7", "windows7", "windows_7"]) { Some("7".into()) }
    else { None }
}

fn detect_arch(text: &str) -> Arch {
    let has = |ps: &[&str]| ps.iter().any(|p| text.contains(p));
    if has(&["aarch64", "arm64", "a64fre"]) { Arch::Aarch64 }
    else if has(&["x86_64", "x86-64", "x64", "amd64"]) { Arch::X86_64 }
    else { Arch::Unknown }
}

/// First dotted number after the needle, ignoring arch tokens.
fn extract_version(text: &str, needle: &str) -> Option<String> {
    let mut s = text.to_string();
    for t in ["x86_64", "x86-64", "x64", "amd64", "aarch64", "arm64", "64-bit", "32-bit", "64bit", "32bit", "i386", "i686"] {
        s = s.replace(t, " ");
    }
    let start = s.find(needle).map(|i| i + needle.len()).unwrap_or(0);
    let b = s.as_bytes();
    let mut i = start;
    while i < b.len() && !b[i].is_ascii_digit() { i += 1; }
    let begin = i;
    while i < b.len() && b[i].is_ascii_digit() { i += 1; }
    while i + 1 < b.len() && b[i] == b'.' && b[i + 1].is_ascii_digit() {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() { i += 1; }
    }
    // begin/i sit next to ASCII digits, so they are char boundaries.
    (i > begin).then(|| s[begin..i].to_string())
}

fn ascii(b: &[u8]) -> String {
    String::from_utf8_lossy(b).trim_matches(|c: char| c == ' ' || c == '\0').to_string()
}

fn ucs2be(b: &[u8]) -> String {
    let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units).trim_matches(|c: char| c == ' ' || c == '\0').to_string()
}

/// Reads up to `len` bytes at `off`; a short read (end of file) is not an error.
fn read_at<R: Read + Seek>(r: &mut R, off: u64, len: usize) -> io::Result<Vec<u8>> {
    r.seek(SeekFrom::Start(off))?;
    let mut buf = Vec::with_capacity(len);
    r.take(len as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

fn read_sector<R: Read + Seek>(r: &mut R, lba: u64) -> Option<Vec<u8>> {
    let s = read_at(r, lba.checked_mul(SECTOR)?, SECTOR as usize).ok()?;
    (s.len() == SECTOR as usize).then_some(s)
}

/// Walks the volume descriptor set (ISO9660 PVD / Joliet SVD) and, for UDF images, the UDF
/// volume descriptor sequence. Fails with `InvalidData` if neither file system is present.
fn read_volume<R: Read + Seek>(r: &mut R) -> io::Result<Volume> {
    let mut vol = Volume::default();
    let mut joliet_label = String::new();
    let mut iso = false;
    let mut udf = false;
    for lba in 16..16 + MAX_DESCRIPTORS {
        let Some(s) = read_sector(r, lba) else { break };
        match &s[1..6] {
            b"CD001" => {
                iso = true;
                match s[0] {
                    1 if vol.root.is_none() => {
                        vol.label = ascii(&s[40..72]);
                        let mut root = [0u8; 34];
                        root.copy_from_slice(&s[156..190]);
                        vol.root = Some(root);
                    }
                    // Supplementary descriptor with a Joliet escape sequence: UCS-2 label.
                    2 if s[88] == b'%' && s[89] == b'/' && matches!(s[90], b'@' | b'C' | b'E') => {
                        joliet_label = ucs2be(&s[40..72]);
                    }
                    255 => break,
                    _ => {}
                }
            }
            b"NSR02" | b"NSR03" => udf = true,
            b"BEA01" | b"TEA01" | b"BOOT2" | b"CDW02" => {}
            _ => break,
        }
    }
    if vol.label.is_empty() { vol.label = joliet_label; }
    if udf && vol.label.is_empty() { vol.label = udf_label(r).unwrap_or_default(); }
    if !(iso && vol.root.is_some()) && !udf {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not an ISO9660/UDF image"));
    }
    Ok(vol)
}

/// UDF volume identifier: Anchor (sector 256) -> main volume descriptor sequence ->
/// Primary Volume Descriptor (tag 1) VolumeIdentifier, else Logical Volume Descriptor (tag 6).
fn udf_label<R: Read + Seek>(r: &mut R) -> Option<String> {
    let anchor = read_sector(r, UDF_ANCHOR)?;
    if u16::from_le_bytes([anchor[0], anchor[1]]) != 2 { return None; }
    let len = u32::from_le_bytes(anchor[16..20].try_into().ok()?) as u64;
    let loc = u32::from_le_bytes(anchor[20..24].try_into().ok()?) as u64;
    let sectors = len.div_ceil(SECTOR).min(MAX_UDF_VDS_SECTORS);
    let mut lvd_label = None;
    for i in 0..sectors {
        let Some(s) = read_sector(r, loc + i) else { break };
        match u16::from_le_bytes([s[0], s[1]]) {
            1 => { let l = dstring(&s[24..56]); if !l.is_empty() { return Some(l); } }
            6 if lvd_label.is_none() => lvd_label = Some(dstring(&s[84..212])),
            8 => break,
            _ => {}
        }
    }
    lvd_label.filter(|l| !l.is_empty())
}

/// OSTA CS0 "dstring": [compression id] chars… [used length in last byte].
fn dstring(field: &[u8]) -> String {
    let Some((&used, body)) = field.split_last() else { return String::new() };
    let used = (used as usize).min(body.len());
    if used < 1 { return String::new(); }
    let chars = &body[1..used];
    match body[0] {
        8 => chars.iter().map(|&c| c as char).collect::<String>().trim_matches(|c: char| c == ' ' || c == '\0').to_string(),
        16 => ucs2be(chars),
        _ => String::new(),
    }
}

fn rec_extent(rec: &[u8]) -> (u64, u64) {
    if rec.len() < 14 { return (0, 0); }
    let lba = u32::from_le_bytes([rec[2], rec[3], rec[4], rec[5]]) as u64;
    let size = u32::from_le_bytes([rec[10], rec[11], rec[12], rec[13]]) as u64;
    (lba, size)
}

#[derive(Debug)]
struct Entry {
    /// Upper-case name without the ";1" version suffix and trailing dot.
    name: String,
    is_dir: bool,
    lba: u64,
    size: u64,
}

/// Directory entries of the extent at `lba`/`size` (size capped at [`MAX_DIR_BYTES`]).
fn read_entries<R: Read + Seek>(r: &mut R, lba: u64, size: u64) -> io::Result<Vec<Entry>> {
    let off = lba.checked_mul(SECTOR).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad LBA"))?;
    let data = read_at(r, off, size.min(MAX_DIR_BYTES) as usize)?;
    Ok(parse_entries(&data))
}

/// Parses directory records. Records never cross sector boundaries; a zero length byte means
/// "padding until the end of this sector". Malformed records stop the walk instead of panicking.
fn parse_entries(data: &[u8]) -> Vec<Entry> {
    let sector = SECTOR as usize;
    let mut out = Vec::new();
    let mut p = 0usize;
    while p < data.len() {
        let len = data[p] as usize;
        if len == 0 {
            p = (p / sector + 1) * sector; // padding to next sector (always advances)
            continue;
        }
        let sector_end = ((p / sector + 1) * sector).min(data.len());
        if len < 34 || p + len > sector_end {
            // Corrupt record (too short, or it would cross a sector/extent end): skip to the next
            // sector rather than trusting any further bytes in this one.
            p = (p / sector + 1) * sector;
            continue;
        }
        let rec = &data[p..p + len];
        let nlen = rec[32] as usize;
        // Skip "." (0x00) and ".." (0x01) entries.
        if nlen > 0 && 33 + nlen <= len && !(nlen == 1 && rec[33] <= 1) {
            let raw = ascii(&rec[33..33 + nlen]).to_uppercase();
            let name = raw.split(';').next().unwrap_or("").trim_end_matches('.').to_string();
            let (lba, size) = rec_extent(rec);
            out.push(Entry { name, is_dir: rec[25] & 2 != 0, lba, size });
        }
        p += len;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const S: usize = 2048;

    fn record(name: &[u8], dir: bool, lba: u32, size: u32) -> Vec<u8> {
        let nlen = name.len();
        let mut len = 33 + nlen;
        if len % 2 == 1 { len += 1; }
        let mut v = vec![0u8; len];
        v[0] = len as u8;
        v[2..6].copy_from_slice(&lba.to_le_bytes());
        v[6..10].copy_from_slice(&lba.to_be_bytes());
        v[10..14].copy_from_slice(&size.to_le_bytes());
        v[14..18].copy_from_slice(&size.to_be_bytes());
        v[25] = if dir { 2 } else { 0 };
        v[32] = nlen as u8;
        v[33..33 + nlen].copy_from_slice(name);
        v
    }

    /// Tiny ISO9660 builder: PVD at 16, optional Joliet SVD, terminator, then directories.
    struct Iso {
        img: Vec<u8>,
        next_lba: u32,
    }

    impl Iso {
        fn new(label: &str) -> Self {
            let mut img = vec![0u8; 20 * S];
            let pvd = 16 * S;
            img[pvd] = 1;
            img[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
            img[pvd + 6] = 1;
            for b in &mut img[pvd + 40..pvd + 72] { *b = b' '; }
            img[pvd + 40..pvd + 40 + label.len()].copy_from_slice(label.as_bytes());
            let t = 17 * S;
            img[t] = 255;
            img[t + 1..t + 6].copy_from_slice(b"CD001");
            Iso { img, next_lba: 20 }
        }

        fn with_joliet(mut self, label: &str) -> Self {
            // Shift the terminator to 18 and put a Joliet SVD at 17.
            let (svd, t) = (17 * S, 18 * S);
            self.img.copy_within(svd..svd + 6, t);
            self.img[svd..svd + S].fill(0);
            self.img[svd] = 2;
            self.img[svd + 1..svd + 6].copy_from_slice(b"CD001");
            self.img[svd + 88..svd + 91].copy_from_slice(b"%/E");
            let u: Vec<u8> = label.encode_utf16().flat_map(|c| c.to_be_bytes()).collect();
            self.img[svd + 40..svd + 40 + u.len()].copy_from_slice(&u);
            self
        }

        /// Writes a directory made of `sectors` (each a list of records); returns (lba, size).
        fn dir(&mut self, sectors: Vec<Vec<Vec<u8>>>) -> (u32, u32) {
            let lba = self.next_lba;
            self.next_lba += sectors.len() as u32;
            let need = self.next_lba as usize * S;
            if self.img.len() < need { self.img.resize(need, 0); }
            for (i, recs) in sectors.into_iter().enumerate() {
                let mut p = (lba as usize + i) * S;
                for r in recs {
                    self.img[p..p + r.len()].copy_from_slice(&r);
                    p += r.len();
                }
            }
            (lba, 0)
        }

        fn set_root(&mut self, lba: u32, size: u32) {
            let rec = record(b"\0", true, lba, size);
            let pvd = 16 * S;
            self.img[pvd + 156..pvd + 190].copy_from_slice(&rec[..34]);
        }

        /// Root with the given files/dirs; `SOURCES` (if listed) gets `sources` as children.
        fn simple(label: &str, root: &[&str], sources: &[&str]) -> Vec<u8> {
            let mut iso = Iso::new(label);
            let src_lba = 21u32;
            let mut recs = vec![record(b"\0", true, 20, 2048), record(b"\x01", true, 20, 2048)];
            for n in root {
                recs.push(record(n.as_bytes(), *n == "SOURCES", src_lba, 2048));
            }
            iso.dir(vec![recs]);
            iso.dir(vec![sources.iter().map(|n| record(n.as_bytes(), false, 0, 100)).collect()]);
            iso.set_root(20, 2048);
            iso.img
        }
    }

    fn detect_bytes(img: Vec<u8>, file: &str) -> io::Result<IsoInfo> {
        detect_reader(&mut Cursor::new(img), file)
    }

    fn run(label: &str, file: &str, root: &[&str], sources: &[&str]) -> IsoInfo {
        detect_bytes(Iso::simple(label, root, sources), file).unwrap()
    }

    /// UDF-only image (no ISO9660 PVD): VRS BEA01/NSR02/TEA01, anchor at 256, VDS at 257.
    fn udf_image(label: &str, use_pvd: bool) -> Vec<u8> {
        let mut img = vec![0u8; 260 * S];
        for (i, id) in [b"BEA01", b"NSR02", b"TEA01"].iter().enumerate() {
            let o = (16 + i) * S;
            img[o + 1..o + 6].copy_from_slice(*id);
            img[o + 6] = 1;
        }
        let a = 256 * S;
        img[a..a + 2].copy_from_slice(&2u16.to_le_bytes());
        img[a + 16..a + 20].copy_from_slice(&(3 * 2048u32).to_le_bytes());
        img[a + 20..a + 24].copy_from_slice(&257u32.to_le_bytes());
        let mut put_dstring = |off: usize, field: usize| {
            img[off] = 8;
            img[off + 1..off + 1 + label.len()].copy_from_slice(label.as_bytes());
            img[off + field - 1] = (label.len() + 1) as u8;
        };
        if use_pvd {
            put_dstring(257 * S + 24, 32);
        } else {
            put_dstring(258 * S + 84, 128);
        }
        let (p, l, t) = (257 * S, 258 * S, 259 * S);
        img[p..p + 2].copy_from_slice(&1u16.to_le_bytes());
        img[l..l + 2].copy_from_slice(&6u16.to_le_bytes());
        img[t..t + 2].copy_from_slice(&8u16.to_le_bytes());
        img
    }

    #[test]
    fn windows_11_by_filename() {
        let i = run("CCCOMA_X64FRE_EN-US_DV9", "Win11_23H2_English_x64.iso", &["BOOTMGR;1", "SOURCES"], &["INSTALL.WIM;1"]);
        assert_eq!(i.family, OsFamily::Windows);
        assert_eq!(i.version.as_deref(), Some("11"));
        assert_eq!(i.name, "Windows 11");
        assert_eq!(i.arch, Arch::X86_64);
        let r = i.recommended();
        assert!(r.ram_mb >= 4096 && r.disk_gb >= 64 && r.cpus >= 2);
        assert!(r.uefi && r.secure_boot && r.tpm && r.virtio_win);
    }

    #[test]
    fn windows_10_by_label_only_structure() {
        let i = run("CCCOMA_X64FRE_EN-US_DV9", "win10_22h2.iso", &["SOURCES"], &["INSTALL.ESD;1"]);
        assert_eq!(i.family, OsFamily::Windows);
        assert_eq!(i.version.as_deref(), Some("10"));
        let r = i.recommended();
        assert_eq!((r.cpus, r.ram_mb, r.disk_gb), (2, 4096, 64));
        assert!(r.uefi && !r.tpm && r.virtio_win);
    }

    #[test]
    fn windows_structure_beats_distro_words_in_file_name() {
        // A Windows image someone named after a distro must still be Windows.
        let i = run("CCCOMA_X64FRE_EN-US_DV9", "debian-host-tools.iso", &["SOURCES"], &["install.wim;1"]);
        assert_eq!(i.family, OsFamily::Windows);
    }

    #[test]
    fn windows_by_bootmgr_unknown_version_gets_win11_requirements() {
        let i = run("SOMETHING", "x.iso", &["BOOTMGR"], &[]);
        assert_eq!(i.family, OsFamily::Windows);
        assert_eq!(i.version, None);
        let r = i.recommended();
        assert!(r.uefi && r.secure_boot && r.tpm && r.ram_mb >= 4096 && r.disk_gb >= 64);
    }

    #[test]
    fn windows_udf_bridge_with_only_readme() {
        // Real Windows 10/11 ISOs: ISO9660 tree contains only README.TXT.
        let i = run("CCCOMA_X64FRE_EN-US_DV9", "renamed.iso", &["README.TXT;1"], &[]);
        assert_eq!(i.family, OsFamily::Windows);
        assert_eq!(i.arch, Arch::X86_64);
        assert!(i.recommended().tpm);
        let mct = run("ESD-ISO", "Windows.iso", &["README.TXT;1"], &[]);
        assert_eq!(mct.family, OsFamily::Windows);
        let arm = run("CCCOMA_A64FRE_EN-US_DV9", "x.iso", &["README.TXT;1"], &[]);
        assert_eq!((arm.arch, arm.version.as_deref()), (Arch::Aarch64, Some("11")));
        let w7 = run("GRMCULFRER_EN_DVD", "x.iso", &[], &[]);
        assert_eq!(w7.family, OsFamily::Windows);
        let w7f = run("GRMCULFRER_EN_DVD", "en_windows_7_ultimate_x64_dvd.iso", &[], &[]);
        assert_eq!(w7f.version.as_deref(), Some("7"));
        assert!(!w7f.recommended().secure_boot);
    }

    #[test]
    fn udf_only_image() {
        for use_pvd in [true, false] {
            let i = detect_bytes(udf_image("CCCOMA_X64FRE_EN-US_DV9", use_pvd), "a.iso").unwrap();
            assert_eq!(i.volume_label, "CCCOMA_X64FRE_EN-US_DV9");
            assert_eq!(i.family, OsFamily::Windows);
        }
    }

    #[test]
    fn joliet_label_used_when_pvd_label_empty() {
        let mut iso = Iso::new("").with_joliet("Ubuntu 24.04");
        iso.dir(vec![vec![record(b"\0", true, 20, 2048)]]);
        iso.set_root(20, 2048);
        let i = detect_bytes(iso.img, "x.iso").unwrap();
        assert_eq!(i.volume_label, "Ubuntu 24.04");
        assert_eq!((i.name.as_str(), i.version.as_deref()), ("Ubuntu", Some("24.04")));
    }

    #[test]
    fn fedora() {
        let i = run("Fedora-WS-Live-41-1-4", "Fedora-Workstation-Live-x86_64-41.iso", &["LIVEOS"], &[]);
        assert_eq!(i.family, OsFamily::Linux);
        assert_eq!(i.name, "Fedora");
        assert_eq!(i.version.as_deref(), Some("41"));
        assert_eq!(i.arch, Arch::X86_64);
        let r = i.recommended();
        assert_eq!((r.cpus, r.ram_mb, r.disk_gb), (2, 4096, 32));
        assert!(r.uefi && !r.virtio_win);
    }

    #[test]
    fn ubuntu_and_debian_versions() {
        let u = run("Ubuntu 24.04.1 LTS amd64", "u.iso", &["CASPER"], &[]);
        assert_eq!((u.name.as_str(), u.version.as_deref()), ("Ubuntu", Some("24.04.1")));
        let d = run("Debian 12.5.0 arm64 n", "d.iso", &[], &[]);
        assert_eq!((d.name.as_str(), d.version.as_deref(), d.arch), ("Debian", Some("12.5.0"), Arch::Aarch64));
        let m = run("Linux Mint 22 Cinnamon 64bit", "m.iso", &[], &[]);
        assert_eq!((m.name.as_str(), m.version.as_deref()), ("Linux Mint", Some("22")));
    }

    #[test]
    fn arch_and_freebsd() {
        let a = run("ARCH_202411", "archlinux-x86_64.iso", &[], &[]);
        assert_eq!(a.name, "Arch Linux");
        assert_eq!(a.family, OsFamily::Linux);
        assert_eq!(a.version.as_deref(), Some("2024.11"));
        let f = run("13_2_RELEASE_AMD64_CD", "FreeBSD-13.2-RELEASE-amd64-disc1.iso", &[], &[]);
        assert_eq!(f.family, OsFamily::Bsd);
        assert_eq!(f.version.as_deref(), Some("13.2"));
        assert_eq!(f.arch, Arch::X86_64);
    }

    #[test]
    fn generic_live_linux_and_unknown() {
        let l = run("MYLIVE", "x.iso", &["ISOLINUX"], &[]);
        assert_eq!((l.family, l.name.as_str()), (OsFamily::Linux, "MYLIVE"));
        let i = run("MYDISC", "stuff.iso", &["README"], &[]);
        assert_eq!(i.family, OsFamily::Other);
        assert_eq!(i.volume_label, "MYDISC");
    }

    #[test]
    fn invalid_inputs_are_errors() {
        let bad = detect_bytes(vec![0u8; 40 * S], "x.iso");
        assert_eq!(bad.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(detect_bytes(vec![0u8; 100], "x.iso").is_err());
        assert!(detect_bytes(Vec::new(), "x.iso").is_err());
        // Truncated right inside the PVD.
        let mut img = Iso::simple("X", &[], &[]);
        img.truncate(16 * S + 100);
        assert!(detect_bytes(img, "x.iso").is_err());
    }

    #[test]
    fn names_case_and_version_suffix() {
        let e = parse_entries(&[record(b"install.wim;1", false, 5, 7), record(b"BOOTMGR.", false, 0, 0), record(b"Dir", true, 9, 2048)].concat());
        let names: Vec<_> = e.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["INSTALL.WIM", "BOOTMGR", "DIR"]);
        assert!(e[2].is_dir && !e[0].is_dir);
        assert_eq!((e[0].lba, e[0].size), (5, 7));
    }

    #[test]
    fn directory_spanning_sectors_with_padding() {
        // Fill sector 0 up so the next record must go to sector 1 after zero padding.
        let mut sec0 = vec![record(b"\0", true, 20, 4096), record(b"\x01", true, 20, 4096)];
        let mut used = 68;
        let mut i = 0;
        while used + 48 <= S {
            let r = record(format!("FILE{i:04}.TXT;1").as_bytes(), false, 0, 0);
            used += r.len();
            sec0.push(r);
            i += 1;
        }
        let sec1 = vec![record(b"SOURCES", true, 22, 2048)];
        let mut iso = Iso::new("X");
        iso.dir(vec![sec0, sec1]);
        iso.dir(vec![vec![record(b"INSTALL.WIM;1", false, 0, 1)]]);
        iso.set_root(20, 4096);
        let i = detect_bytes(iso.img, "x.iso").unwrap();
        assert_eq!(i.family, OsFamily::Windows);
    }

    #[test]
    fn malformed_records_do_not_loop_or_panic() {
        // len < 34, len crossing the sector end, len pointing past the extent, name length > len.
        let mut d = vec![0u8; 2 * S];
        d[0] = 5;
        d[S] = 200;
        assert!(parse_entries(&d).is_empty());
        // 59 "." records (34 bytes each) end at 2006; a 60-byte record there would cross into the
        // next sector and must be dropped, while the next sector is still parsed.
        let mut d: Vec<u8> = (0..59).flat_map(|_| record(b"\0", true, 0, 0)).collect();
        d.push(60);
        d.resize(S, 7);
        d.extend(record(b"OK", false, 0, 0));
        let e = parse_entries(&d);
        assert_eq!(e.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["OK"]);
        let mut r = record(b"ABC", false, 0, 0);
        r[32] = 250; // name length larger than record
        let mut d = r.clone();
        d.extend(record(b"OK", false, 0, 0));
        let e = parse_entries(&d);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].name, "OK");
        assert!(parse_entries(&[]).is_empty());
        assert!(parse_entries(&[34]).is_empty());
    }

    #[test]
    fn huge_extents_are_capped() {
        // Root claims a 4 GiB directory at a huge LBA; must neither OOM nor fail detection.
        let mut iso = Iso::new("MYDISC");
        iso.set_root(u32::MAX, u32::MAX);
        let i = detect_bytes(iso.img, "x.iso").unwrap();
        assert_eq!(i.family, OsFamily::Other);
        // SOURCES pointing at a huge extent inside a small file.
        let mut iso = Iso::new("X");
        iso.dir(vec![vec![record(b"SOURCES", true, 21, u32::MAX)]]);
        iso.set_root(20, u32::MAX);
        assert!(detect_bytes(iso.img, "x.iso").is_ok());
    }

    #[test]
    fn version_and_arch_helpers() {
        assert_eq!(extract_version("ubuntu-24.04.1-desktop-amd64.iso", "ubuntu").as_deref(), Some("24.04.1"));
        assert_eq!(extract_version("fedora-x86_64-41.iso", "fedora").as_deref(), Some("41"));
        assert_eq!(extract_version("fedora", "fedora"), None);
        assert_eq!(extract_version("fedora ünïcode 3.", "fedora").as_deref(), Some("3"));
        assert_eq!(detect_arch("ubuntu-24.04-live-server-arm64.iso"), Arch::Aarch64);
        assert_eq!(detect_arch("x86fre"), Arch::Unknown);
        assert_eq!(windows_version("windows 11 x64"), Some("11".into()));
        assert_eq!(windows_version("cccoma_x64fre"), None);
        assert_eq!(dstring(&[]), "");
        assert_eq!(dstring(&[8, b'A', b'B', 0, 200]), "AB");
        assert_eq!(dstring(&[16, 0, b'H', 0, b'i', 5]), "Hi");
    }

    /// xorshift64* — deterministic pseudo-random bytes without extra crates.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: usize) -> usize { (self.next() % n.max(1) as u64) as usize }
    }

    #[test]
    fn fuzz_never_panics() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let bases = [
            Iso::simple("CCCOMA_X64FRE_EN-US_DV9", &["BOOTMGR", "SOURCES"], &["INSTALL.WIM;1"]),
            Iso::simple("Ubuntu 24.04 LTS amd64", &["CASPER", "ISOLINUX"], &[]),
            udf_image("CCCOMA_A64FRE", true),
        ];
        for round in 0..1500 {
            let mut img = bases[round % bases.len()].clone();
            match round % 4 {
                // Random byte flips concentrated on descriptors and directories.
                0 | 1 => {
                    for _ in 0..1 + rng.below(64) {
                        let region = [16 * S, 17 * S, 20 * S, 21 * S, 256 * S, 257 * S][rng.below(6)];
                        let i = (region + rng.below(S)).min(img.len() - 1);
                        img[i] = rng.next() as u8;
                    }
                }
                // Truncation at an arbitrary point.
                2 => { let n = rng.below(img.len() + 1); img.truncate(n); }
                // Pure garbage, sometimes with a valid signature to get past the first check.
                _ => {
                    let n = rng.below(300 * S);
                    img = (0..n).map(|_| rng.next() as u8).collect();
                    if img.len() > 17 * S && rng.below(2) == 0 {
                        img[16 * S] = 1;
                        img[16 * S + 1..16 * S + 6].copy_from_slice(b"CD001");
                    }
                }
            }
            let _ = detect_bytes(img, "fuzz.iso");
        }
    }
}
