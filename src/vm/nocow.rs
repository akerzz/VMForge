//! btrfs NOCOW (`chattr +C`) for VM disk images.
//!
//! Why: a qcow2 on a copy-on-write btrfs file fragments under the guest's random overwrites, and
//! the image gets slower the longer it is used. Measured on this project's reference host
//! (tools/bench/results/2026-12-10-baseline.md, `disk-nocow` vs `base`): seq write ×6, random
//! write 4k QD1 ×1.9, random read 4k QD1 ×1.6, and stable across repetitions instead of degrading.
//!
//! How: `FS_NOCOW_FL` set with `FS_IOC_SETFLAGS` (what `chattr +C` does). btrfs only honours it on
//! empty files; a directory with the flag passes it to files created in it later. So the flag goes
//! on `vms_root()` and on each VM directory *before* `qemu-img create`. Existing images keep CoW;
//! `convert_in_place` rewrites one into a fresh NOCOW file while the VM is off.
//!
//! Trade-off: NOCOW files have no btrfs data checksums and no compression, and a btrfs snapshot
//! of a NOCOW file makes its next write to each extent CoW once.
//!
//! Everything is best effort: a non-btrfs filesystem or any failure means "skip" (debug log only).

use std::path::Path;

/// `statfs.f_type` of btrfs.
pub const BTRFS_SUPER_MAGIC: i64 = 0x9123_683E;
/// `FS_NOCOW_FL` from linux/fs.h.
pub const FS_NOCOW_FL: i32 = 0x0080_0000;

/// NOCOW state of a disk image (or directory).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cow {
    /// Not on btrfs (or unknown): nothing to do.
    NotBtrfs,
    /// On btrfs with the NOCOW flag.
    Nocow,
    /// On btrfs, copy-on-write (fragments under random writes).
    Cow,
}

pub(crate) fn debug(msg: impl AsRef<str>) {
    if std::env::var_os("VMFORGE_DEBUG").is_some() {
        eprintln!("vmforge: {}", msg.as_ref());
    }
}

/// Is `path` on btrfs?
pub fn is_btrfs(path: &Path) -> bool {
    sys::fs_type(path).is_some_and(|t| t == BTRFS_SUPER_MAGIC)
}

/// Free bytes for unprivileged users on the filesystem of `path`.
pub fn free_bytes(path: &Path) -> Option<u64> {
    sys::free_bytes(path)
}

/// Current state of `path` (file or directory).
pub fn state(path: &Path) -> Cow {
    if !is_btrfs(path) {
        return Cow::NotBtrfs;
    }
    match sys::get_flags(path) {
        Ok(f) if f & FS_NOCOW_FL != 0 => Cow::Nocow,
        Ok(_) => Cow::Cow,
        Err(e) => {
            debug(format!("FS_IOC_GETFLAGS {}: {e}", path.display()));
            Cow::NotBtrfs
        }
    }
}

/// Set NOCOW on a directory (new files inherit it) or an *empty* file, if it is on btrfs.
/// Returns whether the flag is set afterwards. Never fails: problems are debug-logged.
pub fn set(path: &Path) -> bool {
    if !is_btrfs(path) {
        debug(format!("{}: not btrfs, NOCOW skipped", path.display()));
        return false;
    }
    let r = sys::get_flags(path).and_then(|f| if f & FS_NOCOW_FL != 0 { Ok(f) } else { sys::set_flags(path, f | FS_NOCOW_FL).map(|_| f) });
    match r {
        Ok(_) => {
            // btrfs silently ignores +C on a non-empty file: read it back.
            let ok = state(path) == Cow::Nocow;
            if !ok {
                debug(format!("{}: NOCOW not applied (file not empty?)", path.display()));
            }
            ok
        }
        Err(e) => {
            debug(format!("{}: cannot set NOCOW: {e}", path.display()));
            false
        }
    }
}

/// Copy `src` into a fresh NOCOW `tmp` (sparse: holes stay holes) — the core of
/// `Manager::optimize_disk`. The caller makes sure nothing uses `src`.
///
/// Steps: create `tmp` empty, set NOCOW on it (verified), copy only the data extents
/// (SEEK_DATA/SEEK_HOLE) with plain read/write (never copy_file_range: on btrfs that may reflink and
/// share extents with the CoW original), `set_len` to the source size, fsync, verify length and
/// the qcow2 header. On error `tmp` is removed and `src` is untouched.
pub fn copy_to_nocow(src: &Path, tmp: &Path) -> Result<(), String> {
    let r = copy_inner(src, tmp);
    if r.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    r
}

fn copy_inner(src: &Path, tmp: &Path) -> Result<(), String> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let _ = std::fs::remove_file(tmp);
    let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    if !set(tmp) {
        return Err("btrfs did not accept the NOCOW attribute".into());
    }
    let mut inp = std::fs::File::open(src).map_err(|e| format!("{}: {e}", src.display()))?;
    let len = inp.metadata().map_err(|e| e.to_string())?.len();
    let mut buf = vec![0u8; 4 << 20];
    let mut pos = 0u64;
    while pos < len {
        let (start, end) = sys::next_data(&inp, pos, len).map_err(|e| format!("SEEK_DATA: {e}"))?;
        if start >= len {
            break;
        }
        inp.seek(SeekFrom::Start(start)).map_err(|e| e.to_string())?;
        out.seek(SeekFrom::Start(start)).map_err(|e| e.to_string())?;
        let mut left = end - start;
        while left > 0 {
            let n = buf.len().min(left as usize);
            inp.read_exact(&mut buf[..n]).map_err(|e| format!("read: {e}"))?;
            out.write_all(&buf[..n]).map_err(|e| format!("write: {e}"))?;
            left -= n as u64;
        }
        pos = end;
    }
    out.set_len(len).map_err(|e| e.to_string())?;
    out.sync_all().map_err(|e| format!("fsync: {e}"))?;
    drop(out);
    // verify: size and the first 64 KiB (qcow2 header + L1 start)
    let got = std::fs::metadata(tmp).map_err(|e| e.to_string())?.len();
    if got != len {
        return Err(format!("size mismatch after copy: {got} != {len}"));
    }
    let head = |p: &Path| -> Result<Vec<u8>, String> {
        let mut f = std::fs::File::open(p).map_err(|e| e.to_string())?;
        let mut b = vec![0u8; (64 * 1024).min(len as usize)];
        f.read_exact(&mut b).map_err(|e| e.to_string())?;
        Ok(b)
    };
    if head(src)? != head(tmp)? {
        return Err("header mismatch after copy".into());
    }
    if state(tmp) != Cow::Nocow {
        return Err("the copy lost the NOCOW attribute".into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod sys {
    use std::os::raw::{c_char, c_int, c_long, c_ulong};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;
    use std::path::Path;

    extern "C" {
        fn statfs(path: *const c_char, buf: *mut StatFs) -> c_int;
        fn ioctl(fd: c_int, req: c_ulong, ...) -> c_int;
        fn lseek64(fd: c_int, off: i64, whence: c_int) -> i64;
    }

    /// `struct statfs` (glibc, 64-bit `fsblkcnt_t`): f_type, f_bsize (`__fsword_t` = long),
    /// f_blocks, f_bfree, f_bavail, ... Only the leading fields are read; the rest is padding
    /// larger than any libc's struct.
    #[repr(C)]
    struct StatFs {
        f_type: c_long,
        f_bsize: c_long,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        _rest: [u64; 32],
    }

    // _IOR('f', 1, long) / _IOW('f', 2, long); the kernel reads/writes an int despite "long".
    const fn ioc(dir: c_ulong, nr: c_ulong) -> c_ulong {
        (dir << 30) | ((std::mem::size_of::<c_long>() as c_ulong) << 16) | ((b'f' as c_ulong) << 8) | nr
    }
    const FS_IOC_GETFLAGS: c_ulong = ioc(2, 1);
    const FS_IOC_SETFLAGS: c_ulong = ioc(1, 2);
    const SEEK_DATA: c_int = 3;
    const SEEK_HOLE: c_int = 4;
    const ENXIO: i32 = 6;

    fn stat(path: &Path) -> Option<StatFs> {
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        // SAFETY: zeroed POD struct, larger than the kernel/glibc struct statfs.
        let mut s: StatFs = unsafe { std::mem::zeroed() };
        // SAFETY: valid C string and a writable buffer of sufficient size.
        (unsafe { statfs(c.as_ptr(), &mut s) } == 0).then_some(s)
    }

    pub fn fs_type(path: &Path) -> Option<i64> {
        // f_type is a signed long; BTRFS_SUPER_MAGIC fits in 32 bits either way
        stat(path).map(|s| s.f_type as i64 & 0xffff_ffff)
    }

    pub fn free_bytes(path: &Path) -> Option<u64> {
        stat(path).map(|s| s.f_bavail.saturating_mul(s.f_bsize.max(0) as u64))
    }

    fn open(path: &Path) -> std::io::Result<std::fs::File> {
        // directories open read-only fine on Linux; the flags ioctls work on read-only fds
        std::fs::File::open(path)
    }

    pub fn get_flags(path: &Path) -> std::io::Result<i32> {
        let f = open(path)?;
        let mut v: c_int = 0;
        // SAFETY: valid fd, pointer to an int the kernel writes.
        if unsafe { ioctl(f.as_raw_fd(), FS_IOC_GETFLAGS, &mut v as *mut c_int) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(v)
    }

    pub fn set_flags(path: &Path, flags: i32) -> std::io::Result<()> {
        let f = open(path)?;
        let v: c_int = flags;
        // SAFETY: valid fd, pointer to an int the kernel reads.
        if unsafe { ioctl(f.as_raw_fd(), FS_IOC_SETFLAGS, &v as *const c_int) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Next data extent `[start, end)` at or after `pos` (`start == len` = only holes left).
    /// Filesystems without SEEK_DATA support report the whole rest as data.
    pub fn next_data(f: &std::fs::File, pos: u64, len: u64) -> std::io::Result<(u64, u64)> {
        let fd = f.as_raw_fd();
        // SAFETY: plain syscalls on a valid fd.
        let start = unsafe { lseek64(fd, pos as i64, SEEK_DATA) };
        if start < 0 {
            let e = std::io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(ENXIO) => Ok((len, len)),
                Some(22) | Some(95) => Ok((pos, len)), // EINVAL/EOPNOTSUPP: no sparse support
                _ => Err(e),
            };
        }
        // SAFETY: as above.
        let end = unsafe { lseek64(fd, start, SEEK_HOLE) };
        if end < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(((start as u64).min(len), (end as u64).min(len)))
    }
}

#[cfg(not(target_os = "linux"))]
mod sys {
    use std::path::Path;
    pub fn fs_type(_: &Path) -> Option<i64> {
        None
    }
    pub fn free_bytes(_: &Path) -> Option<u64> {
        None
    }
    pub fn get_flags(_: &Path) -> std::io::Result<i32> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    pub fn set_flags(_: &Path, _: i32) -> std::io::Result<()> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    pub fn next_data(_: &std::fs::File, pos: u64, len: u64) -> std::io::Result<(u64, u64)> {
        Ok((pos, len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom, Write};

    /// Runs against the project's own filesystem (btrfs on the dev host → really exercised;
    /// elsewhere only the "not btrfs" path is checked).
    #[test]
    fn nocow_dir_file_and_sparse_copy() {
        let d = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("target/nocow-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let btrfs = is_btrfs(&d);
        assert!(free_bytes(&d).unwrap_or(1) > 0);
        // a CoW image with data at the start and at 64 MiB, hole in between
        let cow = d.join("cow.img");
        {
            let mut f = std::fs::File::create(&cow).unwrap();
            f.write_all(&[7u8; 70 * 1024]).unwrap();
            f.seek(SeekFrom::Start(64 << 20)).unwrap();
            f.write_all(b"tail").unwrap();
            f.set_len(128 << 20).unwrap();
        }
        let sub = d.join("vm");
        std::fs::create_dir(&sub).unwrap();
        assert_eq!(set(&sub), btrfs);
        if !btrfs {
            assert_eq!(state(&cow), Cow::NotBtrfs);
            std::fs::remove_dir_all(&d).unwrap();
            return;
        }
        assert_eq!(state(&cow), Cow::Cow);
        assert!(!set(&cow), "non-empty file cannot become NOCOW");
        assert_eq!(state(&sub), Cow::Nocow);
        // new files inherit the directory flag
        std::fs::write(sub.join("new"), b"x").unwrap();
        assert_eq!(state(&sub.join("new")), Cow::Nocow);
        // sparse copy
        let tmp = d.join("copy.img");
        copy_to_nocow(&cow, &tmp).unwrap();
        assert_eq!(state(&tmp), Cow::Nocow);
        assert_eq!(std::fs::read(&cow).unwrap(), std::fs::read(&tmp).unwrap());
        use std::os::unix::fs::MetadataExt;
        assert!(std::fs::metadata(&tmp).unwrap().blocks() * 512 < 8 << 20, "holes must stay holes");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
