//! Host capability probe (cheap, synchronous, no privileges).
//!
//! Platform calls are raw FFI against system libraries that std already links
//! (kernel32 on Windows, libSystem on macOS), so no extra crates are needed.
//! WinHvPlatform.dll is loaded dynamically: the app must start even when the
//! "Windows Hypervisor Platform" optional feature is disabled.

pub struct HostInfo {
    pub cpus: usize,
    pub ram_mb: u64,
    pub accel: &'static str,
    pub accel_ok: bool,
    /// Human-readable (Russian) explanation why the accelerator is unavailable.
    /// `None` when `accel_ok` is true.
    pub reason: Option<String>,
}

pub fn probe() -> HostInfo {
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2);
    let a = sys::accel();
    HostInfo { cpus, ram_mb: sys::ram_mb().unwrap_or(8192), accel: a.name, accel_ok: a.ok, reason: a.reason }
}

struct Accel {
    name: &'static str,
    ok: bool,
    reason: Option<String>,
}

impl Accel {
    fn ok(name: &'static str) -> Self {
        Accel { name, ok: true, reason: None }
    }
    fn fail(name: &'static str, reason: impl Into<String>) -> Self {
        Accel { name, ok: false, reason: Some(reason.into()) }
    }
}

/// Parse `MemTotal:` from /proc/meminfo contents, in MiB.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_meminfo_mb(s: &str) -> Option<u64> {
    let line = s.lines().find(|l| l.starts_with("MemTotal:"))?;
    let mut it = line["MemTotal:".len()..].split_whitespace();
    let n: u64 = it.next()?.parse().ok()?;
    let mb = match it.next().map(|u| u.to_ascii_lowercase()) {
        None => n / (1024 * 1024), // bytes (never seen in practice, but be safe)
        Some(u) if u == "kb" => n / 1024,
        Some(u) if u == "mb" => n,
        Some(u) if u == "gb" => n * 1024,
        Some(_) => return None,
    };
    (mb > 0).then_some(mb)
}

// ---------------------------------------------------------------- Linux ----
#[cfg(target_os = "linux")]
mod sys {
    use super::Accel;
    use std::io::ErrorKind;
    use std::path::Path;

    pub fn ram_mb() -> Option<u64> {
        super::parse_meminfo_mb(&std::fs::read_to_string("/proc/meminfo").ok()?)
    }

    pub fn accel() -> Accel {
        const N: &str = "KVM";
        match std::fs::OpenOptions::new().read(true).write(true).open("/dev/kvm") {
            Ok(_) => Accel::ok(N),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => Accel::fail(
                N,
                "Нет доступа к /dev/kvm: добавьте пользователя в группу kvm \
                 (sudo usermod -aG kvm $USER) и перезайдите в систему",
            ),
            Err(e) if e.kind() == ErrorKind::NotFound || !Path::new("/dev/kvm").exists() => {
                Accel::fail(N, missing_reason())
            }
            Err(e) => Accel::fail(N, format!("Не удалось открыть /dev/kvm: {e}")),
        }
    }

    fn missing_reason() -> String {
        let vendor_mod =
            Path::new("/sys/module/kvm_intel").exists() || Path::new("/sys/module/kvm_amd").exists();
        if vendor_mod {
            return "Модуль KVM загружен, но /dev/kvm отсутствует (проверьте udev/devtmpfs)".into();
        }
        let cpu_flag = std::fs::read_to_string("/proc/cpuinfo")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("flags"))
                    .map(|l| l.split_whitespace().any(|f| f == "vmx" || f == "svm"))
            });
        match cpu_flag {
            Some(false) => "Процессор не сообщает о поддержке виртуализации (VT-x/AMD-V): \
                            включите её в BIOS/UEFI"
                .into(),
            _ => "Модуль ядра KVM не загружен: выполните sudo modprobe kvm_intel \
                  (или kvm_amd) либо включите виртуализацию в BIOS/UEFI"
                .into(),
        }
    }
}

// -------------------------------------------------------------- Windows ----
#[cfg(target_os = "windows")]
mod sys {
    use super::Accel;
    use std::ffi::c_void;

    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(buf: *mut MemoryStatusEx) -> i32;
        fn LoadLibraryW(name: *const u16) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
    }

    /// HRESULT WHvGetCapability(WHV_CAPABILITY_CODE, VOID*, UINT32, UINT32*)
    type WHvGetCapabilityFn = unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;
    const WHV_CAPABILITY_CODE_HYPERVISOR_PRESENT: u32 = 0;

    pub fn ram_mb() -> Option<u64> {
        // SAFETY: zeroed POD struct with dwLength set, as the API requires.
        let mut st: MemoryStatusEx = unsafe { std::mem::zeroed() };
        st.dw_length = std::mem::size_of::<MemoryStatusEx>() as u32;
        let ok = unsafe { GlobalMemoryStatusEx(&mut st) } != 0;
        (ok && st.ull_total_phys > 0).then(|| st.ull_total_phys / (1024 * 1024))
    }

    pub fn accel() -> Accel {
        const N: &str = "WHPX";
        const NOT_ENABLED: &str = "Компонент Windows «Платформа низкоуровневой оболочки Windows» \
                                   (Windows Hypervisor Platform) не включён: включите его в \
                                   «Компонентах Windows» и перезагрузите компьютер";
        let dll: Vec<u16> = "WinHvPlatform.dll".encode_utf16().chain(Some(0)).collect();
        // SAFETY: NUL-terminated wide string; handle is freed below.
        let module = unsafe { LoadLibraryW(dll.as_ptr()) };
        if module.is_null() {
            return Accel::fail(N, NOT_ENABLED);
        }
        let res = unsafe {
            let p = GetProcAddress(module, b"WHvGetCapability\0".as_ptr());
            if p.is_null() {
                None
            } else {
                let f: WHvGetCapabilityFn = std::mem::transmute(p);
                // WHV_CAPABILITY is a union; 256 bytes (8-aligned) covers every member.
                let mut buf = [0u64; 32];
                let mut written = 0u32;
                let hr = f(
                    WHV_CAPABILITY_CODE_HYPERVISOR_PRESENT,
                    buf.as_mut_ptr().cast(),
                    std::mem::size_of_val(&buf) as u32,
                    &mut written,
                );
                Some((hr, buf[0] as u32 != 0))
            }
        };
        unsafe { FreeLibrary(module) };
        match res {
            None => Accel::fail(N, NOT_ENABLED),
            Some((hr, _)) if hr < 0 => {
                Accel::fail(N, format!("WHvGetCapability завершился с ошибкой 0x{:08X}", hr as u32))
            }
            Some((_, true)) => Accel::ok(N),
            Some((_, false)) => Accel::fail(
                N,
                "Гипервизор Windows не запущен: включите виртуализацию (VT-x/AMD-V) в BIOS/UEFI \
                 и компонент «Платформа низкоуровневой оболочки Windows», затем перезагрузитесь",
            ),
        }
    }
}

// ---------------------------------------------------------------- macOS ----
#[cfg(target_os = "macos")]
mod sys {
    use super::Accel;
    use std::ffi::{c_char, c_int, c_void};

    extern "C" {
        fn sysctlbyname(
            name: *const c_char,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> c_int;
    }

    /// Read a fixed-size integer sysctl; `name` must be NUL-terminated.
    fn sysctl<T: Copy + Default>(name: &[u8]) -> Option<T> {
        debug_assert_eq!(name.last(), Some(&0));
        let mut v = T::default();
        let mut len = std::mem::size_of::<T>();
        // SAFETY: valid C string, buffer of `len` bytes, no new value.
        let rc = unsafe {
            sysctlbyname(name.as_ptr().cast(), (&mut v as *mut T).cast(), &mut len, std::ptr::null_mut(), 0)
        };
        (rc == 0 && len == std::mem::size_of::<T>()).then_some(v)
    }

    pub fn ram_mb() -> Option<u64> {
        sysctl::<u64>(b"hw.memsize\0").filter(|&b| b > 0).map(|b| b / (1024 * 1024))
    }

    pub fn accel() -> Accel {
        const N: &str = "HVF";
        match sysctl::<i32>(b"kern.hv_support\0") {
            Some(1) => Accel::ok(N),
            Some(_) => Accel::fail(N, "Hypervisor.framework недоступен на этом Mac (kern.hv_support = 0)"),
            None => Accel::fail(N, "Не удалось определить поддержку Hypervisor.framework (kern.hv_support)"),
        }
    }
}

// ------------------------------------------------- FreeBSD/NetBSD/... ----
// No supported hardware accelerator yet → TCG.
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
mod sys {
    use super::Accel;

    pub fn ram_mb() -> Option<u64> {
        None
    }

    pub fn accel() -> Accel {
        Accel::fail("TCG", "Аппаратное ускорение на этой ОС не поддерживается: используется TCG (медленно)")
    }
}

#[cfg(test)]
mod tests {
    use super::parse_meminfo_mb;

    #[test]
    fn meminfo_typical() {
        let s = "MemTotal:       32542876 kB\nMemFree:         1234567 kB\n";
        assert_eq!(parse_meminfo_mb(s), Some(31780));
    }

    #[test]
    fn meminfo_not_first_line() {
        let s = "Foo: 1 kB\nMemTotal: 2097152 kB\n";
        assert_eq!(parse_meminfo_mb(s), Some(2048));
    }

    #[test]
    fn meminfo_garbage() {
        assert_eq!(parse_meminfo_mb(""), None);
        assert_eq!(parse_meminfo_mb("MemFree: 100 kB\n"), None);
        assert_eq!(parse_meminfo_mb("MemTotal: abc kB\n"), None);
        assert_eq!(parse_meminfo_mb("MemTotal:\n"), None);
        assert_eq!(parse_meminfo_mb("MemTotal: 100 parsecs\n"), None);
        assert_eq!(parse_meminfo_mb("MemTotal: 0 kB\n"), None);
    }

    #[test]
    fn meminfo_prefix_not_confused() {
        // "MemTotalX" must not exist in practice, but a line merely containing it shouldn't match.
        let s = "XMemTotal: 999 kB\nMemTotal: 4096 kB\n";
        assert_eq!(parse_meminfo_mb(s), Some(4));
    }

    #[test]
    fn probe_is_sane() {
        let h = super::probe();
        assert!(h.cpus >= 1 && h.ram_mb > 0);
        assert_eq!(h.accel_ok, h.reason.is_none());
    }
}
