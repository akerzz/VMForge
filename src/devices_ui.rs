//! Stage 5 sections of the VM detail page — snapshots, shared folders, USB, PCI passthrough —
//! and their dialogs: glue between the `Dev` global (ui/devices.slint) and
//! `vm::{snapshot, share, usb, vfio}`. Everything that may block (qemu-img, QMP jobs, sysfs
//! walks, apply) runs on worker threads through `bg`; results for a VM that is no longer shown
//! are dropped.

use crate::vm::config::{data_root, VmConfig};
use crate::vm::manager::{Manager, RunState};
use crate::vm::settings::Reason;
use crate::vm::{share, snapshot, usb, vfio};
use crate::{apply_summary, bg, expand, refresh_settings, run_state, vm_row, with_ctx, AppWindow, Ctx, Dev, PciItem, ShareItem, SnapItem, UsbItem, VmData};
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

/// UI-thread state of the device sections (lives in `Ctx::dev`).
#[derive(Default)]
pub struct DevState {
    /// VM the sections currently show.
    for_id: String,
    /// Bumped on every refresh request; older fetch results are dropped.
    gen: u64,
    snaps: Vec<snapshot::Snapshot>,
    /// A snapshot job runs for this VM.
    snap_job: Option<String>,
    shares: Vec<share::Share>,
    /// Tag the form suggested (replaced when the folder changes, unless the user edited it).
    auto_tag: String,
    usb_rows: Vec<usb::UsbRow>,
    usb_host: Vec<usb::UsbDevice>,
    usb_polling: bool,
    pci_host: Option<vfio::VfioHost>,
    /// PCI addresses in `Dev.pci` order.
    pci_addrs: Vec<String>,
    picking: bool,
    confirm: Option<Pending>,
}

/// Action waiting for the confirm dialog.
enum Pending {
    Revert { id: String, name: String },
    Delete { id: String, name: String },
    UsbAttach { id: String, dev: Box<usb::UsbDevice> },
}

#[derive(Clone, Copy)]
enum SnapOp {
    Create,
    Revert,
    Delete,
}

fn dev(a: &AppWindow) -> Dev<'_> {
    a.global::<Dev>()
}

fn model<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}

fn strings(v: Vec<String>) -> ModelRc<SharedString> {
    model(v.into_iter().map(SharedString::from).collect())
}

fn join(rs: &[Reason], en: bool, sep: &str) -> String {
    rs.iter().map(|r| r.text(en)).collect::<Vec<_>>().join(sep)
}

/// The VM on the detail page: (config, run state).
fn shown(ctx: &Ctx) -> Option<(VmConfig, RunState)> {
    let a = ctx.app()?;
    let sel = a.get_selected();
    if a.get_page() != 3 || sel < 0 {
        return None;
    }
    let cfg = ctx.cfgs.borrow().get(sel as usize).cloned()?;
    let st = ctx.vms.row_data(sel as usize).map_or(RunState::Off, |r| run_state(r.state));
    Some((cfg, st))
}

fn busy_msg(ctx: &Ctx) -> String {
    ctx.tr("ВМ сейчас занята другой операцией — повторите позже.", "The VM is busy with another operation — try again shortly.")
}

// ------------------------------------------------------------------------------- formatting

/// Local "12.12.2026 14:05" (ru) / "2026-12-12 14:05" (en).
fn fmt_time(ts: i64, en: bool) -> String {
    let (y, mo, d, h, mi) = local_time(ts);
    if en {
        format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}")
    } else {
        format!("{d:02}.{mo:02}.{y:04} {h:02}:{mi:02}")
    }
}

#[cfg(target_os = "linux")]
fn local_time(ts: i64) -> (i32, i32, i32, i32, i32) {
    #[repr(C)]
    struct Tm {
        sec: i32,
        min: i32,
        hour: i32,
        mday: i32,
        mon: i32,
        year: i32,
        wday: i32,
        yday: i32,
        isdst: i32,
        gmtoff: i64,
        zone: *const u8,
    }
    extern "C" {
        fn localtime_r(t: *const i64, out: *mut Tm) -> *mut Tm;
    }
    let mut tm = Tm { sec: 0, min: 0, hour: 0, mday: 0, mon: 0, year: 0, wday: 0, yday: 0, isdst: 0, gmtoff: 0, zone: std::ptr::null() };
    // SAFETY: localtime_r only writes the provided struct (glibc/musl `struct tm` layout on 64-bit Linux).
    if unsafe { localtime_r(&ts, &mut tm) }.is_null() {
        return utc_time(ts);
    }
    (tm.year + 1900, tm.mon + 1, tm.mday, tm.hour, tm.min)
}

#[cfg(not(target_os = "linux"))]
fn local_time(ts: i64) -> (i32, i32, i32, i32, i32) {
    utc_time(ts)
}

/// Civil date from unix seconds (UTC).
fn utc_time(ts: i64) -> (i32, i32, i32, i32, i32) {
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y as i32, m as i32, d as i32, (secs / 3600) as i32, (secs % 3600 / 60) as i32)
}

/// Shell commands (and fstab-style lines) inside an instruction text, for copy buttons.
/// Commands start with `sudo` / `echo` / `printf` / `virtiofs.exe` and end at an unquoted `;`,
/// newline, unbalanced `)`, ` (`, `, ` / `. `, or the first non-ASCII character (the prose around
/// them is Russian or English, the commands are ASCII).
pub fn copyables(text: &str) -> Vec<String> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut covered: Vec<(usize, usize)> = Vec::new();
    // A line right after "...:" that is not prose (e.g. the /etc/fstab entry).
    let mut off = 0;
    let lines: Vec<&str> = text.split('\n').collect();
    for (k, l) in lines.iter().enumerate() {
        if k > 0 && lines[k - 1].trim_end().ends_with(':') && l.is_ascii() && !l.trim().is_empty() && !l.contains("sudo ") {
            out.push((off, l.trim().to_string()));
            covered.push((off, off + l.len()));
        }
        off += l.len() + 1;
    }
    const STARTS: [&str; 4] = ["sudo ", "echo ", "printf ", "virtiofs.exe "];
    let mut prev: Option<char> = None;
    let mut skip_to = 0;
    for (i, c) in text.char_indices() {
        let word_start = prev.is_none_or(|p| !(p.is_alphanumeric() || p == '-' || p == '_' || p == '/'));
        prev = Some(c);
        if i < skip_to || !word_start || covered.iter().any(|&(s, e)| i >= s && i < e) {
            continue;
        }
        if STARTS.iter().any(|s| text[i..].starts_with(s)) {
            let end = cmd_end(text, i);
            let cmd = text[i..end].trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '.' | ',' | ':'));
            out.push((i, cmd.to_string()));
            covered.push((i, end));
            skip_to = end;
        }
    }
    out.sort_by_key(|(p, _)| *p);
    let mut seen = std::collections::HashSet::new();
    out.into_iter().map(|(_, c)| c).filter(|c| !c.is_empty() && seen.insert(c.clone())).collect()
}

fn cmd_end(t: &str, start: usize) -> usize {
    let mut quote: Option<char> = None;
    let mut depth = 0i32;
    let mut prev = ' ';
    for (k, c) in t[start..].char_indices() {
        let pos = start + k;
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            prev = c;
            continue;
        }
        let next_space = t[pos + c.len_utf8()..].chars().next().is_none_or(char::is_whitespace);
        match c {
            '\'' | '"' => quote = Some(c),
            '(' if prev.is_whitespace() => return pos,
            '(' => depth += 1,
            ')' if depth == 0 => return pos,
            ')' => depth -= 1,
            ';' | '\n' | '«' | '»' => return pos,
            ',' | '.' if next_space => return pos,
            c if !c.is_ascii() => return pos,
            _ => {}
        }
        prev = c;
    }
    t.len()
}

fn backend_name(b: share::Backend) -> &'static str {
    match b {
        share::Backend::Virtiofs => "virtio-fs",
        share::Backend::NineP => "virtio-9p",
        share::Backend::None => "",
    }
}

/// A no-access reason without the inline rule (the row shows a copyable command instead).
fn access_text(r: &Reason, en: bool) -> String {
    let t = r.text(en);
    if r.code != "usb_no_access" {
        return t.to_string();
    }
    let first = t.find(". ").map_or(t, |k| &t[..=k]);
    let tail = if en {
        "Allow it with a udev rule (needs administrator rights), then replug the device:"
    } else {
        "Разрешите доступ правилом udev (нужны права администратора), затем переподключите устройство:"
    };
    format!("{first} {tail}")
}

/// One command that installs the udev rule for a USB device model.
fn udev_command(vendor: u16, product: u16) -> String {
    format!(
        "echo '{}' | sudo tee -a {} && sudo udevadm control --reload && sudo udevadm trigger",
        usb::udev_rule(vendor, product),
        usb::UDEV_RULE_FILE
    )
}

// ------------------------------------------------------------------------------ refreshing

/// Everything the sections show, collected on a worker thread.
struct Fetch {
    id: String,
    snaps: Option<Result<snapshot::Listing, Reason>>,
    locks: share::Locks,
    backend: share::Backend,
    backend_live: bool,
    usb_host: Vec<usb::UsbDevice>,
    usb_live: Option<Result<Vec<usb::Attached>, Reason>>,
    pci: vfio::VfioHost,
}

fn fetch(m: &Manager, cfg: &VmConfig, state: RunState, with_snaps: bool) -> Fetch {
    let snaps = with_snaps.then(|| m.snapshot_access(&cfg.id, false, |q| snapshot::list(cfg, &m.caps, q)).and_then(|r| r));
    let live = m.share_backend(&cfg.id);
    let backend = live.unwrap_or_else(|| share::choose(cfg.guest, m.caps.perf.memfd, &share::host_caps(&m.caps.qemu), cfg.shares.iter().any(|s| s.readonly), false).0);
    Fetch {
        id: cfg.id.clone(),
        snaps,
        locks: m.share_locks(cfg),
        backend,
        backend_live: live.is_some(),
        usb_host: usb::list(),
        usb_live: (state != RunState::Off).then(|| m.usb_attached(&cfg.id)),
        pci: vfio::VfioHost::probe(),
    }
}

/// Re-read everything for the VM on the detail page (no-op on other pages).
pub fn refresh(ctx: &Rc<Ctx>) {
    let (Some(a), Some(m)) = (ctx.app(), ctx.mgr.clone()) else { return };
    let Some((cfg, state)) = shown(ctx) else { return };
    let d = dev(&a);
    let gen = {
        let mut st = ctx.dev.borrow_mut();
        if st.for_id != cfg.id {
            // Another VM: start from empty sections.
            st.for_id = cfg.id.clone();
            st.snaps.clear();
            st.usb_rows.clear();
            st.pci_addrs.clear();
            st.confirm = None;
            d.set_snap_loaded(false);
            d.set_snaps(model(vec![]));
            d.set_snap_error("".into());
            d.set_snap_notes("".into());
            d.set_snap_create_lock("".into());
            d.set_snap_dialog(false);
            d.set_confirm_open(false);
            d.set_share_form(false);
            d.set_usb(model(vec![]));
            d.set_usb_loaded(false);
            d.set_pci(model(vec![]));
            d.set_pci_loaded(false);
        }
        d.set_snap_busy(st.snap_job.as_deref() == Some(cfg.id.as_str()));
        st.gen += 1;
        st.gen
    };
    let with_snaps = ctx.dev.borrow().snap_job.as_deref() != Some(cfg.id.as_str());
    bg(
        move || (fetch(&m, &cfg, state, with_snaps), cfg, state),
        move |c, (f, cfg, state)| {
            if c.dev.borrow().gen != gen || c.dev.borrow().for_id != f.id {
                return;
            }
            show(c, f, &cfg, state);
        },
    );
}

fn show(ctx: &Ctx, f: Fetch, cfg: &VmConfig, state: RunState) {
    let Some(a) = ctx.app() else { return };
    let d = dev(&a);
    let en = ctx.en();
    // ---- snapshots
    if let Some(l) = f.snaps {
        d.set_snap_loaded(true);
        match l {
            Ok(l) => {
                d.set_snap_error("".into());
                d.set_snap_notes(join(&l.notes, en, "\n").into());
                d.set_snap_create_lock(l.create_blocker.as_ref().map(|r| r.text(en)).unwrap_or("").into());
                d.set_snaps(model(l.items.iter().map(|s| snap_item(s, en)).collect()));
                ctx.dev.borrow_mut().snaps = l.items;
            }
            Err(e) => {
                d.set_snap_error(e.text(en).into());
                d.set_snap_create_lock(e.text(en).into());
                d.set_snaps(model(vec![]));
                ctx.dev.borrow_mut().snaps.clear();
            }
        }
    }
    // ---- shared folders
    d.set_share_add_lock(f.locks.add.as_ref().map(|r| r.text(en)).unwrap_or("").into());
    d.set_share_remove_lock(f.locks.remove.as_ref().map(|r| r.text(en)).unwrap_or("").into());
    d.set_share_backend(backend_name(f.backend).into());
    d.set_share_backend_live(f.backend_live);
    d.set_shares(model(
        cfg.shares
            .iter()
            .map(|s| {
                let help = share::guest_help(cfg.guest, f.backend, s).text(en).to_string();
                ShareItem {
                    host: s.host.display().to_string().into(),
                    tag: s.tag.as_str().into(),
                    readonly: s.readonly,
                    cmds: strings(copyables(&help)),
                    help: help.into(),
                }
            })
            .collect(),
    ));
    ctx.dev.borrow_mut().shares = cfg.shares.clone();
    // ---- USB
    let live = match f.usb_live {
        Some(Ok(v)) => Some(v),
        Some(Err(e)) => {
            eprintln!("vmforge: usb_attached: {}", e.text(true));
            None
        }
        None => None,
    };
    show_usb(ctx, &d, cfg, f.usb_host, live.as_deref(), en, true);
    // ---- PCI
    show_pci(ctx, &d, cfg, state, f.pci, en);
}

fn snap_item(s: &snapshot::Snapshot, en: bool) -> SnapItem {
    let kind = if s.with_ram {
        let mb = s.vm_state_size.div_ceil(1024 * 1024);
        format!("{} · {mb} {}", if en { "With memory" } else { "С памятью" }, if en { "MB" } else { "МБ" })
    } else if en {
        "Disk only".into()
    } else {
        "Только диск".into()
    };
    let (mode, reason) = match &s.revert {
        snapshot::Revert::Full => (0, String::new()),
        snapshot::Revert::Resume => (1, String::new()),
        snapshot::Revert::DiskOnly(r) => (2, r.text(en).to_string()),
        snapshot::Revert::Blocked(r) => (3, r.text(en).to_string()),
    };
    SnapItem {
        name: s.name.as_str().into(),
        date: if s.created > 0 { fmt_time(s.created, en) } else { "—".into() }.into(),
        kind: kind.into(),
        with_ram: s.with_ram,
        current: s.current,
        pending: s.pending,
        tpm: s.tpm_saved,
        incomplete: !s.complete,
        mode,
        reason: reason.into(),
    }
}

fn show_usb(ctx: &Ctx, d: &Dev, cfg: &VmConfig, host: Vec<usb::UsbDevice>, live: Option<&[usb::Attached]>, en: bool, force: bool) {
    let rows = usb::rows(&host, &cfg.usb, live);
    let mut st = ctx.dev.borrow_mut();
    if !force && rows == st.usb_rows {
        return;
    }
    let items = rows
        .iter()
        .map(|r| {
            let dv = r.device.as_ref();
            let mut detail = vec![r.id_str.clone()];
            if let Some(p) = &r.port {
                detail.push(format!("{} {p}", if en { "port" } else { "порт" }));
            }
            if let Some(dv) = dv {
                detail.push(dv.speed_label());
                detail.push(dv.kind().text(en).to_string());
            }
            UsbItem {
                label: r.label.as_str().into(),
                detail: detail.join(" · ").into(),
                status: r.status.text(en).into(),
                present: dv.is_some(),
                at_start: r.config.is_some(),
                attached: r.live.is_some(),
                warn: dv.is_some_and(|d| !d.warnings.is_empty()),
                access: dv.and_then(|d| d.access.as_ref()).map(|r| access_text(r, en)).unwrap_or_default().into(),
                udev: dv.filter(|d| d.access.as_ref().is_some_and(|r| r.code == "usb_no_access")).map(|d| udev_command(d.vendor, d.product)).unwrap_or_default().into(),
            }
        })
        .collect();
    d.set_usb(model(items));
    d.set_usb_loaded(true);
    st.usb_rows = rows;
    st.usb_host = host;
}

fn show_pci(ctx: &Ctx, d: &Dev, cfg: &VmConfig, state: RunState, host: vfio::VfioHost, en: bool) {
    let host_rs = host.host_reasons(cfg.ram_mb);
    let host_codes: Vec<&str> = host_rs.iter().map(|r| r.code).collect();
    let host_text = join(&host_rs, en, "\n\n");
    d.set_pci_host(host_text.as_str().into());
    d.set_pci_host_cmds(strings(copyables(&host_text)));
    d.set_pci_lock(vfio::edit_lock(state).as_ref().map(|r| r.text(en)).unwrap_or("").into());
    let notes = if vfio::active(cfg) {
        let b = vfio::blocks(cfg);
        let mut v = vec![if en {
            "All guest RAM is pinned while the VM runs (start takes longer, the host cannot reclaim it).".to_string()
        } else {
            "Вся память гостя закрепляется на время работы ВМ (запуск дольше, хост не может её забрать).".to_string()
        }];
        v.extend([b.balloon, b.live_snapshot, b.migration].into_iter().flatten().map(|r| r.text(en).to_string()));
        v.join("\n")
    } else {
        String::new()
    };
    d.set_pci_notes(notes.into());
    let mut items = Vec::new();
    let mut addrs = Vec::new();
    let item = |p: Option<&vfio::PciPassthrough>, label: String, info: String, e: vfio::Eligibility| {
        let err: Vec<&Reason> = e.errors.iter().filter(|r| !host_codes.contains(&r.code)).collect();
        let error = err.first().map(|r| r.text(en).to_string()).unwrap_or_default();
        PciItem {
            index: 0,
            label: label.into(),
            info: info.into(),
            ok: e.ok(),
            cmds: strings(copyables(&error)),
            error: error.into(),
            warnings: join(&e.warnings, en, "\n").into(),
            added: p.is_some(),
            vga: p.is_some_and(|p| p.is_vga()),
            x_vga: p.is_some_and(|p| p.x_vga),
            rom: p.and_then(|p| p.rom_file.as_ref()).map(|f| f.display().to_string()).unwrap_or_default().into(),
        }
    };
    for dv in host.candidates() {
        let p = cfg.pci_passthrough.iter().find(|p| p.addr == dv.addr);
        let group = match dv.group {
            Some(g) => format!("{} {g}", if en { "IOMMU group" } else { "группа IOMMU" }),
            None => (if en { "no IOMMU group" } else { "нет группы IOMMU" }).to_string(),
        };
        let driver = format!("{} {}", if en { "driver" } else { "драйвер" }, dv.driver.as_deref().unwrap_or(if en { "none" } else { "нет" }));
        let info = format!("{} · {} · {driver} · {group}", dv.kind.label(en), dv.ids());
        items.push(item(p, dv.label(), info, host.check(&dv.addr, cfg.ram_mb)));
        addrs.push(dv.addr.clone());
    }
    // Configured devices the host does not have (any more): listed so they can be removed.
    let missing: Vec<&vfio::PciPassthrough> = cfg.pci_passthrough.iter().filter(|p| !addrs.contains(&p.addr)).collect();
    for p in missing {
        let e = vfio::Eligibility {
            errors: vec![Reason::new("vfio_not_found", format!("PCI-устройство {} не найдено на хосте.", p.addr), format!("PCI device {} was not found on the host.", p.addr))],
            warnings: vec![],
        };
        items.push(item(Some(p), p.addr.clone(), format!("{:04x}:{:04x}", p.vendor, p.device), e));
        addrs.push(p.addr.clone());
    }
    for (k, it) in items.iter_mut().enumerate() {
        it.index = k as i32;
    }
    d.set_pci_added(model(items.iter().filter(|p| p.added).cloned().collect()));
    d.set_pci(model(items));
    d.set_pci_loaded(true);
    let mut st = ctx.dev.borrow_mut();
    st.pci_host = Some(host);
    st.pci_addrs = addrs;
}

/// Hotplug polling (every 2 s, 4 s in low-power mode): host USB list + live attachments.
fn poll_usb(ctx: &Rc<Ctx>) {
    let Some((cfg, state)) = shown(ctx) else { return };
    if ctx.dev.borrow().usb_polling || ctx.dev.borrow().for_id != cfg.id {
        return;
    }
    let m = ctx.mgr.clone();
    ctx.dev.borrow_mut().usb_polling = true;
    let id = cfg.id.clone();
    bg(
        move || {
            let live = match (&m, state) {
                (Some(m), RunState::Running | RunState::Paused) => m.usb_attached(&id).ok(),
                _ => None,
            };
            (usb::list(), live)
        },
        move |c, (host, live)| {
            c.dev.borrow_mut().usb_polling = false;
            let Some((cfg, _)) = shown(c).filter(|(cfg, _)| cfg.id == c.dev.borrow().for_id) else { return };
            let Some(a) = c.app() else { return };
            if c.dev.borrow().confirm.is_some() || dev(&a).get_usb_busy() {
                return; // row indices must stay stable while the user decides / an action runs
            }
            show_usb(c, &dev(&a), &cfg, host, live.as_deref(), c.en(), false);
        },
    );
}

// --------------------------------------------------------------------------- config changes

/// Save a changed device list through `Manager::apply` (live where possible), then refresh.
fn change_cfg(ctx: &Rc<Ctx>, busy: fn(&Dev, bool), edit: impl FnOnce(&mut VmConfig) -> Result<(), Reason>, ok: impl FnOnce(&Rc<Ctx>) + Send + 'static) {
    let Some((old, _)) = shown(ctx) else { return };
    let Some(m) = ctx.manager() else { return };
    let mut new = old.clone();
    if let Err(e) = edit(&mut new) {
        ctx.toast(e.text(ctx.en()));
        return;
    }
    if !ctx.pending.borrow_mut().insert(old.id.clone()) {
        ctx.toast(busy_msg(ctx));
        refresh(ctx);
        return;
    }
    let Some(a) = ctx.app() else { return };
    busy(&dev(&a), true);
    let id = old.id.clone();
    bg(move || m.apply(&old, &new), move |c, r| {
        c.finish(&id);
        if let Some(a) = c.app() {
            busy(&dev(&a), false);
        }
        let en = c.en();
        match r {
            Ok(rep) => {
                adopt(c, &id, rep.config.clone());
                if !rep.failed.is_empty() {
                    c.toast(apply_summary(&rep, en));
                } else if !(rep.live.is_empty() && rep.next_boot.is_empty() && rep.notes.is_empty()) {
                    c.note(apply_summary(&rep, en));
                }
                ok(c);
            }
            Err(e) => c.toast(e.text(en)),
        }
        refresh_settings(c);
    });
}

/// Adopt a saved config for VM `id` (row + cached config).
fn adopt(ctx: &Ctx, id: &str, cfg: VmConfig) {
    let Some(i) = ctx.index_of(id) else { return };
    if let Some(row) = ctx.vms.row_data(i) {
        let fresh = vm_row(&cfg, row.state);
        ctx.vms.set_row_data(i, VmData { cpu_load: row.cpu_load, line: row.line, area: row.area, ..fresh });
    }
    ctx.cfgs.borrow_mut()[i] = cfg;
}

// -------------------------------------------------------------------------------- snapshots

fn snap_open_dialog(ctx: &Rc<Ctx>) {
    let Some(a) = ctx.app() else { return };
    let d = dev(&a);
    if d.get_snap_busy() {
        return;
    }
    let name = snapshot::suggest_name(&ctx.dev.borrow().snaps, ctx.en());
    d.set_snap_name(name.into());
    d.set_snap_dialog(true);
}

fn snap_validate(ctx: &Ctx, name: &str) -> String {
    match snapshot::validate_name(name, &ctx.dev.borrow().snaps) {
        Ok(()) => String::new(),
        Err(e) => e.text(ctx.en()).to_string(),
    }
}

fn snap_ask(ctx: &Rc<Ctx>, i: usize, op: SnapOp) {
    let Some((cfg, state)) = shown(ctx) else { return };
    let Some(s) = ctx.dev.borrow().snaps.get(i).cloned() else { return };
    let Some(a) = ctx.app() else { return };
    let en = ctx.en();
    let d = dev(&a);
    let when = if s.created > 0 { fmt_time(s.created, en) } else { String::new() };
    let (title, text, ok) = match op {
        SnapOp::Delete => (
            if en { format!("Delete snapshot “{}”?", s.name) } else { format!("Удалить снимок «{}»?", s.name) },
            if en {
                "The snapshot is deleted for good and cannot be restored. The VM's current state does not change.".to_string()
            } else {
                "Снимок будет удалён безвозвратно. Текущее состояние ВМ не изменится.".to_string()
            },
            if en { "Delete" } else { "Удалить" },
        ),
        _ => {
            let running = state != RunState::Off;
            let lost = match (&s.revert, running, en) {
                (snapshot::Revert::Full, true, true) => format!("The VM's current state — disk and memory, including unsaved work in running programs — is lost and replaced by the state of {when}."),
                (snapshot::Revert::Full, true, false) => format!("Текущее состояние ВМ — диск и память, включая несохранённую работу в запущенных программах, — будет потеряно и заменено состоянием на {when}."),
                (snapshot::Revert::Full, false, true) => format!("All disk changes made after {when} are lost."),
                (snapshot::Revert::Full, false, false) => format!("Все изменения диска после {when} будут потеряны."),
                (snapshot::Revert::Resume, _, true) => format!("The disk goes back to {when} now; the memory state (running programs) is restored at the next start. All disk changes made since then are lost."),
                (snapshot::Revert::Resume, _, false) => format!("Диск вернётся к состоянию на {when} сейчас, память (запущенные программы) — при следующем запуске. Все изменения диска после этого момента будут потеряны."),
                (snapshot::Revert::DiskOnly(r), _, true) => format!("Only the disk can be restored: {} All disk changes made after {when} are lost.", r.text(en)),
                (snapshot::Revert::DiskOnly(r), _, false) => format!("Можно восстановить только диск: {} Все изменения диска после {when} будут потеряны.", r.text(en)),
                (snapshot::Revert::Blocked(r), _, _) => {
                    ctx.toast(r.text(en));
                    return;
                }
            };
            let tip = if s.current {
                String::new()
            } else if en {
                " This cannot be undone — take a snapshot of the current state first if you may need it.".into()
            } else {
                " Это нельзя отменить — если текущее состояние может понадобиться, сначала сделайте его снимок.".into()
            };
            (
                if en { format!("Revert to “{}”?", s.name) } else { format!("Откатить к снимку «{}»?", s.name) },
                lost + &tip,
                if en { "Revert" } else { "Откатить" },
            )
        }
    };
    ctx.dev.borrow_mut().confirm = Some(match op {
        SnapOp::Delete => Pending::Delete { id: cfg.id.clone(), name: s.name.clone() },
        _ => Pending::Revert { id: cfg.id.clone(), name: s.name.clone() },
    });
    d.set_confirm_title(title.into());
    d.set_confirm_text(text.into());
    d.set_confirm_ok(ok.into());
    d.set_confirm_danger(true);
    d.set_confirm_open(true);
}

fn snap_run(ctx: &Rc<Ctx>, id: &str, op: SnapOp, name: String) {
    let Some((cfg, _)) = shown(ctx).filter(|(c, _)| c.id == id) else { return };
    let Some(m) = ctx.manager() else { return };
    let Some(a) = ctx.app() else { return };
    if ctx.dev.borrow().snap_job.is_some() || !ctx.pending.borrow_mut().insert(cfg.id.clone()) {
        ctx.toast(busy_msg(ctx));
        return;
    }
    let en = ctx.en();
    let d = dev(&a);
    let what = match (op, en) {
        (SnapOp::Create, true) => format!("Taking snapshot “{name}”…"),
        (SnapOp::Create, false) => format!("Создание снимка «{name}»…"),
        (SnapOp::Revert, true) => format!("Reverting to “{name}”…"),
        (SnapOp::Revert, false) => format!("Откат к снимку «{name}»…"),
        (SnapOp::Delete, true) => format!("Deleting snapshot “{name}”…"),
        (SnapOp::Delete, false) => format!("Удаление снимка «{name}»…"),
    };
    d.set_snap_op(what.into());
    d.set_snap_progress(-1.0);
    d.set_snap_busy(true);
    ctx.dev.borrow_mut().snap_job = Some(cfg.id.clone());
    let id = cfg.id.clone();
    let wname = name.clone();
    bg(
        move || {
            let pid = cfg.id.clone();
            let mut last = -1.0f32;
            let mut progress = move |p: f32| {
                if (p - last).abs() < 0.01 && p < 1.0 {
                    return;
                }
                last = p;
                let pid = pid.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    with_ctx(|c| {
                        if c.dev.borrow().snap_job.as_deref() == Some(pid.as_str()) && c.dev.borrow().for_id == pid {
                            if let Some(a) = c.app() {
                                dev(&a).set_snap_progress(p);
                            }
                        }
                    })
                });
            };
            m.snapshot_access(&cfg.id, true, |q| match op {
                SnapOp::Create => snapshot::create(&cfg, &m.caps, q, &wname, &mut progress),
                SnapOp::Revert => snapshot::revert(&cfg, &m.caps, q, &wname, &mut progress),
                SnapOp::Delete => snapshot::delete(&cfg, &m.caps, q, &wname, &mut progress),
            })
            .and_then(|r| r)
        },
        move |c, r| {
            c.finish(&id);
            c.dev.borrow_mut().snap_job = None;
            if let Some(a) = c.app() {
                dev(&a).set_snap_busy(false);
            }
            let en = c.en();
            match r {
                Ok(out) => {
                    // A revert to a snapshot taken before a disk grow: the image is smaller again.
                    if let Some(gb) = out.disk_gb {
                        if let Some(mut cfg) = c.index_of(&id).and_then(|i| c.cfgs.borrow().get(i).cloned()) {
                            cfg.disk_gb = gb;
                            if let Err(e) = cfg.save() {
                                c.toast(format!("{}: {e}", c.tr("Не удалось сохранить настройки ВМ", "Could not save the VM settings")));
                            }
                            adopt(c, &id, cfg);
                        }
                    }
                    let done = match (op, en) {
                        (SnapOp::Create, true) => format!("Snapshot “{name}” taken."),
                        (SnapOp::Create, false) => format!("Снимок «{name}» создан."),
                        (SnapOp::Revert, true) => format!("Reverted to “{name}”."),
                        (SnapOp::Revert, false) => format!("ВМ возвращена к снимку «{name}»."),
                        (SnapOp::Delete, true) => format!("Snapshot “{name}” deleted."),
                        (SnapOp::Delete, false) => format!("Снимок «{name}» удалён."),
                    };
                    let mut msg = vec![done];
                    msg.extend(out.notes.iter().map(|n| n.text(en).to_string()));
                    if let Some(gb) = out.disk_gb {
                        msg.push(if en { format!("Disk size is {gb} GB again (as at the snapshot).") } else { format!("Размер диска снова {gb} ГБ (как на момент снимка).") });
                    }
                    c.note(msg.join("\n"));
                }
                Err(e) => c.toast(e.text(en)),
            }
            refresh_settings(c);
        },
    );
}

// ---------------------------------------------------------------------------- shared folders

fn share_path_edited(ctx: &Rc<Ctx>, text: &str) {
    let Some(a) = ctx.app() else { return };
    let d = dev(&a);
    d.set_share_path(text.into());
    let en = ctx.en();
    if text.trim().is_empty() {
        d.set_share_path_error("".into());
        return;
    }
    let p = expand(text);
    match share::validate_path(&p, &data_root()) {
        Ok(canon) => {
            d.set_share_path_error("".into());
            let cur = d.get_share_tag().to_string();
            let mut st = ctx.dev.borrow_mut();
            if cur.is_empty() || cur == st.auto_tag {
                let tag = share::suggest_tag(&canon, &st.shares);
                st.auto_tag = tag.clone();
                drop(st);
                d.set_share_tag(tag.as_str().into());
                share_tag_edited(ctx, &tag);
            }
        }
        Err(e) => d.set_share_path_error(e.text(en).into()),
    }
}

fn share_tag_edited(ctx: &Rc<Ctx>, tag: &str) {
    let Some(a) = ctx.app() else { return };
    let d = dev(&a);
    d.set_share_tag(tag.into());
    let en = ctx.en();
    let err = if tag.is_empty() {
        String::new()
    } else if let Err(e) = share::validate_tag(tag) {
        e.text(en).to_string()
    } else if ctx.dev.borrow().shares.iter().any(|s| s.tag == tag) {
        ctx.tr("Эта метка уже используется другой папкой этой ВМ.", "This tag is already used by another folder of this VM.")
    } else {
        String::new()
    };
    d.set_share_tag_error(err.into());
}

fn share_pick(ctx: &Rc<Ctx>) {
    let Some(a) = ctx.app() else { return };
    if ctx.dev.borrow().picking {
        return;
    }
    ctx.dev.borrow_mut().picking = true;
    let title = ctx.tr("Выберите папку для гостя", "Choose a folder for the guest");
    let cur = expand(&dev(&a).get_share_path());
    let dir = Some(cur).filter(|d| d.is_dir()).or_else(|| std::env::var_os("HOME").map(PathBuf::from));
    bg(
        move || {
            let mut d = rfd::FileDialog::new().set_title(title);
            if let Some(dir) = dir {
                d = d.set_directory(dir);
            }
            d.pick_folder()
        },
        |c, dir| {
            c.dev.borrow_mut().picking = false;
            if let Some(p) = dir {
                share_path_edited(c, &p.display().to_string());
            }
        },
    );
}

fn share_add(ctx: &Rc<Ctx>) {
    let Some(a) = ctx.app() else { return };
    let d = dev(&a);
    let (path, tag, ro) = (d.get_share_path().to_string(), d.get_share_tag().to_string(), d.get_share_ro());
    change_cfg(
        ctx,
        |d, b| d.set_share_busy(b),
        move |c| {
            let host = share::validate_path(&expand(&path), &data_root())?;
            let old = c.shares.clone();
            c.shares.push(share::Share { host, tag, readonly: ro });
            share::validate_change(&old, &c.shares, &data_root())
        },
        |c| {
            if let Some(a) = c.app() {
                let d = dev(&a);
                d.set_share_form(false);
                d.set_share_path("".into());
                d.set_share_tag("".into());
                d.set_share_ro(false);
            }
            c.dev.borrow_mut().auto_tag.clear();
        },
    );
}

fn share_edit(ctx: &Rc<Ctx>, i: usize, ro: Option<bool>) {
    change_cfg(
        ctx,
        |d, b| d.set_share_busy(b),
        move |c| {
            if i >= c.shares.len() {
                return Err(Reason::other("share index"));
            }
            let old = c.shares.clone();
            match ro {
                Some(r) => c.shares[i].readonly = r,
                None => {
                    c.shares.remove(i);
                }
            }
            share::validate_change(&old, &c.shares, &data_root())
        },
        |_| {},
    );
}

// --------------------------------------------------------------------------------------- USB

fn usb_at_start(ctx: &Rc<Ctx>, i: usize, on: bool) {
    let st = ctx.dev.borrow();
    let Some(row) = st.usb_rows.get(i).cloned() else { return };
    let host = st.usb_host.clone();
    drop(st);
    change_cfg(
        ctx,
        |d, b| d.set_usb_busy(b),
        move |c| {
            match (on, row.config, &row.device) {
                (true, None, Some(dv)) => {
                    let twins = host.iter().filter(|h| h.vendor == dv.vendor && h.product == dv.product).count();
                    c.usb.push(usb::UsbPassthrough::from_device(dv, twins > 1));
                }
                (false, Some(k), _) if k < c.usb.len() => {
                    c.usb.remove(k);
                }
                _ => {}
            }
            Ok(())
        },
        |_| {},
    );
}

fn usb_attach(ctx: &Rc<Ctx>, i: usize, attach: bool) {
    let Some((cfg, _)) = shown(ctx) else { return };
    let Some(row) = ctx.dev.borrow().usb_rows.get(i).cloned() else { return };
    if attach {
        let Some(dv) = row.device else { return };
        usb_attach_dev(ctx, &cfg.id, dv, false);
    } else {
        let Some(live) = row.live else { return };
        usb_job(ctx, &cfg.id, row.label, move |m, id| m.usb_detach(id, &live.id), None);
    }
}

fn usb_attach_dev(ctx: &Rc<Ctx>, id: &str, dv: usb::UsbDevice, confirmed: bool) {
    let label = dv.label();
    let ask = dv.clone();
    usb_job(ctx, id, label, move |m, id| m.usb_attach(id, &dv, confirmed).map(|_| ()), Some(ask));
}

/// Live USB attach/detach on a worker thread. A `usb_warn_*` refusal of an attach opens the
/// confirm dialog (retried with `confirmed = true`).
fn usb_job(ctx: &Rc<Ctx>, id: &str, label: String, work: impl FnOnce(&Manager, &str) -> Result<(), Reason> + Send + 'static, attach: Option<usb::UsbDevice>) {
    let Some(m) = ctx.manager() else { return };
    let Some(a) = ctx.app() else { return };
    let d = dev(&a);
    if d.get_usb_busy() {
        return;
    }
    d.set_usb_busy(true);
    let id = id.to_string();
    let wid = id.clone();
    let attaching = attach.is_some();
    bg(move || work(&m, &wid), move |c, r| {
        if let Some(a) = c.app() {
            dev(&a).set_usb_busy(false);
        }
        let en = c.en();
        match r {
            Ok(()) => c.note(match (attaching, en) {
                (true, true) => format!("“{label}” is attached to the VM."),
                (true, false) => format!("«{label}» подключено к ВМ."),
                (false, true) => format!("“{label}” is back on the host."),
                (false, false) => format!("«{label}» возвращено хосту."),
            }),
            Err(e) if e.code.starts_with("usb_warn_") && attach.is_some() => {
                let Some(a) = c.app() else { return };
                let d = dev(&a);
                d.set_confirm_title(if en { format!("Attach “{label}”?") } else { format!("Подключить «{label}»?") }.into());
                d.set_confirm_text(e.text(en).into());
                d.set_confirm_ok(c.tr("Всё равно подключить", "Attach anyway").into());
                d.set_confirm_danger(e.code == "usb_warn_storage_mounted");
                c.dev.borrow_mut().confirm = attach.map(|dv| Pending::UsbAttach { id: id.clone(), dev: Box::new(dv) });
                d.set_confirm_open(true);
            }
            Err(e) => c.toast(e.text(en)),
        }
        refresh(c);
    });
}

// --------------------------------------------------------------------------------------- PCI

fn pci_edit(ctx: &Rc<Ctx>, i: usize, f: impl FnOnce(&mut Vec<vfio::PciPassthrough>, &str, Option<&vfio::PciDev>) + 'static) {
    let st = ctx.dev.borrow();
    let Some(addr) = st.pci_addrs.get(i).cloned() else { return };
    let dv = st.pci_host.as_ref().and_then(|h| h.device(&addr)).cloned();
    drop(st);
    change_cfg(
        ctx,
        |d, b| d.set_pci_busy(b),
        move |c| {
            f(&mut c.pci_passthrough, &addr, dv.as_ref());
            Ok(())
        },
        |_| {},
    );
}

fn pci_toggle(ctx: &Rc<Ctx>, i: usize, on: bool) {
    pci_edit(ctx, i, move |list, addr, dv| {
        if on {
            if let (Some(dv), false) = (dv, list.iter().any(|p| p.addr == addr)) {
                list.push(vfio::PciPassthrough::from_dev(dv));
            }
        } else {
            list.retain(|p| p.addr != addr);
        }
    });
}

fn pci_rom(ctx: &Rc<Ctx>, i: usize) {
    let Some((cfg, _)) = shown(ctx) else { return };
    let Some(addr) = ctx.dev.borrow().pci_addrs.get(i).cloned() else { return };
    if cfg.pci_passthrough.iter().any(|p| p.addr == addr && p.rom_file.is_some()) {
        pci_edit(ctx, i, |list, addr, _| list.iter_mut().filter(|p| p.addr == addr).for_each(|p| p.rom_file = None));
        return;
    }
    if ctx.dev.borrow().picking {
        return;
    }
    ctx.dev.borrow_mut().picking = true;
    let title = ctx.tr("Выберите файл vBIOS", "Choose a vBIOS file");
    bg(
        move || rfd::FileDialog::new().set_title(title).add_filter("vBIOS", &["rom", "bin", "ROM", "BIN"]).pick_file(),
        move |c, file| {
            c.dev.borrow_mut().picking = false;
            if let Some(f) = file {
                pci_edit(c, i, move |list, addr, _| list.iter_mut().filter(|p| p.addr == addr).for_each(|p| p.rom_file = Some(f.clone())));
            }
        },
    );
}

// ----------------------------------------------------------------------------------- confirm

fn confirm_accept(ctx: &Rc<Ctx>) {
    let Some(p) = ctx.dev.borrow_mut().confirm.take() else { return };
    match p {
        Pending::Revert { id, name } => snap_run(ctx, &id, SnapOp::Revert, name),
        Pending::Delete { id, name } => snap_run(ctx, &id, SnapOp::Delete, name),
        Pending::UsbAttach { id, dev } => usb_attach_dev(ctx, &id, *dev, true),
    }
}

// ----------------------------------------------------------------------------------- install

/// Wire the `Dev` callbacks and the USB hotplug poll. Call once after `Ctx` exists.
pub fn install(app: &AppWindow, usb_every: Duration) -> Rc<Timer> {
    let d = app.global::<Dev>();
    d.on_snap_open_dialog(|| with_ctx(snap_open_dialog));
    d.on_snap_validate(|n| {
        let mut out = SharedString::default();
        with_ctx(|c| out = snap_validate(c, &n).into());
        out
    });
    d.on_snap_create(|n| {
        with_ctx(|c| {
            if let Some((cfg, _)) = shown(c) {
                snap_run(c, &cfg.id, SnapOp::Create, n.trim().to_string());
            }
        })
    });
    d.on_snap_revert(|i| with_ctx(|c| snap_ask(c, i as usize, SnapOp::Revert)));
    d.on_snap_delete(|i| with_ctx(|c| snap_ask(c, i as usize, SnapOp::Delete)));
    d.on_share_pick(|| with_ctx(share_pick));
    d.on_share_path_edited(|t| with_ctx(|c| share_path_edited(c, &t)));
    d.on_share_tag_edited(|t| with_ctx(|c| share_tag_edited(c, &t)));
    d.on_share_add(|| with_ctx(share_add));
    d.on_share_remove(|i| with_ctx(|c| share_edit(c, i as usize, None)));
    d.on_share_set_ro(|i, on| with_ctx(|c| share_edit(c, i as usize, Some(on))));
    d.on_usb_at_start(|i, on| with_ctx(|c| usb_at_start(c, i as usize, on)));
    d.on_usb_attach(|i, on| with_ctx(|c| usb_attach(c, i as usize, on)));
    d.on_pci_toggle(|i, on| with_ctx(|c| pci_toggle(c, i as usize, on)));
    d.on_pci_xvga(|i, on| with_ctx(|c| pci_edit(c, i as usize, move |list, addr, _| list.iter_mut().filter(|p| p.addr == addr).for_each(|p| p.x_vga = on))));
    d.on_pci_rom(|i| with_ctx(|c| pci_rom(c, i as usize)));
    d.on_confirm_accept(|| with_ctx(confirm_accept));
    d.on_confirm_cancel(|| {
        with_ctx(|c| {
            c.dev.borrow_mut().confirm = None;
            refresh(c); // toggles flipped by the user snap back
        })
    });
    d.on_copied(|_| with_ctx(|c| c.note(c.tr("Скопировано в буфер обмена.", "Copied to the clipboard."))));
    let t = Rc::new(Timer::default());
    t.start(TimerMode::Repeated, usb_every, || with_ctx(poll_usb));
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_are_found_in_instructions() {
        let iommu = vfio::Iommu { groups: 0, units: vec![], firmware_table: Some("DMAR"), cmdline: vec!["quiet".into()], cpu: vfio::CpuVendor::Intel };
        let r = iommu.reason().unwrap();
        for en in [true, false] {
            let c = copyables(r.text(en));
            assert_eq!(c, vec!["sudo grubby --update-kernel=ALL --args=\"intel_iommu=on iommu=pt\"".to_string()], "{en}: {c:?}");
        }
        let s = share::Share { host: "/tmp/x".into(), tag: "docs".into(), readonly: true };
        let h = share::guest_help(crate::vm::config::GuestKind::Linux, share::Backend::Virtiofs, &s);
        for en in [true, false] {
            let c = copyables(h.text(en));
            assert_eq!(c, vec!["sudo mkdir -p /mnt/docs && sudo mount -t virtiofs -o ro docs /mnt/docs".to_string(), "docs /mnt/docs virtiofs defaults,nofail,ro 0 0".to_string()], "{c:?}");
        }
        let mem = vfio::memlock_reason(vfio::Memlock { soft: Some(8 << 20), hard: Some(8 << 20) }, 4096).unwrap();
        for en in [true, false] {
            let c = copyables(mem.text(en));
            assert_eq!(c.len(), 1, "{c:?}");
            assert!(c[0].starts_with("printf '@kvm soft memlock") && c[0].ends_with("90-vmforge-memlock.conf"), "{c:?}");
        }
        let udev = "x: echo 'SUBSYSTEM==\"vfio\"' | sudo tee /etc/udev/rules.d/90-vfio.rules && sudo udevadm trigger; then sudo usermod -aG kvm $USER; ok";
        assert_eq!(copyables(udev), vec!["echo 'SUBSYSTEM==\"vfio\"' | sudo tee /etc/udev/rules.d/90-vfio.rules && sudo udevadm trigger", "sudo usermod -aG kvm $USER"]);
        assert!(copyables("Нет команд здесь.").is_empty());
    }

    #[test]
    fn dates() {
        assert_eq!(utc_time(0), (1970, 1, 1, 0, 0));
        assert_eq!(utc_time(1_781_265_900), (2026, 6, 12, 12, 5));
        let s = fmt_time(1_781_265_900, false);
        assert!(s.len() == 16 && s.contains(".2026 "), "{s}");
    }
}
