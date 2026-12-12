//! OS catalog page: glue between `catalog` / `download` and the `CatalogItem` model.
//! All state lives on the UI thread; worker threads report back via `invoke_from_event_loop`.

use crate::catalog::{self, Entry, Local, Resolved, Saved, Source};
use crate::download::{self, Event, Handle, Msg};
use crate::{AppWindow, CatalogItem};
use slint::{Color, Model, ModelRc, VecModel};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

/// UI states (CatalogItem.state).
#[derive(Debug, Clone, Copy, PartialEq)]
enum St {
    Idle = 0,
    Resolving = 1,
    Downloading = 2,
    Paused = 3,
    Verifying = 4,
    Ready = 5,
    Failed = 6,
    Manual = 7,
    /// Waiting for the worker to delete the .part (shown as busy).
    Cancelling = 8,
}

struct Row {
    entry: &'static Entry,
    st: St,
    /// Bumped whenever a new resolve/download starts; stale worker reports are dropped.
    gen: u64,
    handle: Option<Handle>,
    saved: Option<Saved>,
    done: u64,
    total: Option<u64>,
    rate: u64,
    err: Option<Msg>,
}

struct Cat {
    model: Rc<VecModel<CatalogItem>>,
    rows: RefCell<Vec<Row>>,
    dir: PathBuf,
}

thread_local! {
    static CAT: RefCell<Option<Rc<Cat>>> = const { RefCell::new(None) };
}

fn with_cat(f: impl FnOnce(&Rc<Cat>)) {
    let c = CAT.with(|c| c.borrow().clone());
    if let Some(c) = c {
        f(&c);
    }
}

/// Runs `work` on a thread, then `done` on the UI thread.
fn bg<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static, done: impl FnOnce(&Rc<Cat>, T) + Send + 'static) {
    std::thread::spawn(move || {
        let r = work();
        let _ = slint::invoke_from_event_loop(move || with_cat(|c| done(c, r)));
    });
}

/// Fills the catalog model from what is on disk and wires the card callbacks.
pub fn install(app: &AppWindow) {
    let dir = catalog::isos_dir();
    let rows: Vec<Row> = catalog::ENTRIES
        .iter()
        .map(|entry| {
            let mut r = Row { entry, st: St::Idle, gen: 0, handle: None, saved: None, done: 0, total: None, rate: 0, err: None };
            if matches!(entry.source, Source::Manual(_)) {
                r.st = St::Manual;
                return r;
            }
            match catalog::local_state(&dir, entry.id) {
                Local::Ready { saved, .. } => {
                    r.st = St::Ready;
                    r.total = saved.size;
                    r.saved = Some(saved);
                }
                // An interrupted download from an earlier run: "Resume" re-resolves and continues the .part.
                Local::Partial { saved, done } => {
                    r.st = St::Paused;
                    r.done = done;
                    r.total = saved.size;
                    r.saved = Some(saved);
                }
                Local::None => {}
            }
            r
        })
        .collect();
    let model = Rc::new(VecModel::from(rows.iter().map(item).collect::<Vec<_>>()));
    app.set_catalog(ModelRc::from(model.clone()));
    let cat = Rc::new(Cat { model, rows: RefCell::new(rows), dir });
    CAT.with(|c| *c.borrow_mut() = Some(cat));
    app.on_catalog_act(|i| with_cat(|c| act(c, i as usize)));
    app.on_catalog_cancel(|i| with_cat(|c| cancel(c, i as usize)));
    #[cfg(feature = "e2e")]
    e2e(app);
}

fn refresh(c: &Cat, i: usize) {
    if let Some(r) = c.rows.borrow().get(i) {
        c.model.set_row_data(i, item(r));
    }
}

/// Primary button of card `i`.
fn act(c: &Rc<Cat>, i: usize) {
    let (st, has_handle, entry) = match c.rows.borrow().get(i) {
        Some(r) => (r.st, r.handle.is_some(), r.entry),
        None => return,
    };
    match st {
        // Retry re-resolves too: the release may have changed (404); the .part is kept and
        // continued when the file is still the same.
        St::Idle | St::Failed => begin(c, i),
        St::Downloading => {
            if let Some(h) = &c.rows.borrow()[i].handle {
                h.pause();
            }
        }
        St::Paused if has_handle => {
            if let Some(h) = &c.rows.borrow()[i].handle {
                h.resume();
            }
            set(c, i, |r| r.st = St::Downloading);
        }
        St::Paused => begin(c, i),
        St::Ready => {
            let (saved, path) = {
                let rows = c.rows.borrow();
                let Some(s) = rows[i].saved.clone() else { return };
                let p = c.dir.join(&s.file);
                (s, p)
            };
            if !path.is_file() {
                set(c, i, |r| {
                    r.st = St::Failed;
                    r.err = Some(Msg::new("Файл образа удалён — скачайте заново", "The image file was deleted — download it again"));
                });
                catalog::forget(&c.dir, entry.id);
                return;
            }
            create_vm(entry, &saved, path);
        }
        St::Manual => {
            if let Source::Manual(url) = entry.source {
                open_url(url);
            }
        }
        St::Resolving | St::Verifying | St::Cancelling => {}
    }
}

/// Secondary (×) button: stop and delete the partial download.
fn cancel(c: &Rc<Cat>, i: usize) {
    let (handle, saved, id) = match c.rows.borrow().get(i) {
        Some(r) if matches!(r.st, St::Resolving | St::Downloading | St::Paused | St::Verifying | St::Failed) => {
            (r.handle.clone(), r.saved.clone(), r.entry.id)
        }
        _ => return,
    };
    match handle {
        // A worker may still own the .part: wait for its `Cancelled` before allowing a new start.
        Some(h) => {
            set(c, i, |r| r.st = St::Cancelling);
            h.cancel();
        }
        None => {
            if let Some(s) = saved.filter(|s| !s.verified) {
                let _ = std::fs::remove_file(download::part_path(&c.dir.join(&s.file)));
            }
            catalog::forget(&c.dir, id);
            set(c, i, |r| {
                r.gen += 1; // drop an in-flight resolve / hash
                *r = Row { entry: r.entry, gen: r.gen, ..idle(r.entry) };
            });
        }
    }
}

fn idle(entry: &'static Entry) -> Row {
    Row { entry, st: St::Idle, gen: 0, handle: None, saved: None, done: 0, total: None, rate: 0, err: None }
}

fn set(c: &Cat, i: usize, f: impl FnOnce(&mut Row)) {
    if let Some(r) = c.rows.borrow_mut().get_mut(i) {
        f(r);
    }
    refresh(c, i);
}

/// Current generation of row `i`, if `gen` is still it.
fn current(c: &Cat, i: usize, gen: u64) -> bool {
    c.rows.borrow().get(i).is_some_and(|r| r.gen == gen)
}

/// Resolve the current release (checksum from the vendor), then download or reuse.
fn begin(c: &Rc<Cat>, i: usize) {
    let mut gen = 0;
    let mut entry = None;
    set(c, i, |r| {
        r.gen += 1;
        gen = r.gen;
        entry = Some(r.entry);
        r.st = St::Resolving;
        r.err = None;
        r.handle = None;
        r.rate = 0;
    });
    let Some(entry) = entry else { return };
    bg(move || catalog::resolve(entry), move |c, res| {
        if !current(c, i, gen) {
            return;
        }
        match res {
            Ok(r) => resolved(c, i, gen, r),
            Err(m) => fail(c, i, m),
        }
    });
}

fn fail(c: &Cat, i: usize, m: Msg) {
    set(c, i, |r| {
        r.st = St::Failed;
        r.err = Some(m);
        r.rate = 0;
    });
}

fn resolved(c: &Rc<Cat>, i: usize, gen: u64, res: Resolved) {
    let (id, prev) = {
        let rows = c.rows.borrow();
        (rows[i].entry.id, rows[i].saved.clone())
    };
    let dest = c.dir.join(&res.file);
    // A newer release replaces an unfinished older one: its .part can't be continued.
    if let Some(p) = prev.as_ref().filter(|p| p.file != res.file && !p.verified) {
        let _ = std::fs::remove_file(download::part_path(&c.dir.join(&p.file)));
    }
    let mut saved = Saved::from_resolved(&res);
    if let Some(p) = prev.as_ref().filter(|p| p.file == res.file) {
        saved.size = saved.size.or(p.size);
    }
    if dest.is_file() {
        // Already downloaded (e.g. record lost, or a manual copy): verify it instead of
        // downloading again.
        set(c, i, |r| {
            r.st = St::Verifying;
            r.saved = Some(saved.clone());
        });
        let (sha, path) = (res.sha256.clone(), dest.clone());
        bg(move || download::sha256_file(&path).map(|h| h.eq_ignore_ascii_case(&sha)), move |c, ok| {
            if !current(c, i, gen) {
                return;
            }
            match ok {
                Ok(true) => {
                    let size = std::fs::metadata(c.dir.join(&saved.file)).ok().map(|m| m.len());
                    let s = Saved { verified: true, size, ..saved };
                    let _ = catalog::save(&c.dir, id, &s);
                    set(c, i, |r| {
                        r.st = St::Ready;
                        r.total = size;
                        r.saved = Some(s);
                    });
                }
                // Not the official file: replace it.
                Ok(false) => {
                    let _ = std::fs::remove_file(c.dir.join(&saved.file));
                    start_download(c, i, gen, saved, res);
                }
                Err(e) => fail(c, i, Msg::new(format!("Не удалось прочитать файл: {e}"), format!("Could not read the file: {e}"))),
            }
        });
        return;
    }
    start_download(c, i, gen, saved, res);
}

fn start_download(c: &Rc<Cat>, i: usize, gen: u64, saved: Saved, res: Resolved) {
    let id = c.rows.borrow()[i].entry.id;
    if let Err(e) = catalog::save(&c.dir, id, &saved) {
        return fail(c, i, Msg::new(format!("Не удалось записать в {}: {e}", c.dir.display()), format!("Could not write to {}: {e}", c.dir.display())));
    }
    let dest = c.dir.join(&saved.file);
    let done = std::fs::metadata(download::part_path(&dest)).map(|m| m.len()).unwrap_or(0);
    let d = download::Download { url: res.url, mirrors: res.mirrors, dest, sha256: res.sha256 };
    let h = download::start(d, move |ev| {
        let _ = slint::invoke_from_event_loop(move || with_cat(|c| on_event(c, i, gen, ev)));
    });
    set(c, i, |r| {
        r.st = St::Downloading;
        r.done = done;
        r.total = saved.size;
        r.saved = Some(saved);
        r.handle = Some(h);
    });
}

fn on_event(c: &Cat, i: usize, gen: u64, ev: Event) {
    if !current(c, i, gen) {
        return;
    }
    let id = c.rows.borrow()[i].entry.id;
    match ev {
        Event::Progress { done, total, bytes_per_sec } => {
            let mut persist = None;
            set(c, i, |r| {
                if r.st != St::Cancelling {
                    r.st = St::Downloading;
                }
                r.done = done;
                r.total = total.or(r.total);
                r.rate = bytes_per_sec;
                // Remember the size so a restart can show the progress of the .part.
                if let (Some(s), Some(t)) = (r.saved.as_mut(), total) {
                    if s.size != Some(t) {
                        s.size = Some(t);
                        persist = Some(s.clone());
                    }
                }
            });
            if let Some(s) = persist {
                let _ = catalog::save(&c.dir, id, &s);
            }
        }
        Event::Verifying => set(c, i, |r| {
            if r.st != St::Cancelling {
                r.st = St::Verifying;
            }
            r.rate = 0;
        }),
        Event::Paused => set(c, i, |r| {
            if r.st != St::Cancelling {
                r.st = St::Paused;
            }
            r.rate = 0;
        }),
        Event::Done(path) => {
            let mut saved = None;
            set(c, i, |r| {
                if let Some(s) = r.saved.as_mut() {
                    s.verified = true;
                    s.size = std::fs::metadata(&path).ok().map(|m| m.len()).or(s.size);
                    saved = Some(s.clone());
                }
                r.st = St::Ready;
                r.handle = None;
                r.rate = 0;
                r.total = r.saved.as_ref().and_then(|s| s.size);
            });
            if let Some(s) = saved {
                let _ = catalog::save(&c.dir, id, &s);
            }
        }
        Event::Failed(m) => set(c, i, |r| {
            r.st = St::Failed;
            r.err = Some(m);
            r.rate = 0;
            // Keep the handle only for state; a retry starts afresh (re-resolve).
            r.handle = None;
        }),
        Event::Cancelled => {
            catalog::forget(&c.dir, id);
            set(c, i, |r| {
                let g = r.gen + 1;
                *r = Row { gen: g, ..idle(r.entry) };
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Rendering

fn bytes(b: u64, en: bool) -> String {
    const G: f64 = 1024.0 * 1024.0 * 1024.0;
    const M: f64 = 1024.0 * 1024.0;
    let b = b as f64;
    let s = if b >= G {
        format!("{:.1} {}", b / G, if en { "GB" } else { "ГБ" })
    } else if b < M {
        format!("{:.0} {}", (b / 1024.0).ceil(), if en { "KB" } else { "КБ" })
    } else {
        format!("{:.0} {}", b / M, if en { "MB" } else { "МБ" })
    };
    if en { s } else { s.replace('.', ",") }
}

fn eta(secs: u64, en: bool) -> String {
    let m = secs.div_ceil(60);
    match (m, en) {
        (0..=1, true) => "< 1 min".into(),
        (0..=1, false) => "< 1 мин".into(),
        (2..=59, true) => format!("{m} min"),
        (2..=59, false) => format!("{m} мин"),
        (_, true) => format!("{} h {} min", m / 60, m % 60),
        (_, false) => format!("{} ч {} мин", m / 60, m % 60),
    }
}

fn info(r: &Row, en: bool) -> String {
    let t = |ru: &str, e: &str| if en { e.to_string() } else { ru.to_string() };
    let amount = || match r.total {
        Some(tot) => format!("{} {} {}", bytes(r.done, en), if en { "of" } else { "из" }, bytes(tot, en)),
        None => bytes(r.done, en),
    };
    match r.st {
        St::Idle => t("Официальный источник · проверка SHA-256", "Official source · SHA-256 checked"),
        St::Resolving => t("Получение официальной контрольной суммы…", "Fetching the official checksum…"),
        St::Downloading => {
            let mut s = amount();
            if r.rate > 0 {
                s += &format!(" · {}/{}", bytes(r.rate, en), if en { "s" } else { "с" });
                if let Some(tot) = r.total {
                    s += &format!(" · ≈ {}", eta(tot.saturating_sub(r.done) / r.rate.max(1), en));
                }
            }
            s
        }
        St::Paused => format!("{} · {}", t("Пауза", "Paused"), amount()),
        St::Verifying => t("Проверка SHA-256…", "Verifying SHA-256…"),
        St::Ready => format!("{} · {}", t("SHA-256 проверен ✓", "SHA-256 verified ✓"), r.saved.as_ref().map_or("", |s| s.file.as_str())),
        St::Failed => r.err.as_ref().map(|m| m.text(en).to_string()).unwrap_or_else(|| t("Ошибка", "Error")),
        St::Manual => t(
            "Прямой ссылки нет: скачайте ISO на microsoft.com и создайте ВМ из файла",
            "No direct link: download the ISO from microsoft.com and create a VM from the file",
        ),
        St::Cancelling => t("Отмена…", "Cancelling…"),
    }
}

fn size(r: &Row, en: bool) -> String {
    match r.total {
        Some(t) => bytes(t, en),
        None => format!("≈ {}", bytes(r.entry.approx_mb as u64 * 1024 * 1024, en)),
    }
}

fn item(r: &Row) -> CatalogItem {
    let e = r.entry;
    let progress = match (r.st, r.total) {
        (St::Downloading | St::Paused | St::Cancelling, Some(t)) if t > 0 => (r.done as f64 / t as f64).clamp(0.0, 1.0) as f32,
        (St::Verifying | St::Ready, _) => 1.0,
        _ => -1.0,
    };
    let can_cancel = match r.st {
        St::Resolving | St::Downloading | St::Paused | St::Verifying => true,
        // A failed download may have left a .part worth deleting.
        St::Failed => r.saved.as_ref().is_some_and(|s| !s.verified),
        _ => false,
    };
    CatalogItem {
        name: e.name.into(),
        version: r.saved.as_ref().map_or(e.version_hint, |s| s.version.as_str()).into(),
        vendor: e.vendor.into(),
        size_ru: size(r, false).into(),
        size_en: size(r, true).into(),
        glyph: e.glyph.into(),
        tint: Color::from_rgb_u8((e.tint >> 16) as u8, (e.tint >> 8) as u8, e.tint as u8),
        state: if r.st == St::Cancelling { St::Resolving as i32 } else { r.st as i32 },
        progress,
        info_ru: info(r, false).into(),
        info_en: info(r, true).into(),
        can_cancel,
    }
}

// ---------------------------------------------------------------------------
// Actions

/// Opens the new-VM wizard prefilled with a downloaded catalog ISO and the entry's recommendations.
fn create_vm(e: &Entry, saved: &Saved, path: PathBuf) {
    crate::with_ctx(|ctx| {
        let Some(a) = ctx.app() else { return };
        if a.get_wizard_open() {
            return;
        }
        crate::open_wizard(ctx);
        let label = if saved.version.is_empty() || e.os_label.contains(&saved.version) {
            e.os_label.to_string()
        } else {
            format!("{} {}", e.os_label, saved.version)
        };
        let rec = e.rec;
        let caps = ctx.mgr.as_ref().map(|m| m.caps.clone());
        let uefi = rec.uefi && ctx.uefi_ok();
        a.set_wiz_iso(path.display().to_string().into());
        a.set_wiz_os(label.as_str().into());
        a.set_wiz_family(match e.family {
            crate::OsFamily::Windows => 0,
            crate::OsFamily::Linux => 1,
            crate::OsFamily::Bsd => 2,
            crate::OsFamily::Other => 3,
        });
        a.set_wiz_rec_cpus(rec.cpus as i32);
        a.set_wiz_rec_ram(rec.ram_mb as i32);
        a.set_wiz_cpus(ctx.fit_cpus(rec.cpus));
        a.set_wiz_ram(ctx.fit_ram(rec.ram_mb));
        a.set_wiz_disk(rec.disk_gb as f32);
        a.set_wiz_uefi(uefi);
        a.set_wiz_sb(uefi && rec.secure_boot && caps.as_ref().is_none_or(|c| c.ovmf_sb.is_some()));
        a.set_wiz_tpm(uefi && rec.tpm && caps.as_ref().is_none_or(|c| c.swtpm.is_some()));
        a.set_wiz_name(label.as_str().into());
        *ctx.auto_name.borrow_mut() = label;
    });
}

fn open_url(url: &str) {
    #[cfg(target_os = "linux")]
    let r = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let r = std::process::Command::new("explorer").arg(url).spawn();
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let r: std::io::Result<std::process::Child> = Err(std::io::Error::other("unsupported"));
    match r {
        // Reap the launcher so it doesn't linger as a zombie.
        Ok(mut child) => {
            std::thread::spawn(move || child.wait());
        }
        Err(_) => crate::with_ctx(|ctx| {
            let msg = ctx.tr("Не удалось открыть браузер. Откройте вручную: ", "Could not open the browser. Open manually: ");
            ctx.note(format!("{msg}{url}"));
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting() {
        assert_eq!(bytes(3 * 1024 * 1024 * 1024 / 2, true), "1.5 GB");
        assert_eq!(bytes(3 * 1024 * 1024 * 1024 / 2, false), "1,5 ГБ");
        assert_eq!(bytes(70 * 1024 * 1024, true), "70 MB");
        assert_eq!(bytes(4096, false), "4 КБ");
        assert_eq!(eta(30, true), "< 1 min");
        assert_eq!(eta(600, false), "10 мин");
        assert_eq!(eta(3 * 3600 + 120, true), "3 h 2 min");
    }

    #[test]
    fn row_rendering() {
        let e = &catalog::ENTRIES[0];
        let mut r = idle(e);
        let it = item(&r);
        assert_eq!((it.state, it.progress, it.can_cancel), (0, -1.0, false));
        assert!(it.size_en.starts_with('≈'));
        r.st = St::Downloading;
        r.done = 512 * 1024 * 1024;
        r.total = Some(1024 * 1024 * 1024);
        r.rate = 8 * 1024 * 1024;
        let it = item(&r);
        assert_eq!((it.state, it.progress, it.can_cancel), (2, 0.5, true));
        assert_eq!(it.info_en.as_str(), "512 MB of 1.0 GB · 8 MB/s · ≈ 2 min");
        assert_eq!(it.info_ru.as_str(), "512 МБ из 1,0 ГБ · 8 МБ/с · ≈ 2 мин");
        r.st = St::Failed;
        r.err = Some(Msg::new("плохо", "bad"));
        let it = item(&r);
        assert_eq!((it.info_ru.as_str(), it.info_en.as_str()), ("плохо", "bad"));
        r.st = St::Cancelling;
        assert_eq!(item(&r).state, St::Resolving as i32);
    }
}

/// Scripted check of the catalog page (cargo feature `e2e`):
/// `VMFORGE_E2E_CATALOG=<out dir>` with a throw-away XDG_DATA_HOME. Starts the Arch download,
/// pauses at ≥ 3 MB, cancels it, and opens the wizard from an entry that is already "ready"
/// (seed `isos/.catalog/<id>.json` + the file beforehand), saving snapshots to the out dir.
#[cfg(feature = "e2e")]
pub fn e2e(app: &AppWindow) {
    use slint::{ComponentHandle, Timer, TimerMode};
    use std::time::{Duration, Instant};
    let Some(out) = std::env::var_os("VMFORGE_E2E_CATALOG").map(PathBuf::from) else { return };
    if std::env::var_os("XDG_DATA_HOME").is_none() {
        eprintln!("catalog e2e: refusing to run without a throw-away XDG_DATA_HOME");
        std::process::exit(2);
    }
    std::fs::create_dir_all(&out).expect("out dir");
    let idx = |id: &str| catalog::ENTRIES.iter().position(|e| e.id == id).unwrap();
    let (arch, ready) = (idx("arch"), std::env::var("VMFORGE_E2E_READY").map(|id| idx(&id)).ok());
    let snap = {
        let out = out.clone();
        move |a: &AppWindow, n: &str| {
            let buf = a.window().take_snapshot().expect("snapshot");
            let f = std::fs::File::create(out.join(format!("{n}.png"))).expect("png");
            let mut enc = png::Encoder::new(std::io::BufWriter::new(f), buf.width(), buf.height());
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            enc.write_header().unwrap().write_image_data(buf.as_bytes()).unwrap();
            let rows: Vec<String> = (0..a.get_catalog().row_count())
                .filter_map(|i| a.get_catalog().row_data(i))
                .map(|c| format!("  {} [{}] st={} p={:.3} cancel={} | {} | {}", c.name, c.version, c.state, c.progress, c.can_cancel, c.info_ru, c.info_en))
                .collect();
            eprintln!("catalog e2e: SNAP {n}\n{}", rows.join("\n"));
        }
    };
    let st = |a: &AppWindow, i: usize| a.get_catalog().row_data(i).map_or(-1, |c| c.state);
    let step = Rc::new(std::cell::Cell::new(0));
    let t0 = Rc::new(std::cell::Cell::new(Instant::now()));
    let weak = app.as_weak();
    let timer = Box::leak(Box::new(Timer::default()));
    timer.start(TimerMode::Repeated, Duration::from_millis(100), move || {
        let Some(a) = weak.upgrade() else { return };
        let el = t0.get().elapsed();
        let next = |n| { step.set(n); t0.set(Instant::now()); };
        if el > Duration::from_secs(90) {
            eprintln!("catalog e2e: FAIL timeout in step {}", step.get());
            std::process::exit(1);
        }
        match step.get() {
            0 if el > Duration::from_millis(800) => { a.set_page(1); next(1) }
            1 if el > Duration::from_millis(800) => { snap(&a, "01-initial"); a.invoke_catalog_act(arch as i32); next(2) }
            2 if st(&a, arch) == 1 => { snap(&a, "02-resolving"); next(3) }
            3 if st(&a, arch) == 2 && a.get_catalog().row_data(arch).is_some_and(|c| c.progress > 0.0025) && el > Duration::from_secs(2) => {
                snap(&a, "03-downloading"); a.invoke_catalog_act(arch as i32); next(4)
            }
            4 if st(&a, arch) == 3 => { snap(&a, "04-paused"); a.global::<crate::Tr>().set_lang(1); next(5) }
            5 if el > Duration::from_millis(500) => { snap(&a, "05-paused-en"); a.global::<crate::Tr>().set_lang(0); a.invoke_catalog_cancel(arch as i32); next(6) }
            6 if st(&a, arch) == 0 => {
                snap(&a, "06-cancelled");
                let leftovers: Vec<_> = std::fs::read_dir(catalog::isos_dir()).map(|d| d.flatten().map(|e| e.file_name()).collect()).unwrap_or_default();
                eprintln!("catalog e2e: isos dir after cancel: {leftovers:?}");
                match ready {
                    Some(r) => { a.invoke_catalog_act(r as i32); next(7) }
                    None => std::process::exit(0),
                }
            }
            7 if a.get_wizard_open() && el > Duration::from_millis(800) => {
                snap(&a, "07-wizard-prefilled");
                eprintln!("catalog e2e: wizard iso={} os={} family={} cpus={} ram={} disk={} uefi={} name={}",
                    a.get_wiz_iso(), a.get_wiz_os(), a.get_wiz_family(), a.get_wiz_cpus(), a.get_wiz_ram(), a.get_wiz_disk(), a.get_wiz_uefi(), a.get_wiz_name());
                eprintln!("catalog e2e: OK");
                std::process::exit(0);
            }
            _ => {}
        }
    });
}
