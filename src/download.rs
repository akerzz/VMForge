//! Resumable, verified HTTPS downloads for the OS catalog. std threads only, no async runtime.
//!
//! State machine (`Shared::state`):
//! RUN --pause--> PAUSED --resume--> RUN
//! RUN --error--> FAILED --resume (retry)--> RUN
//! RUN/PAUSED/FAILED --cancel--> CANCELLED (final, .part deleted)
//! RUN --verified + renamed--> DONE (final)
//! `running` is true while exactly one worker thread owns the download; whoever flips it
//! false -> true is the only one allowed to touch the .part file.
//!
//! Every download is verified: `Download::sha256` is mandatory (the catalog takes it from the
//! vendor's checksum file, fetched with [`fetch_text`] from an official host at download time).
//! Because of that, the file itself may come from mirrors (`Download::mirrors`, redirects).

use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use ureq::http::Uri;
use ureq::ResponseExt;

const RUN: u8 = 0;
const PAUSED: u8 = 1;
const CANCELLED: u8 = 2;
const FAILED: u8 = 3;
const DONE: u8 = 4;
const PROGRESS_EVERY: Duration = Duration::from_millis(250); // ≤ 4 events/s
const HASH_BUF: usize = 1024 * 1024;
const TEXT_LIMIT: u64 = 4 * 1024 * 1024; // checksum files / indices

const OFFICIAL: &[&str] = &[
    "fedoraproject.org",
    "getfedora.org",
    "download.fedoraproject.org",
    "releases.ubuntu.com",
    "cdimage.ubuntu.com",
    "cdimage.debian.org",
    "geo.mirror.pkgbuild.com",
    "archlinux.org",
    "mirrors.edge.kernel.org",
    "linuxmint.com",
    "linuxmint.io",
    "opensuse.org",
    "alpinelinux.org",
    "ubuntu.com",
    "debian.org",
    "download.freebsd.org",
    "software.download.prss.microsoft.com",
    "fedorapeople.org",
];

/// A user-facing message in both UI languages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Msg {
    pub ru: String,
    pub en: String,
}

impl Msg {
    pub fn new(ru: impl Into<String>, en: impl Into<String>) -> Self {
        Msg { ru: ru.into(), en: en.into() }
    }
    pub fn text(&self, en: bool) -> &str {
        if en { &self.en } else { &self.ru }
    }
}

#[derive(Debug, Clone)]
pub struct Download {
    /// Primary URL; must be https on an [`OFFICIAL`] host (redirects may leave it).
    pub url: String,
    /// Alternative https URLs of the same file, tried in order when a server fails or lacks
    /// the file (e.g. a broken mirror picked by a redirector). Safe because of `sha256`.
    pub mirrors: Vec<String>,
    pub dest: PathBuf,
    /// Expected SHA-256 (hex, any case). Mandatory: a download without it is refused.
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    Progress { done: u64, total: Option<u64>, bytes_per_sec: u64 },
    Verifying,
    Done(PathBuf),
    Failed(Msg),
    Paused,
    /// Final: cancelled by the user, .part deleted.
    Cancelled,
}

struct Shared {
    d: Download,
    state: AtomicU8,
    running: AtomicBool, // a worker thread (or a cancel cleanup) owns the download
    /// Index into `urls()` of the server currently used (sticky across pause/resume).
    url_idx: AtomicUsize,
    cb: Mutex<Box<dyn Fn(Event) + Send>>,
}

impl Shared {
    fn emit(&self, e: Event) {
        // A panicking callback must not silence every later event.
        let cb = self.cb.lock().unwrap_or_else(|p| p.into_inner());
        cb(e);
    }
    fn part(&self) -> PathBuf { part_path(&self.d.dest) }
    fn urls(&self) -> Vec<&str> {
        std::iter::once(self.d.url.as_str()).chain(self.d.mirrors.iter().map(String::as_str)).collect()
    }
    fn state(&self) -> u8 { self.state.load(SeqCst) }
    /// Atomically moves from any of `from` to `to`; returns false if the state was something else.
    fn transition(&self, from: &[u8], to: u8) -> bool {
        let mut cur = self.state();
        while from.contains(&cur) {
            match self.state.compare_exchange(cur, to, SeqCst, SeqCst) {
                Ok(_) => return true,
                Err(now) => cur = now,
            }
        }
        false
    }
    fn acquire(&self) -> bool { self.running.compare_exchange(false, true, SeqCst, SeqCst).is_ok() }
}

#[derive(Clone)]
pub struct Handle(Arc<Shared>);

impl Handle {
    /// Stop reading, keep the .part file, emit `Paused`.
    pub fn pause(&self) {
        self.0.transition(&[RUN], PAUSED);
    }
    /// Continue from the current size of the .part file. Also retries after a `Failed` event
    /// that was not a cancellation (network error, incomplete file, checksum mismatch).
    pub fn resume(&self) {
        if self.0.transition(&[PAUSED, FAILED], RUN) && self.0.acquire() {
            spawn(self.0.clone());
        }
        // else: a worker still owns the download; it re-checks the state when it lets go.
    }
    /// Abort and delete the .part file; emits `Cancelled`. No-op once finished or cancelled.
    pub fn cancel(&self) {
        if self.0.transition(&[RUN, PAUSED, FAILED], CANCELLED) && self.0.acquire() {
            // No worker running (paused/failed): clean up here. `running` stays true forever.
            finish_cancel(&self.0);
        }
    }
}

pub fn part_path(dest: &Path) -> PathBuf {
    let mut s = dest.as_os_str().to_owned();
    s.push(".part");
    PathBuf::from(s)
}

/// Host of an https URL, parsed with the same parser ureq uses for the request
/// (so what we check is what we connect to).
fn https_host(url: &str) -> Result<String, Msg> {
    let bad = || Msg::new("Неверная ссылка: ожидается https://", "Invalid link: https:// expected");
    let uri: Uri = url.trim().parse().map_err(|_| bad())?;
    match uri.scheme_str().map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("https") => {}
        Some("http") => return Err(Msg::new("Небезопасная ссылка (http). Разрешены только https-адреса", "Insecure link (http). Only https addresses are allowed")),
        _ => return Err(bad()),
    }
    let auth = uri.authority().ok_or_else(bad)?;
    if auth.as_str().contains('@') { return Err(Msg::new("Неверная ссылка: логин в адресе не допускается", "Invalid link: credentials in the address are not allowed")); }
    let host = auth.host().to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    if host.is_empty() { return Err(bad()); }
    Ok(host.to_string())
}

/// Exact match or a true subdomain (label boundary) of an official domain.
fn host_is_official(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    OFFICIAL.iter().any(|d| h == *d || h.strip_suffix(d).is_some_and(|p| p.len() > 1 && p.ends_with('.')))
}

/// True if `url` is https and its host is (a subdomain of) an official source.
pub fn is_official(url: &str) -> bool {
    https_host(url).is_ok_and(|h| host_is_official(&h))
}

/// True for 64 hex chars (a SHA-256 digest).
pub fn is_sha256_hex(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Expected hash as 64 lowercase hex chars. Blank is an error: nothing is downloaded unverified.
fn normalize_sha(s: &str) -> Result<String, Msg> {
    match s.trim() {
        "" => Err(Msg::new(
            "Контрольная сумма SHA-256 не получена — загрузка без проверки запрещена",
            "No SHA-256 checksum available — unverified downloads are not allowed",
        )),
        h if is_sha256_hex(h) => Ok(h.to_ascii_lowercase()),
        _ => Err(Msg::new("Неверная контрольная сумма SHA-256", "Invalid SHA-256 checksum")),
    }
}

pub fn sha256_file(path: &Path) -> io::Result<String> {
    hash_file(path, &|| false).map(|h| h.unwrap_or_default())
}

/// SHA-256 of `path`; `Ok(None)` if `stop()` became true midway.
fn hash_file(path: &Path, stop: &dyn Fn() -> bool) -> io::Result<Option<String>> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; HASH_BUF];
    loop {
        if stop() { return Ok(None); }
        let n = match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        h.update(&buf[..n]);
    }
    Ok(Some(h.finalize().iter().map(|b| format!("{b:02x}")).collect()))
}

/// Fetches a small text file (checksum list, release index) over HTTPS. The host it is finally
/// served from, after redirects, must be official: these files are what the ISO is verified with.
pub fn fetch_text(url: &str) -> Result<String, Msg> {
    let host = https_host(url)?;
    if !host_is_official(&host) {
        return Err(Msg::new(format!("{host} не входит в список официальных сайтов"), format!("{host} is not an official source")));
    }
    let mut r = agent().get(url).call().map_err(|e| Msg::new(
        format!("Не удалось получить {url}: {e}. Проверьте подключение к интернету"),
        format!("Could not fetch {url}: {e}. Check your internet connection"),
    ))?;
    let final_host = r.get_uri().host().unwrap_or("").to_string();
    if !host_is_official(&final_host) {
        return Err(Msg::new(
            format!("Сервер перенаправил запрос {url} на неофициальный адрес ({final_host})"),
            format!("The server redirected {url} to an unofficial address ({final_host})"),
        ));
    }
    let code = r.status().as_u16();
    if code != 200 {
        return Err(Msg::new(format!("{url}: сервер ответил кодом {code}"), format!("{url}: the server answered with code {code}")));
    }
    r.body_mut().with_config().limit(TEXT_LIMIT).read_to_string().map_err(|e| Msg::new(
        format!("Не удалось прочитать {url}: {e}"),
        format!("Could not read {url}: {e}"),
    ))
}

pub fn start(mut d: Download, on_event: impl Fn(Event) + Send + 'static) -> Handle {
    let refusal = https_host(&d.url)
        .and_then(|_| if is_official(&d.url) { Ok(()) } else {
            Err(Msg::new("Источник не входит в список официальных сайтов — загрузка запрещена", "The source is not an official site — download refused"))
        })
        .and_then(|_| d.mirrors.iter().try_for_each(|m| https_host(m).map(drop)))
        .and_then(|_| normalize_sha(&d.sha256).map(|s| d.sha256 = s));
    let sh = Arc::new(Shared {
        d,
        state: AtomicU8::new(if refusal.is_ok() { RUN } else { CANCELLED }),
        running: AtomicBool::new(true), // owned by the worker; a refused download is never runnable
        url_idx: AtomicUsize::new(0),
        cb: Mutex::new(Box::new(on_event)),
    });
    match refusal {
        Ok(()) => spawn(sh.clone()),
        Err(msg) => sh.emit(Event::Failed(msg)),
    }
    Handle(sh)
}

fn spawn(sh: Arc<Shared>) {
    std::thread::Builder::new()
        .name("vmforge-download".into())
        .spawn(move || worker(sh))
        .expect("spawn download thread");
}

#[derive(Debug, PartialEq)]
enum Outcome { Finished, Paused, Cancelled, Failed(Msg) }

fn finish_cancel(sh: &Shared) {
    let _ = fs::remove_file(sh.part());
    sh.emit(Event::Cancelled);
}

fn worker(sh: Arc<Shared>) {
    loop {
        match transfer(&sh) {
            Outcome::Finished => { sh.running.store(false, SeqCst); return; }
            Outcome::Cancelled => { finish_cancel(&sh); return; } // `running` stays true
            Outcome::Paused => sh.emit(Event::Paused),
            Outcome::Failed(m) => {
                if !sh.transition(&[RUN, PAUSED], FAILED) {
                    finish_cancel(&sh); // cancel() raced with the failure
                    return;
                }
                sh.emit(Event::Failed(m));
            }
        }
        if !release(&sh) { return; }
    }
}

/// Gives up ownership, then re-checks for a resume()/cancel() that raced with us and could not
/// take ownership because we still held it. Returns true if this worker must keep going.
fn release(sh: &Shared) -> bool {
    sh.running.store(false, SeqCst);
    match sh.state() {
        RUN => sh.acquire(),
        CANCELLED => { if sh.acquire() { finish_cancel(sh); } false }
        _ => false,
    }
}

/// What to do with a response to a (possibly ranged) GET.
#[derive(Debug, PartialEq)]
enum Plan {
    /// Write the body at `offset` (0 = start over, truncating the .part file).
    Write { offset: u64, total: Option<u64> },
    /// The .part file already holds the complete file (416 with `*/<our size>`).
    Complete { total: u64 },
    /// The .part file can't be continued with this server: delete it and ask without Range.
    Restart,
    Fail(Msg),
}

/// `Content-Range: bytes first-last/complete` → (Some((first, last)), complete);
/// `bytes */complete` → (None, Some(complete)). `complete` is None for `*`.
fn parse_content_range(v: &str) -> Option<(Option<(u64, u64)>, Option<u64>)> {
    let rest = v.trim().strip_prefix("bytes")?.trim_start();
    let (range, complete) = rest.split_once('/')?;
    let complete = match complete.trim() { "*" => None, c => Some(c.parse().ok()?) };
    let range = match range.trim() {
        "*" => None,
        r => {
            let (a, b) = r.split_once('-')?;
            let (a, b): (u64, u64) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
            if b < a { return None; }
            Some((a, b))
        }
    };
    if range.is_none() && complete.is_none() { return None; }
    Some((range, complete))
}

fn plan(status: u16, start_at: u64, content_range: Option<&str>, content_length: Option<u64>, encoded: bool) -> Plan {
    match status {
        // Full body: the server ignored (or we didn't send) Range — always start over, never append.
        200 => Plan::Write { offset: 0, total: if encoded { None } else { content_length } },
        206 => {
            // Range offsets refer to encoded bytes; a compressed partial body can't be appended.
            if encoded { return Plan::Restart; }
            match content_range {
                None => Plan::Write { offset: start_at, total: content_length.and_then(|l| l.checked_add(start_at)) },
                Some(cr) => match parse_content_range(cr) {
                    Some((Some((first, last)), complete)) if first == start_at => {
                        Plan::Write { offset: start_at, total: complete.or(last.checked_add(1)) }
                    }
                    _ => Plan::Restart, // wrong offset or garbage: appending would corrupt the file
                },
            }
        }
        416 => match content_range.and_then(parse_content_range) {
            Some((None, Some(t))) if start_at > 0 && t == start_at => Plan::Complete { total: t },
            _ => Plan::Restart, // stale/oversized .part
        },
        404 | 410 => Plan::Fail(Msg::new(
            format!("Файл не найден на сервере (код {status}). Возможно, вышла новая версия — нажмите «Повторить»"),
            format!("File not found on the server (code {status}). A new release may be out — press Retry"),
        )),
        c => Plan::Fail(Msg::new(
            format!("Сервер ответил кодом {c}. Файл недоступен — попробуйте позже"),
            format!("The server answered with code {c}. The file is unavailable — try again later"),
        )),
    }
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .user_agent("VMForge/0.1")
        .https_only(true) // also applies to every redirect hop
        .http_status_as_error(false)
        .max_redirects(10)
        .timeout_resolve(Some(Duration::from_secs(15)))
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_response(Some(Duration::from_secs(30)))
        // A stalled connection must not block pause/cancel (and the worker) forever.
        .timeout_per_read(Some(Duration::from_secs(30)))
        .build()
        .into()
}

fn transfer(sh: &Shared) -> Outcome {
    let part = sh.part();
    if let Some(dir) = sh.d.dest.parent() {
        if let Err(e) = fs::create_dir_all(dir) {
            return Outcome::Failed(Msg::new(format!("Не удалось создать папку: {e}"), format!("Could not create the folder: {e}")));
        }
    }
    let agent = agent();
    let urls = sh.urls();
    let mut start_at = fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
    let mut restarted = false;
    // Servers are tried starting from the one that worked last; a server that errors or lacks
    // the file hands over to the next one. The first error is reported if all of them fail.
    let first = sh.url_idx.load(SeqCst).min(urls.len() - 1);
    let mut tried = 0;
    let mut first_err: Option<Msg> = None;
    let (resp, offset, total) = loop {
        match sh.state() {
            PAUSED => return Outcome::Paused,
            CANCELLED => return Outcome::Cancelled,
            _ => {}
        }
        if tried == urls.len() {
            return Outcome::Failed(first_err.unwrap_or_else(|| Msg::new("Файл недоступен", "The file is unavailable")));
        }
        let idx = (first + tried) % urls.len();
        // identity: ureq would otherwise ask for gzip and transparently decompress, which breaks
        // Content-Length accounting and byte-range resume.
        let mut req = agent.get(urls[idx]).header("Accept-Encoding", "identity");
        if start_at > 0 { req = req.header("Range", format!("bytes={start_at}-")); }
        let r = match req.call() {
            Ok(r) => r,
            Err(e) => {
                first_err.get_or_insert(Msg::new(
                    format!("Ошибка сети: {e}. Проверьте подключение к интернету и нажмите «Повторить»"),
                    format!("Network error: {e}. Check your internet connection and press Retry"),
                ));
                tried += 1;
                continue;
            }
        };
        let hdr = |n: &str| r.headers().get(n).and_then(|v| v.to_str().ok()).map(str::to_string);
        let encoded = hdr("content-encoding").is_some_and(|e| !e.trim().eq_ignore_ascii_case("identity"));
        let len = hdr("content-length").and_then(|s| s.trim().parse::<u64>().ok());
        match plan(r.status().as_u16(), start_at, hdr("content-range").as_deref(), len, encoded) {
            Plan::Write { offset, total } => { sh.url_idx.store(idx, SeqCst); break (Some(r), offset, total) }
            Plan::Complete { total } => break (None, total, Some(total)),
            Plan::Restart if start_at > 0 && !restarted => {
                let _ = fs::remove_file(&part);
                start_at = 0;
                restarted = true;
            }
            Plan::Restart => {
                first_err.get_or_insert(Msg::new("Сервер прислал некорректный ответ. Попробуйте позже", "The server sent an invalid response. Try again later"));
                tried += 1;
            }
            Plan::Fail(m) => {
                first_err.get_or_insert(m);
                tried += 1;
            }
        }
    };

    if let Some(resp) = resp {
        let mut file = match open_part(&part, offset) {
            Ok(f) => f,
            Err(e) => return Outcome::Failed(Msg::new(
                format!("Не удалось открыть файл для записи: {e}. Проверьте место на диске и права"),
                format!("Could not open the file for writing: {e}. Check free disk space and permissions"),
            )),
        };
        let mut body = resp.into_body();
        let mut reader = body.as_reader();
        let done = match copy_body(sh, &mut reader, &mut file, offset, total) {
            Ok(d) => d,
            Err(o) => return o,
        };
        if let Err(e) = file.sync_all() {
            return Outcome::Failed(write_err(&e));
        }
        drop(file);
        if let Some(t) = total {
            if done != t {
                return Outcome::Failed(Msg::new(
                    "Файл получен не полностью. Нажмите «Повторить», чтобы докачать",
                    "The file was not received completely. Press Retry to continue",
                ));
            }
        }
    } else {
        sh.emit(Event::Progress { done: offset, total, bytes_per_sec: 0 });
    }
    finish(sh)
}

fn write_err(e: &io::Error) -> Msg {
    Msg::new(format!("Ошибка записи на диск: {e}. Возможно, закончилось место"), format!("Disk write error: {e}. The disk may be full"))
}

/// Opens the .part file positioned at `offset`, dropping anything after it.
fn open_part(part: &Path, offset: u64) -> io::Result<File> {
    let mut f = OpenOptions::new().create(true).write(true).truncate(offset == 0).open(part)?;
    if offset > 0 {
        f.set_len(offset)?;
        f.seek(SeekFrom::Start(offset))?;
    }
    Ok(f)
}

/// Copies the response body into the .part file, emitting throttled progress. Returns the total
/// bytes now in the file, or the outcome that stopped the copy.
fn copy_body(sh: &Shared, reader: &mut dyn Read, file: &mut dyn Write, start: u64, total: Option<u64>) -> Result<u64, Outcome> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut done = start;
    let mut last_emit = Instant::now();
    let mut last_done = done;
    let mut rate = 0f64;
    sh.emit(Event::Progress { done, total, bytes_per_sec: 0 });
    loop {
        match sh.state() {
            PAUSED => { let _ = file.flush(); return Err(Outcome::Paused); }
            CANCELLED => return Err(Outcome::Cancelled),
            _ => {}
        }
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Outcome::Failed(Msg::new(
                format!("Загрузка прервана: {e}. Нажмите «Повторить», чтобы докачать"),
                format!("Download interrupted: {e}. Press Retry to continue"),
            ))),
        };
        if total.is_some_and(|t| done + n as u64 > t) {
            return Err(Outcome::Failed(Msg::new("Сервер прислал больше данных, чем заявлено. Попробуйте позже", "The server sent more data than announced. Try again later")));
        }
        if let Err(e) = file.write_all(&buf[..n]) {
            return Err(Outcome::Failed(write_err(&e)));
        }
        done += n as u64;
        let el = last_emit.elapsed();
        if el >= PROGRESS_EVERY {
            let inst = (done - last_done) as f64 / el.as_secs_f64();
            // Exponential smoothing so the shown speed doesn't jitter every 250 ms.
            rate = if rate == 0.0 { inst } else { rate * 0.7 + inst * 0.3 };
            sh.emit(Event::Progress { done, total, bytes_per_sec: rate as u64 });
            last_emit = Instant::now();
            last_done = done;
        }
    }
    let _ = file.flush();
    sh.emit(Event::Progress { done, total, bytes_per_sec: rate as u64 });
    Ok(done)
}

/// Verifies the complete .part file and only then renames it to `dest`.
fn finish(sh: &Shared) -> Outcome {
    let part = sh.part();
    sh.emit(Event::Verifying);
    match hash_file(&part, &|| sh.state() == CANCELLED) {
        Ok(None) => return Outcome::Cancelled,
        Ok(Some(h)) if h.eq_ignore_ascii_case(sh.d.sha256.trim()) => {}
        Ok(Some(_)) => {
            let _ = fs::remove_file(&part);
            return Outcome::Failed(Msg::new(
                "Контрольная сумма не совпала — файл повреждён или подменён и удалён. Нажмите «Повторить», чтобы скачать заново",
                "Checksum mismatch — the file is corrupt or tampered with and was deleted. Press Retry to download it again",
            ));
        }
        Err(e) => return Outcome::Failed(Msg::new(format!("Не удалось проверить файл: {e}"), format!("Could not verify the file: {e}"))),
    }
    if sh.state() == CANCELLED { return Outcome::Cancelled; }
    if let Err(e) = fs::rename(&part, &sh.d.dest) {
        return Outcome::Failed(Msg::new(format!("Не удалось сохранить файл: {e}"), format!("Could not save the file: {e}")));
    }
    sh.state.store(DONE, SeqCst);
    sh.emit(Event::Done(sh.d.dest.clone()));
    Outcome::Finished
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::mpsc;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vmforge-dl-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn shared(dest: PathBuf, sha256: Option<&str>, state: u8, running: bool) -> (Arc<Shared>, mpsc::Receiver<Event>) {
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let sh = Arc::new(Shared {
            d: Download { url: "https://releases.ubuntu.com/x.iso".into(), mirrors: vec![], dest, sha256: sha256.unwrap_or("").into() },
            state: AtomicU8::new(state),
            running: AtomicBool::new(running),
            url_idx: AtomicUsize::new(0),
            cb: Mutex::new(Box::new(move |e| { let _ = tx.lock().unwrap().send(e); })),
        });
        (sh, rx)
    }

    #[test]
    fn official_whitelist() {
        assert!(is_official("https://download.fedoraproject.org/pub/x.iso"));
        assert!(is_official("https://mirror.fedoraproject.org/x"));
        assert!(is_official("https://releases.ubuntu.com:443/24.04/SHA256SUMS"));
        assert!(is_official("https://Software.Download.Prss.Microsoft.com/x"));
        assert!(is_official("HTTPS://releases.ubuntu.com./x"));
        assert!(is_official("https://releases.ubuntu.com?x=1"));
        assert!(!is_official("http://releases.ubuntu.com/x"));
        assert!(!is_official("https://evilfedoraproject.org/x"));
        assert!(!is_official("https://fedoraproject.org.evil.com/x"));
        assert!(!is_official("https://releases.ubuntu.com@evil.com/x"));
        assert!(!is_official("https://evil.com/releases.ubuntu.com"));
        assert!(!is_official("https://evil.com#@releases.ubuntu.com"));
        assert!(!is_official("https://evil.com\\@releases.ubuntu.com/"));
        assert!(!is_official("https://[::1]/x"));
        assert!(!is_official("https://.fedoraproject.org/x"));
        assert!(!is_official("ftp://releases.ubuntu.com/x"));
        assert!(!is_official("releases.ubuntu.com/x"));
        assert!(!is_official(""));
        assert!(host_is_official("a.b.fedoraproject.org"));
        assert!(!host_is_official("xfedoraproject.org"));
        assert!(!host_is_official(""));
    }

    #[test]
    fn http_and_foreign_refused() {
        let ok_sha = "a".repeat(64);
        let cases = [
            ("http://releases.ubuntu.com/x.iso", vec![], ok_sha.as_str()),
            ("https://example.com/x.iso", vec![], ok_sha.as_str()),
            ("not a url", vec![], ok_sha.as_str()),
            // Mirrors must be https too; a missing checksum is refused outright.
            ("https://releases.ubuntu.com/x.iso", vec!["http://mirror.example/x.iso".to_string()], ok_sha.as_str()),
            ("https://releases.ubuntu.com/x.iso", vec![], ""),
        ];
        for (url, mirrors, sha) in cases {
            let (tx, rx) = mpsc::channel();
            let dir = tmp("refuse");
            let h = start(Download { url: url.into(), mirrors, dest: dir.join("x.iso"), sha256: sha.into() }, move |e| { let _ = tx.send(e); });
            match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
                Event::Failed(m) => assert!(!m.ru.is_empty() && !m.en.is_empty()),
                e => panic!("unexpected {e:?}"),
            }
            // A refused download can't be resumed or "cancelled" into a second Failed event.
            h.resume();
            h.cancel();
            assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
            assert!(!dir.join("x.iso.part").exists());
        }
    }

    #[test]
    fn bad_checksum_format_refused() {
        let (tx, rx) = mpsc::channel();
        let dir = tmp("badsha");
        let _h = start(Download { url: "https://releases.ubuntu.com/x.iso".into(), mirrors: vec![], dest: dir.join("x.iso"), sha256: "abc".into() }, move |e| { let _ = tx.send(e); });
        assert!(matches!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), Event::Failed(_)));
        assert!(normalize_sha("  ").is_err());
        let up = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
        assert_eq!(normalize_sha(up).unwrap(), up.to_ascii_lowercase());
        assert!(normalize_sha(&format!("{}g", &up[..63])).is_err());
    }

    #[test]
    fn sha256_of_file() {
        let p = tmp("sha").join("a.bin");
        fs::write(&p, b"abc").unwrap();
        assert_eq!(sha256_file(&p).unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hash_file(&p, &|| true).unwrap(), None);
        fs::remove_file(&p).unwrap();
        assert!(sha256_file(&p).is_err());
    }

    #[test]
    fn fetch_text_refuses_unofficial_or_plain_http() {
        // Refused before any network access.
        assert!(fetch_text("https://example.com/SHA256SUMS").is_err());
        assert!(fetch_text("http://archlinux.org/iso/latest/sha256sums.txt").unwrap_err().en.contains("http"));
        assert!(fetch_text("https://archlinux.org.evil.com/x").is_err());
    }

    #[test]
    fn part_name() {
        assert_eq!(part_path(Path::new("/a/b.iso")), PathBuf::from("/a/b.iso.part"));
    }

    #[test]
    fn content_range_parsing() {
        assert_eq!(parse_content_range("bytes 100-199/1000"), Some((Some((100, 199)), Some(1000))));
        assert_eq!(parse_content_range("bytes 0-9/*"), Some((Some((0, 9)), None)));
        assert_eq!(parse_content_range("bytes */1000"), Some((None, Some(1000))));
        assert_eq!(parse_content_range("bytes */*"), None);
        assert_eq!(parse_content_range("bytes 9-1/10"), None);
        assert_eq!(parse_content_range("items 0-1/2"), None);
        assert_eq!(parse_content_range("bytes 1-2"), None);
        assert_eq!(parse_content_range(""), None);
    }

    #[test]
    fn response_plans() {
        // Server ignored Range: start over (offset 0), never append the full body.
        assert_eq!(plan(200, 500, None, Some(1000), false), Plan::Write { offset: 0, total: Some(1000) });
        assert_eq!(plan(200, 0, None, Some(1000), true), Plan::Write { offset: 0, total: None });
        // Proper resume: total from Content-Range, not Content-Length.
        assert_eq!(plan(206, 500, Some("bytes 500-999/1000"), Some(500), false), Plan::Write { offset: 500, total: Some(1000) });
        assert_eq!(plan(206, 500, Some("bytes 500-999/*"), Some(500), false), Plan::Write { offset: 500, total: Some(1000) });
        assert_eq!(plan(206, 500, None, Some(500), false), Plan::Write { offset: 500, total: Some(1000) });
        // Wrong offset / garbage / compressed: appending would corrupt the file.
        assert_eq!(plan(206, 500, Some("bytes 0-999/1000"), Some(1000), false), Plan::Restart);
        assert_eq!(plan(206, 500, Some("nonsense"), Some(500), false), Plan::Restart);
        assert_eq!(plan(206, 500, Some("bytes 500-999/1000"), Some(500), true), Plan::Restart);
        // 416: either we already have everything, or the .part is stale.
        assert_eq!(plan(416, 1000, Some("bytes */1000"), None, false), Plan::Complete { total: 1000 });
        assert_eq!(plan(416, 1200, Some("bytes */1000"), None, false), Plan::Restart);
        assert_eq!(plan(416, 1000, None, None, false), Plan::Restart);
        assert!(matches!(plan(404, 0, None, None, false), Plan::Fail(m) if m.ru.contains("404") && m.en.contains("404")));
        assert!(matches!(plan(503, 0, None, None, false), Plan::Fail(m) if m.en.contains("503")));
        assert_eq!(plan(206, u64::MAX, None, Some(5), false), Plan::Write { offset: u64::MAX, total: None });
    }

    #[test]
    fn open_part_truncates_or_positions() {
        let p = tmp("open").join("f.part");
        fs::write(&p, b"0123456789").unwrap();
        { let mut f = open_part(&p, 4).unwrap(); f.write_all(b"xy").unwrap(); }
        assert_eq!(fs::read(&p).unwrap(), b"0123xy");
        { let mut f = open_part(&p, 0).unwrap(); f.write_all(b"z").unwrap(); }
        assert_eq!(fs::read(&p).unwrap(), b"z");
    }

    #[test]
    fn copy_body_writes_and_reports() {
        let (sh, rx) = shared(PathBuf::from("/nonexistent/x.iso"), None, RUN, true);
        let data = vec![7u8; 200_000];
        let mut out = Vec::new();
        let done = copy_body(&sh, &mut Cursor::new(&data), &mut out, 100, Some(200_100)).unwrap();
        assert_eq!((done, out.len()), (200_100, 200_000));
        let evs: Vec<_> = rx.try_iter().collect();
        assert_eq!(evs.first(), Some(&Event::Progress { done: 100, total: Some(200_100), bytes_per_sec: 0 }));
        assert!(matches!(evs.last(), Some(Event::Progress { done: 200_100, .. })));
        // More data than announced is an error, not a silently oversized file.
        let mut out = Vec::new();
        assert!(matches!(copy_body(&sh, &mut Cursor::new(&data), &mut out, 0, Some(10)), Err(Outcome::Failed(_))));
    }

    #[test]
    fn copy_body_stops_on_pause_and_cancel() {
        let (sh, _rx) = shared(PathBuf::from("/x.iso"), None, PAUSED, true);
        let mut out = Vec::new();
        assert_eq!(copy_body(&sh, &mut Cursor::new(vec![1u8; 10]), &mut out, 0, None), Err(Outcome::Paused));
        sh.state.store(CANCELLED, SeqCst);
        assert_eq!(copy_body(&sh, &mut Cursor::new(vec![1u8; 10]), &mut out, 0, None), Err(Outcome::Cancelled));
        assert!(out.is_empty());
    }

    #[test]
    fn finish_verifies_before_rename() {
        let dir = tmp("finish");
        let dest = dir.join("a.iso");
        let up = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
        let (sh, rx) = shared(dest.clone(), Some(up), RUN, true);
        fs::write(sh.part(), b"abc").unwrap();
        assert_eq!(finish(&sh), Outcome::Finished);
        assert_eq!(fs::read(&dest).unwrap(), b"abc");
        assert!(!sh.part().exists());
        assert_eq!(sh.state(), DONE);
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), [Event::Verifying, Event::Done(dest.clone())]);

        let dest2 = dir.join("b.iso");
        let (sh, _rx) = shared(dest2.clone(), Some(&"0".repeat(64)), RUN, true);
        fs::write(sh.part(), b"abc").unwrap();
        assert!(matches!(finish(&sh), Outcome::Failed(_)));
        assert!(!dest2.exists() && !sh.part().exists());

        let (sh, _rx) = shared(dir.join("c.iso"), Some(up), CANCELLED, true);
        fs::write(sh.part(), b"abc").unwrap();
        assert_eq!(finish(&sh), Outcome::Cancelled);
        assert!(!dir.join("c.iso").exists());
    }

    #[test]
    fn handle_state_machine() {
        let dir = tmp("states");
        // Finished download: pause/resume/cancel are no-ops (no re-download, no bogus "cancelled").
        let (sh, rx) = shared(dir.join("done.iso"), None, DONE, false);
        let h = Handle(sh.clone());
        h.pause();
        h.resume();
        h.cancel();
        assert_eq!((sh.state(), sh.running.load(SeqCst)), (DONE, false));
        assert!(rx.try_iter().next().is_none());

        // Failed (e.g. network error) + cancel: .part removed, one cancellation event.
        let (sh, rx) = shared(dir.join("f.iso"), None, FAILED, false);
        fs::write(sh.part(), b"partial").unwrap();
        let h = Handle(sh.clone());
        h.cancel();
        h.cancel();
        assert!(!sh.part().exists());
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), [Event::Cancelled]);
        h.resume();
        assert_eq!(sh.state(), CANCELLED);

        // Worker still owns it: resume() must not start a second worker, cancel() must not
        // delete the file under the worker's feet.
        let (sh, rx) = shared(dir.join("w.iso"), None, PAUSED, true);
        fs::write(sh.part(), b"partial").unwrap();
        let h = Handle(sh.clone());
        h.resume();
        assert_eq!((sh.state(), sh.running.load(SeqCst)), (RUN, true));
        h.pause();
        h.cancel();
        assert!(sh.part().exists());
        assert!(rx.try_iter().next().is_none());
        // …and when that worker lets go it performs the cleanup itself.
        assert!(!release(&sh));
        assert!(!sh.part().exists());
        assert!(sh.running.load(SeqCst));
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), [Event::Cancelled]);
    }

    #[test]
    fn release_picks_up_racing_resume() {
        let (sh, _rx) = shared(PathBuf::from("/x.iso"), None, RUN, true);
        assert!(release(&sh)); // resume() happened while we held `running`: keep going
        assert!(sh.running.load(SeqCst));
        sh.state.store(PAUSED, SeqCst);
        assert!(!release(&sh));
        assert!(!sh.running.load(SeqCst));
    }
}
