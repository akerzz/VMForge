//! Minimal RFB (VNC) 3.8 client for QEMU's VNC server on a unix socket.
//!
//! Only what a local QEMU needs: security type None, 32 bpp true-colour, Raw + CopyRect,
//! DesktopSize / ExtendedDesktopSize, RichCursor and the QEMU Extended Key Event
//! (raw PC scancodes, independent of the host keyboard layout).
//!
//! Threads (std only):
//! * reader: decodes server messages into a framebuffer, requests incremental updates;
//! * delivery: hands frames to `on_frame` at most every [`frame_interval`] (16 ms, 50 ms in
//!   low-power mode, read live), always the newest (coalesced) one, so a slow UI never blocks
//!   the reader;
//! * writer: drains a bounded queue of client messages; the public input methods only
//!   `try_send` into that queue and therefore never block the caller (the Slint UI thread).
#![allow(dead_code)]

use slint::{Rgba8Pixel, SharedPixelBuffer};
use std::io::{self, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TryRecvError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// A complete guest screen. `pixels` is shared copy-on-write with the client's framebuffer:
/// cloning it or turning it into a `slint::Image` does not copy.
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub pixels: SharedPixelBuffer<Rgba8Pixel>,
}

/// Guest mouse pointer shape (RichCursor). `width == 0 || height == 0` means "hidden".
/// The pointer is drawn at (mouse - hot) by the UI; it is not part of [`Frame`].
#[derive(Clone)]
pub struct Cursor {
    pub width: u32,
    pub height: u32,
    pub hot_x: u32,
    pub hot_y: u32,
    pub pixels: SharedPixelBuffer<Rgba8Pixel>,
}

/// Minimal delay between two `on_frame` calls: ~60 fps, ~20 fps in low-power mode. Read for
/// every frame, so toggling low-power mode applies to open sessions immediately.
pub fn frame_interval() -> Duration {
    crate::ui_backend::vnc_frame_interval()
}
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const QUEUE: usize = 1024;
/// Largest accepted framebuffer side (virtio-gpu tops out well below).
const MAX_DIM: u32 = 8192;
const MAX_CURSOR: u32 = 512;
const MAX_TEXT: u32 = 64 << 20;

const ENC_RAW: i32 = 0;
const ENC_COPYRECT: i32 = 1;
const ENC_CURSOR: i32 = -239;
const ENC_DESKTOP_SIZE: i32 = -223;
const ENC_QEMU_EXT_KEY: i32 = -258;
const ENC_EXT_DESKTOP_SIZE: i32 = -308;
// Pointer-type-change (-257) is deliberately NOT advertised: with it QEMU expects relative
// motion encoded around 0x7fff while the guest uses PS/2 (BIOS, early boot). Without it QEMU
// derives relative motion from our absolute coordinates itself.
const ENCODINGS: [i32; 6] =
    [ENC_COPYRECT, ENC_RAW, ENC_DESKTOP_SIZE, ENC_EXT_DESKTOP_SIZE, ENC_QEMU_EXT_KEY, ENC_CURSOR];

struct Shared {
    sock: UnixStream,
    closed: AtomicBool,
    /// close() was called (vs. server/protocol ending the session).
    by_client: AtomicBool,
    ext_key: AtomicBool,
    size: AtomicU64,
    slot: Mutex<Option<Frame>>,
    cv: Condvar,
    cursor: Mutex<Option<Cursor>>,
    on_cursor: Mutex<Option<Box<dyn Fn(Cursor) + Send>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Shared {
    fn shutdown(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let _ = self.sock.shutdown(Shutdown::Both);
        let _g = lock(&self.slot);
        self.cv.notify_all();
    }
    fn set_size(&self, w: u32, h: u32) {
        self.size.store(((w as u64) << 32) | h as u64, Ordering::SeqCst);
    }
}

pub struct VncClient {
    shared: Arc<Shared>,
    tx: SyncSender<Vec<u8>>,
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn read_u8(r: &mut impl Read) -> io::Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}
fn read_u16(r: &mut impl Read) -> io::Result<u16> {
    let mut b = [0u8; 2];
    r.read_exact(&mut b)?;
    Ok(u16::from_be_bytes(b))
}
fn read_u32(r: &mut impl Read) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_be_bytes(b))
}
fn skip(r: &mut impl Read, n: u64) -> io::Result<()> {
    let got = io::copy(&mut r.take(n), &mut io::sink())?;
    if got != n {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}
fn read_reason(r: &mut impl Read) -> io::Result<String> {
    let n = read_u32(r)?.min(4096);
    let mut s = vec![0u8; n as usize];
    r.read_exact(&mut s)?;
    Ok(String::from_utf8_lossy(&s).into_owned())
}

/// RFB handshake up to and including ServerInit. Returns the initial framebuffer size.
fn handshake(s: &mut UnixStream) -> io::Result<(u32, u32)> {
    let mut v = [0u8; 12];
    s.read_exact(&mut v)?;
    let parse = |b: &[u8]| std::str::from_utf8(b).ok().and_then(|x| x.parse::<u32>().ok());
    let (major, minor) = match (&v[..4], parse(&v[4..7]), v[7], parse(&v[8..11]), v[11]) {
        (b"RFB ", Some(ma), b'.', Some(mi), b'\n') => (ma, mi),
        _ => return Err(bad("сервер не говорит по протоколу VNC")),
    };
    if major != 3 {
        return Err(bad(format!("неподдерживаемая версия RFB {major}.{minor}")));
    }
    let minor = match minor {
        8.. => 8,
        7 => 7,
        _ => 3,
    };
    s.write_all(format!("RFB 003.00{minor}\n").as_bytes())?;

    let none_ok = if minor == 3 {
        match read_u32(s)? {
            0 => return Err(bad(format!("VNC отказал: {}", read_reason(s)?))),
            1 => true,
            _ => false,
        }
    } else {
        let n = read_u8(s)?;
        if n == 0 {
            return Err(bad(format!("VNC отказал: {}", read_reason(s)?)));
        }
        let mut types = vec![0u8; n as usize];
        s.read_exact(&mut types)?;
        types.contains(&1)
    };
    if !none_ok {
        return Err(bad("VNC-сервер требует пароль — не поддерживается"));
    }
    if minor >= 7 {
        s.write_all(&[1])?;
    }
    if minor == 8 && read_u32(s)? != 0 {
        return Err(bad(format!("VNC отказал: {}", read_reason(s)?)));
    }

    s.write_all(&[1])?; // ClientInit, shared
    let w = read_u16(s)? as u32;
    let h = read_u16(s)? as u32;
    skip(s, 16)?; // server pixel format, replaced by SetPixelFormat below
    let name_len = read_u32(s)?;
    if name_len > 1 << 20 {
        return Err(bad("слишком длинное имя рабочего стола"));
    }
    skip(s, name_len as u64)?;
    if w > MAX_DIM || h > MAX_DIM {
        return Err(bad(format!("слишком большой экран {w}x{h}")));
    }
    Ok((w, h))
}

fn msg_set_pixel_format() -> Vec<u8> {
    // 32 bpp, depth 24, little-endian, true colour, R at byte 0, G at 1, B at 2 → bytes are RGBX.
    vec![0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0]
}
fn msg_set_encodings() -> Vec<u8> {
    let mut m = vec![2, 0];
    m.extend_from_slice(&(ENCODINGS.len() as u16).to_be_bytes());
    for e in ENCODINGS {
        m.extend_from_slice(&e.to_be_bytes());
    }
    m
}
fn msg_update_request(incremental: bool, w: u32, h: u32) -> Vec<u8> {
    let mut m = vec![3, incremental as u8, 0, 0, 0, 0];
    m.extend_from_slice(&(w.min(65535) as u16).to_be_bytes());
    m.extend_from_slice(&(h.min(65535) as u16).to_be_bytes());
    m
}
fn msg_key(keysym: u32, down: bool) -> Vec<u8> {
    let mut m = vec![4, down as u8, 0, 0];
    m.extend_from_slice(&keysym.to_be_bytes());
    m
}
fn msg_ext_key(keysym: u32, qnum: u32, down: bool) -> Vec<u8> {
    let mut m = vec![255, 0, 0, down as u8];
    m.extend_from_slice(&keysym.to_be_bytes());
    m.extend_from_slice(&qnum.to_be_bytes());
    m
}
fn msg_pointer(x: u16, y: u16, buttons: u8) -> Vec<u8> {
    let mut m = vec![5, buttons];
    m.extend_from_slice(&x.to_be_bytes());
    m.extend_from_slice(&y.to_be_bytes());
    m
}

impl VncClient {
    /// Connect to QEMU's VNC unix socket. Retries while the socket does not exist yet / refuses
    /// (QEMU is still starting) until `timeout`, which also bounds the handshake.
    ///
    /// `on_frame` is called from a background thread with the newest complete screen, at most
    /// every [`frame_interval`]. `on_closed` is called exactly once from a background thread
    /// when the session ends for any reason, including [`VncClient::close`] (reason
    /// `"closed"`); it is not called if `connect` itself returns an error.
    pub fn connect(
        path: &Path,
        timeout: Duration,
        on_frame: impl Fn(Frame) + Send + 'static,
        on_closed: impl FnOnce(String) + Send + 'static,
    ) -> io::Result<Self> {
        let deadline = Instant::now() + timeout;
        let stream = loop {
            match UnixStream::connect(path) {
                Ok(s) => break s,
                Err(e)
                    if Instant::now() < deadline
                        && matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) =>
                {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(e),
            }
        };
        let left = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(500));
        Self::from_stream(stream, left, on_frame, on_closed)
    }

    fn from_stream(
        mut stream: UnixStream,
        timeout: Duration,
        on_frame: impl Fn(Frame) + Send + 'static,
        on_closed: impl FnOnce(String) + Send + 'static,
    ) -> io::Result<Self> {
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let (w, h) = handshake(&mut stream)?;
        let mut init = msg_set_pixel_format();
        init.extend(msg_set_encodings());
        init.extend(msg_update_request(false, w, h));
        stream.write_all(&init)?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(Some(WRITE_TIMEOUT))?;

        let shared = Arc::new(Shared {
            sock: stream.try_clone()?,
            closed: AtomicBool::new(false),
            by_client: AtomicBool::new(false),
            ext_key: AtomicBool::new(false),
            size: AtomicU64::new(0),
            slot: Mutex::new(None),
            cv: Condvar::new(),
            cursor: Mutex::new(None),
            on_cursor: Mutex::new(None),
        });
        shared.set_size(w, h);
        let (tx, rx) = sync_channel::<Vec<u8>>(QUEUE);

        let writer = stream.try_clone()?;
        let sh = shared.clone();
        std::thread::Builder::new().name("vnc-writer".into()).spawn(move || write_loop(writer, rx, &sh))?;

        let sh = shared.clone();
        std::thread::Builder::new().name("vnc-frames".into()).spawn(move || deliver_loop(&sh, on_frame))?;

        let sh = shared.clone();
        let rtx = tx.clone();
        std::thread::Builder::new().name("vnc-reader".into()).spawn(move || {
            let mut r = Reader::new(BufReader::with_capacity(1 << 16, stream), sh.clone(), rtx, w, h);
            let res = r.run();
            drop(r);
            let by_client = sh.by_client.load(Ordering::SeqCst);
            sh.shutdown();
            on_closed(match res {
                _ if by_client => "closed".into(),
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => "VNC-сервер закрыл соединение".into(),
                Err(e) => format!("Ошибка VNC: {e}"),
                Ok(()) => "VNC-сервер закрыл соединение".into(),
            });
        })?;
        Ok(Self { shared, tx })
    }

    fn send(&self, m: Vec<u8>) {
        if !self.shared.closed.load(Ordering::Relaxed) {
            let _ = self.tx.try_send(m); // queue full = connection stuck; dropping input is fine
        }
    }

    /// Plain RFB KeyEvent (QEMU maps the keysym through its `-k` keymap, US by default).
    pub fn key(&self, keysym: u32, down: bool) {
        self.send(msg_key(keysym, down));
    }

    /// QEMU Extended Key Event with a raw scancode (`qnum`, see [`qnum_from_keysym`]) when the
    /// server acknowledged it and `qnum != 0`; otherwise falls back to [`VncClient::key`].
    pub fn key_scancode(&self, keysym: u32, qnum: u32, down: bool) {
        if qnum != 0 && self.shared.ext_key.load(Ordering::Relaxed) {
            self.send(msg_ext_key(keysym, qnum, down));
        } else {
            self.key(keysym, down);
        }
    }

    /// Convenience: keysym + US scancode in one call. Returns false if the key is unknown.
    pub fn key_slint(&self, text: &str, down: bool) -> bool {
        let Some(ks) = keysym_from_slint(text) else { return false };
        self.key_scancode(ks, qnum_from_keysym(ks).unwrap_or(0), down);
        true
    }

    /// Whether QEMU accepted Extended Key Events (known after the first framebuffer update).
    pub fn has_scancodes(&self) -> bool {
        self.shared.ext_key.load(Ordering::Relaxed)
    }

    /// Absolute pointer position in framebuffer pixels (clamped).
    /// `buttons`: bit0 left, bit1 middle, bit2 right, bit3 wheel up, bit4 wheel down,
    /// bit5 wheel left, bit6 wheel right.
    pub fn pointer(&self, x: u16, y: u16, buttons: u8) {
        let (w, h) = self.size();
        let x = x.min(w.saturating_sub(1).min(65535) as u16);
        let y = y.min(h.saturating_sub(1).min(65535) as u16);
        self.send(msg_pointer(x, y, buttons));
    }

    /// Wheel: `steps > 0` scrolls up, `< 0` down; one press+release per step.
    /// `buttons` are the currently held buttons (bits 0..2).
    pub fn wheel(&self, x: u16, y: u16, buttons: u8, steps: i32) {
        let bit = if steps > 0 { 1 << 3 } else { 1 << 4 };
        for _ in 0..steps.unsigned_abs().min(16) {
            self.pointer(x, y, (buttons & 7) | bit);
            self.pointer(x, y, buttons & 7);
        }
    }

    pub fn send_ctrl_alt_del(&self) {
        const SEQ: [(u32, u32); 3] = [(0xffe3, 0x1d), (0xffe9, 0x38), (0xffff, 0xd3)];
        for (ks, q) in SEQ {
            self.key_scancode(ks, q, true);
        }
        for (ks, q) in SEQ.iter().rev() {
            self.key_scancode(*ks, *q, false);
        }
    }

    /// Current guest framebuffer size (updated on resize before the next frame is delivered).
    pub fn size(&self) -> (u32, u32) {
        let v = self.shared.size.load(Ordering::SeqCst);
        ((v >> 32) as u32, v as u32)
    }

    /// Guest pointer shape changes. Called from the reader thread; called immediately with the
    /// current shape if one was already received. Keep it cheap (e.g. `invoke_from_event_loop`).
    pub fn set_on_cursor(&self, f: impl Fn(Cursor) + Send + 'static) {
        let mut g = lock(&self.shared.on_cursor);
        let f = g.insert(Box::new(f));
        if let Some(c) = lock(&self.shared.cursor).clone() {
            f(c);
        }
    }

    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::SeqCst)
    }

    /// Ends the session; never blocks. `on_closed("closed")` follows from the reader thread
    /// (unless the session had already ended).
    pub fn close(&self) {
        self.shared.by_client.store(true, Ordering::SeqCst);
        self.shared.shutdown();
    }
}

impl Drop for VncClient {
    fn drop(&mut self) {
        self.close();
    }
}

fn write_loop(mut w: UnixStream, rx: Receiver<Vec<u8>>, sh: &Shared) {
    let mut buf = Vec::with_capacity(4096);
    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(m) => {
                buf.clear();
                buf.extend(m);
                // Batch whatever else is queued into a single write.
                while buf.len() < 64 * 1024 {
                    match rx.try_recv() {
                        Ok(m) => buf.extend(m),
                        Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
                    }
                }
                if sh.closed.load(Ordering::SeqCst) {
                    return;
                }
                if w.write_all(&buf).is_err() {
                    sh.shutdown();
                    return;
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if sh.closed.load(Ordering::SeqCst) {
                    return;
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

fn deliver_loop(sh: &Shared, on_frame: impl Fn(Frame)) {
    let mut last: Option<Instant> = None;
    loop {
        let mut g = lock(&sh.slot);
        while g.is_none() && !sh.closed.load(Ordering::SeqCst) {
            g = sh.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        if let Some(last) = last {
            let next = last + frame_interval();
            loop {
                let now = Instant::now();
                if now >= next || sh.closed.load(Ordering::SeqCst) {
                    break;
                }
                g = sh.cv.wait_timeout(g, next - now).unwrap_or_else(|e| e.into_inner()).0;
            }
        }
        if sh.closed.load(Ordering::SeqCst) {
            return;
        }
        let Some(f) = g.take() else { continue };
        drop(g);
        last = Some(Instant::now());
        on_frame(f);
    }
}

struct Reader {
    r: BufReader<UnixStream>,
    sh: Arc<Shared>,
    tx: SyncSender<Vec<u8>>,
    w: u32,
    h: u32,
    fb: SharedPixelBuffer<Rgba8Pixel>,
}

fn black(w: u32, h: u32) -> SharedPixelBuffer<Rgba8Pixel> {
    let mut b = SharedPixelBuffer::<Rgba8Pixel>::new(w, h);
    b.make_mut_slice().fill(Rgba8Pixel { r: 0, g: 0, b: 0, a: 255 });
    b
}

impl Reader {
    fn new(r: BufReader<UnixStream>, sh: Arc<Shared>, tx: SyncSender<Vec<u8>>, w: u32, h: u32) -> Self {
        Self { r, sh, tx, w, h, fb: black(w, h) }
    }

    fn run(&mut self) -> io::Result<()> {
        loop {
            match read_u8(&mut self.r)? {
                0 => self.update()?,
                1 => {
                    // SetColourMapEntries: not used with true colour, skip.
                    skip(&mut self.r, 3)?;
                    let n = read_u16(&mut self.r)?;
                    skip(&mut self.r, n as u64 * 6)?;
                }
                2 => {} // Bell
                3 => {
                    skip(&mut self.r, 3)?;
                    let n = read_u32(&mut self.r)?;
                    if n > MAX_TEXT {
                        return Err(bad("слишком длинный буфер обмена"));
                    }
                    skip(&mut self.r, n as u64)?;
                }
                t => return Err(bad(format!("неизвестное сообщение сервера {t}"))),
            }
        }
    }

    fn update(&mut self) -> io::Result<()> {
        skip(&mut self.r, 1)?;
        let n = read_u16(&mut self.r)?;
        let mut resized = false;
        let mut dirty = false;
        for _ in 0..n {
            let x = read_u16(&mut self.r)? as u32;
            let y = read_u16(&mut self.r)? as u32;
            let w = read_u16(&mut self.r)? as u32;
            let h = read_u16(&mut self.r)? as u32;
            let enc = read_u32(&mut self.r)? as i32;
            match enc {
                ENC_RAW => {
                    self.check(x, y, w, h)?;
                    let stride = self.w as usize * 4;
                    let fb = self.fb.make_mut_bytes();
                    for row in y..y + h {
                        let off = row as usize * stride + x as usize * 4;
                        let line = &mut fb[off..off + w as usize * 4];
                        self.r.read_exact(line)?;
                        for px in line.chunks_exact_mut(4) {
                            px[3] = 255;
                        }
                    }
                    dirty = true;
                }
                ENC_COPYRECT => {
                    let sx = read_u16(&mut self.r)? as u32;
                    let sy = read_u16(&mut self.r)? as u32;
                    self.check(x, y, w, h)?;
                    self.check(sx, sy, w, h)?;
                    let stride = self.w as usize * 4;
                    let fb = self.fb.make_mut_bytes();
                    let len = w as usize * 4;
                    let mut copy_row = |i: u32| {
                        let src = (sy + i) as usize * stride + sx as usize * 4;
                        let dst = (y + i) as usize * stride + x as usize * 4;
                        fb.copy_within(src..src + len, dst);
                    };
                    if y > sy {
                        (0..h).rev().for_each(&mut copy_row);
                    } else {
                        (0..h).for_each(&mut copy_row);
                    }
                    dirty = true;
                }
                ENC_DESKTOP_SIZE => {
                    self.resize(w, h)?;
                    resized = true;
                    dirty = true;
                }
                ENC_EXT_DESKTOP_SIZE => {
                    let screens = read_u8(&mut self.r)?;
                    skip(&mut self.r, 3 + screens as u64 * 16)?;
                    // y = status: non-zero is an error reply to a SetDesktopSize request.
                    if y == 0 {
                        self.resize(w, h)?;
                        resized = true;
                        dirty = true;
                    }
                }
                ENC_QEMU_EXT_KEY => self.sh.ext_key.store(true, Ordering::SeqCst),
                ENC_CURSOR => self.cursor(x, y, w, h)?,
                e => return Err(bad(format!("неожиданная кодировка {e}"))),
            }
        }
        if dirty && self.w > 0 && self.h > 0 {
            let f = Frame { width: self.w, height: self.h, pixels: self.fb.clone() };
            *lock(&self.sh.slot) = Some(f);
            self.sh.cv.notify_all();
        }
        // QEMU answers incremental requests only when something changed, so keeping one
        // outstanding gives a continuous stream without polling.
        let _ = self.tx.send(msg_update_request(!resized, self.w, self.h));
        Ok(())
    }

    fn check(&self, x: u32, y: u32, w: u32, h: u32) -> io::Result<()> {
        if x + w > self.w || y + h > self.h {
            return Err(bad(format!("прямоугольник {w}x{h}+{x}+{y} вне экрана {}x{}", self.w, self.h)));
        }
        Ok(())
    }

    fn resize(&mut self, w: u32, h: u32) -> io::Result<()> {
        if w > MAX_DIM || h > MAX_DIM {
            return Err(bad(format!("слишком большой экран {w}x{h}")));
        }
        if (w, h) != (self.w, self.h) {
            self.w = w;
            self.h = h;
            self.fb = black(w, h);
            self.sh.set_size(w, h);
        }
        Ok(())
    }

    fn cursor(&mut self, hot_x: u32, hot_y: u32, w: u32, h: u32) -> io::Result<()> {
        if w > MAX_CURSOR || h > MAX_CURSOR {
            return Err(bad(format!("слишком большой курсор {w}x{h}")));
        }
        let mut px = vec![0u8; (w * h * 4) as usize];
        self.r.read_exact(&mut px)?;
        let mstride = w.div_ceil(8) as usize;
        let mut mask = vec![0u8; mstride * h as usize];
        self.r.read_exact(&mut mask)?;
        for yy in 0..h as usize {
            for xx in 0..w as usize {
                let on = mask[yy * mstride + xx / 8] & (0x80 >> (xx % 8)) != 0;
                px[(yy * w as usize + xx) * 4 + 3] = if on { 255 } else { 0 };
            }
        }
        let c = Cursor {
            width: w,
            height: h,
            hot_x: hot_x.min(w.saturating_sub(1)),
            hot_y: hot_y.min(h.saturating_sub(1)),
            pixels: SharedPixelBuffer::clone_from_slice(&px, w, h),
        };
        *lock(&self.sh.cursor) = Some(c.clone());
        if let Some(f) = lock(&self.sh.on_cursor).as_ref() {
            f(c);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Keyboard mapping

/// Slint special-key codepoints (i-slint-common 1.19 `key_codes.rs`) → X11 keysym.
fn special_keysym(c: char) -> Option<u32> {
    Some(match c {
        '\u{0008}' => 0xff08, // Backspace
        '\u{0009}' => 0xff09, // Tab
        '\u{000a}' | '\u{000d}' => 0xff0d, // Return
        '\u{001b}' => 0xff1b, // Escape
        '\u{0019}' => 0xfe20, // Backtab → ISO_Left_Tab
        '\u{007f}' => 0xffff, // Delete
        '\u{0010}' => 0xffe1, // Shift → Shift_L
        '\u{0011}' => 0xffe3, // Control → Control_L
        '\u{0012}' => 0xffe9, // Alt → Alt_L
        '\u{0013}' => 0xfe03, // AltGr → ISO_Level3_Shift
        '\u{0014}' => 0xffe5, // CapsLock
        '\u{0015}' => 0xffe2, // ShiftR
        '\u{0016}' => 0xffe4, // ControlR
        '\u{0017}' => 0xffeb, // Meta → Super_L
        '\u{0018}' => 0xffec, // MetaR → Super_R
        '\u{F700}' => 0xff52, // UpArrow
        '\u{F701}' => 0xff54, // DownArrow
        '\u{F702}' => 0xff51, // LeftArrow
        '\u{F703}' => 0xff53, // RightArrow
        '\u{F704}'..='\u{F71B}' => 0xffbe + (c as u32 - 0xF704), // F1..F24
        '\u{F727}' => 0xff63, // Insert
        '\u{F729}' => 0xff50, // Home
        '\u{F72B}' => 0xff57, // End
        '\u{F72C}' => 0xff55, // PageUp → Prior
        '\u{F72D}' => 0xff56, // PageDown → Next
        '\u{F72F}' => 0xff14, // ScrollLock
        '\u{F730}' => 0xff13, // Pause
        '\u{F731}' => 0xff61, // SysReq (PrintScreen) → Print
        '\u{F735}' => 0xff67, // Menu
        _ => return None,
    })
}

/// Map Slint `KeyEvent.text` to an X11 keysym. Printable Latin-1 maps to itself, other Unicode
/// to `0x0100_0000 + codepoint`, Slint special keys to their X11 names. Multi-character text
/// (IME composition) and unknown control/private-use codes give `None`.
pub fn keysym_from_slint(text: &str) -> Option<u32> {
    let mut it = text.chars();
    let c = it.next()?;
    if it.next().is_some() {
        return None;
    }
    if let Some(k) = special_keysym(c) {
        return Some(k);
    }
    let cp = c as u32;
    match cp {
        0x20..=0x7e | 0xa0..=0xff => Some(cp),
        0..=0x1f | 0x7f..=0x9f | 0xe000..=0xf8ff => None,
        _ => Some(0x0100_0000 + cp),
    }
}

/// US-layout key position of an ASCII character (lowercase/unshifted and shifted symbols).
fn qnum_ascii(c: u8) -> Option<u32> {
    const ROW: &[(&[u8], &[u8], u32)] = &[
        (b"1234567890-=", b"!@#$%^&*()_+", 0x02),
        (b"qwertyuiop[]", b"QWERTYUIOP{}", 0x10),
        (b"asdfghjkl;'`", b"ASDFGHJKL:\"~", 0x1e),
        (b"\\zxcvbnm,./", b"|ZXCVBNM<>?", 0x2b),
    ];
    if c == b' ' {
        return Some(0x39);
    }
    ROW.iter().find_map(|(lo, hi, base)| {
        lo.iter().position(|&x| x == c).or_else(|| hi.iter().position(|&x| x == c)).map(|i| base + i as u32)
    })
}

/// Russian ЙЦУКЕН letter → the US key at the same position.
fn qnum_cyrillic(cp: u32) -> Option<u32> {
    const LETTERS: &str = "йцукенгшщзхъфывапролджэячсмитьбюё";
    const US: &[u8] = b"qwertyuiop[]asdfghjkl;'zxcvbnm,.`";
    let c = char::from_u32(cp)?.to_lowercase().next()?;
    LETTERS.chars().position(|x| x == c).and_then(|i| qnum_ascii(US[i]))
}

/// QEMU "qnum" (PC set-1 scancode, 0x80|code for E0-prefixed keys) for a keysym, assuming the
/// key sits where it is on a US keyboard (Cyrillic letters: Russian ЙЦУКЕН positions).
/// The guest's own keyboard layout then decides which character it produces, so with scancodes
/// the host and guest layouts should match. Unknown keys → `None` (use plain keysym events).
pub fn qnum_from_keysym(keysym: u32) -> Option<u32> {
    Some(match keysym {
        0x20..=0x7e => return qnum_ascii(keysym as u8),
        0x0100_0400..=0x0100_04ff => return qnum_cyrillic(keysym - 0x0100_0000),
        0xff08 => 0x0e,
        0xff09 | 0xfe20 => 0x0f,
        0xff0d => 0x1c,
        0xff1b => 0x01,
        0xffff => 0xd3,
        0xffe1 => 0x2a,
        0xffe2 => 0x36,
        0xffe3 => 0x1d,
        0xffe4 => 0x9d,
        0xffe9 => 0x38,
        0xffea | 0xfe03 => 0xb8,
        0xffe5 => 0x3a,
        0xffeb => 0xdb,
        0xffec => 0xdc,
        0xff52 => 0xc8,
        0xff54 => 0xd0,
        0xff51 => 0xcb,
        0xff53 => 0xcd,
        0xffbe..=0xffc7 => 0x3b + (keysym - 0xffbe), // F1..F10
        0xffc8 => 0x57,                              // F11
        0xffc9 => 0x58,                              // F12
        0xff63 => 0xd2,
        0xff50 => 0xc7,
        0xff57 => 0xcf,
        0xff55 => 0xc9,
        0xff56 => 0xd1,
        0xff14 => 0x46,
        0xff13 => 0xc6,
        0xff61 => 0xb7,
        0xff67 => 0xdd,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{channel, Receiver};

    /// Server side of a fake QEMU: reads typed client messages.
    struct Fake(UnixStream);
    impl Fake {
        fn handshake(&mut self, w: u16, h: u16) {
            let s = &mut self.0;
            s.write_all(b"RFB 003.008\n").unwrap();
            let mut v = [0u8; 12];
            s.read_exact(&mut v).unwrap();
            assert_eq!(&v, b"RFB 003.008\n");
            s.write_all(&[2, 2, 1]).unwrap(); // VNC auth + None
            assert_eq!(read_u8(s).unwrap(), 1);
            s.write_all(&0u32.to_be_bytes()).unwrap();
            assert_eq!(read_u8(s).unwrap(), 1, "shared flag");
            let mut init = Vec::new();
            init.extend(w.to_be_bytes());
            init.extend(h.to_be_bytes());
            init.extend([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
            init.extend(4u32.to_be_bytes());
            init.extend(b"test");
            s.write_all(&init).unwrap();
            let (t, m) = self.msg();
            assert_eq!((t, m[4], m[7], m[14], m[15], m[16]), (0, 32, 1, 0, 8, 16), "SetPixelFormat");
            let (t, m) = self.msg();
            assert_eq!(t, 2);
            let encs: Vec<i32> = m[4..].chunks(4).map(|c| i32::from_be_bytes(c.try_into().unwrap())).collect();
            assert!(encs.contains(&ENC_QEMU_EXT_KEY) && encs.contains(&ENC_COPYRECT));
            let (t, m) = self.msg();
            assert_eq!((t, m[1]), (3, 0), "first request is full");
        }
        /// Next client message (type, full bytes).
        fn msg(&mut self) -> (u8, Vec<u8>) {
            let t = read_u8(&mut self.0).unwrap();
            let len = match t {
                0 => 20,
                2 => {
                    let mut h = [0u8; 3];
                    self.0.read_exact(&mut h).unwrap();
                    let n = u16::from_be_bytes([h[1], h[2]]) as usize;
                    let mut m = vec![t];
                    m.extend(h);
                    let mut e = vec![0u8; n * 4];
                    self.0.read_exact(&mut e).unwrap();
                    m.extend(e);
                    return (t, m);
                }
                3 => 10,
                4 => 8,
                5 => 6,
                255 => 12,
                _ => panic!("unexpected client message {t}"),
            };
            let mut m = vec![0u8; len];
            m[0] = t;
            self.0.read_exact(&mut m[1..]).unwrap();
            (t, m)
        }
        /// Next non-update-request message.
        fn input(&mut self) -> Vec<u8> {
            loop {
                let (t, m) = self.msg();
                if t != 3 {
                    return m;
                }
            }
        }
        fn send(&mut self, b: &[u8]) {
            self.0.write_all(b).unwrap();
        }
    }

    fn update(rects: &[(u16, u16, u16, u16, i32, Vec<u8>)]) -> Vec<u8> {
        let mut m = vec![0, 0];
        m.extend((rects.len() as u16).to_be_bytes());
        for (x, y, w, h, e, data) in rects {
            for v in [x, y, w, h] {
                m.extend(v.to_be_bytes());
            }
            m.extend(e.to_be_bytes());
            m.extend(data);
        }
        m
    }

    fn start() -> (VncClient, Fake, Receiver<Frame>, Receiver<String>) {
        let (a, b) = UnixStream::pair().unwrap();
        let mut fake = Fake(b);
        let (ftx, frx) = channel();
        let (ctx, crx) = channel();
        let t = std::thread::spawn(move || {
            fake.handshake(4, 2);
            fake
        });
        let c = VncClient::from_stream(
            a,
            Duration::from_secs(5),
            move |f| {
                let _ = ftx.send(f);
            },
            move |r| {
                let _ = ctx.send(r);
            },
        )
        .unwrap();
        (c, t.join().unwrap(), frx, crx)
    }

    fn frame_where(rx: &Receiver<Frame>, pred: impl Fn(&Frame) -> bool) -> Frame {
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            let f = rx.recv_timeout(end.saturating_duration_since(Instant::now())).expect("no matching frame");
            if pred(&f) {
                return f;
            }
        }
    }

    fn px(f: &Frame, x: u32, y: u32) -> [u8; 4] {
        let p = f.pixels.as_slice()[(y * f.width + x) as usize];
        [p.r, p.g, p.b, p.a]
    }

    #[test]
    fn raw_copyrect_resize_and_input() {
        let (c, mut s, frames, closed) = start();
        assert_eq!(c.size(), (4, 2));
        // Raw 2x1 at (1,0): red, green (alpha byte 0 from server → 255)
        s.send(&update(&[(1, 0, 2, 1, ENC_RAW, vec![255, 0, 0, 0, 0, 255, 0, 0])]));
        let f = frame_where(&frames, |f| px(f, 1, 0)[0] == 255);
        assert_eq!((f.width, f.height), (4, 2));
        assert_eq!(px(&f, 1, 0), [255, 0, 0, 255]);
        assert_eq!(px(&f, 2, 0), [0, 255, 0, 255]);
        assert_eq!(px(&f, 0, 0), [0, 0, 0, 255]);
        // CopyRect (1,0,2x1) → (2,1), plus the ext-key ack
        let mut cr = Vec::new();
        cr.extend(1u16.to_be_bytes());
        cr.extend(0u16.to_be_bytes());
        s.send(&update(&[(2, 1, 2, 1, ENC_COPYRECT, cr), (0, 0, 0, 0, ENC_QEMU_EXT_KEY, vec![])]));
        let f = frame_where(&frames, |f| px(f, 2, 1)[0] == 255);
        assert_eq!(px(&f, 3, 1), [0, 255, 0, 255]);
        assert_eq!(px(&f, 1, 0), [255, 0, 0, 255], "source untouched");
        assert!(c.has_scancodes());

        c.key_scancode(0x61, 0x1e, true);
        let m = s.input();
        assert_eq!(m, vec![255, 0, 0, 1, 0, 0, 0, 0x61, 0, 0, 0, 0x1e]);
        c.key(0xff0d, false);
        assert_eq!(s.input(), vec![4, 0, 0, 0, 0, 0, 0xff, 0x0d]);
        c.pointer(100, 1, 0b101); // x clamped to width-1
        assert_eq!(s.input(), vec![5, 5, 0, 3, 0, 1]);
        c.send_ctrl_alt_del();
        let seq: Vec<(u8, u8)> = (0..6).map(|_| s.input()).map(|m| (m[3], m[11])).collect();
        assert_eq!(seq, [(1, 0x1d), (1, 0x38), (1, 0xd3), (0, 0xd3), (0, 0x38), (0, 0x1d)]);

        // Desktop resize to 8x6, then a full update (non-incremental request expected)
        s.send(&update(&[(0, 0, 8, 6, ENC_DESKTOP_SIZE, vec![])]));
        loop {
            let (t, m) = s.msg();
            if t == 3 && m[1] == 0 {
                assert_eq!(&m[6..], &[0, 8, 0, 6]);
                break;
            }
        }
        let f = frame_where(&frames, |f| f.width == 8);
        assert_eq!((f.width, f.height), (8, 6));
        assert_eq!(c.size(), (8, 6));
        // ExtendedDesktopSize with one screen
        let mut ext = vec![1, 0, 0, 0];
        ext.extend([0u8; 16]);
        s.send(&update(&[(0, 0, 3, 3, ENC_EXT_DESKTOP_SIZE, ext)]));
        frame_where(&frames, |f| f.width == 3 && f.height == 3);

        // Cursor 2x2, hot (1,1), only top-left visible
        let (ctx, crx) = channel();
        c.set_on_cursor(move |k| {
            let _ = ctx.send(k);
        });
        let mut cur = vec![9u8; 16];
        cur.extend([0b1000_0000, 0]);
        s.send(&update(&[(1, 1, 2, 2, ENC_CURSOR, cur)]));
        let k = crx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!((k.width, k.hot_x, k.pixels.as_slice()[0].a, k.pixels.as_slice()[1].a), (2, 1, 255, 0));
        // A late subscriber gets the current shape immediately.
        let (ctx, crx) = channel();
        c.set_on_cursor(move |k| {
            let _ = ctx.send(k);
        });
        assert_eq!(crx.recv_timeout(Duration::from_secs(1)).unwrap().height, 2);

        c.close();
        assert_eq!(closed.recv_timeout(Duration::from_secs(5)).unwrap(), "closed");
        assert!(c.is_closed());
        // Further calls are harmless no-ops.
        c.pointer(1, 1, 0);
        c.key(1, true);
    }

    #[test]
    fn malformed_rect_closes_without_panic() {
        let (c, mut s, _frames, closed) = start();
        // 10x10 raw rect on a 4x2 screen
        s.send(&update(&[(0, 0, 10, 10, ENC_RAW, vec![])]));
        let r = closed.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(r.contains("вне экрана"), "{r}");
        assert!(c.is_closed());
    }

    #[test]
    fn bad_copyrect_source_unknown_message_and_eof() {
        let (_c, mut s, _f, closed) = start();
        let mut cr = Vec::new();
        cr.extend(60000u16.to_be_bytes());
        cr.extend(0u16.to_be_bytes());
        s.send(&update(&[(0, 0, 1, 1, ENC_COPYRECT, cr)]));
        assert!(closed.recv_timeout(Duration::from_secs(5)).unwrap().contains("вне экрана"));

        let (_c, mut s, _f, closed) = start();
        s.send(&[0x77]);
        assert!(closed.recv_timeout(Duration::from_secs(5)).unwrap().contains("неизвестное"));

        let (_c, mut s, _f, closed) = start();
        s.send(&update(&[(0, 0, 0, 0, 12345, vec![])]));
        assert!(closed.recv_timeout(Duration::from_secs(5)).unwrap().contains("кодировка"));

        let (_c, mut s, _f, closed) = start();
        s.send(&update(&[(0, 0, 60000, 60000, ENC_DESKTOP_SIZE, vec![])]));
        assert!(closed.recv_timeout(Duration::from_secs(5)).unwrap().contains("большой"));

        let (_c, s, _f, closed) = start();
        drop(s);
        assert!(closed.recv_timeout(Duration::from_secs(5)).unwrap().contains("закрыл"));
    }

    #[test]
    fn bad_handshakes_fail_connect() {
        let hs = |server: Vec<u8>| {
            let (a, mut b) = UnixStream::pair().unwrap();
            let t = std::thread::spawn(move || {
                let _ = b.write_all(&server);
                let mut sink = [0u8; 64];
                let _ = b.read(&mut sink);
                std::thread::sleep(Duration::from_millis(300));
            });
            let r = VncClient::from_stream(a, Duration::from_millis(200), |_| {}, |_| {});
            t.join().unwrap();
            r.err().map(|e| e.to_string()).unwrap_or_default()
        };
        assert!(hs(b"HTTP/1.1 400".to_vec()).contains("VNC"));
        assert!(hs(b"RFB 003.008\n\x01\x02".to_vec()).contains("пароль"));
        let mut refuse = b"RFB 003.008\n\x00".to_vec();
        refuse.extend(4u32.to_be_bytes());
        refuse.extend(b"busy");
        assert!(hs(refuse).contains("busy"));
        // Silent server → timeout instead of hang.
        assert!(!hs(vec![]).is_empty());
    }

    #[test]
    fn connect_waits_for_socket_and_drop_does_not_hang() {
        let dir = std::env::temp_dir().join(format!("vmf-vnc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v.sock");
        let p2 = path.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            let l = std::os::unix::net::UnixListener::bind(&p2).unwrap();
            let mut f = Fake(l.accept().unwrap().0);
            f.handshake(4, 2);
            // Never send anything else; keep the socket open.
            std::thread::sleep(Duration::from_secs(2));
        });
        let (ctx, crx) = channel();
        let c = VncClient::connect(&path, Duration::from_secs(5), |_| {}, move |r| {
            let _ = ctx.send(r);
        })
        .unwrap();
        let t0 = Instant::now();
        drop(c);
        assert!(t0.elapsed() < Duration::from_millis(100));
        assert_eq!(crx.recv_timeout(Duration::from_secs(2)).unwrap(), "closed");
        t.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keysyms_and_scancodes() {
        assert_eq!(keysym_from_slint("a"), Some(0x61));
        assert_eq!(keysym_from_slint("é"), Some(0xe9));
        assert_eq!(keysym_from_slint("й"), Some(0x0100_0439));
        assert_eq!(keysym_from_slint("\n"), Some(0xff0d));
        assert_eq!(keysym_from_slint("\u{1b}"), Some(0xff1b));
        assert_eq!(keysym_from_slint("\u{F704}"), Some(0xffbe)); // F1
        assert_eq!(keysym_from_slint("\u{F70F}"), Some(0xffc9)); // F12
        assert_eq!(keysym_from_slint("\u{0011}"), Some(0xffe3));
        assert_eq!(keysym_from_slint("\u{F72D}"), Some(0xff56));
        assert_eq!(keysym_from_slint("\u{F799}"), None);
        assert_eq!(keysym_from_slint("ab"), None);
        assert_eq!(keysym_from_slint(""), None);

        assert_eq!(qnum_from_keysym(0x61), Some(0x1e)); // a
        assert_eq!(qnum_from_keysym(0x41), Some(0x1e)); // A
        assert_eq!(qnum_from_keysym(0x21), Some(0x02)); // !
        assert_eq!(qnum_from_keysym(0x2f), Some(0x35)); // /
        assert_eq!(qnum_from_keysym(0x5c), Some(0x2b)); // backslash
        assert_eq!(qnum_from_keysym(0x7e), Some(0x29)); // ~
        assert_eq!(qnum_from_keysym(0x20), Some(0x39));
        assert_eq!(qnum_from_keysym(0x0100_0439), Some(0x10)); // й → q
        assert_eq!(qnum_from_keysym(0x0100_042f), Some(0x2c)); // Я → z
        assert_eq!(qnum_from_keysym(0x0100_0451), Some(0x29)); // ё → `
        assert_eq!(qnum_from_keysym(0x0100_044e), Some(0x34)); // ю → .
        assert_eq!(qnum_from_keysym(0xffc8), Some(0x57)); // F11
        assert_eq!(qnum_from_keysym(0xffc5), Some(0x42)); // F8
        assert_eq!(qnum_from_keysym(0xff52), Some(0xc8)); // Up
        assert_eq!(qnum_from_keysym(0xe9), None);
    }

    /// Boots real QEMU (SeaBIOS, no disk) with a VNC unix socket and reads a frame.
    /// `cargo test real_qemu_frame -- --ignored`. The socket goes to $XDG_RUNTIME_DIR (unix
    /// socket paths are limited to 107 bytes), else the temp dir; removed afterwards.
    #[test]
    #[ignore]
    fn real_qemu_frame() {
        let base = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!("vmf-q{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("v.sock");
        let accel = if std::path::Path::new("/dev/kvm").exists() { "kvm" } else { "tcg" };
        let mut child = std::process::Command::new("qemu-system-x86_64")
            .args(["-machine", &format!("q35,accel={accel}"), "-nodefaults", "-no-user-config", "-m", "64"])
            .args(["-device", "VGA", "-display", "none", "-vnc", &format!("unix:{}", sock.display())])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("qemu-system-x86_64");
        let (ftx, frx) = channel();
        let (ctx, crx) = channel();
        let res = (|| {
            let c = VncClient::connect(&sock, Duration::from_secs(10), move |f| {
                let _ = ftx.send(f);
            }, move |r| {
                let _ = ctx.send(r);
            })
            .map_err(|e| e.to_string())?;
            let f = frx.recv_timeout(Duration::from_secs(10)).map_err(|e| e.to_string())?;
            if f.width == 0 || f.height == 0 || f.pixels.width() != f.width {
                return Err(format!("bad frame {}x{}", f.width, f.height));
            }
            // SeaBIOS prints text → some non-black pixel eventually.
            let end = Instant::now() + Duration::from_secs(10);
            let mut lit = false;
            while !lit && Instant::now() < end {
                if let Ok(f) = frx.recv_timeout(Duration::from_millis(500)) {
                    lit = f.pixels.as_slice().iter().any(|p| p.r | p.g | p.b != 0);
                }
            }
            c.pointer(10, 10, 0);
            c.key_scancode(0x61, 0x1e, true);
            c.key_scancode(0x61, 0x1e, false);
            let ext = c.has_scancodes();
            eprintln!("qemu frame {}x{}, text visible: {lit}, ext keys: {ext}", f.width, f.height);
            c.close();
            let r = crx.recv_timeout(Duration::from_secs(2)).map_err(|e| e.to_string())?;
            (lit && ext && r == "closed").then_some(()).ok_or(format!("lit={lit} ext={ext} closed={r}"))
        })();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        res.unwrap();
    }
}
