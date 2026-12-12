//! Minimal synchronous QMP client (one per VM, used from a worker thread).
//!
//! Robust against timeouts: partially read lines are kept across calls, and every command
//! carries an `id`, so a late reply to a timed-out command is never mistaken for the reply
//! to the next one. Async events are queued (bounded) for `take_events()`.

use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

#[cfg(unix)]
type Stream = std::os::unix::net::UnixStream;

const MAX_EVENTS: usize = 256;
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Qmp {
    s: Stream,
    /// Bytes received but not yet consumed (may hold a partial line).
    buf: Vec<u8>,
    next_id: u64,
    events: VecDeque<Value>,
}

impl Qmp {
    /// Connect, waiting up to `timeout` for QEMU to create the socket.
    pub fn connect(path: &Path, timeout: Duration) -> std::io::Result<Self> {
        Self::connect_while(path, timeout, || true)
    }

    /// Like `connect`, but gives up early once `alive()` returns false (QEMU exited).
    pub fn connect_while(path: &Path, timeout: Duration, mut alive: impl FnMut() -> bool) -> std::io::Result<Self> {
        let start = Instant::now();
        let s = loop {
            match Stream::connect(path) {
                Ok(s) => break s,
                Err(e) if start.elapsed() > timeout => return Err(e),
                Err(_) if !alive() => return Err(std::io::Error::other("QEMU exited before QMP became available")),
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        };
        s.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut q = Self { s, buf: Vec::new(), next_id: 1, events: VecDeque::new() };
        let deadline = Instant::now() + DEFAULT_TIMEOUT;
        let greeting = q.read_msg(deadline)?;
        if greeting.get("QMP").is_none() {
            return Err(std::io::Error::other("not a QMP greeting"));
        }
        q.execute("qmp_capabilities", Value::Null)?;
        Ok(q)
    }

    /// Read one JSON message, keeping partial data in `buf` if the deadline passes.
    fn read_msg(&mut self, deadline: Instant) -> std::io::Result<Value> {
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                if line.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }
                return serde_json::from_slice(&line).map_err(std::io::Error::other);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ErrorKind::TimedOut.into());
            }
            self.s.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
            let mut chunk = [0u8; 4096];
            match self.s.read(&mut chunk) {
                Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return Err(ErrorKind::TimedOut.into())
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Execute a command with the default timeout.
    pub fn execute(&mut self, cmd: &str, args: Value) -> std::io::Result<Value> {
        self.execute_timeout(cmd, args, DEFAULT_TIMEOUT)
    }

    /// Execute a command; async events arriving meanwhile are queued, stale replies dropped.
    pub fn execute_timeout(&mut self, cmd: &str, args: Value, timeout: Duration) -> std::io::Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let mut msg = json!({ "execute": cmd, "id": id });
        if !args.is_null() {
            msg["arguments"] = args;
        }
        let mut buf = serde_json::to_vec(&msg)?;
        buf.push(b'\n');
        self.s.write_all(&buf)?;
        let deadline = Instant::now() + timeout;
        loop {
            let v = self.read_msg(deadline)?;
            if v.get("event").is_some() {
                if self.events.len() >= MAX_EVENTS {
                    self.events.pop_front();
                }
                self.events.push_back(v);
                continue;
            }
            if v.get("id").and_then(|x| x.as_u64()) != Some(id) {
                continue; // late reply to an earlier, timed-out command
            }
            if let Some(r) = v.get("return") {
                return Ok(r.clone());
            }
            if let Some(e) = v.get("error") {
                let d = e.get("desc").and_then(|d| d.as_str()).unwrap_or("QMP error");
                return Err(std::io::Error::other(d.to_string()));
            }
        }
    }

    /// Async events (SHUTDOWN, STOP, RESUME, ...) received so far.
    pub fn take_events(&mut self) -> Vec<Value> {
        self.events.drain(..).collect()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;

    #[test]
    fn partial_lines_events_and_stale_replies() {
        let dir = std::env::temp_dir().join(format!("vmforge-qmp-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("q.sock");
        let _ = std::fs::remove_file(&sock);
        let l = UnixListener::bind(&sock).unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            s.write_all(b"{\"QMP\": {\"version\": {}, \"capabilities\": []}}\n").unwrap();
            let mut line = String::new();
            r.read_line(&mut line).unwrap(); // qmp_capabilities id=1
            s.write_all(b"{\"return\": {}, \"id\": 1}\n").unwrap();
            line.clear();
            r.read_line(&mut line).unwrap(); // slow id=2: reply only half a line, then stall
            assert!(line.contains("\"id\":2"));
            s.write_all(b"{\"return\": {\"status\": \"ru").unwrap();
            line.clear();
            r.read_line(&mut line).unwrap(); // id=3
            s.write_all(b"nning\"}, \"id\": 2}\n{\"event\": \"STOP\"}\n{\"return\": {\"status\": \"paused\"}, \"id\": 3}\n")
                .unwrap();
            std::thread::sleep(Duration::from_millis(100));
        });
        let mut q = Qmp::connect(&sock, Duration::from_secs(2)).unwrap();
        let e = q.execute_timeout("query-status", Value::Null, Duration::from_millis(200)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TimedOut);
        let v = q.execute("query-status", Value::Null).unwrap();
        assert_eq!(v["status"], "paused");
        assert_eq!(q.take_events().len(), 1);
        srv.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
