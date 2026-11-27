//! Test-only network helpers (no dependencies; dev-dependency only).
//!
//! Tests that start a server (nats-server, swtpm) pick a port, release it, then start the server on
//! it. Tests in one binary run in parallel, and the kernel can hand the same released port to two of
//! them. One server then fails to bind, the other test's server answers both "is it up?" checks,
//! and when that test finishes the first one sees "connection refused".
//!
//! [`free_port`] never gives the same port twice in a process. [`wait_nats`] says a NATS server is
//! up only when the server that answers carries the name the test gave it, and fails at once, with
//! the reason, if the server process has exited.

use std::collections::HashSet;
use std::io::{BufRead, BufReader};
use std::net::{TcpListener, TcpStream};
use std::process::Child;
use std::sync::Mutex;
use std::time::{Duration, Instant};

static GIVEN: Mutex<Option<HashSet<u16>>> = Mutex::new(None);

/// Draws a port the kernel says is free and this process hasn't given out. Gives up with a clear
/// message instead of looping forever if the free range is used up.
fn fresh(given: &mut HashSet<u16>) -> u16 {
    for _ in 0..10_000 {
        let p = TcpListener::bind("127.0.0.1:0")
            .expect("bind a local port")
            .local_addr()
            .unwrap()
            .port();
        if given.insert(p) {
            return p;
        }
    }
    panic!(
        "no fresh local port after 10,000 tries ({} already given)",
        given.len()
    );
}

/// A local port that is free now and has not been given to any other caller in this process.
pub fn free_port() -> u16 {
    let mut g = GIVEN.lock().unwrap_or_else(|e| e.into_inner());
    fresh(g.get_or_insert_with(HashSet::new))
}

/// Two consecutive free ports (`p`, `p + 1`), neither given out before in this process.
/// swtpm uses `p` for commands and `p + 1` for control.
pub fn free_port_pair() -> (u16, u16) {
    let mut g = GIVEN.lock().unwrap_or_else(|e| e.into_inner());
    let given = g.get_or_insert_with(HashSet::new);
    for _ in 0..10_000 {
        let p = fresh(given);
        if p < u16::MAX
            && !given.contains(&(p + 1))
            && TcpListener::bind(("127.0.0.1", p + 1)).is_ok()
        {
            given.insert(p + 1);
            return (p, p + 1);
        }
    }
    panic!("no free pair of local ports after 10,000 tries");
}

/// A server name no other test in this process uses, for `server_name:` in a NATS config.
pub fn unique_name(prefix: &str) -> String {
    format!("{prefix}-{}-{}", std::process::id(), free_port())
}

/// Why a NATS server is not up.
#[derive(Debug, PartialEq, Eq)]
pub enum NotUp {
    /// The server process ended (for example, its port was taken).
    Exited(String),
    /// A different server answered on the port.
    OtherServer(String),
    /// Nothing answered in time.
    Timeout,
}

/// Waits until the NATS server `child` answers on `port` with `server_name: name` in its INFO line.
/// NATS sends INFO in plain text before any TLS, so this works for TLS listeners too.
pub fn wait_nats(child: &mut Child, port: u16, name: &str, limit: Duration) -> Result<(), NotUp> {
    let t = Instant::now();
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(NotUp::Exited(status.to_string()));
        }
        if let Some(info) = read_info(port) {
            return if info_name(&info).as_deref() == Some(name) {
                Ok(())
            } else {
                Err(NotUp::OtherServer(
                    info_name(&info).unwrap_or_else(|| "unnamed".into()),
                ))
            };
        }
        if t.elapsed() > limit {
            return Err(NotUp::Timeout);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The first line a server sends on `port`, if it starts with "INFO ".
fn read_info(port: u16) -> Option<String> {
    let s = TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_millis(500))
        .ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).ok()?;
    line.starts_with("INFO ").then_some(line)
}

/// The `server_name` value in an INFO line.
fn info_name(info: &str) -> Option<String> {
    let rest = &info[info.find("\"server_name\":\"")? + 15..];
    Some(rest[..rest.find('"')?].to_string())
}
