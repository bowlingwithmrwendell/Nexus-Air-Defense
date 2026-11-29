//! LF-1 (#297; FR-1.1): ASTERIX over UDP from the sensors on the site network.
//!
//! ```text
//!  sensor ──UDP──► listener thread ── datagram arrives (clock starts)
//!                     │ lock ─► Feeds::check (bound source? its own sensor?) ─► ingest_block ─► tracker
//!                     └─ clock stops when the tracks are updated: arrival to track ≤ 50 ms (FR-1.2)
//! ```
//!
//! Refused datagrams are counted and logged, never guessed. The listener never touches access
//! control, so islanding cannot stop it (Design Principle 3).

use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::link::{self, Shared};

/// Arrival-to-track times kept for the figures (the newest ones).
const KEEP: usize = 200_000;

pub struct Listener {
    pub port: u16,
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

/// Starts listening on `bind` (in the harness, an address on the test host). Returns the port.
pub fn start(shared: Arc<Mutex<Shared>>, bind: &str) -> Result<Listener, String> {
    let sock = UdpSocket::bind(bind).map_err(|e| format!("feed socket on {bind}: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(50)))
        .map_err(|e| e.to_string())?;
    let port = sock.local_addr().map_err(|e| e.to_string())?.port();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let handle = std::thread::spawn(move || {
        let mut buf = vec![0u8; 65_536 + 1];
        while !flag.load(Ordering::Relaxed) {
            let (n, src) = match sock.recv_from(&mut buf) {
                Ok(x) => x,
                Err(_) => continue, // timeout: look at the stop flag again
            };
            let arrived = Instant::now();
            let mut s = shared.lock().unwrap();
            let t = link::now_ms(&s);
            link::ingest_datagram(&mut s, src, &buf[..n], t);
            let us = arrived.elapsed().as_micros() as u64;
            if s.feed_us.len() == KEEP {
                s.feed_us.drain(..KEEP / 2);
            }
            s.feed_us.push(us);
        }
    });
    Ok(Listener { port, stop, handle })
}

pub fn stop(l: Listener) {
    l.stop.store(true, Ordering::Relaxed);
    let _ = l.handle.join();
}

/// Arrival-to-track figures in microseconds: (count, p50, p99, max).
pub fn figures(us: &[u64]) -> (usize, u64, u64, u64) {
    if us.is_empty() {
        return (0, 0, 0, 0);
    }
    let mut v = us.to_vec();
    v.sort_unstable();
    let at = |q: f64| v[((v.len() - 1) as f64 * q).round() as usize];
    (v.len(), at(0.5), at(0.99), *v.last().expect("not empty"))
}
