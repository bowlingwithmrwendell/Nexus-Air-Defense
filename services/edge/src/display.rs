//! A-4 (#26; Design Principle 3, FR-4.1): the track display never waits on access control.
//!
//! ```text
//!  display thread ── every 50 ms (20 Hz) ──► frame: the current air picture for the console
//!       │
//!       └─ owns its own lock. It never touches sessions, grants, the link monitor or the
//!          security log, so islanding, read-only changes, co-signs and revocations cannot
//!          slow it down. Seeing never stops.
//! ```
//!
//! Tracking (Feature 2) is not built yet, so each frame carries an empty track list; what
//! this proves is that the frame path itself is independent of access control. When tracks
//! arrive they ride the same frames.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Frame period: 20 Hz, twice the FR-4.1 floor of 10 Hz.
pub const PERIOD: Duration = Duration::from_millis(50);
/// Frames kept for the harness to measure (about 14 hours at 20 Hz).
const KEEP: usize = 1_000_000;

#[derive(Debug, Default)]
pub struct Feed {
    /// Service-clock time of each frame, oldest first.
    frames: Vec<u64>,
    pub stop: bool,
}

impl Feed {
    /// Frames sent with `from_ms <= t < to_ms`.
    pub fn frames_between(&self, from_ms: u64, to_ms: u64) -> usize {
        let lo = self.frames.partition_point(|&t| t < from_ms);
        let hi = self.frames.partition_point(|&t| t < to_ms);
        hi - lo
    }
}

/// Starts the display thread on the service clock `started`.
pub fn spawn(feed: Arc<Mutex<Feed>>, started: Instant) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut next = Instant::now();
        loop {
            next += PERIOD;
            let now = Instant::now();
            if next > now {
                std::thread::sleep(next - now);
            } else {
                // Fell behind (machine under load): resume the schedule from now.
                next = now;
            }
            let mut f = feed.lock().unwrap();
            // Stamp the frame once the lock is held, as the link monitor does (bug #216).
            let t = started.elapsed().as_millis() as u64;
            if f.stop {
                return;
            }
            if f.frames.len() == KEEP {
                f.frames.drain(..KEEP / 2);
            }
            f.frames.push(t);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_frames_in_a_window() {
        let f = Feed {
            frames: vec![0, 50, 100, 150, 200],
            stop: false,
        };
        assert_eq!(f.frames_between(50, 150), 2);
        assert_eq!(f.frames_between(0, 1000), 5);
        assert_eq!(f.frames_between(300, 400), 0);
    }

    #[test]
    fn runs_at_20_hz() {
        let feed = Arc::new(Mutex::new(Feed::default()));
        let started = Instant::now();
        let h = spawn(feed.clone(), started);
        std::thread::sleep(Duration::from_millis(1050));
        feed.lock().unwrap().stop = true;
        h.join().unwrap();
        let n = feed.lock().unwrap().frames_between(0, 1000);
        assert!((18..=21).contains(&n), "{n} frames in 1 s");
    }
}
