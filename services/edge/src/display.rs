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
//! C-2 (#214): the frames now carry the air picture. The link monitor's thread, which already
//! runs the tracker, hands over a finished picture (tracks and link state, already JSON) at most
//! every 50 ms; the display thread stamps it into the next frame. The console reads the latest
//! frame through [`Feed::latest`], again without touching access control.
//!
//! ```text
//!  monitor thread (tracker, link) ── Picture every ≤ 50 ms ──► Feed ◄── display thread (20 Hz frames)
//!                                                               │
//!  console server  ── GET /tracks ── Feed::latest() ────────────┘   (no session lock anywhere)
//! ```

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Frame period: 20 Hz, twice the FR-4.1 floor of 10 Hz.
pub const PERIOD: Duration = Duration::from_millis(50);
/// Frames kept for the harness to measure (about 14 hours at 20 Hz).
const KEEP: usize = 1_000_000;

/// One air picture from the tracker: the link state and the tracks, as a JSON array.
#[derive(Debug, Clone, PartialEq)]
pub struct Picture {
    /// Service-clock time the picture was taken.
    pub at_ms: u64,
    /// HEALTHY, DEGRADED or ISOLATED.
    pub link: &'static str,
    /// The tracks as a JSON array (built by the tracker's thread).
    pub tracks_json: String,
    /// R-3: the aerodrome data status as JSON (`null` when the edge has no import key yet).
    pub aero_json: String,
    /// R-6: the airfields on the map layer, as a JSON array.
    pub airfields_json: String,
    /// OP-1: OPERATIONAL or TRAINING. A training console marks everything TRAINING.
    pub mode: &'static str,
    /// LF-2: each sensor feed's health, as a JSON array (empty until feed health runs).
    pub feeds_json: String,
}

#[derive(Debug, Default)]
pub struct Feed {
    /// Service-clock time of each frame, oldest first.
    frames: Vec<u64>,
    pub stop: bool,
    /// The newest picture handed over by the tracker's thread.
    pub picture: Option<Picture>,
    /// The newest frame as the console receives it (JSON), shared without copying.
    latest: Option<Arc<str>>,
    /// C-3: the alert service. The display thread reads its panel and checks its beat itself,
    /// so a failed alert service is reported on this separate path (TC-G-14).
    pub alerts: Option<Arc<crate::alerts::Service>>,
}

impl Feed {
    /// Frames sent with `from_ms <= t < to_ms`.
    pub fn frames_between(&self, from_ms: u64, to_ms: u64) -> usize {
        let lo = self.frames.partition_point(|&t| t < from_ms);
        let hi = self.frames.partition_point(|&t| t < to_ms);
        hi - lo
    }

    /// The newest frame for the console (C-2), or None before the first frame.
    pub fn latest(&self) -> Option<Arc<str>> {
        self.latest.clone()
    }
}

/// C-3: the alert part of a frame: whether alerting works, and the alert panel (JSON).
#[derive(Debug, Clone, PartialEq)]
pub struct AlertPart {
    /// OK, or FAILED when the alert service has stopped beating.
    pub alerting: &'static str,
    pub panel_json: String,
}

/// The console's frame: when it was sent, how old its picture is, the link state and the tracks.
/// With no picture yet, the link is UNKNOWN and there are no tracks. C-3: then the alerts.
pub fn frame_json(frame_ms: u64, picture: Option<&Picture>, alerts: Option<&AlertPart>) -> String {
    let base = frame_base(frame_ms, picture);
    match alerts {
        Some(a) => format!(
            "{},\"alerting\":\"{}\",\"alerts\":{}}}",
            &base[..base.len() - 1],
            a.alerting,
            a.panel_json
        ),
        None => base,
    }
}

fn frame_base(frame_ms: u64, picture: Option<&Picture>) -> String {
    match picture {
        Some(p) => format!(
            "{{\"frame_ms\":{frame_ms},\"picture_ms\":{},\"link\":\"{}\",\"tracks\":{},\"aero\":{},\"airfields\":{},\"mode\":\"{}\",\"feeds\":{}}}",
            p.at_ms, p.link, p.tracks_json, p.aero_json, p.airfields_json, p.mode, p.feeds_json
        ),
        None => format!(
            "{{\"frame_ms\":{frame_ms},\"picture_ms\":null,\"link\":\"UNKNOWN\",\"tracks\":[],\"aero\":null,\"airfields\":[]}}"
        ),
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
            let part = f.alerts.as_ref().map(|a| AlertPart {
                alerting: a.status(t),
                panel_json: a.board.lock().unwrap().to_json().to_string(),
            });
            let json = frame_json(t, f.picture.as_ref(), part.as_ref());
            f.latest = Some(Arc::from(json));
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
            ..Feed::default()
        };
        assert_eq!(f.frames_between(50, 150), 2);
        assert_eq!(f.frames_between(0, 1000), 5);
        assert_eq!(f.frames_between(300, 400), 0);
    }

    #[test]
    fn frames_carry_the_newest_picture() {
        assert_eq!(
            frame_json(7, None, None),
            r#"{"frame_ms":7,"picture_ms":null,"link":"UNKNOWN","tracks":[],"aero":null,"airfields":[]}"#
        );
        let p = Picture {
            at_ms: 5,
            link: "ISOLATED",
            tracks_json: r#"[{"id":"T1"}]"#.into(),
            aero_json: r#"{"caution":"Aeronautical data out of date"}"#.into(),
            airfields_json: r#"[{"id":"KDFW"}]"#.into(),
            feeds_json: "[]".into(),
            mode: "TRAINING",
        };
        let v: serde_json::Value = serde_json::from_str(&frame_json(9, Some(&p), None)).unwrap();
        assert_eq!(v["link"], "ISOLATED");
        assert_eq!(v["picture_ms"], 5);
        assert_eq!(v["tracks"][0]["id"], "T1");
        assert_eq!(v["aero"]["caution"], "Aeronautical data out of date");
        assert_eq!(v["airfields"][0]["id"], "KDFW");
        assert_eq!(v["mode"], "TRAINING", "OP-1: the console is told the mode");
        // C-3: the alert part goes on the end, and the frame is still one JSON object.
        let part = AlertPart {
            alerting: "FAILED",
            panel_json: r#"{"total":1,"unacknowledged":1,"lines":[]}"#.into(),
        };
        let v: serde_json::Value =
            serde_json::from_str(&frame_json(9, Some(&p), Some(&part))).unwrap();
        assert_eq!(v["alerting"], "FAILED");
        assert_eq!(v["alerts"]["total"], 1);
        assert_eq!(v["tracks"][0]["id"], "T1");
        let v: serde_json::Value = serde_json::from_str(&frame_json(9, None, Some(&part))).unwrap();
        assert_eq!(v["link"], "UNKNOWN");
        assert_eq!(v["alerting"], "FAILED");

        let feed = Arc::new(Mutex::new(Feed::default()));
        let h = spawn(feed.clone(), Instant::now());
        feed.lock().unwrap().picture = Some(p);
        std::thread::sleep(Duration::from_millis(120));
        let latest = feed.lock().unwrap().latest().unwrap();
        feed.lock().unwrap().stop = true;
        h.join().unwrap();
        assert!(latest.contains(r#""link":"ISOLATED""#), "{latest}");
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
