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

/// C-4 (#375): one track as the console's picture needs it. The monitor thread copies these out
/// while it holds the edge's shared lock and writes the JSON only after releasing it, so the
/// display never lengthens the time ingest waits for that lock (TC-S-01).
#[derive(Debug, Clone, PartialEq)]
pub struct TrackRow {
    pub id: u32,
    /// East and north of the site (NM), and velocity (knots).
    pub e: f64,
    pub n: f64,
    pub ve_kt: f64,
    pub vn_kt: f64,
    pub age_ms: u64,
    pub alt_ft: Option<f64>,
    pub squawk: Option<String>,
    pub callsign: Option<String>,
    pub stale: bool,
    /// R-6: the nearest airfield within 10 NM.
    pub near: Option<String>,
    /// C-4: the track message's classification.
    pub class: &'static str,
    /// C-4: every sensor that has updated the track, as (SAC, SIC).
    pub sources: Vec<(u8, u8)>,
    /// FD-3 (#470): the track's IFF, for the console label as evidence. The same values as the
    /// track message's `iff` block (null when not received or not valid); never a classification.
    pub iff: nexus_ingest::IffCodes,
}

/// C-4: the tracks as the console's JSON array, written straight into one buffer (no JSON tree,
/// no per-field key strings). Numbers and text go through serde_json, so escaping and
/// non-finite numbers (`null`) are exactly as before.
pub fn tracks_json(edge_node_id: &str, rows: &[TrackRow]) -> String {
    use std::io::Write;
    // `,"key":value`, the value written by serde_json. Writing into a Vec cannot fail, and
    // these values always serialise.
    macro_rules! put {
        ($b:expr, $key:literal, $v:expr) => {{
            $b.extend_from_slice(concat!(",\"", $key, "\":").as_bytes());
            let _ = serde_json::to_writer(&mut $b, $v);
        }};
    }
    let mut b: Vec<u8> = Vec::with_capacity(rows.len() * 260 + 2);
    b.push(b'[');
    for (i, r) in rows.iter().enumerate() {
        if i > 0 {
            b.push(b',');
        }
        let _ = write!(b, "{{\"id\":");
        let _ = serde_json::to_writer(&mut b, &format!("{edge_node_id}-T{:05}", r.id));
        put!(b, "e", &r.e);
        put!(b, "n", &r.n);
        put!(b, "ve_kt", &r.ve_kt);
        put!(b, "vn_kt", &r.vn_kt);
        put!(b, "age_ms", &r.age_ms);
        put!(b, "alt_ft", &r.alt_ft);
        put!(b, "squawk", &r.squawk);
        put!(b, "callsign", &r.callsign);
        put!(b, "stale", &r.stale);
        put!(b, "near", &r.near);
        put!(b, "class", r.class);
        // FD-3: `"iff":{"mode1":…,"mode2":…,"mode4":…,"mode5":…}`, each null when not known.
        b.extend_from_slice(b",\"iff\":{\"mode1\":");
        let _ = serde_json::to_writer(&mut b, &r.iff.mode1);
        put!(b, "mode2", &r.iff.mode2);
        put!(b, "mode4", &r.iff.mode4_result);
        put!(b, "mode5", &r.iff.mode5_summary);
        b.push(b'}');
        b.extend_from_slice(b",\"sources\":[");
        for (k, (sac, sic)) in r.sources.iter().enumerate() {
            let _ = write!(b, "{}\"{sac}/{sic}\"", if k > 0 { "," } else { "" });
        }
        b.extend_from_slice(b"]}");
    }
    b.push(b']');
    // Only serde_json output and ASCII were written.
    String::from_utf8(b).unwrap_or_else(|_| "[]".into())
}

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

    /// C-4: the direct writer gives exactly what the old `json!` tree gave, plus the two new
    /// fields, for awkward values too (escaping, non-finite numbers, nulls, several sources).
    #[test]
    fn tracks_json_matches_the_json_tree() {
        assert_eq!(tracks_json("EDGE-US-SW-04", &[]), "[]");
        let row = |id: u32| TrackRow {
            id,
            e: 1.25,
            n: -0.000_000_1,
            ve_kt: 3600.0,
            vn_kt: f64::NAN,
            age_ms: 7,
            alt_ft: None,
            squawk: Some("1200".into()),
            callsign: Some("Q\"\\\u{1}é\n".into()),
            stale: true,
            near: None,
            class: "UNKNOWN",
            sources: vec![(0, 1), (12, 255)],
            iff: nexus_ingest::IffCodes {
                mode1: Some("73".into()),
                mode2: None,
                mode_c_fl: Some(350),
                mode4_result: Some("NO_REPLY"),
                mode5_summary: Some("AUTHENTICATED"),
            },
        };
        let mut b = row(3);
        b.alt_ft = Some(f64::INFINITY);
        b.squawk = None;
        b.callsign = None;
        b.near = Some("KDFW".into());
        b.stale = false;
        b.sources = vec![];
        b.iff = Default::default();
        let rows = [row(42), b, row(99_999)];
        let want: Vec<serde_json::Value> = rows
            .iter()
            .map(|t| {
                serde_json::json!({
                    "near": t.near, "id": format!("EDGE-US-SW-04-T{:05}", t.id),
                    "e": t.e, "n": t.n, "ve_kt": t.ve_kt, "vn_kt": t.vn_kt, "age_ms": t.age_ms,
                    "alt_ft": t.alt_ft, "squawk": t.squawk, "callsign": t.callsign,
                    "stale": t.stale, "class": t.class,
                    "iff": {"mode1": t.iff.mode1, "mode2": t.iff.mode2,
                            "mode4": t.iff.mode4_result, "mode5": t.iff.mode5_summary},
                    "sources": t.sources.iter().map(|(a, c)| format!("{a}/{c}")).collect::<Vec<_>>(),
                })
            })
            .collect();
        let got: serde_json::Value =
            serde_json::from_str(&tracks_json("EDGE-US-SW-04", &rows)).unwrap();
        assert_eq!(got, serde_json::Value::Array(want));
        assert_eq!(got[0]["id"], "EDGE-US-SW-04-T00042");
        assert_eq!(
            got[0]["vn_kt"],
            serde_json::Value::Null,
            "NaN is null, never invalid JSON"
        );
        assert_eq!(got[1]["sources"], serde_json::json!([]));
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
