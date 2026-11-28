//! N-9 (#211): a sensor feed at full rate, for the capacity tests (TC-S-01, TC-S-04, TC-S-05).
//!
//! ```text
//!  feed thread (stands in for the sensor network; simulator traffic only, G-2 R-3)
//!    every 1/hz s: one radar scan + one ADS-B update of `count` aircraft, encoded first
//!      │  each block "arrives" ─► lock ─► link::ingest_block ─► unlock   (time measured)
//!      ▼
//!  the real edge: ingest, tracker, overload rule, display, buffer, standby — all running
//! ```
//!
//! What is measured is the edge's own work: from the moment a block is handed to the edge to
//! the moment its tracks are updated, including any wait for the edge's lock (the display
//! picture and the islanding buffer share it). Encoding the traffic is the sensors' work and is
//! done before the clock starts. A scan that starts late because the edge fell behind is
//! counted, never skipped: every scan is delivered.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::link::{self, Shared};

/// The most aircraft a feed may carry (the scenario's address block holds 65,536).
pub const MAX_COUNT: usize = 20_000;

pub struct Feed {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<Stats>,
    count: usize,
    hz: f64,
    t0_s: f64,
    started: Instant,
    /// Each aircraft's track hits when the feed started (address → hits).
    hits_before: BTreeMap<u32, u64>,
}

#[derive(Default)]
struct Stats {
    /// Scans the schedule has reached; every one must be delivered (`scans`).
    slots: u64,
    scans: u64,
    late_scans: u64,
    worst_lag_ms: f64,
    blocks: u64,
    measurements: u64,
    refused_blocks: u64,
    block_us: Vec<u64>,
    scan_us: Vec<u64>,
    encode_us: Vec<u64>,
}

fn addresses(count: usize) -> impl Iterator<Item = u32> {
    (0..count).map(|i| 0xF0_0000 | (i as u32 & 0xffff))
}

pub fn start(shared: Arc<Mutex<Shared>>, req: &Value) -> Result<Feed, String> {
    let count = req.get("count").and_then(Value::as_u64).unwrap_or(5_000) as usize;
    if count == 0 || count > MAX_COUNT {
        return Err(format!("count must be 1..{MAX_COUNT}"));
    }
    let seed = req.get("seed").and_then(Value::as_u64).unwrap_or(21);
    let hz = req.get("hz").and_then(Value::as_f64).unwrap_or(10.0);
    if !(0.5..=50.0).contains(&hz) {
        return Err("hz must be 0.5..50".into());
    }
    // Scenario time continues from where an earlier feed left off, so tracks carry on.
    let t0_s = req.get("t0_s").and_then(Value::as_f64).unwrap_or(0.0);
    let hits_before = {
        let s = shared.lock().unwrap();
        hits_by_address(&s, count)
    };
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let handle = std::thread::Builder::new()
        .name("n9-feed".into())
        .spawn(move || run(shared, flag, count, seed, hz, t0_s))
        .map_err(|e| e.to_string())?;
    Ok(Feed {
        stop,
        handle,
        count,
        hz,
        t0_s,
        started: Instant::now(),
        hits_before,
    })
}

fn hits_by_address(s: &Shared, count: usize) -> BTreeMap<u32, u64> {
    let want: std::collections::BTreeSet<u32> = addresses(count).collect();
    s.tracker
        .tracks()
        .filter_map(|t| {
            t.address
                .filter(|a| want.contains(a))
                .map(|a| (a, u64::from(t.hits)))
        })
        .collect()
}

fn run(
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    count: usize,
    seed: u64,
    hz: f64,
    t0_s: f64,
) -> Stats {
    let sc = nexus_asterix::scenario::Scenario::new(seed, count, link::SITE.0, link::SITE.1);
    let period = Duration::from_secs_f64(1.0 / hz);
    let mut st = Stats::default();
    let begin = Instant::now();
    let mut k: u64 = 0;
    while !stop.load(Ordering::Relaxed) {
        let due = begin + period.mul_f64(k as f64);
        let now = Instant::now();
        if now < due {
            std::thread::sleep(due - now);
        } else if now - due > period {
            st.late_scans += 1;
        }
        st.worst_lag_ms = st
            .worst_lag_ms
            .max(Instant::now().saturating_duration_since(due).as_secs_f64() * 1e3);
        let t_s = t0_s + k as f64 / hz;
        let enc = Instant::now();
        let blocks = match (sc.radar_blocks(0.0, t_s), sc.adsb_blocks(0.0, t_s)) {
            (Ok(r), Ok(a)) => r.into_iter().chain(a).collect::<Vec<_>>(),
            _ => {
                st.refused_blocks += 1;
                break;
            }
        };
        st.encode_us.push(enc.elapsed().as_micros() as u64);
        let scan = Instant::now();
        for b in &blocks {
            let arrived = Instant::now();
            let mut s = shared.lock().unwrap();
            let t = link::now_ms(&s);
            let v = link::ingest_block(&mut s, b, t);
            drop(s);
            st.block_us.push(arrived.elapsed().as_micros() as u64);
            st.blocks += 1;
            st.measurements += v["accepted"].as_u64().unwrap_or(0);
            st.refused_blocks += u64::from(v.get("refused").is_some());
        }
        st.scan_us.push(scan.elapsed().as_micros() as u64);
        st.scans += 1;
        k += 1;
    }
    st.slots = k;
    st
}

fn pct(v: &mut [u64], p: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_unstable();
    let i = ((v.len() as f64 - 1.0) * p).round() as usize;
    v[i] as f64 / 1000.0
}

/// Stops the feed and reports what the edge did with it.
pub fn stop(feed: Feed, shared: &Arc<Mutex<Shared>>) -> Value {
    feed.stop.store(true, Ordering::Relaxed);
    let seconds = feed.started.elapsed().as_secs_f64();
    let mut st = feed.handle.join().unwrap_or_default();
    let s = shared.lock().unwrap();
    let after = hits_by_address(&s, feed.count);
    // Every aircraft must be exactly one track, and every report must have reached it.
    let mut per_track_hz: Vec<f64> = Vec::new();
    let mut short = 0usize;
    for a in addresses(feed.count) {
        let got =
            after.get(&a).copied().unwrap_or(0) - feed.hits_before.get(&a).copied().unwrap_or(0);
        // Two reports per aircraft per scan: radar and ADS-B.
        if got < 2 * st.scans {
            short += 1;
        }
        per_track_hz.push(got as f64 / 2.0 / seconds);
    }
    let missing = addresses(feed.count)
        .filter(|a| !after.contains_key(a))
        .count();
    let tracks_with_address = s
        .tracker
        .tracks()
        .filter(|t| t.address.is_some_and(|a| (a & 0xFF_0000) == 0xF0_0000))
        .count();
    let min_hz = per_track_hz.iter().copied().fold(f64::INFINITY, f64::min);
    let worst_scan_ms = st.scan_us.iter().copied().max().unwrap_or(0) as f64 / 1000.0;
    json!({
        "count": feed.count,
        "hz": feed.hz,
        "seconds": (seconds * 1000.0).round() / 1000.0,
        // Scenario time the next feed should start from, so the same aircraft fly on.
        "t_end_s": feed.t0_s + st.scans as f64 / feed.hz,
        "scans": st.scans,
        "slots": st.slots,
        "late_scans": st.late_scans,
        "worst_lag_ms": (st.worst_lag_ms * 10.0).round() / 10.0,
        "blocks": st.blocks,
        "measurements": st.measurements,
        "expected_measurements": 2 * st.scans * feed.count as u64,
        "refused_blocks": st.refused_blocks,
        "block_ms": {"p50": pct(&mut st.block_us, 0.5), "p99": pct(&mut st.block_us, 0.99),
                      "max": pct(&mut st.block_us, 1.0)},
        "scan_ms": {"p50": pct(&mut st.scan_us, 0.5), "p99": pct(&mut st.scan_us, 0.99),
                     "max": worst_scan_ms},
        "encode_ms_p50": pct(&mut st.encode_us, 0.5),
        "track_update_max_ms": s.track_update_max_us as f64 / 1000.0,
        "tracks": s.tracker.len(),
        "tracks_for_feed": tracks_with_address,
        "aircraft_without_track": missing,
        "tracks_short_of_reports": short,
        "min_track_update_hz": if min_hz.is_finite() { (min_hz * 100.0).round() / 100.0 } else { 0.0 },
        "overload": {"active": s.overload.since_ms.is_some(), "since_ms": s.overload.since_ms,
                      "worst_tracks": s.overload.worst_tracks,
                      "worst_block_ms": s.overload.worst_block_us as f64 / 1000.0,
                      "block_max_ms": s.overload.block_max_us as f64 / 1000.0},
        "link": s.monitor.status().as_str(),
    })
}
