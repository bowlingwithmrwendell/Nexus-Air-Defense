//! PM-2: alert quality on PM-3's held-out flights (seeds 801–1000) against a synthetic class B
//! circle of 8 NM around the test site, any altitude. Synthetic only (G-4).

use nexus_incursion::{zones, Watch, ENTRY_PROBABILITY};
use nexus_tracker::Tracker;
use nexus_trajectory_eval::{fly, DEVELOPMENT, HELD_OUT, WARMUP_S};
use serde_json::json;

const R_NM: f64 = 8.0;

fn zone(tr: &Tracker) -> serde_json::Value {
    let pts: Vec<_> = (0..=48)
        .map(|i| {
            let a = (i % 48) as f64 / 48.0 * std::f64::consts::TAU;
            let (lat, lon) = tr.lat_lon(R_NM * a.sin(), R_NM * a.cos());
            json!([lon, lat])
        })
        .collect();
    json!({"id": "SIM-B-01", "ident": "SIM", "name": "SIM", "class": "B",
           "floor": {"ft": 0, "reference": "SFC", "inclusive": true},
           "ceiling": {"ft": 10000, "reference": "MSL", "inclusive": true},
           "exclusion": false, "rings": [{"hole": false, "points": pts}]})
}

/// Per flight: (entry time s, first alert time s), each if any.
fn run(seed: u64, p_min: f64) -> (Option<u64>, Option<u64>) {
    let mut w = Watch::new(p_min);
    let mut zs = None;
    let mut first_alert = None;
    let f = fly(seed, |tr, _, t| {
        let zs = zs.get_or_insert_with(|| zones(&[zone(tr)], tr));
        if t >= WARMUP_S && first_alert.is_none() && !w.check(tr, zs, t * 1000).1.is_empty() {
            first_alert = Some(t);
        }
    });
    let entry = f
        .path
        .iter()
        .position(|(e, n)| (e * e + n * n).sqrt() <= R_NM)
        .map(|s| s as u64);
    (entry, first_alert)
}

/// (entries, warned ≥ 30 s ahead, median lead s, alerted, false alarms) over `seeds`.
fn score(seeds: impl IntoIterator<Item = u64>, p_min: f64) -> (u32, u32, u64, u32, u32) {
    let (mut entries, mut warned_30, mut alerted, mut false_alarms) = (0, 0, 0, 0);
    let mut leads = Vec::new();
    for seed in seeds {
        let (entry, alert) = run(seed, p_min);
        if let Some(a) = alert {
            alerted += 1;
            // A false alarm: alerted, and the aircraft does not enter within 3 minutes after.
            if !entry.is_some_and(|e| e >= a && e <= a + 180) {
                false_alarms += 1;
            }
        }
        if let Some(e) = entry.filter(|e| *e >= WARMUP_S + 60) {
            entries += 1;
            if let Some(a) = alert.filter(|a| *a <= e) {
                leads.push(e - a);
                if e - a >= 30 {
                    warned_30 += 1;
                }
            }
        }
    }
    leads.sort();
    let median = leads.get(leads.len() / 2).copied().unwrap_or(0);
    (entries, warned_30, median, alerted, false_alarms)
}

/// How ENTRY_PROBABILITY was chosen: development seeds only. `cargo test --release -p
/// nexus-incursion --test evidence -- --ignored --nocapture`.
#[test]
#[ignore]
fn tune_on_development_seeds() {
    for p in [0.05, 0.1, 0.2, 0.3, 0.5, 0.7] {
        let (n, w, lead, a, f) = score(DEVELOPMENT, p);
        eprintln!("TUNE p={p} entries={n} warned_30s={w} median_lead_s={lead} alerted={a} false_alarms={f}");
    }
}

#[test]
fn held_out_flights_entering_class_b_are_warned_and_false_alarms_are_few() {
    let (entries, warned_30, median, alerted, false_alarms) = score(HELD_OUT, ENTRY_PROBABILITY);
    eprintln!(
        "EVIDENCE entries={entries} warned_30s={warned_30} median_lead_s={median} alerted={alerted} false_alarms={false_alarms}"
    );
    assert!(entries >= 15, "enough entries to judge: {entries}");
    assert!(
        warned_30 as f64 / entries as f64 >= 0.9,
        "{warned_30}/{entries} warned 30 s ahead"
    );
    assert!(median >= 60, "median warning {median} s");
    // Prediction 1.1.0 (PM-7) follows a turn in progress but still cannot see one coming: an
    // aircraft heading in that then turns
    // away still got its Caution. That is most of these; steady flights must have none.
    assert!(
        false_alarms as f64 / alerted.max(1) as f64 <= 0.40,
        "{false_alarms}/{alerted} without an entry"
    );
    let steady: Vec<u64> = HELD_OUT
        .filter(|s| {
            matches!(
                nexus_trajectory_eval::flight(*s).profile,
                nexus_trajectory_eval::Profile::Straight
                    | nexus_trajectory_eval::Profile::SpeedChange
            )
        })
        .collect();
    let (_, _, _, a, f) = score(steady, ENTRY_PROBABILITY);
    assert!(
        a > 0 && f == 0,
        "steady flights: {f} of {a} alerts without an entry"
    );
}

/// Which flights the alerts without an entry come from (development seeds).
#[test]
#[ignore]
fn false_alarms_by_profile() {
    let mut by: std::collections::BTreeMap<&str, (u32, u32)> = Default::default();
    for seed in DEVELOPMENT {
        let (entry, alert) = run(seed, ENTRY_PROBABILITY);
        if let Some(a) = alert {
            let p = nexus_trajectory_eval::flight(seed).profile.as_str();
            let e = by.entry(p).or_default();
            e.0 += 1;
            if !entry.is_some_and(|e| e >= a && e <= a + 180) {
                e.1 += 1;
            }
        }
    }
    eprintln!("BYPROFILE {by:?}");
}
