//! N-8 (#210): a snapshot restores exactly the same tracker, which then behaves identically.
//! Synthetic data only (G-2 R-3).

use nexus_ingest::{Measurement, SensorId, SensorKind};
use nexus_tracker::{FlagReason, Tracker};

const SITE: (f64, f64) = (32.9, -97.04);
const EDGE: &str = "EDGE-US-SW-04";

fn report(
    kind: SensorKind,
    addr: u32,
    east: f64,
    north: f64,
    t_ms: u64,
    spoof: f64,
) -> Measurement {
    let (lat, lon) = Tracker::new(SITE.0, SITE.1, EDGE).lat_lon(east + spoof, north);
    Measurement {
        sensor: SensorId {
            sac: 0,
            sic: if kind == SensorKind::Radar { 1 } else { 2 },
        },
        kind,
        received_ms: t_ms,
        time_of_day_s: t_ms as f64 / 1000.0,
        latitude_deg: lat,
        longitude_deg: lon,
        height_corrected: false,
        altitude_ft: Some(20_000.0 + addr as f64 % 7.0 * 1000.0),
        address: (!addr.is_multiple_of(5)).then_some(addr),
        callsign: addr.is_multiple_of(3).then(|| format!("TST{addr}")),
        squawk: addr.is_multiple_of(2).then(|| "1200".to_string()),
        velocity: None,
        position_integrity: (kind == SensorKind::Adsb).then_some(8),
        simulated: true,
        // FD-2: some radar reports carry IFF codes, so the snapshot carries them too.
        iff: if kind == SensorKind::Radar && addr.is_multiple_of(4) {
            nexus_ingest::IffCodes {
                mode1: Some("31".into()),
                mode2: Some(format!("{:04o}", addr % 0o10000)),
                mode_c_fl: Some(-10 + (addr % 300) as i32),
                mode4_result: Some(["VALID", "INVALID", "NO_REPLY"][addr as usize % 3]),
                mode5_summary: Some(["AUTHENTICATED", "NOT_AUTHENTICATED"][addr as usize % 2]),
            }
        } else {
            Default::default()
        },
    }
}

/// Twelve aircraft, radar and ADS-B, one ADS-B spoofed at t = 30 s; ticks every second.
fn feed(tr: &mut Tracker, from_s: u64, to_s: u64) {
    for t in from_s..to_s {
        for a in 1..=12u32 {
            let (e, n) = (
                -30.0 + a as f64 * 4.0 + t as f64 * 0.07,
                10.0 + a as f64 * 3.0,
            );
            if t % 4 == (a as u64) % 4 {
                tr.update(&report(SensorKind::Radar, a, e, n, t * 1000, 0.0));
            }
            // Spoofs: one before the snapshot (t = 30), one just after it (t = 31), judged
            // against the radar fix of t = 28 that the snapshot must carry over.
            let spoof = if (a == 3 && t == 30) || (a == 4 && t == 31) {
                5.0
            } else {
                0.0
            };
            if a != 7 || t < 20 {
                tr.update(&report(SensorKind::Adsb, a, e, n, t * 1000 + 400, spoof));
            }
        }
        tr.tick(t * 1000 + 900);
    }
}

#[test]
fn a_restored_tracker_is_the_same_and_stays_the_same() {
    let mut a = Tracker::new(SITE.0, SITE.1, EDGE);
    feed(&mut a, 0, 31); // track 7 has gone quiet; track 3 has a pending flag
    let snap = a.snapshot();
    let mut b = Tracker::restore(&snap).unwrap();
    assert_eq!(b.snapshot(), snap, "round trip is exact");
    assert!(a.tracks().count() >= 10);
    // The same inputs from here on give the same tracker, bit for bit, IDs included.
    feed(&mut a, 31, 60);
    feed(&mut b, 31, 60);
    assert_eq!(a.snapshot(), b.snapshot());
    let (fa, fb) = (a.drain_flags(), b.drain_flags());
    assert!(
        fa.iter()
            .any(|f| f.at_ms == 31_400 && f.reason == FlagReason::DisagreesWithRadar),
        "the spoof after the snapshot is judged against the radar fix carried over: {fa:?}"
    );
    assert_eq!(fa, fb);
    assert_eq!(
        a.tracks().map(|t| t.id).collect::<Vec<_>>(),
        b.tracks().map(|t| t.id).collect::<Vec<_>>()
    );
}

#[test]
fn a_damaged_snapshot_is_refused_whole() {
    let mut a = Tracker::new(SITE.0, SITE.1, EDGE);
    feed(&mut a, 0, 10);
    let snap = a.snapshot();
    assert!(Tracker::restore(b"NTRSN2rest").is_err());
    // FD-2, FD-3: an older snapshot (without the IFF codes or the Mode 5 summary) is refused,
    // never read with them missing.
    for old in [b"NTRSN2", b"NTRSN3"] {
        let mut v = snap.clone();
        v[..6].copy_from_slice(old);
        assert!(Tracker::restore(&v).is_err());
    }
    assert!(
        Tracker::restore(&snap[..snap.len() - 1]).is_err(),
        "cut short"
    );
    let mut long = snap.clone();
    long.push(0);
    assert!(Tracker::restore(&long).is_err(), "trailing bytes");
    // Every cut is refused, none panics.
    for n in 0..snap.len() {
        assert!(Tracker::restore(&snap[..n]).is_err(), "cut at {n}");
    }
}

#[test]
fn fd2_a_restored_tracker_keeps_every_track_s_iff_codes() {
    let mut a = Tracker::new(SITE.0, SITE.1, EDGE);
    feed(&mut a, 0, 10);
    let with_iff: Vec<_> = a.tracks().filter(|t| t.iff.mode1.is_some()).collect();
    assert!(!with_iff.is_empty(), "the feed gives some tracks IFF codes");
    let b = Tracker::restore(&a.snapshot()).unwrap();
    for t in a.tracks() {
        let r = b.tracks().find(|x| x.id == t.id).unwrap();
        assert_eq!(r.iff, t.iff, "track {}", t.id);
        assert_eq!(r.squawk, t.squawk);
    }
}

#[test]
fn fd2_a_snapshot_with_an_impossible_iff_code_is_refused() {
    let mut a = Tracker::new(SITE.0, SITE.1, EDGE);
    feed(&mut a, 0, 3);
    let snap = a.snapshot();
    // Find the first stored Mode 1 code ("31", length-prefixed) and make it non-octal.
    let at = snap
        .windows(6)
        .position(|w| w == [0, 0, 0, 2, b'3', b'1'])
        .expect("a Mode 1 code in the snapshot");
    let mut bad = snap.clone();
    bad[at + 4] = b'9';
    assert!(Tracker::restore(&bad).is_err(), "not octal");
    assert!(Tracker::restore(&snap).is_ok());
}
