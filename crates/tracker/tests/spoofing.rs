//! N-3 (#205): spoofed or faulty sensor data is flagged, never used. Synthetic data only (G-2 R-3).

use nexus_ingest::{Measurement, SensorId, SensorKind};
use nexus_tracker::{
    confidence, flagged, FlagReason, Outcome, Tracker, CROSS_CHECK_MS, FLAG_HOLD_MS,
};

const SITE: (f64, f64) = (32.9, -97.04);
const RADAR: SensorId = SensorId { sac: 0, sic: 1 };
const ADSB: SensorId = SensorId { sac: 0, sic: 2 };
const EDGE: &str = "EDGE-US-SW-04";
const ADDR: u32 = 0xF0_0001;

struct Noise(u64);
impl Noise {
    fn gauss(&mut self) -> f64 {
        (0..12)
            .map(|_| {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                (self.0 >> 11) as f64 / (1u64 << 53) as f64
            })
            .sum::<f64>()
            - 6.0
    }
}

fn report(kind: SensorKind, east: f64, north: f64, t_ms: u64) -> Measurement {
    let (lat, lon) = Tracker::new(SITE.0, SITE.1, EDGE).lat_lon(east, north);
    Measurement {
        sensor: if kind == SensorKind::Radar {
            RADAR
        } else {
            ADSB
        },
        kind,
        received_ms: t_ms,
        time_of_day_s: t_ms as f64 / 1000.0,
        latitude_deg: lat,
        longitude_deg: lon,
        height_corrected: false,
        altitude_ft: Some(30_000.0),
        address: Some(ADDR),
        callsign: None,
        squawk: None,
        velocity: None,
        position_integrity: (kind == SensorKind::Adsb).then_some(8),
        simulated: true,
        iff: Default::default(),
    }
}

/// Radar as the radar errs: range along the line of sight, azimuth across it.
fn radar_noisy(noise: &mut Noise, e: f64, n: f64, t_ms: u64) -> Measurement {
    let r = (e * e + n * n).sqrt();
    let (gr, gc) = (
        noise.gauss() * 0.03,
        noise.gauss() * r * 0.08f64.to_radians(),
    );
    report(
        SensorKind::Radar,
        e + gr * e / r + gc * n / r,
        n + gr * n / r - gc * e / r,
        t_ms,
    )
}

fn adsb_noisy(noise: &mut Noise, e: f64, n: f64, t_ms: u64) -> Measurement {
    report(
        SensorKind::Adsb,
        e + noise.gauss() * 0.03,
        n + noise.gauss() * 0.03,
        t_ms,
    )
}

/// Truth: 300 kt due east, 40 NM north of the radar.
fn straight(t_s: f64) -> (f64, f64) {
    (-20.0 + 300.0 / 3600.0 * t_s, 40.0)
}

/// Truth: 250 kt, 3°/s (a firm, standard-rate-and-more turn).
fn turning(t_s: f64) -> (f64, f64) {
    let (v, w) = (250.0 / 3600.0, 3.0f64.to_radians());
    let radius = v / w;
    let a = w * t_s;
    (radius * a.sin(), 40.0 + radius * (1.0 - a.cos()))
}

/// Radar every 4 s and ADS-B every 1 s along `path` for `secs`; returns the tracker.
fn fly(seed: u64, path: fn(f64) -> (f64, f64), secs: u64) -> Tracker {
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let mut noise = Noise(seed);
    for t in 0..=secs {
        let (e, n) = path(t as f64);
        if t % 4 == 0 {
            tr.update(&radar_noisy(&mut noise, e, n, t * 1000));
        }
        tr.update(&adsb_noisy(&mut noise, e, n, t * 1000 + 500));
    }
    tr
}

#[test]
fn real_traffic_is_never_flagged_straight_or_turning_over_two_hundred_seeds() {
    // Measured over 1,000 runs of each while building N-3: 0 flags, and 10 of 304,000 reports
    // withheld (statistical outliers under 0.5 NM). Here 200 runs of each, held to the same.
    let mut withheld = 0;
    for seed in 1..=200u64 {
        for (name, path) in [
            ("straight", straight as fn(f64) -> (f64, f64)),
            ("turn", turning),
        ] {
            let mut tr = fly(seed, path, 120);
            let flags = tr.drain_flags();
            assert!(
                flags.is_empty(),
                "seed {seed} {name}: {} false flags: {:?}",
                flags.len(),
                flags.first()
            );
            assert_eq!(tr.tracks().count(), 1, "seed {seed} {name}: one track");
            withheld += tr.withheld();
        }
    }
    // 400 runs × 151 reports: well under 0.1 % held back.
    assert!(withheld <= 20, "{withheld} real reports withheld");
}

#[test]
fn a_small_disagreement_with_radar_is_withheld_counted_and_not_alerted() {
    let mut tr = fly(12, straight, 40);
    let t = tr.tracks().next().unwrap().clone();
    // Radar 0.5 s ago; ADS-B 0.3 NM off it: too far to believe, too small to alert on.
    let (e, n) = straight(40.5);
    let out = tr.update(&report(SensorKind::Adsb, e, n + 0.3, 40_500));
    assert_eq!(out, Outcome::Withheld(t.id));
    let after = tr.track(t.id).unwrap().clone();
    assert_eq!(after.x, t.x, "not used");
    assert_eq!(after.withheld, t.withheld + 1);
    assert!(tr.withheld() >= 1);
    assert!(tr.drain_flags().is_empty(), "no flag, no alert");
    assert!(!flagged(&after, 40_500), "confidence untouched");
}

#[test]
fn a_position_jump_is_flagged_and_does_not_move_the_track() {
    let mut tr = fly(3, straight, 60);
    let t = tr.tracks().next().unwrap().clone();
    // ADS-B claims the aircraft is suddenly 5 NM south.
    let (e, n) = straight(61.0);
    let out = tr.update(&report(SensorKind::Adsb, e, n - 5.0, 61_000));
    assert_eq!(out, Outcome::Flagged(t.id));
    let after = tr.track(t.id).unwrap();
    assert_eq!(after.x, t.x, "the track did not move");
    assert_eq!(
        after.last_ms, t.last_ms,
        "a flagged report does not refresh the track"
    );
    assert_eq!(after.hits, t.hits);
    let f = tr.drain_flags();
    assert_eq!(f.len(), 1);
    assert_eq!(
        (f[0].track, f[0].sensor, f[0].kind),
        (t.id, ADSB, SensorKind::Adsb)
    );
    // Radar saw the aircraft 1 s earlier, so the better witness names the reason.
    assert_eq!(f[0].reason, FlagReason::DisagreesWithRadar);
    assert!(
        (f[0].distance_nm - 5.0).abs() < 0.5,
        "distance {}",
        f[0].distance_nm
    );
    assert!(tr.drain_flags().is_empty(), "each flag is handed over once");
}

#[test]
fn with_no_radar_a_jump_is_judged_against_the_prediction() {
    // ADS-B only: no radar fix to compare with, so the reason is the prediction.
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let mut noise = Noise(31);
    for t in 0..=60u64 {
        let (e, n) = straight(t as f64);
        tr.update(&adsb_noisy(&mut noise, e, n, t * 1000));
    }
    let id = tr.tracks().next().unwrap().id;
    let (e, n) = straight(61.0);
    assert_eq!(
        tr.update(&report(SensorKind::Adsb, e + 3.0, n, 61_000)),
        Outcome::Flagged(id)
    );
    assert_eq!(tr.drain_flags()[0].reason, FlagReason::OutsidePrediction);
}

#[test]
fn a_faulty_radar_report_is_flagged_too() {
    let mut tr = fly(4, straight, 60);
    let id = tr.tracks().next().unwrap().id;
    let (e, n) = straight(64.0);
    assert_eq!(
        tr.update(&report(SensorKind::Radar, e + 8.0, n, 64_000)),
        Outcome::Flagged(id)
    );
    let f = tr.drain_flags();
    assert_eq!(
        (f[0].sensor, f[0].reason),
        (RADAR, FlagReason::OutsidePrediction)
    );
}

#[test]
fn adsb_drifting_away_from_radar_is_caught_by_the_cross_check() {
    // A spoofer walks the ADS-B position north by 0.08 NM a second: small enough per report to
    // slip inside the prediction gate, but radar keeps reporting the real aircraft.
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let mut noise = Noise(9);
    let mut first_flag = None;
    for t in 0..=120u64 {
        let (e, n) = straight(t as f64);
        if t % 4 == 0 {
            tr.update(&radar_noisy(&mut noise, e, n, t * 1000));
        }
        let drift = if t >= 30 { (t - 30) as f64 * 0.08 } else { 0.0 };
        let out = tr.update(&adsb_noisy(&mut noise, e, n + drift, t * 1000 + 500));
        if matches!(out, Outcome::Flagged(_)) && first_flag.is_none() {
            first_flag = Some((t, drift));
        }
    }
    let flags = tr.drain_flags();
    let (t, drift) = first_flag.expect("the drift was flagged");
    assert!(drift < 1.0, "caught after {drift:.2} NM (t = {t} s)");
    assert!(
        flags
            .iter()
            .any(|f| f.reason == FlagReason::DisagreesWithRadar),
        "flagged as disagreeing with radar: {:?}",
        flags.iter().map(|f| f.reason).collect::<Vec<_>>()
    );
    assert!(
        flags.iter().all(|f| f.sensor == ADSB),
        "only ADS-B is flagged"
    );
    // The track followed radar, not the spoofer.
    let x = tr.tracks().next().unwrap().x;
    let (e, n) = straight(120.0);
    let miss = ((x[0] - e).powi(2) + (x[1] - n).powi(2)).sqrt();
    assert!(miss < 0.3, "track is {miss:.2} NM from the real aircraft");
}

#[test]
fn adsb_with_no_recent_radar_is_judged_on_the_prediction_alone() {
    // No radar for longer than the cross-check window: a small ADS-B offset is not called a
    // disagreement with radar (there is no recent radar to disagree with).
    let mut tr = fly(5, straight, 40);
    let id = tr.tracks().next().unwrap().id;
    let t_ms = 40_000 + CROSS_CHECK_MS + 2_000;
    let (e, n) = straight(t_ms as f64 / 1000.0);
    assert_eq!(
        tr.update(&report(SensorKind::Adsb, e, n + 0.3, t_ms)),
        Outcome::Updated(id)
    );
    assert!(tr.drain_flags().is_empty());
}

#[test]
fn a_flag_lowers_confidence_for_a_while_then_it_recovers() {
    let mut tr = fly(6, straight, 60);
    let id = tr.tracks().next().unwrap().id;
    let before = confidence(tr.track(id).unwrap(), 60_500);
    assert_eq!(before, 1.0);
    let (e, n) = straight(61.0);
    tr.update(&report(SensorKind::Adsb, e, n - 5.0, 61_000));
    let t = tr.track(id).unwrap().clone();
    assert!(flagged(&t, 61_000));
    assert_eq!(confidence(&t, 61_000), 0.5, "confidence drops");
    // Good reports keep coming; once the hold passes, confidence is back.
    let mut noise = Noise(60);
    let end = 61 + FLAG_HOLD_MS / 1000 + 2;
    for s in 62..=end {
        let (e, n) = straight(s as f64);
        assert_eq!(
            tr.update(&adsb_noisy(&mut noise, e, n, s * 1000)),
            Outcome::Updated(id)
        );
    }
    let t = tr.track(id).unwrap();
    assert!(!flagged(t, end * 1000));
    assert_eq!(confidence(t, end * 1000), 1.0);
    assert_eq!(t.flags, 1);
}

#[test]
fn nothing_automatic_happens_on_flagged_data_alone() {
    // A storm of spoofed reports: the track is never moved, merged, split, dropped or replaced,
    // and no other track is created. Only flags come out.
    let mut tr = fly(7, straight, 30);
    let id = tr.tracks().next().unwrap().id;
    let mut noise = Noise(70);
    for k in 0..50u64 {
        let t_ms = 30_200 + k * 100;
        let (e, n) = straight(t_ms as f64 / 1000.0);
        tr.update(&report(SensorKind::Adsb, e + 20.0, n + 20.0, t_ms));
        if k % 10 == 0 {
            // Real radar continues alongside and is used.
            assert_eq!(
                tr.update(&radar_noisy(&mut noise, e, n, t_ms + 1)),
                Outcome::Updated(id)
            );
        }
    }
    assert_eq!(tr.tracks().count(), 1, "no track created, dropped or split");
    assert_eq!(tr.tracks().next().unwrap().id, id);
    assert_eq!(tr.tracks().next().unwrap().address, Some(ADDR));
    assert_eq!(
        tr.drain_flags().len(),
        50,
        "every spoofed report is a flag, logged once"
    );
    assert!(
        tr.tick(35_200).is_empty(),
        "no stale or drop event: radar kept the track alive"
    );
}

#[test]
fn reports_without_an_address_are_not_flagged_they_start_their_own_track() {
    // Without an address a far-off report cannot be claimed by this aircraft's track: it is
    // associated by the gate (N-2) and, outside it, becomes a new track. No flag, no merge.
    let mut tr = fly(8, straight, 30);
    let (e, n) = straight(31.0);
    let mut m = report(SensorKind::Radar, e, n - 10.0, 31_000);
    m.address = None;
    assert!(matches!(tr.update(&m), Outcome::Created(_)));
    assert!(tr.drain_flags().is_empty());
}
