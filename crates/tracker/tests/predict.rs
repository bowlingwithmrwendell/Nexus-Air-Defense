//! PM-1 (FR-2.1): trajectory extrapolation 30–300 s with 95% ellipses. Synthetic radar only
//! (G-2 R-3, G-4).

use nexus_ingest::{Measurement, SensorId, SensorKind};
use nexus_tracker::{
    ellipse, parameters_json, NoPrediction, Tracker, ELLIPSE_CHI2_95, HORIZONS_S, PREDICT_Q,
    STALE_MS,
};
use sha2::{Digest, Sha256};

const SITE: (f64, f64) = (32.9, -97.04);
const EDGE: &str = "EDGE-US-SW-04";
const SCAN_MS: u64 = 4000;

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

fn radar(east: f64, north: f64, t_ms: u64) -> Measurement {
    let (lat, lon) = Tracker::new(SITE.0, SITE.1, EDGE).lat_lon(east, north);
    Measurement {
        sensor: SensorId { sac: 0, sic: 1 },
        kind: SensorKind::Radar,
        received_ms: t_ms,
        time_of_day_s: t_ms as f64 / 1000.0,
        latitude_deg: lat,
        longitude_deg: lon,
        height_corrected: false,
        altitude_ft: None,
        address: Some(0xABC123),
        callsign: None,
        squawk: None,
        velocity: None,
        position_integrity: None,
        simulated: true,
        iff: Default::default(),
    }
}

/// Radar noise in range and azimuth (the tracker's own sigmas), turned into east/north.
fn noisy(noise: &mut Noise, e: f64, n: f64) -> (f64, f64) {
    let r = (e * e + n * n).sqrt();
    let (gr, gc) = (
        noise.gauss() * 0.03,
        noise.gauss() * r * 0.08f64.to_radians(),
    );
    (e + gr * e / r + gc * n / r, n + gr * n / r - gc * e / r)
}

/// Straight flight at `kt` on `heading_deg`; returns the tracker, the track id, the last
/// report time, and the true path as a function of time in ms.
fn straight(
    seed: u64,
    kt: f64,
    heading_deg: f64,
    scans: u64,
) -> (Tracker, u32, u64, impl Fn(u64) -> (f64, f64)) {
    let (ve, vn) = (
        kt / 3600.0 * heading_deg.to_radians().sin(),
        kt / 3600.0 * heading_deg.to_radians().cos(),
    );
    let truth = move |t_ms: u64| {
        let s = t_ms as f64 / 1000.0;
        (-15.0 + ve * s, 25.0 + vn * s)
    };
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let mut noise = Noise(seed * 2654435761 + 7);
    let mut id = 0;
    for k in 0..scans {
        let t = k * SCAN_MS;
        let (e, n) = truth(t);
        let (me, mn) = noisy(&mut noise, e, n);
        id = tr.update(&radar(me, mn, t)).track_id();
    }
    (tr, id, (scans - 1) * SCAN_MS, truth)
}

#[test]
fn straight_flight_is_predicted_inside_its_95_percent_ellipse_at_every_horizon() {
    let seeds = 200u64;
    let mut inside = [0u32; 5];
    let mut err_300 = Vec::new();
    for seed in 1..=seeds {
        let heading = (seed * 37 % 360) as f64;
        let (tr, id, last, truth) = straight(seed, 250.0 + (seed % 5) as f64 * 40.0, heading, 40);
        for (i, h) in HORIZONS_S.iter().enumerate() {
            let p = tr.predict(id, last, *h).unwrap();
            let (te, tn) = truth(last + *h as u64 * 1000);
            let d = [te - p.east_nm, tn - p.north_nm];
            let c = p.cov;
            let det = c[0][0] * c[1][1] - c[0][1] * c[1][0];
            let m2 =
                (c[1][1] * d[0] * d[0] - 2.0 * c[0][1] * d[0] * d[1] + c[0][0] * d[1] * d[1]) / det;
            inside[i] += (m2 <= ELLIPSE_CHI2_95) as u32;
            if *h == 300 {
                err_300.push((d[0] * d[0] + d[1] * d[1]).sqrt());
            }
        }
    }
    for (i, h) in HORIZONS_S.iter().enumerate() {
        let share = inside[i] as f64 / seeds as f64;
        // 1.0 today: on straight flight the ellipse also allows for a manoeuvre that never comes
        // (model card limits). PM-3 calibrates PREDICT_Q on manoeuvring traffic.
        assert!(
            share >= 0.95,
            "{h} s: truth inside the ellipse {:.0}% of the time",
            share * 100.0
        );
    }
    err_300.sort_by(f64::total_cmp);
    let median = err_300[err_300.len() / 2];
    assert!(
        median < 1.0,
        "median error at 300 s is {median:.2} NM on straight flight"
    );
}

#[test]
fn ellipses_grow_with_the_horizon_and_stay_bounded() {
    let (tr, id, last, _) = straight(3, 300.0, 70.0, 40);
    let ps = tr.predictions(id, last).unwrap();
    for w in ps.windows(2) {
        assert!(
            w[1].semi_major_nm > w[0].semi_major_nm,
            "uncertainty grows with the horizon"
        );
    }
    // Straight cruise, version 1.0.0: about 0.3 NM at 30 s and 6.3 NM at 300 s (conservative,
    // see the model card). These bounds catch a broken covariance, not a tuning change.
    assert!(
        ps[0].semi_major_nm < 0.5,
        "30 s: {:.2} NM",
        ps[0].semi_major_nm
    );
    assert!(
        ps[4].semi_major_nm < 8.0,
        "300 s: {:.2} NM",
        ps[4].semi_major_nm
    );
    // The chance of acceleration is in the ellipse, in every direction, not only the velocity's
    // uncertainty: at 300 s even the narrow axis is at least the straight-flight model's
    // acceleration term on its own (the manoeuvre model's is larger).
    let floor = (ELLIPSE_CHI2_95 * PREDICT_Q[0] * 300f64.powi(3) / 3.0).sqrt();
    assert!(
        ps[4].semi_minor_nm >= floor,
        "300 s narrow axis: {:.2} NM < {floor:.2}",
        ps[4].semi_minor_nm
    );
}

#[test]
fn a_turning_aircraft_gets_a_wider_ellipse_than_a_straight_one() {
    // A standard-rate turn (3°/s) at 250 kt after 80 s of straight flight; predict mid-turn.
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let mut noise = Noise(99);
    let v = 250.0 / 3600.0;
    let (mut e, mut n, mut hdg) = (-10.0, 20.0, 90.0f64);
    let mut id = 0;
    let mut t = 0;
    for k in 0..36u64 {
        t = k * SCAN_MS;
        let (me, mn) = noisy(&mut noise, e, n);
        id = tr.update(&radar(me, mn, t)).track_id();
        if k >= 20 {
            hdg += 3.0 * SCAN_MS as f64 / 1000.0;
        }
        e += v * 4.0 * hdg.to_radians().sin();
        n += v * 4.0 * hdg.to_radians().cos();
    }
    assert!(
        tr.track(id).unwrap().maneuvering(),
        "the filter sees the turn"
    );
    let turning = tr.predict(id, t, 120).unwrap();
    let (st, sid, slast, _) = straight(99, 250.0, 90.0, 36);
    let steady = st.predict(sid, slast, 120).unwrap();
    assert!(
        turning.semi_major_nm > 2.0 * steady.semi_major_nm,
        "turning {:.2} NM vs straight {:.2} NM",
        turning.semi_major_nm,
        steady.semi_major_nm
    );
}

#[test]
fn the_prediction_counts_from_the_last_report_not_from_now() {
    let (tr, id, last, truth) = straight(11, 300.0, 0.0, 40);
    let p = tr.predict(id, last + 3000, 60).unwrap();
    assert!((p.ahead_s - 63.0).abs() < 1e-9);
    let (te, tn) = truth(last + 63_000);
    assert!(((te - p.east_nm).powi(2) + (tn - p.north_nm).powi(2)).sqrt() < 0.5);
    let (lat, lon) = tr.lat_lon(p.east_nm, p.north_nm);
    assert_eq!((p.latitude_deg, p.longitude_deg), (lat, lon));
}

#[test]
fn tracks_it_cannot_predict_honestly_are_refused_with_a_reason() {
    let (tr, id, last, _) = straight(5, 300.0, 45.0, 40);
    assert_eq!(
        tr.predict(id, last, 20),
        Err(NoPrediction::HorizonOutOfRange)
    );
    assert_eq!(
        tr.predict(id, last, 301),
        Err(NoPrediction::HorizonOutOfRange)
    );
    assert_eq!(
        tr.predict(id + 999, last, 60),
        Err(NoPrediction::UnknownTrack)
    );
    assert_eq!(
        tr.predict(id, last + STALE_MS, 60),
        Err(NoPrediction::Stale)
    );
    assert!(tr.predict(id, last + STALE_MS - 1, 60).is_ok());
    let (young, yid, ylast, _) = straight(5, 300.0, 45.0, 2);
    assert_eq!(
        young.predict(yid, ylast, 60),
        Err(NoPrediction::TooFewReports)
    );
    assert_eq!(NoPrediction::Stale.code(), "STALE");
}

#[test]
fn every_horizon_is_returned_in_order() {
    let (tr, id, last, _) = straight(8, 280.0, 200.0, 30);
    let hs: Vec<u32> = tr
        .predictions(id, last)
        .unwrap()
        .iter()
        .map(|p| p.horizon_s)
        .collect();
    assert_eq!(hs, HORIZONS_S);
}

#[test]
fn the_ellipse_axes_and_bearing_follow_the_covariance() {
    let k = ELLIPSE_CHI2_95.sqrt();
    let (a, b, brg) = ellipse([[4.0, 0.0], [0.0, 1.0]]);
    assert!((a - 2.0 * k).abs() < 1e-9 && (b - k).abs() < 1e-9 && (brg - 90.0).abs() < 1e-9);
    let (_, _, brg) = ellipse([[1.0, 0.0], [0.0, 4.0]]);
    assert!(brg.abs() < 1e-9, "major axis north–south: {brg}");
    // Major axis along north-east (bearing 45°).
    let (a, b, brg) = ellipse([[2.5, 1.5], [1.5, 2.5]]);
    assert!((a - 2.0 * k).abs() < 1e-9 && (b - k).abs() < 1e-9 && (brg - 45.0).abs() < 1e-9);
}

#[test]
fn the_model_card_digest_is_the_digest_of_the_running_constants() {
    let digest = hex(&Sha256::digest(parameters_json().as_bytes()));
    let cards = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/ai-governance/model-cards.md"
    ))
    .unwrap();
    let card = cards
        .split("## Model card: edge-trajectory-extrapolation 1.1.0")
        .nth(1)
        .unwrap_or_else(|| panic!("no card; its digest would be {digest}"));
    assert!(card.contains(&digest), "card digest must be {digest}");
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A standard-rate turn (3°/s right) at 250 kt; returns the tracker, track id, last report time
/// and the true path.
fn turning(seed: u64) -> (Tracker, u32, u64, Vec<(f64, f64)>) {
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let mut noise = Noise(seed * 31 + 5);
    let v = 250.0 / 3600.0;
    let (mut e, mut n, mut hdg) = (-10.0f64, 20.0f64, 90.0f64);
    let mut path = Vec::new();
    for s in 0..=400u64 {
        path.push((e, n));
        if s >= 60 {
            hdg += 3.0;
        }
        e += v * hdg.to_radians().sin();
        n += v * hdg.to_radians().cos();
    }
    let mut id = 0;
    let last = 120u64;
    for k in 0..=(last / 4) {
        let t = k * 4;
        let (me, mn) = noisy(&mut noise, path[t as usize].0, path[t as usize].1);
        id = tr.update(&radar(me, mn, t * 1000)).track_id();
    }
    (tr, id, last * 1000, path)
}

#[test]
fn a_standard_rate_turn_is_measured_at_about_3_degrees_a_second() {
    for seed in 1..=20 {
        let (tr, id, _, _) = turning(seed);
        let rate = tr.track(id).unwrap().turn_rate_dps;
        assert!((1.8..=4.2).contains(&rate), "seed {seed}: {rate:.2}°/s");
    }
    let (st, sid, _, _) = straight(4, 300.0, 45.0, 40);
    assert!(
        st.track(sid).unwrap().turn_rate_dps.abs() < 0.5,
        "straight flight is not turning"
    );
}

#[test]
fn a_turning_track_is_predicted_along_its_arc() {
    // PM-7: 30 s ahead in the middle of a turn, the prediction must beat a straight line from
    // the same state, and the truth must be inside its ellipse on most seeds.
    let (mut beat, mut inside) = (0, 0);
    for seed in 1..=40 {
        let (tr, id, last, path) = turning(seed);
        let p = tr.predict(id, last, 30).unwrap();
        let t = tr.track(id).unwrap();
        let (se, sn) = (t.x[0] + 30.0 * t.x[2], t.x[1] + 30.0 * t.x[3]);
        let (te, tn) = path[(last / 1000 + 30) as usize];
        let err = ((te - p.east_nm).powi(2) + (tn - p.north_nm).powi(2)).sqrt();
        let straight_err = ((te - se).powi(2) + (tn - sn).powi(2)).sqrt();
        beat += (err < straight_err) as u32;
        let d = [te - p.east_nm, tn - p.north_nm];
        let c = p.cov;
        let det = c[0][0] * c[1][1] - c[0][1] * c[1][0];
        let m2 =
            (c[1][1] * d[0] * d[0] - 2.0 * c[0][1] * d[0] * d[1] + c[0][0] * d[1] * d[1]) / det;
        inside += (m2 <= ELLIPSE_CHI2_95) as u32;
    }
    assert!(beat >= 36, "beat a straight line on {beat} of 40");
    assert!(inside >= 34, "inside the ellipse on {inside} of 40");
}

#[test]
#[ignore]
fn turn_rate_spread() {
    let mut v: Vec<f64> = (1..=60)
        .map(|s| {
            let (tr, id, _, _) = turning(s);
            tr.track(id).unwrap().turn_rate_dps
        })
        .collect();
    v.sort_by(f64::total_cmp);
    eprintln!(
        "SPREAD min {:.2} p10 {:.2} med {:.2} p90 {:.2} max {:.2}",
        v[0], v[6], v[30], v[54], v[59]
    );
}

#[test]
fn a_hovering_or_fixed_target_is_not_given_a_turn_rate() {
    // Radar noise around a fixed point: the filtered velocity is tiny and its heading jumps
    // about. PM-7 must not read that as a turn.
    for seed in 1..=20 {
        let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
        let mut noise = Noise(seed * 101 + 3);
        let mut id = 0;
        for k in 0..60u64 {
            let (me, mn) = noisy(&mut noise, 8.0, 12.0);
            id = tr.update(&radar(me, mn, k * SCAN_MS)).track_id();
        }
        let rate = tr.track(id).unwrap().turn_rate_dps;
        assert!(rate.abs() < 0.5, "seed {seed}: {rate:.2}°/s");
    }
}
