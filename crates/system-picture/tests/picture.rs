//! CORR-1: one system track per aircraft across edges. Synthetic tracks only (G-4).

use nexus_system_picture::{utc_ms, Picture, Report, MEMBER_TIMEOUT_MS, SPLIT_AFTER};

/// xorshift, for radar-like noise.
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

const SD_NM: f64 = 0.08;

#[allow(clippy::too_many_arguments)]
fn report(
    edge: &str,
    id: &str,
    t_ms: u64,
    e: f64,
    n: f64,
    kt: f64,
    hdg: f64,
    alt: Option<f64>,
    sq: Option<&str>,
) -> Report {
    let v = kt / 3600.0;
    Report {
        edge: edge.into(),
        track_id: format!("{edge}-T{id}"),
        t_ms,
        e,
        n,
        ve: v * hdg.to_radians().sin(),
        vn: v * hdg.to_radians().cos(),
        speed_kt: kt,
        heading_deg: hdg,
        alt_ft: alt,
        squawk: sq.map(str::to_string),
        cov: [[SD_NM * SD_NM, 0.0], [0.0, SD_NM * SD_NM]],
    }
}

/// One aircraft flying east at `kt`, `alt`, seen by `edges` (each with its own noise and
/// report timing), for `secs`. Returns the true position at the end.
#[allow(clippy::too_many_arguments)]
fn fly(
    p: &mut Picture,
    edges: &[&str],
    id: &str,
    e0: f64,
    n0: f64,
    kt: f64,
    hdg: f64,
    alt: Option<f64>,
    sq: Option<&str>,
    secs: u64,
    seed: u64,
) -> (f64, f64) {
    let mut noise = Noise(seed * 7919 + 13);
    let v = kt / 3600.0;
    let (se, sn) = (hdg.to_radians().sin(), hdg.to_radians().cos());
    for t in 0..=secs {
        for (k, edge) in edges.iter().enumerate() {
            if t % 4 != k as u64 % 4 {
                continue; // each edge's radar scans at its own moment
            }
            let (e, n) = (e0 + v * se * t as f64, n0 + v * sn * t as f64);
            let r = report(
                edge,
                id,
                t * 1000,
                e + noise.gauss() * SD_NM,
                n + noise.gauss() * SD_NM,
                kt,
                hdg,
                alt,
                sq,
            );
            p.update_report(r);
        }
    }
    (e0 + v * se * secs as f64, n0 + v * sn * secs as f64)
}

#[test]
fn one_aircraft_seen_by_two_edges_is_one_system_track() {
    for seed in 1..=50 {
        let mut p = Picture::new(32.9, -97.04);
        let (te, tn) = fly(
            &mut p,
            &["EDGE-A", "EDGE-B"],
            "00001",
            0.0,
            0.0,
            300.0,
            90.0,
            Some(9_000.0),
            Some("1200"),
            60,
            seed,
        );
        assert_eq!(p.len(), 1, "seed {seed}");
        assert_eq!(p.counts.joined, 1);
        let st = p
            .track(p.system_id("EDGE-A", "EDGE-A-T00001").unwrap())
            .unwrap();
        assert_eq!(st.members().len(), 2);
        assert_eq!(p.system_id("EDGE-B", "EDGE-B-T00001"), Some(st.id));
        let (fe, fn_) = st.fused();
        assert!(
            ((fe - te).powi(2) + (fn_ - tn).powi(2)).sqrt() < 0.3,
            "seed {seed}"
        );
    }
}

#[test]
fn different_aircraft_stay_apart() {
    // Same place and motion, 2,000 ft apart.
    let mut p = Picture::new(32.9, -97.04);
    fly(
        &mut p,
        &["EDGE-A"],
        "1",
        0.0,
        0.0,
        300.0,
        90.0,
        Some(9_000.0),
        None,
        30,
        1,
    );
    fly(
        &mut p,
        &["EDGE-B"],
        "2",
        0.0,
        0.0,
        300.0,
        90.0,
        Some(11_000.0),
        None,
        30,
        2,
    );
    assert_eq!(p.len(), 2, "altitude");
    // Same place, different squawks.
    let mut p = Picture::new(32.9, -97.04);
    fly(
        &mut p,
        &["EDGE-A"],
        "1",
        0.0,
        0.0,
        300.0,
        90.0,
        None,
        Some("1200"),
        30,
        1,
    );
    fly(
        &mut p,
        &["EDGE-B"],
        "2",
        0.0,
        0.0,
        300.0,
        90.0,
        None,
        Some("4521"),
        30,
        2,
    );
    assert_eq!(p.len(), 2, "squawk");
    // Crossing at the same point, headings 90° apart.
    let mut p = Picture::new(32.9, -97.04);
    fly(
        &mut p,
        &["EDGE-A"],
        "1",
        -2.5,
        0.0,
        300.0,
        90.0,
        Some(9_000.0),
        None,
        30,
        1,
    );
    fly(
        &mut p,
        &["EDGE-B"],
        "2",
        0.0,
        -2.5,
        300.0,
        0.0,
        Some(9_000.0),
        None,
        30,
        2,
    );
    assert_eq!(p.len(), 2, "heading");
    // Parallel, 3 NM apart.
    let mut p = Picture::new(32.9, -97.04);
    fly(
        &mut p,
        &["EDGE-A"],
        "1",
        0.0,
        0.0,
        300.0,
        90.0,
        Some(9_000.0),
        None,
        30,
        1,
    );
    fly(
        &mut p,
        &["EDGE-B"],
        "2",
        0.0,
        3.0,
        300.0,
        90.0,
        Some(9_000.0),
        None,
        30,
        2,
    );
    assert_eq!(p.len(), 2, "position");
}

#[test]
fn one_edge_never_has_two_tracks_joined() {
    let mut p = Picture::new(32.9, -97.04);
    fly(
        &mut p,
        &["EDGE-A"],
        "1",
        0.0,
        0.0,
        300.0,
        90.0,
        Some(9_000.0),
        None,
        20,
        1,
    );
    fly(
        &mut p,
        &["EDGE-A"],
        "2",
        0.0,
        0.0,
        300.0,
        90.0,
        Some(9_000.0),
        None,
        20,
        2,
    );
    assert_eq!(p.len(), 2);
    assert_eq!(p.counts.joined, 0);
}

#[test]
fn a_wrong_join_is_split_once_the_tracks_disagree() {
    let mut p = Picture::new(32.9, -97.04);
    // Two aircraft together (a formation) are joined, then one turns away.
    fly(
        &mut p,
        &["EDGE-A"],
        "1",
        0.0,
        0.0,
        300.0,
        90.0,
        Some(9_000.0),
        None,
        20,
        1,
    );
    fly(
        &mut p,
        &["EDGE-B"],
        "2",
        0.0,
        0.0,
        300.0,
        90.0,
        Some(9_000.0),
        None,
        20,
        2,
    );
    assert_eq!(p.len(), 1);
    // EDGE-B's aircraft now heads north at 20 s; reports every 4 s from 24 s.
    let v = 300.0 / 3600.0;
    for k in 0..SPLIT_AFTER as u64 + 1 {
        let t = 24 + 4 * k;
        let r = report(
            "EDGE-A",
            "1",
            t * 1000,
            v * t as f64,
            0.0,
            300.0,
            90.0,
            Some(9_000.0),
            None,
        );
        p.update_report(r);
        let r = report(
            "EDGE-B",
            "2",
            t * 1000 + 500,
            v * 20.0,
            v * (t - 20) as f64,
            300.0,
            0.0,
            Some(9_000.0),
            None,
        );
        p.update_report(r);
    }
    assert_eq!(p.len(), 2);
    assert_eq!(p.counts.split, 1);
    assert_ne!(
        p.system_id("EDGE-A", "EDGE-A-T1"),
        p.system_id("EDGE-B", "EDGE-B-T2")
    );
}

#[test]
fn silent_members_leave_and_empty_system_tracks_are_dropped() {
    let mut p = Picture::new(32.9, -97.04);
    fly(
        &mut p,
        &["EDGE-A", "EDGE-B"],
        "1",
        0.0,
        0.0,
        300.0,
        90.0,
        Some(9_000.0),
        None,
        20,
        3,
    );
    let sid = p.system_id("EDGE-A", "EDGE-A-T1").unwrap();
    // EDGE-B goes quiet; EDGE-A carries on.
    for t in 21..=45u64 {
        if t % 4 == 0 {
            p.update_report(report(
                "EDGE-A",
                "1",
                t * 1000,
                300.0 / 3600.0 * t as f64,
                0.0,
                300.0,
                90.0,
                Some(9_000.0),
                None,
            ));
        }
    }
    p.tick(20_000 + MEMBER_TIMEOUT_MS);
    assert_eq!(p.track(sid).unwrap().members().len(), 1);
    assert_eq!(p.system_id("EDGE-B", "EDGE-B-T1"), None);
    p.tick(45_000 + MEMBER_TIMEOUT_MS);
    assert!(p.is_empty());
    assert_eq!((p.counts.left, p.counts.dropped), (2, 1));
}

#[test]
fn timestamps_are_read_as_utc_milliseconds() {
    assert_eq!(utc_ms("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(utc_ms("2000-03-01T00:00:00Z"), Some(951_868_800_000));
    assert_eq!(utc_ms("2026-11-30T12:00:00.25Z"), Some(1_796_040_000_250));
    assert_eq!(
        utc_ms("2026-11-30T12:00:00.123456Z"),
        Some(1_796_040_000_123)
    );
    assert_eq!(utc_ms("2026-11-30 12:00:00"), None);
}

#[test]
fn fd1_the_squawk_is_read_from_version_3_and_from_version_2() {
    let v2 = serde_json::json!({
        "schema_version": "2.0.0", "event_id": "x", "timestamp_utc": "2026-11-30T12:00:00Z",
        "edge_node_id": "EDGE-A", "track_id": "EDGE-A-T00001", "classification": "UNKNOWN",
        "iff_squawk": "4521",
        "kinematics": {"latitude_deg": 33.0, "longitude_deg": -97.04, "altitude_baro_ft": 9000.0,
                       "altitude_geo_ft": null, "ground_speed_kts": 360.0, "heading_deg": 90.0,
                       "vertical_rate_fpm": 0.0},
        "sensor_fusion": {"source_count": 1, "confidence_score": 0.9,
                          "covariance_matrix_3x3": [3429904.0, 0.0, 0.0, 0.0, 3429904.0, 0.0, 0.0, 0.0, 1e12]},
        "signature_hmac": null});
    let mut v3 = v2.clone();
    v3.as_object_mut().unwrap().remove("iff_squawk");
    v3["schema_version"] = serde_json::json!("3.0.0");
    v3["iff"] = serde_json::json!({"mode1": null, "mode2": null, "mode3a": "4521", "mode_c_fl": null,
        "mode_s_address": null, "mode4_result": null, "mode5_summary": null});
    for msg in [&v2, &v3] {
        let r = Report::from_message(msg, 32.9, -97.04).unwrap();
        assert_eq!(r.squawk.as_deref(), Some("4521"));
    }
    v3["iff"]["mode3a"] = serde_json::Value::Null;
    let r = Report::from_message(&v3, 32.9, -97.04).unwrap();
    assert_eq!(r.squawk, None, "no code received: none, never invented");
}

#[test]
fn a_real_track_message_is_placed_in_the_core_frame() {
    let msg = serde_json::json!({
        "schema_version": "2.0.0", "event_id": "x", "timestamp_utc": "2026-11-30T12:00:00Z",
        "edge_node_id": "EDGE-A", "track_id": "EDGE-A-T00001", "classification": "UNKNOWN",
        "iff_squawk": "1200",
        "kinematics": {"latitude_deg": 33.0, "longitude_deg": -97.04, "altitude_baro_ft": 9000.0,
                       "altitude_geo_ft": null, "ground_speed_kts": 360.0, "heading_deg": 90.0,
                       "vertical_rate_fpm": 0.0},
        "sensor_fusion": {"source_count": 1, "confidence_score": 0.9,
                          "covariance_matrix_3x3": [3429904.0, 0.0, 0.0, 0.0, 3429904.0, 0.0, 0.0, 0.0, 1e12]},
        "signature_hmac": null});
    let r = Report::from_message(&msg, 32.9, -97.04).unwrap();
    assert!(
        r.e.abs() < 1e-9 && (r.n - 6.0).abs() < 1e-6,
        "0.1° north = 6 NM"
    );
    assert!(
        (r.ve - 0.1).abs() < 1e-9 && r.vn.abs() < 1e-9,
        "360 kt east"
    );
    assert!((r.cov[0][0] - 1.0).abs() < 1e-9, "1 NM² from m²");
    assert_eq!(r.squawk.as_deref(), Some("1200"));
    assert_eq!(r.t_ms, utc_ms("2026-11-30T12:00:00Z").unwrap());
    let mut p = Picture::new(32.9, -97.04);
    assert_eq!(p.update(&msg), Ok(1));
}

#[test]
fn ten_edges_with_overlap_give_one_system_track_per_aircraft() {
    // 1,500 aircraft over ten edges in a row, each 60 NM wide with 20 NM of overlap: aircraft
    // in an overlap are seen by two edges.
    let mut p = Picture::new(32.9, -97.04);
    let mut noise = Noise(42);
    let mut rng = Noise(7);
    let unit = |r: &mut Noise| (r.gauss() / 6.0 + 0.5).clamp(0.0, 1.0);
    let aircraft: Vec<(f64, f64, f64, f64, f64)> = (0..1500)
        .map(|_| {
            (
                unit(&mut rng) * 400.0,
                unit(&mut rng) * 60.0,
                150.0 + unit(&mut rng) * 330.0,
                unit(&mut rng) * 360.0,
                (2_000.0 + unit(&mut rng) * 36_000.0).round(),
            )
        })
        .collect();
    let seen_by = |e: f64| -> Vec<usize> {
        (0..10)
            .filter(|k| e >= *k as f64 * 40.0 - 10.0 && e <= *k as f64 * 40.0 + 50.0)
            .collect()
    };
    let mut expected_members = 0;
    for t in (0..=40u64).step_by(4) {
        for (i, (e0, n0, kt, hdg, alt)) in aircraft.iter().enumerate() {
            let v = kt / 3600.0;
            let (e, n) = (
                e0 + v * hdg.to_radians().sin() * t as f64,
                n0 + v * hdg.to_radians().cos() * t as f64,
            );
            let edges = seen_by(*e0);
            if t == 0 {
                expected_members += edges.len();
            }
            for k in edges {
                let edge = format!("EDGE-{k:02}");
                let r = report(
                    &edge,
                    &format!("{i:05}"),
                    t * 1000 + k as u64 * 97,
                    e + noise.gauss() * SD_NM,
                    n + noise.gauss() * SD_NM,
                    *kt,
                    *hdg,
                    Some(*alt),
                    None,
                );
                p.update_report(r);
            }
        }
    }
    let extra = p.len() as i64 - 1500;
    let joined = p.counts.joined as usize;
    eprintln!(
        "PICTURE system={} joined={joined} members={expected_members} split={}",
        p.len(),
        p.counts.split
    );
    assert!(
        extra.abs() <= 15,
        "{} system tracks for 1,500 aircraft",
        p.len()
    );
    assert!(
        joined as f64 >= 0.98 * (expected_members - 1500) as f64,
        "duplicates joined: {joined}"
    );
}

/// SC-2 rate: 7,500 tracks at 10 Hz is 75,000 updates a second. Release build only.
#[test]
#[cfg_attr(debug_assertions, ignore)]
fn keeps_up_with_75000_updates_a_second() {
    let mut p = Picture::new(32.9, -97.04);
    let mut noise = Noise(9);
    let n = 7_500u64;
    let start = std::time::Instant::now();
    for step in 0..20u64 {
        let t = step * 100;
        for i in 0..n {
            let edge = format!("EDGE-{:02}", i % 10);
            let (e0, n0) = ((i % 100) as f64 * 4.0, (i / 100) as f64 * 4.0);
            let r = report(
                &edge,
                &format!("{i:05}"),
                t,
                e0 + 0.08 * t as f64 / 1000.0 + noise.gauss() * SD_NM,
                n0 + noise.gauss() * SD_NM,
                288.0,
                90.0,
                Some(10_000.0),
                None,
            );
            p.update_report(r);
        }
    }
    let per_s = (20 * n) as f64 / start.elapsed().as_secs_f64();
    eprintln!("PICTURE_RATE {per_s:.0} updates/s (first step creates every system track)");
    assert!(
        per_s >= 150_000.0,
        "{per_s:.0} updates a second, need twice 75,000"
    );
}

#[test]
fn two_reports_from_one_edge_are_never_the_same_aircraft() {
    let a = report("EDGE-A", "1", 0, 0.0, 0.0, 300.0, 90.0, Some(9_000.0), None);
    let mut b = a.clone();
    b.track_id = "EDGE-A-T2".into();
    assert!(!nexus_system_picture::compatible(&a, &b));
    b.edge = "EDGE-B".into();
    assert!(
        nexus_system_picture::compatible(&a, &b),
        "identical reports from two edges"
    );
}

/// CORE-6: a track held only by a lost site's edges is stale, never live; one also seen by a
/// live neighbour stays live; coverage back means live again.
#[test]
fn tracks_from_a_lost_site_are_shown_stale_never_live() {
    let mut p = Picture::new(32.9, -97.04);
    // Seen only by the lost site's two edges.
    fly(
        &mut p,
        &["SW04-A", "SW04-B"],
        "00001",
        0.0,
        0.0,
        300.0,
        90.0,
        Some(9_000.0),
        Some("1200"),
        20,
        1,
    );
    // Seen by the lost site and by the neighbour (overlapping radar).
    fly(
        &mut p,
        &["SW04-A", "SW07-A"],
        "00002",
        40.0,
        40.0,
        250.0,
        0.0,
        Some(12_000.0),
        Some("4321"),
        20,
        2,
    );
    // Seen only by the neighbour.
    fly(
        &mut p,
        &["SW07-A"],
        "00003",
        -40.0,
        40.0,
        200.0,
        180.0,
        Some(5_000.0),
        Some("7000"),
        20,
        3,
    );
    assert_eq!(p.len(), 3);
    assert_eq!(p.live_and_stale(), (3, 0));

    p.set_lost_edges(["SW04-A".to_string(), "SW04-B".to_string()]);
    assert_eq!(p.live_and_stale(), (2, 1));
    let only_lost = p.system_id("SW04-A", "SW04-A-T00001").unwrap();
    let shared = p.system_id("SW04-A", "SW04-A-T00002").unwrap();
    assert!(p.is_stale(only_lost));
    assert!(!p.is_stale(shared), "still seen live by the neighbour");
    let json = p.to_json();
    let shown: Vec<(String, bool)> = json
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["id"].as_str().unwrap().to_string(),
                t["stale"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(shown.iter().filter(|(_, s)| *s).count(), 1);

    p.set_lost_edges(Vec::<String>::new());
    assert_eq!(p.live_and_stale(), (3, 0));
}
