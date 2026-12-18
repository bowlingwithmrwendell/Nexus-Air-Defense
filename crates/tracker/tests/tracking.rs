//! N-2 (#204): one smooth track per aircraft. Synthetic data only (G-2 R-3).

use std::time::Instant;

use nexus_asterix::geo;
use nexus_asterix::scenario::Scenario;
use nexus_ingest::{Ingest, Measurement, Sensor, SensorId, SensorKind};
use nexus_tracker::{confidence, Outcome, TrackEvent, Tracker, DROP_MS, STALE_MS};

const SITE: (f64, f64) = (32.9, -97.04);
const RADAR: SensorId = SensorId { sac: 0, sic: 1 };
const ADSB: SensorId = SensorId { sac: 0, sic: 2 };
const EDGE: &str = "EDGE-US-SW-04";
const SIG: &str = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

fn sensors() -> Vec<Sensor> {
    vec![
        Sensor {
            id: RADAR,
            kind: SensorKind::Radar,
            name: "radar-a".into(),
            lat: SITE.0,
            lon: SITE.1,
        },
        Sensor {
            id: ADSB,
            kind: SensorKind::Adsb,
            name: "adsb-a".into(),
            lat: SITE.0,
            lon: SITE.1,
        },
    ]
}

/// A small seeded noise source for test measurements.
struct Noise(u64);
impl Noise {
    fn gauss(&mut self) -> f64 {
        // Sum of 12 uniforms − 6: close enough to a unit normal for these checks.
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

fn radar_at(east: f64, north: f64, t_ms: u64, address: Option<u32>) -> Measurement {
    let (lat, lon) = Tracker::new(SITE.0, SITE.1, EDGE).lat_lon(east, north);
    Measurement {
        sensor: RADAR,
        kind: SensorKind::Radar,
        received_ms: t_ms,
        time_of_day_s: t_ms as f64 / 1000.0,
        latitude_deg: lat,
        longitude_deg: lon,
        height_corrected: false,
        altitude_ft: None,
        address,
        callsign: None,
        squawk: None,
        velocity: None,
        position_integrity: None,
        simulated: true,
        iff: Default::default(),
    }
}

fn scenario_measurements(
    s: &Scenario,
    ingest: &mut Ingest,
    t_s: f64,
    now_ms: u64,
) -> Vec<Measurement> {
    let mut out = Vec::new();
    for b in s
        .radar_blocks(0.0, t_s)
        .unwrap()
        .iter()
        .chain(s.adsb_blocks(0.0, t_s).unwrap().iter())
    {
        out.extend(ingest.block(b, now_ms).unwrap());
    }
    out
}

/// One noisy straight line: returns (track smoother than raw radar?, speed error kt, heading
/// error degrees, broke into a second track?).
fn straight_line(seed: u64) -> (bool, f64, f64, bool) {
    // 300 kt due east, 40 NM north of the radar; radar noise 0.03 NM range, 0.08° azimuth.
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let mut noise = Noise(seed);
    let speed = 300.0 / 3600.0;
    let mut id = 0;
    let (mut raw_err, mut trk_err, mut broke) = (0.0, 0.0, false);
    for k in 0..40u64 {
        let t = k * 4000; // a 4 s radar scan
        let (e, n) = (-20.0 + speed * t as f64 / 1000.0, 40.0);
        let r = (e * e + n * n).sqrt();
        // Radar noise as the radar makes it: one range error along the line of sight, one
        // azimuth error across it.
        let (gr, gc) = (
            noise.gauss() * 0.03,
            noise.gauss() * r * 0.08f64.to_radians(),
        );
        let (ne, nn) = (gr * e / r + gc * n / r, gr * n / r - gc * e / r);
        let out = tr.update(&radar_at(e + ne, n + nn, t, None));
        if k == 0 {
            id = out.track_id();
        } else if out != Outcome::Updated(id) {
            broke = true;
        }
        if k >= 20 {
            raw_err += (ne * ne + nn * nn).sqrt();
            let x = tr.track(id).unwrap().x;
            trk_err += ((x[0] - e).powi(2) + (x[1] - n).powi(2)).sqrt();
        }
    }
    let x = tr.track(id).unwrap().x;
    let v_kt = (x[2] * x[2] + x[3] * x[3]).sqrt() * 3600.0;
    let hdg = x[2].atan2(x[3]).to_degrees().rem_euclid(360.0);
    (
        trk_err < raw_err,
        (v_kt - 300.0).abs(),
        (hdg - 90.0).abs(),
        broke,
    )
}

#[test]
fn noisy_straight_lines_become_smooth_tracks_over_twenty_seeds() {
    let runs: Vec<_> = (1..=20).map(straight_line).collect();
    assert!(
        runs.iter().all(|r| r.0),
        "the filter is smoother than the raw radar in every run"
    );
    assert!(
        runs.iter().all(|r| !r.3),
        "no straight line ever breaks into two tracks"
    );
    let mean_speed = runs.iter().map(|r| r.1).sum::<f64>() / 20.0;
    let worst_speed = runs.iter().map(|r| r.1).fold(0.0, f64::max);
    let mean_hdg = runs.iter().map(|r| r.2).sum::<f64>() / 20.0;
    assert!(mean_speed < 8.0, "mean speed error {mean_speed:.1} kt");
    assert!(worst_speed < 30.0, "worst speed error {worst_speed:.1} kt");
    assert!(mean_hdg < 1.5, "mean heading error {mean_hdg:.2}°");
}

#[test]
fn radar_and_adsb_of_the_same_aircraft_make_one_track() {
    let s = Scenario::new(21, 30, SITE.0, SITE.1);
    let mut ingest = Ingest::new(sensors(), 0);
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    for k in 0..5u64 {
        for m in scenario_measurements(&s, &mut ingest, k as f64 * 4.0, k * 4000) {
            tr.update(&m);
        }
    }
    let tracks: Vec<_> = tr.tracks().collect();
    assert_eq!(tracks.len(), 30, "one track per aircraft, no duplicates");
    let both = tracks
        .iter()
        .filter(|t| tr.sources_of(t.id).len() == 2)
        .count();
    assert!(both > 0, "tracks fed by both radar and ADS-B");
    // Each track is close to where its aircraft really is.
    for t in &tracks {
        let a = s
            .aircraft
            .iter()
            .find(|a| Some(a.address) == t.address)
            .unwrap();
        let (e, n) = s.position(a, 16.0);
        let truth = s.lat_lon(e, n);
        let (lat, lon) = tr.lat_lon(t.x[0], t.x[1]);
        let (miss, _) = geo::range_bearing(truth.0, truth.1, lat, lon);
        assert!(miss < 0.1, "track {} is {miss} NM off", t.id);
    }
}

#[test]
fn reports_without_an_address_still_follow_their_aircraft() {
    // Two aircraft 5 NM apart, primary radar only (no address).
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let v = 250.0 / 3600.0;
    for k in 0..10u64 {
        let t = k * 4000;
        let d = v * t as f64 / 1000.0;
        tr.update(&radar_at(10.0 + d, 30.0, t, None));
        tr.update(&radar_at(10.0 + d, 35.0, t, None));
    }
    assert_eq!(tr.tracks().count(), 2);
    assert!(tr.tracks().all(|t| t.hits == 10));
}

#[test]
fn a_different_address_never_joins_another_aircraft_track() {
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let a = tr.update(&radar_at(10.0, 30.0, 0, Some(0xF00001)));
    let b = tr.update(&radar_at(10.01, 30.0, 0, Some(0xF00002)));
    assert!(matches!(b, Outcome::Created(_)) && a.track_id() != b.track_id());
    // A report with no address joins the nearest track, and an addressless track takes the
    // address of the first Mode S report that joins it.
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let first = tr.update(&radar_at(10.0, 30.0, 0, None)).track_id();
    assert_eq!(
        tr.update(&radar_at(10.0, 30.0, 4000, Some(0xF00009))),
        Outcome::Updated(first)
    );
    assert_eq!(tr.track(first).unwrap().address, Some(0xF00009));
}

#[test]
fn quiet_tracks_go_stale_then_are_dropped_with_an_event_each() {
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let id = tr.update(&radar_at(10.0, 30.0, 1000, None)).track_id();
    assert!(tr.tick(1000 + STALE_MS).is_empty(), "not before 6 s");
    assert_eq!(
        tr.tick(1001 + STALE_MS),
        vec![TrackEvent::Stale {
            id,
            at_ms: 1001 + STALE_MS,
            last_ms: 1000
        }]
    );
    assert!(tr.track(id).unwrap().stale);
    assert!(tr.tick(2000 + STALE_MS).is_empty(), "stale reported once");
    assert!(
        confidence(tr.track(id).unwrap(), 2000 + STALE_MS)
            < confidence(tr.track(id).unwrap(), 1000)
    );
    assert_eq!(
        tr.tick(1001 + DROP_MS),
        vec![TrackEvent::Dropped {
            id,
            at_ms: 1001 + DROP_MS,
            last_ms: 1000
        }]
    );
    assert!(tr.track(id).is_none());
}

#[test]
fn a_new_report_brings_a_stale_track_back() {
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let id = tr
        .update(&radar_at(10.0, 30.0, 0, Some(0xF00001)))
        .track_id();
    tr.tick(STALE_MS + 1);
    assert!(tr.track(id).unwrap().stale);
    assert_eq!(
        tr.update(&radar_at(10.0, 30.0, STALE_MS + 500, Some(0xF00001))),
        Outcome::Updated(id)
    );
    assert!(!tr.track(id).unwrap().stale);
}

#[test]
fn an_out_of_order_report_never_predicts_backwards() {
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let id = tr
        .update(&radar_at(10.0, 30.0, 8000, Some(0xF00001)))
        .track_id();
    tr.update(&radar_at(10.0, 30.0, 4000, Some(0xF00001)));
    assert_eq!(tr.track(id).unwrap().last_ms, 8000);
    assert!(tr
        .track(id)
        .unwrap()
        .p
        .iter()
        .flatten()
        .all(|v| v.is_finite()));
}

#[test]
fn telemetry_v2_reports_only_what_sensors_said() {
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    // Primary radar only: no squawk, no altitude.
    let id = tr.update(&radar_at(10.0, 30.0, 0, None)).track_id();
    let v = tr
        .telemetry(
            id,
            0,
            "0190f3e8-7c3a-7d4e-8f00-0000000000a1",
            "2026-11-26T00:00:00Z",
            SIG,
        )
        .unwrap();
    assert_eq!(v["schema_version"], "3.0.0");
    // FD-1: primary radar alone reports no IFF, so every IFF field is null, never a default.
    for f in [
        "mode1",
        "mode2",
        "mode3a",
        "mode_c_fl",
        "mode_s_address",
        "mode4_result",
        "mode5_summary",
    ] {
        assert!(
            v["iff"][f].is_null(),
            "{f}: not received, so null (never 0000 or a guess)"
        );
    }
    assert!(v["kinematics"]["altitude_baro_ft"].is_null());
    assert!(v["kinematics"]["altitude_geo_ft"].is_null());
    assert_eq!(
        v["sensor_fusion"]["covariance_matrix_3x3"][8],
        nexus_tracker::UNKNOWN_ALTITUDE_VARIANCE_M2
    );
    assert_eq!(v["track_id"], format!("{EDGE}-T00001"));
    assert_eq!(v["edge_node_id"], EDGE);

    // Fields match the schema's: required keys, and nothing extra (additionalProperties false).
    let schema = nexus_schemas::schema("telemetry.track.v3").unwrap();
    let keys = |o: &serde_json::Value| {
        o.as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
    };
    let req = |o: &serde_json::Value| {
        o["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(keys(&v), req(&schema));
    assert_eq!(
        keys(&v["kinematics"]),
        req(&schema["properties"]["kinematics"])
    );
    assert_eq!(
        keys(&v["sensor_fusion"]),
        req(&schema["properties"]["sensor_fusion"])
    );
    assert_eq!(keys(&v["iff"]), req(&schema["properties"]["iff"]));
}

#[test]
fn telemetry_carries_the_aircraft_s_reported_squawk_altitude_and_motion() {
    let s = Scenario::new(4, 1, SITE.0, SITE.1);
    let a = &s.aircraft[0];
    let mut ingest = Ingest::new(sensors(), 0);
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let mut id = 0;
    for k in 0..8u64 {
        for m in scenario_measurements(&s, &mut ingest, k as f64, k * 1000) {
            id = tr.update(&m).track_id();
        }
    }
    let v = tr
        .telemetry(
            id,
            7000,
            "0190f3e8-7c3a-7d4e-8f00-0000000000a2",
            "2026-11-26T00:00:07Z",
            SIG,
        )
        .unwrap();
    assert_eq!(v["iff"]["mode3a"], format!("{:04o}", a.squawk));
    // FD-1: the address the radar (Mode S) or ADS-B reported, as 6 upper-case hex digits.
    let addr = v["iff"]["mode_s_address"]
        .as_str()
        .expect("address reported");
    assert!(
        addr.len() == 6
            && addr
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
    );
    // FD-2: Modes 1, 2, C and the Mode 4 result as the radar sent them, null when it did not.
    assert_eq!(
        v["iff"]["mode1"].as_str(),
        a.mode1.map(|c| format!("{}{}", c >> 2, c & 3)).as_deref()
    );
    assert_eq!(
        v["iff"]["mode2"].as_str(),
        a.mode2.map(|c| format!("{c:04o}")).as_deref()
    );
    assert_eq!(v["iff"]["mode_c_fl"], a.flight_level.round() as i64);
    assert_eq!(
        v["iff"]["mode4_result"].as_str(),
        a.mode4.map(|m| m.result())
    );
    // FD-3: the Mode 5 summary, military aircraft only.
    assert_eq!(
        v["iff"]["mode5_summary"].as_str(),
        a.mode5_authenticated.map(|auth| if auth {
            "AUTHENTICATED"
        } else {
            "NOT_AUTHENTICATED"
        })
    );
    assert_eq!(v["kinematics"]["altitude_baro_ft"], a.flight_level * 100.0);
    assert!(
        v["kinematics"]["altitude_geo_ft"].is_null(),
        "no GPS height item read yet"
    );
    let gs = v["kinematics"]["ground_speed_kts"].as_f64().unwrap();
    let hdg = v["kinematics"]["heading_deg"].as_f64().unwrap();
    assert!(
        (gs - a.speed_kt).abs() < 5.0,
        "speed {gs} vs {}",
        a.speed_kt
    );
    let dh = ((hdg - a.heading_deg + 540.0) % 360.0 - 180.0).abs();
    assert!(dh < 2.0, "heading {hdg} vs {}", a.heading_deg);
    assert_eq!(v["sensor_fusion"]["source_count"], 2);
    assert_eq!(v["sensor_fusion"]["confidence_score"], 1.0);
}

#[test]
fn an_update_takes_well_under_50_ms_with_a_thousand_tracks() {
    let s = Scenario::new(9, 1000, SITE.0, SITE.1);
    let mut ingest = Ingest::new(sensors(), 0);
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let first = scenario_measurements(&s, &mut ingest, 0.0, 0);
    for m in &first {
        tr.update(m);
    }
    let next = scenario_measurements(&s, &mut ingest, 1.0, 1000);
    let mut worst = 0.0f64;
    for m in &next {
        let t0 = Instant::now();
        tr.update(m);
        worst = worst.max(t0.elapsed().as_secs_f64() * 1000.0);
    }
    assert_eq!(tr.tracks().count(), 1000);
    assert!(worst < 50.0, "worst update {worst:.2} ms with 1,000 tracks");
}

/// A standard-rate turn on primary radar alone: did the track stay one track?
fn turn_holds(seed: u64) -> bool {
    // 250 kt, 3°/s for 120 s (a full 360°), radar every 4 s, no address to help, radar noise on.
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let mut noise = Noise(seed);
    let (v, w) = (250.0 / 3600.0, 3.0f64.to_radians());
    let radius = v / w;
    let mut id = None;
    for k in 0..=30u64 {
        let t = k as f64 * 4.0;
        let a = w * t;
        let (e, n) = (radius * a.sin(), 40.0 + radius * (1.0 - a.cos()));
        let r = (e * e + n * n).sqrt();
        let (gr, gc) = (
            noise.gauss() * 0.03,
            noise.gauss() * r * 0.08f64.to_radians(),
        );
        let out = tr.update(&radar_at(
            e + gr * e / r + gc * n / r,
            n + gr * n / r - gc * e / r,
            k * 4000,
            None,
        ));
        match id {
            None => id = Some(out.track_id()),
            Some(i) if out != Outcome::Updated(i) => return false,
            Some(_) => {}
        }
    }
    true
}

#[test]
fn standard_rate_turns_on_primary_radar_stay_one_track() {
    // Known limit (N-2): with no address to join reports, about 1 turn in 20 still splits.
    // Aircraft with a Mode S or ADS-B address never split: the address joins their reports.
    let held = (1..=20).filter(|&s| turn_holds(s)).count();
    assert!(held >= 19, "{held} of 20 turns stayed one track");
}

#[test]
fn a_turn_with_an_address_never_splits() {
    // Same turn, Mode S address on every report: 20 of 20.
    for seed in 1..=20u64 {
        let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
        let mut noise = Noise(seed);
        let (v, w) = (250.0 / 3600.0, 3.0f64.to_radians());
        let radius = v / w;
        for k in 0..=30u64 {
            let a = w * k as f64 * 4.0;
            let (e, n) = (radius * a.sin(), 40.0 + radius * (1.0 - a.cos()));
            let r = (e * e + n * n).sqrt();
            let (gr, gc) = (
                noise.gauss() * 0.03,
                noise.gauss() * r * 0.08f64.to_radians(),
            );
            tr.update(&radar_at(
                e + gr * e / r + gc * n / r,
                n + gr * n / r - gc * e / r,
                k * 4000,
                Some(0xF00001),
            ));
        }
        assert_eq!(tr.tracks().count(), 1, "seed {seed}");
    }
}

/// N-9: the address index finds the same track a scan would, after a drop and after a restore.
#[test]
fn the_address_index_follows_drops_and_restores() {
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let a = tr
        .update(&radar_at(10.0, 10.0, 1_000, Some(0xF0_0001)))
        .track_id();
    let b = tr
        .update(&radar_at(-20.0, 5.0, 1_000, Some(0xF0_0002)))
        .track_id();
    // The same address joins its track.
    assert_eq!(
        tr.update(&radar_at(10.01, 10.0, 2_000, Some(0xF0_0001)))
            .track_id(),
        a
    );

    // A restored tracker joins by address exactly as the original did.
    let mut copy = Tracker::restore(&tr.snapshot()).unwrap();
    assert_eq!(
        copy.update(&radar_at(-20.0, 5.01, 3_000, Some(0xF0_0002)))
            .track_id(),
        b
    );
    assert_eq!(copy.len(), 2);

    // Dropped tracks leave the index: the address starts a new track, it is not lost.
    tr.tick(2_000 + nexus_tracker::DROP_MS + 1);
    assert!(tr.is_empty());
    let c = tr
        .update(&radar_at(10.0, 10.0, 30_000, Some(0xF0_0001)))
        .track_id();
    assert!(c != a && tr.len() == 1);
}

#[test]
fn fd2_a_military_aircraft_s_iff_reaches_the_track_message() {
    // The first seed whose first aircraft is military (seeded Modes 1, 2 and 4).
    let s = (0..100)
        .map(|seed| Scenario::new(seed, 1, SITE.0, SITE.1))
        .find(|s| s.aircraft[0].mode1.is_some())
        .expect("a military aircraft within 100 seeds");
    let a = s.aircraft[0].clone();
    let mut ingest = Ingest::new(sensors(), 0);
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let mut id = 0;
    for k in 0..4u64 {
        for m in scenario_measurements(&s, &mut ingest, k as f64, k * 1000) {
            id = tr.update(&m).track_id();
        }
    }
    let v = tr
        .telemetry(
            id,
            3000,
            "0190f3e8-7c3a-7d4e-8f00-0000000000a3",
            "2026-12-18T00:00:03Z",
            SIG,
        )
        .unwrap();
    let iff = &v["iff"];
    let mode1 = iff["mode1"].as_str().expect("Mode 1 reported");
    let mode2 = iff["mode2"].as_str().expect("Mode 2 reported");
    let octal = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| (b'0'..=b'7').contains(&b));
    assert!(
        octal(mode1, 2) && octal(mode2, 4),
        "schema patterns: {mode1} {mode2}"
    );
    assert_eq!(mode2, format!("{:04o}", a.mode2.unwrap()));
    let fl = iff["mode_c_fl"].as_i64().unwrap();
    assert!((-10..=1267).contains(&fl) && fl == a.flight_level.round() as i64);
    assert!(["VALID", "INVALID", "NO_REPLY"].contains(&iff["mode4_result"].as_str().unwrap()));
    assert!(
        ["AUTHENTICATED", "NOT_AUTHENTICATED"].contains(&iff["mode5_summary"].as_str().unwrap())
    );
    assert_eq!(
        v["classification"], "UNKNOWN",
        "IFF never sets classification (SP-5 Q2)"
    );
}

#[test]
fn fd2_a_report_without_a_code_keeps_the_last_valid_one_and_an_empty_track_stays_null() {
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let mut m = radar_at(10.0, 30.0, 0, Some(0xF00010));
    m.iff = nexus_ingest::IffCodes {
        mode1: Some("52".into()),
        mode2: Some("0007".into()),
        mode_c_fl: Some(180),
        mode4_result: Some("NO_REPLY"),
        mode5_summary: Some("NOT_AUTHENTICATED"),
    };
    let id = tr.update(&m).track_id();
    // The next scan has no IFF codes (not interrogated, or not valid): the last ones stay,
    // like the squawk; nothing is invented.
    tr.update(&radar_at(10.0, 30.05, 1000, Some(0xF00010)));
    let v = tr.telemetry(id, 1000, "e", "t", SIG).unwrap();
    assert_eq!(v["iff"]["mode1"], "52");
    assert_eq!(v["iff"]["mode2"], "0007");
    assert_eq!(v["iff"]["mode_c_fl"], 180);
    assert_eq!(v["iff"]["mode4_result"], "NO_REPLY");
    // A newer valid result replaces it.
    let mut m = radar_at(10.0, 30.1, 2000, Some(0xF00010));
    m.iff.mode4_result = Some("VALID");
    tr.update(&m);
    let v = tr.telemetry(id, 2000, "e", "t", SIG).unwrap();
    assert_eq!(v["iff"]["mode4_result"], "VALID");
    assert_eq!(v["iff"]["mode1"], "52");
}

#[test]
fn fd3_iff_never_changes_a_track_s_classification() {
    // Every Mode 4 result and Mode 5 summary, alone and together: the classification is the
    // same as a track with no IFF at all. No reply never makes a track HOSTILE; an
    // authenticated Mode 5 reply never makes it FRIENDLY (SP-5 Q2).
    let mut plain = Tracker::new(SITE.0, SITE.1, EDGE);
    let pid = plain
        .update(&radar_at(10.0, 30.0, 0, Some(0xF00020)))
        .track_id();
    let baseline = plain.telemetry(pid, 0, "e", "t", SIG).unwrap()["classification"].clone();
    for m4 in [None, Some("VALID"), Some("INVALID"), Some("NO_REPLY")] {
        for m5 in [
            None,
            Some("AUTHENTICATED"),
            Some("NOT_AUTHENTICATED"),
            Some("NO_REPLY"),
        ] {
            let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
            let mut id = 0;
            for k in 0..5u64 {
                let mut m = radar_at(10.0, 30.0 + 0.05 * k as f64, k * 1000, Some(0xF00020));
                m.iff.mode4_result = m4;
                m.iff.mode5_summary = m5;
                id = tr.update(&m).track_id();
            }
            let v = tr.telemetry(id, 4000, "e", "t", SIG).unwrap();
            assert_eq!(v["classification"], baseline, "{m4:?} {m5:?}");
            assert_eq!(v["iff"]["mode4_result"].as_str(), m4);
            assert_eq!(v["iff"]["mode5_summary"].as_str(), m5);
            let t = tr.tracks().next().unwrap();
            assert_eq!(t.classification(), "UNKNOWN");
        }
    }
}
