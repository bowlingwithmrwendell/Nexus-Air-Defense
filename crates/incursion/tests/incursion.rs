//! PM-2: incursion vectors against class airspace. Synthetic tracks and synthetic airspace
//! only (G-4): the zones here are circles drawn around a test site, not real airspace.

use nexus_incursion::{alert_event, in_ring, zones, Watch, Zone, ALERT_HORIZONS_S, CLEAR_MS};
use nexus_ingest::{Measurement, SensorId, SensorKind};
use nexus_tracker::Tracker;
use serde_json::{json, Value};

const SITE: (f64, f64) = (32.9, -97.04);
const EDGE: &str = "EDGE-SIM-01";

fn circle(tr: &Tracker, ce: f64, cn: f64, r: f64) -> Vec<Value> {
    (0..=48)
        .map(|i| {
            let a = (i % 48) as f64 / 48.0 * std::f64::consts::TAU;
            let (lat, lon) = tr.lat_lon(ce + r * a.sin(), cn + r * a.cos());
            json!([lon, lat])
        })
        .collect()
}

/// A circular volume: `at` is (east, north, radius) NM, `limits` (floor, ceiling) ft MSL.
fn volume(
    tr: &Tracker,
    id: &str,
    class: &str,
    at: (f64, f64, f64),
    limits: (i64, i64),
    exclusion: bool,
    hole: Option<f64>,
) -> Value {
    let ((ce, cn, r), (floor, ceiling)) = (at, limits);
    let mut rings = vec![json!({"hole": false, "points": circle(tr, ce, cn, r)})];
    if let Some(h) = hole {
        rings.push(json!({"hole": true, "points": circle(tr, ce, cn, h)}));
    }
    json!({"id": id, "ident": "SIM", "name": "SIM TEST", "class": class,
           "floor": {"ft": floor, "reference": "MSL", "inclusive": true},
           "ceiling": {"ft": ceiling, "reference": "MSL", "inclusive": true},
           "exclusion": exclusion, "rings": rings})
}

fn report(e: f64, n: f64, t_ms: u64, alt: Option<f64>, tr: &Tracker) -> Measurement {
    let (lat, lon) = tr.lat_lon(e, n);
    Measurement {
        sensor: SensorId { sac: 0, sic: 1 },
        kind: SensorKind::Radar,
        received_ms: t_ms,
        time_of_day_s: t_ms as f64 / 1000.0,
        latitude_deg: lat,
        longitude_deg: lon,
        height_corrected: false,
        altitude_ft: alt,
        address: Some(0xABCDEF),
        callsign: None,
        squawk: None,
        velocity: None,
        position_integrity: None,
        simulated: true,
        iff: Default::default(),
    }
}

/// A straight flight east along north = `n` at `kt`, starting at east = `e0`; reports every 4 s.
fn fly(tr: &mut Tracker, e0: f64, n: f64, kt: f64, until_s: u64, alt: Option<f64>) -> u64 {
    let v = kt / 3600.0;
    let mut t = 0;
    while t <= until_s {
        let r = report(e0 + v * t as f64, n, t * 1000, alt, tr);
        tr.update(&r);
        t += 4;
    }
    (t - 4) * 1000
}

#[test]
fn points_inside_rings_and_holes() {
    let sq = vec![(0.0, 0.0), (4.0, 0.0), (4.0, 4.0), (0.0, 4.0), (0.0, 0.0)];
    assert!(in_ring(&sq, 2.0, 2.0) && !in_ring(&sq, 5.0, 2.0));
    let z = Zone {
        id: "x".into(),
        airspace: "SIM-B".into(),
        ident: "SIM".into(),
        class: "B".into(),
        floor_ft: 0.0,
        ceiling_ft: 10_000.0,
        exclusion: false,
        outer: vec![sq],
        holes: vec![vec![
            (1.0, 1.0),
            (3.0, 1.0),
            (3.0, 3.0),
            (1.0, 3.0),
            (1.0, 1.0),
        ]],
    };
    assert!(
        z.contains(0.5, 0.5) && !z.contains(2.0, 2.0),
        "a hole is not part of the area"
    );
    assert!(z.at_altitude(None) && z.at_altitude(Some(5_000.0)) && !z.at_altitude(Some(12_000.0)));
}

#[test]
fn only_volumes_near_the_site_are_watched() {
    let tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let near = volume(
        &tr,
        "SIM-B-01",
        "B",
        (20.0, 0.0, 5.0),
        (0, 10_000),
        false,
        None,
    );
    let far = volume(
        &tr,
        "SIM-B-02",
        "B",
        (400.0, 0.0, 5.0),
        (0, 10_000),
        false,
        None,
    );
    let zs = zones(&[near, far], &tr);
    assert_eq!(zs.len(), 1);
    assert_eq!(zs[0].airspace, "SIM-B");
    assert!(zs[0].contains(20.0, 0.0) && !zs[0].contains(30.0, 0.0));
}

#[test]
fn a_track_heading_into_class_b_raises_one_caution_with_its_lead_time() {
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    // Zone edge 20 NM east; the track starts at 0 and flies east at 300 kt: enters at ~240 s.
    let zs = zones(
        &[volume(
            &tr,
            "SIM-B-01",
            "B",
            (25.0, 0.0, 5.0),
            (0, 10_000),
            false,
            None,
        )],
        &tr,
    );
    let mut w = Watch::default();
    let v = 300.0 / 3600.0;
    let mut first = None;
    let mut alerts = 0;
    let mut t = 0u64;
    while t <= 230 {
        tr.update(&report(v * t as f64, 0.0, t * 1000, Some(6_000.0), &tr));
        let (_, new) = w.check(&tr, &zs, t * 1000);
        alerts += new.len();
        if first.is_none() {
            first = new.first().map(|i| (t, i.clone()));
        }
        t += 4;
    }
    let (at, i) = first.expect("warned before entering");
    assert_eq!(alerts, 1, "one alert, not one per second");
    let enter_s = 20.0 / v;
    assert!(
        enter_s - at as f64 >= 90.0,
        "warned {:.0} s ahead",
        enter_s - at as f64
    );
    assert!(ALERT_HORIZONS_S.contains(&i.within_s));
    let ev = alert_event(&i, EDGE, at * 1000);
    assert_eq!(ev["kind"], "alert");
    assert_eq!(ev["level"], "CAUTION");
    assert!(ev["message"].as_str().unwrap().starts_with("EDGE-SIM-01-T"));
    assert!(ev["message"]
        .as_str()
        .unwrap()
        .contains("may enter Class B SIM within"));
}

#[test]
fn no_alert_flying_away_above_the_ceiling_or_already_inside() {
    // Flying away (west) from a zone to the east.
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let zs = zones(
        &[volume(
            &tr,
            "SIM-B-01",
            "B",
            (25.0, 0.0, 5.0),
            (0, 10_000),
            false,
            None,
        )],
        &tr,
    );
    let last = fly(&mut tr, 15.0, 0.0, -300.0, 120, Some(6_000.0));
    assert!(
        Watch::default().check(&tr, &zs, last).0.is_empty(),
        "flying away"
    );
    // Heading in, but above the ceiling.
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let last = fly(&mut tr, 8.0, 0.0, 300.0, 60, Some(15_000.0));
    assert!(
        Watch::default().check(&tr, &zs, last).0.is_empty(),
        "above the ceiling"
    );
    // Already inside.
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let last = fly(&mut tr, 22.0, 0.0, 200.0, 60, Some(6_000.0));
    assert!(
        Watch::default().check(&tr, &zs, last).0.is_empty(),
        "already inside"
    );
}

#[test]
fn unknown_altitude_is_never_assumed_clear() {
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let zs = zones(
        &[volume(
            &tr,
            "SIM-B-01",
            "B",
            (25.0, 0.0, 5.0),
            (0, 10_000),
            false,
            None,
        )],
        &tr,
    );
    let last = fly(&mut tr, 8.0, 0.0, 300.0, 60, None);
    assert_eq!(Watch::default().check(&tr, &zs, last).0.len(), 1);
}

#[test]
fn heading_only_into_a_cut_out_is_not_an_incursion() {
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    // Class C ring 20 NM wide with a 12 NM exclusion in its middle; the track starts inside the
    // exclusion and stays in it.
    let zs = zones(
        &[
            volume(
                &tr,
                "SIM-C-01",
                "C",
                (0.0, 0.0, 20.0),
                (0, 10_000),
                false,
                None,
            ),
            volume(
                &tr,
                "SIM-C-02",
                "C",
                (0.0, 0.0, 12.0),
                (0, 10_000),
                true,
                None,
            ),
        ],
        &tr,
    );
    let last = fly(&mut tr, -3.0, 0.0, 60.0, 60, Some(3_000.0));
    let (now, _) = Watch::default().check(&tr, &zs, last);
    assert!(now.is_empty(), "{now:?}");
}

#[test]
fn an_alert_comes_back_only_after_the_track_has_been_clear_for_30_s() {
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let zs = zones(
        &[volume(
            &tr,
            "SIM-B-01",
            "B",
            (25.0, 0.0, 5.0),
            (0, 10_000),
            false,
            None,
        )],
        &tr,
    );
    let v = 300.0 / 3600.0;
    let mut t = 0u64;
    let mut step = |tr: &mut Tracker, to: u64| {
        while t < to {
            t += 2;
            tr.update(&report(
                8.0 + v * t as f64,
                0.0,
                t * 1000,
                Some(6_000.0),
                tr,
            ));
        }
        t * 1000
    };
    let mut w = Watch::default();
    let now = step(&mut tr, 60);
    assert_eq!(w.check(&tr, &zs, now).1.len(), 1);
    let now = step(&mut tr, 62);
    assert_eq!(w.check(&tr, &zs, now).1.len(), 0, "still the same alert");
    // Clear (no airspace in reach) for 10 s, then heading in again: still the same alert.
    let now = step(&mut tr, 72);
    w.check(&tr, &[], now);
    let now = step(&mut tr, 74);
    assert_eq!(w.check(&tr, &zs, now).1.len(), 0);
    // Clear for longer than 30 s: a new alert.
    let start = step(&mut tr, 76);
    w.check(&tr, &[], start);
    let now = step(&mut tr, 76 + CLEAR_MS / 1000 + 2);
    w.check(&tr, &[], now);
    let now = step(&mut tr, 76 + CLEAR_MS / 1000 + 4);
    assert_eq!(w.check(&tr, &zs, now).1.len(), 1);
}

#[test]
fn flying_up_a_corridor_cut_through_the_airspace_is_not_an_incursion() {
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    // Class C circle of 10 NM around the site; an exclusion corridor 8 NM wide cut north–south
    // straight through it (like a VFR corridor). The track flies up the middle of the corridor.
    let rect = |tr: &Tracker| -> Vec<Value> {
        [
            (-4.0, -20.0),
            (4.0, -20.0),
            (4.0, 20.0),
            (-4.0, 20.0),
            (-4.0, -20.0),
        ]
        .iter()
        .map(|(e, n)| {
            let (lat, lon) = tr.lat_lon(*e, *n);
            json!([lon, lat])
        })
        .collect()
    };
    let mut corridor = volume(
        &tr,
        "SIM-C-02",
        "C",
        (0.0, 0.0, 1.0),
        (0, 10_000),
        true,
        None,
    );
    corridor["rings"] = json!([{"hole": false, "points": rect(&tr)}]);
    let zs = zones(
        &[
            volume(
                &tr,
                "SIM-C-01",
                "C",
                (0.0, 0.0, 10.0),
                (0, 10_000),
                false,
                None,
            ),
            corridor,
        ],
        &tr,
    );
    let v = 150.0 / 3600.0;
    let mut t = 0;
    while t <= 60 {
        tr.update(&report(
            0.0,
            -16.0 + v * t as f64,
            t * 1000,
            Some(3_000.0),
            &tr,
        ));
        t += 4;
    }
    let (now, _) = Watch::default().check(&tr, &zs, 60_000);
    assert!(now.is_empty(), "up the corridor: {now:?}");
    // The same flight 6 NM east of the corridor is heading into the class C: an incursion.
    let mut tr2 = Tracker::new(SITE.0, SITE.1, EDGE);
    let mut t = 0;
    while t <= 60 {
        tr2.update(&report(
            6.0,
            -14.0 + v * t as f64,
            t * 1000,
            Some(3_000.0),
            &tr2,
        ));
        t += 4;
    }
    let zs2 = zones(
        &[
            volume(
                &tr2,
                "SIM-C-01",
                "C",
                (0.0, 0.0, 10.0),
                (0, 10_000),
                false,
                None,
            ),
            {
                let mut c = volume(
                    &tr2,
                    "SIM-C-02",
                    "C",
                    (0.0, 0.0, 1.0),
                    (0, 10_000),
                    true,
                    None,
                );
                c["rings"] = json!([{"hole": false, "points": rect(&tr2)}]);
                c
            },
        ],
        &tr2,
    );
    assert_eq!(
        Watch::default().check(&tr2, &zs2, 60_000).0.len(),
        1,
        "outside the corridor"
    );
}
