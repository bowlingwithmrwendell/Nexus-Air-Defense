//! N-1 (#203): radar and ADS-B reports into one measurement type; refusals counted per sensor;
//! a silent sensor reported within 1 s. Synthetic data only (G-2 R-3).

use nexus_asterix::cat021::AdsbReport;
use nexus_asterix::cat048::RadarReport;
use nexus_asterix::scenario::Scenario;
use nexus_asterix::{encode_block, Refused};
use nexus_ingest::{Ingest, Refusal, Sensor, SensorEvent, SensorId, SensorKind, SILENCE_MS};

const SITE: (f64, f64) = (32.9, -97.04);
const RADAR: SensorId = SensorId { sac: 0, sic: 1 };
const ADSB: SensorId = SensorId { sac: 0, sic: 2 };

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

fn scenario() -> Scenario {
    Scenario::new(11, 40, SITE.0, SITE.1)
}

#[test]
fn radar_and_adsb_become_one_measurement_type_and_agree_on_position() {
    let s = scenario();
    let mut ingest = Ingest::new(sensors(), 0);
    let mut radar = Vec::new();
    for b in s.radar_blocks(36_000.0, 4.0).unwrap() {
        radar.extend(ingest.block(&b, 100).unwrap());
    }
    let mut adsb = Vec::new();
    for b in s.adsb_blocks(36_000.0, 4.0).unwrap() {
        adsb.extend(ingest.block(&b, 100).unwrap());
    }
    assert_eq!(adsb.len(), 40);
    assert!(!radar.is_empty());
    for r in &radar {
        assert_eq!(
            (r.kind, r.sensor, r.received_ms),
            (SensorKind::Radar, RADAR, 100)
        );
        assert!(r.height_corrected && r.simulated && r.squawk.is_some());
        let a = adsb
            .iter()
            .find(|a| a.address == r.address)
            .expect("same aircraft on ADS-B");
        assert_eq!(a.kind, SensorKind::Adsb);
        assert!(
            (r.latitude_deg - a.latitude_deg).abs() < 2e-4,
            "lat {r:?} vs {a:?}"
        );
        assert!((r.longitude_deg - a.longitude_deg).abs() < 2e-4, "lon");
        assert_eq!(r.altitude_ft, a.altitude_ft);
        assert_eq!(r.callsign, a.callsign);
    }
    assert_eq!(ingest.counts(ADSB).unwrap().reports_accepted, 40);
}

#[test]
fn slant_range_is_corrected_with_height() {
    // An aircraft at FL350 (5.76 NM up) with a 10 NM slant range is 8.17 NM away on the ground.
    let r = RadarReport {
        sac: 0,
        sic: 1,
        time_of_day_s: 1.0,
        detection_type: 3,
        simulated: true,
        range_nm: 10.0,
        azimuth_deg: 0.0,
        mode3a: None,
        flight_level: Some((350.0, true, false)),
        aircraft_address: None,
        callsign: None,
        track_number: None,
        velocity: None,
    };
    let mut ingest = Ingest::new(sensors(), 0);
    let m = &ingest
        .block(&encode_block(48, &[r.encode().unwrap()]), 0)
        .unwrap()[0];
    let north_nm = (m.latitude_deg - SITE.0) * 60.0;
    assert!((north_nm - 8.17).abs() < 0.02, "{north_nm}");
    assert!(m.height_corrected);

    // Without a usable flight level the slant range is used, and the measurement says so.
    for fl in [None, Some((350.0, false, false)), Some((350.0, true, true))] {
        let m = &ingest
            .block(
                &encode_block(
                    48,
                    &[RadarReport {
                        flight_level: fl,
                        ..r.clone()
                    }
                    .encode()
                    .unwrap()],
                ),
                0,
            )
            .unwrap()[0];
        assert!(!m.height_corrected && m.altitude_ft.is_none(), "{fl:?}");
        assert!(((m.latitude_deg - SITE.0) * 60.0 - 10.0).abs() < 0.02);
    }
}

#[test]
fn an_unregistered_sensor_is_refused_and_counted() {
    let rogue = AdsbReport {
        sac: 9,
        sic: 9,
        address_type: 0,
        simulated: true,
        target_address: 0xF00001,
        track_number: None,
        time_of_day_s: 1.0,
        latitude_deg: 33.0,
        longitude_deg: -97.0,
        high_resolution: false,
        position_integrity: None,
        flight_level: None,
        status: None,
        velocity: None,
        callsign: None,
    };
    let mut ingest = Ingest::new(sensors(), 0);
    let err = ingest
        .block(&encode_block(21, &[rogue.encode().unwrap()]), 0)
        .unwrap_err();
    assert_eq!(err, Refusal::UnknownSensor(SensorId { sac: 9, sic: 9 }));
    assert_eq!(err.code(), "UNKNOWN_SENSOR");
    assert_eq!(ingest.unattributed().refused["UNKNOWN_SENSOR"], 1);
}

#[test]
fn a_sensor_sending_the_other_category_is_refused() {
    // ADS-B reports carrying the radar's SAC/SIC.
    let s = scenario();
    let adsb_as_radar: Vec<u8> = s.adsb_blocks(0.0, 0.0).unwrap()[0].clone();
    let mut fake = Vec::new();
    for b in nexus_asterix::decode_block(&adsb_as_radar).unwrap() {
        if let nexus_asterix::Report::Adsb(mut a) = b {
            a.sic = 1;
            fake.push(a.encode().unwrap());
        }
    }
    let mut ingest = Ingest::new(sensors(), 0);
    let err = ingest.block(&encode_block(21, &fake), 0).unwrap_err();
    assert_eq!(
        err,
        Refusal::WrongCategory {
            sensor: RADAR,
            category: 21
        }
    );
    assert_eq!(ingest.counts(RADAR).unwrap().refused["WRONG_CATEGORY"], 1);
    assert_eq!(ingest.counts(RADAR).unwrap().blocks_accepted, 0);
}

#[test]
fn a_block_mixing_two_sensors_is_refused() {
    let base = AdsbReport {
        sac: 0,
        sic: 2,
        address_type: 0,
        simulated: true,
        target_address: 0xF00001,
        track_number: None,
        time_of_day_s: 1.0,
        latitude_deg: 33.0,
        longitude_deg: -97.0,
        high_resolution: false,
        position_integrity: None,
        flight_level: None,
        status: None,
        velocity: None,
        callsign: None,
    };
    let other = AdsbReport {
        sic: 3,
        ..base.clone()
    };
    let mut ingest = Ingest::new(sensors(), 0);
    let block = encode_block(21, &[base.encode().unwrap(), other.encode().unwrap()]);
    assert_eq!(ingest.block(&block, 0).unwrap_err(), Refusal::MixedSensors);
}

#[test]
fn a_malformed_block_is_refused_counted_and_never_guessed() {
    let mut ingest = Ingest::new(sensors(), 0);
    let good = scenario().radar_blocks(0.0, 0.0).unwrap()[0].clone();
    let mut short = good.clone();
    short.pop();
    let err = ingest.block(&short, 0).unwrap_err();
    assert!(matches!(err, Refusal::Decode(Refused::BadLength { .. })));
    assert_eq!(ingest.unattributed().refused["BAD_LENGTH"], 1);
    assert!(ingest.block(&[48, 0, 3], 0).is_err());
    assert!(
        ingest.block(&[], 0).is_err(),
        "empty input refused, no panic"
    );
    // Nothing was accepted from the bad input.
    assert_eq!(ingest.counts(RADAR).unwrap().reports_accepted, 0);
}

#[test]
fn a_silent_sensor_is_reported_within_one_second_and_its_return_too() {
    let s = scenario();
    let mut ingest = Ingest::new(sensors(), 0);
    let radar = s.radar_blocks(0.0, 0.0).unwrap();
    let adsb = s.adsb_blocks(0.0, 0.0).unwrap();
    let mut silent_at = None;
    // Both sensors send every 100 ms until 2 s; then the radar stops.
    for now in (0..=4000).step_by(50) {
        if now % 100 == 0 {
            if now <= 2000 {
                ingest.block(&radar[0], now).unwrap();
            }
            ingest.block(&adsb[0], now).unwrap();
        }
        for e in ingest.tick(now) {
            match e {
                SensorEvent::Silent {
                    sensor,
                    at_ms,
                    last_good_ms,
                    ..
                } => {
                    assert_eq!((sensor, last_good_ms), (RADAR, Some(2000)));
                    silent_at = Some(at_ms);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }
    let t = silent_at.expect("radar reported silent");
    assert!(
        t > 2000 + SILENCE_MS && t <= 2000 + SILENCE_MS + 100,
        "reported at {t} ms"
    );
    assert_eq!(ingest.is_silent(RADAR), Some(true));
    assert_eq!(ingest.is_silent(ADSB), Some(false));
    // The radar comes back.
    ingest.block(&radar[0], 4100).unwrap();
    assert!(matches!(
        ingest.tick(4100).as_slice(),
        [SensorEvent::Resumed { sensor: RADAR, .. }]
    ));
}

#[test]
fn a_sensor_never_heard_from_is_reported_silent_after_one_second() {
    let mut ingest = Ingest::new(sensors(), 500);
    assert!(ingest.tick(1500).is_empty(), "not before 1 s");
    let events = ingest.tick(1501);
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|e| matches!(
        e,
        SensorEvent::Silent {
            last_good_ms: None,
            ..
        }
    )));
    assert!(
        ingest.tick(1600).is_empty(),
        "reported once, not every tick"
    );
}

#[test]
fn refused_blocks_do_not_keep_a_sensor_alive() {
    let s = scenario();
    let mut ingest = Ingest::new(sensors(), 0);
    ingest
        .block(&s.radar_blocks(0.0, 0.0).unwrap()[0], 0)
        .unwrap();
    let mut bad = s.radar_blocks(0.0, 0.0).unwrap()[0].clone();
    bad.pop();
    for now in (100..=1100).step_by(100) {
        let _ = ingest.block(&bad, now);
    }
    assert!(ingest
        .tick(1100)
        .iter()
        .any(|e| matches!(e, SensorEvent::Silent { sensor: RADAR, .. })));
}

#[test]
fn wrong_category_blocks_from_a_registered_sensor_do_not_keep_it_alive() {
    // The radar's identity sending ADS-B every 100 ms is refused each time and must not count
    // as the radar being alive (found by a planted bug in N-1).
    let s = scenario();
    let mut fake = Vec::new();
    for b in nexus_asterix::decode_block(&s.adsb_blocks(0.0, 0.0).unwrap()[0]).unwrap() {
        if let nexus_asterix::Report::Adsb(mut a) = b {
            a.sic = 1;
            fake.push(a.encode().unwrap());
        }
    }
    let fake = encode_block(21, &fake);
    let mut ingest = Ingest::new(sensors(), 0);
    ingest
        .block(&s.radar_blocks(0.0, 0.0).unwrap()[0], 0)
        .unwrap();
    for now in (100..=1100).step_by(100) {
        assert!(ingest.block(&fake, now).is_err());
    }
    assert!(ingest
        .tick(1100)
        .iter()
        .any(|e| matches!(e, SensorEvent::Silent { sensor: RADAR, .. })));
}

#[test]
fn a_re_homed_sensor_is_added_once_and_a_conflicting_one_is_refused() {
    // RH-1 (#372): a neighbour takes over another site's sensors. The same sensor is fine
    // (nothing changes); the same SAC/SIC somewhere else is refused, never re-placed.
    let other = SensorId { sac: 0, sic: 9 };
    let mut ingest = Ingest::new(sensors(), 0);
    let radar_b = Sensor {
        id: other,
        kind: SensorKind::Radar,
        name: "radar-b (re-homed)".into(),
        lat: 33.2,
        lon: -97.3,
    };
    assert_eq!(ingest.add_sensor(radar_b.clone(), 500), Ok(true));
    assert_eq!(ingest.add_sensor(radar_b.clone(), 600), Ok(false));
    assert_eq!(ingest.add_sensor(sensors()[0].clone(), 600), Ok(false));
    let moved = Sensor {
        lat: 34.0,
        ..radar_b
    };
    assert!(ingest.add_sensor(moved, 700).is_err());
    let as_adsb = Sensor {
        kind: SensorKind::Adsb,
        ..sensors()[0].clone()
    };
    assert!(ingest.add_sensor(as_adsb, 700).is_err());
    assert_eq!(ingest.is_silent(other), Some(false));
    // RH-3 (#374): it goes home. This edge stops watching it (never reported silent here),
    // and it can be taken again later.
    assert!(ingest.remove_sensor(other));
    assert!(!ingest.remove_sensor(other));
    assert_eq!(ingest.is_silent(other), None);
    assert!(ingest.tick(60_000).iter().all(|e| !matches!(e,
        SensorEvent::Silent { sensor, .. } if *sensor == other)));
}
