//! SP-2 (#202): ASTERIX CAT048 and CAT021 decoding, checked against byte vectors worked out
//! by hand from the EUROCONTROL layouts (ADR-007), not against this crate's own encoder.
//! All data is synthetic (G-2 R-3).

use nexus_asterix::cat021::AdsbReport;
use nexus_asterix::cat048::{Mode3A, RadarReport};
use nexus_asterix::scenario::{Scenario, MAX_BLOCK};
use nexus_asterix::{callsign, decode_block, encode_block, pack_blocks, Refused, Report};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn radar(r: &Report) -> &RadarReport {
    match r {
        Report::Radar(x) => x,
        other => panic!("expected radar, got {other:?}"),
    }
}

fn adsb(r: &Report) -> &AdsbReport {
    match r {
        Report::Adsb(x) => x,
        other => panic!("expected ADS-B, got {other:?}"),
    }
}

// ---- hand-built vectors -------------------------------------------------------------------

/// CAT048: FSPEC F0 (FRN 1–4) · SAC 25 SIC 201 · 3600 s · TYP 2 (SSR) · 10 NM, 90°.
const CAT048_HAND: &str = "30000ef019c9070800400a004000";
/// CAT021: FSPEC CD 10 (FRN 1, 2, 5, 6, 11) · SAC 0 SIC 1 · ATP 0 · 1 s · 45° N, 90° W · ABCDEF.
const CAT021_HAND: &str = "150014cd10000100000080200000c00000abcdef";

#[test]
fn cat048_hand_vector_decodes_to_the_spec_values() {
    let reports = decode_block(&hex(CAT048_HAND)).unwrap();
    assert_eq!(reports.len(), 1);
    let r = radar(&reports[0]);
    assert_eq!((r.sac, r.sic), (25, 201));
    assert_eq!(r.time_of_day_s, 3600.0);
    assert_eq!(r.detection_type, 2);
    assert!(!r.simulated);
    assert_eq!((r.range_nm, r.azimuth_deg), (10.0, 90.0));
    assert_eq!((r.mode3a, r.flight_level, r.velocity), (None, None, None));
}

#[test]
fn cat021_hand_vector_decodes_to_the_spec_values() {
    let reports = decode_block(&hex(CAT021_HAND)).unwrap();
    let r = adsb(&reports[0]);
    assert_eq!((r.sac, r.sic, r.address_type), (0, 1, 0));
    assert_eq!(r.time_of_day_s, 1.0);
    assert_eq!(
        (r.latitude_deg, r.longitude_deg),
        (45.0, -90.0),
        "negative longitude is two's complement"
    );
    assert!(!r.high_resolution);
    assert_eq!(r.target_address, 0xABCDEF);
}

#[test]
fn callsign_matches_the_icao_six_bit_table() {
    // N=14 A=1 D=4 '1'=49 '2'=50 '3'=51 then two spaces (32), worked out by hand.
    assert_eq!(
        callsign::encode("NAD123").unwrap().to_vec(),
        hex("381131cb3820")
    );
    assert_eq!(callsign::decode(&hex("381131cb3820")).unwrap(), "NAD123");
    assert!(
        callsign::encode("nad").is_err(),
        "lower case is outside the ICAO set"
    );
    assert!(callsign::encode("TOOLONGXX").is_err());
    assert!(
        callsign::decode(&hex("000000000000")).is_err(),
        "code 0 is not a character"
    );
}

#[test]
fn negative_flight_level_is_twos_complement() {
    // FL -10 = -40 quarter-FL → 14 bits 3FD8 (worked out by hand).
    let mut rec = hex("fc"); // FRN 1–6, no FX
    rec.extend(hex("0001")); // SAC SIC
    rec.extend(hex("000080")); // 1 s
    rec.extend(hex("20")); // TYP 1
    rec.extend(hex("01000000")); // 1 NM, 0°
    rec.extend(hex("0000")); // Mode-3/A 0000, validated
    rec.extend(hex("3fd8")); // FL -10, validated
    let r = decode_block(&encode_block(48, &[rec])).unwrap();
    assert_eq!(radar(&r[0]).flight_level, Some((-10.0, true, false)));
    assert_eq!(radar(&r[0]).mode3a.unwrap().octal(), "0000");
}

// ---- round trips through the encoder (the simulator's path) -------------------------------

fn sample_radar() -> RadarReport {
    RadarReport {
        sac: 7,
        sic: 9,
        time_of_day_s: 45_296.5,
        detection_type: 3,
        simulated: true,
        range_nm: 123.25,
        azimuth_deg: 271.5,
        mode3a: Some(Mode3A {
            code: 0o7000,
            validated: true,
            garbled: false,
        }),
        flight_level: Some((350.25, true, false)),
        aircraft_address: Some(0xF00042),
        callsign: Some("NAD042".into()),
        track_number: Some(4095),
        velocity: Some((450.0, 359.9)),
        iff: Default::default(),
    }
}

fn sample_adsb() -> AdsbReport {
    AdsbReport {
        sac: 0,
        sic: 2,
        address_type: 0,
        simulated: true,
        target_address: 0xF00042,
        track_number: Some(12),
        time_of_day_s: 86_399.0,
        latitude_deg: -33.946_111,
        longitude_deg: 151.177_222,
        high_resolution: true,
        position_integrity: Some(8),
        flight_level: Some(-12.5),
        status: Some((true, 1)),
        velocity: Some((250.0, 45.0)),
        callsign: Some("NAD 7".into()),
    }
}

#[test]
fn radar_round_trip_is_within_one_lsb() {
    let want = sample_radar();
    let got = decode_block(&encode_block(48, &[want.encode().unwrap()])).unwrap();
    let r = radar(&got[0]);
    assert_eq!(
        (r.sac, r.sic, r.detection_type, r.simulated),
        (7, 9, 3, true)
    );
    assert!((r.time_of_day_s - want.time_of_day_s).abs() <= 1.0 / 128.0);
    assert!((r.range_nm - want.range_nm).abs() <= 1.0 / 256.0);
    assert!((r.azimuth_deg - want.azimuth_deg).abs() <= 360.0 / 65536.0);
    assert_eq!(r.mode3a.unwrap().octal(), "7000");
    assert_eq!(r.flight_level, Some((350.25, true, false)));
    assert_eq!(
        (r.aircraft_address, r.callsign.as_deref(), r.track_number),
        (Some(0xF00042), Some("NAD042"), Some(4095))
    );
    let (gs, hdg) = r.velocity.unwrap();
    assert!((gs - 450.0).abs() <= 3600.0 / 16384.0 && (hdg - 359.9).abs() <= 360.0 / 65536.0);
}

#[test]
fn adsb_round_trip_is_within_one_lsb_both_resolutions() {
    for high in [true, false] {
        let want = AdsbReport {
            high_resolution: high,
            ..sample_adsb()
        };
        let got = decode_block(&encode_block(21, &[want.encode().unwrap()])).unwrap();
        let r = adsb(&got[0]);
        let lsb = if high {
            180.0 / 2f64.powi(30)
        } else {
            180.0 / 2f64.powi(23)
        };
        assert!(
            (r.latitude_deg - want.latitude_deg).abs() <= lsb,
            "lat ({high})"
        );
        assert!(
            (r.longitude_deg - want.longitude_deg).abs() <= lsb,
            "lon ({high})"
        );
        assert_eq!(r.high_resolution, high);
        assert_eq!(
            (r.simulated, r.target_address, r.track_number),
            (true, 0xF00042, Some(12))
        );
        assert_eq!(
            (r.position_integrity, r.flight_level, r.status),
            (Some(8), Some(-12.5), Some((true, 1)))
        );
        assert_eq!(r.callsign.as_deref(), Some("NAD 7"));
    }
}

// ---- refusals: never guess ------------------------------------------------------------------

#[test]
fn a_block_with_a_wrong_length_or_too_few_bytes_is_refused() {
    let mut b = hex(CAT048_HAND);
    b.pop();
    assert_eq!(
        decode_block(&b),
        Err(Refused::BadLength {
            declared: 14,
            actual: 13
        })
    );
    assert!(matches!(
        decode_block(&[48, 0]),
        Err(Refused::Truncated { .. })
    ));
    assert_eq!(
        decode_block(&hex("300003")),
        Err(Refused::Missing("record"))
    );
}

#[test]
fn a_record_cut_off_mid_item_is_refused() {
    // Block length matches, but the record stops inside I048/040.
    let short = encode_block(48, &[hex("f019c9070800400a00")]);
    assert!(matches!(
        decode_block(&short),
        Err(Refused::Truncated { .. })
    ));
}

#[test]
fn an_unknown_category_is_refused() {
    let mut b = hex(CAT048_HAND);
    b[0] = 62;
    assert_eq!(decode_block(&b), Err(Refused::UnknownCategory(62)));
}

#[test]
fn an_item_the_edge_does_not_read_refuses_the_record_rather_than_guess_its_length() {
    // FRN 7 is I048/130 (radar plot characteristics, compound): not read, so not skippable.
    let rec = [hex("f2"), hex("19c9070800400a004000"), hex("80")].concat();
    assert_eq!(
        decode_block(&encode_block(48, &[rec])),
        Err(Refused::UnsupportedItem {
            category: 48,
            frn: 7
        })
    );
    // FRN 4 in CAT021 is I021/015 (service identification): not read.
    let rec = [hex("d0"), hex("0001"), hex("00"), hex("01")].concat();
    assert_eq!(
        decode_block(&encode_block(21, &[rec])),
        Err(Refused::UnsupportedItem {
            category: 21,
            frn: 4
        })
    );
}

#[test]
fn required_items_missing_are_refused() {
    // CAT048 without its measured position (FRN 4).
    let rec = [hex("e0"), hex("19c9"), hex("070800"), hex("40")].concat();
    assert_eq!(
        decode_block(&encode_block(48, &[rec])),
        Err(Refused::Missing("I048/040 measured position"))
    );
    // CAT021 without a position.
    let rec = [
        hex("c9"),
        hex("10"),
        hex("0001"),
        hex("00"),
        hex("000080"),
        hex("abcdef"),
    ]
    .concat();
    assert_eq!(
        decode_block(&encode_block(21, &[rec])),
        Err(Refused::Missing("I021/130 or I021/131 position"))
    );
}

#[test]
fn spare_bits_and_impossible_values_are_refused() {
    // I048/161 with a spare bit set.
    let rec = [
        hex("f1"),
        hex("10"),
        hex("19c9070800400a004000"),
        hex("1001"),
    ]
    .concat();
    assert_eq!(
        decode_block(&encode_block(48, &[rec])),
        Err(Refused::InvalidValue("I048/161 spare bits set"))
    );
    // Time of day past 24 h (FFFFFF = 131072 s).
    let rec = [
        hex("f0"),
        hex("19c9"),
        hex("ffffff"),
        hex("40"),
        hex("0a004000"),
    ]
    .concat();
    assert!(matches!(
        decode_block(&encode_block(48, &[rec])),
        Err(Refused::InvalidValue(_))
    ));
    // CAT021 latitude above 90° (0x400001 × 180/2²³ ≈ 90.00002°).
    let rec = [
        hex("cd10"),
        hex("0001"),
        hex("00"),
        hex("000080"),
        hex("400001"),
        hex("000000"),
        hex("abcdef"),
    ]
    .concat();
    assert!(matches!(
        decode_block(&encode_block(21, &[rec])),
        Err(Refused::InvalidValue(_))
    ));
}

#[test]
fn an_endless_extension_is_refused() {
    // I048/020 with FX set on every octet until the record ends.
    let rec = [hex("f0"), hex("19c9070800"), hex("41414141414141414141")].concat();
    assert!(decode_block(&encode_block(48, &[rec])).is_err());
}

#[test]
fn one_bad_record_refuses_the_whole_block() {
    let good = sample_radar().encode().unwrap();
    let bad = hex("f019c9070800400a00"); // cut short
    let block = encode_block(48, &[good.clone(), good.clone(), bad]);
    assert!(decode_block(&block).is_err(), "no half-read blocks");
    assert_eq!(
        decode_block(&encode_block(48, &[good.clone(), good]))
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn the_encoder_refuses_values_it_cannot_represent() {
    assert!(RadarReport {
        range_nm: 256.0,
        ..sample_radar()
    }
    .encode()
    .is_err());
    assert!(RadarReport {
        track_number: Some(4096),
        ..sample_radar()
    }
    .encode()
    .is_err());
    assert!(RadarReport {
        aircraft_address: Some(0x1_000000),
        ..sample_radar()
    }
    .encode()
    .is_err());
    assert!(AdsbReport {
        latitude_deg: 91.0,
        ..sample_adsb()
    }
    .encode()
    .is_err());
    assert!(AdsbReport {
        flight_level: Some(1600.0),
        ..sample_adsb()
    }
    .encode()
    .is_err());
}

// ---- the simulator's seeded scenario --------------------------------------------------------

#[test]
fn the_same_seed_gives_the_same_bytes_and_another_seed_does_not() {
    let a = Scenario::new(7, 20, 32.9, -97.04);
    let b = Scenario::new(7, 20, 32.9, -97.04);
    let c = Scenario::new(8, 20, 32.9, -97.04);
    assert_eq!(
        a.radar_blocks(36_000.0, 4.0).unwrap(),
        b.radar_blocks(36_000.0, 4.0).unwrap()
    );
    assert_eq!(
        a.adsb_blocks(36_000.0, 4.0).unwrap(),
        b.adsb_blocks(36_000.0, 4.0).unwrap()
    );
    assert_ne!(
        a.adsb_blocks(36_000.0, 4.0).unwrap(),
        c.adsb_blocks(36_000.0, 4.0).unwrap()
    );
}

#[test]
fn every_scenario_block_decodes_is_marked_simulated_and_fits_a_packet() {
    let s = Scenario::new(42, 300, 32.9, -97.04);
    let mut radar_n = 0;
    let mut adsb_n = 0;
    for t in [0.0, 4.0, 8.0] {
        for block in s
            .radar_blocks(36_000.0, t)
            .unwrap()
            .iter()
            .chain(s.adsb_blocks(36_000.0, t).unwrap().iter())
        {
            assert!(block.len() <= MAX_BLOCK);
            for r in decode_block(block).unwrap() {
                match r {
                    Report::Radar(x) => {
                        assert!(x.simulated);
                        radar_n += 1;
                    }
                    Report::Adsb(x) => {
                        assert!(x.simulated);
                        assert!((x.target_address >> 16) == 0xF0, "test address block only");
                        adsb_n += 1;
                    }
                }
            }
        }
    }
    assert_eq!(adsb_n, 900, "every aircraft, every time");
    assert!(radar_n > 0 && radar_n <= 900);
}

#[test]
fn radar_and_adsb_agree_on_where_each_aircraft_is() {
    // Same aircraft from both sensors: convert the radar's polar fix back to lat/lon and compare.
    let s = Scenario::new(3, 10, 32.9, -97.04);
    let radar: Vec<RadarReport> = s
        .radar_blocks(0.0, 10.0)
        .unwrap()
        .iter()
        .flat_map(|b| decode_block(b).unwrap())
        .map(|r| radar(&r).clone())
        .collect();
    let adsb: Vec<AdsbReport> = s
        .adsb_blocks(0.0, 10.0)
        .unwrap()
        .iter()
        .flat_map(|b| decode_block(b).unwrap())
        .map(|r| adsb(&r).clone())
        .collect();
    for r in &radar {
        let a = adsb
            .iter()
            .find(|a| Some(a.target_address) == r.aircraft_address)
            .unwrap();
        let height = r.flight_level.unwrap().0 * 100.0 / nexus_asterix::geo::FT_PER_NM;
        let ground = nexus_asterix::geo::ground_range_nm(r.range_nm, height);
        let (lat, lon) = nexus_asterix::geo::destination(32.9, -97.04, r.azimuth_deg, ground);
        // Within the radar's own resolution (1/256 NM range, 360/65536° azimuth): about 1e-4°.
        assert!(
            (lat - a.latitude_deg).abs() < 2e-4 && (lon - a.longitude_deg).abs() < 2e-4,
            "{r:?} vs {a:?}"
        );
    }
}

#[test]
fn pack_blocks_splits_and_refuses_oversize_records() {
    let rec = sample_radar().encode().unwrap();
    let blocks = pack_blocks(48, &vec![rec.clone(); 200], 1400).unwrap();
    assert!(blocks.len() > 1 && blocks.iter().all(|b| b.len() <= 1400));
    let total: usize = blocks.iter().map(|b| decode_block(b).unwrap().len()).sum();
    assert_eq!(total, 200, "nothing lost when splitting");
    assert!(pack_blocks(48, &[vec![0u8; 2000]], 1400).is_err());
}
