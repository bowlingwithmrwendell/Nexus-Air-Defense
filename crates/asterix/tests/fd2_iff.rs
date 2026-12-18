//! FD-2 (#469): the IFF items the radars already send in CAT048, checked against byte vectors
//! worked out by hand from edition 1.32 (EUROCONTROL-SPEC-0149-4, 2024-07-01), not against
//! this crate's own encoder. All data is synthetic (G-2 R-3).

use nexus_asterix::cat048::{gillham, Mode4, RadarReport};
use nexus_asterix::scenario::{Scenario, MAX_BLOCK};
use nexus_asterix::{decode_block, encode_block, Refused, Report};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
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

fn decode_one(rec: Vec<u8>) -> Result<RadarReport, Refused> {
    decode_block(&encode_block(48, &[rec])).map(|r| radar(&r[0]).clone())
}

// ---- the hand-built record ------------------------------------------------------------------

/// One CAT048 record with every FD-2 item, byte by byte from the edition 1.32 layouts:
///
/// ```text
///  FSPEC        FD 01 33 78   FRN 1–6 · none of 8–14 · 17, 18, 21 · 23, 24, 25, 26
///  I048/010     19 C9         SAC 25, SIC 201
///  I048/140     07 08 00      3,600 s
///  I048/020     51 1A         TYP 2 (SSR), SIM, FX · ME, MI, FOE/FRI 01 (friendly)
///  I048/040     0A00 4000     10 NM, 90°
///  I048/070     0E 00         Mode 3/A 7000, validated
///  I048/090     05 78         FL 350
///  I048/080     00 00         every Mode 3/A pulse high quality
///  I048/100     06 61 00 00   Mode C: C2 A1 A4 B1 D4 = FL 350 in Gillham code, all pulses good
///  I048/230     20 E0         COM 1, STAT 0 · MSSC, ARC (25 ft), AIC
///  I048/055     1F            Mode 1: A4 A2 A1 B2 B1 = "73", validated
///  I048/050     02 9C         Mode 2: 1234 (octal), validated
///  I048/065     00            every Mode 1 pulse high quality
///  I048/060     00 00         every Mode 2 pulse high quality
/// ```
const FD2_HAND: &str =
    "FD013378 19C9 070800 511A 0A004000 0E00 0578 0000 06610000 20E0 1F 029C 00 0000";

#[test]
fn fd2_hand_vector_decodes_to_the_edition_1_32_values() {
    let r = decode_one(hex(FD2_HAND)).unwrap();
    assert!(r.simulated, "SIM set");
    assert_eq!(r.detection_type, 2);
    assert_eq!(r.mode3a.unwrap().octal(), "7000");
    assert_eq!(r.flight_level, Some((350.0, true, false)));
    let i = r.iff;
    assert!(i.military_emergency && i.military_identification);
    assert_eq!(i.mode4, Some(Mode4::Friendly));
    assert_eq!(i.mode4.unwrap().result(), "VALID");
    let m1 = i.mode1.unwrap();
    assert_eq!(m1.octal(), "73");
    assert!(m1.validated && !m1.garbled && !m1.smoothed);
    let m2 = i.mode2.unwrap();
    assert_eq!(m2.octal(), "1234");
    assert!(m2.validated && !m2.garbled);
    assert_eq!((i.mode1_confidence, i.mode2_confidence), (Some(0), Some(0)));
    assert_eq!(i.mode3a_confidence, Some(0));
    let c = i.mode_c.unwrap();
    assert_eq!(
        (c.gray, c.validated, c.garbled, c.low_quality),
        (0x661, true, false, 0)
    );
    assert_eq!(c.flight_level(), Some(350));
    let cap = i.capability.unwrap();
    assert_eq!((cap.com, cap.stat), (1, 0));
    assert!(cap.mode_s_specific_services && cap.altitude_25_ft && cap.identification_capable);
    assert!(!cap.ii_capable && !cap.b1a && cap.b1b == 0);

    // The simulator's encoder writes the same bytes the hand vector has.
    assert_eq!(r.encode().unwrap(), hex(FD2_HAND));
}

#[test]
fn fd2_flags_and_confidence_bits_land_where_the_spec_puts_them() {
    // FSPEC F1 01 01 50: FRN 1–4, 23, 25. Mode 1 with V, G and L set and code A4 alone
    // (0b10000 = "40"); every Mode 1 pulse low quality.
    let rec = hex("F1 01 01 50 19C9 070800 00 0A004000 F0 1F");
    let r = decode_one(rec).unwrap();
    let m1 = r.iff.mode1.unwrap();
    assert_eq!(m1.octal(), "40");
    assert!(!m1.validated && m1.garbled && m1.smoothed);
    assert_eq!(
        r.iff.mode1_confidence,
        Some(0x1F),
        "all five pulses low quality"
    );
    assert_eq!(r.iff.mode4, None, "no I048/020 extension: not interrogated");

    // FOE/FRI each value, from the first extension of I048/020.
    for (bits, want) in [
        (0x00u8, None),
        (0x02, Some(Mode4::Friendly)),
        (0x04, Some(Mode4::Unknown)),
        (0x06, Some(Mode4::NoReply)),
    ] {
        let rec = [hex("F0 19C9 070800 41"), vec![bits], hex("0A004000")].concat();
        let r = decode_one(rec).unwrap();
        assert_eq!(r.iff.mode4, want, "FOE/FRI bits {bits:#04x}");
        assert!(!r.iff.military_emergency && !r.iff.military_identification);
    }
    assert_eq!(Mode4::Unknown.result(), "INVALID");
    assert_eq!(Mode4::NoReply.result(), "NO_REPLY");

    // Mode C not validated and garbled, with one low-quality pulse (QD4).
    let rec = hex("F1 01 10 19C9 070800 00 0A004000 C6 61 00 01");
    let c = decode_one(rec).unwrap().iff.mode_c.unwrap();
    assert!(!c.validated && c.garbled);
    assert_eq!(c.low_quality, 0x001);
}

// ---- the edition 1.32 re-check ---------------------------------------------------------------

#[test]
fn fd2_flight_level_is_signed_as_edition_1_32_states() {
    // ADR-007 open item 2: edition 1.32 defines I048/090 FL as a signed 14-bit quantity.
    // 0x3FD8 is -40 quarter flight levels = FL -10; 0x1FFF is the largest positive value
    // (FL 2047.75) and is refused as outside -15..1500, never read as negative.
    let base = "FC 19C9 070800 00 0A004000 0000";
    let rec = [hex(base), hex("3FD8")].concat();
    assert_eq!(
        decode_one(rec).unwrap().flight_level,
        Some((-10.0, true, false))
    );
    let rec = [hex(base), hex("2000")].concat(); // most negative: FL -2048, refused
    assert_eq!(
        decode_one(rec),
        Err(Refused::InvalidValue(
            "I048/090 flight level outside -15..1500"
        ))
    );
    let rec = [hex(base), hex("1FFF")].concat();
    assert!(decode_one(rec).is_err());
}

#[test]
fn fd2_the_target_report_descriptor_follows_edition_1_32() {
    // Six octets is the most edition 1.32 defines; all spare bits clear: accepted.
    let rec = hex("F0 19C9 070800 01 01 01 01 01 00 0A004000");
    assert!(decode_one(rec).is_ok());
    // A seventh octet is not defined: refused, never guessed.
    let rec = hex("F0 19C9 070800 01 01 01 01 01 01 00 0A004000");
    assert_eq!(
        decode_one(rec),
        Err(Refused::InvalidValue(
            "I048/020 longer than the 6 octets edition 1.32 defines"
        ))
    );
    // Spare bits in octets 3, 5 and 6.
    for rec in [
        "F0 19C9 070800 01 01 02 0A004000",
        "F0 19C9 070800 01 01 01 01 02 0A004000",
        "F0 19C9 070800 01 01 01 01 01 08 0A004000",
    ] {
        assert_eq!(
            decode_one(hex(rec)),
            Err(Refused::InvalidValue("I048/020 spare bit set")),
            "{rec}"
        );
    }
}

// ---- refusals --------------------------------------------------------------------------------

#[test]
fn fd2_spare_bits_and_unassigned_values_refuse_the_record() {
    let head = "19C9 070800 00 0A004000";
    for (fspec, item, why) in [
        ("F1 01 01 20", "1234", "I048/050 spare bit set"),
        ("F1 01 01 10", "20", "I048/065 spare bits set"),
        ("F1 01 01 08", "1000", "I048/060 spare bits set"),
        ("F1 01 20", "1000", "I048/080 spare bits set"),
        ("F1 01 10", "2661 0000", "I048/100 spare bits set"),
        ("F1 01 10", "0661 1000", "I048/100 spare bits set"),
        ("F1 01 02", "2100", "I048/230 spare bit set"),
        ("F1 01 02", "A000", "I048/230 COM 5-7 not assigned"),
        ("F1 01 02", "1800", "I048/230 STAT 6 not assigned"),
    ] {
        let rec = [hex(fspec), hex(head), hex(item)].concat();
        assert_eq!(
            decode_one(rec),
            Err(Refused::InvalidValue(why)),
            "{fspec} {item}"
        );
    }
}

#[test]
fn fd2_a_wrong_item_length_refuses_the_record_and_its_block() {
    // Mode 2 needs 2 octets; the record ends after 1.
    let short = hex("F1 01 01 20 19C9 070800 00 0A004000 02");
    assert!(matches!(decode_one(short), Err(Refused::Truncated { .. })));
    // Mode C needs 4; a record that gives 3 before the next record shifts everything after it,
    // so the whole block is refused, the good record included.
    let good = hex(FD2_HAND);
    let bad = hex("F1 01 10 19C9 070800 00 0A004000 066100");
    let block = encode_block(48, &[good.clone(), bad]);
    assert!(decode_block(&block).is_err(), "no half-read blocks");
    // Mode 1 is one octet: reading it as Mode 2 (two) would swallow the next item.
    let rec = hex("F1 01 01 50 19C9 070800 00 0A004000 1F 00");
    let r = decode_one(rec).unwrap();
    assert_eq!(r.iff.mode1.unwrap().octal(), "73");
    assert_eq!(r.iff.mode1_confidence, Some(0));
    assert_eq!(r.iff.mode2, None, "Mode 1 is never read as Mode 2");
}

#[test]
fn fd2_items_still_not_read_are_still_refused() {
    // FRN 22 is I048/260 (ACAS resolution advisory), 27 the Special Purpose field and 28 the
    // Reserved Expansion Field: not read in FD-2 (RE is FD-3), so a record carrying them is
    // refused.
    for (fspec, frn) in [
        ("F1 01 01 80", 22),
        ("F1 01 01 04", 27),
        ("F1 01 01 02", 28),
    ] {
        let rec = [hex(fspec), hex("19C9 070800 00 0A004000 00")].concat();
        assert_eq!(
            decode_one(rec),
            Err(Refused::UnsupportedItem { category: 48, frn })
        );
    }
}

// ---- Mode C (Gillham) --------------------------------------------------------------------------

#[test]
fn fd2_mode_c_matches_an_independent_gillham_table() {
    // Hand-worked values: -1,000 ft is C2 alone; 0 ft is C2 B2 B4; FL 100 is C2 A2 A4 B1 B4.
    assert_eq!(gillham::decode(0x200), Some(-10));
    assert_eq!(gillham::decode(0x20A), Some(0));
    assert_eq!(gillham::decode(0x362), Some(100));
    assert_eq!(
        gillham::decode(0x802),
        Some(-7),
        "odd 500-ft count: 100-ft code reversed"
    );

    let table: std::collections::BTreeMap<u16, i32> = include_str!("data/gillham_reference.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let (g, fl) = l.split_once(' ').unwrap();
            (u16::from_str_radix(g, 16).unwrap(), fl.parse().unwrap())
        })
        .collect();
    assert_eq!(table.len(), 1278, "-1,000 ft to 126,700 ft in 100-ft steps");
    for g in 0..4096u16 {
        assert_eq!(gillham::decode(g), table.get(&g).copied(), "code {g:03x}");
    }
    for fl in gillham::MIN_FL..=gillham::MAX_FL {
        assert_eq!(gillham::decode(gillham::encode(fl).unwrap()), Some(fl));
    }
    assert_eq!(gillham::encode(-11), None);
    assert_eq!(gillham::encode(1268), None);
}

#[test]
fn fd2_mode_c_that_is_not_a_valid_reply_is_never_a_flight_level() {
    assert_eq!(gillham::decode(0x000), None, "no C pulse");
    assert_eq!(gillham::decode(0xA80), None, "C1 C2 C4 (111) never occurs");
    assert_eq!(gillham::decode(0x880), None, "C1 C4 (101) never occurs");
    assert_eq!(gillham::decode(0x210), None, "D1 is not used for altitude");
    assert_eq!(
        gillham::decode(0x080),
        None,
        "C4 alone at count 0 is -1,200 ft: below range"
    );
    assert_eq!(
        gillham::decode(0x280),
        None,
        "C2 C4 at count 0 is -1,100 ft: below range"
    );
}

// ---- the synthetic scenario ------------------------------------------------------------------

#[test]
fn fd2_the_scenario_sends_seeded_iff_with_sim_set() {
    let s = Scenario::new(11, 60, 32.9, -97.04);
    assert_eq!(s.radar_blocks(3600.0, 0.0), s.radar_blocks(3600.0, 0.0));
    let again = Scenario::new(11, 60, 32.9, -97.04);
    assert_eq!(s.aircraft, again.aircraft, "same seed, same aircraft");

    let military = s.aircraft.iter().filter(|a| a.mode1.is_some()).count();
    assert!(
        (10..=30).contains(&military),
        "about a third military: {military}"
    );
    let mut seen = 0;
    for block in s.radar_blocks(3600.0, 0.0).unwrap() {
        assert!(block.len() <= MAX_BLOCK);
        for r in decode_block(&block).unwrap() {
            let r = radar(&r).clone();
            assert!(r.simulated, "every report is marked simulated");
            let a = s
                .aircraft
                .iter()
                .find(|a| Some(a.address) == r.aircraft_address)
                .unwrap();
            assert!(
                (0xF0_0000..=0xF0_FFFF).contains(&a.address),
                "test address block only"
            );
            assert_eq!(r.iff.mode1.map(|m| m.code), a.mode1);
            assert_eq!(r.iff.mode2.map(|m| m.code), a.mode2);
            assert_eq!(r.iff.mode4, a.mode4);
            assert_eq!(r.iff.military_identification, a.mode1.is_some());
            assert!(!r.iff.military_emergency, "never seeded");
            assert_eq!(
                r.iff.mode_c.and_then(|c| c.flight_level()),
                Some(a.flight_level.round() as i32)
            );
            seen += 1;
        }
    }
    assert!(seen > 40);
}
