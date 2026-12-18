//! FD-3 (#470): the Mode 4 and Mode 5 summary from the CAT048 Reserved Expansion Field
//! (Appendix A, edition 1.13), checked against byte vectors worked out by hand from the
//! EUROCONTROL layout, not against this crate's encoder. Everything else in a Mode 5 report,
//! the PIN, national origin and mission code above all, is stepped over by its length and
//! never decoded. All data is synthetic (G-2 R-3); the "planted" values below are made up.

use nexus_asterix::cat048::{Mode4, Mode4Extended, RadarReport};
use nexus_asterix::{decode_block, encode_block, Refused, Report};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn decode_one(rec: Vec<u8>) -> Result<RadarReport, Refused> {
    decode_block(&encode_block(48, &[rec])).map(|r| match &r[0] {
        Report::Radar(x) => x.clone(),
        other => panic!("expected radar, got {other:?}"),
    })
}

/// FSPEC F1 01 01 02 (FRN 1–4 and 28) · SAC 25 SIC 201 · 3,600 s · I048/020 TYP 2 with its
/// first extension, FOE/FRI 01 (friendly) · 10 NM, 90°.
const HEAD: &str = "F1 01 01 02 19C9 070800 41 02 0A004000";

/// The synthetic PIN / national origin / mission code planted in PMN: 2B AD 1D 2E.
const PLANTED_PMN: &str = "2BAD1D2E";

/// The Reserved Expansion Field with MD5 carrying every subfield, and M4E:
///
/// ```text
///  15              LEN 21 (counts itself)
///  A0              items: MD5, M4E
///  FE              MD5 primary: SUM PMN POS GA EM1 TOS XP, FX 0
///  D4              SUM: M5, ID, M1, M3 (interrogated, authenticated ID reply)
///  2BAD1D2E        PMN  (4)  ─┐
///  123456 654321   POS  (6)   │
///  0190            GA   (2)   │ stepped over by length, never decoded
///  0123            EM1  (2)   │
///  05              TOS  (1)   │
///  00              XP   (1)  ─┘
///  06              M4E: FOE/FRI 11 (friendly), FX 0
/// ```
fn md5_full() -> String {
    format!("15 A0 FE D4 {PLANTED_PMN} 123456 654321 0190 0123 05 00 06")
}

#[test]
fn fd3_md5_summary_and_m4e_decode_to_the_appendix_values() {
    let r = decode_one(hex(&format!("{HEAD} {}", md5_full()))).unwrap();
    let m5 = r.iff.mode5.expect("Mode 5 summary");
    assert!(m5.interrogated && m5.id_authenticated && !m5.data_authenticated);
    assert!(m5.mode1_from_m5 && !m5.mode2_from_m5 && m5.mode3_from_m5 && !m5.mode_c_from_m5);
    assert!(!m5.new_format, "sent in MD5");
    assert_eq!(m5.result(), Some("AUTHENTICATED"));
    assert_eq!(r.iff.mode4, Some(Mode4::Friendly));
    assert_eq!(r.iff.mode4_extended, Some(Mode4Extended::Friendly));
}

#[test]
fn fd3_m5n_with_its_second_primary_octet_decodes() {
    // LEN 6 · M5N · primary 81 (SUM, FX) 80 (FOM) · SUM 80: interrogated, no authenticated
    // reply · FOM 1F (stepped over).
    let r = decode_one(hex(&format!("{HEAD} 06 40 81 80 80 1F"))).unwrap();
    let m5 = r.iff.mode5.unwrap();
    assert!(m5.interrogated && !m5.id_authenticated && !m5.data_authenticated);
    assert!(m5.new_format);
    assert_eq!(
        m5.result(),
        Some("NOT_AUTHENTICATED"),
        "interrogated, no authenticated reply: never friendly, never blank"
    );
    // A data reply authenticates too.
    let r = decode_one(hex(&format!("{HEAD} 04 40 80 A0"))).unwrap();
    assert_eq!(r.iff.mode5.unwrap().result(), Some("AUTHENTICATED"));
    // No Mode 5 interrogation: no summary to show.
    let r = decode_one(hex(&format!("{HEAD} 04 40 80 00"))).unwrap();
    assert_eq!(r.iff.mode5.unwrap().result(), None);
    // MD5 without its SUM subfield: nothing to show either (TOS stepped over).
    let r = decode_one(hex(&format!("{HEAD} 04 80 04 7F"))).unwrap();
    assert_eq!(r.iff.mode5, None);
}

#[test]
fn fd3_every_m4e_value() {
    for (octet, want) in [
        ("00", Mode4Extended::NoIdentification),
        ("02", Mode4Extended::PossiblyFriendly),
        ("04", Mode4Extended::ProbablyFriendly),
        ("06", Mode4Extended::Friendly),
    ] {
        let r = decode_one(hex(&format!("{HEAD} 03 20 {octet}"))).unwrap();
        assert_eq!(r.iff.mode4_extended, Some(want), "{octet}");
        assert_eq!(r.iff.mode5, None);
    }
}

#[test]
fn fd3_the_pin_national_origin_and_mission_code_never_come_out() {
    let r = decode_one(hex(&format!("{HEAD} {}", md5_full()))).unwrap();
    // Nothing the decoder hands on holds the planted bytes, in any spelling.
    let shown = format!("{r:?}").to_uppercase();
    for needle in ["2BAD", "1D2E", "11181", "7470", "43", "46"] {
        // 0x2BAD = 11181, 0x1D2E = 7470; 0x2B = 43, 0x2E = 46.
        let hit = shown
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|w| w == needle);
        assert!(!hit, "{needle} appears in {shown}");
    }
    // The encoder cannot write them back either: it has nothing to write them from.
    let again = r.encode().unwrap();
    assert!(
        !again.windows(4).any(|w| w == hex(PLANTED_PMN)),
        "re-encoded report carries no PMN"
    );
    // Changing only the planted PMN changes nothing that is decoded.
    let other = md5_full().replace(PLANTED_PMN, "00000000");
    assert_eq!(decode_one(hex(&format!("{HEAD} {other}"))).unwrap(), r);
}

#[test]
fn fd3_a_field_that_does_not_add_up_or_names_an_unread_item_is_refused() {
    let cases: [(&str, &str); 14] = [
        ("01", "RE length shorter than its items indicator"),
        ("02 00", "RE names no item"),
        (
            "03 10 00",
            "RE carries an item the edge does not read (RPC, ERR, RTC, CPC or GEN48)",
        ),
        (
            "03 08 00",
            "RE carries an item the edge does not read (RPC, ERR, RTC, CPC or GEN48)",
        ),
        (
            "03 01 00",
            "RE carries an item the edge does not read (RPC, ERR, RTC, CPC or GEN48)",
        ),
        ("04 80 81 80", "RE MD5 has one primary octet (FX set)"),
        ("03 80 00", "RE MD5 names no subfield"),
        (
            "05 40 81 02 80",
            "RE M5N second primary octet: spare bit or undefined extension",
        ),
        (
            "05 40 81 01 80",
            "RE M5N second primary octet: spare bit or undefined extension",
        ),
        ("04 40 80 81", "RE Mode 5 summary spare bit set"),
        (
            "04 40 80 40",
            "RE Mode 5 summary has a reply flag but no Mode 5 interrogation",
        ),
        ("03 20 08", "RE M4E spare bits set"),
        ("03 20 01", "RE M4E extension is not defined"),
        ("05 20 06 00 00", "RE length does not match its items"),
    ];
    for (re, why) in cases {
        assert_eq!(
            decode_one(hex(&format!("{HEAD} {re}"))),
            Err(Refused::InvalidValue(why)),
            "{re}"
        );
    }
    // LEN longer than the record: cut short.
    assert!(matches!(
        decode_one(hex(&format!("{HEAD} 09 20 06"))),
        Err(Refused::Truncated { .. })
    ));
    // A Mode 5 subfield cut short inside the field (PMN needs 4 octets).
    assert!(matches!(
        decode_one(hex(&format!("{HEAD} 05 80 40 2B AD"))),
        Err(Refused::Truncated { .. })
    ));
    // MD5 and M5N both sent, saying different things.
    assert_eq!(
        decode_one(hex(&format!("{HEAD} 06 C0 80 C0 80 80"))),
        Err(Refused::InvalidValue("RE MD5 and M5N summaries disagree"))
    );
    // Both sent and agreeing: read.
    let r = decode_one(hex(&format!("{HEAD} 06 C0 80 C0 80 C0"))).unwrap();
    assert_eq!(r.iff.mode5.unwrap().result(), Some("AUTHENTICATED"));
}

#[test]
fn fd3_one_bad_field_refuses_the_whole_block() {
    let good = hex(&format!("{HEAD} {}", md5_full()));
    let bad = hex(&format!("{HEAD} 03 10 00"));
    assert!(decode_block(&encode_block(48, &[good.clone(), bad])).is_err());
    assert_eq!(decode_block(&encode_block(48, &[good])).unwrap().len(), 1);
}

#[test]
fn fd3_the_encoder_writes_the_summary_only() {
    // From the hand vector: the encoder writes M5N-or-MD5 SUM alone and M4E, nothing else.
    let r = decode_one(hex(&format!("{HEAD} {}", md5_full()))).unwrap();
    let bytes = r.encode().unwrap();
    assert!(bytes.ends_with(&hex("05 A0 80 D4 06")), "{bytes:02X?}");
    assert_eq!(decode_one(bytes).unwrap(), r);
}
