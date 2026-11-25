//! R-1 (#187): every kind of bad row is reported with its line and stops the bundle; good rows
//! come through exactly. Each test starts from the real DFW row of the 2026-10-01 cycle
//! (`tests/data/apt_base_dfw.csv`) and changes only what it tests.

use nexus_aero_reference::{read_apt_base, FileError, ProblemKind};

const TEMPLATE: &str = include_str!("data/apt_base_dfw.csv");

struct Row(Vec<(String, String)>);

impl Row {
    fn dfw() -> Row {
        let mut r = csv::Reader::from_reader(TEMPLATE.as_bytes());
        let header: Vec<String> = r.headers().unwrap().iter().map(String::from).collect();
        let values: Vec<String> = r
            .records()
            .next()
            .unwrap()
            .unwrap()
            .iter()
            .map(String::from)
            .collect();
        Row(header.into_iter().zip(values).collect())
    }
    fn set(mut self, col: &str, val: &str) -> Row {
        let cell = self
            .0
            .iter_mut()
            .find(|(k, _)| k == col)
            .unwrap_or_else(|| panic!("no column {col}"));
        cell.1 = val.to_string();
        self
    }
    fn lid(self, lid: &str) -> Row {
        self.set("ARPT_ID", lid)
    }
}

fn file(rows: &[Row]) -> Vec<u8> {
    file_with(rows, csv::Terminator::Any(b'\n'))
}

fn file_with(rows: &[Row], end: csv::Terminator) -> Vec<u8> {
    let mut w = csv::WriterBuilder::new()
        .quote_style(csv::QuoteStyle::Always)
        .terminator(end)
        .from_writer(Vec::new());
    w.write_record(rows[0].0.iter().map(|(k, _)| k)).unwrap();
    for r in rows {
        w.write_record(r.0.iter().map(|(_, v)| v)).unwrap();
    }
    w.into_inner().unwrap()
}

/// The one problem in a file of a good row (line 2) and the row under test (line 3).
fn only_problem(bad: Row) -> ProblemKind {
    let reading = read_apt_base(&file(&[Row::dfw().lid("AAA"), bad])).unwrap();
    assert_eq!(reading.rows_read, 2);
    assert_eq!(reading.records.len(), 1, "the good row still reads");
    assert_eq!(reading.problems.len(), 1, "{:?}", reading.problems);
    let p = reading.problems[0].clone();
    assert_eq!(p.line, 3, "reported on the line it is on");
    assert!(
        reading.into_bundle().is_err(),
        "no bundle while a problem is open"
    );
    p.kind
}

fn malformed(bad: Row, needle: &str) {
    match only_problem(bad) {
        ProblemKind::Malformed(why) => {
            assert!(why.contains(needle), "{why:?} should mention {needle:?}")
        }
        other => panic!("expected Malformed({needle}), got {other:?}"),
    }
}

#[test]
fn good_rows_make_a_bundle_with_the_exact_values() {
    let bundle = read_apt_base(&file(&[
        Row::dfw(),
        Row::dfw()
            .lid("0J0")
            .set("ICAO_ID", "")
            .set("STATE_CODE", ""),
    ]))
    .unwrap()
    .into_bundle()
    .unwrap();
    assert_eq!(bundle.record_count, 2);
    assert_eq!(bundle.cycle_effective, "2026-10-01");
    assert_eq!(bundle.cycle_expires, "2026-10-29", "28-day cycle");
    assert_eq!(bundle.records[0].lid, "0J0", "sorted by FAA identifier");
    assert_eq!(bundle.records[0].icao, None);
    assert_eq!(bundle.records[0].state, None);
    let dfw = &bundle.records[1];
    assert_eq!(dfw.lid, "DFW");
    assert_eq!(dfw.icao.as_deref(), Some("KDFW"));
    assert_eq!(dfw.name, "DALLAS-FORT WORTH INTL");
    assert_eq!(
        (dfw.latitude_deg, dfw.longitude_deg, dfw.elevation_ft),
        (32.89723305, -97.03769472, 606.4)
    );
    assert_eq!(
        (dfw.facility_type, dfw.ownership, dfw.military, dfw.status),
        ("AIRPORT", "PUBLIC", false, "OPERATIONAL")
    );
    assert_eq!(dfw.datum, "NAD83");
}

#[test]
fn the_bundle_matches_the_schema_shape() {
    let bundle = read_apt_base(&file(&[Row::dfw()]))
        .unwrap()
        .into_bundle()
        .unwrap();
    let json: serde_json::Value = serde_json::from_str(&bundle.to_json()).unwrap();
    let schema = nexus_schemas::schema("aero.reference.v1").unwrap();
    let want: std::collections::BTreeSet<_> = schema["properties"]["records"]["items"]["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let got: std::collections::BTreeSet<_> = json["records"][0]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(got, want, "record fields are exactly the schema's");
    let want_top: std::collections::BTreeSet<_> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let got_top: std::collections::BTreeSet<_> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(got_top, want_top);
}

#[test]
fn military_ownership_is_marked_military() {
    for (code, name) in [
        ("MA", "AIR_FORCE"),
        ("MN", "NAVY"),
        ("MR", "ARMY"),
        ("CG", "COAST_GUARD"),
    ] {
        let b = read_apt_base(&file(&[Row::dfw().set("OWNERSHIP_TYPE_CODE", code)]))
            .unwrap()
            .into_bundle()
            .unwrap();
        assert_eq!(
            (b.records[0].ownership, b.records[0].military),
            (name, true),
            "{code}"
        );
    }
    let b = read_apt_base(&file(&[Row::dfw().set("OWNERSHIP_TYPE_CODE", "PR")]))
        .unwrap()
        .into_bundle()
        .unwrap();
    assert!(!b.records[0].military);
}

#[test]
fn closed_fields_are_kept_and_marked() {
    let b = read_apt_base(&file(&[
        Row::dfw().set("ARPT_STATUS", "CI"),
        Row::dfw().lid("ZZZ").set("ARPT_STATUS", "CP"),
    ]))
    .unwrap()
    .into_bundle()
    .unwrap();
    assert_eq!(
        b.records.iter().map(|r| r.status).collect::<Vec<_>>(),
        ["CLOSED_INDEFINITELY", "CLOSED_PERMANENTLY"]
    );
}

#[test]
fn duplicate_lid_names_both_lines() {
    let reading = read_apt_base(&file(&[Row::dfw(), Row::dfw().lid("AAA"), Row::dfw()])).unwrap();
    assert_eq!(reading.records.len(), 2);
    assert_eq!(reading.problems.len(), 1);
    assert_eq!(reading.problems[0].line, 4);
    assert_eq!(reading.problems[0].lid.as_deref(), Some("DFW"));
    assert_eq!(
        reading.problems[0].kind,
        ProblemKind::DuplicateLid { first_line: 2 }
    );
    assert_eq!(
        reading.problems[0].to_string(),
        "line 4 (DFW): duplicate FAA identifier, first on line 2"
    );
    assert!(reading.into_bundle().is_err());
}

#[test]
fn missing_position_is_reported() {
    assert_eq!(
        only_problem(Row::dfw().set("LAT_DECIMAL", "")),
        ProblemKind::MissingPosition
    );
    assert_eq!(
        only_problem(Row::dfw().set("LONG_DECIMAL", "")),
        ProblemKind::MissingPosition
    );
}

#[test]
fn a_dropped_minus_sign_is_caught() {
    // -97.03 → 97.03 moves DFW to western China; every range check would still pass.
    malformed(
        Row::dfw().set("LONG_DECIMAL", "97.03769472"),
        "disagrees with LONG_HEMIS",
    );
    malformed(
        Row::dfw().set("LAT_DECIMAL", "-32.89723305"),
        "disagrees with LAT_HEMIS",
    );
}

#[test]
fn a_shifted_or_cut_decimal_is_caught_by_the_degrees_column() {
    malformed(
        Row::dfw().set("LAT_DECIMAL", "3.289723305"),
        "disagrees with LAT_DEG",
    );
    malformed(
        Row::dfw().set("LONG_DECIMAL", "-9.703769472"),
        "disagrees with LONG_DEG",
    );
}

#[test]
fn out_of_range_and_unreadable_values_are_reported() {
    malformed(
        Row::dfw().set("LAT_DECIMAL", "91.0").set("LAT_DEG", "91"),
        "outside",
    );
    malformed(
        Row::dfw()
            .set("LONG_DECIMAL", "-181.5")
            .set("LONG_DEG", "181"),
        "outside",
    );
    malformed(Row::dfw().set("LAT_DECIMAL", "32,897"), "not a number");
    malformed(Row::dfw().set("LAT_DECIMAL", "NaN"), "outside");
    malformed(Row::dfw().set("ELEV", ""), "ELEV is empty");
    malformed(Row::dfw().set("ELEV", "60000"), "outside");
    malformed(Row::dfw().set("LAT_HEMIS", "X"), "LAT_HEMIS");
}

#[test]
fn unknown_codes_are_refused_not_guessed() {
    malformed(Row::dfw().set("SITE_TYPE_CODE", "S"), "SITE_TYPE_CODE");
    malformed(
        Row::dfw().set("OWNERSHIP_TYPE_CODE", "MX"),
        "OWNERSHIP_TYPE_CODE",
    );
    malformed(Row::dfw().set("ARPT_STATUS", "X"), "ARPT_STATUS");
}

#[test]
fn identifiers_and_text_are_checked() {
    malformed(Row::dfw().lid(""), "ARPT_ID");
    malformed(Row::dfw().lid("DF"), "ARPT_ID");
    malformed(Row::dfw().lid("dfw"), "ARPT_ID");
    malformed(Row::dfw().set("ICAO_ID", "KDF"), "ICAO_ID");
    malformed(Row::dfw().set("ARPT_NAME", ""), "ARPT_NAME");
    malformed(Row::dfw().set("ARPT_NAME", &"X".repeat(51)), "ARPT_NAME");
    malformed(Row::dfw().set("CITY", ""), "CITY");
    malformed(Row::dfw().set("STATE_CODE", "TEX"), "STATE_CODE");
    malformed(Row::dfw().set("COUNTRY_CODE", ""), "COUNTRY_CODE");
}

#[test]
fn a_row_from_another_cycle_is_reported() {
    assert_eq!(
        only_problem(Row::dfw().set("EFF_DATE", "2026/10/29")),
        ProblemKind::OtherCycle {
            found: "2026/10/29".into(),
            expected: "2026/10/01".into()
        }
    );
}

#[test]
fn a_bad_cycle_date_is_reported() {
    let reading = read_apt_base(&file(&[Row::dfw().set("EFF_DATE", "2026/13/01")])).unwrap();
    assert!(
        matches!(&reading.problems[0].kind, ProblemKind::Malformed(w) if w.contains("EFF_DATE"))
    );
    assert!(reading.into_bundle().is_err());
}

#[test]
fn a_short_row_is_reported_not_shifted() {
    let mut bytes = file(&[Row::dfw().lid("AAA")]);
    bytes.extend_from_slice(b"\"2026/10/01\",\"1\",\"A\",\"TX\",\"BBB\"\n");
    let reading = read_apt_base(&bytes).unwrap();
    assert_eq!(reading.records.len(), 1);
    assert_eq!(reading.problems.len(), 1);
    assert_eq!(reading.problems[0].line, 3);
    assert!(matches!(&reading.problems[0].kind, ProblemKind::Malformed(w) if w.contains("fields")));
}

#[test]
fn nothing_is_dropped_silently() {
    let rows = [
        Row::dfw(),
        Row::dfw().lid("AAA").set("LAT_DECIMAL", ""),
        Row::dfw(),
        Row::dfw().lid("BBB").set("SITE_TYPE_CODE", "?"),
        Row::dfw().lid("CCC"),
    ];
    let reading = read_apt_base(&file(&rows)).unwrap();
    let flagged: std::collections::BTreeSet<u64> =
        reading.problems.iter().map(|p| p.line).collect();
    assert_eq!(reading.rows_read, 5);
    assert_eq!(
        reading.records.len() + flagged.len(),
        reading.rows_read,
        "every row is either kept or reported"
    );
    assert_eq!(flagged.into_iter().collect::<Vec<_>>(), [3, 4, 5]);
}

#[test]
fn a_file_that_is_not_apt_base_is_refused_whole() {
    assert!(
        matches!(read_apt_base(b"A,B,C\n1,2,3\n"), Err(FileError::MissingColumns(c)) if c.contains(&"ARPT_ID"))
    );
    let header_only = TEMPLATE.lines().next().unwrap().to_string() + "\n";
    assert_eq!(
        read_apt_base(header_only.as_bytes()).unwrap_err(),
        FileError::NoRows
    );
}

#[test]
fn the_source_hash_is_of_the_bytes_read() {
    let bytes = file(&[Row::dfw()]);
    let b = read_apt_base(&bytes).unwrap().into_bundle().unwrap();
    let mut other = bytes.clone();
    other.push(b'\n');
    let b2 = read_apt_base(&other).unwrap().into_bundle().unwrap();
    assert_eq!(b.source.sha256.len(), 64);
    assert_ne!(
        b.source.sha256, b2.source.sha256,
        "any change to the file changes the recorded hash"
    );
}

#[test]
fn line_numbers_are_right_for_both_line_endings() {
    // The FAA ships CRLF. The CSV reader's own line counter is one short on CRLF; this test
    // keeps the reported lines honest for either ending.
    for end in [csv::Terminator::Any(b'\n'), csv::Terminator::CRLF] {
        let rows = [
            Row::dfw().lid("AAA"),
            Row::dfw().lid("BBB"),
            Row::dfw().lid("AAA").set("ELEV", ""),
        ];
        let reading = read_apt_base(&file_with(&rows, end)).unwrap();
        assert_eq!(reading.problems.len(), 1, "{end:?}");
        assert_eq!(
            reading.problems[0].line, 4,
            "{end:?}: third data row is line 4"
        );
        let dup = read_apt_base(&file_with(
            &[
                Row::dfw().lid("AAA"),
                Row::dfw().lid("BBB"),
                Row::dfw().lid("AAA"),
            ],
            end,
        ))
        .unwrap();
        assert_eq!(
            dup.problems[0].kind,
            ProblemKind::DuplicateLid { first_line: 2 },
            "{end:?}"
        );
        assert_eq!(dup.problems[0].line, 4, "{end:?}");
    }
}
