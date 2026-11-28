//! R-5 (#132): IATA display labels joined from OurAirports, display only.
//!
//! The register rows start from the real DFW row (`data/apt_base_dfw.csv`) with only the keys
//! changed. `data/ourairports_extract.csv` holds six real rows of OurAirports `airports.csv`
//! (public domain). Rows marked SYNTHETIC below are made up for the failure cases.

use nexus_aero_reference::iata::{join, read_ourairports, Issue, Row as OaRow};
use nexus_aero_reference::{read_apt_base, Aerodrome, FileError};

const TEMPLATE: &str = include_str!("data/apt_base_dfw.csv");
const EXTRACT: &[u8] = include_bytes!("data/ourairports_extract.csv");

/// Register fields from the DFW template: (LID, ICAO).
fn register(fields: &[(&str, &str)]) -> Vec<Aerodrome> {
    let mut lines = TEMPLATE.lines();
    let header = lines.next().unwrap();
    let dfw = lines.next().unwrap();
    let mut out = format!("{header}\n");
    for (lid, icao) in fields {
        out += &dfw
            .replacen("\"DFW\"", &format!("\"{lid}\""), 1)
            .replace("\"KDFW\"", &format!("\"{icao}\""));
        out += "\n";
    }
    let r = read_apt_base(out.as_bytes()).unwrap();
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    r.records
}

fn oa(line: u64, ident: &str, country: &str, icao: &str, iata: &str, local: &str) -> OaRow {
    let o = |s: &str| (!s.is_empty()).then(|| s.to_string());
    OaRow {
        line,
        ident: ident.into(),
        country: country.into(),
        icao: o(icao),
        iata: o(iata),
        local: o(local),
    }
}

fn label(recs: &[Aerodrome], lid: &str) -> Option<String> {
    recs.iter()
        .find(|a| a.lid == lid)
        .unwrap()
        .iata_label
        .clone()
}

#[test]
fn real_rows_join_by_icao_or_by_lid() {
    let (rows, sha) = read_ourairports(EXTRACT).unwrap();
    assert_eq!(rows.len(), 6);
    assert_eq!(sha.len(), 64);
    // KDFW, KDAL by ICAO; 0TE7 (LBJ Ranch, no ICAO) by its LID: its IATA is JCY, not its LID.
    // GKY: OurAirports has no IATA code for it. T67: not in the extract at all.
    let mut recs = register(&[
        ("DFW", "KDFW"),
        ("DAL", "KDAL"),
        ("0TE7", ""),
        ("GKY", "KGKY"),
        ("T67", ""),
    ]);
    let r = join(&mut recs, &rows, &sha);
    assert_eq!(label(&recs, "DFW").as_deref(), Some("DFW"));
    assert_eq!(label(&recs, "DAL").as_deref(), Some("DAL"));
    assert_eq!(label(&recs, "0TE7").as_deref(), Some("JCY"));
    assert_eq!(label(&recs, "GKY"), None);
    assert_eq!(label(&recs, "T67"), None);
    assert_eq!((r.labelled, r.unlabelled), (3, 2));
    // AFW and FTW are in the extract but not in this register: reported, not lost.
    let unmatched: Vec<_> = r
        .issues
        .iter()
        .filter_map(|i| match i {
            Issue::Unmatched { code, .. } => Some(code.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(unmatched, vec!["AFW", "FTW"]);
    assert_eq!(r.issues.len(), 2);
}

#[test]
fn nothing_but_the_label_comes_from_ourairports() {
    let (rows, sha) = read_ourairports(EXTRACT).unwrap();
    let before = register(&[("DFW", "KDFW"), ("0TE7", "")]);
    let mut after = before.clone();
    join(&mut after, &rows, &sha);
    for (b, a) in before.iter().zip(&after) {
        let mut a = a.clone();
        a.iata_label = None;
        assert_eq!(&a, b, "position, name and keys stay the register's own");
    }
}

#[test]
fn conflicting_codes_leave_the_label_off_and_are_reported() {
    // SYNTHETIC: one row by ICAO says DFW, another by LID says XDF.
    let rows = vec![
        oa(2, "KDFW", "US", "KDFW", "DFW", ""),
        oa(3, "SYN1", "US", "", "XDF", "DFW"),
    ];
    let mut recs = register(&[("DFW", "KDFW")]);
    let r = join(&mut recs, &rows, "0".repeat(64).as_str());
    assert_eq!(label(&recs, "DFW"), None);
    assert_eq!(
        r.issues,
        vec![Issue::Conflict {
            lid: "DFW".into(),
            codes: vec!["DFW".into(), "XDF".into()],
            lines: vec![2, 3]
        }]
    );
}

#[test]
fn one_code_on_two_fields_labels_neither() {
    // SYNTHETIC: two rows give two fields the same IATA code.
    let rows = vec![
        oa(2, "KDFW", "US", "KDFW", "DFW", ""),
        oa(3, "KDAL", "US", "KDAL", "DFW", ""),
    ];
    let mut recs = register(&[("DFW", "KDFW"), ("DAL", "KDAL")]);
    let r = join(&mut recs, &rows, "0".repeat(64).as_str());
    assert_eq!((label(&recs, "DFW"), label(&recs, "DAL")), (None, None));
    assert_eq!(
        r.issues,
        vec![Issue::SharedCode {
            code: "DFW".into(),
            lids: vec!["DFW".into(), "DAL".into()]
        }]
    );
}

#[test]
fn a_lid_matches_only_in_its_own_country_and_bad_codes_are_ignored() {
    // SYNTHETIC: a Canadian row with local code DAL, and malformed IATA codes.
    let rows = vec![
        oa(2, "CDAL", "CA", "", "YDL", "DAL"),
        oa(3, "KDAL", "US", "KDAL", "dal", ""),
        oa(4, "KDFW", "US", "KDFW", "DFWX", ""),
    ];
    let mut recs = register(&[("DAL", "KDAL"), ("DFW", "KDFW")]);
    let r = join(&mut recs, &rows, "0".repeat(64).as_str());
    assert_eq!((label(&recs, "DAL"), label(&recs, "DFW")), (None, None));
    assert!(
        matches!(
            &r.issues[..],
            [
                Issue::Malformed { line: 3, .. },
                Issue::Malformed { line: 4, .. }
            ]
        ),
        "{:?}",
        r.issues
    );
}

#[test]
fn a_file_that_is_not_ourairports_is_refused_whole() {
    assert!(matches!(
        read_ourairports(b"ident,name\nKDFW,x\n"),
        Err(FileError::MissingColumns(_))
    ));
    let header = std::str::from_utf8(EXTRACT)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .to_string();
    assert_eq!(
        read_ourairports(format!("{header}\n").as_bytes()),
        Err(FileError::NoRows)
    );
}

#[test]
fn the_bundle_says_display_only_and_where_labels_came_from() {
    let (rows, sha) = read_ourairports(EXTRACT).unwrap();
    let mut b = read_apt_base(TEMPLATE.as_bytes())
        .unwrap()
        .into_bundle()
        .unwrap();
    assert!(
        !b.to_json().contains("labels_source"),
        "no labels joined: no source named"
    );
    b.add_iata_labels(&rows, &sha);
    let v: serde_json::Value = serde_json::from_str(&b.to_json()).unwrap();
    assert_eq!(v["records"][0]["iata_label"], "DFW");
    assert_eq!(v["labels_source"]["use"], "DISPLAY_ONLY");
    assert_eq!(v["labels_source"]["sha256"], sha);
    let schema: serde_json::Value = serde_json::from_str(
        nexus_schemas::ALL
            .iter()
            .find(|(id, _)| *id == "aero.reference.v1")
            .unwrap()
            .1,
    )
    .unwrap();
    let rec = &schema["properties"]["records"]["items"];
    assert!(rec["properties"]["iata_label"]["description"]
        .as_str()
        .unwrap()
        .contains("Never a key"));
    // Every record says whether it has a label (null when not); the keys stay LID and ICAO.
    assert!(rec["required"]
        .as_array()
        .unwrap()
        .iter()
        .any(|k| k == "iata_label"));
    assert_eq!(
        rec["properties"]["lid"]["description"],
        "FAA location identifier: the primary key"
    );
}

/// The whole real OurAirports file, when given (NAD_OURAIRPORTS_CSV). Run locally; CI has no
/// network to fetch it.
#[test]
fn the_full_real_file_reads() {
    let Ok(path) = std::env::var("NAD_OURAIRPORTS_CSV") else {
        return;
    };
    let bytes = std::fs::read(&path).unwrap();
    let (rows, _) = read_ourairports(&bytes).unwrap();
    let us_iata = rows
        .iter()
        .filter(|r| r.country == "US" && r.iata.is_some())
        .count();
    assert!(
        rows.len() > 50_000 && us_iata > 1_000,
        "{} rows, {us_iata} US with IATA",
        rows.len()
    );
    let mut recs = register(&[("DFW", "KDFW"), ("DAL", "KDAL"), ("0TE7", "")]);
    let (rows, sha) = read_ourairports(&bytes).unwrap();
    join(&mut recs, &rows, &sha);
    assert_eq!(
        recs.iter()
            .map(|a| a.iata_label.clone().unwrap_or_default())
            .collect::<Vec<_>>(),
        ["DFW", "DAL", "JCY"]
    );
}
