//! R-4 (#131): the class airspace reader, on shapefiles written here (synthetic test data; the
//! real FAA file is tested in `test-harness/tests/test_r4_class_airspace.py`).

use nexus_aero_reference::airspace::{
    self, read_cls_arsp, read_shapefile, simplify, Issue, Reading, REQUIRED_FIELDS,
    SIMPLIFY_TOLERANCE_M,
};
use nexus_aero_reference::{read_apt_base, Bundle, FileError};

const FIELDS: [&str; 16] = REQUIRED_FIELDS;
const WIDTH: usize = 40;

/// One record: attributes by field name, and rings as (lon, lat).
#[derive(Clone)]
struct Rec {
    attrs: Vec<(&'static str, String)>,
    rings: Vec<Vec<(f64, f64)>>,
    deleted: bool,
    null_shape: bool,
}

/// A clockwise square (an outer ring in a shapefile) of `half` degrees around (lon, lat).
fn square(lon: f64, lat: f64, half: f64) -> Vec<(f64, f64)> {
    vec![
        (lon - half, lat - half),
        (lon - half, lat + half),
        (lon + half, lat + half),
        (lon + half, lat - half),
        (lon - half, lat - half),
    ]
}

fn class_d(ident: &str) -> Rec {
    let a = |k: &'static str, v: &str| (k, v.to_string());
    Rec {
        attrs: vec![
            a("IDENT", ident),
            a("NAME", "TEST FIELD CLASS D"),
            a("CLASS", "D"),
            a("LOCAL_TYPE", "CLASS_D"),
            a("SECTOR", ""),
            a("UPPER_DESC", "TI"),
            a("UPPER_VAL", "2500"),
            a("UPPER_UOM", "FT"),
            a("UPPER_CODE", "MSL"),
            a("LOWER_DESC", ""),
            a("LOWER_VAL", "0"),
            a("LOWER_UOM", "FT"),
            a("LOWER_CODE", "SFC"),
            a("EXCLUSION", "0"),
            a("WKHR_CODE", "H24"),
            a("WKHR_RMK", ""),
        ],
        rings: vec![square(-97.04, 32.9, 0.05)],
        deleted: false,
        null_shape: false,
    }
}

impl Rec {
    fn set(mut self, k: &'static str, v: &str) -> Rec {
        self.attrs.iter_mut().find(|(n, _)| *n == k).unwrap().1 = v.to_string();
        self
    }
    fn rings(mut self, r: Vec<Vec<(f64, f64)>>) -> Rec {
        self.rings = r;
        self
    }
}

fn be(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}
fn le(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

/// Writes a PolygonZ shapefile and its DBF, as the FAA ships them (Z all zero).
fn files(recs: &[Rec]) -> (Vec<u8>, Vec<u8>) {
    let mut body = Vec::new();
    for (n, r) in recs.iter().enumerate() {
        let mut s = Vec::new();
        if r.null_shape {
            s.extend(le(0));
        } else {
            let pts: Vec<(f64, f64)> = r.rings.concat();
            s.extend(le(15));
            for v in [-180.0f64, -90.0, 180.0, 90.0] {
                s.extend(v.to_le_bytes());
            }
            s.extend(le(r.rings.len() as u32));
            s.extend(le(pts.len() as u32));
            let mut start = 0;
            for ring in &r.rings {
                s.extend(le(start));
                start += ring.len() as u32;
            }
            for (x, y) in &pts {
                s.extend(x.to_le_bytes());
                s.extend(y.to_le_bytes());
            }
            s.extend([0u8; 16]);
            s.extend(vec![0u8; 8 * pts.len()]);
        }
        body.extend(be(n as u32 + 1));
        body.extend(be((s.len() / 2) as u32));
        body.extend(s);
    }
    let mut shp = Vec::new();
    shp.extend(be(9994));
    shp.extend([0u8; 20]);
    shp.extend(be(((100 + body.len()) / 2) as u32));
    shp.extend(le(1000));
    shp.extend(le(15));
    shp.extend([0u8; 64]);
    shp.extend(body);

    let header_len = 32 + 32 * FIELDS.len() + 1;
    let record_len = 1 + WIDTH * FIELDS.len();
    let mut dbf = vec![0x03, 126, 9, 30];
    dbf.extend(le(recs.len() as u32));
    dbf.extend((header_len as u16).to_le_bytes());
    dbf.extend((record_len as u16).to_le_bytes());
    dbf.extend([0u8; 20]);
    for f in FIELDS {
        let mut d = [0u8; 32];
        d[..f.len()].copy_from_slice(f.as_bytes());
        d[11] = b'C';
        d[16] = WIDTH as u8;
        dbf.extend(d);
    }
    dbf.push(0x0D);
    for r in recs {
        dbf.push(if r.deleted { b'*' } else { b' ' });
        for f in FIELDS {
            let v = &r.attrs.iter().find(|(n, _)| *n == f).unwrap().1;
            let mut cell = format!("{v:<WIDTH$}").into_bytes();
            cell.truncate(WIDTH);
            dbf.extend(cell);
        }
    }
    dbf.push(0x1A);
    (shp, dbf)
}

fn read(recs: &[Rec]) -> Reading {
    let (shp, dbf) = files(recs);
    read_shapefile(&shp, &dbf).unwrap()
}

fn only_problem(rec: Rec) -> String {
    let r = read(&[class_d("DFW"), rec]);
    assert_eq!(r.problems.len(), 1, "{:?}", r.problems);
    assert_eq!(r.problems[0].record, 2, "the record number is reported");
    assert_eq!(r.airspace.len(), 1, "the good record is still read");
    r.problems[0].why.clone()
}

const APT: &str = "EFF_DATE,SITE_TYPE_CODE,STATE_CODE,ARPT_ID,CITY,COUNTRY_CODE,ARPT_NAME,\
OWNERSHIP_TYPE_CODE,LAT_HEMIS,LAT_DECIMAL,LONG_HEMIS,LONG_DECIMAL,ELEV,ARPT_STATUS,ICAO_ID,\
LAT_DEG,LONG_DEG\n2026/10/29,A,TX,DFW,DALLAS-FORT WORTH,US,DALLAS-FORT WORTH INTL,PU,N,\
32.89680556,W,-97.03769444,607.1,O,KDFW,32,97\n";

fn cls(eff: &str, rows: &[(&str, &str)]) -> Vec<u8> {
    let mut s = String::from(
        "\"EFF_DATE\",\"SITE_NO\",\"SITE_TYPE_CODE\",\"STATE_CODE\",\"ARPT_ID\",\"CITY\",\
         \"COUNTRY_CODE\",\"CLASS_B_AIRSPACE\",\"CLASS_C_AIRSPACE\",\"CLASS_D_AIRSPACE\",\
         \"CLASS_E_AIRSPACE\",\"AIRSPACE_HRS\",\"REMARK\"\n",
    );
    for (lid, class) in rows {
        let f = |c: &str| if class.contains(c) { "Y" } else { "" };
        s += &format!(
            "\"{eff}\",\"1.\",\"A\",\"TX\",\"{lid}\",\"X\",\"US\",\"{}\",\"{}\",\"{}\",\"\",\"\",\"\"\n",
            f("B"),
            f("C"),
            f("D")
        );
    }
    s.into_bytes()
}

fn register() -> Bundle {
    read_apt_base(APT.as_bytes())
        .unwrap()
        .into_bundle()
        .unwrap()
}

#[test]
fn records_are_read_with_their_exact_values() {
    let b = class_d("DFW")
        .set("CLASS", "B")
        .set("LOCAL_TYPE", "CLASS_B")
        .set("SECTOR", "AREA E")
        .set("LOWER_DESC", "ANI")
        .set("LOWER_VAL", "3000")
        .set("LOWER_CODE", "MSL")
        .set("UPPER_DESC", "TNI")
        .set("UPPER_VAL", "11000")
        .set("WKHR_CODE", "NOTAM")
        .set("WKHR_RMK", "Legal description references NOTAM");
    let e = class_d("DFW")
        .set("CLASS", "E")
        .set("LOCAL_TYPE", "CLASS_E2");
    let r = read(&[class_d("DFW"), b, e, class_d("DFW").set("EXCLUSION", "1")]);
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    assert_eq!(r.records_read, 4);
    assert_eq!(
        r.other_classes.get("E"),
        Some(&1),
        "class E is counted, not carried"
    );
    let ids: Vec<&str> = r.airspace.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, ["DFW-B-01", "DFW-D-01", "DFW-D-02"]);

    let d = &r.airspace[1];
    assert_eq!(
        (d.class, d.ident.as_deref(), d.source_record),
        ("D", Some("DFW"), 1)
    );
    assert_eq!(
        (d.floor.ft, d.floor.reference, d.floor.inclusive),
        (0, "SFC", true)
    );
    assert_eq!(
        (d.ceiling.ft, d.ceiling.reference, d.ceiling.inclusive),
        (2500, "MSL", true)
    );
    assert_eq!(
        (d.hours, d.exclusion, d.sector.as_deref()),
        ("CONTINUOUS", false, None)
    );
    assert_eq!(
        d.rings[0].points,
        vec![
            [-97.09, 32.85],
            [-97.09, 32.95],
            [-96.99, 32.95],
            [-96.99, 32.85],
            [-97.09, 32.85]
        ],
        "points are [longitude, latitude], closed"
    );
    assert!(!d.rings[0].hole);

    let b = &r.airspace[0];
    assert_eq!(b.sector.as_deref(), Some("AREA E"));
    assert_eq!(
        (b.floor.ft, b.floor.reference, b.floor.inclusive),
        (3000, "MSL", false)
    );
    assert_eq!((b.ceiling.ft, b.ceiling.inclusive), (11000, false));
    assert_eq!(b.hours, "BY_NOTAM");
    assert_eq!(
        b.hours_remark.as_deref(),
        Some("Legal description references NOTAM")
    );
    assert!(r.airspace[2].exclusion);
}

#[test]
fn a_hole_is_marked_by_its_winding() {
    let mut hole = square(-97.04, 32.9, 0.01);
    hole.reverse(); // counter-clockwise
    let r = read(&[class_d("DFW").rings(vec![square(-97.04, 32.9, 0.05), hole])]);
    let rings = &r.airspace[0].rings;
    assert_eq!((rings[0].hole, rings[1].hole), (false, true));
    let mut only_hole = square(-97.04, 32.9, 0.05);
    only_hole.reverse();
    assert!(only_problem(class_d("DFW").rings(vec![only_hole])).contains("no outer ring"));
}

#[test]
fn unclosed_and_broken_rings_are_reported_never_dropped() {
    let mut open = square(-97.04, 32.9, 0.05);
    open.pop();
    open.push((-97.09, 32.86));
    assert!(only_problem(class_d("DFW").rings(vec![open])).contains("ring 1: not closed"));
    let tri = vec![(-97.0, 32.0), (-97.0, 32.1), (-97.0, 32.0)];
    assert!(only_problem(class_d("DFW").rings(vec![tri])).contains("at least 4"));
    let mut far = square(-97.04, 32.9, 0.05);
    far[1] = (-197.0, 32.95);
    assert!(only_problem(class_d("DFW").rings(vec![far])).contains("point 2"));
    let mut nan = square(-97.04, 32.9, 0.05);
    nan[2] = (f64::NAN, 32.95);
    assert!(only_problem(class_d("DFW").rings(vec![nan])).contains("not a position"));
    let flat = vec![(-97.0, 32.0), (-97.0, 32.1), (-97.0, 32.2), (-97.0, 32.0)];
    assert!(only_problem(class_d("DFW").rings(vec![flat])).contains("no area"));
    // The second ring of a record is checked too, and named.
    let mut open2 = square(-97.04, 32.9, 0.01);
    open2.pop();
    let p = only_problem(class_d("DFW").rings(vec![square(-97.04, 32.9, 0.05), open2]));
    assert!(p.contains("ring 2"), "{p}");
    let mut null = class_d("DFW");
    null.null_shape = true;
    assert!(only_problem(null).contains("null shape"));
}

#[test]
fn bad_limits_and_codes_are_reported_not_guessed() {
    let cases = [
        (class_d("DFW").set("UPPER_VAL", "-9998"), "UPPER_VAL -9998"),
        (
            class_d("DFW").set("UPPER_VAL", "25O0"),
            "not a whole number",
        ),
        (
            class_d("DFW").set("LOWER_VAL", "1500.5"),
            "not a whole number",
        ),
        (class_d("DFW").set("UPPER_UOM", "FL"), "not FT"),
        (
            class_d("DFW").set("LOWER_CODE", "AGL"),
            "unknown LOWER_CODE",
        ),
        (class_d("DFW").set("UPPER_DESC", "AA"), "unknown UPPER_DESC"),
        (class_d("DFW").set("LOWER_DESC", "TI"), "unknown LOWER_DESC"),
        (
            class_d("DFW")
                .set("LOWER_VAL", "2500")
                .set("LOWER_CODE", "MSL"),
            "is not below ceiling",
        ),
        (class_d("DFW").set("EXCLUSION", "Y"), "EXCLUSION"),
        (
            class_d("DFW").set("WKHR_CODE", "SR-SS"),
            "unknown WKHR_CODE",
        ),
        (class_d("DFW").set("NAME", ""), "NAME is empty"),
        (
            class_d("DFW").set("IDENT", "KDFW1"),
            "not an airport identifier",
        ),
        (class_d("DFW").set("CLASS", ""), "CLASS is empty"),
    ];
    for (rec, want) in cases {
        let p = only_problem(rec);
        assert!(p.contains(want), "{p:?} should say {want:?}");
    }
}

#[test]
fn a_shifted_row_is_caught_by_the_second_class_column() {
    // A row whose columns slid one place (the CLASS column holding the next field's value, or a
    // class that disagrees with LOCAL_TYPE) is refused, not read with the wrong floor.
    let p = only_problem(class_d("DFW").set("LOCAL_TYPE", "CLASS_C"));
    assert!(p.contains("LOCAL_TYPE"), "{p}");
}

#[test]
fn a_deleted_attribute_row_is_reported() {
    let mut del = class_d("DAL");
    del.deleted = true;
    assert!(only_problem(del).contains("deleted"));
}

#[test]
fn nothing_is_dropped_silently() {
    let mut open = square(-97.04, 32.9, 0.05);
    open.pop();
    let recs = [
        class_d("DFW"),
        class_d("DAL").set("UPPER_UOM", "M"),
        class_d("ADS").rings(vec![open]),
        class_d("AFW")
            .set("CLASS", "E")
            .set("LOCAL_TYPE", "CLASS_E4"),
        class_d("FTW"),
    ];
    let r = read(&recs);
    let other: usize = r.other_classes.values().sum();
    assert_eq!(r.airspace.len() + other + r.problems.len(), r.records_read);
    assert_eq!(r.records_read, recs.len());
}

#[test]
fn a_record_with_no_ident_is_kept_and_listed() {
    let r = read(&[class_d(""), class_d("<Null>")]);
    assert!(r.problems.is_empty());
    let ids: Vec<&str> = r.airspace.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, ["R1-D-01", "R2-D-01"]);
    assert!(r.airspace.iter().all(|a| a.ident.is_none()));
    assert_eq!(
        r.issues,
        vec![
            Issue::NoIdent {
                record: 1,
                name: "TEST FIELD CLASS D".into()
            },
            Issue::NoIdent {
                record: 2,
                name: "TEST FIELD CLASS D".into()
            }
        ]
    );
}

#[test]
fn files_that_do_not_pair_or_are_cut_are_refused_whole() {
    let (shp, dbf) = files(&[class_d("DFW"), class_d("DAL")]);
    let (shp1, dbf1) = files(&[class_d("DFW")]);
    assert!(
        matches!(read_shapefile(&shp, &dbf1), Err(FileError::Unreadable(w)) if w.contains("more records"))
    );
    assert!(
        matches!(read_shapefile(&shp1, &dbf), Err(FileError::Unreadable(w)) if w.contains("pair"))
    );
    assert!(
        matches!(read_shapefile(&shp[..shp.len() - 8], &dbf), Err(FileError::Unreadable(w)) if w.contains("cut short"))
    );
    let mut points = shp.clone();
    points[32..36].copy_from_slice(&1u32.to_le_bytes());
    assert!(
        matches!(read_shapefile(&points, &dbf), Err(FileError::Unreadable(w)) if w.contains("not a polygon"))
    );
    let mut renumbered = shp.clone();
    renumbered[100..104].copy_from_slice(&7u32.to_be_bytes());
    assert!(
        matches!(read_shapefile(&renumbered, &dbf), Err(FileError::Unreadable(w)) if w.contains("numbered 7"))
    );
    assert!(read_shapefile(b"not a shapefile", &dbf).is_err());
    let mut no_class = dbf.clone();
    let at = 32 + 32 * 2; // the CLASS field descriptor
    no_class[at..at + 5].copy_from_slice(b"KLASS");
    assert!(
        matches!(read_shapefile(&shp, &no_class), Err(FileError::MissingColumns(c)) if c == vec!["CLASS"])
    );
}

/// Distance in metres from `p` to the nearest segment of `ring` (local flat projection).
fn to_ring(p: (f64, f64), ring: &[[f64; 2]]) -> f64 {
    let kx = 111_320.0 * p.1.to_radians().cos();
    let m = |q: (f64, f64)| (q.0 * kx, q.1 * 111_132.0);
    ring.windows(2)
        .map(|w| {
            let (a, b, c) = (m(p), m((w[0][0], w[0][1])), m((w[1][0], w[1][1])));
            let (dx, dy) = (c.0 - b.0, c.1 - b.1);
            let t = (((a.0 - b.0) * dx + (a.1 - b.1) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
            ((a.0 - b.0 - t * dx).powi(2) + (a.1 - b.1 - t * dy).powi(2)).sqrt()
        })
        .fold(f64::INFINITY, f64::min)
}

/// A clockwise circle of `r_nm` around DFW with a vertex every `step_m`, as the FAA densifies.
fn circle(r_nm: f64, n: usize) -> Vec<(f64, f64)> {
    let (lon0, lat0): (f64, f64) = (-97.0377, 32.8968);
    let r = r_nm * 1852.0;
    let mut p: Vec<(f64, f64)> = (0..n)
        .map(|i| {
            let a = -(i as f64) / n as f64 * std::f64::consts::TAU;
            (
                lon0 + r * a.cos() / (111_320.0 * lat0.to_radians().cos()),
                lat0 + r * a.sin() / 111_132.0,
            )
        })
        .collect();
    p.push(p[0]);
    p
}

#[test]
fn simplified_rings_stay_within_the_tolerance_of_every_published_vertex() {
    let published = circle(4.4, 3000); // a Class D circle, a vertex every ~17 m
    let r = read(&[class_d("DFW").rings(vec![published.clone()])]);
    let stored = &r.airspace[0].rings[0].points;
    assert!(
        stored.len() < published.len() / 4,
        "{} points kept",
        stored.len()
    );
    assert_eq!(stored.first(), stored.last(), "still closed");
    let worst = published
        .iter()
        .map(|&p| to_ring(p, stored))
        .fold(0.0, f64::max);
    // The tolerance, plus the 7-decimal rounding (at most 1.1 cm).
    assert!(
        worst <= SIMPLIFY_TOLERANCE_M + 0.012,
        "worst vertex {worst} m from the ring"
    );
    assert_eq!(r.airspace[0].source_points, published.len());
    assert_eq!(
        (r.points_read, r.points_stored),
        (published.len(), stored.len())
    );
}

#[test]
fn a_real_corner_or_bump_is_never_simplified_away() {
    // A 2 m notch in a straight edge is more than the 1 m tolerance: it stays.
    let mut p = vec![(-97.0, 32.0)];
    for i in 1..100 {
        p.push((-97.0, 32.0 + i as f64 * 0.001));
    }
    let notch = 2.0 / (111_320.0 * 32.05f64.to_radians().cos());
    p[50].0 += notch;
    p.extend([(-96.9, 32.1), (-96.9, 32.0), (-97.0, 32.0)]);
    let kept = simplify(&p, SIMPLIFY_TOLERANCE_M);
    assert!(kept.contains(&p[50]), "the 2 m notch is kept");
    for c in [(-97.0, 32.0), (-96.9, 32.1), (-96.9, 32.0)] {
        assert!(kept.contains(&c), "corner {c:?} kept");
    }
}

#[test]
fn the_cycle_comes_from_cls_arsp_and_must_be_the_registers() {
    let r = read(&[class_d("DFW")]);
    let mut b = register();
    let stale = read_cls_arsp(&cls("2026/10/01", &[("DFW", "D")])).unwrap();
    let before = b.clone();
    let p = b.add_airspace(r, &stale).unwrap_err();
    assert!(
        p[0].why
            .contains("cycle 2026-10-01, the register is cycle 2026-10-29"),
        "{}",
        p[0]
    );
    assert_eq!(b, before, "a refused add changes nothing");

    let ok = read_cls_arsp(&cls("2026/10/29", &[("DFW", "D")])).unwrap();
    let report = b.add_airspace(read(&[class_d("DFW")]), &ok).unwrap();
    assert!(report.issues.is_empty(), "{:?}", report.issues);
    assert_eq!(b.airspace_count, Some(1));
    let src = b.airspace_source.as_ref().unwrap();
    assert_eq!(src.cycle_file_sha256, ok.sha256);
    assert_eq!(src.simplify_tolerance_m, SIMPLIFY_TOLERANCE_M);

    let mixed = cls("2026/10/29", &[("DFW", "D")]);
    let mut mixed = String::from_utf8(mixed).unwrap();
    mixed +=
        "\"2026/10/01\",\"2.\",\"A\",\"TX\",\"DAL\",\"X\",\"US\",\"\",\"\",\"Y\",\"\",\"\",\"\"\n";
    assert!(
        read_cls_arsp(mixed.as_bytes()).is_err(),
        "a file mixing cycles is refused"
    );
}

#[test]
fn any_problem_builds_no_airspace() {
    let mut b = register();
    let before = b.clone();
    let r = read(&[class_d("DFW"), class_d("DAL").set("UPPER_UOM", "M")]);
    let p = b
        .add_airspace(
            r,
            &read_cls_arsp(&cls("2026/10/29", &[("DFW", "D")])).unwrap(),
        )
        .unwrap_err();
    assert_eq!(p.len(), 1);
    assert_eq!(
        p[0].to_string(),
        "airspace record 2 (DAL): UPPER_UOM \"M\" is not FT"
    );
    assert_eq!(b, before);
}

#[test]
fn flags_and_polygons_that_do_not_agree_are_listed() {
    let mut b = register();
    let table = read_cls_arsp(&cls("2026/10/29", &[("DFW", "B"), ("DAL", "BD")])).unwrap();
    let r = read(&[class_d("DFW"), class_d("DAL")]);
    let report = b.add_airspace(r, &table).unwrap();
    assert_eq!(
        report.issues,
        vec![
            Issue::FlaggedNoPolygon {
                lid: "DAL".into(),
                class: "B"
            },
            Issue::FlaggedNoPolygon {
                lid: "DFW".into(),
                class: "B"
            },
            Issue::PolygonNotFlagged {
                ident: "DFW".into(),
                class: "D"
            },
        ]
    );
    assert_eq!(b.airspace_count, Some(2), "listed, never held back");
}

#[test]
fn the_airspace_matches_the_schema_shape() {
    let mut b = register();
    b.add_airspace(
        read(&[class_d("DFW")]),
        &read_cls_arsp(&cls("2026/10/29", &[("DFW", "D")])).unwrap(),
    )
    .unwrap();
    let json: serde_json::Value = serde_json::from_str(&b.to_json()).unwrap();
    let schema = nexus_schemas::schema("aero.reference.v1").unwrap();
    let keys = |v: &serde_json::Value| -> std::collections::BTreeSet<String> {
        v.as_object().unwrap().keys().cloned().collect()
    };
    let req = |v: &serde_json::Value| -> std::collections::BTreeSet<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect()
    };
    let item = &schema["properties"]["airspace"]["items"];
    assert_eq!(keys(&json["airspace"][0]), req(&item["required"]));
    assert_eq!(
        keys(&json["airspace_source"]),
        req(&schema["properties"]["airspace_source"]["required"])
    );
    assert_eq!(
        keys(&json["airspace"][0]["floor"]),
        req(&schema["$defs"]["limit"]["required"])
    );
    let _ = airspace::CLASSES;
}
