//! R-4 (#131): Class B, C and D airspace from the FAA NASR class airspace shapefile (FR-1.4,
//! ADR-005).
//!
//! ```text
//!  Class_Airspace.shp + .dbf (NASR Additional_Data/Shape_Files)   CLS_ARSP.csv (same cycle)
//!        │ one polygon per record, one attribute row per record          │ EFF_DATE, ARPT_ID,
//!        │ CLASS, floor, ceiling, sector, hours                          │ CLASS_B/C/D flags
//!        ▼                                                               ▼
//!  read_shapefile(): every record checked ──problem──► listed by record number, no bundle
//!        │ B, C and D kept (E counted, not carried)       read_cls_arsp(): its cycle must be
//!        │ rings simplified to within 1 m, 7 decimals      the bundle's cycle ──► else refused
//!        ▼                                                               │
//!  Bundle.airspace ◄──────────── cross-check: flags with no polygon and polygons with no flag
//!                                 are listed for a person to look at (shared Class B areas,
//!                                 e.g. DAL under the Dallas Class B, are expected here)
//! ```
//!
//! The same rule as R-1: **report every bad record with its number, never drop one silently, and
//! build no bundle while any problem is open.** The shapefile carries no date of its own, so the
//! cycle comes from `CLS_ARSP.csv` of the same NASR release, which must match the register's.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use serde::Serialize;
use sha2::{Digest, Sha256};
use time::Date;

use crate::FileError;

/// The classes carried. Class E is counted but not carried (R-4 scope: B, C and D).
pub const CLASSES: [&str; 3] = ["B", "C", "D"];

/// Rings are simplified so that every vertex the FAA published lies within this distance of
/// the stored ring (Douglas-Peucker; vertices are only dropped, never moved). The FAA densifies
/// arcs to a vertex every ~18 m (median); 1 m keeps the boundary and cuts the points ~13 times.
pub const SIMPLIFY_TOLERANCE_M: f64 = 1.0;

/// Stored coordinates are rounded to this many decimals: at most 1.1 cm.
pub const COORD_DECIMALS: i32 = 7;

/// Attribute columns this reader needs. A DBF without any of them is refused as a whole.
pub const REQUIRED_FIELDS: [&str; 16] = [
    "IDENT",
    "NAME",
    "CLASS",
    "LOCAL_TYPE",
    "SECTOR",
    "UPPER_DESC",
    "UPPER_VAL",
    "UPPER_UOM",
    "UPPER_CODE",
    "LOWER_DESC",
    "LOWER_VAL",
    "LOWER_UOM",
    "LOWER_CODE",
    "EXCLUSION",
    "WKHR_CODE",
    "WKHR_RMK",
];

/// Columns read from `CLS_ARSP.csv`.
pub const CLS_ARSP_COLUMNS: [&str; 5] = [
    "EFF_DATE",
    "ARPT_ID",
    "CLASS_B_AIRSPACE",
    "CLASS_C_AIRSPACE",
    "CLASS_D_AIRSPACE",
];

/// Highest altitude value accepted, in feet.
pub const MAX_ALTITUDE_FT: i64 = 60_000;

/// A floor or ceiling.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Limit {
    pub ft: i64,
    /// `SFC` (above the surface) or `MSL` (above mean sea level).
    pub reference: &'static str,
    /// Whether the altitude itself is inside the airspace (`TI`/blank) or not (`TNI`/`ANI`).
    pub inclusive: bool,
}

/// One ring, as `[longitude, latitude]` pairs in degrees (NAD83), first point repeated last.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Ring {
    /// A hole cut out of the area (counter-clockwise in the shapefile); outer rings are false.
    pub hole: bool,
    pub points: Vec<[f64; 2]>,
}

/// One airspace volume: one shapefile record.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Airspace {
    /// `<ident>-<class>-<nn>`, in shapefile order within the ident and class. Unique, sorted.
    pub id: String,
    /// The airport the FAA files it under; null where the FAA gives none.
    pub ident: Option<String>,
    pub name: String,
    pub class: &'static str,
    pub sector: Option<String>,
    pub floor: Limit,
    pub ceiling: Limit,
    /// An area cut out of the class airspace (e.g. a VFR corridor), not part of it.
    pub exclusion: bool,
    /// `CONTINUOUS`, `BY_NOTAM` or `SEE_REMARK`.
    pub hours: &'static str,
    pub hours_remark: Option<String>,
    pub rings: Vec<Ring>,
    /// Record number in the shapefile read (1-based), so a person can find it.
    pub source_record: u32,
    /// Vertices in the shapefile record, before simplification.
    pub source_points: usize,
}

/// A problem with one record.
#[derive(Debug, Clone, PartialEq)]
pub struct Problem {
    /// 1-based shapefile record; 0 for the file or the cross-check file as a whole.
    pub record: u32,
    pub ident: Option<String>,
    pub why: String,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ident = self.ident.as_deref().unwrap_or("?");
        if self.record == 0 {
            write!(f, "airspace: {}", self.why)
        } else {
            write!(f, "airspace record {} ({ident}): {}", self.record, self.why)
        }
    }
}

/// Something a person should look at. None of these stop the bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Issue {
    /// A record with no airport identifier (kept, with a null ident).
    NoIdent { record: u32, name: String },
    /// `CLS_ARSP.csv` says the field has this class, but no polygon is filed under it. Normal
    /// for fields under another airport's Class B (DAL under DFW) — check the rest.
    FlaggedNoPolygon { lid: String, class: &'static str },
    /// A polygon is filed under a field that `CLS_ARSP.csv` does not flag for that class.
    PolygonNotFlagged { ident: String, class: &'static str },
}

impl fmt::Display for Issue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Issue::NoIdent { record, name } => {
                write!(f, "record {record} ({name}): no airport identifier")
            }
            Issue::FlaggedNoPolygon { lid, class } => {
                write!(
                    f,
                    "{lid}: CLS_ARSP says class {class}, no polygon filed under it"
                )
            }
            Issue::PolygonNotFlagged { ident, class } => {
                write!(
                    f,
                    "{ident}: class {class} polygon, CLS_ARSP does not flag it"
                )
            }
        }
    }
}

/// Where the airspace came from, recorded in the bundle.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AirspaceSource {
    pub publication: &'static str,
    pub file: &'static str,
    pub sha256: String,
    pub dbf_sha256: String,
    /// The same-release file that dates the shapefile.
    pub cycle_file: &'static str,
    pub cycle_file_sha256: String,
    pub licence: &'static str,
    pub datum: &'static str,
    pub simplify_tolerance_m: f64,
    pub coordinate_decimals: i32,
    pub records_read: usize,
    pub points_read: usize,
    pub points_stored: usize,
}

/// Everything read from the shapefile.
#[derive(Debug)]
pub struct Reading {
    pub shp_sha256: String,
    pub dbf_sha256: String,
    /// B, C and D volumes that passed every check, sorted by id.
    pub airspace: Vec<Airspace>,
    pub problems: Vec<Problem>,
    pub issues: Vec<Issue>,
    /// Records read, all classes. `kept + other classes + records with problems = read`.
    pub records_read: usize,
    /// Records of a class not carried, by class.
    pub other_classes: BTreeMap<String, usize>,
    pub points_read: usize,
    pub points_stored: usize,
}

/// `CLS_ARSP.csv`: the cycle, and which classes each field is flagged for.
#[derive(Debug)]
pub struct ClassTable {
    pub cycle_effective: Date,
    pub sha256: String,
    pub flags: BTreeMap<String, BTreeSet<&'static str>>,
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Read `CLS_ARSP.csv`. Every row must carry the same EFF_DATE.
pub fn read_cls_arsp(bytes: &[u8]) -> Result<ClassTable, FileError> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .from_reader(bytes);
    let headers = rdr
        .headers()
        .map_err(|e| FileError::Unreadable(e.to_string()))?
        .clone();
    let col: HashMap<&str, usize> = headers.iter().enumerate().map(|(i, h)| (h, i)).collect();
    let missing: Vec<&'static str> = CLS_ARSP_COLUMNS
        .iter()
        .copied()
        .filter(|c| !col.contains_key(c))
        .collect();
    if !missing.is_empty() {
        return Err(FileError::MissingColumns(missing));
    }
    let mut cycle: Option<String> = None;
    let mut flags: BTreeMap<String, BTreeSet<&'static str>> = BTreeMap::new();
    for (n, row) in rdr.records().enumerate() {
        let row = row.map_err(|e| FileError::Unreadable(format!("CLS_ARSP: {e}")))?;
        let get = |c: &str| row.get(col[c]).unwrap_or("").trim();
        let eff = get("EFF_DATE");
        match &cycle {
            None => cycle = Some(eff.to_string()),
            Some(c) if c != eff => {
                return Err(FileError::Unreadable(format!(
                    "CLS_ARSP line {}: cycle {eff}, file is cycle {c}",
                    n + 2
                )))
            }
            Some(_) => {}
        }
        for class in CLASSES {
            match get(&format!("CLASS_{class}_AIRSPACE")) {
                "Y" => {
                    flags
                        .entry(get("ARPT_ID").to_string())
                        .or_default()
                        .insert(class);
                }
                "" | "N" => {}
                other => {
                    return Err(FileError::Unreadable(format!(
                        "CLS_ARSP line {}: CLASS_{class}_AIRSPACE {other:?} is not Y",
                        n + 2
                    )))
                }
            }
        }
    }
    let cycle = cycle.ok_or(FileError::NoRows)?;
    let cycle_effective = crate::parse_eff_date(&cycle).ok_or_else(|| {
        FileError::Unreadable(format!("CLS_ARSP EFF_DATE {cycle:?} is not YYYY/MM/DD"))
    })?;
    Ok(ClassTable {
        cycle_effective,
        sha256: sha256_hex(bytes),
        flags,
    })
}

// ---------------------------------------------------------------------------------------------
// Shapefile (ESRI whitepaper, 1998) and dBASE III reading. Written here rather than taken from
// a crate: the format is small, and every byte read is checked against the file's own lengths.

const SHP_CODE: u32 = 9994;
const SHP_VERSION: u32 = 1000;
const POLYGON: u32 = 5;
const POLYGON_Z: u32 = 15;
const POLYGON_M: u32 = 25;

fn be_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn le_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn le_f64(b: &[u8], at: usize) -> Option<f64> {
    Some(f64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

struct Field {
    name: String,
    offset: usize,
    len: usize,
}

struct Dbf<'a> {
    bytes: &'a [u8],
    header_len: usize,
    record_len: usize,
    records: usize,
    fields: Vec<Field>,
}

fn read_dbf(bytes: &[u8]) -> Result<Dbf<'_>, FileError> {
    let bad = |why: &str| FileError::Unreadable(format!("DBF: {why}"));
    if bytes.len() < 33 || bytes[0] & 0x07 != 0x03 {
        return Err(bad("not a dBASE III file"));
    }
    let records = le_u32(bytes, 4).ok_or_else(|| bad("short header"))? as usize;
    let header_len = u16::from_le_bytes([bytes[8], bytes[9]]) as usize;
    let record_len = u16::from_le_bytes([bytes[10], bytes[11]]) as usize;
    let mut fields = Vec::new();
    let mut at = 32;
    let mut offset = 1; // byte 0 of each record is the deletion flag
    loop {
        let d = bytes
            .get(at..at + 32)
            .ok_or_else(|| bad("field list runs past the header"))?;
        if d[0] == 0x0D {
            break;
        }
        let name = String::from_utf8_lossy(&d[..11])
            .trim_end_matches('\0')
            .to_string();
        let len = d[16] as usize;
        fields.push(Field { name, offset, len });
        offset += len;
        at += 32;
        if at >= header_len {
            return Err(bad("field list runs past the header"));
        }
    }
    if offset != record_len {
        return Err(bad(&format!(
            "fields add up to {offset} bytes, records are {record_len}"
        )));
    }
    if bytes.len() < header_len + records * record_len {
        return Err(bad(&format!(
            "{records} records of {record_len} bytes do not fit in {} bytes",
            bytes.len()
        )));
    }
    let missing: Vec<&'static str> = REQUIRED_FIELDS
        .iter()
        .copied()
        .filter(|f| !fields.iter().any(|x| x.name == *f))
        .collect();
    if !missing.is_empty() {
        return Err(FileError::MissingColumns(missing));
    }
    Ok(Dbf {
        bytes,
        header_len,
        record_len,
        records,
        fields,
    })
}

impl Dbf<'_> {
    fn row(&self, i: usize) -> &[u8] {
        let at = self.header_len + i * self.record_len;
        &self.bytes[at..at + self.record_len]
    }
    /// The trimmed text of one field (dBASE text is Latin-1).
    fn get(&self, row: &[u8], name: &str) -> String {
        let f = self
            .fields
            .iter()
            .find(|f| f.name == name)
            .expect("required field");
        row[f.offset..f.offset + f.len]
            .iter()
            .map(|&b| b as char)
            .collect::<String>()
            .trim()
            .to_string()
    }
}

/// One shape record as read: its parts, each a list of (lon, lat).
struct Shape {
    parts: Vec<Vec<(f64, f64)>>,
    points: usize,
}

/// Read the shapefile and its attribute table. `Err` only when a file as a whole is unusable;
/// record problems are returned in [`Reading::problems`].
pub fn read_shapefile(shp: &[u8], dbf_bytes: &[u8]) -> Result<Reading, FileError> {
    let bad = |why: String| FileError::Unreadable(format!("SHP: {why}"));
    if shp.len() < 100 || be_u32(shp, 0) != Some(SHP_CODE) || le_u32(shp, 28) != Some(SHP_VERSION) {
        return Err(bad("not an ESRI shapefile".into()));
    }
    let declared = be_u32(shp, 24).unwrap_or(0) as usize * 2;
    if declared != shp.len() {
        return Err(bad(format!(
            "header says {declared} bytes, file is {} (cut short or padded)",
            shp.len()
        )));
    }
    let shape_type = le_u32(shp, 32).unwrap_or(0);
    if ![POLYGON, POLYGON_Z, POLYGON_M].contains(&shape_type) {
        return Err(bad(format!(
            "shape type {shape_type} is not a polygon type"
        )));
    }
    let dbf = read_dbf(dbf_bytes)?;

    let mut reading = Reading {
        shp_sha256: sha256_hex(shp),
        dbf_sha256: sha256_hex(dbf_bytes),
        airspace: Vec::new(),
        problems: Vec::new(),
        issues: Vec::new(),
        records_read: 0,
        other_classes: BTreeMap::new(),
        points_read: 0,
        points_stored: 0,
    };
    let mut at = 100;
    let mut n = 0usize;
    while at < shp.len() {
        let number = be_u32(shp, at).ok_or_else(|| bad(format!("record header at byte {at}")))?;
        let len = be_u32(shp, at + 4).ok_or_else(|| bad(format!("record header at byte {at}")))?
            as usize
            * 2;
        n += 1;
        if number as usize != n {
            return Err(bad(format!("record {n} is numbered {number}")));
        }
        let body = shp
            .get(at + 8..at + 8 + len)
            .ok_or_else(|| bad(format!("record {n} runs past the end of the file")))?;
        at += 8 + len;
        if n > dbf.records {
            return Err(FileError::Unreadable(format!(
                "SHP has more records than the DBF's {}",
                dbf.records
            )));
        }
        reading.records_read += 1;
        let row = dbf.row(n - 1);
        record(&mut reading, n as u32, body, shape_type, &dbf, row);
    }
    if n != dbf.records {
        return Err(FileError::Unreadable(format!(
            "SHP has {n} records, DBF has {}: they must pair one to one",
            dbf.records
        )));
    }
    if n == 0 {
        return Err(FileError::NoRows);
    }

    // Ids: <ident>-<class>-<nn> in record order; a record with no ident uses R<record>.
    let mut seq: HashMap<(String, &'static str), u32> = HashMap::new();
    for a in &mut reading.airspace {
        let key = a
            .ident
            .clone()
            .unwrap_or_else(|| format!("R{}", a.source_record));
        let k = seq.entry((key.clone(), a.class)).or_default();
        *k += 1;
        a.id = format!("{key}-{}-{:02}", a.class, k);
    }
    reading.airspace.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(reading)
}

fn record(reading: &mut Reading, n: u32, body: &[u8], file_type: u32, dbf: &Dbf, row: &[u8]) {
    let class_text = dbf.get(row, "CLASS");
    let raw_ident = dbf.get(row, "IDENT");
    let ident = match raw_ident.as_str() {
        "" | "<Null>" => None,
        s => Some(s.to_string()),
    };
    let mut problem = |why: String| {
        reading.problems.push(Problem {
            record: n,
            ident: ident.clone(),
            why,
        })
    };
    if row[0] == b'*' {
        problem("attribute row is marked deleted".into());
        return;
    }
    let class = match CLASSES.iter().find(|c| **c == class_text) {
        Some(c) => *c,
        None => {
            if class_text.is_empty() {
                problem("CLASS is empty".into());
            } else {
                *reading.other_classes.entry(class_text).or_default() += 1;
            }
            return;
        }
    };
    let local = dbf.get(row, "LOCAL_TYPE");
    if local != format!("CLASS_{class}") {
        // A second column for the same fact: a shifted or mixed-up row is caught here.
        problem(format!("LOCAL_TYPE {local:?} disagrees with CLASS {class}"));
        return;
    }
    if let Some(id) = &ident {
        if !(3..=4).contains(&id.len())
            || !id
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            problem(format!("IDENT {id:?} is not an airport identifier"));
            return;
        }
    }
    let name = dbf.get(row, "NAME");
    if name.is_empty() {
        problem("NAME is empty".into());
        return;
    }
    let floor = match limit(dbf, row, "LOWER", &["", "ANI"]) {
        Ok(l) => l,
        Err(why) => return problem(why),
    };
    let ceiling = match limit(dbf, row, "UPPER", &["TI", "TNI"]) {
        Ok(l) => l,
        Err(why) => return problem(why),
    };
    if floor.reference == ceiling.reference && floor.ft >= ceiling.ft {
        return problem(format!(
            "floor {} ft {} is not below ceiling {} ft {}",
            floor.ft, floor.reference, ceiling.ft, ceiling.reference
        ));
    }
    let exclusion = match dbf.get(row, "EXCLUSION").as_str() {
        "0" => false,
        "1" => true,
        other => return problem(format!("EXCLUSION {other:?} is not 0 or 1")),
    };
    let hours = match dbf.get(row, "WKHR_CODE").as_str() {
        "H24" => "CONTINUOUS",
        "NOTAM" => "BY_NOTAM",
        "RMK" => "SEE_REMARK",
        other => return problem(format!("unknown WKHR_CODE {other:?}")),
    };
    let shape = match read_shape(body, file_type) {
        Ok(s) => s,
        Err(why) => return problem(why),
    };
    let mut rings = Vec::new();
    for (k, part) in shape.parts.iter().enumerate() {
        match ring(part) {
            Ok(r) => rings.push(r),
            Err(why) => return problem(format!("ring {}: {why}", k + 1)),
        }
    }
    if !rings.iter().any(|r| !r.hole) {
        return problem("no outer ring (every ring winds as a hole)".into());
    }
    if ident.is_none() {
        reading.issues.push(Issue::NoIdent {
            record: n,
            name: name.clone(),
        });
    }
    let opt = |s: String| if s.is_empty() { None } else { Some(s) };
    reading.points_read += shape.points;
    reading.points_stored += rings.iter().map(|r| r.points.len()).sum::<usize>();
    reading.airspace.push(Airspace {
        id: String::new(),
        ident,
        name,
        class,
        sector: opt(dbf.get(row, "SECTOR")),
        floor,
        ceiling,
        exclusion,
        hours,
        hours_remark: opt(dbf.get(row, "WKHR_RMK")),
        rings,
        source_record: n,
        source_points: shape.points,
    });
}

/// `<side>_DESC`, `_VAL`, `_UOM` and `_CODE` as one limit.
fn limit(dbf: &Dbf, row: &[u8], side: &str, descs: &[&str]) -> Result<Limit, String> {
    let desc = dbf.get(row, &format!("{side}_DESC"));
    if !descs.contains(&desc.as_str()) {
        return Err(format!("unknown {side}_DESC {desc:?}"));
    }
    let val = dbf.get(row, &format!("{side}_VAL"));
    let ft: i64 = val
        .parse()
        .map_err(|_| format!("{side}_VAL {val:?} is not a whole number"))?;
    if !(0..=MAX_ALTITUDE_FT).contains(&ft) {
        return Err(format!("{side}_VAL {ft} is outside 0..{MAX_ALTITUDE_FT}"));
    }
    let uom = dbf.get(row, &format!("{side}_UOM"));
    if uom != "FT" {
        return Err(format!("{side}_UOM {uom:?} is not FT"));
    }
    let reference = match dbf.get(row, &format!("{side}_CODE")).as_str() {
        "SFC" => "SFC",
        "MSL" => "MSL",
        other => return Err(format!("unknown {side}_CODE {other:?}")),
    };
    Ok(Limit {
        ft,
        reference,
        inclusive: matches!(desc.as_str(), "" | "TI"),
    })
}

/// A polygon record: type, box, part and point counts, part starts, points (Z and M ignored).
fn read_shape(body: &[u8], file_type: u32) -> Result<Shape, String> {
    let t = le_u32(body, 0).ok_or("empty record")?;
    if t == 0 {
        return Err("null shape (no geometry)".into());
    }
    if t != file_type {
        return Err(format!("shape type {t}, file is type {file_type}"));
    }
    let short = || "record shorter than its counts say".to_string();
    let nparts = le_u32(body, 36).ok_or_else(short)? as usize;
    let npoints = le_u32(body, 40).ok_or_else(short)? as usize;
    if nparts == 0 || npoints == 0 {
        return Err("no parts or no points".into());
    }
    let pts_at = 44 + 4 * nparts;
    if body.len() < pts_at + 16 * npoints {
        return Err(short());
    }
    let mut starts = Vec::with_capacity(nparts + 1);
    for k in 0..nparts {
        starts.push(le_u32(body, 44 + 4 * k).ok_or_else(short)? as usize);
    }
    starts.push(npoints);
    if starts[0] != 0 || starts.windows(2).any(|w| w[0] >= w[1]) {
        return Err("part starts are not increasing from 0".into());
    }
    let parts = starts
        .windows(2)
        .map(|w| {
            (w[0]..w[1])
                .map(|i| {
                    let at = pts_at + 16 * i;
                    (le_f64(body, at).unwrap(), le_f64(body, at + 8).unwrap())
                })
                .collect()
        })
        .collect();
    Ok(Shape {
        parts,
        points: npoints,
    })
}

/// Shoelace sum in degrees (sign only): negative = clockwise = outer ring in a shapefile.
fn signed_area(p: &[(f64, f64)]) -> f64 {
    p.windows(2)
        .map(|w| w[0].0 * w[1].1 - w[1].0 * w[0].1)
        .sum::<f64>()
        / 2.0
}

fn ring(p: &[(f64, f64)]) -> Result<Ring, String> {
    for (i, &(x, y)) in p.iter().enumerate() {
        if !x.is_finite()
            || !y.is_finite()
            || !(-180.0..=180.0).contains(&x)
            || !(-90.0..=90.0).contains(&y)
        {
            return Err(format!("point {} ({x}, {y}) is not a position", i + 1));
        }
    }
    if p.len() < 4 {
        return Err(format!("{} points; a ring needs at least 4", p.len()));
    }
    if p[0] != p[p.len() - 1] {
        return Err(format!(
            "not closed: starts at ({}, {}), ends at ({}, {})",
            p[0].0,
            p[0].1,
            p[p.len() - 1].0,
            p[p.len() - 1].1
        ));
    }
    let area = signed_area(p);
    if area == 0.0 {
        return Err("encloses no area".into());
    }
    let hole = area > 0.0;
    let mut kept = simplify(p, SIMPLIFY_TOLERANCE_M);
    let r = |v: f64| {
        let s = 10f64.powi(COORD_DECIMALS);
        (v * s).round() / s
    };
    let mut points: Vec<[f64; 2]> = kept.drain(..).map(|(x, y)| [r(x), r(y)]).collect();
    points.dedup();
    // Simplifying must never change what the ring is. If it would (too few points left, or the
    // winding flips), keep every published vertex instead.
    let as_pairs: Vec<(f64, f64)> = points.iter().map(|q| (q[0], q[1])).collect();
    if points.len() < 4 || (signed_area(&as_pairs) > 0.0) != hole {
        points = p.iter().map(|&(x, y)| [r(x), r(y)]).collect();
        points.dedup();
    }
    Ok(Ring { hole, points })
}

/// Metres per degree of latitude, and of longitude at the equator (WGS84/GRS80 mean values).
const M_PER_DEG_LAT: f64 = 111_132.0;
const M_PER_DEG_LON: f64 = 111_320.0;

/// Douglas-Peucker on a closed ring in a local flat projection (the ring's mean latitude).
/// Returns a closed ring whose dropped vertices all lie within `tol_m` of it.
pub fn simplify(p: &[(f64, f64)], tol_m: f64) -> Vec<(f64, f64)> {
    let n = p.len();
    if n <= 4 {
        return p.to_vec();
    }
    let lat0 = p.iter().map(|q| q.1).sum::<f64>() / n as f64;
    let kx = M_PER_DEG_LON * lat0.to_radians().cos();
    let xy: Vec<(f64, f64)> = p
        .iter()
        .map(|&(x, y)| (x * kx, y * M_PER_DEG_LAT))
        .collect();
    // A closed ring's two ends are the same point: split it at the vertex farthest from them.
    let far = (1..n - 1)
        .max_by(|&a, &b| dist2(xy[a], xy[0]).total_cmp(&dist2(xy[b], xy[0])))
        .unwrap();
    let mut keep = vec![false; n];
    keep[0] = true;
    keep[far] = true;
    keep[n - 1] = true;
    let mut stack = vec![(0, far), (far, n - 1)];
    while let Some((a, b)) = stack.pop() {
        let mut worst = (0.0f64, 0usize);
        for i in a + 1..b {
            let d = seg_dist(xy[i], xy[a], xy[b]);
            if d > worst.0 {
                worst = (d, i);
            }
        }
        if worst.0 > tol_m {
            keep[worst.1] = true;
            stack.push((a, worst.1));
            stack.push((worst.1, b));
        }
    }
    p.iter()
        .zip(keep)
        .filter_map(|(q, k)| k.then_some(*q))
        .collect()
}

fn dist2(a: (f64, f64), b: (f64, f64)) -> f64 {
    (a.0 - b.0).powi(2) + (a.1 - b.1).powi(2)
}

/// Distance from `p` to the segment `a`-`b` (not the infinite line), in projected metres.
pub(crate) fn seg_dist(p: (f64, f64), a: (f64, f64), b: (f64, f64)) -> f64 {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let len2 = dx * dx + dy * dy;
    let t = if len2 == 0.0 {
        0.0
    } else {
        (((p.0 - a.0) * dx + (p.1 - a.1) * dy) / len2).clamp(0.0, 1.0)
    };
    dist2(p, (a.0 + t * dx, a.1 + t * dy)).sqrt()
}

/// What adding airspace to a bundle found.
#[derive(Debug)]
pub struct Report {
    pub by_class: BTreeMap<&'static str, usize>,
    pub issues: Vec<Issue>,
}

/// The cross-check between polygons and `CLS_ARSP.csv` flags (listed, never blocking).
pub fn cross_check(airspace: &[Airspace], table: &ClassTable) -> Vec<Issue> {
    let mut filed: BTreeMap<&str, BTreeSet<&'static str>> = BTreeMap::new();
    for a in airspace {
        if let Some(i) = &a.ident {
            filed.entry(i).or_default().insert(a.class);
        }
    }
    let mut out = Vec::new();
    for (lid, classes) in &table.flags {
        for c in classes {
            if !filed.get(lid.as_str()).is_some_and(|f| f.contains(c)) {
                out.push(Issue::FlaggedNoPolygon {
                    lid: lid.clone(),
                    class: c,
                });
            }
        }
    }
    for (ident, classes) in &filed {
        for c in classes {
            if !table.flags.get(*ident).is_some_and(|f| f.contains(c)) {
                out.push(Issue::PolygonNotFlagged {
                    ident: ident.to_string(),
                    class: c,
                });
            }
        }
    }
    out
}
