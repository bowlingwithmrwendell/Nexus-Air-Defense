//! R-1 (#128): the US aerodrome register (FR-1.4, ADR-005).
//!
//! Reads the FAA NASR `APT_BASE.csv` (one 28-day cycle) into an `aero.reference.v1` bundle.
//! This runs on the internet side, before the bundle is signed and carried across the air gap
//! (R-2). The rule for bad data is: **report it with its line, never drop it silently, and build
//! no bundle while any problem is open.** A register with a missing or shifted airfield is worse
//! than no new register, because the last good cycle stays in use (ADR-005 section 5).

pub mod airspace;
pub mod iata;

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use serde::Serialize;
use sha2::{Digest, Sha256};
use time::{Date, Duration, Month};

/// NASR cycles are 28 days long.
pub const CYCLE_DAYS: i64 = 28;

/// Columns this reader needs. A file without any of them is refused as a whole.
pub const REQUIRED_COLUMNS: [&str; 17] = [
    "EFF_DATE",
    "SITE_TYPE_CODE",
    "STATE_CODE",
    "ARPT_ID",
    "CITY",
    "COUNTRY_CODE",
    "ARPT_NAME",
    "OWNERSHIP_TYPE_CODE",
    "LAT_HEMIS",
    "LAT_DECIMAL",
    "LONG_HEMIS",
    "LONG_DECIMAL",
    "ELEV",
    "ARPT_STATUS",
    "ICAO_ID",
    "LAT_DEG",
    "LONG_DEG",
];

/// One aerodrome, as `aero.reference.v1` stores it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Aerodrome {
    pub lid: String,
    pub icao: Option<String>,
    pub name: String,
    pub city: String,
    pub state: Option<String>,
    pub country: String,
    pub facility_type: &'static str,
    pub ownership: &'static str,
    pub military: bool,
    pub status: &'static str,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    pub datum: &'static str,
    pub elevation_ft: f64,
    /// R-5: the IATA code, for display next to the field only. Never a key, never used to
    /// find a field or in any safety logic (ADR-005). From OurAirports; null when it has none.
    pub iata_label: Option<String>,
}

/// What is wrong with one row.
#[derive(Debug, Clone, PartialEq)]
pub enum ProblemKind {
    /// A value is missing, unreadable, out of range or an unknown code.
    Malformed(String),
    /// The same FAA identifier appears again; the first one is on `first_line`.
    DuplicateLid { first_line: u64 },
    /// No reference-point latitude or longitude.
    MissingPosition,
    /// The row belongs to a different cycle from the first row.
    OtherCycle { found: String, expected: String },
}

/// A problem with one row of the file, with its line number (the header is line 1).
#[derive(Debug, Clone, PartialEq)]
pub struct Problem {
    pub line: u64,
    pub lid: Option<String>,
    pub kind: ProblemKind,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let lid = self.lid.as_deref().unwrap_or("?");
        match &self.kind {
            ProblemKind::Malformed(why) => {
                write!(f, "line {} ({lid}): malformed: {why}", self.line)
            }
            ProblemKind::DuplicateLid { first_line } => {
                write!(
                    f,
                    "line {} ({lid}): duplicate FAA identifier, first on line {first_line}",
                    self.line
                )
            }
            ProblemKind::MissingPosition => {
                write!(f, "line {} ({lid}): missing position", self.line)
            }
            ProblemKind::OtherCycle { found, expected } => {
                write!(
                    f,
                    "line {} ({lid}): cycle {found}, file is cycle {expected}",
                    self.line
                )
            }
        }
    }
}

/// The file cannot be read at all.
#[derive(Debug, PartialEq)]
pub enum FileError {
    MissingColumns(Vec<&'static str>),
    NoRows,
    Unreadable(String),
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FileError::MissingColumns(c) => {
                write!(f, "not an APT_BASE file: missing columns {}", c.join(", "))
            }
            FileError::NoRows => write!(f, "APT_BASE file has no aerodrome rows"),
            FileError::Unreadable(why) => write!(f, "APT_BASE file unreadable: {why}"),
        }
    }
}

impl std::error::Error for FileError {}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Source {
    pub publication: &'static str,
    pub file: &'static str,
    pub sha256: String,
    pub licence: &'static str,
}

/// An `aero.reference.v1` bundle.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Bundle {
    pub schema_version: &'static str,
    pub cycle_effective: String,
    pub cycle_expires: String,
    pub source: Source,
    pub record_count: usize,
    pub records: Vec<Aerodrome>,
    /// R-5: where the IATA display labels came from, if they were joined.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels_source: Option<iata::LabelsSource>,
    /// R-4: where the Class B, C and D airspace came from, if it was added.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub airspace_source: Option<airspace::AirspaceSource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub airspace_count: Option<usize>,
    /// R-4: Class B, C and D volumes, sorted by id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub airspace: Option<Vec<airspace::Airspace>>,
}

impl Bundle {
    /// R-5: puts IATA display labels on the records (OurAirports `airports.csv`), records
    /// where they came from, and returns what the join could not do.
    pub fn add_iata_labels(&mut self, rows: &[iata::Row], sha256: &str) -> iata::Report {
        let report = iata::join(&mut self.records, rows, sha256);
        self.labels_source = Some(report.source());
        report
    }

    /// R-4: adds the Class B, C and D airspace. Refused, changing nothing, while the shapefile
    /// has any problem or `CLS_ARSP.csv` is from another cycle than this bundle.
    pub fn add_airspace(
        &mut self,
        reading: airspace::Reading,
        table: &airspace::ClassTable,
    ) -> Result<airspace::Report, Vec<airspace::Problem>> {
        let mut problems = reading.problems;
        let cycle = iso(table.cycle_effective);
        if cycle != self.cycle_effective {
            problems.insert(
                0,
                airspace::Problem {
                    record: 0,
                    ident: None,
                    why: format!(
                        "CLS_ARSP.csv is cycle {cycle}, the register is cycle {}: the shapefile \
                         carries no date, so it is taken from the same release only",
                        self.cycle_effective
                    ),
                },
            );
        }
        if reading.airspace.is_empty() && problems.is_empty() {
            problems.push(airspace::Problem {
                record: 0,
                ident: None,
                why: "no Class B, C or D records".into(),
            });
        }
        if !problems.is_empty() {
            return Err(problems);
        }
        let mut issues = reading.issues;
        issues.extend(airspace::cross_check(&reading.airspace, table));
        let mut by_class = BTreeMap::new();
        for a in &reading.airspace {
            *by_class.entry(a.class).or_default() += 1;
        }
        self.airspace_source = Some(airspace::AirspaceSource {
            publication: "FAA NASR 28-day subscription",
            file: "Class_Airspace.shp",
            sha256: reading.shp_sha256,
            dbf_sha256: reading.dbf_sha256,
            cycle_file: "CLS_ARSP.csv",
            cycle_file_sha256: table.sha256.clone(),
            licence: "Public domain (FAA digital products)",
            datum: "NAD83",
            simplify_tolerance_m: airspace::SIMPLIFY_TOLERANCE_M,
            coordinate_decimals: airspace::COORD_DECIMALS,
            records_read: reading.records_read,
            points_read: reading.points_read,
            points_stored: reading.points_stored,
        });
        self.airspace_count = Some(reading.airspace.len());
        self.airspace = Some(reading.airspace);
        Ok(airspace::Report { by_class, issues })
    }

    /// Compact JSON (R-4): with airspace, indenting every point made the file four times larger.
    /// A person reads the summary nasr-bundle prints, not the bundle file.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("bundle serialises")
    }
}

/// Everything read from one file: the good rows, and every problem with its line.
#[derive(Debug)]
pub struct Reading {
    pub cycle_effective: Option<Date>,
    pub sha256: String,
    pub records: Vec<Aerodrome>,
    pub problems: Vec<Problem>,
    /// Data rows read, good or not. `records + rows with problems = rows_read` (no silent drops).
    pub rows_read: usize,
}

impl Reading {
    /// The bundle, or the problems that stop it. No bundle is built while any problem is open.
    pub fn into_bundle(self) -> Result<Bundle, Vec<Problem>> {
        if !self.problems.is_empty() {
            return Err(self.problems);
        }
        let effective = self
            .cycle_effective
            .expect("rows read without problems have a cycle");
        let mut records = self.records;
        records.sort_by(|a, b| a.lid.cmp(&b.lid));
        Ok(Bundle {
            schema_version: "1.0.0",
            cycle_effective: iso(effective),
            cycle_expires: iso(effective + Duration::days(CYCLE_DAYS)),
            source: Source {
                publication: "FAA NASR 28-day subscription",
                file: "APT_BASE.csv",
                sha256: self.sha256,
                licence: "Public domain (FAA digital products)",
            },
            record_count: records.len(),
            records,
            labels_source: None,
            airspace_source: None,
            airspace_count: None,
            airspace: None,
        })
    }

    /// Counts for the summary a person checks before signing (R-2).
    pub fn counts(&self) -> BTreeMap<String, usize> {
        let mut c = BTreeMap::new();
        for r in &self.records {
            *c.entry(format!("type {}", r.facility_type)).or_default() += 1;
            *c.entry(format!("ownership {}", r.ownership)).or_default() += 1;
            *c.entry(format!("status {}", r.status)).or_default() += 1;
            if r.icao.is_some() {
                *c.entry("with ICAO code".to_string()).or_default() += 1;
            }
        }
        c
    }
}

fn iso(d: Date) -> String {
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

/// Read one `APT_BASE.csv`. `Err` only when the file as a whole is unusable; row problems are
/// returned in [`Reading::problems`].
pub fn read_apt_base(bytes: &[u8]) -> Result<Reading, FileError> {
    let sha256 = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(bytes);
    let headers = rdr
        .byte_headers()
        .map_err(|e| FileError::Unreadable(e.to_string()))?
        .clone();
    let col: HashMap<&[u8], usize> = headers.iter().enumerate().map(|(i, h)| (h, i)).collect();
    let missing: Vec<&'static str> = REQUIRED_COLUMNS
        .iter()
        .copied()
        .filter(|c| !col.contains_key(c.as_bytes()))
        .collect();
    if !missing.is_empty() {
        return Err(FileError::MissingColumns(missing));
    }
    let idx = |name: &str| col[name.as_bytes()];
    let width = headers.len();

    let mut reading = Reading {
        cycle_effective: None,
        sha256,
        records: Vec::new(),
        problems: Vec::new(),
        rows_read: 0,
    };
    let mut cycle_text: Option<String> = None;
    let mut seen: HashMap<String, u64> = HashMap::new();

    // Line numbers are counted here from byte offsets, not taken from the CSV reader: on the
    // CRLF line endings the FAA ships, the reader marks a row as starting on the "\n" left over
    // from the line before, so its count is one short (found by the real-file test). Step past
    // any line-ending bytes first; a row never starts with one.
    let mut counted = (0usize, 1u64); // (byte offset, line number at that offset)
    let mut line_at = |byte: u64| -> u64 {
        let mut byte = (byte as usize).min(bytes.len());
        while byte < bytes.len() && (bytes[byte] == b'\r' || bytes[byte] == b'\n') {
            byte += 1;
        }
        if byte >= counted.0 {
            counted.1 += bytes[counted.0..byte]
                .iter()
                .filter(|&&b| b == b'\n')
                .count() as u64;
            counted.0 = byte;
        }
        counted.1
    };

    let mut row = csv::ByteRecord::new();
    loop {
        match rdr.read_byte_record(&mut row) {
            Ok(false) => break,
            Ok(true) => {}
            Err(e) => {
                // A broken quote can swallow the rest of the file: stop and say where.
                let line = e.position().map(|p| line_at(p.byte())).unwrap_or(0);
                reading.rows_read += 1;
                reading.problems.push(Problem {
                    line,
                    lid: None,
                    kind: ProblemKind::Malformed(format!("unreadable CSV: {e}")),
                });
                break;
            }
        }
        reading.rows_read += 1;
        let line = row.position().map(|p| line_at(p.byte())).unwrap_or(0);
        let get = |name: &str| -> Result<&str, String> {
            let raw = row.get(idx(name)).unwrap_or(b"");
            std::str::from_utf8(raw)
                .map(str::trim)
                .map_err(|_| format!("{name} is not text"))
        };
        let lid = get("ARPT_ID")
            .ok()
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let problem = |kind| Problem {
            line,
            lid: lid.clone(),
            kind,
        };

        if row.len() != width {
            reading
                .problems
                .push(problem(ProblemKind::Malformed(format!(
                    "{} fields, header has {width}",
                    row.len()
                ))));
            continue;
        }

        // Cycle: every row must carry the same EFF_DATE.
        match get("EFF_DATE") {
            Ok(eff) => match &cycle_text {
                None => match parse_eff_date(eff) {
                    Some(d) => {
                        cycle_text = Some(eff.to_string());
                        reading.cycle_effective = Some(d);
                    }
                    None => {
                        reading
                            .problems
                            .push(problem(ProblemKind::Malformed(format!(
                                "EFF_DATE {eff:?} is not YYYY/MM/DD"
                            ))));
                        continue;
                    }
                },
                Some(expected) if expected != eff => {
                    reading.problems.push(problem(ProblemKind::OtherCycle {
                        found: eff.to_string(),
                        expected: expected.clone(),
                    }));
                    continue;
                }
                Some(_) => {}
            },
            Err(why) => {
                reading.problems.push(problem(ProblemKind::Malformed(why)));
                continue;
            }
        }

        match parse_row(&get) {
            Ok(rec) => {
                if let Some(first) = seen.get(&rec.lid) {
                    reading
                        .problems
                        .push(problem(ProblemKind::DuplicateLid { first_line: *first }));
                } else {
                    seen.insert(rec.lid.clone(), line);
                    reading.records.push(rec);
                }
            }
            Err(kind) => reading.problems.push(problem(kind)),
        }
    }

    if reading.rows_read == 0 {
        return Err(FileError::NoRows);
    }
    Ok(reading)
}

fn parse_eff_date(s: &str) -> Option<Date> {
    let mut p = s.split('/');
    let (y, m, d) = (
        p.next()?.parse().ok()?,
        p.next()?.parse::<u8>().ok()?,
        p.next()?.parse().ok()?,
    );
    if p.next().is_some() {
        return None;
    }
    Date::from_calendar_date(y, Month::try_from(m).ok()?, d).ok()
}

fn parse_row<'a>(get: &dyn Fn(&str) -> Result<&'a str, String>) -> Result<Aerodrome, ProblemKind> {
    let m = ProblemKind::Malformed;
    let lid = get("ARPT_ID").map_err(m)?;
    if !(3..=4).contains(&lid.len())
        || !lid
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Err(m(format!("ARPT_ID {lid:?} is not an FAA identifier")));
    }

    // Position first: a missing position is its own kind of problem (FR-1.4 needs every field placed).
    let (lat_s, lon_s) = (
        get("LAT_DECIMAL").map_err(m)?,
        get("LONG_DECIMAL").map_err(m)?,
    );
    if lat_s.is_empty() || lon_s.is_empty() {
        return Err(ProblemKind::MissingPosition);
    }
    let lat = number(lat_s, "LAT_DECIMAL", -90.0, 90.0)?;
    let lon = number(lon_s, "LONG_DECIMAL", -180.0, 180.0)?;
    // The hemisphere letters must agree with the sign: a dropped minus sign moves a field
    // to the other side of the world, and would otherwise pass every range check.
    hemisphere(get("LAT_HEMIS").map_err(m)?, lat, 'N', 'S', "LAT")?;
    hemisphere(get("LONG_HEMIS").map_err(m)?, lon, 'E', 'W', "LONG")?;
    whole_degrees(get("LAT_DEG").map_err(m)?, lat, "LAT")?;
    whole_degrees(get("LONG_DEG").map_err(m)?, lon, "LONG")?;

    let elev_s = get("ELEV").map_err(m)?;
    if elev_s.is_empty() {
        return Err(m("ELEV is empty".into()));
    }
    let elevation_ft = number(elev_s, "ELEV", -1500.0, 30000.0)?;

    let facility_type = match get("SITE_TYPE_CODE").map_err(m)? {
        "A" => "AIRPORT",
        "B" => "BALLOONPORT",
        "C" => "SEAPLANE_BASE",
        "G" => "GLIDERPORT",
        "H" => "HELIPORT",
        "U" => "ULTRALIGHT",
        other => return Err(m(format!("unknown SITE_TYPE_CODE {other:?}"))),
    };
    let (ownership, military) = match get("OWNERSHIP_TYPE_CODE").map_err(m)? {
        "PU" => ("PUBLIC", false),
        "PR" => ("PRIVATE", false),
        "MA" => ("AIR_FORCE", true),
        "MN" => ("NAVY", true),
        "MR" => ("ARMY", true),
        "CG" => ("COAST_GUARD", true),
        other => return Err(m(format!("unknown OWNERSHIP_TYPE_CODE {other:?}"))),
    };
    let status = match get("ARPT_STATUS").map_err(m)? {
        "O" => "OPERATIONAL",
        "CI" => "CLOSED_INDEFINITELY",
        "CP" => "CLOSED_PERMANENTLY",
        other => return Err(m(format!("unknown ARPT_STATUS {other:?}"))),
    };

    let icao = match get("ICAO_ID").map_err(m)? {
        "" => None,
        s if s.len() == 4
            && s.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) =>
        {
            Some(s.to_string())
        }
        s => return Err(m(format!("ICAO_ID {s:?} is not a 4-character code"))),
    };
    let name = text(get("ARPT_NAME").map_err(m)?, "ARPT_NAME", 50)?;
    let city = text(get("CITY").map_err(m)?, "CITY", 40)?;
    let state = match get("STATE_CODE").map_err(m)? {
        "" => None,
        s if s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()) => Some(s.to_string()),
        s => return Err(m(format!("STATE_CODE {s:?} is not two letters"))),
    };
    let country = match get("COUNTRY_CODE").map_err(m)? {
        s if s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()) => s.to_string(),
        s => return Err(m(format!("COUNTRY_CODE {s:?} is not two letters"))),
    };

    Ok(Aerodrome {
        lid: lid.to_string(),
        icao,
        name,
        city,
        state,
        country,
        facility_type,
        ownership,
        military,
        status,
        latitude_deg: lat,
        longitude_deg: lon,
        datum: "NAD83",
        elevation_ft,
        iata_label: None,
    })
}

fn number(s: &str, name: &str, min: f64, max: f64) -> Result<f64, ProblemKind> {
    let v: f64 = s
        .parse()
        .map_err(|_| ProblemKind::Malformed(format!("{name} {s:?} is not a number")))?;
    if !v.is_finite() || v < min || v > max {
        return Err(ProblemKind::Malformed(format!(
            "{name} {v} is outside {min}..{max}"
        )));
    }
    Ok(v)
}

fn hemisphere(h: &str, v: f64, pos: char, neg: char, name: &str) -> Result<(), ProblemKind> {
    let ok = match h {
        x if x.len() == 1 && x.starts_with(pos) => v >= 0.0,
        x if x.len() == 1 && x.starts_with(neg) => v <= 0.0,
        _ => {
            return Err(ProblemKind::Malformed(format!(
                "{name}_HEMIS {h:?} is not {pos} or {neg}"
            )))
        }
    };
    if ok {
        Ok(())
    } else {
        Err(ProblemKind::Malformed(format!(
            "{name}_DECIMAL {v} disagrees with {name}_HEMIS {h}"
        )))
    }
}

/// The whole degrees column must match the decimal value: a decimal that was cut, shifted or
/// mistyped is caught by a second field the FAA publishes for the same position.
fn whole_degrees(deg: &str, v: f64, name: &str) -> Result<(), ProblemKind> {
    let d: f64 = deg
        .parse()
        .map_err(|_| ProblemKind::Malformed(format!("{name}_DEG {deg:?} is not a number")))?;
    if (v.abs().trunc() - d).abs() > 0.0 {
        return Err(ProblemKind::Malformed(format!(
            "{name}_DECIMAL {v} disagrees with {name}_DEG {deg}"
        )));
    }
    Ok(())
}

fn text(s: &str, name: &str, max: usize) -> Result<String, ProblemKind> {
    if s.is_empty() {
        return Err(ProblemKind::Malformed(format!("{name} is empty")));
    }
    if s.chars().count() > max {
        return Err(ProblemKind::Malformed(format!(
            "{name} is longer than {max}"
        )));
    }
    Ok(s.to_string())
}
