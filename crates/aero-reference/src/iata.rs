//! R-5 (#132): IATA display labels from OurAirports (ADR-005).
//!
//! ```text
//!  NASR register (key: FAA LID, second key: ICAO)      OurAirports airports.csv (public domain)
//!        │                                                   │ icao_code, local_code, iata_code
//!        └──────── match by ICAO, or by LID in the same country ─┘
//!                                │
//!            one IATA code ──► iata_label (display only)
//!            two codes, or one code on two fields ──► no label, reported as a conflict
//!            an IATA code that matches no field ──► reported as unmatched
//! ```
//!
//! The label is for people to read ("DFW" next to KDFW). It is never a key: nothing in the
//! register is found by it, and the register's own data (positions, names, keys) never comes
//! from OurAirports, whose own terms say it gives no guarantee of accuracy. A bad or doubtful
//! label is left off and reported. The register itself is never held back by a label.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{Aerodrome, FileError};

/// Countries the register holds in full (every FAA-registered field). An IATA code there that
/// matches no field is reported; NASR lists only some fields elsewhere, so it is not.
pub const COMPLETE_COUNTRIES: [&str; 1] = ["US"];

/// Columns read from OurAirports `airports.csv`. A file without any of them is refused.
pub const REQUIRED_COLUMNS: [&str; 5] = [
    "ident",
    "iso_country",
    "icao_code",
    "iata_code",
    "local_code",
];

/// One OurAirports row, as far as this join needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// Line in the file (the header is line 1).
    pub line: u64,
    pub ident: String,
    pub country: String,
    pub icao: Option<String>,
    pub iata: Option<String>,
    pub local: Option<String>,
}

/// Where the labels came from, recorded in the bundle.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LabelsSource {
    pub publication: &'static str,
    pub file: &'static str,
    pub sha256: String,
    pub licence: &'static str,
    /// Always DISPLAY_ONLY: say what the data may be used for, where it is kept.
    #[serde(rename = "use")]
    pub use_: &'static str,
}

/// Something about the labels a person should look at. None of these stop the bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Issue {
    /// The rows matching one field give it different IATA codes: no label.
    Conflict {
        lid: String,
        codes: Vec<String>,
        lines: Vec<u64>,
    },
    /// One IATA code would label two or more fields: none of them gets it.
    SharedCode { code: String, lids: Vec<String> },
    /// An `iata_code` that is not three letters or digits: ignored.
    Malformed {
        line: u64,
        ident: String,
        code: String,
    },
    /// A row with an IATA code in a [`COMPLETE_COUNTRIES`] country that matches no field.
    Unmatched {
        line: u64,
        ident: String,
        code: String,
    },
}

impl fmt::Display for Issue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Issue::Conflict { lid, codes, lines } => write!(
                f,
                "{lid}: conflicting IATA codes {} (OurAirports lines {}); no label",
                codes.join(", "),
                lines
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Issue::SharedCode { code, lids } => {
                write!(
                    f,
                    "IATA {code} matches {} fields ({}); no label",
                    lids.len(),
                    lids.join(", ")
                )
            }
            Issue::Malformed { line, ident, code } => {
                write!(
                    f,
                    "line {line} ({ident}): IATA code {code:?} is not 3 letters or digits; ignored"
                )
            }
            Issue::Unmatched { line, ident, code } => {
                write!(
                    f,
                    "line {line} ({ident}): IATA {code} matches no field in the register"
                )
            }
        }
    }
}

/// What the join did. `labelled + unlabelled = records`; every row with a code is either used
/// or reported.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub sha256: String,
    pub labelled: usize,
    pub unlabelled: usize,
    pub issues: Vec<Issue>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Reads OurAirports `airports.csv`. `Err` only if the file as a whole is unusable.
pub fn read_ourairports(bytes: &[u8]) -> Result<(Vec<Row>, String), FileError> {
    let mut rdr = csv::ReaderBuilder::new().flexible(false).from_reader(bytes);
    let headers = rdr
        .headers()
        .map_err(|e| FileError::Unreadable(e.to_string()))?
        .clone();
    let col = |name: &str| headers.iter().position(|h| h == name);
    let missing: Vec<&'static str> = REQUIRED_COLUMNS
        .iter()
        .copied()
        .filter(|c| col(c).is_none())
        .collect();
    if !missing.is_empty() {
        return Err(FileError::MissingColumns(missing));
    }
    let [ident, country, icao, iata, local] = REQUIRED_COLUMNS.map(|c| col(c).unwrap());
    let mut rows = vec![];
    for (i, rec) in rdr.records().enumerate() {
        let rec = rec.map_err(|e| FileError::Unreadable(format!("line {}: {e}", i + 2)))?;
        let get = |k: usize| {
            rec.get(k)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        rows.push(Row {
            line: i as u64 + 2,
            ident: get(ident).unwrap_or_default(),
            country: get(country).unwrap_or_default(),
            icao: get(icao),
            iata: get(iata),
            local: get(local),
        });
    }
    if rows.is_empty() {
        return Err(FileError::NoRows);
    }
    Ok((rows, sha256_hex(bytes)))
}

fn good_iata(code: &str) -> bool {
    code.len() == 3
        && code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// Puts IATA display labels on the register's fields, and says what it could not do.
pub fn join(records: &mut [Aerodrome], rows: &[Row], sha256: &str) -> Report {
    let mut issues = vec![];
    // Index the rows that carry a good IATA code.
    let mut by_icao: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    let mut by_local: BTreeMap<(&str, &str), Vec<&Row>> = BTreeMap::new();
    for r in rows {
        let Some(code) = r.iata.as_deref() else {
            continue;
        };
        if !good_iata(code) {
            issues.push(Issue::Malformed {
                line: r.line,
                ident: r.ident.clone(),
                code: code.into(),
            });
            continue;
        }
        if let Some(i) = r.icao.as_deref() {
            by_icao.entry(i).or_default().push(r);
        }
        if let Some(l) = r.local.as_deref() {
            by_local.entry((r.country.as_str(), l)).or_default().push(r);
        }
    }
    // Each field: every matching row, by ICAO or by LID in the same country.
    let mut chosen: Vec<Option<String>> = vec![None; records.len()];
    let mut used: BTreeSet<u64> = BTreeSet::new();
    for (k, a) in records.iter().enumerate() {
        let mut hits: BTreeMap<u64, &Row> = BTreeMap::new();
        if let Some(i) = a.icao.as_deref() {
            for r in by_icao.get(i).into_iter().flatten() {
                hits.insert(r.line, r);
            }
        }
        for r in by_local
            .get(&(a.country.as_str(), a.lid.as_str()))
            .into_iter()
            .flatten()
        {
            hits.insert(r.line, r);
        }
        used.extend(hits.keys());
        let codes: BTreeSet<&str> = hits.values().filter_map(|r| r.iata.as_deref()).collect();
        match codes.len() {
            0 => {}
            1 => chosen[k] = codes.first().map(|c| c.to_string()),
            _ => issues.push(Issue::Conflict {
                lid: a.lid.clone(),
                codes: codes.iter().map(|c| c.to_string()).collect(),
                lines: hits.keys().copied().collect(),
            }),
        }
    }
    // One code on two fields: neither gets it (a label must point at one field).
    let mut owners: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (k, c) in chosen.iter().enumerate() {
        if let Some(c) = c {
            owners.entry(c.as_str()).or_default().push(k);
        }
    }
    let shared: Vec<(String, Vec<usize>)> = owners
        .into_iter()
        .filter(|(_, ks)| ks.len() > 1)
        .map(|(c, ks)| (c.to_string(), ks))
        .collect();
    for (code, ks) in shared {
        issues.push(Issue::SharedCode {
            code,
            lids: ks.iter().map(|&k| records[k].lid.clone()).collect(),
        });
        for k in ks {
            chosen[k] = None;
        }
    }
    // Codes in the countries the register holds in full that label nothing.
    for r in rows {
        if let Some(code) = r.iata.as_deref() {
            if good_iata(code)
                && COMPLETE_COUNTRIES.contains(&r.country.as_str())
                && !used.contains(&r.line)
            {
                issues.push(Issue::Unmatched {
                    line: r.line,
                    ident: r.ident.clone(),
                    code: code.into(),
                });
            }
        }
    }
    let mut labelled = 0;
    for (a, c) in records.iter_mut().zip(chosen) {
        labelled += usize::from(c.is_some());
        a.iata_label = c;
    }
    Report {
        sha256: sha256.to_string(),
        labelled,
        unlabelled: records.len() - labelled,
        issues,
    }
}

impl Report {
    pub fn source(&self) -> LabelsSource {
        LabelsSource {
            publication: "OurAirports",
            file: "airports.csv",
            sha256: self.sha256.clone(),
            licence: "Public domain (OurAirports); no guarantee of accuracy",
            use_: "DISPLAY_ONLY",
        }
    }
}
