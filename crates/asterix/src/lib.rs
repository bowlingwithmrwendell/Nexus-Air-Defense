//! SP-2 (#202): ASTERIX input for the edge (FR-1.1, ADR-007).
//!
//! Decodes and encodes the ASTERIX items the edge uses from two categories:
//!
//! | Category | Source | Edition |
//! |---|---|---|
//! | CAT048 | Monoradar target reports (radar) | 1.32 |
//! | CAT021 | ADS-B target reports | 2.7 |
//! | CAT034 | Monoradar service messages (radar status, FD-4) | 1.29 |
//!
//! ```text
//!  data block:  CAT (1) │ LEN (2, whole block) │ record │ record │ …
//!  record:      FSPEC (1 octet per 7 items, low bit = more FSPEC) │ items in FRN order
//! ```
//!
//! **Fail closed.** A record's FSPEC says which items follow, but not how long they are: to
//! skip an item the decoder must know its exact length. This crate knows the length of every
//! item in [`cat048::SUPPORTED`] and [`cat021::SUPPORTED`] (checked against the EUROCONTROL
//! specifications, ADR-007). A record that carries any other item is **refused**, never
//! guessed at, and so is a truncated block, a length that does not match, an unknown category
//! or a value the specification does not allow. Refusals are returned with a reason so the
//! edge can count them per sensor (N-1).
//!
//! Synthetic data only: the encoder exists so the simulator can produce test traffic from
//! seeded scenarios. No real sensor data is used anywhere (G-2 R-3).

pub mod cat021;
/// FD-4 (#471): radar service messages, read separately from target reports.
pub mod cat034;
pub mod cat048;
pub mod geo;
pub mod scenario;

use std::fmt;

/// Why a block or record was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// Fewer bytes than the structure needs.
    Truncated { needed: usize, had: usize },
    /// The block's LEN field does not match the bytes received.
    BadLength { declared: usize, actual: usize },
    /// A category this decoder does not read.
    UnknownCategory(u8),
    /// The FSPEC names an item whose length this decoder does not know.
    UnsupportedItem { category: u8, frn: u8 },
    /// A value outside what the specification allows.
    InvalidValue(&'static str),
    /// A required item is missing.
    Missing(&'static str),
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::Truncated { needed, had } => {
                write!(f, "truncated: needed {needed} bytes, had {had}")
            }
            Refused::BadLength { declared, actual } => {
                write!(
                    f,
                    "block length {declared} does not match {actual} bytes received"
                )
            }
            Refused::UnknownCategory(c) => write!(f, "category {c:03} is not read by the edge"),
            Refused::UnsupportedItem { category, frn } => {
                write!(
                    f,
                    "CAT{category:03} record carries FRN {frn}, an item the edge does not read"
                )
            }
            Refused::InvalidValue(what) => write!(f, "invalid value: {what}"),
            Refused::Missing(what) => write!(f, "missing required item {what}"),
        }
    }
}

impl std::error::Error for Refused {}

/// One decoded report, from either category.
#[derive(Debug, Clone, PartialEq)]
pub enum Report {
    Radar(cat048::RadarReport),
    Adsb(cat021::AdsbReport),
}

/// Decode one ASTERIX data block into its reports. The whole block is refused if any record
/// in it is refused: a block is one unit from one sensor, and a half-read block could shift
/// every record after the bad one.
pub fn decode_block(block: &[u8]) -> Result<Vec<Report>, Refused> {
    if block.len() < 3 {
        return Err(Refused::Truncated {
            needed: 3,
            had: block.len(),
        });
    }
    let cat = block[0];
    let declared = u16::from_be_bytes([block[1], block[2]]) as usize;
    if declared != block.len() {
        return Err(Refused::BadLength {
            declared,
            actual: block.len(),
        });
    }
    let mut rest = &block[3..];
    if rest.is_empty() {
        return Err(Refused::Missing("record"));
    }
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (report, used) = match cat {
            48 => cat048::decode_record(rest).map(|(r, n)| (Report::Radar(r), n))?,
            21 => cat021::decode_record(rest).map(|(r, n)| (Report::Adsb(r), n))?,
            other => return Err(Refused::UnknownCategory(other)),
        };
        rest = &rest[used..];
        out.push(report);
    }
    Ok(out)
}

/// Wrap encoded records of one category into one data block. Callers keep a block within
/// 65,535 bytes; [`pack_blocks`] does that for any number of records.
pub fn encode_block(category: u8, records: &[Vec<u8>]) -> Vec<u8> {
    let body: usize = records.iter().map(Vec::len).sum();
    let len = u16::try_from(3 + body).expect("block fits in 65535 bytes (use pack_blocks)");
    let mut out = Vec::with_capacity(len as usize);
    out.push(category);
    out.extend_from_slice(&len.to_be_bytes());
    for r in records {
        out.extend_from_slice(r);
    }
    out
}

/// Pack records into as many blocks as needed, each at most `max_block` bytes (a block that
/// fits one network packet, typically 1,400). A record too big for any block is refused.
pub fn pack_blocks(
    category: u8,
    records: &[Vec<u8>],
    max_block: usize,
) -> Result<Vec<Vec<u8>>, Refused> {
    let max_block = max_block.min(u16::MAX as usize);
    let mut blocks = Vec::new();
    let mut current: Vec<Vec<u8>> = Vec::new();
    let mut size = 3;
    for r in records {
        if 3 + r.len() > max_block {
            return Err(Refused::InvalidValue("record larger than the block limit"));
        }
        if size + r.len() > max_block {
            blocks.push(encode_block(category, &current));
            current.clear();
            size = 3;
        }
        size += r.len();
        current.push(r.clone());
    }
    if !current.is_empty() {
        blocks.push(encode_block(category, &current));
    }
    Ok(blocks)
}

/// Read an FSPEC: returns the set FRNs (1-based) and the bytes used.
pub(crate) fn read_fspec(data: &[u8]) -> Result<(Vec<u8>, usize), Refused> {
    let mut frns = Vec::new();
    let mut i = 0;
    loop {
        let byte = *data.get(i).ok_or(Refused::Truncated {
            needed: i + 1,
            had: data.len(),
        })?;
        for bit in 0..7 {
            if byte & (0x80 >> bit) != 0 {
                frns.push((i * 7 + bit + 1) as u8);
            }
        }
        i += 1;
        if byte & 1 == 0 {
            break;
        }
        if i > 8 {
            return Err(Refused::InvalidValue("FSPEC longer than any UAP"));
        }
    }
    if frns.is_empty() {
        return Err(Refused::InvalidValue("empty FSPEC"));
    }
    Ok((frns, i))
}

/// Build an FSPEC for the given FRNs (any order).
pub(crate) fn write_fspec(frns: &[u8]) -> Vec<u8> {
    let max = *frns.iter().max().expect("at least one item");
    let octets = (max as usize).div_ceil(7);
    let mut out = vec![0u8; octets];
    for &f in frns {
        let i = (f as usize - 1) / 7;
        let bit = (f as usize - 1) % 7;
        out[i] |= 0x80 >> bit;
    }
    for b in out.iter_mut().take(octets - 1) {
        *b |= 1;
    }
    out
}

/// Take `n` bytes from the front of a record.
pub(crate) fn take<'a>(data: &mut &'a [u8], n: usize) -> Result<&'a [u8], Refused> {
    if data.len() < n {
        return Err(Refused::Truncated {
            needed: n,
            had: data.len(),
        });
    }
    let (head, tail) = data.split_at(n);
    *data = tail;
    Ok(head)
}

/// Take an extended (FX-chained) item: octets until one has its low bit clear.
pub(crate) fn take_extended<'a>(data: &mut &'a [u8]) -> Result<&'a [u8], Refused> {
    let mut n = 0;
    loop {
        let b = *data.get(n).ok_or(Refused::Truncated {
            needed: n + 1,
            had: data.len(),
        })?;
        n += 1;
        if b & 1 == 0 {
            break;
        }
        if n > 8 {
            return Err(Refused::InvalidValue("extended item longer than 8 octets"));
        }
    }
    take(data, n)
}

/// ICAO 6-bit character set (aircraft identification, I048/240 and I021/170).
pub mod callsign {
    use super::Refused;

    fn char_of(code: u8) -> Option<char> {
        match code {
            1..=26 => Some((b'A' + code - 1) as char),
            32 => Some(' '),
            48..=57 => Some((b'0' + code - 48) as char),
            _ => None,
        }
    }

    fn code_of(c: char) -> Option<u8> {
        match c {
            'A'..='Z' => Some(c as u8 - b'A' + 1),
            ' ' => Some(32),
            '0'..='9' => Some(c as u8 - b'0' + 48),
            _ => None,
        }
    }

    /// 6 octets → up to 8 characters, trailing spaces removed.
    pub fn decode(raw: &[u8]) -> Result<String, Refused> {
        let mut v: u64 = 0;
        for &b in raw {
            v = (v << 8) | b as u64;
        }
        let mut s = String::with_capacity(8);
        for i in (0..8).rev() {
            let code = ((v >> (i * 6)) & 0x3f) as u8;
            s.push(char_of(code).ok_or(Refused::InvalidValue(
                "callsign character outside the ICAO set",
            ))?);
        }
        Ok(s.trim_end().to_string())
    }

    /// Up to 8 characters (A–Z, 0–9, space) → 6 octets.
    pub fn encode(s: &str) -> Result<[u8; 6], Refused> {
        if s.chars().count() > 8 {
            return Err(Refused::InvalidValue("callsign longer than 8 characters"));
        }
        let mut v: u64 = 0;
        let padded = format!("{s:<8}");
        for c in padded.chars() {
            v = (v << 6)
                | code_of(c).ok_or(Refused::InvalidValue(
                    "callsign character outside the ICAO set",
                ))? as u64;
        }
        let b = v.to_be_bytes();
        Ok([b[2], b[3], b[4], b[5], b[6], b[7]])
    }
}

/// Time of day in seconds since UTC midnight, LSB 1/128 s (I048/140, I021/071, I021/073).
pub mod tod {
    use super::Refused;

    pub const LSB: f64 = 1.0 / 128.0;

    pub fn decode(raw: &[u8]) -> Result<f64, Refused> {
        let v = u32::from_be_bytes([0, raw[0], raw[1], raw[2]]);
        let s = v as f64 * LSB;
        if s >= 86_400.0 {
            return Err(Refused::InvalidValue("time of day at or past 24 h"));
        }
        Ok(s)
    }

    pub fn encode(seconds: f64) -> Result<[u8; 3], Refused> {
        if !(0.0..86_400.0).contains(&seconds) {
            return Err(Refused::InvalidValue("time of day outside 0..24 h"));
        }
        let v = (seconds / LSB).round() as u32;
        let b = v.to_be_bytes();
        Ok([b[1], b[2], b[3]])
    }
}
