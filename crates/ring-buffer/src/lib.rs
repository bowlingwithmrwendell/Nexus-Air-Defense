//! N-5 (#207): encrypted ring buffer on disk while an edge is isolated (blueprint 4.1).
//!
//! ```text
//!  append(ts, payload) ─► seal(seq as AAD, ts ‖ payload) ─► [len ‖ seq ‖ sealed] ─► segment file
//!  segment files:  seg-<first seq>.nadbuf = "NADBUF01" ‖ record ‖ record ‖ …
//!  full ─► drop the OLDEST segment (keep the newest: Product Owner, 2026-11-25) ─► Dropped{range}
//! ```
//!
//! **Nothing readable without the key.** Only the record length and sequence number are in the
//! clear; the time and the payload are inside AES-256-GCM, with the sequence number as
//! authenticated data so records cannot be reordered or swapped unnoticed. The key lives in the
//! key store ([`KeyStoreSealer`]); a lost or wrong key reads nothing.
//!
//! **Sized, never silent.** [`Sizing`] turns "72 hours at this edge's share of tracks" into
//! bytes. Nothing is dropped until that many bytes are on disk; after that every dropped
//! segment is reported with its time range. A write error is returned to the caller, which logs
//! and alerts; tracking never waits on the buffer.
//!
//! **Replay (N-6, #208).** [`Ring::pending`] hands out the records the core has not yet
//! confirmed, oldest first; [`Ring::ack_through`] records the core's confirmation in a small
//! `acked` file (written whole and renamed into place) and deletes segments that are wholly
//! confirmed. After a restart, replay resumes after the last confirmed record: nothing is sent
//! twice from the edge's side, nothing is skipped.
//!
//! **Torn tails.** Records are flushed but not synced one by one, so a power cut can lose the
//! last few. On open, a record that is cut short or fails its check ends that segment: it is
//! truncated there and counted in [`OpenReport`], never returned.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use nexus_keystore::{KeyStore, KeyStoreError, SecretKey};

const MAGIC: &[u8; 8] = b"NADBUF01";
/// N-6: the last sequence number the core has confirmed (8 bytes, big-endian).
const ACKED_FILE: &str = "acked";
/// Bytes of clear framing per record: length (4) and sequence number (8).
const FRAME: u64 = 12;
/// Bytes AES-256-GCM adds: nonce (12) and tag (16).
pub const SEAL_OVERHEAD: u64 = 28;
/// Time inside each sealed record (8 bytes).
const TS: u64 = 8;

/// Encrypts and opens records. Production: [`KeyStoreSealer`].
pub trait Sealer {
    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String>;
    /// `Ok(None)`: the check failed (wrong key or altered record); nothing is returned.
    fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Option<Vec<u8>>, String>;
}

/// AES-256-GCM with a key that never leaves the key store (E-2).
pub struct KeyStoreSealer<'a> {
    pub store: &'a KeyStore,
    pub key: &'a SecretKey,
}

impl Sealer for KeyStoreSealer<'_> {
    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
        self.store
            .aes_gcm_seal(self.key, aad, plaintext)
            .map_err(|e: KeyStoreError| e.to_string())
    }
    fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Option<Vec<u8>>, String> {
        self.store
            .aes_gcm_open(self.key, aad, sealed)
            .map_err(|e: KeyStoreError| e.to_string())
    }
}

/// The key-store label of an edge's buffer key.
pub fn key_label(edge_id: &str) -> String {
    format!("nad-buffer-{edge_id}-aes")
}

/// How big the buffer must be: `hours` of one record per track every `interval_s` seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sizing {
    pub tracks: u64,
    pub interval_s: u64,
    pub hours: u64,
    /// Payload bytes per record (a sealed N-4 track message is about 1,150).
    pub payload_bytes: u64,
}

impl Sizing {
    /// Default (Product Owner, 2026-11-27): 750 tracks per edge; one record per track every
    /// 5 s; 72 h. About 46 GB. A setting, so a busy site can be given more.
    pub const DEFAULT: Sizing = Sizing {
        tracks: 750,
        interval_s: 5,
        hours: 72,
        payload_bytes: 1_150,
    };

    pub fn records(&self) -> u64 {
        self.tracks * self.hours * 3_600 / self.interval_s.max(1)
    }

    /// Bytes one record takes on disk.
    pub fn record_bytes(&self) -> u64 {
        record_len(self.payload_bytes)
    }

    /// Capacity in bytes: every record for the whole period, plus the header of every segment
    /// those records fill (segments are about 1/[`SEGMENTS`] of the capacity each) and one more
    /// being started.
    pub fn bytes(&self) -> u64 {
        let rec = self.record_bytes();
        let body = self.records() * rec;
        let per_segment = ((body / SEGMENTS)
            .max(4_096)
            .saturating_sub(MAGIC.len() as u64)
            / rec)
            .max(1);
        let segments = self.records().div_ceil(per_segment) + 1;
        body + segments * MAGIC.len() as u64
    }
}

/// The buffer is split into about this many segments; a drop removes one (about 3 %).
pub const SEGMENTS: u64 = 32;

fn record_len(payload: u64) -> u64 {
    FRAME + SEAL_OVERHEAD + TS + payload
}

/// One stored record, as read back (N-6 replays these in order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub seq: u64,
    pub ts_ms: u64,
    pub payload: Vec<u8>,
}

/// Records dropped to make room (keep the newest), with the time they cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dropped {
    pub records: u64,
    pub from_ms: u64,
    pub to_ms: u64,
}

/// What [`Ring::open`] found on disk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenReport {
    pub segments: usize,
    pub records: u64,
    /// Records cut short or failing their check: truncated, never returned.
    pub bad_records: u64,
    /// Files that were not buffer segments (left alone).
    pub foreign_files: Vec<String>,
    /// Segments with a damaged header: renamed `*.nadbuf.bad`, kept, not read.
    pub damaged_segments: Vec<String>,
    /// N-6: the last record the core confirmed, if any.
    pub acked: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub records: u64,
    pub bytes: u64,
    pub capacity: u64,
    pub oldest_ms: Option<u64>,
    pub newest_ms: Option<u64>,
    pub dropped_records: u64,
    /// N-6: records not yet confirmed by the core.
    pub pending: u64,
    pub acked: Option<u64>,
}

#[derive(Debug)]
pub enum RingError {
    Io(io::Error),
    Seal(String),
    /// One record is bigger than the whole buffer.
    TooBig {
        record: u64,
        capacity: u64,
    },
}

impl std::fmt::Display for RingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RingError::Io(e) => write!(f, "buffer write failed: {e}"),
            RingError::Seal(e) => write!(f, "buffer encryption failed: {e}"),
            RingError::TooBig { record, capacity } => {
                write!(
                    f,
                    "record of {record} bytes does not fit a {capacity}-byte buffer"
                )
            }
        }
    }
}

impl std::error::Error for RingError {}

impl From<io::Error> for RingError {
    fn from(e: io::Error) -> Self {
        RingError::Io(e)
    }
}

#[derive(Debug)]
struct Segment {
    first_seq: u64,
    path: PathBuf,
    bytes: u64,
    records: u64,
    first_ms: Option<u64>,
    last_ms: Option<u64>,
}

/// The ring buffer: segment files in one directory.
pub struct Ring<S: Sealer> {
    dir: PathBuf,
    capacity: u64,
    segment_bytes: u64,
    sealer: S,
    segments: VecDeque<Segment>,
    writer: Option<File>,
    next_seq: u64,
    dropped_records: u64,
    acked: Option<u64>,
}

fn segment_name(first_seq: u64) -> String {
    format!("seg-{first_seq:020}.nadbuf")
}

fn parse_segment_name(name: &str) -> Option<u64> {
    name.strip_prefix("seg-")?
        .strip_suffix(".nadbuf")?
        .parse()
        .ok()
}

impl<S: Sealer> Ring<S> {
    /// Opens (or starts) the buffer in `dir` with room for `capacity` bytes.
    pub fn open(dir: &Path, capacity: u64, sealer: S) -> Result<(Self, OpenReport), RingError> {
        std::fs::create_dir_all(dir)?;
        let mut report = OpenReport::default();
        let mut found = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            match parse_segment_name(&name) {
                Some(seq) => found.push(seq),
                None if name == ACKED_FILE || name == format!("{ACKED_FILE}.tmp") => {}
                None => report.foreign_files.push(name),
            }
        }
        found.sort_unstable();
        let mut ring = Ring {
            dir: dir.to_path_buf(),
            capacity,
            segment_bytes: (capacity / SEGMENTS).max(4_096),
            sealer,
            segments: VecDeque::new(),
            writer: None,
            next_seq: 0,
            dropped_records: 0,
            acked: None,
        };
        for first_seq in found {
            let path = dir.join(segment_name(first_seq));
            let (seg, bad, last_seq) = match ring.scan(first_seq, &path) {
                Ok(found) => found,
                Err(RingError::Io(e)) if e.kind() == io::ErrorKind::InvalidData => {
                    report.damaged_segments.push(e.to_string());
                    continue;
                }
                Err(e) => return Err(e),
            };
            report.bad_records += bad;
            report.records += seg.records;
            if let Some(last) = last_seq {
                ring.next_seq = ring.next_seq.max(last + 1);
            }
            ring.next_seq = ring.next_seq.max(first_seq);
            ring.segments.push_back(seg);
        }
        report.segments = ring.segments.len();
        // N-6: where the core's confirmations got to. A position past the last record (a file
        // from another buffer, or records lost since) is capped: what is here is still sent.
        if let Ok(b) = std::fs::read(dir.join(ACKED_FILE)) {
            if let Ok(a) = <[u8; 8]>::try_from(b.as_slice()) {
                let a = u64::from_be_bytes(a);
                ring.acked = Some(match ring.next_seq.checked_sub(1) {
                    Some(last) => a.min(last),
                    None => a,
                });
                ring.next_seq = ring.next_seq.max(a + 1);
            }
        }
        report.acked = ring.acked;
        Ok((ring, report))
    }

    /// Reads one segment, truncating it at the first record that is cut short or fails its
    /// check. Returns the segment, how many records were bad, and the last good sequence number.
    fn scan(&self, first_seq: u64, path: &Path) -> Result<(Segment, u64, Option<u64>), RingError> {
        let mut seg = Segment {
            first_seq,
            path: path.to_path_buf(),
            bytes: 0,
            records: 0,
            first_ms: None,
            last_ms: None,
        };
        let mut f = OpenOptions::new().read(true).write(true).open(path)?;
        let mut data = Vec::new();
        f.read_to_end(&mut data)?;
        if data.len() < MAGIC.len() && MAGIC.starts_with(&data) {
            // An unfinished header (cut off while a segment was being started): nothing was
            // stored in it yet. Finish the header.
            f.set_len(0)?;
            f.write_all(MAGIC)?;
            seg.bytes = MAGIC.len() as u64;
            return Ok((seg, 0, None));
        }
        if &data[..MAGIC.len().min(data.len())] != MAGIC {
            // A damaged header: set the file aside for inspection, never overwrite it.
            drop(f);
            let aside = path.with_extension("nadbuf.bad");
            std::fs::rename(path, &aside)?;
            return Err(RingError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("damaged segment header, kept as {}", aside.display()),
            )));
        }
        let mut at = MAGIC.len();
        let mut last_seq = None;
        let mut bad = 0;
        let mut good_end = at;
        while at < data.len() {
            // Records in a segment are written one after another, so each sequence number is
            // the previous plus one: a record moved whole (frame and all) out of place ends the
            // segment like a damaged one.
            let expected = last_seq.map_or(first_seq, |s: u64| s + 1);
            match self
                .parse_record(&data[at..])
                .filter(|(rec, _)| rec.seq == expected)
            {
                Some((rec, used)) => {
                    seg.records += 1;
                    seg.first_ms.get_or_insert(rec.ts_ms);
                    seg.last_ms = Some(rec.ts_ms);
                    last_seq = Some(rec.seq);
                    at += used;
                    good_end = at;
                }
                None => {
                    bad += 1;
                    break;
                }
            }
        }
        if good_end < data.len() {
            f.set_len(good_end as u64)?;
        }
        seg.bytes = good_end as u64;
        Ok((seg, bad, last_seq))
    }

    /// One record from the front of `buf`: the record and how many bytes it used.
    fn parse_record(&self, buf: &[u8]) -> Option<(Record, usize)> {
        if buf.len() < FRAME as usize {
            return None;
        }
        let len = u32::from_be_bytes(buf[0..4].try_into().ok()?) as usize;
        let seq = u64::from_be_bytes(buf[4..12].try_into().ok()?);
        let end = FRAME as usize + len;
        if len < (SEAL_OVERHEAD + TS) as usize || buf.len() < end {
            return None;
        }
        let plain = self
            .sealer
            .open(&seq.to_be_bytes(), &buf[FRAME as usize..end])
            .ok()??;
        if plain.len() < TS as usize {
            return None;
        }
        let ts_ms = u64::from_be_bytes(plain[..8].try_into().ok()?);
        Some((
            Record {
                seq,
                ts_ms,
                payload: plain[8..].to_vec(),
            },
            end,
        ))
    }

    fn total_bytes(&self) -> u64 {
        self.segments.iter().map(|s| s.bytes).sum()
    }

    /// Stores one record. Returns what had to be dropped to make room (keep the newest).
    pub fn append(&mut self, ts_ms: u64, payload: &[u8]) -> Result<Vec<Dropped>, RingError> {
        let need = record_len(payload.len() as u64);
        if need + MAGIC.len() as u64 > self.capacity {
            return Err(RingError::TooBig {
                record: need,
                capacity: self.capacity,
            });
        }
        let seq = self.next_seq;
        let mut plain = Vec::with_capacity(8 + payload.len());
        plain.extend_from_slice(&ts_ms.to_be_bytes());
        plain.extend_from_slice(payload);
        let sealed = self
            .sealer
            .seal(&seq.to_be_bytes(), &plain)
            .map_err(RingError::Seal)?;
        let mut rec = Vec::with_capacity(FRAME as usize + sealed.len());
        rec.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
        rec.extend_from_slice(&seq.to_be_bytes());
        rec.extend_from_slice(&sealed);
        let rec_len = rec.len() as u64;

        // A new segment when there is none, or the current one is full.
        let roll = match self.segments.back() {
            None => true,
            Some(s) => s.bytes + rec_len > self.segment_bytes && s.records > 0,
        };
        let header = if roll { MAGIC.len() as u64 } else { 0 };

        // Keep the newest: drop whole oldest segments until this record fits.
        let mut dropped = Vec::new();
        while self.total_bytes() + header + rec_len > self.capacity && !self.segments.is_empty() {
            // Never drop the segment being written unless a new one is about to start.
            if self.segments.len() == 1 && !roll {
                break;
            }
            let old = self.segments.pop_front().expect("not empty");
            if self.segments.is_empty() {
                self.writer = None;
            }
            std::fs::remove_file(&old.path)?;
            if old.records > 0 {
                self.dropped_records += old.records;
                dropped.push(Dropped {
                    records: old.records,
                    from_ms: old.first_ms.unwrap_or(0),
                    to_ms: old.last_ms.unwrap_or(0),
                });
            }
        }

        if roll || self.writer.is_none() {
            if roll {
                let path = self.dir.join(segment_name(seq));
                let mut f = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&path)?;
                f.write_all(MAGIC)?;
                self.segments.push_back(Segment {
                    first_seq: seq,
                    path,
                    bytes: MAGIC.len() as u64,
                    records: 0,
                    first_ms: None,
                    last_ms: None,
                });
                self.writer = Some(f);
            } else {
                let seg = self.segments.back().expect("segment exists");
                let mut f = OpenOptions::new().write(true).open(&seg.path)?;
                f.seek(SeekFrom::Start(seg.bytes))?;
                self.writer = Some(f);
            }
        }
        let w = self.writer.as_mut().expect("writer open");
        w.write_all(&rec)?;
        w.flush()?;
        let seg = self.segments.back_mut().expect("segment exists");
        seg.bytes += rec_len;
        seg.records += 1;
        seg.first_ms.get_or_insert(ts_ms);
        seg.last_ms = Some(ts_ms);
        self.next_seq = seq + 1;
        Ok(dropped)
    }

    /// Every stored record, oldest first (N-6 replays these). A record that fails its check is
    /// skipped and counted, never returned.
    pub fn records(&self) -> Result<(Vec<Record>, u64), RingError> {
        let mut out = Vec::new();
        let mut bad = 0;
        for seg in &self.segments {
            let mut data = Vec::new();
            File::open(&seg.path)?.read_to_end(&mut data)?;
            let mut at = MAGIC.len().min(data.len());
            let mut last: Option<u64> = None;
            while at < data.len() {
                let expected = last.map_or(seg.first_seq, |s| s + 1);
                match self
                    .parse_record(&data[at..])
                    .filter(|(rec, _)| rec.seq == expected)
                {
                    Some((rec, used)) => {
                        last = Some(rec.seq);
                        out.push(rec);
                        at += used;
                    }
                    None => {
                        bad += 1;
                        break;
                    }
                }
            }
        }
        Ok((out, bad))
    }

    fn last_seq(seg: &Segment) -> Option<u64> {
        (seg.records > 0).then(|| seg.first_seq + seg.records - 1)
    }

    /// N-6: up to `limit` records the core has not confirmed yet, oldest first. A record that
    /// fails its check is counted (second value), never returned.
    pub fn pending(&self, limit: usize) -> Result<(Vec<Record>, u64), RingError> {
        let after = self.acked;
        let mut out = Vec::new();
        let mut bad = 0;
        for seg in &self.segments {
            if out.len() >= limit {
                break;
            }
            if Self::last_seq(seg).is_none_or(|l| after.is_some_and(|a| l <= a)) {
                continue;
            }
            let mut data = Vec::new();
            File::open(&seg.path)?.read_to_end(&mut data)?;
            let mut at = MAGIC.len().min(data.len());
            let mut expected = seg.first_seq;
            while at < data.len() && out.len() < limit {
                match self
                    .parse_record(&data[at..])
                    .filter(|(rec, _)| rec.seq == expected)
                {
                    Some((rec, used)) => {
                        at += used;
                        expected += 1;
                        if after.is_none_or(|a| rec.seq > a) {
                            out.push(rec);
                        }
                    }
                    None => {
                        bad += 1;
                        break;
                    }
                }
            }
        }
        Ok((out, bad))
    }

    /// N-6: the core has confirmed every record up to and including `seq`. The position is
    /// written whole and renamed into place; segments wholly confirmed are deleted. Returns
    /// how many records were released. A position behind the current one changes nothing.
    pub fn ack_through(&mut self, seq: u64) -> Result<u64, RingError> {
        if self.acked.is_some_and(|a| seq <= a) {
            return Ok(0);
        }
        let last = self.next_seq.checked_sub(1);
        let seq = match last {
            Some(l) => seq.min(l),
            None => return Ok(0),
        };
        let pending_before = self.stats().pending;
        let tmp = self.dir.join(format!("{ACKED_FILE}.tmp"));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&seq.to_be_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, self.dir.join(ACKED_FILE))?;
        self.acked = Some(seq);
        // Delete segments that are wholly confirmed (the one being written stays open).
        while let Some(front) = self.segments.front() {
            let wholly = Self::last_seq(front).is_some_and(|l| l <= seq);
            let writing = self.segments.len() == 1;
            if !wholly || writing {
                break;
            }
            let old = self.segments.pop_front().expect("front exists");
            std::fs::remove_file(&old.path)?;
        }
        Ok(pending_before - self.stats().pending)
    }

    pub fn acked(&self) -> Option<u64> {
        self.acked
    }

    pub fn stats(&self) -> Stats {
        let records: u64 = self.segments.iter().map(|s| s.records).sum();
        let pending = self
            .segments
            .iter()
            .filter_map(|s| {
                let last = Self::last_seq(s)?;
                Some(match self.acked {
                    Some(a) if a >= last => 0,
                    Some(a) if a >= s.first_seq => last - a,
                    _ => s.records,
                })
            })
            .sum();
        Stats {
            pending,
            acked: self.acked,
            records,
            bytes: self.total_bytes(),
            capacity: self.capacity,
            oldest_ms: self.segments.iter().find_map(|s| s.first_ms),
            newest_ms: self.segments.iter().rev().find_map(|s| s.last_ms),
            dropped_records: self.dropped_records,
        }
    }

    /// The first sequence number of every segment (for checks).
    pub fn segment_starts(&self) -> Vec<u64> {
        self.segments.iter().map(|s| s.first_seq).collect()
    }
}
