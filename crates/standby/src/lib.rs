//! N-7 (#209): the edge's N+1 standby (blueprint 4.2, ADR-010).
//!
//! ```text
//!   primary ──heartbeat every 50 ms (UDP, HMAC-SHA-384)──► standby   [`Heartbeat`], [`Detector`]
//!   primary ──every ingest and tick, in order (TCP, HMAC)─► standby   [`Op`], [`frame`], [`FrameReader`]
//!   3rd missed heartbeat, or attestation FAIL ─► standby claims the virtual IP  [`Vip`]
//! ```
//!
//! Pure logic and std only; the edge service runs the threads. Every heartbeat and replication
//! frame is tagged by a [`Mac`] (in the edge: HMAC-SHA-384 inside the key store), so a forged
//! heartbeat cannot keep a dead primary "alive" and a forged frame cannot plant a track.
//! Anything that does not check out is refused, never half-used (fail closed).

use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Length of an HMAC-SHA-384 tag.
pub const TAG_LEN: usize = 48;
const HB_MAGIC: &[u8; 4] = b"NHB1";
const REP_MAGIC: &[u8; 4] = b"NRP1";
/// Longest replication frame accepted: a state snapshot (N-8) of up to 7,500 tracks fits.
/// Blocks and ticks are much smaller (an ASTERIX block is at most 65,535 bytes).
pub const MAX_FRAME: usize = 16 << 20;
/// Longest block frame accepted.
pub const MAX_BLOCK: usize = 70_000;
/// Longest node name in a heartbeat.
pub const MAX_NODE: usize = 64;

/// Computes and checks tags. The key never leaves whatever implements this.
pub trait Mac {
    fn tag(&self, message: &[u8]) -> Result<Vec<u8>, String>;
    fn check(&self, message: &[u8], tag: &[u8]) -> Result<bool, String>;
}

// ---------------------------------------------------------------------------------------------
// Heartbeats
// ---------------------------------------------------------------------------------------------

/// One heartbeat, primary to standby.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    /// Host that sent it.
    pub node: String,
    /// Counts up by one per heartbeat from that host; never repeats.
    pub seq: u64,
    /// Sender's clock when sent (ms).
    pub sent_ms: u64,
    /// The sender's hardware attestation passed at its last check.
    pub attestation_ok: bool,
    /// Replication frames the sender has written so far: the standby must hold them all
    /// before it takes over (state continuity, TC-4.2-05).
    pub rep_seq: u64,
}

/// Why a heartbeat was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Wrong length, magic or node name.
    Malformed,
    /// Tag did not check out: forged or damaged.
    BadTag,
    /// From a host that is not this standby's primary.
    WrongNode,
    /// Sequence number not above the last one accepted: a replay.
    Replay,
}

impl Refused {
    /// The `security.audit.v1` threat indicator / event reason.
    pub fn code(self) -> &'static str {
        match self {
            Refused::Malformed => "HEARTBEAT_MALFORMED",
            Refused::BadTag => "HEARTBEAT_BAD_TAG",
            Refused::WrongNode => "HEARTBEAT_WRONG_NODE",
            Refused::Replay => "HEARTBEAT_REPLAY",
        }
    }
}

impl Heartbeat {
    fn body(&self) -> Vec<u8> {
        let node = self.node.as_bytes();
        let mut b = Vec::with_capacity(4 + 8 + 8 + 8 + 1 + 1 + node.len());
        b.extend_from_slice(HB_MAGIC);
        b.extend_from_slice(&self.seq.to_be_bytes());
        b.extend_from_slice(&self.sent_ms.to_be_bytes());
        b.extend_from_slice(&self.rep_seq.to_be_bytes());
        b.push(u8::from(self.attestation_ok));
        b.push(node.len() as u8);
        b.extend_from_slice(node);
        b
    }

    /// The datagram: body ‖ tag.
    pub fn encode(&self, mac: &dyn Mac) -> Result<Vec<u8>, String> {
        if self.node.is_empty() || self.node.len() > MAX_NODE {
            return Err(format!("node name must be 1-{MAX_NODE} bytes"));
        }
        let mut b = self.body();
        let tag = mac.tag(&b)?;
        b.extend_from_slice(&tag);
        Ok(b)
    }

    /// Checks the tag first, then reads the fields. `Err(String)` only if the key store failed.
    pub fn decode(bytes: &[u8], mac: &dyn Mac) -> Result<Result<Heartbeat, Refused>, String> {
        const FIXED: usize = 4 + 8 + 8 + 8 + 1 + 1;
        if bytes.len() < FIXED + 1 + TAG_LEN || &bytes[..4] != HB_MAGIC {
            return Ok(Err(Refused::Malformed));
        }
        let node_len = bytes[FIXED - 1] as usize;
        if node_len == 0 || node_len > MAX_NODE || bytes.len() != FIXED + node_len + TAG_LEN {
            return Ok(Err(Refused::Malformed));
        }
        let (body, tag) = bytes.split_at(FIXED + node_len);
        if !mac.check(body, tag)? {
            return Ok(Err(Refused::BadTag));
        }
        let u = |i: usize| u64::from_be_bytes(body[i..i + 8].try_into().unwrap());
        let attest = match body[28] {
            0 => false,
            1 => true,
            _ => return Ok(Err(Refused::Malformed)),
        };
        let Ok(node) = std::str::from_utf8(&body[FIXED..]) else {
            return Ok(Err(Refused::Malformed));
        };
        Ok(Ok(Heartbeat {
            node: node.to_string(),
            seq: u(4),
            sent_ms: u(12),
            rep_seq: u(20),
            attestation_ok: attest,
        }))
    }
}

/// Detection settings (blueprint 4.2; targets.yaml `n_plus_1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectorConfig {
    pub interval_ms: u64,
    /// Missed heartbeats in a row that mean the primary has failed (3).
    pub misses: u32,
    /// How late a heartbeat may arrive and still count (network and scheduling jitter).
    pub grace_ms: u64,
}

impl DetectorConfig {
    pub const BLUEPRINT: DetectorConfig = DetectorConfig {
        interval_ms: 50,
        misses: 3,
        grace_ms: 20,
    };
}

/// Why the standby decided the primary has failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    MissedHeartbeats,
    AttestationFailed,
}

impl Cause {
    pub fn code(self) -> &'static str {
        match self {
            Cause::MissedHeartbeats => "MISSED_HEARTBEATS",
            Cause::AttestationFailed => "ATTESTATION_FAILURE",
        }
    }
}

/// What the detector reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// `misses` heartbeats in a row are missing (fewer than the limit): a warning only.
    Missed { misses: u32, at_ms: u64 },
    /// The primary has failed. `at_ms` is when the deciding heartbeat was due (or the failed
    /// attestation arrived); `observed_ms` is when the detector saw it, `at_ms + grace` or later.
    Failed {
        cause: Cause,
        at_ms: u64,
        observed_ms: u64,
        last_heartbeat_ms: Option<u64>,
        rep_seq: u64,
    },
}

/// Counts missed heartbeats from one primary.
///
/// Heartbeat k after the last one received is due at `last + k × interval`, and is missed if
/// it has not arrived `grace` after that. The detector arms on the first good heartbeat: a
/// standby that has never heard its primary has nothing to take over from.
#[derive(Debug, Clone)]
pub struct Detector {
    cfg: DetectorConfig,
    peer: String,
    last_rx_ms: Option<u64>,
    last_seq: Option<u64>,
    rep_seq: u64,
    reported: u32,
    failed: bool,
}

impl Detector {
    pub fn new(cfg: DetectorConfig, peer: &str) -> Self {
        Detector {
            cfg,
            peer: peer.to_string(),
            last_rx_ms: None,
            last_seq: None,
            rep_seq: 0,
            reported: 0,
            failed: false,
        }
    }

    pub fn last_heartbeat_ms(&self) -> Option<u64> {
        self.last_rx_ms
    }

    /// Replication frames the primary had written at its last good heartbeat.
    pub fn rep_seq(&self) -> u64 {
        self.rep_seq
    }

    pub fn failed(&self) -> bool {
        self.failed
    }

    /// A decoded heartbeat arrived at `rx_ms`.
    pub fn on_heartbeat(&mut self, hb: &Heartbeat, rx_ms: u64) -> Result<Option<Verdict>, Refused> {
        if hb.node != self.peer {
            return Err(Refused::WrongNode);
        }
        if self.last_seq.is_some_and(|s| hb.seq <= s) {
            return Err(Refused::Replay);
        }
        if self.failed {
            return Ok(None);
        }
        self.last_seq = Some(hb.seq);
        self.last_rx_ms = Some(rx_ms);
        self.rep_seq = self.rep_seq.max(hb.rep_seq);
        self.reported = 0;
        if !hb.attestation_ok {
            self.failed = true;
            return Ok(Some(Verdict::Failed {
                cause: Cause::AttestationFailed,
                at_ms: rx_ms,
                observed_ms: rx_ms,
                last_heartbeat_ms: Some(rx_ms),
                rep_seq: self.rep_seq,
            }));
        }
        Ok(None)
    }

    /// When the next missed heartbeat would be noticed, if the detector is armed.
    pub fn next_deadline(&self) -> Option<u64> {
        if self.failed {
            return None;
        }
        let last = self.last_rx_ms?;
        Some(last + u64::from(self.reported + 1) * self.cfg.interval_ms + self.cfg.grace_ms)
    }

    /// Everything noticed by `now_ms`, oldest first. Stops at the failure.
    pub fn poll(&mut self, now_ms: u64) -> Vec<Verdict> {
        let mut out = Vec::new();
        while let Some(deadline) = self.next_deadline() {
            if deadline > now_ms {
                break;
            }
            self.reported += 1;
            let last = self.last_rx_ms.unwrap_or(0);
            let due = last + u64::from(self.reported) * self.cfg.interval_ms;
            if self.reported < self.cfg.misses {
                out.push(Verdict::Missed {
                    misses: self.reported,
                    at_ms: due,
                });
            } else {
                self.failed = true;
                out.push(Verdict::Failed {
                    cause: Cause::MissedHeartbeats,
                    at_ms: due,
                    observed_ms: now_ms,
                    last_heartbeat_ms: self.last_rx_ms,
                    rep_seq: self.rep_seq,
                });
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------
// State replication: the primary's inputs, in order, so the standby's tracker is identical
// ---------------------------------------------------------------------------------------------

/// One input the primary applied to its tracker. The standby applies the same inputs in the
/// same order to the same code, so its tracks (IDs, filters) are the primary's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// An ASTERIX block taken in at `now_ms`.
    Block { now_ms: u64, bytes: Vec<u8> },
    /// A tracker/ingest tick at `now_ms` (stale and dropped tracks, sensor silence).
    Tick { now_ms: u64 },
    /// N-8: the primary's whole state at `now_ms`, always the first frame of a stream, so a
    /// standby can join a primary that is already running (re-admission).
    Snapshot { now_ms: u64, bytes: Vec<u8> },
}

/// Why a replication frame was refused. The stream stops there: a standby never applies a
/// frame it cannot trust, and never skips one (its state would quietly differ).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    Io(String),
    Malformed,
    BadTag,
    /// Not the next frame: lost, repeated or reordered.
    OutOfSequence {
        expected: u64,
        got: u64,
    },
    KeyStore(String),
}

impl FrameError {
    pub fn code(&self) -> &'static str {
        match self {
            FrameError::Io(_) => "REPLICATION_IO",
            FrameError::Malformed => "REPLICATION_MALFORMED",
            FrameError::BadTag => "REPLICATION_BAD_TAG",
            FrameError::OutOfSequence { .. } => "REPLICATION_OUT_OF_SEQUENCE",
            FrameError::KeyStore(_) => "REPLICATION_KEY_STORE",
        }
    }
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Io(e) => write!(f, "replication stream: {e}"),
            FrameError::Malformed => write!(f, "replication frame malformed"),
            FrameError::BadTag => write!(f, "replication frame tag does not check out"),
            FrameError::OutOfSequence { expected, got } => {
                write!(f, "replication frame {got}, expected {expected}")
            }
            FrameError::KeyStore(e) => write!(f, "key store: {e}"),
        }
    }
}

/// `len u32 ‖ magic ‖ seq u64 ‖ kind u8 ‖ now u64 ‖ data ‖ tag`, `len` counting what follows it.
/// The tag covers magic to data, so a frame cannot be moved to another position.
pub fn frame(seq: u64, op: &Op, mac: &dyn Mac) -> Result<Vec<u8>, String> {
    let (kind, now, data): (u8, u64, &[u8]) = match op {
        Op::Block { now_ms, bytes } => (1, *now_ms, bytes),
        Op::Tick { now_ms } => (2, *now_ms, &[]),
        Op::Snapshot { now_ms, bytes } => (3, *now_ms, bytes),
    };
    if kind == 1 && data.len() > MAX_BLOCK {
        return Err(format!("block of {} bytes exceeds {MAX_BLOCK}", data.len()));
    }
    let mut body = Vec::with_capacity(4 + 8 + 1 + 8 + data.len());
    body.extend_from_slice(REP_MAGIC);
    body.extend_from_slice(&seq.to_be_bytes());
    body.push(kind);
    body.extend_from_slice(&now.to_be_bytes());
    body.extend_from_slice(data);
    let tag = mac.tag(&body)?;
    let len = body.len() + tag.len();
    if len > MAX_FRAME {
        return Err(format!("frame of {len} bytes exceeds {MAX_FRAME}"));
    }
    let mut out = Vec::with_capacity(4 + len);
    out.extend_from_slice(&(len as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Reads frames in order. The first frame is number 1.
#[derive(Debug, Default)]
pub struct FrameReader {
    applied: u64,
}

impl FrameReader {
    pub fn new() -> Self {
        Self::default()
    }

    /// Frames read and checked so far (the last sequence number).
    pub fn applied(&self) -> u64 {
        self.applied
    }

    /// The next frame. `Ok(None)` at a clean end of stream.
    pub fn next(&mut self, r: &mut impl Read, mac: &dyn Mac) -> Result<Option<Op>, FrameError> {
        let mut len = [0u8; 4];
        match r.read_exact(&mut len) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(FrameError::Io(e.to_string())),
        }
        let len = u32::from_be_bytes(len) as usize;
        if !(4 + 8 + 1 + 8 + TAG_LEN..=MAX_FRAME).contains(&len) {
            return Err(FrameError::Malformed);
        }
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf)
            .map_err(|e| FrameError::Io(e.to_string()))?;
        let (body, tag) = buf.split_at(len - TAG_LEN);
        if &body[..4] != REP_MAGIC {
            return Err(FrameError::Malformed);
        }
        if !mac.check(body, tag).map_err(FrameError::KeyStore)? {
            return Err(FrameError::BadTag);
        }
        let seq = u64::from_be_bytes(body[4..12].try_into().unwrap());
        let expected = self.applied + 1;
        if seq != expected {
            return Err(FrameError::OutOfSequence { expected, got: seq });
        }
        let now_ms = u64::from_be_bytes(body[13..21].try_into().unwrap());
        let op = match body[12] {
            1 if body.len() - 21 <= MAX_BLOCK => Op::Block {
                now_ms,
                bytes: body[21..].to_vec(),
            },
            2 if body.len() == 21 => Op::Tick { now_ms },
            // A snapshot only ever opens a stream.
            3 if seq == 1 => Op::Snapshot {
                now_ms,
                bytes: body[21..].to_vec(),
            },
            _ => return Err(FrameError::Malformed),
        };
        self.applied = seq;
        Ok(Some(op))
    }
}

// ---------------------------------------------------------------------------------------------
// The site's virtual IP (simulated: ADR-010 item 4)
// ---------------------------------------------------------------------------------------------

/// The site's virtual IP. Claiming it is like a gratuitous ARP: the last host to claim it is
/// the one the network sends to. In the harness it is a file both hosts can reach, replaced
/// atomically; on staging it is the real address (keepalived / BMC).
///
/// N-8: a fenced host cannot claim it, as a switch port shut by the fence carries nothing.
/// The fence list (`fenced/<host>` next to the address file) is written only by the BMC.
#[derive(Debug, Clone)]
pub struct Vip {
    path: PathBuf,
}

/// Why a claim was refused.
#[derive(Debug)]
pub enum ClaimError {
    /// This host is fenced: it returns only through a person's re-admission step.
    Fenced,
    Io(io::Error),
}

impl std::fmt::Display for ClaimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClaimError::Fenced => write!(f, "host is fenced"),
            ClaimError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl Vip {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Vip {
            path: path.as_ref().to_path_buf(),
        }
    }

    /// The fence list's directory, beside the address file.
    pub fn fence_dir(&self) -> PathBuf {
        self.path.with_file_name("fenced")
    }

    /// Is `node` fenced? An unreadable fence list counts as fenced (fail closed).
    pub fn fenced(&self, node: &str) -> bool {
        match std::fs::metadata(self.fence_dir().join(node)) {
            Ok(_) => true,
            Err(e) => e.kind() != io::ErrorKind::NotFound,
        }
    }

    /// Takes the address for `node` (atomic: readers see the old owner or the new one).
    /// Refused for a fenced host.
    pub fn claim(&self, node: &str) -> Result<(), ClaimError> {
        if self.fenced(node) {
            return Err(ClaimError::Fenced);
        }
        self.claim_unfenced(node).map_err(ClaimError::Io)
    }

    fn claim_unfenced(&self, node: &str) -> io::Result<()> {
        let tmp = self.path.with_extension(format!("{node}.tmp"));
        std::fs::write(&tmp, node.as_bytes())?;
        std::fs::rename(&tmp, &self.path)
    }

    /// Who holds the address now, if anyone.
    pub fn owner(&self) -> io::Result<Option<String>> {
        match std::fs::read_to_string(&self.path) {
            Ok(s) => Ok(Some(s.trim().to_string()).filter(|s| !s.is_empty())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}
