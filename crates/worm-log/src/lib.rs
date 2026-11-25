//! WORM security log (A-9, #30; ADR-004; Design Principle 5, FR-3.3).
//!
//! ```text
//!  security.audit.v1 event ──► Chain::append ──► record {seq, prev_hash, event, hash}
//!                                   │              hash = SHA-256(prev_hash ‖ canonical event)
//!                                   └─ every N records, and on islanding / reconnect:
//!                                      checkpoint {node, seq, hash} signed in the key store
//!
//!  JetStreamLog::write ──► stream SECURITY_AUDIT (edge)          deny_delete, deny_purge,
//!                          publish only if the stream's last      no rollup, file storage
//!                          sequence is the one we expect (no gaps, no interleaving)
//!  core: SECURITY_AUDIT_FROM_<edge> mirrors it, same deny flags, 3 replicas, kept 3 years
//!
//!  verify(entries, node key) ──► Ok(report) or Err(Break{at, reason})
//!     a changed, missing, extra or reordered record, or a forged checkpoint, is REPORTED
//! ```
//!
//! There is no edit or delete operation in this crate. Storage refuses delete and purge
//! (proven against a real server in `crates/bus/tests/worm.rs`, E-5); the chain makes any
//! change made below the storage layer visible.

use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use nexus_bus::async_nats::jetstream::{self, context::Context, stream};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// Hash before the first record: 64 zeros.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// A checkpoint is signed at least every this many records (ADR-004).
pub const CHECKPOINT_EVERY: u64 = 100;
/// Retention at the core (Product Owner decision, ADR-004): 3 years.
pub const CORE_RETENTION: Duration = Duration::from_secs(3 * 365 * 24 * 3600 + 24 * 3600);
/// Edge stream name.
pub const EDGE_STREAM: &str = "SECURITY_AUDIT";

/// Signs checkpoints. The real one is the node's key store (E-2).
pub trait CheckpointSigner {
    /// Raw r‖s ECDSA P-256 signature over SHA-256 of `message` (what PKCS#11 returns).
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String>;
}

/// One entry in the log.
#[derive(Debug, Clone, PartialEq)]
pub enum Entry {
    Record {
        seq: u64,
        prev_hash: String,
        event: Value,
        hash: String,
    },
    Checkpoint {
        node: String,
        seq: u64,
        hash: String,
        sig: String,
    },
}

impl Entry {
    pub fn to_json(&self) -> Value {
        match self {
            Entry::Record {
                seq,
                prev_hash,
                event,
                hash,
            } => {
                json!({"kind": "record", "seq": seq, "prev_hash": prev_hash, "event": event, "hash": hash})
            }
            Entry::Checkpoint {
                node,
                seq,
                hash,
                sig,
            } => json!({"kind": "checkpoint", "node": node, "seq": seq, "hash": hash, "sig": sig}),
        }
    }

    pub fn from_json(v: &Value) -> Option<Self> {
        let s = |k: &str| v[k].as_str().map(str::to_string);
        let n = |k: &str| v[k].as_u64();
        match v["kind"].as_str()? {
            "record" => Some(Entry::Record {
                seq: n("seq")?,
                prev_hash: s("prev_hash")?,
                event: v.get("event")?.clone(),
                hash: s("hash")?,
            }),
            "checkpoint" => Some(Entry::Checkpoint {
                node: s("node")?,
                seq: n("seq")?,
                hash: s("hash")?,
                sig: s("sig")?,
            }),
            _ => None,
        }
    }
}

/// The writer's side of the chain for one node.
pub struct Chain<S: CheckpointSigner> {
    node: String,
    signer: S,
    seq: u64,
    last_hash: String,
    since_checkpoint: u64,
}

impl<S: CheckpointSigner> fmt::Debug for Chain<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Chain")
            .field("node", &self.node)
            .field("seq", &self.seq)
            .finish()
    }
}

impl<S: CheckpointSigner> Chain<S> {
    pub fn new(node: &str, signer: S) -> Self {
        Self {
            node: node.into(),
            signer,
            seq: 0,
            last_hash: GENESIS.into(),
            since_checkpoint: 0,
        }
    }

    /// Continues a chain already in storage (A-9b: after a restart). `seq` and `last_hash`
    /// come from [`resume_point`], which checks the stored log first.
    pub fn resume(node: &str, signer: S, seq: u64, last_hash: &str) -> Self {
        Self {
            node: node.into(),
            signer,
            seq,
            last_hash: last_hash.into(),
            since_checkpoint: 0,
        }
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn last_hash(&self) -> &str {
        &self.last_hash
    }

    /// Wraps an event. Returns the record, then a checkpoint if one is due.
    pub fn append(&mut self, event: Value) -> Result<Vec<Entry>, String> {
        self.seq += 1;
        let hash = record_hash(&self.last_hash, &event);
        let rec = Entry::Record {
            seq: self.seq,
            prev_hash: std::mem::replace(&mut self.last_hash, hash.clone()),
            event,
            hash,
        };
        self.since_checkpoint += 1;
        let mut out = vec![rec];
        if self.since_checkpoint >= CHECKPOINT_EVERY {
            out.push(self.checkpoint()?);
        }
        Ok(out)
    }

    /// Signs a checkpoint now (also called on islanding and reconnect). Fails closed: if the
    /// key store is down, the caller gets the error.
    pub fn checkpoint(&mut self) -> Result<Entry, String> {
        let msg = checkpoint_message(&self.node, self.seq, &self.last_hash);
        let sig = self.signer.sign(&msg)?;
        self.since_checkpoint = 0;
        Ok(Entry::Checkpoint {
            node: self.node.clone(),
            seq: self.seq,
            hash: self.last_hash.clone(),
            sig: hex(&sig),
        })
    }
}

/// What a clean walk of the log found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub records: u64,
    pub checkpoints: u64,
    /// Records after the last signed checkpoint (chained but not yet signed).
    pub unsigned_tail: u64,
    pub last_hash: String,
}

/// Where and why the log stopped checking out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Break {
    /// Position in the entry list (0-based).
    pub at: usize,
    pub reason: BreakReason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BreakReason {
    /// The sequence number is not the next one: a record is missing, extra or moved.
    Sequence { expected: u64, got: u64 },
    /// `prev_hash` does not match the record before.
    Link,
    /// The record's hash does not match its content: it was changed.
    Content,
    /// A checkpoint names a different node, a different hash or position, or its signature
    /// does not verify with the node's key.
    Checkpoint,
    /// An entry that is not a record or a checkpoint.
    Unreadable,
}

impl BreakReason {
    pub fn indicator(&self) -> &'static str {
        match self {
            BreakReason::Sequence { .. } => "WORM_SEQUENCE_BREAK",
            BreakReason::Link => "WORM_LINK_BREAK",
            BreakReason::Content => "WORM_RECORD_ALTERED",
            BreakReason::Checkpoint => "WORM_CHECKPOINT_INVALID",
            BreakReason::Unreadable => "WORM_ENTRY_UNREADABLE",
        }
    }
}

/// Walks a node's log from the start and checks every link, hash and checkpoint.
pub fn verify(entries: &[Value], node: &str, node_key: &VerifyingKey) -> Result<Report, Break> {
    let mut expected = 1u64;
    let mut last_hash = GENESIS.to_string();
    let mut checkpoints = 0;
    let mut signed_upto = 0u64;
    for (at, raw) in entries.iter().enumerate() {
        let brk = |reason| Break { at, reason };
        match Entry::from_json(raw).ok_or_else(|| brk(BreakReason::Unreadable))? {
            Entry::Record {
                seq,
                prev_hash,
                event,
                hash,
            } => {
                if seq != expected {
                    return Err(brk(BreakReason::Sequence { expected, got: seq }));
                }
                if prev_hash != last_hash {
                    return Err(brk(BreakReason::Link));
                }
                if record_hash(&prev_hash, &event) != hash {
                    return Err(brk(BreakReason::Content));
                }
                last_hash = hash;
                expected += 1;
            }
            Entry::Checkpoint {
                node: n,
                seq,
                hash,
                sig,
            } => {
                let ok = n == node
                    && seq == expected - 1
                    && hash == last_hash
                    && unhex(&sig)
                        .and_then(|s| Signature::from_slice(&s).ok())
                        .map(|s| {
                            node_key
                                .verify(&checkpoint_message(&n, seq, &hash), &s)
                                .is_ok()
                        })
                        .unwrap_or(false);
                if !ok {
                    return Err(brk(BreakReason::Checkpoint));
                }
                checkpoints += 1;
                signed_upto = seq;
            }
        }
    }
    Ok(Report {
        records: expected - 1,
        checkpoints,
        unsigned_tail: expected - 1 - signed_upto,
        last_hash,
    })
}

/// Where to continue a stored log: `(last record's seq, its hash)`, or `(0, GENESIS)` for an
/// empty one. Walks and checks the whole log first; a log that does not check out is never
/// continued (A-9b: fail closed).
pub fn resume_point(
    entries: &[Value],
    node: &str,
    node_key: &VerifyingKey,
) -> Result<(u64, String), Break> {
    let r = verify(entries, node, node_key)?;
    Ok((r.records, r.last_hash))
}

/// Node key from the key store's public key (DER OCTET STRING or bare SEC1 point).
pub fn node_key(public_key: &[u8]) -> Result<VerifyingKey, String> {
    let point = match public_key {
        [0x04, 0x41, rest @ ..] if rest.len() == 65 && rest[0] == 0x04 => rest,
        p => p,
    };
    VerifyingKey::from_sec1_bytes(point).map_err(|_| "node public key is not a P-256 point".into())
}

/// SHA-256(prev_hash ‖ canonical event), lowercase hex.
pub fn record_hash(prev_hash: &str, event: &Value) -> String {
    let mut h = Sha256::new();
    h.update(prev_hash.as_bytes());
    h.update(canonical(event).as_bytes());
    hex(&h.finalize())
}

fn checkpoint_message(node: &str, seq: u64, hash: &str) -> Vec<u8> {
    canonical(&json!({"node": node, "seq": seq, "hash": hash, "type": "nad-worm-checkpoint-v1"}))
        .into_bytes()
}

/// JSON with object keys sorted at every level, no spaces. Independent of how serde_json is
/// configured, so the same event always hashes the same.
pub fn canonical(v: &Value) -> String {
    fn sort(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                let mut out = Map::new();
                for k in keys {
                    out.insert(k.clone(), sort(&m[k]));
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(sort).collect()),
            other => other.clone(),
        }
    }
    let sorted = sort(v);
    // serde_json writes objects in insertion order (sorted above) without spaces.
    serde_json::to_string(&sorted).expect("JSON value serialises")
}

// ---- storage ----------------------------------------------------------------------------

/// The edge stream: append-only (ADR-004 option B).
pub fn edge_stream_config(node: &str) -> stream::Config {
    stream::Config {
        name: EDGE_STREAM.into(),
        subjects: vec![format!("security.audit.{node}")],
        deny_delete: true,
        deny_purge: true,
        allow_rollup: false,
        storage: stream::StorageType::File,
        // ≥ 72 h and until the core confirms: never aged out at the edge.
        max_age: Duration::ZERO,
        ..Default::default()
    }
}

/// The core's copy of one edge's log: a mirror with the same deny flags, kept 3 years.
pub fn core_mirror_config(edge_stream: &str, edge: &str, replicas: usize) -> stream::Config {
    stream::Config {
        name: format!(
            "SECURITY_AUDIT_FROM_{}",
            edge.to_ascii_uppercase().replace('-', "_")
        ),
        mirror: Some(stream::Source {
            name: edge_stream.into(),
            ..Default::default()
        }),
        deny_delete: true,
        deny_purge: true,
        allow_rollup: false,
        storage: stream::StorageType::File,
        max_age: CORE_RETENTION,
        num_replicas: replicas,
        ..Default::default()
    }
}

/// Writes entries to a node's stream. Each publish names the stream sequence it expects to
/// follow, so two writers, a lost write or a stray message cannot slip into the chain.
pub struct JetStreamLog {
    js: Context,
    subject: String,
    last_stream_seq: u64,
}

impl JetStreamLog {
    /// Creates (or opens) the edge stream and resumes after its last message.
    pub async fn open(js: Context, node: &str) -> Result<Self, String> {
        let mut s = js
            .get_or_create_stream(edge_stream_config(node))
            .await
            .map_err(|e| format!("security log stream: {e}"))?;
        let last = s
            .info()
            .await
            .map_err(|e| format!("security log stream: {e}"))?
            .state
            .last_sequence;
        Ok(Self {
            js,
            subject: format!("security.audit.{node}"),
            last_stream_seq: last,
        })
    }

    /// Appends entries in order. Fails closed: an error means the entry is not in the log.
    pub async fn write(&mut self, entries: &[Entry]) -> Result<(), String> {
        for e in entries {
            let payload = Bytes::from(canonical(&e.to_json()));
            let msg = jetstream::message::PublishMessage::build()
                .payload(payload)
                .expected_last_sequence(self.last_stream_seq);
            let ack = self
                .js
                .send_publish(self.subject.clone(), msg)
                .await
                .map_err(|e| format!("security log write: {e}"))?
                .await
                .map_err(|e| format!("security log write: {e}"))?;
            self.last_stream_seq = ack.sequence;
        }
        Ok(())
    }
}

/// Reads every entry of a stream, in order, for [`verify`].
pub async fn read_all(js: &Context, stream_name: &str) -> Result<Vec<Value>, String> {
    let mut s = js
        .get_stream(stream_name)
        .await
        .map_err(|e| format!("read {stream_name}: {e}"))?;
    let state = s
        .info()
        .await
        .map_err(|e| format!("read {stream_name}: {e}"))?
        .state
        .clone();
    let mut out = Vec::new();
    for seq in state.first_sequence..=state.last_sequence {
        if state.messages == 0 {
            break;
        }
        let m = s
            .get_raw_message(seq)
            .await
            .map_err(|e| format!("read {stream_name} #{seq}: {e}"))?;
        out.push(
            serde_json::from_slice(&m.payload).unwrap_or(Value::String("<unreadable>".into())),
        );
    }
    Ok(out)
}

/// Lowercase hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}
