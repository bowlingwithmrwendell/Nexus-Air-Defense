//! Signed, encrypted track messages from the edge to the core (N-4, #206; FR-1.3, blueprint 3.1).
//!
//! ```text
//!  EDGE                                                         CORE
//!  telemetry.track.v3 ─► signature_hmac = HMAC-SHA-384(body)    envelope from the mTLS bus
//!        (key store)      body = canonical JSON, no signature        │
//!                    ─► AES-256-GCM(message), random 96-bit nonce    ├─ unknown edge / key? ── refuse
//!        (key store)      AAD = envelope name ‖ edge ‖ key id        ├─ GCM tag bad? ────────── refuse
//!                    ─► envelope {edge_id, key_id, sealed} ═══bus═══►├─ not a track message? ── refuse
//!                                                                    ├─ HMAC wrong? ─────────── refuse
//!                                                                    ├─ edge inside ≠ outside? ─ refuse
//!                                                                    ├─ too old / from future? ─ refuse
//!                                                                    ├─ event_id seen before? ── refuse
//!                                                                    └─ accept the track
//!                                                every refusal ─► security.audit.v1 (DENY)
//! ```
//!
//! Rules this crate keeps:
//!
//! * **Keys never leave the key store.** Both keys are per edge, shared with the core
//!   (ADR-008), sensitive and non-extractable; [`LinkKeys`] holds handles and labels only.
//! * **Fail closed.** Anything not proven good is refused, audited and dropped. There is no
//!   "accept unsigned" switch.
//! * **Nothing secret in a log or message.** Refusal audits carry the claimed edge, the reason
//!   and nothing from the payload.

/// FD-4 (#471): sensor health on `nad.sensor.<edge>`, sealed with the same link keys.
pub mod sensor;

use nexus_node_mode::Mode;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use nexus_keystore::{KeyStore, KeyStoreError, SecretKey, SecretKind};
use nexus_security::access::{audit_event, Decision, LoginRequest};
use serde_json::{json, Value};

/// Name and version of the envelope; also the first part of the AES-GCM additional data.
pub const ENVELOPE: &str = "nad.track-envelope.v1";
/// SC-2 (#313): one envelope per edge update, holding all of that edge's tracks, with one HMAC
/// and one AES-GCM in the key store (Product Owner, 2026-11-29: "batch per update"). At 10
/// edges × 10 Hz that is 100 key-store operations a second at the core, not 75,000.
pub const BATCH_ENVELOPE: &str = "nad.track-batch.v1";
/// CORE-6: between track updates an edge sends an empty sealed batch this often, so the core
/// can tell a quiet sky from a lost site (`nexus_core_state::coverage`).
pub const PRESENCE_EVERY_MS: u64 = 250;
/// The message schema inside the envelope: what an edge writes (FD-1, #468).
pub const MESSAGE_SCHEMA: &str = "telemetry.track.v3";
/// FD-1: the versions the core reads during the change, as (schema id, `schema_version`). An
/// edge not yet updated still sends version 2; its tracks keep flowing.
pub const READ_SCHEMAS: [(&str, &str); 2] = [
    ("telemetry.track.v3", "3.0.0"),
    ("telemetry.track.v2", "2.0.0"),
];
/// Bus subject for an edge's tracks: `nad.track.<edge id>`.
pub fn subject(edge_id: &str) -> String {
    format!("nad.track.{edge_id}")
}

/// Default oldest message the core accepts: 73 h. Covers the 72-hour isolation buffer (N-5)
/// replayed on rejoin (N-6), plus an hour of margin.
pub const DEFAULT_MAX_AGE_MS: u64 = 73 * 3_600_000;
/// Default clock skew allowed for a message stamped in the future.
pub const DEFAULT_MAX_SKEW_MS: u64 = 5_000;

/// The two keys one edge uses for its track messages: handles and labels only.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkKeys {
    pub edge_id: String,
    pub key_id: String,
    hmac: SecretKey,
    aes: SecretKey,
}

impl fmt::Debug for LinkKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkKeys")
            .field("edge_id", &self.edge_id)
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl LinkKeys {
    /// Key store labels: `nad-link-<edge>-<key id>-hmac` and `…-aes` (operational).
    pub fn labels(edge_id: &str, key_id: &str) -> (String, String) {
        Self::labels_in(Mode::Operational, edge_id, key_id)
    }

    /// OP-1: each mode has its own labels (`nad-link-…` / `nad-train-link-…`). A node only ever
    /// loads its own mode's keys, so an operational core can never open a training node's
    /// messages: they are refused as from an unknown edge or key, and audited.
    pub fn labels_in(mode: Mode, edge_id: &str, key_id: &str) -> (String, String) {
        let p = mode.link_key_prefix();
        (
            format!("{p}{edge_id}-{key_id}-hmac"),
            format!("{p}{edge_id}-{key_id}-aes"),
        )
    }

    /// Finds an edge's keys already in the store (loaded by the key ceremony, ADR-008).
    pub fn load(store: &KeyStore, edge_id: &str, key_id: &str) -> Result<Self, KeyStoreError> {
        Self::load_in(store, Mode::Operational, edge_id, key_id)
    }

    /// OP-1: [`LinkKeys::load`] for a node in `mode`.
    pub fn load_in(
        store: &KeyStore,
        mode: Mode,
        edge_id: &str,
        key_id: &str,
    ) -> Result<Self, KeyStoreError> {
        let (h, a) = Self::labels_in(mode, edge_id, key_id);
        Ok(Self {
            edge_id: edge_id.into(),
            key_id: key_id.into(),
            hmac: store.secret_key(&h, SecretKind::Hmac)?,
            aes: store.secret_key(&a, SecretKind::Aes)?,
        })
    }

    /// Makes an edge's keys inside the store. For CI and tests, where edge and core share one
    /// token; in the field the ceremony in ADR-008 puts the same keys in both stores.
    pub fn generate(store: &KeyStore, edge_id: &str, key_id: &str) -> Result<Self, KeyStoreError> {
        Self::generate_in(store, Mode::Operational, edge_id, key_id)
    }

    /// OP-1: [`LinkKeys::generate`] for a node in `mode`.
    pub fn generate_in(
        store: &KeyStore,
        mode: Mode,
        edge_id: &str,
        key_id: &str,
    ) -> Result<Self, KeyStoreError> {
        let (h, a) = Self::labels_in(mode, edge_id, key_id);
        Ok(Self {
            edge_id: edge_id.into(),
            key_id: key_id.into(),
            hmac: store.generate_secret_key(&h, SecretKind::Hmac)?,
            aes: store.generate_secret_key(&a, SecretKind::Aes)?,
        })
    }

    /// Removes both keys (tests).
    pub fn destroy(self, store: &KeyStore) -> Result<(), KeyStoreError> {
        store.destroy_secret(self.hmac)?;
        store.destroy_secret(self.aes)
    }
}

/// Why the edge could not seal a message. Nothing is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealError {
    /// Not a JSON object, or its `edge_node_id` is not this edge's.
    NotOurTrack(String),
    KeyStore(KeyStoreError),
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotOurTrack(why) => write!(f, "not this edge's track message: {why}"),
            Self::KeyStore(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SealError {}

impl From<KeyStoreError> for SealError {
    fn from(e: KeyStoreError) -> Self {
        Self::KeyStore(e)
    }
}

/// The additional data AES-GCM authenticates: the envelope name, edge and key id, each
/// length-prefixed so no two different pairs give the same bytes. Moving a sealed payload into
/// another edge's envelope breaks the tag.
fn aad(edge_id: &str, key_id: &str) -> Vec<u8> {
    aad_for(ENVELOPE, edge_id, key_id)
}

/// The same, for an envelope kind; a single-track payload can't be passed off as a batch.
fn aad_for(kind: &str, edge_id: &str, key_id: &str) -> Vec<u8> {
    format!(
        "{kind}|{}:{edge_id}|{}:{key_id}",
        edge_id.len(),
        key_id.len()
    )
    .into_bytes()
}

/// The bytes the HMAC covers: the message without `signature_hmac`, as canonical JSON.
fn signed_bytes(message: &Value) -> Vec<u8> {
    let mut body = message.clone();
    if let Some(m) = body.as_object_mut() {
        m.remove("signature_hmac");
    }
    nexus_worm_log::canonical(&body).into_bytes()
}

/// Edge side, step 1: fills in `signature_hmac` (HMAC-SHA-384 in the key store, lowercase hex).
pub fn sign(store: &KeyStore, keys: &LinkKeys, mut track: Value) -> Result<Value, SealError> {
    match track.get("edge_node_id").and_then(Value::as_str) {
        Some(id) if id == keys.edge_id => {}
        Some(id) => return Err(SealError::NotOurTrack(format!("edge_node_id is {id}"))),
        None => return Err(SealError::NotOurTrack("no edge_node_id".into())),
    }
    let tag = store.hmac_sha384(&keys.hmac, &signed_bytes(&track))?;
    track["signature_hmac"] = Value::String(nexus_worm_log::hex(&tag));
    Ok(track)
}

/// Edge side: signs the track, encrypts it and wraps it in the envelope for the bus.
pub fn seal(store: &KeyStore, keys: &LinkKeys, track: Value) -> Result<Value, SealError> {
    let signed = sign(store, keys, track)?;
    let plain = nexus_worm_log::canonical(&signed);
    let sealed = store.aes_gcm_seal(
        &keys.aes,
        &aad(&keys.edge_id, &keys.key_id),
        plain.as_bytes(),
    )?;
    Ok(json!({
        "envelope": ENVELOPE,
        "edge_id": keys.edge_id,
        "key_id": keys.key_id,
        "sealed": B64.encode(sealed),
    }))
}

/// SC-2: seals every track of one edge update into one batch envelope. Each track keeps its
/// own `event_id`; their `signature_hmac` is null, because the batch's HMAC covers them all.
/// `batch_id` is a UUIDv7 made by the edge for this batch (replay and age are checked on it).
///
/// Sealed payload: `HMAC-SHA-384(body)` (48 bytes) followed by `body`, the batch as JSON. The HMAC covers the exact bytes the core parses, so the core never re-serialises a
/// 750-track batch to check it (SC-2: that cost more than the cryptography).
pub fn seal_batch(
    store: &KeyStore,
    keys: &LinkKeys,
    batch_id: &str,
    tracks: Vec<Value>,
) -> Result<Value, SealError> {
    seal_batch_with_notes(store, keys, batch_id, tracks, Vec::new())
}

/// RH-4 (#420): at most this many notes ride in one batch.
pub const MAX_NOTES: usize = 8;

/// RH-4 (#420): [`seal_batch`] with notes for the core (e.g. a neighbour's re-home note,
/// `nexus_rehome::Note`). The notes are inside the same HMAC and AES-GCM as the tracks, so only
/// this edge's keys can put a note in, and the core reads the sender from those keys, never from
/// the note. With no notes the batch is byte-for-byte the one [`seal_batch`] always made.
pub fn seal_batch_with_notes(
    store: &KeyStore,
    keys: &LinkKeys,
    batch_id: &str,
    tracks: Vec<Value>,
    notes: Vec<Value>,
) -> Result<Value, SealError> {
    if notes.len() > MAX_NOTES || notes.iter().any(|n| !n.is_object()) {
        return Err(SealError::NotOurTrack(format!(
            "notes: at most {MAX_NOTES}, each an object"
        )));
    }
    let mut list = Vec::with_capacity(tracks.len());
    for mut t in tracks {
        match t.get("edge_node_id").and_then(Value::as_str) {
            Some(id) if id == keys.edge_id => {}
            Some(id) => return Err(SealError::NotOurTrack(format!("edge_node_id is {id}"))),
            None => return Err(SealError::NotOurTrack("no edge_node_id".into())),
        }
        t["signature_hmac"] = Value::Null;
        list.push(t);
    }
    // The HMAC covers these exact bytes, so they need no canonical form: the core verifies the
    // bytes it received and parses them once.
    let mut batch = json!({
        "batch_schema": BATCH_ENVELOPE,
        "batch_id": batch_id,
        "edge_node_id": keys.edge_id,
        "tracks": list,
    });
    if !notes.is_empty() {
        batch["notes"] = Value::Array(notes);
    }
    let body = serde_json::to_vec(&batch)
        .map_err(|e| SealError::NotOurTrack(format!("batch not serialisable: {e}")))?;
    let tag = store.hmac_sha384(&keys.hmac, &body)?;
    let mut plain = Vec::with_capacity(tag.len() + body.len());
    plain.extend_from_slice(&tag);
    plain.extend_from_slice(&body);
    let sealed = store.aes_gcm_seal(
        &keys.aes,
        &aad_for(BATCH_ENVELOPE, &keys.edge_id, &keys.key_id),
        &plain,
    )?;
    Ok(json!({
        "envelope": BATCH_ENVELOPE,
        "edge_id": keys.edge_id,
        "key_id": keys.key_id,
        "sealed": B64.encode(sealed),
    }))
}

/// RH-5 (#421): the core's witness statement to one neighbour, sealed with that neighbour's own
/// link keys. Its own envelope name goes into the AES-GCM associated data, so a batch the edge
/// sealed itself can never be read as a witness (and the edge never seals one).
pub const WITNESS_ENVELOPE: &str = "nad.core-witness.v1";
/// RH-5: a witness statement older than this is refused (the neighbour needs a current one).
pub const WITNESS_MAX_AGE_MS: u64 = 2_000;
/// RH-5: allowed clock skew between the core and an edge for a witness statement.
pub const WITNESS_MAX_SKEW_MS: u64 = 1_000;

/// RH-5: the subject the core posts `edge_id`'s witness statements on.
pub fn witness_subject(edge_id: &str) -> String {
    format!("nad.witness.{edge_id}")
}

/// RH-5: seals one statement for the neighbour whose `keys` these are. `id` is a UUIDv7 made
/// by the core (age and replay are checked on it).
pub fn seal_witness(
    store: &KeyStore,
    keys: &LinkKeys,
    id: &str,
    statement: Value,
) -> Result<Value, SealError> {
    let body = serde_json::to_vec(&json!({"witness_schema": WITNESS_ENVELOPE, "id": id,
        "to": keys.edge_id, "statement": statement}))
    .map_err(|e| SealError::NotOurTrack(format!("witness not serialisable: {e}")))?;
    let tag = store.hmac_sha384(&keys.hmac, &body)?;
    let mut plain = Vec::with_capacity(tag.len() + body.len());
    plain.extend_from_slice(&tag);
    plain.extend_from_slice(&body);
    let sealed = store.aes_gcm_seal(
        &keys.aes,
        &aad_for(WITNESS_ENVELOPE, &keys.edge_id, &keys.key_id),
        &plain,
    )?;
    Ok(
        json!({"envelope": WITNESS_ENVELOPE, "edge_id": keys.edge_id, "key_id": keys.key_id,
              "sealed": B64.encode(sealed)}),
    )
}

/// RH-5: the statement ids a neighbour has already accepted (replays refused), by time.
#[derive(Debug, Default)]
pub struct WitnessSeen {
    ids: HashSet<String>,
    by_time: BTreeSet<(u64, String)>,
}

/// RH-5: opens a witness statement taken off `bus_subject` with this edge's own `keys`. The
/// checks: the subject is this edge's witness subject, the envelope names this edge and key,
/// AES-GCM (associated data bound to the witness envelope), HMAC over the exact body, addressed
/// to this edge, age, skew and replay. Returns the statement (still to be read by the caller).
pub fn open_witness(
    store: &KeyStore,
    keys: &LinkKeys,
    bus_subject: &str,
    envelope: &[u8],
    now_ms: u64,
    seen: &mut WitnessSeen,
) -> Result<Value, Refusal> {
    use Refusal::*;
    let env: Value = serde_json::from_slice(envelope).map_err(|_| MalformedEnvelope)?;
    let field = |k: &str| env.get(k).and_then(Value::as_str);
    if field("envelope") != Some(WITNESS_ENVELOPE) {
        return Err(MalformedEnvelope);
    }
    if bus_subject != witness_subject(&keys.edge_id) || field("edge_id") != Some(&keys.edge_id) {
        return Err(EdgeMismatch);
    }
    if field("key_id") != Some(&keys.key_id) {
        return Err(UnknownKey);
    }
    let sealed = B64
        .decode(field("sealed").ok_or(MalformedEnvelope)?)
        .map_err(|_| MalformedEnvelope)?;
    let plain = store
        .aes_gcm_open(
            &keys.aes,
            &aad_for(WITNESS_ENVELOPE, &keys.edge_id, &keys.key_id),
            &sealed,
        )
        .map_err(|_| BadTag)?
        .ok_or(BadTag)?;
    if plain.len() <= BATCH_TAG {
        return Err(MalformedMessage);
    }
    let (tag, body) = plain.split_at(BATCH_TAG);
    if !store
        .hmac_sha384_verify(&keys.hmac, body, tag)
        .map_err(|_| BadSignature)?
    {
        return Err(BadSignature);
    }
    let mut v: Value = serde_json::from_slice(body).map_err(|_| MalformedMessage)?;
    if v["witness_schema"].as_str() != Some(WITNESS_ENVELOPE) {
        return Err(MalformedMessage);
    }
    if v["to"].as_str() != Some(&keys.edge_id) {
        return Err(EdgeMismatch);
    }
    let id = v["id"].as_str().ok_or(MalformedMessage)?.to_string();
    let at = uuid_v7_ms(&id).ok_or(MalformedMessage)?;
    if at > now_ms.saturating_add(WITNESS_MAX_SKEW_MS) {
        return Err(FromFuture);
    }
    let oldest = now_ms.saturating_sub(WITNESS_MAX_AGE_MS);
    if at < oldest {
        return Err(TooOld);
    }
    while let Some(first) = seen.by_time.first().cloned() {
        if first.0 >= oldest {
            break;
        }
        seen.by_time.remove(&first);
        seen.ids.remove(&first.1);
    }
    if !seen.ids.insert(id.clone()) {
        return Err(Replayed);
    }
    seen.by_time.insert((at, id));
    Ok(v["statement"].take())
}

/// RH-4 (#420): one batch as the core opened it.
#[derive(Debug, Clone, PartialEq)]
pub struct Opened {
    pub tracks: Vec<Value>,
    /// Notes for the core (none in most batches).
    pub notes: Vec<Value>,
    /// The batch's time (from its UUIDv7 `batch_id`), Unix ms.
    pub batch_ms: u64,
}

/// Length of the HMAC-SHA-384 tag at the start of a sealed batch.
const BATCH_TAG: usize = 48;

/// Why the core refused a message. Every refusal is audited; the message is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// Not an envelope this core understands.
    MalformedEnvelope,
    /// No keys for this edge: not one of ours.
    UnknownEdge,
    /// A known edge, but a key id the core does not hold.
    UnknownKey,
    /// AES-GCM tag check failed: changed in transit, wrong key, or moved between edges.
    BadTag,
    /// Decrypted, but not a well-formed `telemetry.track.v3` (or, during the change, v2) message.
    MalformedMessage,
    /// The HMAC does not match the message.
    BadSignature,
    /// The message names a different edge than the envelope it came in.
    EdgeMismatch,
    /// This edge's event_id was already accepted.
    Replayed,
    /// Older than the core accepts.
    TooOld,
    /// Stamped further in the future than the allowed clock skew.
    FromFuture,
}

impl Refusal {
    /// The threat indicator written to the audit event.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedEnvelope => "MALFORMED_ENVELOPE",
            Self::UnknownEdge => "UNKNOWN_EDGE",
            Self::UnknownKey => "UNKNOWN_KEY",
            Self::BadTag => "BAD_TAG",
            Self::MalformedMessage => "MALFORMED_MESSAGE",
            Self::BadSignature => "BAD_SIGNATURE",
            Self::EdgeMismatch => "EDGE_MISMATCH",
            Self::Replayed => "REPLAYED",
            Self::TooOld => "TOO_OLD",
            Self::FromFuture => "FROM_FUTURE",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Core side: checks every message from every edge it trusts.
#[derive(Clone)]
pub struct Receiver {
    keys: HashMap<String, Vec<LinkKeys>>,
    seen: HashMap<String, Seen>,
    max_age_ms: u64,
    max_skew_ms: u64,
    accepted: u64,
    tracks_accepted: u64,
    refused: HashMap<Refusal, u64>,
}

/// Accepted event_ids for one edge, dropped once older than the age limit (anything that old
/// is refused as too old anyway, so forgetting it cannot let a replay through).
#[derive(Default, Clone)]
struct Seen {
    ids: HashSet<String>,
    by_time: BTreeSet<(u64, String)>,
}

impl Seen {
    fn prune(&mut self, oldest_ms: u64) {
        while let Some((t, _)) = self.by_time.first() {
            if *t >= oldest_ms {
                break;
            }
            let (_, id) = self.by_time.pop_first().expect("checked non-empty");
            self.ids.remove(&id);
        }
    }
}

impl Default for Receiver {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_AGE_MS, DEFAULT_MAX_SKEW_MS)
    }
}

impl Receiver {
    pub fn new(max_age_ms: u64, max_skew_ms: u64) -> Self {
        Self {
            keys: HashMap::new(),
            seen: HashMap::new(),
            max_age_ms,
            max_skew_ms,
            accepted: 0,
            tracks_accepted: 0,
            refused: HashMap::new(),
        }
    }

    /// Trusts an edge's keys (several key ids per edge are allowed, for rotation).
    pub fn trust(&mut self, keys: LinkKeys) {
        self.keys
            .entry(keys.edge_id.clone())
            .or_default()
            .push(keys);
    }

    /// Messages accepted so far.
    pub fn accepted(&self) -> u64 {
        self.accepted
    }

    /// Messages refused so far, by reason.
    pub fn refused(&self, why: Refusal) -> u64 {
        self.refused.get(&why).copied().unwrap_or(0)
    }

    /// Event ids currently remembered for replay checks (all edges).
    pub fn remembered(&self) -> usize {
        self.seen.values().map(|s| s.ids.len()).sum()
    }

    /// Opens one envelope as it came off the bus. Returns the verified track message, or the
    /// refusal; a refusal has already gone to `audit` as a `security.audit.v1` DENY event.
    pub fn open(
        &mut self,
        store: &KeyStore,
        envelope: &[u8],
        now_ms: u64,
        audit: &mut dyn FnMut(Value),
    ) -> Result<Value, Refusal> {
        let mut claimed = String::from("unknown");
        let result = self.check(store, envelope, now_ms, &mut claimed);
        match &result {
            Ok(_) => self.accepted += 1,
            Err(why) => {
                *self.refused.entry(*why).or_default() += 1;
                audit(refusal_event(&claimed, *why));
            }
        }
        result
    }

    /// [`Receiver::open`] for an envelope taken off the bus (WIRE-1, #303): the subject it
    /// arrived on must be the one its edge publishes to (`nad.track.<edge>`), so one edge cannot
    /// post on another edge's subject. A mismatch is refused as [`Refusal::EdgeMismatch`],
    /// counted and audited like every other refusal.
    pub fn open_from(
        &mut self,
        store: &KeyStore,
        bus_subject: &str,
        envelope: &[u8],
        now_ms: u64,
        audit: &mut dyn FnMut(Value),
    ) -> Result<Value, Refusal> {
        let claimed = serde_json::from_slice::<Value>(envelope)
            .ok()
            .and_then(|v| v.get("edge_id").and_then(Value::as_str).map(str::to_string));
        if let Some(edge) = &claimed {
            if bus_subject != subject(edge) {
                *self.refused.entry(Refusal::EdgeMismatch).or_default() += 1;
                audit(refusal_event(edge, Refusal::EdgeMismatch));
                return Err(Refusal::EdgeMismatch);
            }
        }
        self.open(store, envelope, now_ms, audit)
    }

    /// SC-2: opens a batch envelope taken off `bus_subject`. The checks are those of a single
    /// message, once for the batch: subject, known edge and key, tag, HMAC, edge inside and out,
    /// age and replay (of the batch and of every track's event_id). Any failure refuses the whole
    /// batch, audited once. On success returns its tracks.
    pub fn open_batch_from(
        &mut self,
        store: &KeyStore,
        bus_subject: &str,
        envelope: &[u8],
        now_ms: u64,
        audit: &mut dyn FnMut(Value),
    ) -> Result<Vec<Value>, Refusal> {
        self.open_batch_with_notes_from(store, bus_subject, envelope, now_ms, audit)
            .map(|b| b.tracks)
    }

    /// RH-4 (#420): [`Receiver::open_batch_from`], also returning the batch's notes and its
    /// time. The notes passed every check the tracks did; what they may change is the caller's
    /// rule (the core's `nexus_core_state::rehome_notes`).
    pub fn open_batch_with_notes_from(
        &mut self,
        store: &KeyStore,
        bus_subject: &str,
        envelope: &[u8],
        now_ms: u64,
        audit: &mut dyn FnMut(Value),
    ) -> Result<Opened, Refusal> {
        let mut claimed = String::from("unknown");
        let result = self.check_batch(store, bus_subject, envelope, now_ms, &mut claimed);
        match &result {
            Ok(b) => {
                self.accepted += 1;
                self.tracks_accepted += b.tracks.len() as u64;
            }
            Err(why) => {
                *self.refused.entry(*why).or_default() += 1;
                audit(refusal_event(&claimed, *why));
            }
        }
        result
    }

    /// Tracks accepted inside batches (SC-2); `accepted` counts envelopes.
    pub fn tracks_accepted(&self) -> u64 {
        self.tracks_accepted
    }

    fn check_batch(
        &mut self,
        store: &KeyStore,
        bus_subject: &str,
        envelope: &[u8],
        now_ms: u64,
        claimed: &mut String,
    ) -> Result<Opened, Refusal> {
        use Refusal::*;
        let env: Value = serde_json::from_slice(envelope).map_err(|_| MalformedEnvelope)?;
        let field = |k: &str| env.get(k).and_then(Value::as_str);
        if field("envelope") != Some(BATCH_ENVELOPE) {
            return Err(MalformedEnvelope);
        }
        let (Some(edge_id), Some(key_id), Some(sealed)) =
            (field("edge_id"), field("key_id"), field("sealed"))
        else {
            return Err(MalformedEnvelope);
        };
        if edge_id.len() <= 32 && edge_id.chars().all(|c| c.is_ascii_graphic()) {
            *claimed = edge_id.to_string();
        }
        if bus_subject != subject(edge_id) {
            return Err(EdgeMismatch);
        }
        let keys = self.keys.get(edge_id).ok_or(UnknownEdge)?;
        let keys = keys.iter().find(|k| k.key_id == key_id).ok_or(UnknownKey)?;
        let sealed = B64.decode(sealed).map_err(|_| MalformedEnvelope)?;
        let plain = store
            .aes_gcm_open(
                &keys.aes,
                &aad_for(BATCH_ENVELOPE, edge_id, key_id),
                &sealed,
            )
            .map_err(|_| BadTag)?
            .ok_or(BadTag)?;
        // 2. The signature over the exact body bytes, checked inside the key store.
        if plain.len() <= BATCH_TAG {
            return Err(MalformedMessage);
        }
        let (tag, body) = plain.split_at(BATCH_TAG);
        if !store
            .hmac_sha384_verify(&keys.hmac, body, tag)
            .map_err(|_| BadSignature)?
        {
            return Err(BadSignature);
        }
        let mut batch: Value = serde_json::from_slice(body).map_err(|_| MalformedMessage)?;
        if batch["batch_schema"].as_str() != Some(BATCH_ENVELOPE) {
            return Err(MalformedMessage);
        }
        let batch_ms = batch["batch_id"]
            .as_str()
            .and_then(uuid_v7_ms)
            .ok_or(MalformedMessage)?;
        let tracks = batch["tracks"].as_array().ok_or(MalformedMessage)?;
        // RH-4: notes are optional; when present, a short list of objects, or the batch is
        // malformed (refused whole, like a malformed track).
        match batch.get("notes") {
            None => {}
            Some(Value::Array(n)) if n.len() <= MAX_NOTES && n.iter().all(Value::is_object) => {}
            Some(_) => return Err(MalformedMessage),
        }
        let mut events = Vec::with_capacity(tracks.len());
        for t in tracks {
            events.push(well_formed_in_batch(t).ok_or(MalformedMessage)?);
        }
        if batch["edge_node_id"].as_str() != Some(edge_id)
            || tracks
                .iter()
                .any(|t| t["edge_node_id"].as_str() != Some(edge_id))
        {
            return Err(EdgeMismatch);
        }
        if batch_ms > now_ms.saturating_add(self.max_skew_ms) {
            return Err(FromFuture);
        }
        let oldest = now_ms.saturating_sub(self.max_age_ms);
        if batch_ms < oldest {
            return Err(TooOld);
        }
        let seen = self.seen.entry(edge_id.to_string()).or_default();
        seen.prune(oldest);
        let batch_key = format!("batch:{}", batch["batch_id"].as_str().unwrap_or_default());
        let ids: Vec<String> = tracks
            .iter()
            .map(|t| t["event_id"].as_str().unwrap_or_default().to_string())
            .collect();
        let mut fresh = std::collections::HashSet::new();
        if seen.ids.contains(&batch_key)
            || ids
                .iter()
                .any(|id| seen.ids.contains(id) || !fresh.insert(id))
        {
            return Err(Replayed);
        }
        seen.ids.insert(batch_key.clone());
        seen.by_time.insert((batch_ms, batch_key));
        for (id, ms) in ids.into_iter().zip(events) {
            seen.ids.insert(id.clone());
            seen.by_time.insert((ms, id));
        }
        let notes = match batch.get_mut("notes").map(Value::take) {
            Some(Value::Array(n)) => n,
            _ => Vec::new(),
        };
        match batch["tracks"].take() {
            Value::Array(tracks) => Ok(Opened {
                tracks,
                notes,
                batch_ms,
            }),
            _ => Err(MalformedMessage),
        }
    }

    fn check(
        &mut self,
        store: &KeyStore,
        envelope: &[u8],
        now_ms: u64,
        claimed: &mut String,
    ) -> Result<Value, Refusal> {
        use Refusal::*;
        let env: Value = serde_json::from_slice(envelope).map_err(|_| MalformedEnvelope)?;
        let field = |k: &str| env.get(k).and_then(Value::as_str);
        if field("envelope") != Some(ENVELOPE) {
            return Err(MalformedEnvelope);
        }
        let (Some(edge_id), Some(key_id), Some(sealed)) =
            (field("edge_id"), field("key_id"), field("sealed"))
        else {
            return Err(MalformedEnvelope);
        };
        // Only a short, printable edge id goes into the audit record.
        if edge_id.len() <= 32 && edge_id.chars().all(|c| c.is_ascii_graphic()) {
            *claimed = edge_id.to_string();
        }
        let keys = self.keys.get(edge_id).ok_or(UnknownEdge)?;
        let keys = keys.iter().find(|k| k.key_id == key_id).ok_or(UnknownKey)?;
        let sealed = B64.decode(sealed).map_err(|_| MalformedEnvelope)?;

        // 1. Decrypt; the tag covers the payload and the envelope's edge and key id.
        let plain = store
            .aes_gcm_open(&keys.aes, &aad(edge_id, key_id), &sealed)
            .map_err(|_| BadTag)?
            .ok_or(BadTag)?;
        let msg: Value = serde_json::from_slice(&plain).map_err(|_| MalformedMessage)?;
        let event_ms = well_formed(&msg).ok_or(MalformedMessage)?;

        // 2. The signature, checked inside the key store.
        let tag = hex_bytes(msg["signature_hmac"].as_str().unwrap_or_default())
            .ok_or(MalformedMessage)?;
        if !store
            .hmac_sha384_verify(&keys.hmac, &signed_bytes(&msg), &tag)
            .map_err(|_| BadSignature)?
        {
            return Err(BadSignature);
        }

        // 3. The message is about the edge it came from.
        if msg["edge_node_id"].as_str() != Some(edge_id) {
            return Err(EdgeMismatch);
        }

        // 4. Time, then replay.
        if event_ms > now_ms.saturating_add(self.max_skew_ms) {
            return Err(FromFuture);
        }
        let oldest = now_ms.saturating_sub(self.max_age_ms);
        if event_ms < oldest {
            return Err(TooOld);
        }
        let seen = self.seen.entry(edge_id.to_string()).or_default();
        seen.prune(oldest);
        let id = msg["event_id"].as_str().unwrap_or_default().to_string();
        if !seen.ids.insert(id.clone()) {
            return Err(Replayed);
        }
        seen.by_time.insert((event_ms, id));
        Ok(msg)
    }
}

/// The fields each version in [`READ_SCHEMAS`] requires, read from the embedded schemas once
/// (SC-2: parsing the schema for every track of a 750-track batch cost more than the
/// cryptography).
fn required_by_version() -> &'static [(&'static str, Vec<String>)] {
    static FIELDS: std::sync::OnceLock<Vec<(&'static str, Vec<String>)>> =
        std::sync::OnceLock::new();
    FIELDS.get_or_init(|| {
        READ_SCHEMAS
            .iter()
            .map(|(id, version)| {
                let fields = nexus_schemas::schema(id)
                    .and_then(|s| {
                        s["required"].as_array().map(|a| {
                            a.iter()
                                .filter_map(|f| f.as_str().map(str::to_string))
                                .collect()
                        })
                    })
                    .expect("each track schema read is embedded with its required fields");
                (*version, fields)
            })
            .collect()
    })
}

/// Every field its own version requires (FD-1: version 3, or version 2 during the change). A
/// message that mixes them, or names another version, is not well formed.
fn has_required_fields(obj: &serde_json::Map<String, Value>) -> Option<()> {
    let version = obj.get("schema_version")?.as_str()?;
    let (_, fields) = required_by_version().iter().find(|(v, _)| *v == version)?;
    fields
        .iter()
        .all(|f| obj.contains_key(f.as_str()))
        .then_some(())
}

/// A track inside a batch: every field its version requires (v3, or v2 during the change), a
/// null `signature_hmac` (the batch's HMAC covers it), and a UUIDv7 event_id. Returns its time.
fn well_formed_in_batch(msg: &Value) -> Option<u64> {
    let obj = msg.as_object()?;
    has_required_fields(obj)?;
    if !obj.get("signature_hmac")?.is_null() {
        return None;
    }
    obj.get("edge_node_id")?.as_str()?;
    uuid_v7_ms(obj.get("event_id")?.as_str()?)
}

/// Checks the message has every field its version requires (v3, or v2 during the change), a
/// 96-hex-digit signature and a UUIDv7 event_id. Returns the event_id's time in Unix
/// milliseconds.
fn well_formed(msg: &Value) -> Option<u64> {
    let obj = msg.as_object()?;
    has_required_fields(obj)?;
    let sig = obj.get("signature_hmac")?.as_str()?;
    if sig.len() != 96
        || !sig
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    obj.get("edge_node_id")?.as_str()?;
    uuid_v7_ms(obj.get("event_id")?.as_str()?)
}

/// The millisecond timestamp in a lowercase UUID version 7, or None if it is not one.
pub fn uuid_v7_ms(id: &str) -> Option<u64> {
    let b = id.as_bytes();
    let dashes = [8, 13, 18, 23];
    if b.len() != 36 || dashes.iter().any(|&i| b[i] != b'-') {
        return None;
    }
    let hexok = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
    if !b
        .iter()
        .enumerate()
        .all(|(i, &c)| dashes.contains(&i) || hexok(c))
    {
        return None;
    }
    if b[14] != b'7' || !matches!(b[19], b'8' | b'9' | b'a' | b'b') {
        return None;
    }
    let ms_hex = format!("{}{}", &id[0..8], &id[9..13]);
    u64::from_str_radix(&ms_hex, 16).ok()
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// The audit record for a refused message: who it claimed to be from and why. Nothing from
/// the payload, and no key material, ever goes in.
fn refusal_event(edge: &str, why: Refusal) -> Value {
    let actor = LoginRequest {
        principal: format!("edge:{edge}"),
        role: "EDGE_NODE".into(),
        local: false,
        device_fingerprint: edge.into(),
        source_ip: "bus".into(),
    };
    audit_event(
        &actor,
        "TRACK_MESSAGE_RECEIVE",
        MESSAGE_SCHEMA,
        Decision::Deny,
        &[why.code()],
        "MESSAGE_DROPPED",
        SystemTime::now(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_time_from_a_uuid_v7() {
        assert_eq!(
            uuid_v7_ms("019ac1f0-1234-7abc-8def-0123456789ab"),
            Some(0x019a_c1f0_1234)
        );
        for bad in [
            "019ac1f0-1234-4abc-8def-0123456789ab", // version 4
            "019ac1f0-1234-7abc-cdef-0123456789ab", // wrong variant
            "019AC1F0-1234-7abc-8def-0123456789ab", // uppercase
            "019ac1f0x1234-7abc-8def-0123456789ab",
            "019ac1f0-1234-7abc-8def-0123456789a",
            "",
        ] {
            assert_eq!(uuid_v7_ms(bad), None, "{bad}");
        }
    }

    #[test]
    fn hex_round_trip_and_refusals() {
        assert_eq!(hex_bytes("00ff10"), Some(vec![0, 255, 16]));
        assert_eq!(hex_bytes("0"), None);
        assert_eq!(hex_bytes("zz"), None);
    }

    #[test]
    fn the_aad_binds_edge_and_key_id() {
        assert_ne!(aad("EDGE-US-SW-04", "v1"), aad("EDGE-US-SW-05", "v1"));
        assert_ne!(aad("EDGE-US-SW-04", "v1"), aad("EDGE-US-SW-04", "v2"));
        // No ambiguity from joining: ("a|b", "c") and ("a", "b|c") differ.
        assert_ne!(aad("a|b", "c"), aad("a", "b|c"));
    }

    #[test]
    fn the_signed_bytes_leave_out_only_the_signature() {
        let a = json!({"b": 1, "a": [1.5, {"y": 2, "x": 1}], "signature_hmac": "00"});
        let b = json!({"a": [1.5, {"x": 1, "y": 2}], "b": 1});
        assert_eq!(signed_bytes(&a), signed_bytes(&b));
        assert_eq!(
            signed_bytes(&a),
            br#"{"a":[1.5,{"x":1,"y":2}],"b":1}"#.to_vec()
        );
    }

    #[test]
    fn refusal_audits_match_the_schema_and_carry_no_payload() {
        let e = refusal_event("EDGE-US-SW-04", Refusal::BadSignature);
        let schema = nexus_schemas::schema("security.audit.v1").unwrap();
        for f in schema["required"].as_array().unwrap() {
            assert!(e.get(f.as_str().unwrap()).is_some(), "missing {f}");
        }
        assert_eq!(e["decision"], "DENY");
        assert_eq!(e["threat_indicators"], json!(["BAD_SIGNATURE"]));
    }
}
