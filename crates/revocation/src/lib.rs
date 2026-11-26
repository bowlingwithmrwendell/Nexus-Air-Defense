//! Revocation push (A-6, #28; DD-01 §1, FR-3.2): a revoked credential stops working at every
//! connected edge within **1 s**.
//!
//! ```text
//!  command core                                         edge site
//!  RevocationAuthority                                  RevocationGuard
//!  revoke(principal, serial)
//!    list #n+1, signed in the key store (E-2)
//!    ── security link (own connection, ahead of ──────► apply(list)
//!       telemetry; see SECURITY_SUBJECT) ──────────────   a. signature vs core public key
//!                                                         b. newer than the list it holds
//!                                                         c. end every session of a revoked
//!                                                            principal or card, now
//!  AckTracker ◄──────────── ack #n+1 ──────────────────   d. acknowledge
//!    no ack in time → P1 alert
//! ```
//!
//! **Fail closed everywhere.** The edge opens no session until it holds a valid list, and none
//! once that list has passed its `next_update` (the core re-signs on a heartbeat). An unsigned,
//! tampered, older or unreadable list is refused, logged in `security.audit.v1`, and changes
//! nothing. The edge holds only the core's *public* key; it can check lists, never make them.
//!
//! Every decision returns a `security.audit.v1` event (blueprint 3.3).

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexus_bus::async_nats;
use nexus_keystore::{KeyStore, SigningKey};
use nexus_security::access::{audit_event, Decision, LoginRequest};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Mutex;

/// Wire format version prefix: `nadrl1.<hex list JSON>.<hex signature>`.
const WIRE_PREFIX: &str = "nadrl1";
/// Subject the core publishes signed lists on. It belongs to the security account, which has its
/// own leaf-node connection, so it never waits behind telemetry (see `tests/push.rs`).
pub const SECURITY_SUBJECT: &str = "security.revocations.list";
/// Subject prefix for edge acknowledgements: `security.revocations.ack.<edge node>`.
pub const ACK_SUBJECT_PREFIX: &str = "security.revocations.ack";
/// The blueprint budget for a connected edge to reject a revoked credential (DD-01 §1).
pub const REVOCATION_TO_EDGE_MAX: Duration = Duration::from_secs(1);
/// Longest list validity the core may set. A list older than this is never trusted.
pub const MAX_LIST_VALIDITY: Duration = Duration::from_secs(15 * 60);

/// One revoked credential. It blocks the principal on **every** card, and the card serial
/// whoever presents it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Revoked {
    /// Principal (card common name).
    pub principal: String,
    /// Card serial, lower-case hex. Empty when the card is not known.
    pub serial: String,
}

/// A revocation list as the core signs it. Fields are serialised in this fixed order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationList {
    /// Rises by one with every list the core signs; the edge refuses anything not newer.
    pub seq: u64,
    /// Unix seconds.
    pub issued_at: u64,
    /// Unix seconds. Past this the edge refuses every new session until a newer list arrives.
    pub next_update: u64,
    pub revoked: BTreeSet<Revoked>,
}

/// Why the edge refused a list. Each maps to a `security.audit.v1` indicator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListRefusal {
    Malformed,
    Unsigned,
    SignatureInvalid,
    /// Not newer than the list already applied (replay or rollback).
    NotNewer {
        held: u64,
        got: u64,
    },
    /// Already past its `next_update`, or valid for longer than [`MAX_LIST_VALIDITY`].
    BadValidity,
}

impl ListRefusal {
    pub fn indicator(&self) -> &'static str {
        match self {
            Self::Malformed => "REVOCATION_LIST_MALFORMED",
            Self::Unsigned => "REVOCATION_LIST_UNSIGNED",
            Self::SignatureInvalid => "REVOCATION_LIST_SIGNATURE_INVALID",
            Self::NotNewer { .. } => "REVOCATION_LIST_ROLLBACK",
            Self::BadValidity => "REVOCATION_LIST_BAD_VALIDITY",
        }
    }
}

impl fmt::Display for ListRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.indicator())
    }
}

/// Signs revocation lists. The real one is the key store (E-2).
pub trait ListSigner {
    /// ECDSA P-256 over SHA-256(`message`), returned as 64-byte `r || s`.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String>;
}

/// List-signing key held in the PKCS#11 key store (SoftHSM2 now, YubiHSM later).
pub struct KeyStoreListSigner {
    pub store: KeyStore,
    pub key: SigningKey,
}

impl ListSigner for KeyStoreListSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        self.store
            .sign(&self.key, message)
            .map_err(|e| e.to_string())
    }
}

/// The command core's side: keeps the current list and signs each new version.
pub struct RevocationAuthority<S: ListSigner> {
    signer: S,
    seq: u64,
    revoked: BTreeSet<Revoked>,
    validity: Duration,
}

impl<S: ListSigner> RevocationAuthority<S> {
    /// `validity`: how long each signed list is trusted; the core must re-sign (heartbeat)
    /// before it runs out. Refuses zero or more than [`MAX_LIST_VALIDITY`].
    pub fn new(signer: S, validity: Duration) -> Result<Self, String> {
        if validity.is_zero() || validity > MAX_LIST_VALIDITY {
            return Err(format!(
                "list validity must be 1..={} s, got {} s",
                MAX_LIST_VALIDITY.as_secs(),
                validity.as_secs()
            ));
        }
        Ok(Self {
            signer,
            seq: 0,
            revoked: BTreeSet::new(),
            validity,
        })
    }

    /// Revokes a credential and returns the newly signed list to push. Nothing is ever removed:
    /// a revocation is permanent (a re-issued card has a new serial).
    pub fn revoke(
        &mut self,
        principal: &str,
        serial: &str,
        now: SystemTime,
    ) -> Result<Vec<u8>, String> {
        self.revoked.insert(Revoked {
            principal: principal.to_string(),
            serial: serial.to_ascii_lowercase(),
        });
        self.sign_next(now)
    }

    /// Re-signs the current list with a new number and validity (heartbeat).
    pub fn sign_next(&mut self, now: SystemTime) -> Result<Vec<u8>, String> {
        let issued_at = unix(now);
        let list = RevocationList {
            seq: self.seq + 1,
            issued_at,
            next_update: issued_at + self.validity.as_secs(),
            revoked: self.revoked.clone(),
        };
        let body = serde_json::to_vec(&list).map_err(|e| e.to_string())?;
        let sig = self.signer.sign(&body)?;
        self.seq = list.seq;
        Ok(seal_wire(WIRE_PREFIX, &body, &sig))
    }

    /// Number of the last list signed.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Gives back the signer (e.g. to remove a test key from the store).
    pub fn into_signer(self) -> S {
        self.signer
    }
}

/// The result of applying a list at the edge.
#[derive(Debug, Clone)]
pub struct Applied {
    /// The sequence number now held, or why the list was refused.
    pub result: Result<u64, ListRefusal>,
    /// Session ids ended because their principal or card is now revoked.
    pub ended_sessions: Vec<String>,
    /// `security.audit.v1` events: the list decision, then one per ended session.
    pub audit: Vec<Value>,
}

#[derive(Debug, Clone)]
struct Session {
    principal: String,
    role: String,
    serial: String,
    device: String,
}

/// The edge's side: checks lists from the core and enforces them on every session it holds.
pub struct RevocationGuard {
    core_key: VerifyingKey,
    edge_node: String,
    held: Option<RevocationList>,
    sessions: HashMap<String, Session>,
}

impl fmt::Debug for RevocationGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevocationGuard")
            .field("edge_node", &self.edge_node)
            .field("held_seq", &self.held.as_ref().map(|l| l.seq))
            .field("sessions", &self.sessions.len())
            .finish()
    }
}

impl RevocationGuard {
    /// `core_public_key`: the core's list key as [`KeyStore::public_key`] gives it (a DER
    /// OCTET STRING around the uncompressed point) or the bare SEC1 point.
    pub fn new(core_public_key: &[u8], edge_node: &str) -> Result<Self, String> {
        // Only the exact DER form (OCTET STRING, length 65, holding an uncompressed point) is
        // unwrapped. A bare point also starts with 0x04, so any looser test misreads some keys.
        let point = match core_public_key {
            [0x04, 0x41, rest @ ..] if rest.len() == 65 && rest[0] == 0x04 => rest,
            p => p,
        };
        let core_key = VerifyingKey::from_sec1_bytes(point)
            .map_err(|_| "core public key is not a P-256 point".to_string())?;
        Ok(Self {
            core_key,
            edge_node: edge_node.to_string(),
            held: None,
            sessions: HashMap::new(),
        })
    }

    /// Number of the list held, if any.
    pub fn held_seq(&self) -> Option<u64> {
        self.held.as_ref().map(|l| l.seq)
    }

    /// The list held, if any (A-7a reads when it was issued).
    pub fn held_list(&self) -> Option<&RevocationList> {
        self.held.as_ref()
    }

    /// Whether the held list revokes this principal (any card) or this card serial.
    /// `false` when no list is held: callers that must fail closed check [`Self::held_seq`].
    pub fn is_revoked(&self, principal: &str, card_serial: &str) -> bool {
        self.held
            .as_ref()
            .is_some_and(|l| is_revoked(l, principal, &card_serial.to_ascii_lowercase()))
    }

    /// Checks and applies a list from the core. A refused list changes nothing.
    pub fn apply(&mut self, wire: &[u8], now: SystemTime) -> Applied {
        let resource = format!("edge/{}/revocation-list", self.edge_node);
        let list = match self.check(wire, now) {
            Ok(l) => l,
            Err(r) => {
                let audit = vec![self.node_event(
                    "REVOCATION_LIST_RECEIVED",
                    &resource,
                    Decision::Deny,
                    &[r.indicator()],
                    "LIST_REFUSED",
                    now,
                )];
                return Applied {
                    result: Err(r),
                    ended_sessions: vec![],
                    audit,
                };
            }
        };
        let mut audit = vec![self.node_event(
            "REVOCATION_LIST_APPLIED",
            &resource,
            Decision::Allow,
            &[],
            "REVOCATION_LIST_APPLIED",
            now,
        )];
        let mut ended: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| is_revoked(&list, &s.principal, &s.serial))
            .map(|(id, _)| id.clone())
            .collect();
        ended.sort();
        for id in &ended {
            let s = self.sessions.remove(id).expect("listed above");
            audit.push(session_event(
                &s,
                "SESSION_END",
                &format!("edge/{}/session/{id}", self.edge_node),
                Decision::Quarantine,
                &["CREDENTIAL_REVOKED"],
                "SESSION_ENDED",
                now,
            ));
        }
        let seq = list.seq;
        self.held = Some(list);
        Applied {
            result: Ok(seq),
            ended_sessions: ended,
            audit,
        }
    }

    fn check(&self, wire: &[u8], now: SystemTime) -> Result<RevocationList, ListRefusal> {
        let body = open_wire(wire, WIRE_PREFIX, &self.core_key)?;
        let list: RevocationList =
            serde_json::from_slice(&body).map_err(|_| ListRefusal::Malformed)?;
        if let Some(held) = &self.held {
            if list.seq <= held.seq {
                return Err(ListRefusal::NotNewer {
                    held: held.seq,
                    got: list.seq,
                });
            }
        }
        let now_s = unix(now);
        if list.next_update <= list.issued_at
            || list.next_update - list.issued_at > MAX_LIST_VALIDITY.as_secs()
            || now_s >= list.next_update
        {
            return Err(ListRefusal::BadValidity);
        }
        Ok(list)
    }

    /// Opens a session for a principal whose card the core has accepted. Refused if the edge
    /// holds no valid list (fail closed), the list is out of date, or the credential is revoked.
    pub fn open_session(
        &mut self,
        session_id: &str,
        principal: &str,
        role: &str,
        card_serial: &str,
        device: &str,
        now: SystemTime,
    ) -> (Decision, Value) {
        let s = Session {
            principal: principal.into(),
            role: role.into(),
            serial: card_serial.to_ascii_lowercase(),
            device: device.into(),
        };
        let refusal = match &self.held {
            None => Some("REVOCATION_LIST_MISSING"),
            Some(l) if unix(now) >= l.next_update => Some("REVOCATION_LIST_STALE"),
            Some(l) if is_revoked(l, &s.principal, &s.serial) => Some("CREDENTIAL_REVOKED"),
            Some(_) => None,
        };
        let resource = format!("edge/{}/session/{session_id}", self.edge_node);
        match refusal {
            Some(ind) => {
                let ev = session_event(
                    &s,
                    "SESSION_OPEN",
                    &resource,
                    Decision::Deny,
                    &[ind],
                    "SESSION_REFUSED",
                    now,
                );
                (Decision::Deny, ev)
            }
            None => {
                let ev = session_event(
                    &s,
                    "SESSION_OPEN",
                    &resource,
                    Decision::Allow,
                    &[],
                    "NONE",
                    now,
                );
                self.sessions.insert(session_id.to_string(), s);
                (Decision::Allow, ev)
            }
        }
    }

    /// Whether a session is still open.
    pub fn session_active(&self, session_id: &str) -> bool {
        self.sessions.contains_key(session_id)
    }

    fn node_event(
        &self,
        action: &str,
        resource: &str,
        decision: Decision,
        indicators: &[&str],
        response: &str,
        now: SystemTime,
    ) -> Value {
        node_event(
            &self.edge_node,
            action,
            resource,
            decision,
            indicators,
            response,
            now,
        )
    }
}

fn is_revoked(list: &RevocationList, principal: &str, serial: &str) -> bool {
    list.revoked
        .iter()
        .any(|r| r.principal == principal || (!r.serial.is_empty() && r.serial == serial))
}

/// An edge's acknowledgement of a list, as sent to the core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    pub edge_node: String,
    pub seq: u64,
}

/// A Priority-1 alert to Security Operations. The blueprint has no alert schema yet, so this
/// carries the fields the harness checks (`priority`, `message`) plus its audit event.
#[derive(Debug, Clone)]
pub struct Alert {
    pub priority: &'static str,
    pub edge_node: String,
    pub seq: u64,
    pub message: String,
    pub audit: Value,
}

/// The core's record of which edges have confirmed which list.
#[derive(Debug, Default)]
pub struct AckTracker {
    edges: HashMap<String, EdgeAck>,
}

#[derive(Debug)]
struct EdgeAck {
    confirmed: u64,
    waiting: Option<(u64, SystemTime)>,
    alerted: bool,
}

impl AckTracker {
    /// Edges that must confirm every list.
    pub fn new<'a>(edges: impl IntoIterator<Item = &'a str>) -> Self {
        Self {
            edges: edges
                .into_iter()
                .map(|e| {
                    (
                        e.to_string(),
                        EdgeAck {
                            confirmed: 0,
                            waiting: None,
                            alerted: false,
                        },
                    )
                })
                .collect(),
        }
    }

    /// The core published list `seq` at `now`: every edge now owes an acknowledgement.
    pub fn published(&mut self, seq: u64, now: SystemTime) {
        for e in self.edges.values_mut() {
            if e.confirmed >= seq {
                continue;
            }
            match &mut e.waiting {
                // Already alerted on an earlier list: this one is a new miss, with its own clock.
                Some(w) if e.alerted && seq > w.0 => {
                    *w = (seq, now);
                    e.alerted = false;
                }
                // Still inside an earlier deadline: keep that (earlier) clock, owe the newer list.
                Some(w) => w.0 = w.0.max(seq),
                None => {
                    e.waiting = Some((seq, now));
                    e.alerted = false;
                }
            }
        }
    }

    /// Records an acknowledgement. Unknown edges are ignored (and cannot clear anything).
    pub fn acknowledged(&mut self, ack: &Ack) {
        if let Some(e) = self.edges.get_mut(&ack.edge_node) {
            e.confirmed = e.confirmed.max(ack.seq);
            if matches!(e.waiting, Some((w, _)) if e.confirmed >= w) {
                e.waiting = None;
                e.alerted = false;
            }
        }
    }

    /// Edges that have not confirmed within `deadline`. One P1 alert per missed list.
    pub fn overdue(&mut self, deadline: Duration, now: SystemTime) -> Vec<Alert> {
        let mut out = vec![];
        let mut names: Vec<&String> = self.edges.keys().collect();
        names.sort();
        let names: Vec<String> = names.into_iter().cloned().collect();
        for name in names {
            let e = self.edges.get_mut(&name).expect("listed above");
            let Some((seq, since)) = e.waiting else {
                continue;
            };
            if e.alerted || now.duration_since(since).unwrap_or_default() < deadline {
                continue;
            }
            e.alerted = true;
            let audit = node_event(
                &name,
                "REVOCATION_ACK_MISSING",
                &format!("core/revocations/{name}"),
                Decision::Deny,
                &["REVOCATION_ACK_MISSING"],
                "P1_ALERT_RAISED",
                now,
            );
            out.push(Alert {
                priority: "P1",
                edge_node: name.clone(),
                seq,
                message: format!(
                    "edge {name} has not confirmed revocation list #{seq} within {} ms",
                    deadline.as_millis()
                ),
                audit,
            });
        }
        out
    }

    /// Highest list each edge has confirmed.
    pub fn confirmed(&self, edge: &str) -> Option<u64> {
        self.edges.get(edge).map(|e| e.confirmed)
    }
}

/// Runs the edge's revocation listener on the security connection until it closes: applies
/// each list, ends revoked sessions, acknowledges applied lists, and sends every audit event
/// to `audit`. Refused lists are never acknowledged.
pub async fn serve_edge(
    security: async_nats::Client,
    guard: Arc<Mutex<RevocationGuard>>,
    audit: tokio::sync::mpsc::UnboundedSender<Value>,
) -> Result<(), String> {
    use futures_util::StreamExt;
    let mut sub = security
        .subscribe(SECURITY_SUBJECT)
        .await
        .map_err(|e| e.to_string())?;
    security.flush().await.map_err(|e| e.to_string())?;
    while let Some(msg) = sub.next().await {
        let applied = {
            let mut g = guard.lock().await;
            let a = g.apply(&msg.payload, SystemTime::now());
            (a, g.edge_node.clone())
        };
        let (applied, node) = applied;
        for ev in applied.audit {
            let _ = audit.send(ev);
        }
        if let Ok(seq) = applied.result {
            let ack = serde_json::to_vec(&Ack {
                edge_node: node.clone(),
                seq,
            })
            .expect("ack serialises");
            security
                .publish(format!("{ACK_SUBJECT_PREFIX}.{node}"), ack.into())
                .await
                .map_err(|e| e.to_string())?;
            security.flush().await.map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn node_event(
    node: &str,
    action: &str,
    resource: &str,
    decision: Decision,
    indicators: &[&str],
    response: &str,
    now: SystemTime,
) -> Value {
    let actor = LoginRequest {
        principal: node.into(),
        role: "edge-node".into(),
        local: true,
        device_fingerprint: node.into(),
        source_ip: "unknown".into(),
    };
    audit_event(
        &actor, action, resource, decision, indicators, response, now,
    )
}

fn session_event(
    s: &Session,
    action: &str,
    resource: &str,
    decision: Decision,
    indicators: &[&str],
    response: &str,
    now: SystemTime,
) -> Value {
    let actor = LoginRequest {
        principal: s.principal.clone(),
        role: s.role.clone(),
        local: true,
        device_fingerprint: s.device.clone(),
        source_ip: "unknown".into(),
    };
    audit_event(
        &actor, action, resource, decision, indicators, response, now,
    )
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The A-6 signed wire form, shared with other signed data (R-2 aerodrome bundles):
/// `<prefix>.<hex body>.<hex r‖s ECDSA P-256 signature over SHA-256(body)>`.
pub fn seal_wire(prefix: &str, body: &[u8], signature: &[u8]) -> Vec<u8> {
    format!("{prefix}.{}.{}", hex(body), hex(signature)).into_bytes()
}

/// Checks the A-6 wire form and its signature, and returns the signed body. **Signature first:**
/// nothing in the body is trusted, or even parsed, before this passes.
pub fn open_wire(wire: &[u8], prefix: &str, key: &VerifyingKey) -> Result<Vec<u8>, ListRefusal> {
    let text = std::str::from_utf8(wire).map_err(|_| ListRefusal::Malformed)?;
    let mut parts = text.split('.');
    let (got_prefix, body_hex, sig_hex) = match (parts.next(), parts.next(), parts.next()) {
        (Some(p), Some(b), s) => (p, b, s.unwrap_or("")),
        _ => return Err(ListRefusal::Malformed),
    };
    if got_prefix != prefix || parts.next().is_some() {
        return Err(ListRefusal::Malformed);
    }
    if sig_hex.is_empty() {
        return Err(ListRefusal::Unsigned);
    }
    let body = unhex(body_hex).ok_or(ListRefusal::Malformed)?;
    let sig = unhex(sig_hex)
        .and_then(|s| Signature::from_slice(&s).ok())
        .ok_or(ListRefusal::SignatureInvalid)?;
    key.verify(&body, &sig)
        .map_err(|_| ListRefusal::SignatureInvalid)?;
    Ok(body)
}

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}
