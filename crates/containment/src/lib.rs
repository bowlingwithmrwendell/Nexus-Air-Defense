//! Breach containment (A-10, #31; blueprint 4.4).
//!
//! ```text
//!  trigger (one of three)                     containment, in the blueprint's order
//!  ─────────────────────────────              ───────────────────────────────────────────
//!  invalid certificate        ─┐             1. revoke the short-lived tokens
//!  failed verification        ─┼─► contain ─► 2. cut the host (or port) off the network
//!  unauthorized binary        ─┘             3. snapshot volatile memory (SHA-256 kept)
//!                                             4. P1 to Security Operations + ATC Shift Supervisors
//!                                             every step audited: decision QUARANTINE
//! ```
//!
//! Fail closed: a step that fails does not stop the others. The alert then says containment
//! is **incomplete** and names the step, so a person finishes it. Nothing is ever skipped
//! silently.
//!
//! The actions themselves (revoking, cutting off, snapshotting) belong to the services that
//! can do them, behind [`Actions`]. Harness builds use stand-ins; the real network enforcement
//! point and memory-capture tool come with deployment (see the A-10 PR).

use std::collections::HashSet;
use std::time::SystemTime;

use nexus_security::access::{audit_event, Decision, LoginRequest};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

/// Who receives every containment alert (blueprint 4.4).
pub const AUDIENCE: [&str; 2] = ["Security Operations", "ATC Shift Supervisors"];

/// What set containment off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    /// A peer presented a certificate that fails the check (mTLS).
    InvalidCertificate(&'static str),
    /// A request failed continuous zero-trust verification (expired token, bad posture …).
    FailedVerification(&'static str),
    /// A binary not on the allowlist was about to run. Carries its SHA-256.
    UnauthorizedBinary(String),
}

impl Trigger {
    /// The `threat_indicators` value for this trigger.
    pub fn indicator(&self) -> &'static str {
        match self {
            Trigger::InvalidCertificate(_) => "INVALID_CERTIFICATE",
            Trigger::FailedVerification(_) => "FAILED_VERIFICATION",
            Trigger::UnauthorizedBinary(_) => "UNAUTHORIZED_BINARY",
        }
    }

    /// The specific reason, for audit text and the alert.
    pub fn detail(&self) -> String {
        match self {
            Trigger::InvalidCertificate(r) | Trigger::FailedVerification(r) => (*r).to_string(),
            Trigger::UnauthorizedBinary(h) => format!("sha256={h}"),
        }
    }
}

// ---- detectors ----------------------------------------------------------------------------

/// Checks a peer's certificate against the CA root it must chain to, at `now` (Unix seconds).
/// `Err(trigger)` means containment must run.
pub fn check_peer_certificate(cert_der: &[u8], ca_der: &[u8], now: i64) -> Result<(), Trigger> {
    let bad = Trigger::InvalidCertificate;
    let (_, ca) = X509Certificate::from_der(ca_der).map_err(|_| bad("CA_UNREADABLE"))?;
    let (rest, cert) = X509Certificate::from_der(cert_der).map_err(|_| bad("CERT_UNREADABLE"))?;
    if !rest.is_empty() {
        return Err(bad("CERT_UNREADABLE"));
    }
    let at = ASN1Time::from_timestamp(now).map_err(|_| bad("CERT_EXPIRED"))?;
    if at < cert.validity().not_before {
        return Err(bad("CERT_NOT_YET_VALID"));
    }
    if at > cert.validity().not_after {
        return Err(bad("CERT_EXPIRED"));
    }
    if cert.issuer() != ca.subject() {
        // Self-signed or from another CA.
        return Err(bad("CERT_WRONG_ISSUER"));
    }
    cert.verify_signature(Some(ca.public_key()))
        .map_err(|_| bad("CERT_SIGNATURE_INVALID"))
}

/// The binaries a host may run, by SHA-256.
#[derive(Debug, Clone, Default)]
pub struct BinaryAllowlist(HashSet<String>);

impl BinaryAllowlist {
    pub fn new<I: IntoIterator<Item = S>, S: AsRef<str>>(sha256_hex: I) -> Self {
        Self(
            sha256_hex
                .into_iter()
                .map(|h| h.as_ref().to_ascii_lowercase())
                .collect(),
        )
    }

    /// `Err(trigger)` for any binary whose hash is not listed. An empty list allows nothing.
    pub fn check(&self, contents: &[u8]) -> Result<(), Trigger> {
        let h = sha256_hex(contents);
        if self.0.contains(&h) {
            Ok(())
        } else {
            Err(Trigger::UnauthorizedBinary(h))
        }
    }
}

// ---- containment --------------------------------------------------------------------------

/// What the services can do to contain a host. Each call is one blueprint step.
pub trait Actions {
    /// Revokes every short-lived token of `principal` (if known) and of `host`. Returns how
    /// many sessions ended.
    fn revoke_tokens(&mut self, principal: Option<&str>, host: &str) -> Result<usize, String>;
    /// Cuts the host (or just `port` on it) off the network. Neighbours keep working.
    fn segment(&mut self, host: &str, port: Option<u16>) -> Result<(), String>;
    /// Captures the host's volatile memory.
    fn snapshot(&mut self, host: &str) -> Result<Vec<u8>, String>;
}

/// One breach.
#[derive(Debug, Clone)]
pub struct Incident {
    pub trigger: Trigger,
    pub host: String,
    pub port: Option<u16>,
    /// The person or service account involved, if known.
    pub principal: Option<String>,
}

/// One step's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// What containment did.
#[derive(Debug, Clone)]
pub struct Outcome {
    /// Every step succeeded.
    pub complete: bool,
    pub steps: Vec<Step>,
    /// SHA-256 and size of the memory snapshot, for the analyst to check (TC-4.4-06).
    pub snapshot_sha256: Option<String>,
    pub snapshot: Option<Vec<u8>>,
    /// The P1 alert, always raised.
    pub alert: Value,
    /// `security.audit.v1` events, one per step, in order.
    pub audit: Vec<Value>,
}

/// Runs containment for one incident. Every step runs even if an earlier one fails.
pub fn contain(actions: &mut dyn Actions, incident: &Incident, now: SystemTime) -> Outcome {
    let host = incident.host.as_str();
    let resource = match incident.port {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    let actor = LoginRequest {
        principal: incident
            .principal
            .clone()
            .unwrap_or_else(|| "unknown".into()),
        role: "unknown".into(),
        local: false,
        device_fingerprint: host.into(),
        source_ip: "unknown".into(),
    };
    let trig = incident.trigger.indicator();
    let mut steps = Vec::new();
    let mut audit = Vec::new();
    let mut record = |name: &'static str, ind: &'static str, r: Result<String, String>| {
        let (ok, detail) = match r {
            Ok(d) => (true, d),
            Err(e) => (false, format!("FAILED: {e}")),
        };
        let response = if ok {
            format!("{name}: {detail}")
        } else {
            format!("{name}: {detail}; CONTAINMENT_INCOMPLETE")
        };
        audit.push(audit_event(
            &actor,
            "BREACH_CONTAINMENT",
            &resource,
            Decision::Quarantine,
            &[trig, ind],
            &response,
            now,
        ));
        steps.push(Step { name, ok, detail });
    };

    // 1. Tokens first: whoever holds them loses access before anything else happens.
    record(
        "REVOKE_TOKENS",
        "TOKENS_REVOKED",
        actions
            .revoke_tokens(incident.principal.as_deref(), host)
            .map(|n| format!("{n} sessions ended")),
    );
    // 2. Cut the host (or port) off.
    record(
        "SEGMENT",
        "HOST_SEGMENTED",
        actions
            .segment(host, incident.port)
            .map(|()| format!("{resource} isolated")),
    );
    // 3. Snapshot, hashed so the analyst can prove it is unchanged.
    let snap = actions.snapshot(host);
    let snapshot_sha256 = snap.as_ref().ok().map(|b| sha256_hex(b));
    record(
        "SNAPSHOT",
        "MEMORY_SNAPSHOT",
        snap.as_ref()
            .map(|b| format!("{} bytes sha256={}", b.len(), sha256_hex(b)))
            .map_err(Clone::clone),
    );
    let complete = steps.iter().all(|s| s.ok);
    // 4. Always alert, and say plainly if a step needs a person.
    let alert = json!({
        "priority": "P1",
        "audience": AUDIENCE,
        "host": host,
        "resource": resource,
        "trigger": trig,
        "detail": incident.trigger.detail(),
        "principal": incident.principal,
        "complete": complete,
        "failed_steps": steps.iter().filter(|s| !s.ok).map(|s| s.name).collect::<Vec<_>>(),
        "snapshot_sha256": snapshot_sha256,
    });
    Outcome {
        complete,
        steps,
        snapshot_sha256,
        snapshot: snap.ok(),
        alert,
        audit,
    }
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}
