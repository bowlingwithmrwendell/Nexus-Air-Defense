//! The edge's copy of the aerodrome register (R-3, #130; ADR-005 §5, FR-1.4, FR-4.2).
//!
//! ```text
//!  core (R-2 Importer, held cycle) ── signed bundle, byte for byte ── security link ──► AeroGuard::apply
//!                                                                     same checks as the core:
//!                                                                     import-key signature (A-6 wire check),
//!                                                                     contents, newer cycle only, dates
//!  AeroGuard keeps the last good copy: while connected, while isolated, and across a restart
//!  (saved as the signed bytes, re-checked on load). It never needs the core to keep using it.
//!
//!  cycle expired, nothing newer → the data stays in use, and status() carries the Caution
//!  "Aeronautical data out of date — cycle <date> expired" for every console.
//! ```
//!
//! The edge never needs the two people again: they approved the import at the core, and what
//! reaches the edge is the same import-key-signed bundle, so it cannot be changed on the way.

use std::path::Path;
use std::time::SystemTime;

use nexus_security::access::{audit_event, Decision, LoginRequest};
use p256::ecdsa::VerifyingKey;
use serde_json::{json, Value};

use crate::{bundle_digest, check_bundle, iso, parse_date, utc_day, ImportRefusal};

/// Subject the core publishes the held bundle on: the security account's own connection, so it
/// never waits behind telemetry (as A-6 revocation lists).
pub const AERO_SUBJECT: &str = "security.aero.bundle";

/// The Caution every console raises when the held cycle has expired (ADR-005 §5).
pub fn caution_text(cycle_effective: &str) -> String {
    format!("Aeronautical data out of date — cycle {cycle_effective} expired")
}

/// The copy an edge holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeCopy {
    pub cycle_effective: String,
    pub cycle_expires: String,
    pub record_count: usize,
    pub faa_sha256: String,
    pub bundle_sha256: String,
    pub wire: Vec<u8>,
}

/// What the consoles show about the aerodrome data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AeroStatus {
    /// The cycle in use, or None before the first good bundle.
    pub cycle_effective: Option<String>,
    pub cycle_expires: Option<String>,
    /// Still in use after expiry (seeing never stops), but flagged.
    pub expired: bool,
    /// The Caution text when expired, or when the edge has no data at all.
    pub caution: Option<String>,
}

impl AeroStatus {
    pub fn to_json(&self) -> Value {
        json!({
            "cycle_effective": self.cycle_effective,
            "cycle_expires": self.cycle_expires,
            "expired": self.expired,
            "caution": self.caution,
        })
    }
}

/// The result of one bundle arriving at the edge.
#[derive(Debug, Clone)]
pub struct Applied {
    /// The cycle now held, or why the bundle was refused (the old copy is kept).
    pub result: Result<String, ImportRefusal>,
    pub audit: Vec<Value>,
}

/// The edge's guard: checks every bundle the core sends and keeps the last good one.
pub struct AeroGuard {
    edge_node: String,
    import_key: VerifyingKey,
    held: Option<EdgeCopy>,
}

impl std::fmt::Debug for AeroGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AeroGuard")
            .field("edge_node", &self.edge_node)
            .field("held", &self.held.as_ref().map(|h| &h.cycle_effective))
            .finish_non_exhaustive()
    }
}

impl AeroGuard {
    /// `import_public_key`: the same import key the core checks (SEC1 or key-store DER form).
    pub fn new(edge_node: &str, import_public_key: &[u8]) -> Result<Self, String> {
        let point = match import_public_key {
            [0x04, len, rest @ ..] if usize::from(*len) == rest.len() => rest,
            other => other,
        };
        Ok(Self {
            edge_node: edge_node.into(),
            import_key: VerifyingKey::from_sec1_bytes(point)
                .map_err(|_| "import key is not a P-256 public key".to_string())?,
            held: None,
        })
    }

    /// The copy held now.
    pub fn held(&self) -> Option<&EdgeCopy> {
        self.held.as_ref()
    }

    /// Checks a bundle from the core; a good one replaces the held copy, a bad one changes
    /// nothing. Either way the decision is audited.
    pub fn apply(&mut self, wire: &[u8], now: SystemTime) -> Applied {
        self.apply_with(wire, now, false)
    }

    fn apply_with(&mut self, wire: &[u8], now: SystemTime, allow_expired: bool) -> Applied {
        let resource = format!("edge/{}/aero-reference", self.edge_node);
        let held = self.held.as_ref().map(|h| h.cycle_effective.as_str());
        match check_bundle(wire, &self.import_key, held, now, allow_expired) {
            Ok(c) => {
                let copy = EdgeCopy {
                    cycle_effective: iso(c.effective),
                    cycle_expires: iso(c.expires),
                    record_count: c.records,
                    faa_sha256: c.faa_sha256,
                    bundle_sha256: bundle_digest(wire),
                    wire: wire.to_vec(),
                };
                let audit = vec![self.event(
                    &format!("{resource}/cycle-{}", copy.cycle_effective),
                    Decision::Allow,
                    &[],
                    &format!(
                        "AERO_DATA_APPLIED records={} bundle_sha256={}",
                        copy.record_count, copy.bundle_sha256
                    ),
                    now,
                )];
                let cycle = copy.cycle_effective.clone();
                self.held = Some(copy);
                Applied {
                    result: Ok(cycle),
                    audit,
                }
            }
            Err(r) => Applied {
                result: Err(r),
                audit: vec![self.event(
                    &resource,
                    Decision::Deny,
                    &[r.indicator()],
                    &format!(
                        "BUNDLE_REFUSED_KEPT_LAST_GOOD bundle_sha256={}",
                        bundle_digest(wire)
                    ),
                    now,
                )],
            },
        }
    }

    /// What every console should show now. Expired data stays in use with a Caution.
    pub fn status(&self, now: SystemTime) -> AeroStatus {
        match &self.held {
            None => AeroStatus {
                cycle_effective: None,
                cycle_expires: None,
                expired: false,
                caution: Some("Aeronautical data not loaded".into()),
            },
            Some(h) => {
                let expired = match (parse_date(&h.cycle_expires), utc_day(now)) {
                    (Some(exp), Some(today)) => today >= exp,
                    _ => true, // unreadable: never claim it is current
                };
                AeroStatus {
                    cycle_effective: Some(h.cycle_effective.clone()),
                    cycle_expires: Some(h.cycle_expires.clone()),
                    expired,
                    caution: expired.then(|| caution_text(&h.cycle_effective)),
                }
            }
        }
    }

    /// Saves the held copy (the signed bytes) so a restarted edge still has it while isolated.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        match &self.held {
            Some(h) => std::fs::write(path, &h.wire),
            None => Ok(()),
        }
    }

    /// Loads a saved copy after a restart. It is checked like any bundle, except that an expired
    /// cycle is still loaded (it stays in use with a Caution). A changed or foreign file is refused.
    pub fn load(&mut self, path: &Path, now: SystemTime) -> Applied {
        let wire = match std::fs::read(path) {
            Ok(w) => w,
            Err(_) => {
                return Applied {
                    result: Err(ImportRefusal::BundleMalformed),
                    audit: vec![],
                }
            }
        };
        // Checked in full (signature, contents, dates), except that an expired cycle still
        // loads: it was good when the core sent it, and stale data beats none.
        self.apply_with(&wire, now, true)
    }

    fn event(
        &self,
        resource: &str,
        decision: Decision,
        indicators: &[&str],
        response: &str,
        now: SystemTime,
    ) -> Value {
        audit_event(
            &actor(&self.edge_node),
            "AERO_DATA_RECEIVED",
            resource,
            decision,
            indicators,
            response,
            now,
        )
    }
}

fn actor(edge: &str) -> LoginRequest {
    LoginRequest {
        principal: format!("service:{edge}"),
        role: "EDGE_NODE".into(),
        local: true,
        device_fingerprint: edge.into(),
        source_ip: "local".into(),
    }
}
