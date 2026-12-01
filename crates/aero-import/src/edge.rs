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

/// R-6 (#133): one aerodrome as the console's map layer needs it, from the held bundle.
/// `iata` is the display label only (R-5): never a key, never used to find a field.
#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub lid: String,
    pub icao: Option<String>,
    pub iata: Option<String>,
    pub name: String,
    pub facility_type: String,
    pub ownership: String,
    pub military: bool,
    pub status: String,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
}

impl Field {
    /// How the field is named on the console: its ICAO code, or its FAA LID if it has none.
    pub fn display_id(&self) -> &str {
        self.icao.as_deref().unwrap_or(&self.lid)
    }
}

/// The fields of a checked bundle that carry a position. A record without one is skipped and
/// counted (the core checked the bundle; this is only what can be drawn).
fn fields(body: &[u8]) -> (Vec<Field>, usize) {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return (vec![], 0);
    };
    let Some(records) = v.get("records").and_then(Value::as_array) else {
        return (vec![], 0);
    };
    let mut out = Vec::with_capacity(records.len());
    let mut skipped = 0;
    for r in records {
        let s = |k: &str| r.get(k).and_then(Value::as_str).map(str::to_string);
        let f = |k: &str| r.get(k).and_then(Value::as_f64);
        match (s("lid"), f("latitude_deg"), f("longitude_deg")) {
            (Some(lid), Some(lat), Some(lon))
                if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon) =>
            {
                out.push(Field {
                    lid,
                    icao: s("icao"),
                    iata: s("iata_label"),
                    name: s("name").unwrap_or_default(),
                    facility_type: s("facility_type").unwrap_or_default(),
                    ownership: s("ownership").unwrap_or_default(),
                    military: r.get("military").and_then(Value::as_bool).unwrap_or(false),
                    status: s("status").unwrap_or_default(),
                    latitude_deg: lat,
                    longitude_deg: lon,
                })
            }
            _ => skipped += 1,
        }
    }
    (out, skipped)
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
    /// R-6: the held bundle's fields with a position, and how many records had none.
    fields: Vec<Field>,
    fields_skipped: usize,
    /// PM-2: the held bundle's class B/C/D airspace volumes (R-4), as the bundle has them.
    airspace: Vec<Value>,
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
        Ok(Self {
            edge_node: edge_node.into(),
            import_key: crate::import_key(import_public_key)?,
            held: None,
            fields: Vec::new(),
            fields_skipped: 0,
            airspace: Vec::new(),
        })
    }

    /// The copy held now.
    pub fn held(&self) -> Option<&EdgeCopy> {
        self.held.as_ref()
    }

    /// R-6: the held copy's fields that have a position (empty before the first good bundle),
    /// and how many records were skipped for having none.
    pub fn fields(&self) -> (&[Field], usize) {
        (&self.fields, self.fields_skipped)
    }

    /// PM-2: the held bundle's airspace volumes (R-4), empty before the first good bundle or
    /// when the bundle carries none. Already checked by the bundle check (`airspace_ok`).
    pub fn airspace(&self) -> &[Value] {
        &self.airspace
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
                (self.fields, self.fields_skipped) = fields(&c.body);
                self.airspace = serde_json::from_slice::<Value>(&c.body)
                    .ok()
                    .and_then(|v| v.get("airspace").and_then(Value::as_array).cloned())
                    .unwrap_or_default();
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

    /// WIRE-2: the confirmation for `wire` if this edge holds exactly that bundle, whether it
    /// was just applied or already held (a resend of the held bundle is refused as not newer,
    /// but must still be confirmed, or the core would resend it until it gives up).
    pub fn confirmation(&self, wire: &[u8]) -> Option<Vec<u8>> {
        let held = self.held.as_ref()?;
        (held.bundle_sha256 == bundle_digest(wire))
            .then(|| crate::resend::confirmation(&self.edge_node, &held.wire))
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
