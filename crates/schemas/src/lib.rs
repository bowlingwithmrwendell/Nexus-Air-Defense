//! The blueprint data schemas (Architecture.MD section 3) and the aerodrome reference bundle
//! (FR-1.4, ADR-005).
//!
//! The JSON Schema files live once, in `<repo>/schemas/`. This crate embeds those
//! same files at compile time, and the Python test harness reads them from disk,
//! so services and tests can never use different versions of a schema.

/// `telemetry.track.v1` — airspace track telemetry (blueprint 3.1).
pub const TELEMETRY_TRACK_V1: &str = include_str!("../../../schemas/telemetry.track.v1.json");
/// `system.health.v1` — node health and telemetry (blueprint 3.2).
pub const SYSTEM_HEALTH_V1: &str = include_str!("../../../schemas/system.health.v1.json");
/// `security.audit.v1` — security and zero-trust audit event (blueprint 3.3).
pub const SECURITY_AUDIT_V1: &str = include_str!("../../../schemas/security.audit.v1.json");

/// `aero.reference.v1` — one FAA NASR cycle of US aerodromes (FR-1.4, ADR-005; R-1).
pub const AERO_REFERENCE_V1: &str = include_str!("../../../schemas/aero.reference.v1.json");

/// Every schema as `(id, raw JSON)`.
pub const ALL: [(&str, &str); 4] = [
    ("telemetry.track.v1", TELEMETRY_TRACK_V1),
    ("system.health.v1", SYSTEM_HEALTH_V1),
    ("security.audit.v1", SECURITY_AUDIT_V1),
    ("aero.reference.v1", AERO_REFERENCE_V1),
];

/// Parse a schema by id. Returns `None` for an unknown id.
pub fn schema(id: &str) -> Option<serde_json::Value> {
    ALL.iter()
        .find(|(name, _)| *name == id)
        .map(|(_, raw)| serde_json::from_str(raw).expect("embedded schema is valid JSON"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_schema_parses_and_has_matching_id() {
        for (id, _) in ALL {
            let doc = schema(id).expect("known id");
            assert_eq!(doc["$id"], id);
            assert_eq!(doc["properties"]["schema_version"]["const"], "1.0.0");
        }
    }

    #[test]
    fn unknown_id_is_rejected() {
        assert!(schema("telemetry.track.v2").is_none());
    }
}
