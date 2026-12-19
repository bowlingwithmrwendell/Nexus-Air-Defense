//! The blueprint data schemas (Architecture.MD section 3) and the aerodrome reference bundle
//! (FR-1.4, ADR-005).
//!
//! The JSON Schema files live once, in `<repo>/schemas/`. This crate embeds those
//! same files at compile time, and the Python test harness reads them from disk,
//! so services and tests can never use different versions of a schema.

/// `telemetry.track.v1` — airspace track telemetry (blueprint 3.1).
pub const TELEMETRY_TRACK_V1: &str = include_str!("../../../schemas/telemetry.track.v1.json");
/// `telemetry.track.v2` — airspace track telemetry, version 2 (blueprint 3.1): unknown squawk and
/// altitudes are null, never filled in (Product Owner, 2026-11-25). Still read during the change
/// to version 3 (FD-1).
pub const TELEMETRY_TRACK_V2: &str = include_str!("../../../schemas/telemetry.track.v2.json");
/// `telemetry.track.v3` — airspace track telemetry, version 3 (blueprint 3.1, FD-1 #468): the
/// `iff` block replaces `iff_squawk`; every IFF field is null when not received, never filled
/// in. The edge sends this version.
pub const TELEMETRY_TRACK_V3: &str = include_str!("../../../schemas/telemetry.track.v3.json");
/// `system.health.v1` — node health and telemetry (blueprint 3.2).
pub const SYSTEM_HEALTH_V1: &str = include_str!("../../../schemas/system.health.v1.json");
/// `system.health.v2` — node health, version 2 (blueprint 3.2): adds `thermal_c`; thermal, latency
/// and the failure prediction may be null, never filled in (Product Owner, 2026-11-26, N-10).
pub const SYSTEM_HEALTH_V2: &str = include_str!("../../../schemas/system.health.v2.json");
/// `security.audit.v1` — security and zero-trust audit event (blueprint 3.3).
pub const SECURITY_AUDIT_V1: &str = include_str!("../../../schemas/security.audit.v1.json");

/// `aero.reference.v1` — one FAA NASR cycle of US aerodromes (FR-1.4, ADR-005; R-1).
pub const AERO_REFERENCE_V1: &str = include_str!("../../../schemas/aero.reference.v1.json");

/// `release.manifest.v1` — one signed release: files, hashes, allowlist, rollback floor (RL-1, #475).
pub const RELEASE_MANIFEST_V1: &str = include_str!("../../../schemas/release.manifest.v1.json");

/// Every schema as `(id, raw JSON)`.
pub const ALL: [(&str, &str); 8] = [
    ("telemetry.track.v1", TELEMETRY_TRACK_V1),
    ("telemetry.track.v2", TELEMETRY_TRACK_V2),
    ("telemetry.track.v3", TELEMETRY_TRACK_V3),
    ("system.health.v1", SYSTEM_HEALTH_V1),
    ("system.health.v2", SYSTEM_HEALTH_V2),
    ("security.audit.v1", SECURITY_AUDIT_V1),
    ("aero.reference.v1", AERO_REFERENCE_V1),
    ("release.manifest.v1", RELEASE_MANIFEST_V1),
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
            // The schema_version constant matches the file's version: v1 → 1.0.0, v2 → 2.0.0.
            let major = id.rsplit('.').next().unwrap().trim_start_matches('v');
            assert_eq!(
                doc["properties"]["schema_version"]["const"],
                format!("{major}.0.0")
            );
        }
    }

    #[test]
    fn unknown_id_is_rejected() {
        assert!(schema("telemetry.track.v99").is_none());
        assert!(schema("telemetry.track.v2").is_some());
        assert!(schema("telemetry.track.v3").is_some());
    }
}
