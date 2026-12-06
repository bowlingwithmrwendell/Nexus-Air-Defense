//! Shared security building blocks for edge and core (ADR-003).
//!
//! Planned contents, built in Feature 1 (Secure Operator Access):
//! - PKCS#11 card and signature checks (SoftHSM2 in development, YubiHSM 2 FIPS later)
//! - mTLS configuration for NATS connections (ADR-002)
//! - `security.audit.v1` event construction for the WORM log
//!
//! Standing rule: strict access by default. Nothing here may cache a credential.

pub mod access;
pub mod authz;
pub mod issuer;

/// Maximum lifetime of any access token or control grant (FR-3.2, Principle 4).
pub const MAX_GRANT_SECONDS: u64 = 15 * 60;

#[cfg(test)]
mod tests {
    #[test]
    fn grant_limit_is_fifteen_minutes() {
        assert_eq!(super::MAX_GRANT_SECONDS, 900);
    }
}
