//! Refuse certificates from the throwaway test CA in production builds (E-1, #58).
//!
//! Every certificate the test PKI makes (`crates/test-pki`) carries the organization name
//! [`TEST_CA_ORGANIZATION`]. A normal build refuses any certificate whose issuer or subject
//! carries it, so a test card or test CA can never be accepted in the field, even if one
//! leaks out of a test run.
//!
//! Only the test build switches this off, through the `test-ca` feature (enabled by the
//! services' `harness` feature). Example:
//!
//! ```text
//! cargo build                               -> test card refused: TestCaInProductionBuild
//! cargo build --features nexus-edge/harness -> test card passes this check (card checks still apply)
//! ```
//!
//! This check is in addition to, not instead of, the card check itself (A-1a): it only
//! decides whether a certificate is *allowed to be considered*. A certificate this check
//! cannot read is refused (fail closed).

use x509_parser::prelude::{FromDer, X509Certificate, X509Name};

/// Organization name stamped on every certificate the test PKI issues.
/// `crates/test-pki` has a test that keeps its copy identical to this one.
pub const TEST_CA_ORGANIZATION: &str = "Nexus Air Defense TEST CA - test builds only";

/// Why a certificate was refused before any card check ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuerRefusal {
    /// The bytes are not a single well-formed X.509 certificate.
    Unreadable,
    /// The certificate comes from the test CA and this is a production build.
    TestCaInProductionBuild,
}

/// `true` only in test builds (the `test-ca` feature). Always `false` in a normal build.
pub const fn test_ca_accepted() -> bool {
    cfg!(feature = "test-ca")
}

/// Refuses a certificate (DER) that comes from the test CA, unless this is a test build.
/// Also refuses anything that is not a readable certificate.
pub fn check_issuer_allowed(cert_der: &[u8]) -> Result<(), IssuerRefusal> {
    let (rest, cert) =
        X509Certificate::from_der(cert_der).map_err(|_| IssuerRefusal::Unreadable)?;
    if !rest.is_empty() {
        return Err(IssuerRefusal::Unreadable);
    }
    let from_test_ca = names_test_ca(cert.issuer()) || names_test_ca(cert.subject());
    if from_test_ca && !test_ca_accepted() {
        return Err(IssuerRefusal::TestCaInProductionBuild);
    }
    Ok(())
}

/// A name counts as the test CA's if any organization attribute equals the marker,
/// or cannot be read as text (fail closed).
fn names_test_ca(name: &X509Name<'_>) -> bool {
    name.iter_organization()
        .any(|o| o.as_str().map_or(true, |s| s == TEST_CA_ORGANIZATION))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garbage_is_refused() {
        assert_eq!(check_issuer_allowed(b""), Err(IssuerRefusal::Unreadable));
        assert_eq!(
            check_issuer_allowed(b"not a certificate"),
            Err(IssuerRefusal::Unreadable)
        );
    }

    #[test]
    fn normal_build_does_not_accept_test_ca() {
        // `cargo test` builds without the feature, so this is the production setting.
        assert_eq!(test_ca_accepted(), cfg!(feature = "test-ca"));
    }
}
