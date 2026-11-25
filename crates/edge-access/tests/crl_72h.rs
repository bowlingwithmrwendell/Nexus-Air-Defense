//! A-7c (#170, ADR-006): revocation lists that stay valid through a 72-hour isolation.
//!
//! | Acceptance criterion | Tests |
//! |---|---|
//! | the CA's lists cover 72 h of isolation plus a stated margin (78 h) | `the_test_ca_issues_lists_that_cover_a_full_isolation`, `a_list_on_a_short_default_is_caught_before_it_is_sent` |
//! | the edge check does not change: past its validity, co-sign is DENY | `co_sign_works_through_72_hours_and_is_refused_once_the_list_expires` |
//! | 1 h, 71 h and just past the limit, injected clock | same test |

mod support;

use std::time::{Duration, UNIX_EPOCH};

use nexus_security::access::Decision;
use nexus_signin::{TrustStore, CA_LIST_VALIDITY, ISOLATION_COVER};
use nexus_test_pki::{TestPki, CRL_VALIDITY_HOURS};
use support::*;

const H: u64 = 3600;

#[test]
fn the_test_ca_issues_lists_that_cover_a_full_isolation() {
    assert_eq!(CA_LIST_VALIDITY, Duration::from_secs(78 * H));
    assert_eq!(CRL_VALIDITY_HOURS as u64 * H, CA_LIST_VALIDITY.as_secs());
    let pki = TestPki::generate().unwrap();
    let trust = TrustStore::new(&pki.ca.cert_der, &pki.crl_der).unwrap();
    let now = secs(std::time::SystemTime::now()) as i64;
    assert!(trust.list_covers_isolation(now));
    // ...and at the end of a full isolation it still holds the margin.
    assert!(trust.list_next_update() - now >= ISOLATION_COVER.as_secs() as i64 + 5 * H as i64);
}

#[test]
fn a_list_on_a_short_default_is_caught_before_it_is_sent() {
    // FreeIPA's default list lasts about 4 hours. The core must notice before sending it.
    let pki = TestPki::generate().unwrap();
    let short = pki.crl_valid_for_hours(4).unwrap();
    let trust = TrustStore::new(&pki.ca.cert_der, &short).unwrap();
    let now = secs(std::time::SystemTime::now()) as i64;
    assert!(!trust.list_covers_isolation(now));
    // A 72-hour list is just enough; 71 hours is not.
    let edge = pki.crl_valid_for_hours(72).unwrap();
    assert!(TrustStore::new(&pki.ca.cert_der, &edge)
        .unwrap()
        .list_covers_isolation(now - 60));
    let under = pki.crl_valid_for_hours(71).unwrap();
    assert!(!TrustStore::new(&pki.ca.cert_der, &under)
        .unwrap()
        .list_covers_isolation(now));
}

#[test]
fn co_sign_works_through_72_hours_and_is_refused_once_the_list_expires() {
    let mut s = isolated_site();
    let trust = TrustStore::new(&s.pki.ca.cert_der, &s.pki.crl_der).unwrap();
    let expires = UNIX_EPOCH + Duration::from_secs(trust.list_next_update() as u64);
    let to_expiry = expires.duration_since(s.t0).unwrap();

    for after in [
        Duration::from_secs(H),
        Duration::from_secs(71 * H),
        to_expiry - Duration::from_secs(10),
    ] {
        let (d, ev) = cosign(&mut s, after, true);
        assert_eq!(
            d,
            Decision::Allow,
            "co-sign refused {after:?} after the cut: {ev}"
        );
    }
    let (d, ev) = cosign(&mut s, to_expiry + Duration::from_secs(10), true);
    assert_eq!(
        d,
        Decision::Deny,
        "co-sign allowed on an expired list: {ev}"
    );
    assert_eq!(
        ev["threat_indicators"],
        serde_json::json!(["TWO_PERSON_CHECK_FAILED", "REVOCATION_LIST_STALE"])
    );
    assert_schema(&ev);
}
