//! A-11 (#379): engineer and service identities, and the site as a certificate attribute.
//! Real E-1 test certificates; software key store and TPM stand-ins, as `signin.rs`.

mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use common::*;
use nexus_security::access::Decision;
use nexus_signin::{Identity, Refusal, SERVICE_ROLES, SIGN_IN_ROLES};
use nexus_test_pki::{TestPki, OTHER_TEST_SITE, TEST_SITE};
use serde_json::Value;

fn now() -> SystemTime {
    SystemTime::now()
}

fn unix(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

/// The token's signed claims (the middle part, hex JSON).
fn claims(token: &str) -> Value {
    let hex = token.split('.').nth(1).unwrap();
    let raw: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    serde_json::from_slice(&raw).unwrap()
}

#[test]
fn the_card_site_is_signed_into_the_token() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    for card in [&pki.operator, &pki.supervisor, &pki.engineer] {
        let grant = sign_in(&mut svc, card, &tpm, now()).result.unwrap();
        assert_eq!(grant.site.as_deref(), Some(TEST_SITE), "{}", card.name);
        let c = claims(&grant.token);
        assert_eq!(c["site"], TEST_SITE);
        assert_eq!(c["role"], card.role);
    }
}

#[test]
fn an_engineer_signs_in_as_an_engineer() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    let out = sign_in(&mut svc, &pki.engineer, &tpm, now());
    let grant = out.result.unwrap();
    assert_eq!(grant.role, "engineer");
    assert_eq!(grant.principal, "Test Engineer 01");
    assert_audit(&out.audit, "ALLOW", None);
    assert_eq!(out.audit["actor"]["role"], "engineer");
}

#[test]
fn a_card_with_no_site_signs_in_but_its_token_names_no_site() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    let card = pki
        .issue_card_at("no_site", "operator", "Test Operator 05 (no site)", None)
        .unwrap();
    let grant = sign_in(&mut svc, &card, &tpm, now()).result.unwrap();
    assert_eq!(grant.site, None);
    assert!(claims(&grant.token).get("site").is_none());
}

#[test]
fn a_card_naming_two_roles_or_two_sites_is_refused_and_audited() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    for (units, sites) in [
        (&["engineer", "operator"][..], &[TEST_SITE][..]),
        (&["operator", "engineer"][..], &[TEST_SITE][..]),
        (&["operator"][..], &[TEST_SITE, OTHER_TEST_SITE][..]),
    ] {
        let card = pki
            .issue_card_with_attributes("mixed", "Test Mixed 01", units, sites)
            .unwrap();
        let out = sign_in(&mut svc, &card, &tpm, now());
        assert_eq!(
            out.result.as_ref().err(),
            Some(&Refusal::CertAttributeAmbiguous),
            "{units:?} {sites:?}"
        );
        assert_eq!(out.decision, Decision::Deny);
        assert_audit(&out.audit, "DENY", Some("CARD_CERT_ATTRIBUTE_AMBIGUOUS"));
    }
}

#[test]
fn a_malformed_site_is_refused() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    for site in ["EDGE US SW 04", "*", "EDGE-US-SW-04;EDGE-US-SE-02"] {
        let card = pki
            .issue_card_at("bad_site", "operator", "Test Operator 06", Some(site))
            .unwrap();
        let out = sign_in(&mut svc, &card, &tpm, now());
        assert_eq!(out.result.err(), Some(Refusal::CertSiteInvalid), "{site}");
        assert_audit(&out.audit, "DENY", Some("CARD_CERT_SITE_INVALID"));
    }
}

#[test]
fn a_service_certificate_never_signs_in_at_a_console() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    let cert = pki
        .issue_service_cert_at("svc", "svc-edge-ha", Some(TEST_SITE))
        .unwrap();
    let out = sign_in(&mut svc, &cert, &tpm, now());
    assert_eq!(out.result.err(), Some(Refusal::CertNoRole));
    assert_audit(&out.audit, "DENY", Some("CARD_CERT_NO_ROLE"));
    assert!(!SIGN_IN_ROLES.contains(&"service"));
}

#[test]
fn a_service_is_identified_by_its_certificate_with_its_site() {
    let pki = TestPki::generate().unwrap();
    let t = trust(&pki);
    let cert = pki
        .issue_service_cert_at("svc", "svc-edge-ha", Some(TEST_SITE))
        .unwrap();
    assert_eq!(
        t.check_identity(&cert.cert_der, unix(now()), SERVICE_ROLES),
        Ok(Identity {
            principal: "svc-edge-ha".into(),
            role: "service".into(),
            site: Some(TEST_SITE.into()),
        })
    );
    // A person's card is not a service, and a service is not a person.
    assert_eq!(
        t.check_identity(&pki.operator.cert_der, unix(now()), SERVICE_ROLES),
        Err(Refusal::CertNoRole)
    );
    // The same revocation, expiry and issuer checks apply to services as to cards.
    let other = TestPki::generate().unwrap();
    let foreign = other.issue_service_cert("svc", "svc-edge-ha").unwrap();
    assert_eq!(
        t.check_identity(&foreign.cert_der, unix(now()), SERVICE_ROLES),
        Err(Refusal::CertWrongIssuer)
    );
}

#[test]
fn the_older_card_check_still_returns_name_and_role_only() {
    let pki = TestPki::generate().unwrap();
    let t = trust(&pki);
    assert_eq!(
        t.check_card(&pki.supervisor.cert_der, unix(now())),
        Ok(("Test Supervisor 01".into(), "supervisor".into()))
    );
    assert_eq!(SIGN_IN_ROLES, ["operator", "supervisor", "engineer"]);
}
