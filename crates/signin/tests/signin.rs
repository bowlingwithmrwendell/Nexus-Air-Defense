//! A-1a (#24) acceptance tests. Real E-1 test cards and E-6 posture checks; the key store and
//! TPM are software stand-ins so these run anywhere. `e2e.rs` repeats the key paths with the
//! real SoftHSM2 and swtpm.

mod common;

use std::time::{Duration, SystemTime};

use common::*;
use nexus_posture::Refusal as PostureRefusal;
use nexus_security::access::Decision;
use nexus_signin::{Refusal, SignInRequest, SignInService};
use nexus_test_pki::TestPki;

fn now() -> SystemTime {
    SystemTime::now()
}

// ---- #86: card checked against the CA root ----

#[test]
fn operator_with_valid_card_on_healthy_device_gets_a_token() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    let out = sign_in(&mut svc, &pki.operator, &tpm, now());
    let grant = out.result.expect("signed in");
    assert_eq!(out.decision, Decision::Allow);
    assert_eq!(grant.principal, "Test Operator 01");
    assert_eq!(grant.role, "operator");
    assert_audit(&out.audit, "ALLOW", None);
    assert_eq!(out.audit["action"], "CORE_SIGN_IN");
    assert_eq!(out.audit["automated_response_taken"], "TOKEN_ISSUED");
}

#[test]
fn supervisor_card_signs_in_with_supervisor_role() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    let grant = sign_in(&mut svc, &pki.supervisor, &tpm, now())
        .result
        .unwrap();
    assert_eq!(grant.role, "supervisor");
}

#[test]
fn expired_revoked_and_wrong_issuer_cards_are_refused_and_logged() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    for (card, why) in [
        (&pki.expired, Refusal::CertExpired),
        (&pki.revoked, Refusal::CertRevoked),
        (&pki.wrong_issuer, Refusal::CertWrongIssuer),
    ] {
        let out = sign_in(&mut svc, card, &tpm, now());
        assert_eq!(out.result.as_ref().err(), Some(&why), "{}", card.name);
        assert_eq!(out.decision, Decision::Deny);
        assert_audit(&out.audit, "DENY", Some(why.indicator()));
        assert_eq!(out.audit["automated_response_taken"], "SIGN_IN_REFUSED");
    }
}

#[test]
fn ca_certificate_itself_is_not_a_card() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    let out = sign_in(&mut svc, &pki.ca, &tpm, now());
    assert_eq!(out.result.err(), Some(Refusal::CertNotACard));
}

#[test]
fn card_from_another_pki_run_is_refused() {
    // Same names, different CA keys: only the enrolled root counts.
    let (pki, other, tpm) = (
        TestPki::generate().unwrap(),
        TestPki::generate().unwrap(),
        SoftTpm::new(),
    );
    let mut svc = service(&pki, &tpm);
    let out = sign_in(&mut svc, &other.operator, &tpm, now());
    assert_eq!(out.result.err(), Some(Refusal::CertWrongIssuer));
}

#[test]
fn stale_revocation_list_refuses_everyone() {
    // Fail closed: if revocations might be missing, nobody signs in.
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    // Just past the list's validity (78 h since ADR-006; was 24 h).
    let later = now() + nexus_signin::CA_LIST_VALIDITY + Duration::from_secs(120);
    let out = sign_in(&mut svc, &pki.operator, &tpm, later);
    assert_eq!(out.result.err(), Some(Refusal::RevocationListStale));
}

#[test]
fn revocation_list_from_another_ca_is_refused_at_load() {
    let (pki, other) = (TestPki::generate().unwrap(), TestPki::generate().unwrap());
    assert!(nexus_signin::TrustStore::new(&pki.ca.cert_der, &other.crl_der).is_err());
}

// ---- Sign-in needs the card itself, not just its certificate ----

#[test]
fn certificate_without_the_card_key_is_refused() {
    // Someone copied the operator's certificate but signs with a different key.
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    let challenge = svc.challenge(now());
    let sig = card_sign(&pki.supervisor, &challenge);
    let req = SignInRequest {
        card_cert: &pki.operator.cert_der,
        challenge,
        card_signature: &sig,
        device_id: "edge-01",
        source_ip: "10.0.0.5",
    };
    let out = svc.sign_in(&req, &tpm, now());
    assert_eq!(out.result.err(), Some(Refusal::CardProofInvalid));
    assert_audit(&out.audit, "DENY", Some("CARD_PROOF_INVALID"));
}

#[test]
fn replayed_or_stale_challenge_is_refused() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    let t0 = now();
    let challenge = svc.challenge(t0);
    let sig = card_sign(&pki.operator, &challenge);
    let req = SignInRequest {
        card_cert: &pki.operator.cert_der,
        challenge,
        card_signature: &sig,
        device_id: "edge-01",
        source_ip: "10.0.0.5",
    };
    assert!(svc.sign_in(&req, &tpm, t0).result.is_ok());
    assert_eq!(
        svc.sign_in(&req, &tpm, t0).result.err(),
        Some(Refusal::ChallengeUnknownOrReplayed)
    );

    let c2 = svc.challenge(t0);
    let s2 = card_sign(&pki.operator, &c2);
    let late = SignInRequest {
        challenge: c2,
        card_signature: &s2,
        ..req
    };
    assert_eq!(
        svc.sign_in(&late, &tpm, t0 + Duration::from_secs(61))
            .result
            .err(),
        Some(Refusal::ChallengeStale)
    );
}

// ---- #87: tokens of 15 minutes or less, signed by the key store ----

#[test]
fn token_lasts_15_minutes_and_works_until_then() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    let t0 = now();
    let grant = sign_in(&mut svc, &pki.operator, &tpm, t0).result.unwrap();
    let t0s = t0.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
    assert_eq!(grant.expires_at - t0s, 900);

    let use_at = |svc: &mut SignInService<SoftSigner>, secs| {
        svc.use_token(
            &grant.token,
            &tpm,
            "edge-01",
            "track-api",
            t0 + Duration::from_secs(secs),
        )
    };
    let ok = use_at(&mut svc, 899);
    assert_eq!(ok.decision, Decision::Allow);
    assert_audit(&ok.audit, "ALLOW", None);
    assert_eq!(ok.audit["action"], "TOKEN_USE");

    // TC-4.4-02: an expired token is quarantined.
    let expired = use_at(&mut svc, 901);
    assert_eq!(expired.result.err(), Some(Refusal::TokenExpired));
    assert_eq!(expired.decision, Decision::Quarantine);
    assert_audit(&expired.audit, "QUARANTINE", Some("TOKEN_EXPIRED"));
}

#[test]
fn lifetime_over_15_minutes_cannot_be_configured() {
    let pki = TestPki::generate().unwrap();
    for bad in [
        Duration::from_secs(901),
        Duration::from_secs(3600),
        Duration::ZERO,
    ] {
        assert!(
            SignInService::new(trust(&pki), SoftSigner::new(), bad).is_err(),
            "{bad:?}"
        );
    }
    assert!(SignInService::new(trust(&pki), SoftSigner::new(), Duration::from_secs(900)).is_ok());
}

#[test]
fn tampered_token_is_quarantined() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    let grant = sign_in(&mut svc, &pki.operator, &tpm, now())
        .result
        .unwrap();
    // Change the role inside the token (operator -> supervisor) without re-signing.
    let parts: Vec<&str> = grant.token.split('.').collect();
    let claims = String::from_utf8(nexus_posture::unhex(parts[1]).unwrap()).unwrap();
    let forged = claims.replace("\"operator\"", "\"supervisor\"");
    let token = format!(
        "{}.{}.{}",
        parts[0],
        nexus_posture::hex(forged.as_bytes()),
        parts[2]
    );
    let out = svc.use_token(&token, &tpm, "edge-01", "track-api", now());
    assert_eq!(out.result.err(), Some(Refusal::TokenSignatureInvalid));
    assert_audit(&out.audit, "QUARANTINE", Some("TOKEN_SIGNATURE_INVALID"));

    for junk in [
        "",
        "nad1",
        "nad1.zz.zz",
        "jwt.abc.def",
        &format!("{}.x", grant.token),
    ] {
        assert_eq!(
            svc.use_token(junk, &tpm, "edge-01", "track-api", now())
                .decision,
            Decision::Quarantine,
            "{junk:?}"
        );
    }
}

#[test]
fn token_signed_by_another_key_is_quarantined() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut other = SignInService::new(
        trust(&pki),
        SoftSigner(p256::ecdsa::SigningKey::from_bytes(&[9u8; 32].into()).unwrap()),
        TTL,
    )
    .unwrap();
    other.enrol_device("edge-01", tpm.verifier());
    let foreign = sign_in(&mut other, &pki.operator, &tpm, now())
        .result
        .unwrap();
    let mut svc = service(&pki, &tpm);
    let out = svc.use_token(&foreign.token, &tpm, "edge-01", "track-api", now());
    assert_eq!(out.result.err(), Some(Refusal::TokenSignatureInvalid));
}

#[test]
fn token_used_from_another_device_is_quarantined() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    svc.enrol_device("edge-02", tpm.verifier());
    let grant = sign_in(&mut svc, &pki.operator, &tpm, now())
        .result
        .unwrap();
    let out = svc.use_token(&grant.token, &tpm, "edge-02", "track-api", now());
    assert_eq!(out.result.err(), Some(Refusal::TokenWrongDevice));
}

// ---- #88: posture checked on every token use; fail closed ----

#[test]
fn posture_is_checked_at_sign_in_and_on_every_use() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    let t0 = now();
    let grant = sign_in(&mut svc, &pki.operator, &tpm, t0).result.unwrap();
    assert_eq!(*tpm.quotes.borrow(), 1);
    for i in 1..=3 {
        svc.use_token(&grant.token, &tpm, "edge-01", "track-api", t0)
            .result
            .unwrap();
        assert_eq!(
            *tpm.quotes.borrow(),
            1 + i,
            "posture not checked on use {i}"
        );
    }
}

#[test]
fn device_whose_posture_changes_after_sign_in_is_quarantined() {
    // TC-4.4-02: failed continuous verification.
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    let grant = sign_in(&mut svc, &pki.operator, &tpm, now())
        .result
        .unwrap();
    tpm.pcrs.borrow_mut().insert(7, [0xab; 32]);
    let out = svc.use_token(&grant.token, &tpm, "edge-01", "track-api", now());
    assert_eq!(
        out.result.err(),
        Some(Refusal::Posture(PostureRefusal::BadPosture))
    );
    assert_eq!(out.decision, Decision::Quarantine);
    assert_audit(&out.audit, "QUARANTINE", Some("DEVICE_POSTURE_MISMATCH"));
    assert_eq!(out.audit["actor"]["principal_id"], "Test Operator 01");
}

#[test]
fn device_with_bad_posture_cannot_sign_in() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    tpm.pcrs.borrow_mut().insert(0, [1; 32]);
    let mut svc = service(&pki, &tpm);
    let out = sign_in(&mut svc, &pki.operator, &tpm, now());
    assert_eq!(
        out.result.err(),
        Some(Refusal::Posture(PostureRefusal::BadPosture))
    );
    assert_audit(&out.audit, "DENY", Some("DEVICE_POSTURE_MISMATCH"));
}

#[test]
fn unknown_device_is_refused() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = SignInService::new(trust(&pki), SoftSigner::new(), TTL).unwrap();
    let out = sign_in(&mut svc, &pki.operator, &tpm, now());
    assert_eq!(out.result.err(), Some(Refusal::UnknownDevice));
}

#[test]
fn posture_source_unreachable_fails_closed() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    let out = sign_in(&mut svc, &pki.operator, &DownTpm, now());
    assert_eq!(out.decision, Decision::Deny);
    assert_audit(&out.audit, "DENY", Some("POSTURE_SOURCE_UNREACHABLE"));
    assert_eq!(
        out.audit["automated_response_taken"],
        "SIGN_IN_REFUSED_FAIL_CLOSED"
    );

    let grant = sign_in(&mut svc, &pki.operator, &tpm, now())
        .result
        .unwrap();
    let used = svc.use_token(&grant.token, &DownTpm, "edge-01", "track-api", now());
    assert_eq!(used.decision, Decision::Quarantine);
    assert_audit(
        &used.audit,
        "QUARANTINE",
        Some("POSTURE_SOURCE_UNREACHABLE"),
    );
    assert_eq!(
        used.audit["automated_response_taken"],
        "SESSION_QUARANTINED_FAIL_CLOSED"
    );
}

#[test]
fn key_store_unreachable_fails_closed() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = SignInService::new(trust(&pki), DownSigner, TTL).unwrap();
    svc.enrol_device("edge-01", tpm.verifier());
    let out = sign_in(&mut svc, &pki.operator, &tpm, now());
    assert!(matches!(out.result, Err(Refusal::KeyStoreUnavailable(_))));
    assert_audit(&out.audit, "DENY", Some("KEYSTORE_UNAVAILABLE"));
    assert_eq!(
        out.audit["automated_response_taken"],
        "SIGN_IN_REFUSED_FAIL_CLOSED"
    );

    // A token can't be checked without the key store either: quarantined, not waved through.
    let mut good = service(&pki, &tpm);
    let grant = sign_in(&mut good, &pki.operator, &tpm, now())
        .result
        .unwrap();
    let used = svc.use_token(&grant.token, &tpm, "edge-01", "track-api", now());
    assert_eq!(used.decision, Decision::Quarantine);
    assert_audit(&used.audit, "QUARANTINE", Some("KEYSTORE_UNAVAILABLE"));
}

// ---- #89: every grant and refusal is audited; nothing is cached ----

#[test]
fn every_decision_produces_one_schema_valid_event_without_secrets() {
    let (pki, tpm) = (TestPki::generate().unwrap(), SoftTpm::new());
    let mut svc = service(&pki, &tpm);
    let mut events = Vec::new();
    let ok = sign_in(&mut svc, &pki.operator, &tpm, now());
    let token = ok.result.clone().unwrap().token;
    events.push(ok.audit);
    events.push(sign_in(&mut svc, &pki.revoked, &tpm, now()).audit);
    events.push(
        svc.use_token(&token, &tpm, "edge-01", "track-api", now())
            .audit,
    );
    events.push(
        svc.use_token("nad1.00.00", &tpm, "edge-01", "track-api", now())
            .audit,
    );
    for e in &events {
        let decision = e["decision"].as_str().unwrap();
        assert!(["ALLOW", "DENY", "QUARANTINE"].contains(&decision));
        let text = e.to_string();
        assert!(!text.contains(&token), "token leaked into the audit log");
        assert!(!text.contains("PRIVATE KEY"));
    }
    let ids: std::collections::HashSet<_> = events.iter().map(|e| e["audit_id"].clone()).collect();
    assert_eq!(ids.len(), events.len(), "audit ids must be unique");
}
