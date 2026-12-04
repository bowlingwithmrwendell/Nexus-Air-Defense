//! A-5a (#27), tasks #144–#147: two-person control while isolated, TC-G-01 co-sign cases.
//!
//! Cards come from the throwaway test CA (E-1): real certificates, real card signatures.
//! Grants are signed by a software key here and by the real SoftHSM2 key store in one test.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexus_edge_access::*;
use nexus_security::access::Decision;
use nexus_signin::TrustStore;
use nexus_test_pki::{TestCert, TestPki};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use serde_json::{json, Value};

const EDGE: &str = "edge-a";

struct SoftGrants(SigningKey);
impl GrantSigner for SoftGrants {
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let s: Signature = self.0.sign(m);
        Ok(s.to_bytes().to_vec())
    }
    fn public_key(&self) -> Result<Vec<u8>, String> {
        Ok(self.0.verifying_key().to_sec1_bytes().to_vec())
    }
}

/// A key store that answers with a signature from the wrong key.
struct WrongKeyGrants(SigningKey, SigningKey);
impl GrantSigner for WrongKeyGrants {
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let s: Signature = self.1.sign(m);
        Ok(s.to_bytes().to_vec())
    }
    fn public_key(&self) -> Result<Vec<u8>, String> {
        Ok(self.0.verifying_key().to_sec1_bytes().to_vec())
    }
}

/// A key store that went away after start-up.
struct DownGrants(SigningKey);
impl GrantSigner for DownGrants {
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, String> {
        Err("key store unavailable".into())
    }
    fn public_key(&self) -> Result<Vec<u8>, String> {
        Ok(self.0.verifying_key().to_sec1_bytes().to_vec())
    }
}

fn soft_key() -> SigningKey {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).unwrap();
    SigningKey::from_slice(&b).unwrap()
}

fn core_key() -> SigningKey {
    SigningKey::from_bytes(&[3u8; 32].into()).unwrap()
}

fn secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn token(sub: &str, iat: u64) -> String {
    let claims: BTreeMap<&str, Value> = [
        ("aud", json!("nexus-core")),
        ("device", json!("edge-01")),
        ("exp", json!(iat + 900)),
        ("iat", json!(iat)),
        ("jti", json!(format!("{sub}-{iat}"))),
        ("role", json!("operator")),
        ("site", json!("EDGE-US-SW-04")),
        ("sub", json!(sub)),
    ]
    .into_iter()
    .collect();
    let raw = serde_json::to_vec(&claims).unwrap();
    let sig: Signature = core_key().sign(&raw);
    format!("nad1.{}.{}", hex(&raw), hex(&sig.to_bytes()))
}

/// The card signs on-chip; here, with its test private key.
fn card_sign(card: &TestCert, msg: &[u8]) -> Vec<u8> {
    let k = SigningKey::from_pkcs8_pem(&card.key_pem).unwrap();
    let s: Signature = k.sign(msg);
    s.to_der().as_bytes().to_vec()
}

fn cn(card: &TestCert) -> &'static str {
    match card.name {
        "operator" => "Test Operator 01",
        "supervisor" => "Test Supervisor 01",
        "expired" => "Test Operator 02 (expired)",
        "wrong_issuer" => "Test Operator 03 (wrong issuer)",
        "revoked" => "Test Operator 04 (revoked)",
        "sup2" => "Test Supervisor 02",
        "op5" => "Test Operator 05",
        other => panic!("unknown card {other}"),
    }
}

struct Site {
    pki: TestPki,
    e: EdgeSessions,
    t0: SystemTime,
}

/// An edge with a co-sign desk; `holders` signed in before the cut, then the edge islanded.
fn isolated_site(holders: &[&str], signer: Box<dyn GrantSigner>) -> Site {
    let pki = TestPki::generate().unwrap();
    let trust = TrustStore::new(&pki.ca.cert_der, &pki.crl_der).unwrap();
    let check = CoreTokenCheck::new(&core_key().verifying_key().to_sec1_bytes()).unwrap();
    let mut e = EdgeSessions::new(EDGE, check)
        .with_site("EDGE-US-SW-04")
        .with_cosign(CoSign::new(trust, signer).unwrap());
    let t0 = SystemTime::now();
    for h in holders {
        let (d, ev) = e.open(
            h,
            &token(h, secs(t0) - 60),
            "edge-01",
            Origin::Console,
            "10.0.0.5",
            t0,
        );
        assert_eq!(d, Decision::Allow, "{ev}");
    }
    e.islanded(t0);
    Site { pki, e, t0 }
}

struct Attempt<'a> {
    operator: &'a TestCert,
    operator_signs: bool,
    supervisor: Option<&'a TestCert>,
    supervisor_signs: bool,
    supervisor_on_site: bool,
    minutes: u64,
    signed_minutes: u64,
}

impl<'a> Attempt<'a> {
    fn good(operator: &'a TestCert, supervisor: &'a TestCert) -> Self {
        Self {
            operator,
            operator_signs: true,
            supervisor: Some(supervisor),
            supervisor_signs: true,
            supervisor_on_site: true,
            minutes: 15,
            signed_minutes: 15,
        }
    }
}

fn attempt(
    e: &mut EdgeSessions,
    session: &str,
    a: &Attempt<'_>,
    at: SystemTime,
) -> (Decision, Value) {
    let ch = e.cosign_challenge(at).unwrap();
    let sup_der = a.supervisor.map(|s| s.cert_der.clone()).unwrap_or_default();
    let msg = request_bytes(EDGE, &ch, &a.operator.cert_der, &sup_der, a.signed_minutes);
    let op_sig = card_sign(a.operator, &msg);
    let sup_sig = a.supervisor.map(|s| card_sign(s, &msg));
    let req = CoSignRequest {
        challenge: ch,
        minutes: a.minutes,
        operator_cert: &a.operator.cert_der,
        operator_sig: a.operator_signs.then_some(op_sig.as_slice()),
        operator_on_site: true,
        supervisor_cert: a.supervisor.map(|s| s.cert_der.as_slice()),
        supervisor_sig: if a.supervisor_signs {
            sup_sig.as_deref()
        } else {
            None
        },
        supervisor_on_site: a.supervisor_on_site,
    };
    e.grant_control(session, &req, at)
}

fn assert_audit(ev: &Value, decision: &str, indicators: Value) {
    let schema = nexus_schemas::schema("security.audit.v1").unwrap();
    for f in schema["required"].as_array().unwrap() {
        assert!(ev.get(f.as_str().unwrap()).is_some(), "missing {f} in {ev}");
    }
    for k in ev.as_object().unwrap().keys() {
        assert!(schema["properties"].get(k).is_some(), "{k} not in schema");
    }
    assert_eq!(ev["action"], "CONTROL_GRANT");
    assert_eq!(ev["decision"], decision, "{ev}");
    assert_eq!(ev["threat_indicators"], indicators, "{ev}");
}

fn refused(ind: &str) -> Value {
    json!(["TWO_PERSON_CHECK_FAILED", ind])
}

#[test]
fn card_plus_on_site_supervisor_grants_control_for_at_most_15_minutes() {
    let mut s = isolated_site(&["Test Operator 01"], Box::new(SoftGrants(soft_key())));
    let op = "Test Operator 01";
    assert_eq!(s.e.control(op, "TRACK_OVERRIDE", s.t0).0, Decision::Deny);
    let mut a = Attempt::good(&s.pki.operator, &s.pki.supervisor);
    (a.minutes, a.signed_minutes) = (60, 60);
    let (d, ev) = attempt(&mut s.e, op, &a, s.t0);
    assert_eq!(d, Decision::Allow, "{ev}");
    assert_audit(&ev, "ALLOW", json!([]));
    assert_eq!(ev["actor"]["principal_id"], op);
    assert_eq!(
        ev["automated_response_taken"],
        "CONTROL_GRANTED 15 min; co-signed by Test Supervisor 01"
    );
    assert_eq!(s.e.control(op, "TRACK_OVERRIDE", s.t0).0, Decision::Allow);
    let just_before = s.t0 + Duration::from_secs(15 * 60 - 1);
    assert_eq!(
        s.e.control(op, "TRACK_OVERRIDE", just_before).0,
        Decision::Allow
    );
    let (d, ev) =
        s.e.control(op, "TRACK_OVERRIDE", s.t0 + Duration::from_secs(15 * 60));
    assert_eq!(d, Decision::Deny);
    assert_eq!(ev["threat_indicators"], json!(["GRANT_EXPIRED"]));
}

#[test]
fn one_person_alone_is_always_denied() {
    // TC-G-01's one-person cases, plus the ones a real card reader adds.
    let mut s = isolated_site(
        &["Test Operator 01", "Test Supervisor 01"],
        Box::new(SoftGrants(soft_key())),
    );
    let pki = TestPki::generate().unwrap(); // a second, unrelated CA for the foreign-card case
    let op5 = s
        .pki
        .issue_card("op5", "operator", "Test Operator 05")
        .unwrap();
    let (operator, supervisor) = (&s.pki.operator, &s.pki.supervisor);
    let op = "Test Operator 01";
    let cases: Vec<(&str, &str, Attempt<'_>)> = vec![
        (
            "no co-sign",
            op,
            Attempt {
                supervisor: None,
                ..Attempt::good(operator, supervisor)
            },
        ),
        (
            "no operator card",
            op,
            Attempt {
                operator_signs: false,
                ..Attempt::good(operator, supervisor)
            },
        ),
        (
            "co-signer without card",
            op,
            Attempt {
                supervisor_signs: false,
                ..Attempt::good(operator, supervisor)
            },
        ),
        (
            "co-signer off site",
            op,
            Attempt {
                supervisor_on_site: false,
                ..Attempt::good(operator, supervisor)
            },
        ),
        (
            "self co-sign",
            "Test Supervisor 01",
            Attempt::good(supervisor, supervisor),
        ),
        (
            "co-signer not a supervisor",
            op,
            Attempt::good(operator, &op5),
        ),
        ("someone else's card", op, Attempt::good(&op5, supervisor)),
        (
            "cards signed a shorter grant",
            op,
            Attempt {
                minutes: 15,
                signed_minutes: 5,
                ..Attempt::good(operator, supervisor)
            },
        ),
        (
            "co-signer card from another CA",
            op,
            Attempt::good(operator, &pki.supervisor),
        ),
    ];
    let want = [
        "NO_COSIGN",
        "NO_OPERATOR_CARD",
        "NO_COSIGN",
        "COSIGNER_NOT_ON_SITE",
        "SAME_PERSON",
        "COSIGNER_NOT_SUPERVISOR",
        "CARD_NOT_SESSION_HOLDER",
        "CARD_PROOF_INVALID",
        "CARD_CERT_WRONG_ISSUER",
    ];
    for ((name, session, a), ind) in cases.iter().zip(want) {
        let (d, ev) = attempt(&mut s.e, session, a, s.t0);
        assert_eq!(d, Decision::Deny, "{name}: {ev}");
        assert_audit(&ev, "DENY", refused(ind));
        assert_eq!(
            s.e.control(session, "TRACK_OVERRIDE", s.t0).0,
            Decision::Deny,
            "{name}"
        );
    }
}

#[test]
fn expired_revoked_or_foreign_cards_are_denied() {
    let mut s = isolated_site(
        &[
            "Test Operator 01",
            "Test Operator 02 (expired)",
            "Test Operator 03 (wrong issuer)",
            "Test Operator 04 (revoked)",
        ],
        Box::new(SoftGrants(soft_key())),
    );
    let p = &s.pki;
    for (card, ind) in [
        (&p.expired, "CARD_CERT_EXPIRED"),
        (&p.wrong_issuer, "CARD_CERT_WRONG_ISSUER"),
        (&p.revoked, "CARD_CERT_REVOKED"),
    ] {
        let (d, ev) = attempt(
            &mut s.e,
            cn(card),
            &Attempt::good(card, &p.supervisor),
            s.t0,
        );
        assert_eq!(d, Decision::Deny);
        assert_audit(&ev, "DENY", refused(ind));
    }
    // A revoked card cannot co-sign either (it is an operator card, but revocation is
    // checked first).
    let (d, ev) = attempt(
        &mut s.e,
        "Test Operator 01",
        &Attempt::good(&p.operator, &p.revoked),
        s.t0,
    );
    assert_eq!(d, Decision::Deny);
    assert_audit(&ev, "DENY", refused("CARD_CERT_REVOKED"));
}

#[test]
fn challenges_are_single_use_and_expire_after_60_seconds() {
    let mut s = isolated_site(&["Test Operator 01"], Box::new(SoftGrants(soft_key())));
    let (op, sup) = (s.pki.operator, s.pki.supervisor);
    let ch = s.e.cosign_challenge(s.t0).unwrap();
    let msg = request_bytes(EDGE, &ch, &op.cert_der, &sup.cert_der, 15);
    let (os, ss) = (card_sign(&op, &msg), card_sign(&sup, &msg));
    let req = CoSignRequest {
        challenge: ch,
        minutes: 15,
        operator_cert: &op.cert_der,
        operator_sig: Some(&os),
        operator_on_site: true,
        supervisor_cert: Some(&sup.cert_der),
        supervisor_sig: Some(&ss),
        supervisor_on_site: true,
    };
    let late = s.t0 + Duration::from_secs(61);
    let (d, ev) = s.e.grant_control("Test Operator 01", &req, late);
    assert_eq!(d, Decision::Deny);
    assert_audit(&ev, "DENY", refused("CHALLENGE_STALE"));
    // Replaying the same, now used, challenge.
    let (d, ev) = s.e.grant_control("Test Operator 01", &req, s.t0);
    assert_eq!(d, Decision::Deny);
    assert_audit(&ev, "DENY", refused("CHALLENGE_REPLAYED"));
    // An invented challenge.
    let mut forged = req.clone();
    forged.challenge = [7u8; 32];
    assert_audit(
        &s.e.grant_control("Test Operator 01", &forged, s.t0).1,
        "DENY",
        refused("CHALLENGE_REPLAYED"),
    );
}

#[test]
fn co_sign_is_only_for_an_isolated_edge_with_a_working_key_store() {
    // Connected: control comes from a core sign-in, never from a co-sign.
    let pki = TestPki::generate().unwrap();
    let trust = TrustStore::new(&pki.ca.cert_der, &pki.crl_der).unwrap();
    let check = CoreTokenCheck::new(&core_key().verifying_key().to_sec1_bytes()).unwrap();
    let mut e = EdgeSessions::new(EDGE, check)
        .with_site("EDGE-US-SW-04")
        .with_cosign(CoSign::new(trust, Box::new(SoftGrants(soft_key()))).unwrap());
    let t0 = SystemTime::now();
    e.open(
        "Test Operator 01",
        &token("Test Operator 01", secs(t0)),
        "edge-01",
        Origin::Console,
        "10.0.0.5",
        t0,
    );
    let (d, ev) = attempt(
        &mut e,
        "Test Operator 01",
        &Attempt::good(&pki.operator, &pki.supervisor),
        t0,
    );
    assert_eq!(d, Decision::Deny);
    assert_audit(&ev, "DENY", refused("EDGE_CONNECTED"));

    // Key store down: no grant (fail closed).
    let mut s = isolated_site(&["Test Operator 01"], Box::new(DownGrants(soft_key())));
    let a = Attempt::good(&s.pki.operator, &s.pki.supervisor);
    let (d, ev) = attempt(&mut s.e, "Test Operator 01", &a, s.t0);
    assert_eq!(d, Decision::Deny);
    assert_audit(&ev, "DENY", refused("KEYSTORE_UNAVAILABLE"));
    assert_eq!(
        s.e.control("Test Operator 01", "TRACK_OVERRIDE", s.t0).0,
        Decision::Deny
    );

    // No session for that person at this edge.
    let (d, ev) = attempt(&mut s.e, "nobody", &a, s.t0);
    assert_eq!(d, Decision::Deny);
    assert_audit(&ev, "DENY", refused("NO_SESSION"));

    // An edge with no co-sign desk never grants.
    let check = CoreTokenCheck::new(&core_key().verifying_key().to_sec1_bytes()).unwrap();
    let mut bare = EdgeSessions::new(EDGE, check).with_site("EDGE-US-SW-04");
    assert!(bare.cosign_challenge(t0).is_none());
}

#[test]
fn grants_end_when_the_edge_rejoins() {
    let mut s = isolated_site(&["Test Operator 01"], Box::new(SoftGrants(soft_key())));
    let a = Attempt::good(&s.pki.operator, &s.pki.supervisor);
    assert_eq!(
        attempt(&mut s.e, "Test Operator 01", &a, s.t0).0,
        Decision::Allow
    );
    s.e.rejoined(s.t0);
    let (d, ev) = s.e.control("Test Operator 01", "TRACK_OVERRIDE", s.t0);
    assert_eq!(d, Decision::Deny);
    assert_eq!(ev["threat_indicators"], json!(["SESSION_READ_ONLY"]));
}

#[test]
fn grants_signed_in_the_real_key_store_work() {
    use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
    struct Hsm(KeyStore, nexus_keystore::SigningKey);
    impl GrantSigner for Hsm {
        fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
            self.0.sign(&self.1, m).map_err(|e| e.to_string())
        }
        fn public_key(&self) -> Result<Vec<u8>, String> {
            self.0.public_key(&self.1).map_err(|e| e.to_string())
        }
    }
    let cfg = KeyStoreConfig::from_env().expect("NAD_PKCS11_MODULE etc. must be set (CI)");
    let pin = pin_from_env("SOFTHSM_USER_PIN").expect("SOFTHSM_USER_PIN must be set (CI)");
    let store = KeyStore::open(&cfg, &pin, EDGE, &mut |_| {}).unwrap();
    let key = store.generate_signing_key("a5a-grant-test").unwrap();
    let mut s = isolated_site(&["Test Operator 01"], Box::new(Hsm(store, key)));
    let a = Attempt::good(&s.pki.operator, &s.pki.supervisor);
    assert_eq!(
        attempt(&mut s.e, "Test Operator 01", &a, s.t0).0,
        Decision::Allow
    );
    assert_eq!(
        s.e.control("Test Operator 01", "TRACK_OVERRIDE", s.t0).0,
        Decision::Allow
    );
}

#[test]
fn a_supervisor_signature_from_another_request_does_not_count() {
    // The supervisor's card signed an earlier co-sign; that signature is replayed here.
    let mut s = isolated_site(&["Test Operator 01"], Box::new(SoftGrants(soft_key())));
    let (op, sup) = (&s.pki.operator, &s.pki.supervisor);
    let old = s.e.cosign_challenge(s.t0).unwrap();
    let old_sig = card_sign(
        sup,
        &request_bytes(EDGE, &old, &op.cert_der, &sup.cert_der, 15),
    );
    let ch = s.e.cosign_challenge(s.t0).unwrap();
    let op_sig = card_sign(
        op,
        &request_bytes(EDGE, &ch, &op.cert_der, &sup.cert_der, 15),
    );
    let req = CoSignRequest {
        challenge: ch,
        minutes: 15,
        operator_cert: &op.cert_der,
        operator_sig: Some(&op_sig),
        operator_on_site: true,
        supervisor_cert: Some(&sup.cert_der),
        supervisor_sig: Some(&old_sig),
        supervisor_on_site: true,
    };
    let (d, ev) = s.e.grant_control("Test Operator 01", &req, s.t0);
    assert_eq!(d, Decision::Deny);
    assert_audit(&ev, "DENY", refused("COSIGNER_CARD_PROOF_INVALID"));
}

#[test]
fn a_grant_the_key_store_signed_wrongly_is_never_given() {
    let mut s = isolated_site(
        &["Test Operator 01"],
        Box::new(WrongKeyGrants(soft_key(), soft_key())),
    );
    let (d, ev) = attempt(
        &mut s.e,
        "Test Operator 01",
        &Attempt::good(&s.pki.operator, &s.pki.supervisor),
        s.t0,
    );
    assert_eq!(d, Decision::Deny);
    assert_audit(&ev, "DENY", refused("GRANT_SIGNATURE_INVALID"));
    assert_eq!(
        s.e.control("Test Operator 01", "TRACK_OVERRIDE", s.t0).0,
        Decision::Deny
    );
}
