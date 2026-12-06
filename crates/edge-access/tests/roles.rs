//! A-11 (#379): at the edge, what each role may do, and only at its own site (FR-3.1, Q4).
//!
//! The edge serves `EDGE-US-SW-04`. Every control action is decided by the session rules
//! (A-3, A-5a, A-9b) **and** `nexus_security::authz`; every refusal is a `security.audit.v1`
//! event naming the action, the role and the reason.
//!
//! The end-to-end tests take their tokens from the real core sign-in service (A-1a) and real
//! test-CA cards, so the site travels card → core token → edge exactly as in the field.

#[path = "../../signin/tests/common/mod.rs"]
mod common;

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexus_edge_access::*;
use nexus_security::access::Decision;
use nexus_signin::TrustStore;
use nexus_test_pki::{TestCert, TestPki, OTHER_TEST_SITE, TEST_SITE};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use serde_json::{json, Value};

const EDGE: &str = "edge-a";

fn now() -> SystemTime {
    SystemTime::now()
}

fn secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn core_key() -> SigningKey {
    common::SoftSigner::new().0
}

fn check() -> CoreTokenCheck {
    CoreTokenCheck::new(&core_key().verifying_key().to_sec1_bytes()).unwrap()
}

/// A core-format token for `sub` as `role`, at `site` (`None`: no site claim).
fn token(sub: &str, role: &str, site: Option<&str>, iat: u64) -> String {
    let mut m: BTreeMap<&str, Value> = [
        ("aud", json!("nexus-core")),
        ("device", json!("edge-01")),
        ("exp", json!(iat + 900)),
        ("iat", json!(iat)),
        ("jti", json!(format!("{sub}-{iat}"))),
        ("role", json!(role)),
        ("sub", json!(sub)),
    ]
    .into_iter()
    .collect();
    if let Some(s) = site {
        m.insert("site", json!(s));
    }
    let raw = serde_json::to_vec(&m).unwrap();
    let sig: Signature = core_key().sign(&raw);
    format!("nad1.{}.{}", hex(&raw), hex(&sig.to_bytes()))
}

fn edge() -> EdgeSessions {
    EdgeSessions::new(EDGE, check()).with_site(TEST_SITE)
}

fn open(e: &mut EdgeSessions, id: &str, tok: &str, origin: Origin) {
    let (d, ev) = e.open(id, tok, "edge-01", origin, "10.0.0.5", now());
    assert_eq!(d, Decision::Allow, "{ev}");
}

fn assert_refused(ev: &Value, action: &str, role: &str, indicator: &str) {
    let schema = nexus_schemas::schema("security.audit.v1").unwrap();
    for f in schema["required"].as_array().unwrap() {
        assert!(ev.get(f.as_str().unwrap()).is_some(), "missing {f} in {ev}");
    }
    assert_eq!(ev["action"], action, "{ev}");
    assert_eq!(ev["decision"], "DENY", "{ev}");
    assert_eq!(ev["actor"]["role"], role, "{ev}");
    assert_eq!(ev["threat_indicators"], json!([indicator]), "{ev}");
    assert_eq!(ev["automated_response_taken"], "ACTION_REFUSED", "{ev}");
    assert_eq!(ev["resource"], format!("edge/{EDGE}/control"), "{ev}");
}

const TRACK: [&str; 4] = [
    "TRACK_OVERRIDE",
    "TRACK_RECLASSIFY",
    "ENGAGEMENT_HOLD",
    "ALERT_ACK",
];

#[test]
fn operators_and_supervisors_control_their_own_sites_tracks_and_push_no_configuration() {
    let mut e = edge();
    let t = secs(now());
    for (who, role) in [("op.alvarez", "operator"), ("sup.okafor", "supervisor")] {
        open(
            &mut e,
            who,
            &token(who, role, Some(TEST_SITE), t),
            Origin::Console,
        );
        for a in TRACK {
            let (d, ev) = e.control(who, a, now());
            assert_eq!(d, Decision::Allow, "{ev}");
        }
        let (d, ev) = e.control(who, "CONFIG_PUSH", now());
        assert_eq!(d, Decision::Deny);
        assert_refused(&ev, "CONFIG_PUSH", role, "ROLE_NOT_PERMITTED");
    }
}

/// HZ-3 (#381): the engineer's role holds the push, but a push needs both cards
/// (`EdgeSessions::config_push`): one without them is refused, flagged and raises a P1.
fn assert_push_not_cosigned(ev: &Value, role: &str) {
    assert_eq!(ev["action"], "CONFIG_PUSH", "{ev}");
    assert_eq!(ev["decision"], "DENY", "{ev}");
    assert_eq!(ev["actor"]["role"], role, "{ev}");
    assert_eq!(
        ev["threat_indicators"],
        json!([
            "CONFIG_PUSH_NOT_COSIGNED",
            "TWO_PERSON_CHECK_FAILED",
            "P1_SECURITY_OPERATIONS"
        ]),
        "{ev}"
    );
}

#[test]
fn engineers_push_configuration_but_never_override_tracks() {
    let mut e = edge();
    open(
        &mut e,
        "eng.ito",
        &token("eng.ito", "engineer", Some(TEST_SITE), secs(now())),
        Origin::Console,
    );
    // The role allows it (not ROLE_NOT_PERMITTED); without the co-sign it is refused (HZ-3).
    let (d, ev) = e.control("eng.ito", "CONFIG_PUSH", now());
    assert_eq!(d, Decision::Deny, "{ev}");
    assert_push_not_cosigned(&ev, "engineer");
    for a in TRACK {
        let (d, ev) = e.control("eng.ito", a, now());
        assert_eq!(d, Decision::Deny);
        assert_refused(&ev, a, "engineer", "ROLE_NOT_PERMITTED");
    }
}

#[test]
fn another_sites_card_can_view_here_but_controls_nothing() {
    let mut e = edge();
    let t = secs(now());
    for (who, role) in [
        ("op.remote", "operator"),
        ("sup.remote", "supervisor"),
        ("eng.remote", "engineer"),
    ] {
        open(
            &mut e,
            who,
            &token(who, role, Some(OTHER_TEST_SITE), t),
            Origin::Console,
        );
        assert!(e.can_view(who));
        for a in TRACK.iter().chain(&["CONFIG_PUSH"]) {
            let (d, ev) = e.control(who, a, now());
            assert_eq!(d, Decision::Deny);
            // The role check comes first: an engineer's track action is not even a site question.
            let why = match (role, *a) {
                ("engineer", a) if a != "CONFIG_PUSH" => "ROLE_NOT_PERMITTED",
                (_, "CONFIG_PUSH") if role != "engineer" => "ROLE_NOT_PERMITTED",
                _ => "SITE_MISMATCH",
            };
            assert_refused(&ev, a, role, why);
        }
    }
}

#[test]
fn no_site_on_the_card_or_on_the_edge_means_nothing() {
    let t = secs(now());
    let mut e = edge();
    open(
        &mut e,
        "op.nosite",
        &token("op.nosite", "operator", None, t),
        Origin::Console,
    );
    let (d, ev) = e.control("op.nosite", "TRACK_OVERRIDE", now());
    assert_eq!(d, Decision::Deny);
    assert_refused(&ev, "TRACK_OVERRIDE", "operator", "SITE_MISSING");

    // An edge whose site was never set refuses every action, for everyone.
    let mut bare = EdgeSessions::new(EDGE, check());
    open(
        &mut bare,
        "op.alvarez",
        &token("op.alvarez", "operator", Some(TEST_SITE), t),
        Origin::Console,
    );
    open(
        &mut bare,
        "eng.ito",
        &token("eng.ito", "engineer", Some(TEST_SITE), t),
        Origin::Console,
    );
    for (who, role, a) in [
        ("op.alvarez", "operator", "TRACK_OVERRIDE"),
        ("eng.ito", "engineer", "CONFIG_PUSH"),
    ] {
        let (d, ev) = bare.control(who, a, now());
        assert_eq!(d, Decision::Deny);
        assert_refused(&ev, a, role, "TARGET_SITE_UNSET");
    }
}

#[test]
fn a_site_claim_that_is_not_text_is_a_malformed_token() {
    let iat = secs(now());
    let m: BTreeMap<&str, Value> = [
        ("aud", json!("nexus-core")),
        ("device", json!("edge-01")),
        ("exp", json!(iat + 900)),
        ("iat", json!(iat)),
        ("jti", json!("x")),
        ("role", json!("operator")),
        ("site", json!([TEST_SITE, OTHER_TEST_SITE])),
        ("sub", json!("op.alvarez")),
    ]
    .into_iter()
    .collect();
    let raw = serde_json::to_vec(&m).unwrap();
    let sig: Signature = core_key().sign(&raw);
    let tok = format!("nad1.{}.{}", hex(&raw), hex(&sig.to_bytes()));
    assert_eq!(
        check().verify(&tok, "edge-01", now()),
        Err(TokenRefusal::Malformed)
    );
}

#[test]
fn services_hold_only_the_action_they_are_built_for() {
    let mut e = edge();
    let t = secs(now());
    for (svc, built) in [
        ("svc-edge-ha", "VIP_TAKEOVER"),
        ("svc-rehome", "SENSOR_REHOME"),
        ("svc-replay", "TELEMETRY_REPLAY"),
        ("svc-health", "HEALTH_REPORT"),
    ] {
        open(
            &mut e,
            svc,
            &token(svc, "service", Some(TEST_SITE), t),
            Origin::Api,
        );
        let (d, ev) = e.control(svc, built, now());
        assert_eq!(d, Decision::Allow, "{ev}");
        for a in TRACK
            .iter()
            .chain(&["CONFIG_PUSH", "VIP_TAKEOVER", "SENSOR_REHOME"])
            .filter(|a| **a != built)
        {
            let (d, ev) = e.control(svc, a, now());
            assert_eq!(d, Decision::Deny);
            assert_refused(&ev, a, "service", "SERVICE_NOT_BUILT_FOR_ACTION");
        }
    }
    // A service certificate with a name this system was not built with holds nothing.
    open(
        &mut e,
        "svc-new",
        &token("svc-new", "service", Some(TEST_SITE), t),
        Origin::Api,
    );
    let (_, ev) = e.control("svc-new", "VIP_TAKEOVER", now());
    assert_refused(
        &ev,
        "VIP_TAKEOVER",
        "service",
        "SERVICE_NOT_BUILT_FOR_ACTION",
    );
}

#[test]
fn unknown_roles_and_actions_are_refused_and_audited() {
    let mut e = edge();
    let t = secs(now());
    open(
        &mut e,
        "x.admin",
        &token("x.admin", "admin", Some(TEST_SITE), t),
        Origin::Console,
    );
    let (_, ev) = e.control("x.admin", "TRACK_OVERRIDE", now());
    assert_refused(&ev, "TRACK_OVERRIDE", "admin", "ROLE_UNKNOWN");
    open(
        &mut e,
        "op.alvarez",
        &token("op.alvarez", "operator", Some(TEST_SITE), t),
        Origin::Console,
    );
    for a in ["DISABLE_AUDIT", "track_override", ""] {
        let (d, ev) = e.control("op.alvarez", a, now());
        assert_eq!(d, Decision::Deny);
        assert_refused(&ev, a, "operator", "ACTION_UNKNOWN");
    }
}

#[test]
fn the_session_rules_still_come_first() {
    // A-3: a read-only session is refused as read-only, whatever its role allows.
    let mut e = edge();
    open(
        &mut e,
        "op.alvarez",
        &token("op.alvarez", "operator", Some(TEST_SITE), secs(now())),
        Origin::Console,
    );
    e.islanded(now());
    let (_, ev) = e.control("op.alvarez", "TRACK_OVERRIDE", now());
    assert_eq!(ev["threat_indicators"], json!(["SESSION_READ_ONLY"]));
}

// ---- End to end: real cards, real core sign-in, the edge ----

fn sign_in_token(pki: &TestPki, card: &TestCert) -> String {
    let tpm = common::SoftTpm::new();
    let mut svc = common::service(pki, &tpm);
    common::sign_in(&mut svc, card, &tpm, now())
        .result
        .expect("signed in")
        .token
}

#[test]
fn real_cards_carry_their_site_from_the_card_to_the_edge() {
    let pki = TestPki::generate().unwrap();
    let away = pki
        .issue_card_at(
            "away",
            "operator",
            "Test Operator 07",
            Some(OTHER_TEST_SITE),
        )
        .unwrap();
    let nosite = pki
        .issue_card_at("nosite", "operator", "Test Operator 08", None)
        .unwrap();
    let mut e = edge();
    for (card, action, want) in [
        (&pki.operator, "TRACK_OVERRIDE", None),
        (&pki.supervisor, "TRACK_OVERRIDE", None),
        (&pki.engineer, "CONFIG_PUSH", None),
        (&pki.engineer, "TRACK_OVERRIDE", Some("ROLE_NOT_PERMITTED")),
        (&pki.operator, "CONFIG_PUSH", Some("ROLE_NOT_PERMITTED")),
        (&away, "TRACK_OVERRIDE", Some("SITE_MISMATCH")),
        (&nosite, "TRACK_OVERRIDE", Some("SITE_MISSING")),
    ] {
        let tok = sign_in_token(&pki, card);
        open(&mut e, card.name, &tok, Origin::Console);
        let (d, ev) = e.control(card.name, action, now());
        match want {
            // HZ-3: the engineer's role and site pass; the push still needs both cards.
            None if action == "CONFIG_PUSH" => assert_push_not_cosigned(&ev, card.role),
            None => assert_eq!(d, Decision::Allow, "{} {action}: {ev}", card.name),
            Some(ind) => assert_refused(&ev, action, card.role, ind),
        }
    }
}

// ---- While isolated: the two-person co-sign still applies, and so does the role rule ----

fn card_sign(card: &TestCert, msg: &[u8]) -> Vec<u8> {
    let k = SigningKey::from_pkcs8_pem(&card.key_pem).unwrap();
    let s: Signature = k.sign(msg);
    s.to_der().as_bytes().to_vec()
}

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

#[test]
fn isolated_an_engineer_with_a_supervisor_co_sign_may_push_configuration_but_not_touch_tracks() {
    let pki = TestPki::generate().unwrap();
    let trust = TrustStore::new(&pki.ca.cert_der, &pki.crl_der).unwrap();
    let grants = SoftGrants(SigningKey::from_bytes(&[7u8; 32].into()).unwrap());
    let mut e = edge().with_cosign(CoSign::new(trust, Box::new(grants)).unwrap());
    let t0 = now() - Duration::from_secs(120);
    let eng = "Test Engineer 01";
    let (d, ev) = e.open(
        eng,
        &token(eng, "engineer", Some(TEST_SITE), secs(t0) - 60),
        "edge-01",
        Origin::Console,
        "10.0.0.5",
        t0,
    );
    assert_eq!(d, Decision::Allow, "{ev}");
    e.islanded(t0);
    // Before the co-sign: refused by the two-person rule, not by role.
    let (_, ev) = e.control(eng, "CONFIG_PUSH", t0);
    assert_eq!(ev["threat_indicators"], json!(["SESSION_READ_ONLY"]));
    let ch = e.cosign_challenge(t0).unwrap();
    let (op, sup) = (&pki.engineer, &pki.supervisor);
    let msg = request_bytes(EDGE, &ch, &op.cert_der, &sup.cert_der, 15);
    let (os, ss) = (card_sign(op, &msg), card_sign(sup, &msg));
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
    let (d, ev) = e.grant_control(eng, &req, t0);
    assert_eq!(d, Decision::Allow, "{ev}");
    // HZ-3: the control grant is not a co-sign of a configuration: a push names its
    // configuration and both cards sign that.
    let (d, ev) = e.control(eng, "CONFIG_PUSH", t0);
    assert_eq!(d, Decision::Deny, "{ev}");
    assert_push_not_cosigned(&ev, "engineer");
    let digest = "ab".repeat(32);
    let ch = e.cosign_challenge(t0).unwrap();
    let msg = config_request_bytes(EDGE, &ch, &op.cert_der, &sup.cert_der, &digest);
    let (os, ss) = (card_sign(op, &msg), card_sign(sup, &msg));
    let push = ConfigCoSign {
        challenge: ch,
        config_digest: &digest,
        requester_cert: &op.cert_der,
        requester_sig: Some(&os),
        cosigner_cert: Some(&sup.cert_der),
        cosigner_sig: Some(&ss),
    };
    let (d, ev) = e.config_push(eng, &push, t0);
    assert_eq!(d, Decision::Allow, "{ev}");
    let (d, ev) = e.control(eng, "TRACK_OVERRIDE", t0);
    assert_eq!(d, Decision::Deny);
    assert_refused(&ev, "TRACK_OVERRIDE", "engineer", "ROLE_NOT_PERMITTED");
}
