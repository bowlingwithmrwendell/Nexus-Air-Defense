//! HZ-3 (#381; FR-3.3, TC-G-16): an insider with valid credentials, at the edge.
//!
//! Q5: 5 track overrides in 10 minutes by one person, or any configuration push without a
//! co-sign, raises a P1 (Security Operations and ATC Shift Supervisors) and is audited. Real
//! test-CA cards for the co-sign; synthetic people only (G-2 R-3).

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[path = "../../signin/tests/common/mod.rs"]
mod common;

use nexus_edge_access::*;
use nexus_security::access::Decision;
use nexus_signin::TrustStore;
use nexus_test_pki::{TestCert, TestPki, TEST_SITE};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use serde_json::{json, Value};

const EDGE: &str = "edge-a";
/// The test cards' common names (what a session made from the card is called).
const ENG: &str = "Test Engineer 01";
const OPR: &str = "Test Operator 01";
const SUP: &str = "Test Supervisor 01";
const MIN: Duration = Duration::from_secs(60);

fn secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn core_key() -> SigningKey {
    common::SoftSigner::new().0
}

fn token(sub: &str, role: &str, iat: u64) -> String {
    let m: BTreeMap<&str, Value> = [
        ("aud", json!("nexus-core")),
        ("device", json!("edge-01")),
        ("exp", json!(iat + 900)),
        ("iat", json!(iat)),
        ("jti", json!(format!("{sub}-{iat}"))),
        ("role", json!(role)),
        ("site", json!(TEST_SITE)),
        ("sub", json!(sub)),
    ]
    .into_iter()
    .collect();
    let raw = serde_json::to_vec(&m).unwrap();
    let sig: Signature = core_key().sign(&raw);
    format!("nad1.{}.{}", hex(&raw), hex(&sig.to_bytes()))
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

fn card_sign(card: &TestCert, msg: &[u8]) -> Vec<u8> {
    let k = SigningKey::from_pkcs8_pem(&card.key_pem).unwrap();
    let s: Signature = k.sign(msg);
    s.to_der().as_bytes().to_vec()
}

fn edge(pki: &TestPki, thresholds: Thresholds) -> EdgeSessions {
    let check = CoreTokenCheck::new(&core_key().verifying_key().to_sec1_bytes()).unwrap();
    let trust = TrustStore::new(&pki.ca.cert_der, &pki.crl_der).unwrap();
    let grants = SoftGrants(SigningKey::from_bytes(&[9u8; 32].into()).unwrap());
    EdgeSessions::new(EDGE, check)
        .with_site(TEST_SITE)
        .with_cosign(CoSign::new(trust, Box::new(grants)).unwrap())
        .with_insider(thresholds)
}

fn open(e: &mut EdgeSessions, who: &str, role: &str, at: SystemTime) {
    let (d, ev) = e.open(
        who,
        &token(who, role, secs(at) - 10),
        "edge-01",
        Origin::Console,
        "10.0.0.5",
        at,
    );
    assert_eq!(d, Decision::Allow, "{ev}");
}

fn schema_ok(ev: &Value) {
    let schema = nexus_schemas::schema("security.audit.v1").unwrap();
    for f in schema["required"].as_array().unwrap() {
        assert!(ev.get(f.as_str().unwrap()).is_some(), "missing {f} in {ev}");
    }
}

#[test]
fn five_overrides_in_ten_minutes_are_flagged_and_raise_one_p1() {
    let pki = TestPki::generate().unwrap();
    let mut e = edge(&pki, Thresholds::default());
    let t0 = SystemTime::now() - 30 * MIN;
    open(&mut e, "op.insider", "operator", t0);
    open(&mut e, "op.other", "operator", t0);
    // Four, two minutes apart: allowed, nothing flagged.
    for k in 0..4u32 {
        let (d, ev) = e.control("op.insider", "TRACK_OVERRIDE", t0 + 2 * k * MIN);
        assert_eq!(d, Decision::Allow);
        assert_eq!(ev["threat_indicators"], json!([]), "{ev}");
    }
    // Acknowledging alerts and another person's overrides do not add to the count.
    for _ in 0..10 {
        e.control("op.insider", "ALERT_ACK", t0 + 8 * MIN);
        e.control("op.other", "TRACK_OVERRIDE", t0 + 8 * MIN);
    }
    // Only the other person's own burst raised a P1 (theirs, not op.insider's).
    let theirs = e.take_alerts();
    assert_eq!(theirs.len(), 1, "{theirs:?}");
    assert_eq!(theirs[0]["principal"], "op.other");
    // The fifth within 10 minutes (a reclassification counts too): still allowed, flagged, P1.
    let (d, ev) = e.control("op.insider", "TRACK_RECLASSIFY", t0 + 9 * MIN);
    schema_ok(&ev);
    assert_eq!(d, Decision::Allow, "flagged, not blocked: {ev}");
    assert_eq!(
        ev["threat_indicators"],
        json!(["BULK_TRACK_OVERRIDE", "P1_SECURITY_OPERATIONS"])
    );
    assert!(ev["automated_response_taken"]
        .as_str()
        .unwrap()
        .starts_with("P1_RAISED "));
    let alerts = e.take_alerts();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    let a = &alerts[0];
    assert_eq!(a["priority"], "P1");
    assert_eq!(
        a["to"],
        json!(["SECURITY_OPERATIONS", "ATC_SHIFT_SUPERVISOR"])
    );
    assert_eq!(
        (
            &a["principal"],
            &a["role"],
            &a["reason"],
            &a["count"],
            &a["window_s"]
        ),
        (
            &json!("op.insider"),
            &json!("operator"),
            &json!("BULK_TRACK_OVERRIDE"),
            &json!(5),
            &json!(600)
        )
    );
    // The sixth: flagged, no second P1 for the same burst.
    let (_, ev) = e.control("op.insider", "ENGAGEMENT_HOLD", t0 + 9 * MIN);
    assert_eq!(ev["threat_indicators"], json!(["BULK_TRACK_OVERRIDE"]));
    assert!(e.take_alerts().is_empty());
}

#[test]
fn a_refused_override_is_not_counted() {
    let pki = TestPki::generate().unwrap();
    let mut e = edge(&pki, Thresholds::default());
    let t0 = SystemTime::now() - 30 * MIN;
    open(&mut e, "eng.ito", "engineer", t0);
    for k in 0..10 {
        let (d, _) = e.control("eng.ito", "TRACK_OVERRIDE", t0 + k * Duration::from_secs(1));
        assert_eq!(
            d,
            Decision::Deny,
            "an engineer never overrides tracks (A-11)"
        );
    }
    assert!(
        e.take_alerts().is_empty(),
        "refused attempts are audited, not counted"
    );
}

/// The push, as both cards deliver it.
fn push(
    e: &mut EdgeSessions,
    who: &str,
    requester: &TestCert,
    cosigner: Option<&TestCert>,
    digest: &str,
    signed_digest: &str,
    at: SystemTime,
) -> (Decision, Value) {
    let ch = e.cosign_challenge(at).unwrap();
    let co_cert = cosigner.map(|c| c.cert_der.clone()).unwrap_or_default();
    let msg = config_request_bytes(EDGE, &ch, &requester.cert_der, &co_cert, signed_digest);
    let rs = card_sign(requester, &msg);
    let cs = cosigner.map(|c| card_sign(c, &msg));
    let req = ConfigCoSign {
        challenge: ch,
        config_digest: digest,
        requester_cert: &requester.cert_der,
        requester_sig: Some(&rs),
        cosigner_cert: cosigner.map(|c| c.cert_der.as_slice()),
        cosigner_sig: cs.as_deref(),
    };
    e.config_push(who, &req, at)
}

#[test]
fn a_configuration_push_needs_both_cards_or_it_is_refused_flagged_and_a_p1() {
    let pki = TestPki::generate().unwrap();
    let mut e = edge(&pki, Thresholds::default());
    let t0 = SystemTime::now() - MIN;
    let eng = &pki.engineer;
    open(&mut e, ENG, "engineer", t0);
    let digest = "5e".repeat(32);

    // Both cards, the co-signer a supervisor: allowed, audited with both people.
    let (d, ev) = push(
        &mut e,
        ENG,
        eng,
        Some(&pki.supervisor),
        &digest,
        &digest,
        t0,
    );
    schema_ok(&ev);
    assert_eq!(d, Decision::Allow, "{ev}");
    assert_eq!(ev["action"], "CONFIG_PUSH");
    assert_eq!(ev["resource"], format!("edge/{EDGE}/config/{digest}"));
    let r = ev["automated_response_taken"].as_str().unwrap();
    assert!(
        r.starts_with(&format!("CONFIG_PUSHED {digest}; co-signed by {}", SUP)),
        "{r}"
    );
    assert!(e.take_alerts().is_empty());

    // Every way of pushing without a valid co-sign: refused, flagged, one P1 each.
    let other = "77".repeat(32);
    let cases: Vec<(&str, (Decision, Value))> = vec![
        (
            "no co-signer",
            push(&mut e, ENG, eng, None, &digest, &digest, t0),
        ),
        (
            "co-signer not a supervisor",
            push(&mut e, ENG, eng, Some(&pki.operator), &digest, &digest, t0),
        ),
        (
            "co-signed another configuration",
            push(&mut e, ENG, eng, Some(&pki.supervisor), &digest, &other, t0),
        ),
        (
            "no co-sign at all (one card)",
            e.control(ENG, "CONFIG_PUSH", t0),
        ),
        (
            "co-signer card revoked",
            push(&mut e, ENG, eng, Some(&pki.revoked), &digest, &digest, t0),
        ),
    ];
    for (case, (d, ev)) in &cases {
        schema_ok(ev);
        assert_eq!(*d, Decision::Deny, "{case}: {ev}");
        let inds: Vec<&str> = ev["threat_indicators"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(inds[0], "CONFIG_PUSH_NOT_COSIGNED", "{case}");
        assert!(inds.contains(&"TWO_PERSON_CHECK_FAILED"), "{case}");
        assert_eq!(*inds.last().unwrap(), "P1_SECURITY_OPERATIONS", "{case}");
    }
    let why = |i: usize| cases[i].1 .1["threat_indicators"][2].clone();
    assert_eq!(why(0), "NO_COSIGN");
    assert_eq!(why(1), "COSIGNER_NOT_SUPERVISOR");
    assert_eq!(
        why(2),
        "CARD_PROOF_INVALID",
        "the requester signed another digest"
    );
    let alerts = e.take_alerts();
    assert_eq!(
        alerts.len(),
        cases.len(),
        "one P1 per refused push: {alerts:?}"
    );
    for a in &alerts {
        assert_eq!(a["priority"], "P1");
        assert_eq!(a["reason"], "CONFIG_PUSH_NOT_COSIGNED");
        assert_eq!(a["principal"], ENG);
        assert_eq!(a["role"], "engineer");
    }

    // A replayed challenge is single use.
    let ch = e.cosign_challenge(t0).unwrap();
    let msg = config_request_bytes(EDGE, &ch, &eng.cert_der, &pki.supervisor.cert_der, &digest);
    let (rs, cs) = (card_sign(eng, &msg), card_sign(&pki.supervisor, &msg));
    let req = ConfigCoSign {
        challenge: ch,
        config_digest: &digest,
        requester_cert: &eng.cert_der,
        requester_sig: Some(&rs),
        cosigner_cert: Some(&pki.supervisor.cert_der),
        cosigner_sig: Some(&cs),
    };
    assert_eq!(e.config_push(ENG, &req, t0).0, Decision::Allow);
    let (d, ev) = e.config_push(ENG, &req, t0);
    assert_eq!(d, Decision::Deny);
    assert_eq!(ev["threat_indicators"][2], "CHALLENGE_REPLAYED");
}

#[test]
fn someone_whose_role_holds_no_push_is_refused_as_before_without_a_p1() {
    let pki = TestPki::generate().unwrap();
    let mut e = edge(&pki, Thresholds::default());
    let t0 = SystemTime::now() - MIN;
    open(&mut e, OPR, "operator", t0);
    let digest = "5e".repeat(32);
    let (d, ev) = push(
        &mut e,
        OPR,
        &pki.operator,
        Some(&pki.supervisor),
        &digest,
        &digest,
        t0,
    );
    assert_eq!(d, Decision::Deny);
    assert_eq!(ev["threat_indicators"], json!(["ROLE_NOT_PERMITTED"]));
    assert!(
        e.take_alerts().is_empty(),
        "A-11's refusal; not an insider push"
    );
}

#[test]
fn the_two_person_rule_while_isolated_still_holds() {
    let pki = TestPki::generate().unwrap();
    let mut e = edge(&pki, Thresholds::default());
    let t0 = SystemTime::now() - MIN;
    let op = &pki.operator;
    open(&mut e, OPR, "operator", t0);
    e.islanded(t0);
    // No grant: control refused, whatever the counts.
    let (d, ev) = e.control(OPR, "TRACK_OVERRIDE", t0);
    assert_eq!(d, Decision::Deny);
    assert_eq!(ev["threat_indicators"], json!(["SESSION_READ_ONLY"]));
    // A configuration co-sign is not a control grant: its request has its own type.
    let digest = "5e".repeat(32);
    let ch = e.cosign_challenge(t0).unwrap();
    let msg = config_request_bytes(EDGE, &ch, &op.cert_der, &pki.supervisor.cert_der, &digest);
    let (os, ss) = (card_sign(op, &msg), card_sign(&pki.supervisor, &msg));
    let as_grant = CoSignRequest {
        challenge: ch,
        minutes: 15,
        operator_cert: &op.cert_der,
        operator_sig: Some(&os),
        operator_on_site: true,
        supervisor_cert: Some(&pki.supervisor.cert_der),
        supervisor_sig: Some(&ss),
        supervisor_on_site: true,
    };
    let (d, ev) = e.grant_control(OPR, &as_grant, t0);
    assert_eq!(d, Decision::Deny, "{ev}");
    assert_eq!(e.control(OPR, "TRACK_OVERRIDE", t0).0, Decision::Deny);
    // With the real two-person grant: control, and bulk overrides are still counted.
    let ch = e.cosign_challenge(t0).unwrap();
    let msg = request_bytes(EDGE, &ch, &op.cert_der, &pki.supervisor.cert_der, 15);
    let (os, ss) = (card_sign(op, &msg), card_sign(&pki.supervisor, &msg));
    let req = CoSignRequest {
        operator_sig: Some(&os),
        supervisor_sig: Some(&ss),
        challenge: ch,
        ..as_grant
    };
    assert_eq!(e.grant_control(OPR, &req, t0).0, Decision::Allow);
    for _ in 0..5 {
        assert_eq!(e.control(OPR, "TRACK_OVERRIDE", t0).0, Decision::Allow);
    }
    assert_eq!(
        e.take_alerts().len(),
        1,
        "bulk overrides under a grant raise the P1 too"
    );
}

#[test]
fn tuned_thresholds_from_change_control_apply() {
    let pki = TestPki::generate().unwrap();
    let text = json!({"node_id": EDGE, "insider_track_overrides": 3, "insider_window_s": 120,
                      "set_by": "sec.lead", "issued_utc": "2026-12-04T09:00:00Z"})
    .to_string();
    let t = Thresholds::from_signed_text(&text, EDGE).unwrap();
    let mut e = edge(&pki, t);
    assert_eq!(e.insider_thresholds().track_overrides, 3);
    let t0 = SystemTime::now() - 30 * MIN;
    open(&mut e, "op.insider", "operator", t0);
    // Three, but 2 minutes apart from the first: not within the 120 s window.
    e.control("op.insider", "TRACK_OVERRIDE", t0);
    e.control("op.insider", "TRACK_OVERRIDE", t0 + MIN);
    e.control("op.insider", "TRACK_OVERRIDE", t0 + 2 * MIN);
    assert!(e.take_alerts().is_empty());
    e.control("op.insider", "TRACK_OVERRIDE", t0 + 2 * MIN);
    let a = e.take_alerts();
    assert_eq!(a.len(), 1);
    assert_eq!(
        (a[0]["count"].clone(), a[0]["window_s"].clone()),
        (json!(3), json!(120))
    );
}
