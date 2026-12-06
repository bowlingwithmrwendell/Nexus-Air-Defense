//! Shared test helpers for isolated co-sign stories (A-5b onward): test-CA cards, a software
//! grant key, core-format tokens, and one isolated edge with an operator session.
#![allow(dead_code)]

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

pub const EDGE: &str = "edge-a";
pub const OP: &str = "Test Operator 01";
pub const SUP: &str = "Test Supervisor 01";

pub struct SoftGrants(pub SigningKey);
impl GrantSigner for SoftGrants {
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let s: Signature = self.0.sign(m);
        Ok(s.to_bytes().to_vec())
    }
    fn public_key(&self) -> Result<Vec<u8>, String> {
        Ok(self.0.verifying_key().to_sec1_bytes().to_vec())
    }
}

pub fn random_key() -> SigningKey {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).unwrap();
    SigningKey::from_slice(&b).unwrap()
}

pub fn core_token_key() -> SigningKey {
    SigningKey::from_bytes(&[3u8; 32].into()).unwrap()
}

pub fn secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

pub fn token(sub: &str, iat: u64) -> String {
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
    let sig: Signature = core_token_key().sign(&raw);
    format!("nad1.{}.{}", hex(&raw), hex(&sig.to_bytes()))
}

pub fn card_sign(card: &TestCert, msg: &[u8]) -> Vec<u8> {
    let k = SigningKey::from_pkcs8_pem(&card.key_pem).unwrap();
    let s: Signature = k.sign(msg);
    s.to_der().as_bytes().to_vec()
}

pub struct Site {
    pub pki: TestPki,
    pub e: EdgeSessions,
    /// When the edge was cut off.
    pub t0: SystemTime,
}

/// OP signed in before the cut; the edge is now isolated. Test cards are valid from 5 minutes
/// ago, so the story starts 2 minutes ago.
pub fn isolated_site() -> Site {
    isolated_site_with(&[])
}

/// As [`isolated_site`], with sessions for `others` too, all signed in on site before the cut.
pub fn isolated_site_with(others: &[&str]) -> Site {
    let pki = TestPki::generate().unwrap();
    let trust = TrustStore::new(&pki.ca.cert_der, &pki.crl_der).unwrap();
    let check = CoreTokenCheck::new(&core_token_key().verifying_key().to_sec1_bytes()).unwrap();
    let mut e = EdgeSessions::new(EDGE, check)
        .with_site("EDGE-US-SW-04")
        .with_cosign(CoSign::new(trust, Box::new(SoftGrants(random_key()))).unwrap());
    let t0 = SystemTime::now() - Duration::from_secs(120);
    let (d, ev) = e.open(
        OP,
        &token(OP, secs(t0) - 60),
        "edge-01",
        Origin::Console,
        "10.0.0.5",
        t0,
    );
    assert_eq!(d, Decision::Allow, "{ev}");
    for who in others {
        let (d, ev) = e.open(
            who,
            &token(who, secs(t0) - 60),
            "edge-01",
            Origin::Console,
            "10.0.0.6",
            t0,
        );
        assert_eq!(d, Decision::Allow, "{ev}");
    }
    e.islanded(t0);
    Site { pki, e, t0 }
}

/// A full two-person co-sign by OP and the supervisor, `after` the cut.
/// `with_supervisor = false` is the operator alone.
pub fn cosign(s: &mut Site, after: Duration, with_supervisor: bool) -> (Decision, Value) {
    let at = s.t0 + after;
    let ch = s.e.cosign_challenge(at).unwrap();
    let (op, sup) = (&s.pki.operator, &s.pki.supervisor);
    let msg = request_bytes(EDGE, &ch, &op.cert_der, &sup.cert_der, 15);
    let (os, ss) = (card_sign(op, &msg), card_sign(sup, &msg));
    let req = CoSignRequest {
        challenge: ch,
        minutes: 15,
        operator_cert: &op.cert_der,
        operator_sig: Some(&os),
        operator_on_site: true,
        supervisor_cert: with_supervisor.then_some(sup.cert_der.as_slice()),
        supervisor_sig: with_supervisor.then_some(ss.as_slice()),
        supervisor_on_site: true,
    };
    s.e.grant_control(OP, &req, at)
}

/// Every key in `ev` belongs to `security.audit.v1`, and every required key is there.
pub fn assert_schema(ev: &Value) {
    let schema = nexus_schemas::schema("security.audit.v1").unwrap();
    for f in schema["required"].as_array().unwrap() {
        assert!(ev.get(f.as_str().unwrap()).is_some(), "missing {f} in {ev}");
    }
    for k in ev.as_object().unwrap().keys() {
        assert!(schema["properties"].get(k).is_some(), "{k} not in schema");
    }
}
