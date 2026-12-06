//! C-5 (#376): what the console shows for a session. CONTROL only when a control action would be
//! allowed at that moment (the same rule as `control`); otherwise VIEW ONLY with the reason.
//! Synthetic tokens from a throwaway key; no credential is held anywhere.

mod support;

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexus_edge_access::*;
use nexus_security::access::Decision;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{json, Value};

fn core_key() -> SigningKey {
    SigningKey::from_bytes(&[5u8; 32].into()).unwrap()
}

fn secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn token(sub: &str, iat: u64, jti: &str) -> String {
    let claims: BTreeMap<&str, Value> = [
        ("aud", json!("nexus-core")),
        ("device", json!("edge-01")),
        ("exp", json!(iat + 900)),
        ("iat", json!(iat)),
        ("jti", json!(jti)),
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

fn edge() -> EdgeSessions {
    let check = CoreTokenCheck::new(&core_key().verifying_key().to_sec1_bytes()).unwrap();
    EdgeSessions::new("edge-a", check).with_site("EDGE-US-SW-04")
}

fn sign_in(e: &mut EdgeSessions, who: &str, iat: u64, jti: &str, at: SystemTime) -> Decision {
    e.open(
        who,
        &token(who, iat, jti),
        "edge-01",
        Origin::Console,
        "console",
        at,
    )
    .0
}

/// The console's word and the control decision never disagree.
fn agrees(e: &mut EdgeSessions, who: &str, at: SystemTime) -> ConsoleView {
    let v = e.console_view(who, at);
    let d = e.control(who, "TRACK_OVERRIDE", at).0;
    assert_eq!(
        v.control,
        d == Decision::Allow,
        "console says {v:?}, control said {d:?}"
    );
    v
}

#[test]
fn not_signed_in_is_view_only_with_sign_in_offered() {
    let mut e = edge();
    let v = agrees(&mut e, "Test Operator 01", SystemTime::now());
    assert_eq!(
        v,
        ConsoleView {
            control: false,
            reason: "NOT_SIGNED_IN",
            can_sign_in: true,
            expires_at: None
        }
    );
}

#[test]
fn signed_in_is_control_until_the_token_ends() {
    let mut e = edge();
    let now = SystemTime::now();
    let iat = secs(now);
    assert_eq!(
        sign_in(&mut e, "Test Operator 01", iat, "aa01", now),
        Decision::Allow
    );
    let v = agrees(&mut e, "Test Operator 01", now);
    assert!(v.control);
    assert_eq!(v.reason, "SIGNED_IN");
    assert_eq!(v.expires_at, Some(iat + 900));
    // Another card on the same console has nothing: the state is the card's, not the screen's.
    assert_eq!(
        e.console_view("Test Supervisor 01", now).reason,
        "NOT_SIGNED_IN"
    );
    // 15 minutes later the token has ended: VIEW ONLY, sign in again.
    let later = now + Duration::from_secs(901);
    let v = agrees(&mut e, "Test Operator 01", later);
    assert_eq!((v.control, v.reason), (false, "TOKEN_EXPIRED"));
    assert_eq!(v.expires_at, None);
}

#[test]
fn islanding_then_rejoining_needs_a_new_sign_in_from_the_console() {
    let mut e = edge();
    let t0 = SystemTime::now() - Duration::from_secs(120);
    assert_eq!(
        sign_in(&mut e, "Test Operator 01", secs(t0), "bb01", t0),
        Decision::Allow
    );
    let t_cut = t0 + Duration::from_secs(60);
    e.islanded(t_cut);
    let v = agrees(&mut e, "Test Operator 01", t_cut + Duration::from_secs(1));
    assert_eq!((v.control, v.reason), (false, "EDGE_ISOLATED"));
    assert!(!v.can_sign_in, "no sign-in while cut off: no cached logins");
    // A sign-in attempted while isolated is refused (TC-4.1-05).
    let t_try = t_cut + Duration::from_secs(2);
    assert_eq!(
        sign_in(&mut e, "Test Operator 01", secs(t_try), "bb02", t_try),
        Decision::Deny
    );
    e.rejoined(t_cut + Duration::from_secs(10));
    let v = agrees(&mut e, "Test Operator 01", t_cut + Duration::from_secs(11));
    assert_eq!((v.control, v.reason), (false, "SIGN_IN_AGAIN"));
    assert!(v.can_sign_in);
    // A sign-in from before the cut restores nothing (A-8).
    let old = SystemTime::now();
    assert_eq!(
        sign_in(&mut e, "Test Operator 01", secs(t0) + 1, "bb03", old),
        Decision::Deny
    );
    assert!(!agrees(&mut e, "Test Operator 01", old).control);
    // A new sign-in at the core: CONTROL again.
    let now = SystemTime::now();
    assert_eq!(
        sign_in(&mut e, "Test Operator 01", secs(now), "bb04", now),
        Decision::Allow
    );
    let v = agrees(&mut e, "Test Operator 01", now);
    assert_eq!((v.control, v.reason), (true, "SIGNED_IN"));
}

#[test]
fn a_security_log_that_cannot_be_written_shows_view_only() {
    let mut e = edge();
    let now = SystemTime::now();
    sign_in(&mut e, "Test Operator 01", secs(now), "cc01", now);
    e.set_audit_available(false);
    let v = agrees(&mut e, "Test Operator 01", now);
    assert_eq!((v.control, v.reason), (false, "AUDIT_LOG_UNAVAILABLE"));
    e.set_audit_available(true);
    assert!(agrees(&mut e, "Test Operator 01", now).control);
}

#[test]
fn an_isolated_co_sign_grant_shows_control_until_the_grant_ends() {
    let mut s = support::isolated_site();
    let op = support::OP;
    let v = agrees(&mut s.e, op, s.t0 + Duration::from_secs(1));
    assert_eq!((v.control, v.reason), (false, "EDGE_ISOLATED"));
    assert_eq!(
        support::cosign(&mut s, Duration::ZERO, true).0,
        Decision::Allow
    );
    let v = agrees(&mut s.e, op, s.t0 + Duration::from_secs(60));
    assert_eq!((v.control, v.reason), (true, "COSIGN_GRANT"));
    assert_eq!(
        v.expires_at,
        Some(secs(s.t0) + 15 * 60),
        "the grant's end, not the token's"
    );
    assert!(!v.can_sign_in, "still cut off from the core");
    let v = agrees(&mut s.e, op, s.t0 + Duration::from_secs(15 * 60));
    assert_eq!((v.control, v.reason), (false, "GRANT_EXPIRED"));
}
