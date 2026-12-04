//! A-8 (#35), tasks #140 and #141: after rejoining, sessions stay read-only until the
//! operator signs in again at the core. Control is never restored automatically.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexus_edge_access::*;
use nexus_security::access::Decision;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{json, Value};

fn core_key() -> SigningKey {
    SigningKey::from_bytes(&[3u8; 32].into()).unwrap()
}

fn secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// A core-format token for `sub`, issued at `iat`, with token id `jti`.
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

struct Edge {
    e: EdgeSessions,
    t_cut: SystemTime,
    first: String,
}

/// op.alvarez signs in, the edge islands 60 s later, then rejoins.
fn rejoined() -> Edge {
    let t0 = SystemTime::now() - Duration::from_secs(120);
    let check = CoreTokenCheck::new(&core_key().verifying_key().to_sec1_bytes()).unwrap();
    let mut e = EdgeSessions::new("edge-a", check).with_site("EDGE-US-SW-04");
    let first = token("op.alvarez", secs(t0), "aaaa");
    let (d, _) = e.open(
        "op.alvarez",
        &first,
        "edge-01",
        Origin::Console,
        "10.0.0.5",
        t0,
    );
    assert_eq!(d, Decision::Allow);
    let t_cut = t0 + Duration::from_secs(60);
    e.islanded(t_cut);
    e.rejoined(SystemTime::now());
    Edge { e, t_cut, first }
}

fn open(e: &mut EdgeSessions, tok: &str, at: SystemTime) -> (Decision, Value) {
    e.open(
        "op.alvarez",
        tok,
        "edge-01",
        Origin::Console,
        "10.0.0.5",
        at,
    )
}

#[test]
fn after_rejoin_the_session_stays_read_only_until_a_new_sign_in() {
    let Edge { mut e, t_cut, .. } = rejoined();
    let later = t_cut + Duration::from_secs(30);
    assert_eq!(e.mode("op.alvarez"), Some(Mode::ReadOnly));
    assert_eq!(
        e.control("op.alvarez", "TRACK_OVERRIDE", later).0,
        Decision::Deny
    );
    // A new sign-in at the core, after the cut.
    let fresh = token("op.alvarez", secs(t_cut) + 20, "bbbb");
    let (d, ev) = open(&mut e, &fresh, later);
    assert_eq!(d, Decision::Allow, "{ev}");
    assert_eq!(ev["action"], "SESSION_REAUTHENTICATED");
    assert_eq!(e.mode("op.alvarez"), Some(Mode::Control));
    assert_eq!(
        e.control("op.alvarez", "TRACK_OVERRIDE", later).0,
        Decision::Allow
    );
}

#[test]
fn re_presenting_the_old_token_restores_nothing() {
    let Edge {
        mut e,
        t_cut,
        first,
    } = rejoined();
    let (d, ev) = open(&mut e, &first, t_cut + Duration::from_secs(30));
    assert_eq!(d, Decision::Deny);
    assert_eq!(ev["threat_indicators"], json!(["SIGN_IN_NOT_NEW"]));
    assert_eq!(e.mode("op.alvarez"), Some(Mode::ReadOnly));
}

#[test]
fn a_token_issued_before_the_cut_restores_nothing() {
    let Edge { mut e, t_cut, .. } = rejoined();
    let older = token("op.alvarez", secs(t_cut) - 10, "cccc");
    let (d, ev) = open(&mut e, &older, t_cut + Duration::from_secs(30));
    assert_eq!(d, Decision::Deny);
    assert_eq!(ev["threat_indicators"], json!(["SIGN_IN_NOT_NEW"]));
    assert_eq!(e.mode("op.alvarez"), Some(Mode::ReadOnly));
}

#[test]
fn another_persons_sign_in_cannot_take_over_the_session() {
    let Edge { mut e, t_cut, .. } = rejoined();
    let someone = token("op.other", secs(t_cut) + 20, "dddd");
    let (d, ev) = open(&mut e, &someone, t_cut + Duration::from_secs(30));
    assert_eq!(d, Decision::Deny);
    assert_eq!(ev["threat_indicators"], json!(["SESSION_ID_IN_USE"]));
    assert_eq!(ev["actor"]["principal_id"], "op.other");
    assert_eq!(e.mode("op.alvarez"), Some(Mode::ReadOnly));
}

#[test]
fn no_new_sign_in_is_accepted_while_still_isolated() {
    let check = CoreTokenCheck::new(&core_key().verifying_key().to_sec1_bytes()).unwrap();
    let mut e = EdgeSessions::new("edge-a", check).with_site("EDGE-US-SW-04");
    let t0 = SystemTime::now() - Duration::from_secs(120);
    open(&mut e, &token("op.alvarez", secs(t0), "aaaa"), t0);
    e.islanded(t0 + Duration::from_secs(60));
    let fresh = token("op.alvarez", secs(t0) + 80, "bbbb");
    let (d, ev) = open(&mut e, &fresh, t0 + Duration::from_secs(90));
    assert_eq!(d, Decision::Deny);
    assert_eq!(ev["threat_indicators"], json!(["NO_CACHED_LOGIN"]));
    assert_eq!(e.mode("op.alvarez"), Some(Mode::ReadOnly));
}

#[test]
fn islanding_again_after_a_new_sign_in_drops_control_again() {
    let Edge { mut e, t_cut, .. } = rejoined();
    let later = t_cut + Duration::from_secs(30);
    open(
        &mut e,
        &token("op.alvarez", secs(t_cut) + 20, "bbbb"),
        later,
    );
    e.islanded(later + Duration::from_secs(5));
    assert_eq!(e.mode("op.alvarez"), Some(Mode::ReadOnly));
    // The sign-in from before this second cut is now old too.
    e.rejoined(SystemTime::now());
    let (d, ev) = open(
        &mut e,
        &token("op.alvarez", secs(t_cut) + 20, "eeee"),
        later + Duration::from_secs(10),
    );
    assert_eq!(d, Decision::Deny, "{ev}");
}

#[test]
fn the_token_already_held_is_not_a_new_sign_in_even_within_the_same_second() {
    // Cut, new sign-in and a second cut all in the same second: the issue time alone cannot
    // tell the tokens apart, so the token id must.
    let check = CoreTokenCheck::new(&core_key().verifying_key().to_sec1_bytes()).unwrap();
    let mut e = EdgeSessions::new("edge-a", check).with_site("EDGE-US-SW-04");
    let t0 = UNIX_EPOCH + Duration::from_secs(secs(SystemTime::now()) - 120);
    open(&mut e, &token("op.alvarez", secs(t0), "aaaa"), t0);
    let t_cut = t0 + Duration::from_secs(60);
    e.islanded(t_cut);
    e.rejoined(SystemTime::now());
    let same_second = token("op.alvarez", secs(t_cut), "bbbb");
    assert_eq!(open(&mut e, &same_second, t_cut).0, Decision::Allow);
    e.islanded(t_cut);
    e.rejoined(SystemTime::now());
    let (d, ev) = open(&mut e, &same_second, t_cut);
    assert_eq!(d, Decision::Deny, "{ev}");
    assert_eq!(ev["threat_indicators"], json!(["SIGN_IN_NOT_NEW"]));
}

#[test]
fn the_same_person_signing_in_again_renews_a_control_session() {
    let check = CoreTokenCheck::new(&core_key().verifying_key().to_sec1_bytes()).unwrap();
    let mut e = EdgeSessions::new("edge-a", check).with_site("EDGE-US-SW-04");
    let t0 = SystemTime::now() - Duration::from_secs(600);
    open(&mut e, &token("op.alvarez", secs(t0), "aaaa"), t0);
    let t1 = t0 + Duration::from_secs(500);
    let (d, ev) = open(&mut e, &token("op.alvarez", secs(t1), "bbbb"), t1);
    assert_eq!(
        (d, ev["action"].as_str()),
        (Decision::Allow, Some("SESSION_REAUTHENTICATED"))
    );
    // Control now runs on the renewed token: past the first token's 15 minutes, still allowed.
    assert_eq!(
        e.control(
            "op.alvarez",
            "TRACK_OVERRIDE",
            t0 + Duration::from_secs(1000)
        )
        .0,
        Decision::Allow
    );
    // Someone else still cannot take it over.
    let (d, ev) = open(&mut e, &token("op.other", secs(t1), "cccc"), t1);
    assert_eq!(d, Decision::Deny);
    assert_eq!(ev["threat_indicators"], json!(["SESSION_ID_IN_USE"]));
}
