//! A-3 (#34): edge sessions open only from core tokens, and islanding makes them safe.
//!
//! | Task | Tests here |
//! |---|---|
//! | #137 read-only within 100 ms, remote and API end | `islanding_*`, `isolated_*`, `islanding_1000_sessions_*` |
//! | #138 one audit record per session changed | `islanding_audits_*` |
//! | (A-3 prerequisite) core tokens checked at the edge | `token_*`, `real_core_*`, `key_store_*` |
//!
//! Tokens come from the real core sign-in service (A-1a) with a software signer, and in one
//! test from the real SoftHSM2 key store, which must run in CI.

#[path = "../../signin/tests/common/mod.rs"]
mod common;

use std::collections::BTreeMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nexus_edge_access::*;
use nexus_security::access::Decision;
use nexus_test_pki::TestPki;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{json, Value};

fn now() -> SystemTime {
    SystemTime::now()
}

fn secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// The software core key used by `common::SoftSigner`.
fn core_key() -> SigningKey {
    common::SoftSigner::new().0
}

fn check() -> CoreTokenCheck {
    CoreTokenCheck::new(&core_key().verifying_key().to_sec1_bytes()).unwrap()
}

/// Signs arbitrary claims the way the core does (raw r‖s over the claims bytes).
fn mint(key: &SigningKey, claims: &Value) -> String {
    let raw = serde_json::to_vec(claims).unwrap();
    let sig: Signature = key.sign(&raw);
    format!("nad1.{}.{}", hex(&raw), hex(&sig.to_bytes()))
}

fn claims(sub: &str, device: &str, iat: u64, ttl: u64) -> Value {
    let m: BTreeMap<&str, Value> = [
        ("aud", json!("nexus-core")),
        ("device", json!(device)),
        ("exp", json!(iat + ttl)),
        ("iat", json!(iat)),
        ("jti", json!("00112233445566778899aabbccddeeff")),
        ("role", json!("operator")),
        ("site", json!("EDGE-US-SW-04")),
        ("sub", json!(sub)),
    ]
    .into_iter()
    .collect();
    serde_json::to_value(m).unwrap()
}

fn token(sub: &str) -> String {
    mint(&core_key(), &claims(sub, "edge-01", secs(now()), 900))
}

fn assert_audit(ev: &Value, action: &str, decision: &str, indicators: Value) {
    let schema = nexus_schemas::schema("security.audit.v1").unwrap();
    for f in schema["required"].as_array().unwrap() {
        assert!(ev.get(f.as_str().unwrap()).is_some(), "missing {f} in {ev}");
    }
    for k in ev.as_object().unwrap().keys() {
        assert!(schema["properties"].get(k).is_some(), "{k} not in schema");
    }
    assert_eq!(ev["action"], action, "{ev}");
    assert_eq!(ev["decision"], decision, "{ev}");
    assert_eq!(ev["threat_indicators"], indicators, "{ev}");
}

/// Three sessions: console (op.alvarez), remote (op.remote) and an API token (svc.feed).
fn three() -> EdgeSessions {
    let mut e = EdgeSessions::new("edge-a", check()).with_site("EDGE-US-SW-04");
    for (id, who, origin) in [
        ("s-console", "op.alvarez", Origin::Console),
        ("s-remote", "op.remote", Origin::Remote),
        ("s-api", "svc.feed", Origin::Api),
    ] {
        let (d, ev) = e.open(id, &token(who), "edge-01", origin, "10.20.4.17", now());
        assert_eq!(d, Decision::Allow, "{ev}");
        assert_audit(&ev, "SESSION_OPEN", "ALLOW", json!([]));
    }
    e
}

// ---- core tokens checked at the edge --------------------------------------------------

#[test]
fn real_core_sign_in_token_opens_a_control_session_at_the_edge() {
    let pki = TestPki::generate().unwrap();
    let tpm = common::SoftTpm::new();
    let mut core = common::service(&pki, &tpm);
    let grant = common::sign_in(&mut core, &pki.operator, &tpm, now())
        .result
        .expect("core sign-in");
    let mut e = EdgeSessions::new("edge-a", check()).with_site("EDGE-US-SW-04");
    let (d, ev) = e.open(
        "s1",
        &grant.token,
        "edge-01",
        Origin::Console,
        "10.0.0.5",
        now(),
    );
    assert_eq!(d, Decision::Allow, "{ev}");
    assert_eq!(ev["actor"]["principal_id"], grant.principal);
    assert_eq!(e.mode("s1"), Some(Mode::Control));
    assert_eq!(e.control("s1", "TRACK_OVERRIDE", now()).0, Decision::Allow);
}

#[test]
fn key_store_signed_token_verifies_at_the_edge() {
    use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
    let cfg = KeyStoreConfig::from_env().expect("NAD_PKCS11_MODULE etc. must be set (CI)");
    let pin = pin_from_env("SOFTHSM_USER_PIN").expect("SOFTHSM_USER_PIN must be set (CI)");
    let store = KeyStore::open(&cfg, &pin, "core-01", &mut |_| {}).unwrap();
    let key = store.generate_signing_key("a3-edge-token-test").unwrap();
    let raw = serde_json::to_vec(&claims("op.alvarez", "edge-01", secs(now()), 900)).unwrap();
    let sig = store.sign(&key, &raw).unwrap();
    let tok = format!("nad1.{}.{}", hex(&raw), hex(&sig));
    let edge = CoreTokenCheck::new(&store.public_key(&key).unwrap()).unwrap();
    let c = edge
        .verify(&tok, "edge-01", now())
        .expect("HSM-signed token");
    assert_eq!(c.principal, "op.alvarez");
}

#[test]
fn token_refusals_each_name_their_reason() {
    let c = check();
    let t = secs(now());
    let good = token("op.alvarez");
    let other_key = SigningKey::from_bytes(&[9u8; 32].into()).unwrap();
    let mut tampered = good.clone();
    let i = tampered.find('.').unwrap() + 3;
    tampered.replace_range(i..i + 1, if &tampered[i..i + 1] == "0" { "1" } else { "0" });
    let mut wrong_aud = claims("op.alvarez", "edge-01", t, 900);
    wrong_aud["aud"] = json!("some-other-service");
    let cases: Vec<(&str, String, TokenRefusal)> = vec![
        ("empty", String::new(), TokenRefusal::Malformed),
        ("prefix only", "nad1".into(), TokenRefusal::Malformed),
        (
            "wrong prefix",
            good.replacen("nad1", "nad2", 1),
            TokenRefusal::Malformed,
        ),
        ("extra part", format!("{good}.00"), TokenRefusal::Malformed),
        (
            "no signature",
            good.rsplit_once('.').unwrap().0.to_string() + ".",
            TokenRefusal::SignatureInvalid,
        ),
        ("tampered claims", tampered, TokenRefusal::SignatureInvalid),
        (
            "other key",
            mint(&other_key, &claims("op.alvarez", "edge-01", t, 900)),
            TokenRefusal::SignatureInvalid,
        ),
        (
            "wrong audience",
            mint(&core_key(), &wrong_aud),
            TokenRefusal::WrongAudience,
        ),
        (
            "expired",
            mint(&core_key(), &claims("op.alvarez", "edge-01", t - 1000, 900)),
            TokenRefusal::Expired,
        ),
        (
            "over 15 min",
            mint(&core_key(), &claims("op.alvarez", "edge-01", t, 901)),
            TokenRefusal::Expired,
        ),
        (
            "from the future",
            mint(&core_key(), &claims("op.alvarez", "edge-01", t + 600, 900)),
            TokenRefusal::Expired,
        ),
        (
            "other device",
            mint(&core_key(), &claims("op.alvarez", "edge-02", t, 900)),
            TokenRefusal::WrongDevice,
        ),
    ];
    for (name, tok, want) in cases {
        assert_eq!(c.verify(&tok, "edge-01", now()), Err(want), "{name}");
    }
}

#[test]
fn token_refused_at_the_edge_opens_nothing_and_is_audited() {
    let mut e = EdgeSessions::new("edge-a", check()).with_site("EDGE-US-SW-04");
    let forged = mint(
        &SigningKey::from_bytes(&[9u8; 32].into()).unwrap(),
        &claims("op.alvarez", "edge-01", secs(now()), 900),
    );
    let (d, ev) = e.open("s1", &forged, "edge-01", Origin::Console, "10.0.0.5", now());
    assert_eq!(d, Decision::Deny);
    assert_audit(
        &ev,
        "SESSION_OPEN",
        "DENY",
        json!(["TOKEN_SIGNATURE_INVALID"]),
    );
    assert!(e.is_empty());
}

// ---- islanding (#137, #138) ------------------------------------------------------------

#[test]
fn islanding_makes_console_read_only_and_ends_remote_and_api_sessions() {
    let mut e = three();
    let r = e.islanded(now());
    assert_eq!(r.read_only, vec!["s-console"]);
    assert_eq!(r.ended, vec!["s-api", "s-remote"]);
    assert_eq!(e.mode("s-console"), Some(Mode::ReadOnly));
    assert_eq!(e.mode("s-remote"), None);
    assert_eq!(e.mode("s-api"), None);
    // Seeing never stops; acting does.
    assert!(e.can_view("s-console"));
    let (d, ev) = e.control("s-console", "TRACK_OVERRIDE", now());
    assert_eq!(d, Decision::Deny);
    assert_audit(&ev, "TRACK_OVERRIDE", "DENY", json!(["SESSION_READ_ONLY"]));
    let (d, ev) = e.control("s-remote", "TRACK_OVERRIDE", now());
    assert_eq!(d, Decision::Deny);
    assert_audit(&ev, "TRACK_OVERRIDE", "DENY", json!(["NO_SESSION"]));
}

#[test]
fn islanding_audits_one_record_per_session_changed() {
    let mut e = three();
    let r = e.islanded(now());
    assert_eq!(r.audit.len(), 3);
    let by_principal: BTreeMap<String, &Value> = r
        .audit
        .iter()
        .map(|ev| {
            (
                ev["actor"]["principal_id"].as_str().unwrap().to_string(),
                ev,
            )
        })
        .collect();
    assert_audit(
        by_principal["op.alvarez"],
        "SESSION_MODE_CHANGE",
        "DENY",
        json!(["EDGE_ISOLATED"]),
    );
    assert_eq!(
        by_principal["op.alvarez"]["automated_response_taken"],
        "SESSION_READ_ONLY"
    );
    assert_audit(
        by_principal["op.remote"],
        "SESSION_END",
        "DENY",
        json!(["EDGE_ISOLATED_REMOTE"]),
    );
    assert_audit(
        by_principal["svc.feed"],
        "SESSION_END",
        "DENY",
        json!(["EDGE_ISOLATED_API_TOKEN"]),
    );
    // A second report while still isolated changes nothing and audits nothing.
    let again = e.islanded(now());
    assert!(again.audit.is_empty() && again.read_only.is_empty() && again.ended.is_empty());
}

#[test]
fn isolated_edge_opens_no_session_even_with_a_valid_core_token() {
    let mut e = EdgeSessions::new("edge-a", check()).with_site("EDGE-US-SW-04");
    e.islanded(now());
    for (origin, ind) in [
        (Origin::Console, "NO_CACHED_LOGIN"),
        (Origin::Remote, "EDGE_ISOLATED_REMOTE"),
        (Origin::Api, "EDGE_ISOLATED_REMOTE"),
    ] {
        let (d, ev) = e.open(
            "s1",
            &token("op.alvarez"),
            "edge-01",
            origin,
            "10.0.0.5",
            now(),
        );
        assert_eq!(d, Decision::Deny);
        assert_audit(&ev, "SESSION_OPEN", "DENY", json!([ind]));
    }
    assert!(e.is_empty());
}

#[test]
fn islanding_1000_sessions_takes_well_under_100_ms() {
    let mut e = EdgeSessions::new("edge-a", check()).with_site("EDGE-US-SW-04");
    let tok = token("op.alvarez");
    for i in 0..1000 {
        let origin = [Origin::Console, Origin::Remote, Origin::Api][i % 3];
        assert_eq!(
            e.open(
                &format!("s{i:04}"),
                &tok,
                "edge-01",
                origin,
                "10.0.0.5",
                now()
            )
            .0,
            Decision::Allow
        );
    }
    let t0 = Instant::now();
    let r = e.islanded(now());
    let took = t0.elapsed();
    assert_eq!(r.read_only.len() + r.ended.len(), 1000);
    assert!(
        took < Duration::from_millis(50),
        "islanding 1000 sessions took {took:?}"
    );
}

// ---- control rules --------------------------------------------------------------------

#[test]
fn control_is_refused_once_the_token_expires() {
    let mut e = EdgeSessions::new("edge-a", check()).with_site("EDGE-US-SW-04");
    let t = now();
    e.open(
        "s1",
        &token("op.alvarez"),
        "edge-01",
        Origin::Console,
        "10.0.0.5",
        t,
    );
    assert_eq!(e.control("s1", "TRACK_OVERRIDE", t).0, Decision::Allow);
    let (d, ev) = e.control("s1", "TRACK_OVERRIDE", t + Duration::from_secs(900));
    assert_eq!(d, Decision::Deny);
    assert_audit(&ev, "TRACK_OVERRIDE", "DENY", json!(["TOKEN_EXPIRED"]));
}

#[test]
fn a_session_id_cannot_be_reused_to_swap_identities() {
    let mut e = EdgeSessions::new("edge-a", check()).with_site("EDGE-US-SW-04");
    e.open(
        "s1",
        &token("op.alvarez"),
        "edge-01",
        Origin::Console,
        "10.0.0.5",
        now(),
    );
    let (d, ev) = e.open(
        "s1",
        &token("op.other"),
        "edge-01",
        Origin::Console,
        "10.0.0.5",
        now(),
    );
    assert_eq!(d, Decision::Deny);
    assert_audit(&ev, "SESSION_OPEN", "DENY", json!(["SESSION_ID_IN_USE"]));
}

#[test]
fn rejoining_restores_no_control() {
    // The full A-8 story (#35) builds on this: rejoining changes no mode.
    let mut e = three();
    e.islanded(now());
    e.rejoined(SystemTime::now());
    assert_eq!(e.mode("s-console"), Some(Mode::ReadOnly));
    assert_eq!(
        e.control("s-console", "TRACK_OVERRIDE", now()).0,
        Decision::Deny
    );
}
