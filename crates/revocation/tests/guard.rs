//! A-6 (#28): the core signs revocation lists; the edge checks them and enforces them.
//!
//! | Task | Tests here |
//! |---|---|
//! | #101 signed list from the key store | `list_signed_in_the_real_key_store_*`, `authority_*` |
//! | #102 refuse bad lists, end revoked sessions | `revoked_*`, `unsigned_*`, `tampered_*`, `other_key_*`, `replayed_*`, `no_list_*`, `stale_*` |
//! | #104 acknowledgement, missing ack alerts | `missing_ack_*`, `ack_*` |
//!
//! Most tests sign with a software key so they run anywhere. One runs against the real
//! SoftHSM2 key store and must run in CI.

use std::time::{Duration, SystemTime};

use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
use nexus_revocation::*;
use nexus_security::access::Decision;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey as SoftKey};
use serde_json::{json, Value};

/// Software stand-in for the key store, for tests only.
struct Soft(SoftKey);

impl Soft {
    fn new() -> Self {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).unwrap();
        Soft(SoftKey::from_slice(&b).unwrap())
    }
    fn public(&self) -> Vec<u8> {
        self.0.verifying_key().to_sec1_bytes().to_vec()
    }
}

impl ListSigner for &Soft {
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let s: Signature = self.0.sign(m);
        Ok(s.to_bytes().to_vec())
    }
}

const MIN: Duration = Duration::from_secs(60);

fn now() -> SystemTime {
    SystemTime::now()
}

fn assert_audit(event: &Value, action: &str, decision: &str, indicators: Value) {
    let schema = nexus_schemas::schema("security.audit.v1").unwrap();
    for f in schema["required"].as_array().unwrap() {
        assert!(
            event.get(f.as_str().unwrap()).is_some(),
            "missing {f} in {event}"
        );
    }
    for k in event.as_object().unwrap().keys() {
        assert!(schema["properties"].get(k).is_some(), "{k} not in schema");
    }
    assert_eq!(event["action"], action, "{event}");
    assert_eq!(event["decision"], decision, "{event}");
    assert_eq!(event["threat_indicators"], indicators, "{event}");
}

fn setup(key: &Soft) -> (RevocationAuthority<&Soft>, RevocationGuard) {
    let auth = RevocationAuthority::new(key, MIN).unwrap();
    let guard = RevocationGuard::new(&key.public(), "edge-01").unwrap();
    (auth, guard)
}

#[test]
fn revoked_principal_session_ends_and_a_new_session_is_refused() {
    let key = Soft::new();
    let (mut auth, mut guard) = setup(&key);
    let first = auth.sign_next(now()).unwrap();
    assert_eq!(guard.apply(&first, now()).result, Ok(1));
    for (id, who, serial) in [("s-chen", "op.chen", "0a"), ("s-ward", "op.ward", "0b")] {
        let (d, ev) = guard.open_session(id, who, "operator", serial, "console-01", now());
        assert_eq!(d, Decision::Allow);
        assert_audit(&ev, "SESSION_OPEN", "ALLOW", json!([]));
    }

    let list = auth.revoke("op.chen", "0A", now()).unwrap();
    let applied = guard.apply(&list, now());
    assert_eq!(applied.result, Ok(2));
    assert_eq!(applied.ended_sessions, vec!["s-chen"]);
    assert_audit(
        &applied.audit[0],
        "REVOCATION_LIST_APPLIED",
        "ALLOW",
        json!([]),
    );
    assert_audit(
        &applied.audit[1],
        "SESSION_END",
        "QUARANTINE",
        json!(["CREDENTIAL_REVOKED"]),
    );
    assert_eq!(applied.audit[1]["actor"]["principal_id"], "op.chen");
    assert!(!guard.session_active("s-chen"));
    assert!(
        guard.session_active("s-ward"),
        "an unrelated session was ended"
    );

    let (d, ev) = guard.open_session("s-chen-2", "op.chen", "operator", "0c", "console-01", now());
    assert_eq!(
        d,
        Decision::Deny,
        "revoked principal got a session on another card"
    );
    assert_audit(&ev, "SESSION_OPEN", "DENY", json!(["CREDENTIAL_REVOKED"]));
}

#[test]
fn revoked_card_serial_is_refused_whoever_presents_it() {
    let key = Soft::new();
    let (mut auth, mut guard) = setup(&key);
    guard.apply(&auth.revoke("op.chen", "0a", now()).unwrap(), now());
    let (d, _) = guard.open_session("s", "op.someone", "operator", "0A", "console-01", now());
    assert_eq!(d, Decision::Deny);
}

#[test]
fn no_list_yet_means_no_session_fail_closed() {
    let key = Soft::new();
    let (_, mut guard) = setup(&key);
    let (d, ev) = guard.open_session("s", "op.ward", "operator", "0b", "console-01", now());
    assert_eq!(d, Decision::Deny);
    assert_audit(
        &ev,
        "SESSION_OPEN",
        "DENY",
        json!(["REVOCATION_LIST_MISSING"]),
    );
}

#[test]
fn stale_list_means_no_new_session() {
    let key = Soft::new();
    let (mut auth, mut guard) = setup(&key);
    let t0 = now();
    guard.apply(&auth.sign_next(t0).unwrap(), t0);
    let (d, ev) = guard.open_session(
        "s",
        "op.ward",
        "operator",
        "0b",
        "c",
        t0 + MIN + Duration::from_secs(1),
    );
    assert_eq!(d, Decision::Deny);
    assert_audit(
        &ev,
        "SESSION_OPEN",
        "DENY",
        json!(["REVOCATION_LIST_STALE"]),
    );
}

fn refused(guard: &mut RevocationGuard, wire: &[u8], indicator: &str) {
    let before = guard.held_seq();
    let a = guard.apply(wire, now());
    assert_eq!(a.result.as_ref().map_err(|e| e.indicator()), Err(indicator));
    assert_eq!(
        guard.held_seq(),
        before,
        "a refused list changed what the edge holds"
    );
    assert!(a.ended_sessions.is_empty());
    assert_eq!(a.audit.len(), 1);
    assert_audit(
        &a.audit[0],
        "REVOCATION_LIST_RECEIVED",
        "DENY",
        json!([indicator]),
    );
}

#[test]
fn unsigned_list_is_refused_and_logged() {
    let key = Soft::new();
    let (mut auth, mut guard) = setup(&key);
    let wire = String::from_utf8(auth.sign_next(now()).unwrap()).unwrap();
    let body = wire.rsplit_once('.').unwrap().0;
    refused(&mut guard, body.as_bytes(), "REVOCATION_LIST_UNSIGNED");
    refused(
        &mut guard,
        format!("{body}.").as_bytes(),
        "REVOCATION_LIST_UNSIGNED",
    );
}

#[test]
fn tampered_list_is_refused_and_sessions_stay_as_they_were() {
    let key = Soft::new();
    let (mut auth, mut guard) = setup(&key);
    guard.apply(&auth.sign_next(now()).unwrap(), now());
    guard.open_session("s-ward", "op.ward", "operator", "0b", "c", now());
    // Take a genuine list revoking op.chen and swap in op.ward without re-signing.
    let wire = String::from_utf8(auth.revoke("op.chen", "0a", now()).unwrap()).unwrap();
    let mut parts: Vec<String> = wire.split('.').map(String::from).collect();
    let body = String::from_utf8(unhex(&parts[1]))
        .unwrap()
        .replace("op.chen", "op.ward");
    parts[1] = hex(body.as_bytes());
    refused(
        &mut guard,
        parts.join(".").as_bytes(),
        "REVOCATION_LIST_SIGNATURE_INVALID",
    );
    assert!(guard.session_active("s-ward"));
    // A flipped signature byte too.
    let mut sig = unhex(wire.rsplit_once('.').unwrap().1);
    sig[10] ^= 1;
    let flipped = format!("{}.{}", wire.rsplit_once('.').unwrap().0, hex(&sig));
    refused(
        &mut guard,
        flipped.as_bytes(),
        "REVOCATION_LIST_SIGNATURE_INVALID",
    );
}

#[test]
fn other_key_list_is_refused() {
    let key = Soft::new();
    let rogue = Soft::new();
    let (_, mut guard) = setup(&key);
    let mut rogue_auth = RevocationAuthority::new(&rogue, MIN).unwrap();
    refused(
        &mut guard,
        &rogue_auth.sign_next(now()).unwrap(),
        "REVOCATION_LIST_SIGNATURE_INVALID",
    );
}

#[test]
fn replayed_or_older_list_is_refused() {
    let key = Soft::new();
    let (mut auth, mut guard) = setup(&key);
    let one = auth.sign_next(now()).unwrap();
    let two = auth.revoke("op.chen", "0a", now()).unwrap();
    assert_eq!(guard.apply(&two, now()).result, Ok(2));
    refused(&mut guard, &two, "REVOCATION_LIST_ROLLBACK");
    // Rolling back to list 1 would un-revoke op.chen.
    refused(&mut guard, &one, "REVOCATION_LIST_ROLLBACK");
    let (d, _) = guard.open_session("s", "op.chen", "operator", "0a", "c", now());
    assert_eq!(d, Decision::Deny);
}

#[test]
fn garbage_is_refused_as_malformed() {
    let key = Soft::new();
    let (_, mut guard) = setup(&key);
    for w in [
        &b""[..],
        b"hello",
        b"nadrl1",
        b"nadrl0.00.00",
        b"nadrl1.zz.00",
        b"nadrl1.00.00.00",
        &[0xff, 0xfe],
    ] {
        let a = guard.apply(w, now());
        assert!(a.result.is_err(), "{w:?} accepted");
        assert_eq!(a.audit[0]["decision"], "DENY");
    }
}

#[test]
fn authority_refuses_a_validity_over_15_minutes_or_zero() {
    let key = Soft::new();
    assert!(RevocationAuthority::new(&key, Duration::ZERO).is_err());
    assert!(RevocationAuthority::new(&key, MAX_LIST_VALIDITY + Duration::from_secs(1)).is_err());
    assert!(RevocationAuthority::new(&key, MAX_LIST_VALIDITY).is_ok());
}

#[test]
fn authority_numbers_every_list_and_never_forgets_a_revocation() {
    let key = Soft::new();
    let (mut auth, mut guard) = setup(&key);
    guard.apply(&auth.revoke("op.chen", "0a", now()).unwrap(), now());
    for _ in 0..3 {
        guard.apply(&auth.sign_next(now()).unwrap(), now()); // heartbeats
    }
    assert_eq!(auth.seq(), 4);
    assert_eq!(guard.held_seq(), Some(4));
    let (d, _) = guard.open_session("s", "op.chen", "operator", "0a", "c", now());
    assert_eq!(
        d,
        Decision::Deny,
        "a heartbeat list dropped an earlier revocation"
    );
}

#[test]
fn core_public_key_is_read_correctly_bare_or_der_wrapped_for_every_key() {
    // Regression (CI, PR #120): a bare point whose second byte is 0x3f looks like a DER length
    // and was misread, about once in 256 keys. Find such keys on purpose, plus ordinary ones.
    let (mut tricky, mut plain) = (0, 0);
    while tricky < 3 || plain < 3 {
        let key = Soft::new();
        let bare = key.public();
        let is_tricky = bare[1] == 0x3f;
        if (is_tricky && tricky >= 3) || (!is_tricky && plain >= 3) {
            continue;
        }
        *(if is_tricky { &mut tricky } else { &mut plain }) += 1;
        let mut der = vec![0x04, bare.len() as u8];
        der.extend_from_slice(&bare);
        for encoded in [&bare, &der] {
            let mut guard = RevocationGuard::new(encoded, "edge-01").unwrap();
            let mut auth = RevocationAuthority::new(&key, MIN).unwrap();
            assert_eq!(
                guard.apply(&auth.sign_next(now()).unwrap(), now()).result,
                Ok(1)
            );
        }
    }
}

// ---- #104: acknowledgements ----

#[test]
fn missing_ack_raises_one_p1_alert_per_list() {
    let mut t = AckTracker::new(["edge-01", "edge-02"]);
    let t0 = now();
    t.published(1, t0);
    t.acknowledged(&Ack {
        edge_node: "edge-01".into(),
        seq: 1,
    });
    assert!(t
        .overdue(Duration::from_secs(2), t0 + Duration::from_secs(1))
        .is_empty());
    let alerts = t.overdue(Duration::from_secs(2), t0 + Duration::from_secs(2));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].priority, "P1");
    assert_eq!(alerts[0].edge_node, "edge-02");
    assert_audit(
        &alerts[0].audit,
        "REVOCATION_ACK_MISSING",
        "DENY",
        json!(["REVOCATION_ACK_MISSING"]),
    );
    assert!(
        t.overdue(Duration::from_secs(2), t0 + Duration::from_secs(9))
            .is_empty(),
        "alert repeated"
    );
    t.published(2, t0 + Duration::from_secs(10));
    assert_eq!(
        t.overdue(Duration::from_secs(2), t0 + Duration::from_secs(13))
            .len(),
        2
    );
}

#[test]
fn ack_for_an_older_list_or_from_an_unknown_edge_clears_nothing() {
    let mut t = AckTracker::new(["edge-01"]);
    let t0 = now();
    t.published(1, t0);
    t.published(2, t0);
    t.acknowledged(&Ack {
        edge_node: "edge-01".into(),
        seq: 1,
    });
    t.acknowledged(&Ack {
        edge_node: "edge-99".into(),
        seq: 2,
    });
    assert_eq!(
        t.overdue(Duration::from_secs(1), t0 + Duration::from_secs(1))
            .len(),
        1
    );
    t.acknowledged(&Ack {
        edge_node: "edge-01".into(),
        seq: 2,
    });
    assert_eq!(t.confirmed("edge-01"), Some(2));
    t.published(3, t0 + Duration::from_secs(5));
    t.acknowledged(&Ack {
        edge_node: "edge-01".into(),
        seq: 3,
    });
    assert!(t
        .overdue(Duration::from_secs(1), t0 + Duration::from_secs(9))
        .is_empty());
}

// ---- #101: the real key store ----

#[test]
fn list_signed_in_the_real_key_store_is_accepted_at_the_edge() {
    let settings = KeyStoreConfig::from_env()
        .ok()
        .zip(pin_from_env("SOFTHSM_USER_PIN").ok());
    let Some((cfg, pin)) = settings else {
        if std::env::var_os("CI").is_some() {
            panic!("CI must run the A-6 key store test: SoftHSM2 settings missing");
        }
        eprintln!("skipping A-6 key store test locally: SoftHSM2 not configured");
        return;
    };
    let store = KeyStore::open(&cfg, &pin, "core-01", &mut |e| {
        panic!("unexpected audit: {e}")
    })
    .unwrap();
    let label = format!("a6-list-key-{}", std::process::id());
    let key = store.generate_signing_key(&label).unwrap();
    let public = store.public_key(&key).unwrap();
    let mut auth = RevocationAuthority::new(KeyStoreListSigner { store, key }, MIN).unwrap();
    let mut guard = RevocationGuard::new(&public, "edge-01").unwrap();
    let wire = auth.revoke("op.chen", "0a", now()).unwrap();
    let result = guard.apply(&wire, now()).result;
    // Clean up the test key whatever happened.
    let KeyStoreListSigner { store, key } = auth.into_signer();
    store.destroy(key).unwrap();
    assert_eq!(result, Ok(1));
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
