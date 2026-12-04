//! A-7a (#29), tasks #151–#153: on reconnect, verified revocations first, then replay.
//!
//! | Acceptance criterion | Tests |
//! |---|---|
//! | list applied before telemetry replay or any non-local session | `until_a_fresh_list_*`, `a_list_signed_before_the_cut_*`, `a_bad_list_*` |
//! | revoked sessions end ≤ 1 s | `revoked_sessions_end_*` |
//! | actions flagged `REVOKED_WHILE_ISOLATED` | `actions_by_someone_revoked_*` |
//! | P1 to Security Operations | `actions_by_someone_revoked_*` |
//!
//! Lists are signed by the core's real `RevocationAuthority` (A-6) with a software key; cards
//! for the isolated co-sign come from the throwaway test CA.

use std::collections::BTreeMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nexus_edge_access::*;
use nexus_revocation::{ListSigner, RevocationAuthority, RevocationGuard};
use nexus_security::access::Decision;
use nexus_signin::TrustStore;
use nexus_test_pki::{TestCert, TestPki};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use serde_json::{json, Value};

const EDGE: &str = "edge-a";
const OP: &str = "Test Operator 01";
const MIN15: Duration = Duration::from_secs(15 * 60);

fn key() -> SigningKey {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).unwrap();
    SigningKey::from_slice(&b).unwrap()
}

struct Soft(SigningKey);
impl ListSigner for Soft {
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let s: Signature = self.0.sign(m);
        Ok(s.to_bytes().to_vec())
    }
}
impl GrantSigner for Soft {
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let s: Signature = self.0.sign(m);
        Ok(s.to_bytes().to_vec())
    }
    fn public_key(&self) -> Result<Vec<u8>, String> {
        Ok(self.0.verifying_key().to_sec1_bytes().to_vec())
    }
}

fn core_token_key() -> SigningKey {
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
    let sig: Signature = core_token_key().sign(&raw);
    format!("nad1.{}.{}", hex(&raw), hex(&sig.to_bytes()))
}

fn card_sign(card: &TestCert, msg: &[u8]) -> Vec<u8> {
    let k = SigningKey::from_pkcs8_pem(&card.key_pem).unwrap();
    let s: Signature = k.sign(msg);
    s.to_der().as_bytes().to_vec()
}

/// An edge with sessions, co-sign and revocation lists, plus the core's list authority.
struct World {
    pki: TestPki,
    core: Soft,
    e: EdgeSessions,
    /// When the edge was cut off.
    t_cut: SystemTime,
}

impl World {
    /// The core's list authority. Each call starts a fresh one at list #1, with the same key.
    fn authority(&self) -> RevocationAuthority<Soft> {
        RevocationAuthority::new(Soft(self.core.0.clone()), MIN15).unwrap()
    }
}

/// Connected edge: holds list #1, sessions for OP (console), op.remote and svc.feed.
fn world() -> World {
    let pki = TestPki::generate().unwrap();
    let core = Soft(key());
    // Test cards are valid from 5 minutes ago, so the story starts 3 minutes ago.
    let t0 = SystemTime::now() - Duration::from_secs(180);
    let guard = RevocationGuard::new(&core.0.verifying_key().to_sec1_bytes(), EDGE).unwrap();
    let trust = TrustStore::new(&pki.ca.cert_der, &pki.crl_der).unwrap();
    let check = CoreTokenCheck::new(&core_token_key().verifying_key().to_sec1_bytes()).unwrap();
    let mut e = EdgeSessions::new(EDGE, check)
        .with_site("EDGE-US-SW-04")
        .with_cosign(CoSign::new(trust, Box::new(Soft(key()))).unwrap())
        .with_revocations(guard);
    let first = RevocationAuthority::new(Soft(core.0.clone()), MIN15)
        .unwrap()
        .sign_next(t0)
        .unwrap();
    assert!(e.apply_revocations(&first, t0).result.is_ok());
    for (who, origin) in [
        (OP, Origin::Console),
        ("op.remote", Origin::Remote),
        ("svc.feed", Origin::Api),
    ] {
        let tok = token(who, secs(t0));
        assert_eq!(
            e.open(who, &tok, "edge-01", origin, "10.0.0.5", t0).0,
            Decision::Allow
        );
    }
    World {
        pki,
        core,
        e,
        t_cut: t0 + Duration::from_secs(60),
    }
}

/// Cut, co-signed control by OP while isolated (one action), then the link returns.
fn cut_act_rejoin(w: &mut World) {
    w.e.islanded(w.t_cut);
    let ch = w.e.cosign_challenge(w.t_cut).unwrap();
    let (op, sup) = (&w.pki.operator, &w.pki.supervisor);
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
    assert_eq!(w.e.grant_control(OP, &req, w.t_cut).0, Decision::Allow);
    let at = w.t_cut + Duration::from_secs(30);
    assert_eq!(w.e.control(OP, "TRACK_OVERRIDE", at).0, Decision::Allow);
    assert_eq!(w.e.control(OP, "ENGAGEMENT_HOLD", at).0, Decision::Allow);
    w.e.rejoined(w.t_cut + Duration::from_secs(90));
}

fn after(w: &World, s: u64) -> SystemTime {
    w.t_cut + Duration::from_secs(s)
}

#[test]
fn until_a_fresh_list_is_applied_no_remote_session_and_no_replay() {
    let mut w = world();
    cut_act_rejoin(&mut w);
    let t = after(&w, 120);
    assert!(!w.e.may_replay(), "replay allowed before revocations");
    for origin in [Origin::Remote, Origin::Api] {
        let (d, ev) = w.e.open(
            "op.remote",
            &token("op.remote", secs(t)),
            "edge-01",
            origin,
            "10.0.0.9",
            t,
        );
        assert_eq!(d, Decision::Deny);
        assert_eq!(
            ev["threat_indicators"],
            json!(["REVOCATIONS_NOT_YET_APPLIED"])
        );
    }
    // The core signs a new list after the cut (nobody revoked): now everything may go ahead.
    let mut auth = w.authority();
    auth.sign_next(w.t_cut - Duration::from_secs(60)).unwrap(); // #1 already held
    let fresh = auth.sign_next(t).unwrap();
    let r = w.e.apply_revocations(&fresh, t);
    assert_eq!((r.result.clone(), r.synced), (Ok(2), true), "{r:?}");
    assert!(w.e.may_replay());
    assert!(r.flagged.is_empty() && r.alerts.is_empty() && r.ended.is_empty());
    let (d, _) = w.e.open(
        "op.remote",
        &token("op.remote", secs(t)),
        "edge-01",
        Origin::Remote,
        "10.0.0.9",
        t,
    );
    assert_eq!(d, Decision::Allow);
}

#[test]
fn a_list_signed_before_the_cut_does_not_count() {
    // The list was signed before the cut but arrives after it: it cannot know what was
    // revoked while the edge was cut off.
    let mut w = world();
    let mut auth = w.authority();
    auth.sign_next(w.t_cut - Duration::from_secs(120)).unwrap(); // #1, already held
    let delayed = auth.sign_next(w.t_cut - Duration::from_secs(5)).unwrap(); // #2, before the cut
    cut_act_rejoin(&mut w);
    let t = after(&w, 120);
    let r = w.e.apply_revocations(&delayed, t);
    assert_eq!(r.result, Err("REVOCATION_LIST_PREDATES_RECONNECT".into()));
    assert!(!r.synced && !w.e.may_replay());
    let fresh = auth.sign_next(t).unwrap();
    assert!(w.e.apply_revocations(&fresh, t).synced);
}

#[test]
fn a_bad_list_changes_nothing() {
    let mut w = world();
    cut_act_rejoin(&mut w);
    let t = after(&w, 120);
    let other = Soft(key());
    let mut forger = RevocationAuthority::new(other, MIN15).unwrap();
    for _ in 0..5 {
        forger.sign_next(t).unwrap();
    }
    let forged = forger.revoke("someone", "", t).unwrap();
    let mut tampered = w.authority();
    tampered.sign_next(t).unwrap();
    let mut wire = tampered.sign_next(t).unwrap();
    let i = wire.iter().position(|b| *b == b'.').unwrap() + 4;
    wire[i] = if wire[i] == b'0' { b'1' } else { b'0' };
    for (name, bad) in [
        ("forged", forged),
        ("tampered", wire),
        ("garbage", b"nadrl1.zz.zz".to_vec()),
    ] {
        let r = w.e.apply_revocations(&bad, t);
        assert!(r.result.is_err(), "{name}: {r:?}");
        assert!(!w.e.may_replay(), "{name}");
        assert_eq!(r.audit[0]["decision"], "DENY", "{name}");
    }
}

#[test]
fn actions_by_someone_revoked_while_isolated_are_flagged_with_a_p1() {
    let mut w = world();
    let mut auth = w.authority();
    auth.sign_next(w.t_cut - Duration::from_secs(120)).unwrap(); // #1, already held
    cut_act_rejoin(&mut w);
    // While the edge was cut off, the core revoked OP. The edge hears it only now.
    let t = after(&w, 120);
    let list = auth.revoke(OP, "", t).unwrap();
    let r = w.e.apply_revocations(&list, t);
    assert!(r.synced, "{r:?}");
    assert_eq!(r.ended, vec![OP.to_string()]);
    let actions: Vec<&str> = r.flagged.iter().map(|(_, _, a)| a.as_str()).collect();
    assert_eq!(actions, ["TRACK_OVERRIDE", "ENGAGEMENT_HOLD"]);
    assert!(r
        .flagged
        .iter()
        .all(|(who, at, _)| who == OP && *at == secs(after(&w, 30))));
    // A-7b: the P1 names the credential, the edge, the isolation window and every action.
    let at = secs(after(&w, 30));
    assert_eq!(
        r.alerts,
        vec![json!({
            "priority": "P1", "to": "SECURITY_OPERATIONS", "edge": EDGE,
            // The card OP used while isolated (the whole person is revoked here).
            "principal": OP, "card_serial": hex(&w.pki.operator.serial),
            "reason": "REVOKED_WHILE_ISOLATED",
            "isolation": {"from": secs(w.t_cut), "to": secs(after(&w, 90))},
            "actions": 2,
            "flagged": [
                {"action": "TRACK_OVERRIDE", "at": at, "by": OP, "cosigned_by": "Test Supervisor 01"},
                {"action": "ENGAGEMENT_HOLD", "at": at, "by": OP, "cosigned_by": "Test Supervisor 01"},
            ],
        })]
    );
    let flags: Vec<&Value> = r
        .audit
        .iter()
        .filter(|ev| {
            ev["threat_indicators"] == json!(["REVOKED_WHILE_ISOLATED", "OPERATOR_REVOKED"])
        })
        .collect();
    assert_eq!(flags.len(), 2);
    // ...and the alert itself is in the audit trail (so it lands in the WORM log).
    let p1: Vec<&Value> = r
        .audit
        .iter()
        .filter(|ev| ev["action"] == "P1_ALERT")
        .collect();
    assert_eq!(p1.len(), 1);
    assert_eq!(
        p1[0]["threat_indicators"],
        json!(["REVOKED_WHILE_ISOLATED", "P1_SECURITY_OPERATIONS"])
    );
    let schema = nexus_schemas::schema("security.audit.v1").unwrap();
    for ev in &r.audit {
        for k in ev.as_object().unwrap().keys() {
            assert!(schema["properties"].get(k).is_some(), "{k} not in schema");
        }
    }
    assert!(flags.iter().all(|ev| ev["decision"] == "QUARANTINE"));
    // OP is gone; the next list flags nothing twice.
    assert_eq!(w.e.mode(OP), None);
    let again = w.e.apply_revocations(&auth.sign_next(t).unwrap(), t);
    assert!(again.flagged.is_empty() && again.alerts.is_empty());
}

#[test]
fn nothing_is_flagged_for_people_who_were_not_revoked() {
    let mut w = world();
    let mut auth = w.authority();
    auth.sign_next(w.t_cut - Duration::from_secs(120)).unwrap();
    cut_act_rejoin(&mut w);
    let t = after(&w, 120);
    let r =
        w.e.apply_revocations(&auth.revoke("op.remote", "", t).unwrap(), t);
    assert!(
        r.synced && r.flagged.is_empty() && r.alerts.is_empty(),
        "{r:?}"
    );
    // op.remote's session had already ended on islanding; OP keeps a (read-only) session.
    assert_eq!(w.e.mode(OP), Some(Mode::ReadOnly));
}

#[test]
fn revoked_sessions_end_within_1_second_while_connected() {
    let mut w = world();
    let mut auth = w.authority();
    let t = w.t_cut - Duration::from_secs(30);
    auth.sign_next(t - Duration::from_secs(60)).unwrap(); // #1, already held
    let list = auth.revoke(OP, "", t).unwrap();
    let t0 = Instant::now();
    let r = w.e.apply_revocations(&list, t);
    let took = t0.elapsed();
    assert_eq!(r.ended, vec![OP.to_string()]);
    assert!(took < Duration::from_secs(1), "took {took:?}");
    assert_eq!(w.e.control(OP, "TRACK_OVERRIDE", t).0, Decision::Deny);
    assert_eq!(
        r.audit[1]["threat_indicators"],
        json!(["CREDENTIAL_REVOKED"])
    );
    assert_eq!(r.audit[1]["decision"], "QUARANTINE");
    // While connected, nothing was pending: replay and remote sessions were never held up.
    assert!(r.synced && w.e.may_replay());
}

/// A-9b (#169): an action refused because the security log was down was never taken, so it
/// is not flagged on reconnect as if it had been.
#[test]
fn actions_refused_while_the_log_was_down_are_not_flagged_as_taken() {
    let mut w = world();
    let mut auth = w.authority();
    auth.sign_next(w.t_cut - Duration::from_secs(120)).unwrap(); // #1, already held
    w.e.set_audit_available(false);
    // Same story as above, but the log is down after the grant: the actions are refused.
    w.e.islanded(w.t_cut);
    w.e.set_audit_available(true);
    let ch = w.e.cosign_challenge(w.t_cut).unwrap();
    let (op, sup) = (&w.pki.operator, &w.pki.supervisor);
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
    assert_eq!(w.e.grant_control(OP, &req, w.t_cut).0, Decision::Allow);
    w.e.set_audit_available(false);
    let at = w.t_cut + Duration::from_secs(30);
    assert_eq!(w.e.control(OP, "TRACK_OVERRIDE", at).0, Decision::Deny);
    w.e.set_audit_available(true);
    w.e.rejoined(w.t_cut + Duration::from_secs(90));
    let t = after(&w, 120);
    let list = auth.revoke(OP, "", t).unwrap();
    let r = w.e.apply_revocations(&list, t);
    assert!(r.synced, "{r:?}");
    assert!(r.flagged.is_empty() && r.alerts.is_empty(), "{r:?}");
}

/// A-10 (#31, TC-4.4-04): a token issued before its holder was revoked is refused at the edge,
/// although it is still within its 15 minutes.
#[test]
fn a_revoked_persons_unexpired_token_is_refused_at_the_edge() {
    let mut w = world();
    let mut auth = w.authority();
    auth.sign_next(w.t_cut - Duration::from_secs(120)).unwrap(); // #1, already held
    let t = w.t_cut - Duration::from_secs(30);
    let tok = token("op.remote", secs(t)); // issued before the revocation
    let list = auth.revoke("op.remote", "", t).unwrap();
    assert!(w.e.apply_revocations(&list, t).result.is_ok());
    let (d, ev) = w.e.open(
        "op.remote-2",
        &tok,
        "edge-01",
        Origin::Remote,
        "10.0.0.5",
        t,
    );
    assert_eq!(d, Decision::Deny, "{ev}");
    assert_eq!(ev["threat_indicators"], json!(["CREDENTIAL_REVOKED"]));
    assert_eq!(ev["actor"]["principal_id"], "op.remote");
    // Someone else's token is unaffected.
    let other = token("svc.feed", secs(t));
    assert_eq!(
        w.e.open("svc.feed-2", &other, "edge-01", Origin::Api, "10.0.0.6", t)
            .0,
        Decision::Allow
    );
}

/// A-7b (#64): the operator's person is fine, but the **supervisor's card** that co-signed was
/// revoked while the edge was cut off. Every action under that grant is flagged, and the P1
/// names the supervisor's card.
#[test]
fn actions_co_signed_with_a_card_revoked_while_isolated_are_flagged() {
    let mut w = world();
    let mut auth = w.authority();
    auth.sign_next(w.t_cut - Duration::from_secs(120)).unwrap(); // #1, already held
    cut_act_rejoin(&mut w);
    let t = after(&w, 120);
    let serial = hex(&w.pki.supervisor.serial);
    let list = auth.revoke("Test Supervisor 01", &serial, t).unwrap();
    let r = w.e.apply_revocations(&list, t);
    assert!(r.synced, "{r:?}");
    assert!(r.ended.is_empty(), "the operator was not revoked");
    assert_eq!(r.flagged.len(), 2);
    let flags: Vec<&Value> = r
        .audit
        .iter()
        .filter(|ev| {
            ev["threat_indicators"] == json!(["REVOKED_WHILE_ISOLATED", "COSIGNER_REVOKED"])
        })
        .collect();
    assert_eq!(flags.len(), 2);
    assert_eq!(r.alerts.len(), 1);
    assert_eq!(r.alerts[0]["principal"], "Test Supervisor 01");
    assert_eq!(r.alerts[0]["card_serial"], serial);
    assert_eq!(r.alerts[0]["actions"], 2);
}

/// A-7b: revoking only the operator's **card** (not the person) still flags the actions.
#[test]
fn actions_by_an_operator_card_revoked_while_isolated_are_flagged() {
    let mut w = world();
    let mut auth = w.authority();
    auth.sign_next(w.t_cut - Duration::from_secs(120)).unwrap();
    cut_act_rejoin(&mut w);
    let t = after(&w, 120);
    let serial = hex(&w.pki.operator.serial);
    // The list names the card under a placeholder principal: only the serial matches.
    let list = auth.revoke("lost-card", &serial, t).unwrap();
    let r = w.e.apply_revocations(&list, t);
    assert_eq!(r.flagged.len(), 2, "{r:?}");
    assert!(
        r.audit
            .iter()
            .any(|ev| ev["threat_indicators"]
                == json!(["REVOKED_WHILE_ISOLATED", "OPERATOR_REVOKED"]))
    );
    assert_eq!(r.alerts[0]["card_serial"], serial);
}
