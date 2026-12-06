//! C-6 (#377): the isolated co-sign from the console, step by step: operator's card asks, an
//! on-site supervisor's card co-signs, the operator's card confirms; 15 minutes, renewal and
//! expiry; every step audited by name. Throwaway test cards only (E-1).

mod support;

use std::time::Duration;

use nexus_edge_access::*;
use nexus_security::access::Decision;
use nexus_test_pki::TestCert;
use serde_json::{json, Value};
use support::*;

/// The console's card reader, holding the test cards. It signs only for a card it holds.
struct Reader(Vec<TestCert>);

impl CardReader for Reader {
    fn sign(&self, cert_der: &[u8], message: &[u8]) -> Option<Vec<u8>> {
        let c = self.0.iter().find(|c| c.cert_der == cert_der)?;
        Some(card_sign(c, message))
    }
}

fn reader(s: &Site) -> Reader {
    Reader(vec![
        s.pki.operator.clone(),
        s.pki.supervisor.clone(),
        s.pki.revoked.clone(),
    ])
}

fn secs_after(s: &Site, n: u64) -> std::time::SystemTime {
    s.t0 + Duration::from_secs(n)
}

/// One step by `card`, with the reader holding `r`'s cards.
fn go(
    s: &mut Site,
    d: &mut ConsoleCoSign,
    r: &dyn CardReader,
    step: ConsoleStep,
    card: &TestCert,
    at: u64,
) -> StepResult {
    let name = nexus_signin::claimed_common_name(&card.cert_der).unwrap();
    let now = secs_after(s, at);
    d.step(&mut s.e, step, &name, &card.cert_der, Some(r), now)
}

fn names(r: &StepResult) -> Vec<(String, String, String)> {
    r.audit
        .iter()
        .map(|e| {
            assert_schema(e);
            (
                e["action"].as_str().unwrap().into(),
                e["decision"].as_str().unwrap().into(),
                e["actor"]["principal_id"].as_str().unwrap().into(),
            )
        })
        .collect()
}

fn full(s: &mut Site, d: &mut ConsoleCoSign, at: u64) -> StepResult {
    let r = reader(s);
    let (op, sup) = (s.pki.operator.clone(), s.pki.supervisor.clone());
    assert_eq!(
        go(s, d, &r, ConsoleStep::Request, &op, at).code,
        "WAITING_FOR_SUPERVISOR"
    );
    assert_eq!(
        go(s, d, &r, ConsoleStep::Approve, &sup, at + 5).code,
        "WAITING_FOR_OPERATOR"
    );
    go(s, d, &r, ConsoleStep::Confirm, &op, at + 10)
}

#[test]
fn operator_card_then_supervisor_card_then_operator_card_grants_15_minutes() {
    let mut s = isolated_site();
    let mut d = ConsoleCoSign::new();
    let r = reader(&s);
    let (op, sup) = (s.pki.operator.clone(), s.pki.supervisor.clone());
    // Before: VIEW ONLY; the operator (signed in before the cut) may ask, the supervisor may not.
    let at = secs_after(&s, 0);
    assert!(!s.e.console_view(OP, at).control);
    let v = d.view(&s.e, OP, &op.cert_der, at).unwrap();
    assert_eq!((v.step, v.may, v.last), ("NONE", "REQUEST", None));
    assert_eq!(d.view(&s.e, SUP, &sup.cert_der, at).unwrap().may, "NONE");

    let asked = go(&mut s, &mut d, &r, ConsoleStep::Request, &op, 0);
    assert_eq!(
        (asked.decision, asked.code),
        (Decision::Allow, "WAITING_FOR_SUPERVISOR")
    );
    assert_eq!(
        names(&asked),
        [("COSIGN_REQUEST".into(), "ALLOW".into(), OP.into())]
    );
    let at = secs_after(&s, 2);
    let v = d.view(&s.e, SUP, &sup.cert_der, at).unwrap();
    assert_eq!((v.step, v.may), ("WAITING_FOR_SUPERVISOR", "APPROVE"));
    assert_eq!(v.operator.as_deref(), Some(OP));
    assert_eq!(v.step_expires_in_s, Some(58));
    assert_eq!(
        d.view(&s.e, OP, &op.cert_der, at).unwrap().may,
        "NONE",
        "waits"
    );

    let signed = go(&mut s, &mut d, &r, ConsoleStep::Approve, &sup, 5);
    assert_eq!(
        (signed.decision, signed.code),
        (Decision::Allow, "WAITING_FOR_OPERATOR")
    );
    assert_eq!(
        names(&signed),
        [("COSIGN_APPROVE".into(), "ALLOW".into(), SUP.into())]
    );
    assert_eq!(
        signed.audit[0]["automated_response_taken"],
        format!("WAITING_FOR_OPERATOR; co-signed by {SUP} for {OP}")
    );
    assert!(
        !s.e.console_view(OP, secs_after(&s, 6)).control,
        "no control yet"
    );
    let v = d.view(&s.e, OP, &op.cert_der, secs_after(&s, 6)).unwrap();
    assert_eq!((v.step, v.may), ("WAITING_FOR_OPERATOR", "CONFIRM"));
    assert_eq!(v.supervisor.as_deref(), Some(SUP));
    assert_eq!(
        d.view(&s.e, SUP, &sup.cert_der, secs_after(&s, 6))
            .unwrap()
            .may,
        "NONE"
    );

    let done = go(&mut s, &mut d, &r, ConsoleStep::Confirm, &op, 10);
    assert_eq!(
        (done.decision, done.code),
        (Decision::Allow, "CONTROL_GRANTED")
    );
    assert_eq!(
        names(&done),
        [("CONTROL_GRANT".into(), "ALLOW".into(), OP.into())]
    );
    assert_eq!(
        done.audit[0]["automated_response_taken"],
        format!("CONTROL_GRANTED 15 min; co-signed by {SUP}")
    );
    let at = secs_after(&s, 10);
    let cv = s.e.console_view(OP, at);
    assert_eq!((cv.control, cv.reason), (true, "COSIGN_GRANT"));
    assert_eq!(
        cv.expires_at,
        Some(secs(at) + 900),
        "the 15-minute countdown"
    );
    assert_eq!(s.e.control(OP, "TRACK_OVERRIDE", at).0, Decision::Allow);
    let v = d.view(&s.e, OP, &op.cert_der, at).unwrap();
    assert_eq!(
        (v.step, v.may, v.last),
        ("NONE", "REQUEST", Some("GRANTED"))
    );
    assert_eq!(v.last_supervisor.as_deref(), Some(SUP));
}

#[test]
fn never_the_same_person_twice_and_only_a_supervisor_co_signs() {
    let mut s = isolated_site();
    let mut d = ConsoleCoSign::new();
    let op = s.pki.operator.clone();
    // The operator's name on a supervisor card, and a second, different operator.
    let twin = s.pki.issue_card("twin", "supervisor", OP).unwrap();
    let other = s
        .pki
        .issue_card("op2", "operator", "Test Operator 05")
        .unwrap();
    let r = Reader(vec![
        op.clone(),
        s.pki.supervisor.clone(),
        twin.clone(),
        other.clone(),
        s.pki.revoked.clone(),
    ]);
    go(&mut s, &mut d, &r, ConsoleStep::Request, &op, 0);
    for (card, why) in [
        (&op, "SAME_PERSON"),
        (&twin, "SAME_PERSON"),
        (&other, "COSIGNER_NOT_SUPERVISOR"),
        (&s.pki.revoked.clone(), "CARD_CERT_REVOKED"),
    ] {
        let at = secs_after(&s, 3);
        let name = nexus_signin::claimed_common_name(&card.cert_der).unwrap();
        assert_eq!(
            d.view(&s.e, &name, &card.cert_der, at).unwrap().may,
            "NONE",
            "{name}"
        );
        let got = go(&mut s, &mut d, &r, ConsoleStep::Approve, card, 3);
        assert_eq!((got.decision, got.code), (Decision::Deny, why), "{name}");
        let ev = &got.audit[0];
        assert_schema(ev);
        assert_eq!(ev["action"], "COSIGN_APPROVE");
        assert_eq!(
            ev["actor"]["principal_id"],
            name.as_str(),
            "audited by name"
        );
        assert_eq!(
            ev["threat_indicators"],
            json!(["TWO_PERSON_CHECK_FAILED", why])
        );
    }
    // None of those spoiled the request: the real supervisor still co-signs it.
    let sup = s.pki.supervisor.clone();
    assert_eq!(
        go(&mut s, &mut d, &r, ConsoleStep::Approve, &sup, 4).code,
        "WAITING_FOR_OPERATOR"
    );
    // ...once. And only the asking operator's own card confirms.
    assert_eq!(
        go(&mut s, &mut d, &r, ConsoleStep::Approve, &sup, 5).code,
        "ALREADY_COSIGNED"
    );
    for card in [&sup, &twin] {
        let got = go(&mut s, &mut d, &r, ConsoleStep::Confirm, card, 6);
        assert_eq!(got.code, "NOT_THE_REQUESTING_OPERATOR");
    }
    assert!(!s.e.console_view(OP, secs_after(&s, 6)).control);
    assert_eq!(
        go(&mut s, &mut d, &r, ConsoleStep::Confirm, &op, 7).code,
        "CONTROL_GRANTED"
    );
}

#[test]
fn only_an_operator_signed_in_on_site_before_the_cut_can_ask_and_only_while_cut_off() {
    let mut s = isolated_site();
    let mut d = ConsoleCoSign::new();
    let r = reader(&s);
    let sup = s.pki.supervisor.clone();
    let got = go(&mut s, &mut d, &r, ConsoleStep::Request, &sup, 0);
    assert_eq!((got.decision, got.code), (Decision::Deny, "NO_SESSION"));
    assert_eq!(got.audit[0]["actor"]["principal_id"], SUP);
    // Nothing to approve or confirm without a request.
    assert_eq!(
        go(&mut s, &mut d, &r, ConsoleStep::Approve, &sup, 1).code,
        "NO_COSIGN_REQUEST"
    );
    let op = s.pki.operator.clone();
    assert_eq!(
        go(&mut s, &mut d, &r, ConsoleStep::Confirm, &op, 1).code,
        "NO_COSIGN_REQUEST"
    );
    // A certificate that is not the named card's.
    let at = secs_after(&s, 2);
    let res = d.step(
        &mut s.e,
        ConsoleStep::Request,
        OP,
        &sup.cert_der,
        Some(&r),
        at,
    );
    assert_eq!(res.code, "CARD_MISMATCH");
    // Connected: there is nothing to co-sign, and the console shows no co-sign panel.
    s.e.rejoined(secs_after(&s, 3));
    assert_eq!(d.view(&s.e, OP, &op.cert_der, secs_after(&s, 3)), None);
    assert_eq!(
        go(&mut s, &mut d, &r, ConsoleStep::Request, &op, 4).code,
        "EDGE_CONNECTED"
    );
}

#[test]
fn a_second_operator_waits_for_the_open_request() {
    let mut s = isolated_site_with(&["Test Operator 05"]);
    let mut d = ConsoleCoSign::new();
    let other = s
        .pki
        .issue_card("op2", "operator", "Test Operator 05")
        .unwrap();
    let op = s.pki.operator.clone();
    let r = Reader(vec![op.clone(), other.clone(), s.pki.supervisor.clone()]);
    go(&mut s, &mut d, &r, ConsoleStep::Request, &op, 0);
    let got = go(&mut s, &mut d, &r, ConsoleStep::Request, &other, 1);
    assert_eq!(got.code, "COSIGN_IN_PROGRESS");
    assert!(got.audit[0]["automated_response_taken"]
        .as_str()
        .unwrap()
        .ends_with(&format!("open request by {OP}")));
    assert_eq!(
        d.view(&s.e, "Test Operator 05", &other.cert_der, secs_after(&s, 1))
            .unwrap()
            .may,
        "NONE"
    );
    // The same operator asking again simply starts again.
    assert_eq!(
        go(&mut s, &mut d, &r, ConsoleStep::Request, &op, 2).code,
        "WAITING_FOR_SUPERVISOR"
    );
}

#[test]
fn an_unfinished_request_lapses_after_60_seconds_audited() {
    let mut s = isolated_site();
    let mut d = ConsoleCoSign::new();
    let r = reader(&s);
    let (op, sup) = (s.pki.operator.clone(), s.pki.supervisor.clone());
    go(&mut s, &mut d, &r, ConsoleStep::Request, &op, 0);
    go(&mut s, &mut d, &r, ConsoleStep::Approve, &sup, 30);
    assert!(d.tick(&s.e, secs_after(&s, 60)).is_empty());
    let lapsed = d.tick(&s.e, secs_after(&s, 61));
    assert_eq!(lapsed.len(), 1);
    assert_schema(&lapsed[0]);
    assert_eq!(lapsed[0]["action"], "COSIGN_REQUEST");
    assert_eq!(lapsed[0]["actor"]["principal_id"], OP);
    assert_eq!(
        lapsed[0]["threat_indicators"],
        json!(["TWO_PERSON_CHECK_FAILED", "COSIGN_STEP_LAPSED"])
    );
    assert_eq!(
        lapsed[0]["automated_response_taken"],
        format!("COSIGN_LAPSED; requested by {OP}; co-signed by {SUP}")
    );
    assert!(d.tick(&s.e, secs_after(&s, 62)).is_empty(), "audited once");
    let v = d.view(&s.e, OP, &op.cert_der, secs_after(&s, 62)).unwrap();
    assert_eq!((v.step, v.may, v.last), ("NONE", "REQUEST", Some("LAPSED")));
    assert_eq!(
        go(&mut s, &mut d, &r, ConsoleStep::Confirm, &op, 62).code,
        "NO_COSIGN_REQUEST"
    );
    assert!(!s.e.console_view(OP, secs_after(&s, 62)).control);
}

#[test]
fn renewal_is_a_new_co_sign_and_restarts_the_15_minutes() {
    let mut s = isolated_site();
    let mut d = ConsoleCoSign::new();
    assert_eq!(full(&mut s, &mut d, 0).code, "CONTROL_GRANTED");
    let first_end = s.e.console_view(OP, secs_after(&s, 10)).expires_at.unwrap();
    // Ten minutes in: the same three steps, a fresh challenge, both cards again.
    let renewed = full(&mut s, &mut d, 600);
    assert_eq!(
        (renewed.decision, renewed.code),
        (Decision::Allow, "CONTROL_RENEWED")
    );
    assert_eq!(
        renewed.audit[0]["automated_response_taken"],
        format!("CONTROL_RENEWED 15 min; co-signed by {SUP}")
    );
    let at = secs_after(&s, 610);
    let v = s.e.console_view(OP, at);
    assert_eq!(v.expires_at, Some(secs(at) + 900));
    assert!(v.expires_at.unwrap() > first_end);
    let op = s.pki.operator.clone();
    assert_eq!(
        d.view(&s.e, OP, &op.cert_der, at).unwrap().last,
        Some("RENEWED")
    );
    // The request alone extends nothing.
    let r = reader(&s);
    go(&mut s, &mut d, &r, ConsoleStep::Request, &op, 1400);
    assert_eq!(
        s.e.console_view(OP, secs_after(&s, 1400)).expires_at,
        Some(secs(at) + 900)
    );
}

#[test]
fn expiry_returns_the_session_to_view_only_on_the_second_it_ends() {
    let mut s = isolated_site();
    let mut d = ConsoleCoSign::new();
    full(&mut s, &mut d, 0);
    let end = s.e.console_view(OP, secs_after(&s, 10)).expires_at.unwrap();
    let just_before = std::time::UNIX_EPOCH + Duration::from_secs(end) - Duration::from_millis(1);
    let at_end = std::time::UNIX_EPOCH + Duration::from_secs(end);
    assert!(s.e.console_view(OP, just_before).control);
    // On the second it ends, before any tick has run: VIEW ONLY, and control refused.
    let v = s.e.console_view(OP, at_end);
    assert_eq!(
        (v.control, v.reason, v.expires_at),
        (false, "GRANT_EXPIRED", None)
    );
    assert_eq!(s.e.control(OP, "TRACK_OVERRIDE", at_end).0, Decision::Deny);
    let op = s.pki.operator.clone();
    let cv = d.view(&s.e, OP, &op.cert_der, at_end).unwrap();
    assert_eq!((cv.last, cv.may), (Some("EXPIRED"), "REQUEST"));
    // The tick then ends the grant and audits it with both people (A-5b).
    let ev = s.e.expire_grants(at_end);
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0]["action"], "CONTROL_GRANT_EXPIRED");
    assert_eq!(
        ev[0]["automated_response_taken"],
        format!("SESSION_READ_ONLY; co-signed by {SUP}")
    );
    assert!(!s.e.console_view(OP, at_end).control);
    assert_eq!(
        d.view(&s.e, OP, &op.cert_der, at_end).unwrap().last,
        Some("EXPIRED")
    );
    // A new co-sign is the only way back.
    let again = end - secs(s.t0) + 1;
    assert_eq!(full(&mut s, &mut d, again).code, "CONTROL_GRANTED");
}

#[test]
fn the_cards_must_really_sign_and_a_grant_still_needs_a5a() {
    let mut s = isolated_site();
    let mut d = ConsoleCoSign::new();
    let (op, sup) = (s.pki.operator.clone(), s.pki.supervisor.clone());
    // A reader without the supervisor's card: the supervisor's step cannot be signed.
    let only_op = Reader(vec![op.clone()]);
    go(&mut s, &mut d, &only_op, ConsoleStep::Request, &op, 0);
    let got = go(&mut s, &mut d, &only_op, ConsoleStep::Approve, &sup, 1);
    assert_eq!(got.code, "CARD_DID_NOT_SIGN");
    // No reader at all.
    let at = secs_after(&s, 2);
    let got = d.step(&mut s.e, ConsoleStep::Approve, SUP, &sup.cert_der, None, at);
    assert_eq!(got.code, "CARD_DID_NOT_SIGN");
    // A reader that signs with the wrong key: A-5a's own check refuses the grant.
    struct Wrong(TestCert);
    impl CardReader for Wrong {
        fn sign(&self, _: &[u8], m: &[u8]) -> Option<Vec<u8>> {
            Some(card_sign(&self.0, m))
        }
    }
    let wrong = Wrong(op.clone());
    go(&mut s, &mut d, &wrong, ConsoleStep::Approve, &sup, 3);
    let got = go(&mut s, &mut d, &wrong, ConsoleStep::Confirm, &op, 4);
    assert_eq!(
        (got.decision, got.code),
        (Decision::Deny, "COSIGNER_CARD_PROOF_INVALID")
    );
    assert_eq!(got.audit[0]["action"], "CONTROL_GRANT");
    assert!(!s.e.console_view(OP, secs_after(&s, 4)).control);
    let v = d.view(&s.e, OP, &op.cert_der, secs_after(&s, 4)).unwrap();
    assert_eq!(
        (v.last, v.last_reason),
        (Some("REFUSED"), Some("COSIGNER_CARD_PROOF_INVALID"))
    );
}

#[test]
fn no_co_sign_while_the_security_log_cannot_be_written() {
    let mut s = isolated_site();
    let mut d = ConsoleCoSign::new();
    let r = reader(&s);
    let op = s.pki.operator.clone();
    s.e.set_audit_available(false);
    assert_eq!(
        d.view(&s.e, OP, &op.cert_der, secs_after(&s, 0))
            .unwrap()
            .may,
        "NONE"
    );
    let got = go(&mut s, &mut d, &r, ConsoleStep::Request, &op, 0);
    assert_eq!(
        (got.decision, got.code),
        (Decision::Deny, "AUDIT_LOG_UNAVAILABLE")
    );
}

#[test]
fn the_view_never_carries_a_challenge_or_signature() {
    let mut s = isolated_site();
    let mut d = ConsoleCoSign::new();
    let r = reader(&s);
    let (op, sup) = (s.pki.operator.clone(), s.pki.supervisor.clone());
    go(&mut s, &mut d, &r, ConsoleStep::Request, &op, 0);
    go(&mut s, &mut d, &r, ConsoleStep::Approve, &sup, 1);
    let v = d.view(&s.e, OP, &op.cert_der, secs_after(&s, 2)).unwrap();
    let text: Value = json!(format!("{v:?}"));
    let t = text.as_str().unwrap();
    assert!(!t.contains("challenge") && !t.contains("sig"), "{t}");
}
