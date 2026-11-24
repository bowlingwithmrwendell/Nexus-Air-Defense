//! A-5b (#65), tasks #148–#150: an isolated control grant expires on time, renews only with
//! the full two-person co-sign, and every step is audited with both people.

mod support;

use std::time::Duration;

use nexus_edge_access::Mode;
use nexus_security::access::Decision;
use serde_json::json;
use support::*;

fn mins(m: u64) -> Duration {
    Duration::from_secs(m * 60)
}

#[test]
fn a_grant_ends_at_15_minutes_and_the_session_is_read_only_again() {
    let mut s = isolated_site();
    assert_eq!(cosign(&mut s, Duration::ZERO, true).0, Decision::Allow);
    assert!(s
        .e
        .expire_grants(s.t0 + mins(15) - Duration::from_secs(1))
        .is_empty());
    assert_eq!(
        s.e.control(OP, "TRACK_OVERRIDE", s.t0 + mins(14)).0,
        Decision::Allow
    );
    let expired = s.e.expire_grants(s.t0 + mins(15));
    assert_eq!(expired.len(), 1);
    let ev = &expired[0];
    assert_schema(ev);
    assert_eq!(ev["action"], "CONTROL_GRANT_EXPIRED");
    assert_eq!(ev["actor"]["principal_id"], OP);
    assert_eq!(ev["threat_indicators"], json!(["GRANT_EXPIRED"]));
    assert_eq!(
        ev["automated_response_taken"],
        format!("SESSION_READ_ONLY; co-signed by {SUP}")
    );
    assert_eq!(s.e.mode(OP), Some(Mode::ReadOnly));
    assert_eq!(
        s.e.control(OP, "TRACK_OVERRIDE", s.t0 + mins(15)).0,
        Decision::Deny
    );
    // Expired once is audited once.
    assert!(s.e.expire_grants(s.t0 + mins(16)).is_empty());
}

#[test]
fn renewing_needs_both_people_again_and_never_extends_silently() {
    let mut s = isolated_site();
    assert_eq!(cosign(&mut s, Duration::ZERO, true).0, Decision::Allow);
    // Ten minutes in, the operator alone tries to renew: refused, and the grant still ends at
    // its original time.
    let (d, ev) = cosign(&mut s, mins(10), false);
    assert_eq!(d, Decision::Deny);
    assert_eq!(
        ev["threat_indicators"],
        json!(["TWO_PERSON_CHECK_FAILED", "NO_COSIGN"])
    );
    // Using control does not extend it either.
    for m in 10..15 {
        assert_eq!(
            s.e.control(OP, "TRACK_OVERRIDE", s.t0 + mins(m)).0,
            Decision::Allow
        );
    }
    assert_eq!(
        s.e.control(OP, "TRACK_OVERRIDE", s.t0 + mins(15)).0,
        Decision::Deny
    );
    // A full co-sign renews it: 15 minutes from the renewal.
    let mut s = isolated_site();
    cosign(&mut s, Duration::ZERO, true);
    let (d, ev) = cosign(&mut s, mins(10), true);
    assert_eq!(d, Decision::Allow, "{ev}");
    assert_eq!(
        ev["automated_response_taken"],
        format!("CONTROL_RENEWED 15 min; co-signed by {SUP}")
    );
    assert_eq!(
        s.e.control(OP, "TRACK_OVERRIDE", s.t0 + mins(24)).0,
        Decision::Allow
    );
    assert_eq!(
        s.e.control(OP, "TRACK_OVERRIDE", s.t0 + mins(25)).0,
        Decision::Deny
    );
}

#[test]
fn every_grant_and_refusal_names_both_people() {
    let mut s = isolated_site();
    let (_, granted) = cosign(&mut s, Duration::ZERO, true);
    let (_, alone) = cosign(&mut s, Duration::ZERO, false);
    // The supervisor's card says who they are even when the attempt is refused for another
    // reason: here, the cards signed different terms.
    let ch = s.e.cosign_challenge(s.t0).unwrap();
    let (op, sup) = (&s.pki.operator, &s.pki.supervisor);
    let msg = nexus_edge_access::request_bytes(EDGE, &ch, &op.cert_der, &sup.cert_der, 5);
    let (os, ss) = (card_sign(op, &msg), card_sign(sup, &msg));
    let req = nexus_edge_access::CoSignRequest {
        challenge: ch,
        minutes: 15,
        operator_cert: &op.cert_der,
        operator_sig: Some(&os),
        operator_on_site: true,
        supervisor_cert: Some(&sup.cert_der),
        supervisor_sig: Some(&ss),
        supervisor_on_site: true,
    };
    let (_, mismatch) = s.e.grant_control(OP, &req, s.t0);
    for ev in [&granted, &alone, &mismatch] {
        assert_schema(ev);
        assert_eq!(ev["actor"]["principal_id"], OP, "{ev}");
        assert!(ev["resource"].as_str().unwrap().contains(EDGE), "{ev}");
        assert!(ev["timestamp_utc"].as_str().unwrap().ends_with('Z'), "{ev}");
    }
    assert_eq!(
        granted["automated_response_taken"],
        format!("CONTROL_GRANTED 15 min; co-signed by {SUP}")
    );
    assert_eq!(
        alone["automated_response_taken"],
        "CONTROL_REFUSED; co-signer claimed: none"
    );
    assert_eq!(
        mismatch["automated_response_taken"],
        format!("CONTROL_REFUSED; co-signer claimed: {SUP}")
    );
}

#[test]
fn every_isolated_grant_is_flagged_for_review_on_reconnect() {
    let mut s = isolated_site();
    cosign(&mut s, Duration::ZERO, true);
    cosign(&mut s, mins(10), true); // renewal
    cosign(&mut s, mins(11), false); // refused: not a grant, not flagged
    let flags = s.e.rejoined(s.t0 + mins(30));
    assert_eq!(flags.len(), 2);
    for ev in &flags {
        assert_schema(ev);
        assert_eq!(ev["action"], "CONTROL_GRANT_REVIEW");
        assert_eq!(ev["actor"]["principal_id"], OP);
        assert_eq!(ev["threat_indicators"], json!(["ISOLATED_GRANT_REVIEW"]));
        assert!(ev["automated_response_taken"]
            .as_str()
            .unwrap()
            .contains(SUP));
    }
    // A later isolation with no grants flags nothing, and old grants are not flagged twice.
    s.e.islanded(s.t0 + mins(40));
    assert!(s.e.rejoined(s.t0 + mins(41)).is_empty());
}
