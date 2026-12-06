//! A-9b (#169): if the security log cannot be written, the edge fails closed for new control.
//! Viewing is not affected; control comes back as soon as the log can be written again.

mod support;

use std::time::Duration;

use nexus_edge_access::*;
use nexus_security::access::Decision;
use support::*;

#[test]
fn log_down_refuses_co_sign_and_isolated_control_then_recovers() {
    let mut s = isolated_site();
    s.e.set_audit_available(false);
    assert!(!s.e.audit_available());
    let (d, ev) = cosign(&mut s, Duration::from_secs(10), true);
    assert_eq!(d, Decision::Deny, "{ev}");
    assert_eq!(
        ev["threat_indicators"],
        serde_json::json!(["TWO_PERSON_CHECK_FAILED", "AUDIT_LOG_UNAVAILABLE"])
    );
    // Viewing carries on.
    assert!(s.e.can_view(OP));

    s.e.set_audit_available(true);
    let (d, ev) = cosign(&mut s, Duration::from_secs(20), true);
    assert_eq!(d, Decision::Allow, "{ev}");
    let at = s.t0 + Duration::from_secs(30);
    assert_eq!(s.e.control(OP, "TRACK_OVERRIDE", at).0, Decision::Allow);

    // A grant already given does not outlast a log failure, and the refused action is
    // not recorded as taken while isolated.
    s.e.set_audit_available(false);
    let (d, ev) = s.e.control(OP, "TRACK_OVERRIDE", at);
    assert_eq!(d, Decision::Deny);
    assert_eq!(
        ev["threat_indicators"],
        serde_json::json!(["AUDIT_LOG_UNAVAILABLE"])
    );
    assert_schema(&ev);
}

#[test]
fn log_down_refuses_control_on_a_connected_edge_too() {
    let mut e = EdgeSessions::new(
        EDGE,
        CoreTokenCheck::new(&core_token_key().verifying_key().to_sec1_bytes()).unwrap(),
    )
    .with_site("EDGE-US-SW-04");
    let now = std::time::SystemTime::now();
    let (d, ev) = e.open(
        "s1",
        &token(OP, secs(now)),
        "edge-01",
        Origin::Console,
        "10.0.0.5",
        now,
    );
    assert_eq!(d, Decision::Allow, "{ev}");
    assert_eq!(e.control("s1", "TRACK_OVERRIDE", now).0, Decision::Allow);
    e.set_audit_available(false);
    assert_eq!(e.control("s1", "TRACK_OVERRIDE", now).0, Decision::Deny);
    assert_eq!(
        e.mode("s1"),
        Some(Mode::Control),
        "a log failure changes no session"
    );
    e.set_audit_available(true);
    assert_eq!(e.control("s1", "TRACK_OVERRIDE", now).0, Decision::Allow);
}
