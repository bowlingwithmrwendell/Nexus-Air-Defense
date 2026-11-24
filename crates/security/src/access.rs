//! Edge sign-in gate (A-2): **no credential is ever cached on an edge node.**
//!
//! Design Principle 1 and Architecture 4.1. How this module enforces it:
//!
//! * [`EdgeLoginGate`] is a zero-sized type. It has nowhere to keep a password, token,
//!   session or user record, so a "login from cache" cannot exist. A unit test pins the
//!   size at zero so nobody can quietly add a store later.
//! * A [`LoginRequest`] carries **no secret**. Proof of identity always happens at the
//!   command core (A-1, card sign-in), never from anything the edge remembers.
//! * While the edge is **isolated** every sign-in is refused (`NO_CACHED_LOGIN` for
//!   on-site, `EDGE_ISOLATED_REMOTE` for remote) and written as a `security.audit.v1` event.
//! * While **connected**, the edge also refuses until core card sign-in exists (A-1):
//!   fail closed, never fail open.

use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// The edge's link to the command core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    Connected,
    Isolated,
}

/// The outcome of a sign-in attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
    /// Session or host isolated after a failed check (blueprint 4.4, TC-4.4-02).
    Quarantine,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "ALLOW",
            Decision::Deny => "DENY",
            Decision::Quarantine => "QUARANTINE",
        }
    }
}

/// A sign-in attempt at the edge. Deliberately holds **no** password, token or card data.
#[derive(Debug, Clone)]
pub struct LoginRequest {
    pub principal: String,
    pub role: String,
    /// `true` = at the site's own console; `false` = from outside the site.
    pub local: bool,
    pub device_fingerprint: String,
    pub source_ip: String,
}

/// The edge's sign-in gate. Holds nothing — see the module notes.
#[derive(Debug, Default, Clone, Copy)]
pub struct EdgeLoginGate;

impl EdgeLoginGate {
    /// Decide a sign-in attempt and return the decision with its audit event.
    pub fn login(
        &self,
        req: &LoginRequest,
        link: LinkState,
        edge_node: &str,
        now: SystemTime,
    ) -> (Decision, Value) {
        let (indicator, response) = match (link, req.local) {
            (LinkState::Isolated, true) => ("NO_CACHED_LOGIN", "LOGIN_REFUSED_ISOLATED"),
            (LinkState::Isolated, false) => ("EDGE_ISOLATED_REMOTE", "LOGIN_REFUSED_ISOLATED"),
            // Card sign-in at the core arrives with A-1. Until then: fail closed.
            (LinkState::Connected, _) => ("CORE_SIGN_IN_UNAVAILABLE", "LOGIN_REFUSED_FAIL_CLOSED"),
        };
        let decision = Decision::Deny;
        let event = audit_event(
            req,
            "AUTH_CHALLENGE",
            &format!("edge-console/{edge_node}"),
            decision,
            &[indicator],
            response,
            now,
        );
        (decision, event)
    }
}

/// Build a `security.audit.v1` event (blueprint 3.3).
pub fn audit_event(
    req: &LoginRequest,
    action: &str,
    resource: &str,
    decision: Decision,
    threat_indicators: &[&str],
    automated_response_taken: &str,
    now: SystemTime,
) -> Value {
    json!({
        "schema_version": "1.0.0",
        "audit_id": uuid_v7(now),
        "timestamp_utc": rfc3339_utc(now),
        "actor": {
            "principal_id": req.principal,
            "role": req.role,
            "device_fingerprint": req.device_fingerprint,
            "source_ip": req.source_ip,
        },
        "action": action,
        "resource": resource,
        "decision": decision.as_str(),
        "threat_indicators": threat_indicators,
        "automated_response_taken": automated_response_taken,
    })
}

static SEQ: AtomicU64 = AtomicU64::new(1);

/// Time-ordered UUID version 7 (unique per process; not used as a secret).
fn uuid_v7(now: SystemTime) -> String {
    let ms = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
        & 0xFFFF_FFFF_FFFF;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let rand_a = (seq & 0x0FFF) as u16;
    let rand_b =
        (u64::from(std::process::id()) << 32 | (seq >> 12) & 0xFFFF_FFFF) & 0x3FFF_FFFF_FFFF_FFFF;
    format!(
        "{:08x}-{:04x}-7{:03x}-{:04x}-{:012x}",
        ms >> 16,
        ms & 0xFFFF,
        rand_a,
        0x8000 | ((rand_b >> 48) & 0x3FFF) as u16,
        rand_b & 0xFFFF_FFFF_FFFF,
    )
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ` without a date library.
/// RFC 3339 UTC with milliseconds, as the blueprint schemas require.
pub fn rfc3339_utc(now: SystemTime) -> String {
    let d = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60,
        d.subsec_millis()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn req(local: bool) -> LoginRequest {
        LoginRequest {
            principal: "op.alvarez".into(),
            role: "operator".into(),
            local,
            device_fingerprint: "console-01".into(),
            source_ip: "10.0.0.5".into(),
        }
    }

    #[test]
    fn the_gate_has_nowhere_to_cache_a_credential() {
        assert_eq!(std::mem::size_of::<EdgeLoginGate>(), 0);
    }

    #[test]
    fn isolated_on_site_login_is_refused_as_no_cached_login() {
        let (d, ev) =
            EdgeLoginGate.login(&req(true), LinkState::Isolated, "edge-a", SystemTime::now());
        assert_eq!(d, Decision::Deny);
        assert_eq!(ev["threat_indicators"], json!(["NO_CACHED_LOGIN"]));
        assert_eq!(ev["decision"], "DENY");
    }

    #[test]
    fn isolated_remote_login_is_refused() {
        let (d, ev) = EdgeLoginGate.login(
            &req(false),
            LinkState::Isolated,
            "edge-a",
            SystemTime::now(),
        );
        assert_eq!(d, Decision::Deny);
        assert_eq!(ev["threat_indicators"], json!(["EDGE_ISOLATED_REMOTE"]));
    }

    #[test]
    fn connected_login_fails_closed_until_core_sign_in_exists() {
        let (d, ev) = EdgeLoginGate.login(
            &req(true),
            LinkState::Connected,
            "edge-a",
            SystemTime::now(),
        );
        assert_eq!(d, Decision::Deny);
        assert_eq!(ev["automated_response_taken"], "LOGIN_REFUSED_FAIL_CLOSED");
    }

    #[test]
    fn a_previous_session_never_lets_a_later_isolated_login_through() {
        let gate = EdgeLoginGate;
        for link in [
            LinkState::Connected,
            LinkState::Isolated,
            LinkState::Isolated,
        ] {
            let (d, _) = gate.login(&req(true), link, "edge-a", SystemTime::now());
            assert_eq!(d, Decision::Deny);
        }
    }

    #[test]
    fn audit_ids_are_uuid_v7_and_unique() {
        let t = SystemTime::now();
        let a = uuid_v7(t);
        let b = uuid_v7(t);
        assert_ne!(a, b);
        assert_eq!(a.len(), 36);
        assert_eq!(&a[14..15], "7");
        assert!(matches!(&a[19..20], "8" | "9" | "a" | "b"));
    }

    #[test]
    fn timestamps_are_rfc3339_utc() {
        let t = UNIX_EPOCH + Duration::from_millis(1_794_871_452_779);
        assert_eq!(rfc3339_utc(t), "2026-11-16T23:24:12.779Z");
        assert_eq!(rfc3339_utc(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            rfc3339_utc(UNIX_EPOCH + Duration::from_secs(951_782_400)),
            "2000-02-29T00:00:00.000Z"
        );
    }
}
