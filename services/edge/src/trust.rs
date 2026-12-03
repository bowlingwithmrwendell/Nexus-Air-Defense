//! HZ-5 (#384; TC-G-13; blueprint 4.2 and 4.4): a failed key store makes this host untrusted.
//!
//! ```text
//!  any key store call fails ──► record (first failure only; latched for this process)
//!   (removed, locked, missing)     │
//!                                  ├─ every later key store use is refused here, before the
//!                                  │  store is touched, even if the store comes back
//!                                  ├─ keystore_failed event, audit (QUARANTINE), P1 Warning
//!                                  └─ N+1 primary: stands down within one heartbeat (≤ 50 ms).
//!                                     It can sign no heartbeat, so the standby sees 3 misses,
//!                                     fences it and takes over (N-7, N-8). A standby stands
//!                                     down and never takes over.
//!  never: a key from memory or from disk, the PIN or key bytes in any event or log
//! ```
//!
//! The host stays untrusted until it is restarted; it rejoins only through N-8's controlled
//! return by a person, which checks the key store again.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use nexus_keystore::KeyStoreError;
use nexus_security::access::{audit_event, Decision, LoginRequest};
use serde_json::{json, Value};

use crate::link;

/// The first key store failure. A reason code and the PKCS#11 wording (labels and return codes):
/// never the PIN, never key material (keys cannot leave the store; see `nexus-keystore`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// What the host was doing: "heartbeat", "track sealing", "start" …
    pub during: &'static str,
    /// [`KeyStoreError::code`].
    pub reason: &'static str,
    pub detail: String,
}

/// This host's trust in its own key store.
pub struct Trust {
    failure: OnceLock<Failure>,
    announced: AtomicBool,
}

impl Trust {
    pub const fn new() -> Self {
        Self {
            failure: OnceLock::new(),
            announced: AtomicBool::new(false),
        }
    }

    /// Records a key store failure. The first one is kept; the host is untrusted from now on.
    pub fn record(&self, during: &'static str, e: &KeyStoreError) -> &Failure {
        self.failure.get_or_init(|| Failure {
            during,
            reason: e.code(),
            detail: e.to_string(),
        })
    }

    /// Records the failure and gives the error text back, for callers that report a `String`.
    pub fn failed(&self, during: &'static str, e: &KeyStoreError) -> String {
        self.record(during, e);
        e.to_string()
    }

    pub fn failure(&self) -> Option<&Failure> {
        self.failure.get()
    }

    /// `Err` once the host is untrusted: nothing more is signed, sealed or checked.
    pub fn check(&self) -> Result<(), String> {
        match self.failure() {
            Some(f) => Err(format!("NODE_UNTRUSTED: key store failed ({})", f.reason)),
            None => Ok(()),
        }
    }

    pub fn status_json(&self) -> Value {
        match self.failure() {
            None => json!({"trusted": true, "key_store": "OK"}),
            Some(f) => json!({"trusted": false, "key_store": "FAILED", "reason": f.reason,
                              "during": f.during}),
        }
    }

    /// Says so, once: a `keystore_failed` event, a `security.audit.v1` record (QUARANTINE) and a
    /// P1 Warning to Security Operations and the ATC Shift Supervisors (C-3 tiers, 4.4).
    /// `consequence` says what follows for the site. Returns whether this call announced it.
    /// Call it without holding the shared lock.
    pub fn announce(&self, shared: &Mutex<link::Shared>, host: &str, consequence: &str) -> bool {
        let Some(f) = self.failure() else {
            return false;
        };
        if self.announced.swap(true, Ordering::SeqCst) {
            return false;
        }
        let mut s = shared.lock().unwrap_or_else(|p| p.into_inner());
        let t = link::now_ms(&s);
        s.events
            .push(json!({"kind": "keystore_failed", "t_ms": t, "node": host,
            "during": f.during, "reason": f.reason, "detail": f.detail}));
        let actor = LoginRequest {
            principal: format!("service:{host}"),
            role: "KEYSTORE_CLIENT".into(),
            local: true,
            device_fingerprint: host.into(),
            source_ip: "site-local".into(),
        };
        let ev = audit_event(
            &actor,
            "KEYSTORE_HEALTH",
            &format!("hsm/{host}"),
            Decision::Quarantine,
            &["KEYSTORE_FAILED", f.reason],
            &format!("host untrusted: signing and sealing stopped, no fallback key; {consequence}"),
            SystemTime::now(),
        );
        link::audit(&mut s, t, ev);
        s.events.push(
            json!({"kind": "alert", "t_ms": t, "level": "WARNING", "priority": "P1",
            "audience": nexus_containment::AUDIENCE,
            "message": format!("P1: {host}: key store failed ({}); host untrusted, signing and \
                                sealing stopped; {consequence}", f.reason)}),
        );
        true
    }
}

impl Default for Trust {
    fn default() -> Self {
        Self::new()
    }
}

static NODE: Trust = Trust::new();

/// This process is one host: one trust latch for all its key store users.
pub fn node() -> &'static Trust {
    &NODE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_failure_is_kept_and_everything_after_is_refused() {
        let t = Trust::new();
        assert!(t.check().is_ok());
        assert_eq!(t.status_json()["trusted"], true);
        t.record(
            "heartbeat",
            &KeyStoreError::Pkcs11("CKR_DEVICE_REMOVED".into()),
        );
        t.record("start", &KeyStoreError::TokenNotFound("nad".into()));
        let f = t.failure().unwrap();
        assert_eq!((f.during, f.reason), ("heartbeat", "KEYSTORE_ERROR"));
        assert_eq!(
            t.check().unwrap_err(),
            "NODE_UNTRUSTED: key store failed (KEYSTORE_ERROR)"
        );
        let st = t.status_json();
        assert_eq!(st["trusted"], false);
        assert_eq!(st["key_store"], "FAILED");
    }
}
