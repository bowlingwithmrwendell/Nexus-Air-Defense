//! C-7 (#378): the failover panel and its two controls, served from this core over mutual TLS
//! (nexus-console-server), as consoles are served from the core after a failover (ADR-017).
//!
//! ```text
//!   card ──mTLS──► console server ── name + role from the card ──► this core's failover node
//!                    GET  /failover            state for the panel (every card holder)
//!                    POST /failover/now        "Fail over now"   (CORE-4) ┐ shift supervisor only;
//!                    POST /failover/failback   approve failback  (CORE-5) ┘ every request audited
//! ```
//!
//! The core decides: the console server passes every request on, and the node refuses anyone
//! but `ATC_SHIFT_SUPERVISOR` (`NOT_SUPERVISOR`) and audits allowed and refused requests alike
//! under the card holder's name (security.audit.v1, `CORE_FAILOVER_DECISION`).

use std::sync::Arc;

use nexus_console_server::{FailoverAction, FailoverControl};
use nexus_core_state::failover::Role;
use nexus_core_state::node::{Node, FAILBACK_APPROVER_ROLE};
use serde_json::json;

/// The core's side of the console's failover controls.
pub struct CoreControls(pub Arc<Node>);

impl CoreControls {
    /// Why failback is not available now, or None if it is (the same order the core checks).
    fn failback_blocked(&self) -> Option<&'static str> {
        let n = &self.0;
        if n.role() != Some(Role::Active) {
            Some("NOT_ACTIVE")
        } else if n.is_primary() {
            Some("ALREADY_ON_PRIMARY")
        } else if !n.peer_resynced() {
            Some("PRIMARY_NOT_RESYNCED")
        } else if n.failback_in_progress() {
            Some("FAILBACK_IN_PROGRESS")
        } else {
            None
        }
    }
}

impl FailoverControl for CoreControls {
    fn state(&self, _principal: &str, role: &str) -> String {
        let n = &self.0;
        let core_role = n.role();
        let active = core_role == Some(Role::Active);
        let blocked = self.failback_blocked();
        json!({
            "core": n.core_id(),
            "role": core_role.map(|r| r.as_str()).unwrap_or("STARTING"),
            "primary": n.is_primary(),
            // Only a shift supervisor is shown the controls; the core refuses anyone else.
            "may_act": role == FAILBACK_APPROVER_ROLE,
            // #449: on the secondary, failing over is failing back: only once the primary is
            // failback ready (the core refuses it otherwise, PRIMARY_NOT_RESYNCED).
            "fail_over_now": active && !n.failback_in_progress()
                && (n.is_primary() || n.peer_resynced()),
            "failback_ready": active && !n.is_primary() && n.peer_resynced(),
            "failback": blocked.is_none(),
            "failback_blocked": blocked,
        })
        .to_string()
    }

    fn act(&self, action: FailoverAction, principal: &str, role: &str) -> (bool, String) {
        let n = &self.0;
        let r = match action {
            FailoverAction::FailOverNow => n.request_fail_over_now(principal, role),
            FailoverAction::Failback => n.failback(principal, role),
        };
        match r {
            Ok(()) => (
                true,
                json!({"decision": "ALLOW", "action": action.as_str(), "core": n.core_id(),
                       "by": principal})
                .to_string(),
            ),
            Err(why) => (
                false,
                json!({"decision": "DENY", "action": action.as_str(), "core": n.core_id(),
                       "reason": why})
                .to_string(),
            ),
        }
    }
}

fn read(name: &str) -> Result<Vec<u8>, String> {
    let path = std::env::var(name).map_err(|_| format!("{name} is not set"))?;
    std::fs::read(&path).map_err(|e| format!("{name} ({path}): {e}"))
}

/// Starts this core's console server if `NAD_CONSOLE_LISTEN` is set; returns its port. Every
/// other setting must be there and usable, or nothing starts (fail closed).
pub fn start(node: Arc<Node>) -> Result<Option<u16>, String> {
    let Ok(addr) = std::env::var("NAD_CONSOLE_LISTEN") else {
        return Ok(None);
    };
    let config = nexus_console_server::tls_config(
        &read("NAD_CONSOLE_CA")?,
        &read("NAD_CONSOLE_CRL")?,
        &read("NAD_CONSOLE_CERT")?,
        &read("NAD_CONSOLE_KEY")?,
    )
    .map_err(|e| e.to_string())?;
    let dir = std::env::var("NAD_CONSOLE_DIR").map_err(|_| "NAD_CONSOLE_DIR is not set")?;
    let site = nexus_console_server::Site::load(std::path::Path::new(&dir))
        .map_err(|e| e.to_string())?
        .with_failover(Arc::new(CoreControls(node)));
    let listener =
        std::net::TcpListener::bind(&addr).map_err(|e| format!("console on {addr}: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    std::thread::spawn(move || nexus_console_server::serve(listener, config, Arc::new(site), stop));
    Ok(Some(port))
}
