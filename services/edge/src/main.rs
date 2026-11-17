//! Edge node service (scaffold). Sensor ingestion, Kalman tracking and islanding
//! are built in Feature 2 (Edge Sensing & Islanding).

use std::process::ExitCode;

fn main() -> ExitCode {
    let harness = std::env::args().skip(1).any(|a| a == "--harness");
    if harness {
        return run_harness();
    }
    println!("nexus-edge scaffold — schemas available:");
    for (id, _) in nexus_schemas::ALL {
        println!("  {id}");
    }
    println!("max grant: {} s", nexus_security::MAX_GRANT_SECONDS);
    ExitCode::SUCCESS
}

/// Test-only control channel (F-5). Present only in builds with `--features harness`.
#[cfg(feature = "harness")]
fn run_harness() -> ExitCode {
    struct Svc;
    impl nexus_harness_control::Service for Svc {
        fn name(&self) -> &'static str {
            "nexus-edge"
        }
        fn schema_ids(&self) -> Vec<&'static str> {
            nexus_schemas::ALL.iter().map(|(id, _)| *id).collect()
        }
        fn capabilities(&self) -> Vec<&'static str> {
            vec!["login_gate"]
        }
        fn handle(
            &mut self,
            op: &str,
            req: &serde_json::Value,
        ) -> Option<Result<serde_json::Value, String>> {
            match op {
                "login_gate" => Some(login_gate(req)),
                _ => None,
            }
        }
    }

    /// A-2: ask the real sign-in gate to decide one attempt for a given link state.
    fn login_gate(req: &serde_json::Value) -> Result<serde_json::Value, String> {
        use nexus_security::access::{EdgeLoginGate, LinkState, LoginRequest};
        let text = |k: &str, default: &str| {
            req.get(k)
                .and_then(serde_json::Value::as_str)
                .unwrap_or(default)
                .to_string()
        };
        let link = match req.get("link").and_then(serde_json::Value::as_str) {
            Some("isolated") => LinkState::Isolated,
            Some("connected") => LinkState::Connected,
            other => return Err(format!("link must be isolated or connected, got {other:?}")),
        };
        let login = LoginRequest {
            principal: text("principal", ""),
            role: text("role", "operator"),
            local: req
                .get("local")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true),
            device_fingerprint: text("device_fingerprint", "harness"),
            source_ip: text("source_ip", "127.0.0.1"),
        };
        let (decision, audit) =
            EdgeLoginGate.login(&login, link, "edge-a", std::time::SystemTime::now());
        Ok(serde_json::json!({"decision": decision.as_str(), "audit": audit}))
    }
    let stdin = std::io::stdin();
    match nexus_harness_control::serve(&mut Svc, stdin.lock(), std::io::stdout()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nexus-edge: harness channel failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Production build: the harness channel does not exist, so refuse and exit (fail closed).
#[cfg(not(feature = "harness"))]
fn run_harness() -> ExitCode {
    eprintln!("nexus-edge: --harness is not available in this build (test builds only)");
    ExitCode::from(2)
}
