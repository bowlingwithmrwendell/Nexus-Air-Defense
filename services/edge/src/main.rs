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
    let started = std::time::Instant::now();
    let shared = std::sync::Arc::new(std::sync::Mutex::new(link::Shared::new()));
    let probe = link::spawn_monitor(shared.clone(), started);
    let mut svc = Svc {
        shared: shared.clone(),
    };
    let stdin = std::io::stdin();
    let result =
        nexus_harness_control::serve_from(&mut svc, stdin.lock(), std::io::stdout(), started);
    shared.lock().unwrap().stop = true;
    let _ = probe.join();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nexus-edge: harness channel failed: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(feature = "harness")]
struct Svc {
    shared: std::sync::Arc<std::sync::Mutex<link::Shared>>,
}

#[cfg(feature = "harness")]
impl nexus_harness_control::Service for Svc {
    fn name(&self) -> &'static str {
        "nexus-edge"
    }
    fn schema_ids(&self) -> Vec<&'static str> {
        nexus_schemas::ALL.iter().map(|(id, _)| *id).collect()
    }
    fn capabilities(&self) -> Vec<&'static str> {
        vec!["login_gate", "edge_status", "backhaul_faults", "events"]
    }
    fn handle(
        &mut self,
        op: &str,
        req: &serde_json::Value,
    ) -> Option<Result<serde_json::Value, String>> {
        use serde_json::json;
        let num = |k: &str| req.get(k).and_then(serde_json::Value::as_f64);
        let mut s = self.shared.lock().unwrap();
        Some(match op {
            "login_gate" => login_gate(req),
            "edge_status" => Ok(json!({"status": s.monitor.status().as_str()})),
            "cut_backhaul" => {
                s.link.connected = false;
                Ok(json!({}))
            }
            "restore_backhaul" => {
                s.link.connected = true;
                Ok(json!({}))
            }
            "set_loss" => match num("pct") {
                Some(p) if (0.0..=100.0).contains(&p) => {
                    s.link.loss_pct = p;
                    Ok(json!({}))
                }
                other => Err(format!("pct must be 0-100, got {other:?}")),
            },
            "set_latency" => match num("ms") {
                Some(ms) if ms >= 0.0 => {
                    s.link.latency_ms = ms;
                    Ok(json!({}))
                }
                other => Err(format!("ms must be >= 0, got {other:?}")),
            },
            // Failure case 1: the probe itself stops reporting.
            "pause_link_probe" => {
                s.probe_paused = req
                    .get("paused")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true);
                Ok(json!({}))
            }
            // Hands over every event raised since the last call, oldest first.
            "events" => Ok(json!({"events": std::mem::take(&mut s.events)})),
            _ => return None,
        })
    }
}

/// E-4 (#61): the edge link monitor, driven by a test link in harness builds.
///
/// The probe that measures the real backhaul (production) is a follow-up; the decision
/// logic it will feed is the same `nexus_link_monitor::LinkMonitor` used here.
#[cfg(feature = "harness")]
mod link {
    use nexus_link_monitor::{
        health_event, Change, LinkMonitor, NodeFigures, Sample, Status, Thresholds,
    };
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant, SystemTime};

    pub const NODE_ID: &str = "edge-a";
    pub const REGION: &str = "TEST";
    /// Probe period. 5 ms keeps a full cut well inside the 100 ms islanding limit.
    pub const TICK: Duration = Duration::from_millis(5);

    pub struct Shared {
        pub link: Sample,
        pub probe_paused: bool,
        pub monitor: LinkMonitor,
        pub events: Vec<Value>,
        pub stop: bool,
    }

    impl Shared {
        pub fn new() -> Self {
            Self {
                link: Sample::GOOD,
                probe_paused: false,
                monitor: LinkMonitor::new(Thresholds::default(), 0),
                events: Vec::new(),
                stop: false,
            }
        }
    }

    pub fn spawn_monitor(
        shared: Arc<Mutex<Shared>>,
        started: Instant,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || loop {
            std::thread::sleep(TICK);
            let now_ms = started.elapsed().as_millis() as u64;
            let mut s = shared.lock().unwrap();
            if s.stop {
                return;
            }
            let sample = (!s.probe_paused).then_some(s.link);
            if let Some(c) = s.monitor.tick(now_ms, sample) {
                record(&mut s.events, &c);
            }
        })
    }

    fn record(events: &mut Vec<Value>, c: &Change) {
        let t = c.at_ms;
        if c.to == Status::Isolated {
            events
                .push(json!({"kind": "islanding_triggered", "t_ms": t, "cause": c.cause.as_str()}));
        }
        let figures = NodeFigures {
            // Not measured in harness builds yet; real figures come with the production probe.
            cpu_utilization_pct: 0.0,
            memory_utilization_pct: 0.0,
            // Fail closed until device posture (E-6) is wired into the edge.
            hsm_attestation_valid: false,
            predicted_failure_probability_1h: 0.0,
        };
        let stamp = nexus_security::access::rfc3339_utc(SystemTime::now());
        let payload = health_event(NODE_ID, REGION, &stamp, c.to, c.sample, figures);
        events.push(
            json!({"kind": "health", "t_ms": t, "status": c.to.as_str(), "payload": payload}),
        );
        events.push(json!({"kind": "status", "t_ms": t, "status": c.to.as_str(),
                           "from": c.from.as_str(), "cause": c.cause.as_str()}));
        if let Some(a) = c.alert {
            let level = match a {
                nexus_link_monitor::Alert::Caution => "CAUTION",
                nexus_link_monitor::Alert::Warning => "WARNING",
            };
            events.push(json!({"kind": "alert", "t_ms": t, "level": level,
                               "message": format!("{NODE_ID} {} ({})", c.to.as_str(), c.cause.as_str())}));
        }
    }
}

/// A-2: ask the real sign-in gate to decide one attempt for a given link state.
#[cfg(feature = "harness")]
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

/// Production build: the harness channel does not exist, so refuse and exit (fail closed).
#[cfg(not(feature = "harness"))]
fn run_harness() -> ExitCode {
    eprintln!("nexus-edge: --harness is not available in this build (test builds only)");
    ExitCode::from(2)
}
