//! Command core service (scaffold). Correlation, health prediction and failover
//! are built in Feature 3 (Command Core & Failover).

use std::process::ExitCode;

mod intake;
// C-7: the failover panel and controls, served from the core (harness builds until the core
// runs as a service with its failover node).
#[cfg(feature = "harness")]
mod console;

fn main() -> ExitCode {
    let harness = std::env::args().skip(1).any(|a| a == "--harness");
    if harness {
        return run_harness();
    }
    // WIRE-1 (#303): the shipped core's track intake over the mTLS bus.
    if std::env::args().nth(1).as_deref() == Some("run") {
        return match intake::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("nexus-core: refused to start: {e}");
                ExitCode::FAILURE
            }
        };
    }
    println!("nexus-core scaffold — schemas available:");
    for (id, _) in nexus_schemas::ALL {
        println!("  {id}");
    }
    ExitCode::SUCCESS
}

/// Test-only control channel (F-5). Present only in builds with `--features harness`.
#[cfg(feature = "harness")]
fn run_harness() -> ExitCode {
    use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
    use nexus_track_link::{LinkKeys, Receiver, Refusal};
    use serde_json::{json, Value};

    /// OP-1: the core's node id in its mode configuration.
    const CORE_NODE_ID: &str = "CORE-01";

    /// N-4: the core's side of the track link. The key store opens on first use (settings and
    /// PIN from the environment only); refusals are audited as security.audit.v1 events, kept
    /// here until the core has its own security log (Feature 3).
    #[derive(Default)]
    struct Svc {
        store: Option<KeyStore>,
        receiver: Receiver,
        audits: Vec<Value>,
        /// N-10: health messages from the edges.
        health: nexus_node_health::HealthReceiver,
        /// OP-1: this core's mode. It trusts only edges keyed for the same mode.
        mode: Option<nexus_node_mode::Mode>,
        /// PM-6: FR-2.2 inference and the 4.3 gate, when an approved model is configured.
        forecast: Option<nexus_health_forecast::CoreHealth>,
        /// PM-6: every gate evaluation, logged (G-5).
        predictions: Vec<Value>,
        /// CORE-3: this core's failover node (two cores over the state store, ADR-017).
        failover: Option<std::sync::Arc<nexus_core_state::node::Node>>,
        /// C-7: this core's console port, when started with `NAD_CONSOLE_LISTEN`.
        console_port: Option<u16>,
        core_id: String,
        written: u64,
    }

    impl Svc {
        fn store(&mut self) -> Result<&KeyStore, String> {
            if self.store.is_none() {
                let cfg = KeyStoreConfig::from_env().map_err(|e| e.to_string())?;
                let pin = pin_from_env("SOFTHSM_USER_PIN").map_err(|e| e.to_string())?;
                let audits = &mut self.audits;
                let store = KeyStore::open(&cfg, &pin, "core", &mut |e| audits.push(e))
                    .map_err(|e| e.to_string())?;
                self.store = Some(store);
            }
            Ok(self.store.as_ref().expect("opened above"))
        }
    }

    impl nexus_harness_control::Service for Svc {
        fn name(&self) -> &'static str {
            "nexus-core"
        }
        fn schema_ids(&self) -> Vec<&'static str> {
            nexus_schemas::ALL.iter().map(|(id, _)| *id).collect()
        }
        fn capabilities(&self) -> Vec<&'static str> {
            vec![
                "track_link",
                "health_receive",
                "node_mode",
                "health_forecast",
                "core_failover",
                "predictive_failover",
                "controlled_failback",
                "failover_console",
            ]
        }
        fn handle(&mut self, op: &str, req: &Value) -> Option<Result<Value, String>> {
            let text = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or_default();
            Some(match op {
                // Trusts an edge whose keys are already in the key store (ADR-008). OP-1: only
                // keys of this core's own mode are ever looked for, so a node of the other
                // mode cannot be trusted: its keys are simply not there for this core.
                "core_mode" => Ok(json!({"mode": self.mode.map(|m| m.as_str())})),
                "trust_edge" => {
                    let (edge, key_id) = (text("edge_id").to_string(), text("key_id").to_string());
                    let mode = self.mode.expect("set at start");
                    self.store()
                        .and_then(|s| {
                            LinkKeys::load_in(s, mode, &edge, &key_id).map_err(|e| e.to_string())
                        })
                        .map(|keys| {
                            self.receiver.trust(keys);
                            json!({"edge_id": edge, "key_id": key_id})
                        })
                }
                // One envelope exactly as it came off the bus (a JSON string), or as a value.
                "receive_track" => {
                    let bytes = match req.get("envelope") {
                        Some(Value::String(s)) => s.clone().into_bytes(),
                        Some(v) => v.to_string().into_bytes(),
                        None => return Some(Err("no envelope".into())),
                    };
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64;
                    if let Err(e) = self.store() {
                        return Some(Err(e));
                    }
                    let Svc {
                        store,
                        receiver,
                        audits,
                        ..
                    } = self;
                    let store = store.as_ref().expect("opened above");
                    let mut audit = None;
                    match receiver.open(store, &bytes, now, &mut |e| audit = Some(e)) {
                        Ok(track) => Ok(json!({"accepted": true, "track": track})),
                        Err(why) => {
                            audits.extend(audit.clone());
                            Ok(json!({"accepted": false, "refusal": why.code(), "audit": audit}))
                        }
                    }
                }
                "track_link_counts" => {
                    let codes = [
                        Refusal::MalformedEnvelope,
                        Refusal::UnknownEdge,
                        Refusal::UnknownKey,
                        Refusal::BadTag,
                        Refusal::MalformedMessage,
                        Refusal::BadSignature,
                        Refusal::EdgeMismatch,
                        Refusal::Replayed,
                        Refusal::TooOld,
                        Refusal::FromFuture,
                    ];
                    let refused: serde_json::Map<String, Value> = codes
                        .iter()
                        .map(|r| (r.code().to_string(), json!(self.receiver.refused(*r))))
                        .collect();
                    Ok(json!({"accepted": self.receiver.accepted(), "refused": refused}))
                }
                // N-10: a node the core knows, and one health message as it came off the bus.
                "know_node" => {
                    self.health.know(text("node_id"));
                    Ok(json!({}))
                }
                "receive_health" => {
                    let bytes = match req.get("message") {
                        Some(Value::String(s)) => s.clone().into_bytes(),
                        Some(v) => v.to_string().into_bytes(),
                        None => return Some(Err("no message".into())),
                    };
                    let mut audit = None;
                    let r = self
                        .health
                        .accept(&bytes, std::time::SystemTime::now(), &mut |e| {
                            audit = Some(e)
                        });
                    self.audits.extend(audit.clone());
                    Ok(match r {
                        Ok(v) => {
                            // PM-6: score it, fill the prediction, run the gate, log it.
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_millis() as u64;
                            match self.forecast.as_mut() {
                                Some(f) => {
                                    let o = f.observe(&v, now);
                                    self.predictions.extend(o.record.clone());
                                    json!({"accepted": true, "score": o.score,
                                           "decision": o.decision.as_str(),
                                           "message": o.message})
                                }
                                None => json!({"accepted": true}),
                            }
                        }
                        Err(why) => {
                            json!({"accepted": false, "refusal": why.indicator(), "audit": audit})
                        }
                    })
                }
                "audit_log" => Ok(json!({"entries": self.audits})),
                "health_predictions" => Ok(json!({
                    "model": self.forecast.as_ref().map(|f| json!({
                        "name": f.model().name, "version": f.model().version,
                        "sha256": f.model().sha256})),
                    "entries": self.predictions,
                })),
                // CORE-3: join the two-core pair. The store's servers are given by the harness
                // (loopback; production connects with mutual TLS, `nexus_bus::connect_cluster`).
                "failover_start" => {
                    let urls: Vec<String> = req["urls"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|u| u.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    let cfg = nexus_core_state::node::NodeConfig {
                        core_id: text("core_id").to_string(),
                        peer_id: text("peer_id").to_string(),
                        primary: req["primary"].as_bool().unwrap_or(false),
                        clock_origin_unix_ms: req["clock_origin_unix_ms"].as_f64().unwrap_or(0.0),
                        failback_stable_ms: req["failback_stable_ms"]
                            .as_u64()
                            .unwrap_or(nexus_core_state::node::FAILBACK_STABLE_MS),
                    };
                    self.core_id = cfg.core_id.clone();
                    let node = std::sync::Arc::new(nexus_core_state::node::Node::start(
                        cfg,
                        move || async move {
                            let addrs = urls
                                .iter()
                                .map(|u| u.parse::<nexus_bus::async_nats::ServerAddr>())
                                .collect::<Result<Vec<_>, _>>()
                                .map_err(|e| e.to_string())?;
                            nexus_bus::async_nats::ConnectOptions::new()
                                .retain_servers_order()
                                .connect(addrs)
                                .await
                                .map_err(|e| e.to_string())
                        },
                    ));
                    // C-7: the console's failover panel, if this core serves a console.
                    let console = crate::console::start(node.clone());
                    self.failover = Some(node);
                    console.map(|port| {
                        self.console_port = port;
                        json!({})
                    })
                }
                "failover_console" => Ok(json!({"port": self.console_port})),
                "failover_status" => match &self.failover {
                    Some(n) => Ok(
                        json!({"role": n.role().map(|r| r.as_str()), "ready": n.ready(),
                                         "pending": n.pending(), "acked": n.acked().len(),
                                         "now_ms": n.now_ms()}),
                    ),
                    None => Err("failover not started".into()),
                },
                // Queues n writes and waits (up to wait_ms) until each is acknowledged or a
                // rejection names one. Returns how many of these n were acknowledged.
                "core_write" => match &self.failover {
                    Some(node) => {
                        let n = req["n"].as_u64().unwrap_or(1);
                        let wait = req["wait_ms"].as_u64().unwrap_or(2_500);
                        let mut ids = std::collections::HashSet::new();
                        for _ in 0..n {
                            self.written += 1;
                            let id = format!("{}-w{:07}", self.core_id, self.written);
                            if node.write("track", "T1", &id, b"{}".to_vec()).is_ok() {
                                ids.insert(id);
                            }
                        }
                        let deadline =
                            std::time::Instant::now() + std::time::Duration::from_millis(wait);
                        loop {
                            let acked: std::collections::HashSet<String> =
                                node.acked().into_iter().collect();
                            let done = ids.iter().filter(|i| acked.contains(*i)).count();
                            if done == ids.len()
                                || node.has_event_for("write_rejected", &ids)
                                || std::time::Instant::now() > deadline
                            {
                                break Ok(json!({"acked": done}));
                            }
                            std::thread::sleep(std::time::Duration::from_millis(2));
                        }
                    }
                    None => Err("failover not started".into()),
                },
                "core_acked" => match &self.failover {
                    Some(n) => Ok(json!({"ids": n.acked()})),
                    None => Err("failover not started".into()),
                },
                "core_stored" => match &self.failover {
                    Some(n) => n
                        .stored_ids(std::time::Duration::from_secs(10))
                        .map(|ids| json!({"ids": ids})),
                    None => Err("failover not started".into()),
                },
                "core_events" => match &self.failover {
                    Some(n) => Ok(json!({"events": n.drain_events()})),
                    None => Ok(json!({"events": []})),
                },
                "session_open" => match &self.failover {
                    Some(n) => n
                        .open_session(text("token"), text("operator"))
                        .map(|_| json!({})),
                    None => Err("failover not started".into()),
                },
                // CORE-4: the active core's predicted failure score, its metrics, and the
                // operator's "Fail over now".
                "predicted_score" => match &self.failover {
                    Some(n) => {
                        n.set_predicted_score(req["score"].as_f64().unwrap_or(0.0));
                        Ok(json!({}))
                    }
                    None => Err("failover not started".into()),
                },
                "core_metric" => match &self.failover {
                    Some(n) => {
                        n.set_metric(text("metric"), req["value"].as_f64().unwrap_or(0.0));
                        Ok(json!({}))
                    }
                    None => Err("failover not started".into()),
                },
                "fail_over_now" => match &self.failover {
                    Some(n) => {
                        n.fail_over_now(text("principal"));
                        Ok(json!({}))
                    }
                    None => Err("failover not started".into()),
                },
                "core_failback" => match &self.failover {
                    Some(n) => Ok(match n.failback(text("principal"), text("role")) {
                        Ok(()) => json!({"accepted": true}),
                        Err(why) => json!({"accepted": false, "reason": why}),
                    }),
                    None => Err("failover not started".into()),
                },
                "core_resynced" => match &self.failover {
                    Some(n) => Ok(json!({"resynced": n.resynced(),
                                          "peer_resynced": n.peer_resynced()})),
                    None => Err("failover not started".into()),
                },
                "session_valid" => match &self.failover {
                    Some(n) => Ok(json!({"valid": n.session_valid(text("token"))})),
                    None => Err("failover not started".into()),
                },
                _ => return None,
            })
        }
    }
    // OP-1: one mode, from signed configuration, or the core does not start (fail closed).
    let mode = match nexus_node_mode::load(
        std::env::var("NAD_MODE_CONFIG").ok().as_deref(),
        std::env::var("NAD_MODE_KEY").ok().as_deref(),
        CORE_NODE_ID,
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("nexus-core: refused to start: {e} ({})", e.code());
            return ExitCode::FAILURE;
        }
    };
    let mut svc = Svc {
        mode: Some(mode.mode),
        ..Svc::default()
    };
    // PM-6: the approved health model (G-5): its file and the digest the registry approved. A
    // file with any other digest is refused and audited; the core runs on, scoring nothing
    // (predicted_failure_probability_1h stays null), so a bad model never decides a failover.
    if let Ok(path) = std::env::var("NAD_HEALTH_MODEL") {
        let approved = std::env::var("NAD_HEALTH_MODEL_SHA256").unwrap_or_default();
        let loaded = std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|b| {
                nexus_health_forecast::Model::load(&b, &approved).map_err(|e| e.code().to_string())
            });
        match loaded {
            Ok(m) => svc.forecast = Some(nexus_health_forecast::CoreHealth::new(m)),
            Err(code) => svc
                .audits
                .push(json!({"kind": "health_model_refused", "code": code})),
        }
    }
    svc.audits.push(nexus_security::access::audit_event(
        &nexus_security::access::LoginRequest {
            principal: mode.set_by.clone(),
            role: "configuration".into(),
            local: true,
            device_fingerprint: CORE_NODE_ID.into(),
            source_ip: "configuration".into(),
        },
        "NODE_MODE",
        &format!("{CORE_NODE_ID}/mode"),
        nexus_security::access::Decision::Allow,
        &[],
        &format!(
            "{CORE_NODE_ID} runs in {} mode, set by {} (signed configuration issued {})",
            mode.mode, mode.set_by, mode.issued_utc
        ),
        std::time::SystemTime::now(),
    ));
    let stdin = std::io::stdin();
    match nexus_harness_control::serve(&mut svc, stdin.lock(), std::io::stdout()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nexus-core: harness channel failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Production build: the harness channel does not exist, so refuse and exit (fail closed).
#[cfg(not(feature = "harness"))]
fn run_harness() -> ExitCode {
    eprintln!("nexus-core: --harness is not available in this build (test builds only)");
    ExitCode::from(2)
}
