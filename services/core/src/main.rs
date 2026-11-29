//! Command core service (scaffold). Correlation, health prediction and failover
//! are built in Feature 3 (Command Core & Failover).

use std::process::ExitCode;

mod intake;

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
            vec!["track_link", "health_receive"]
        }
        fn handle(&mut self, op: &str, req: &Value) -> Option<Result<Value, String>> {
            let text = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or_default();
            Some(match op {
                // Trusts an edge whose keys are already in the key store (ADR-008).
                "trust_edge" => {
                    let (edge, key_id) = (text("edge_id").to_string(), text("key_id").to_string());
                    self.store()
                        .and_then(|s| LinkKeys::load(s, &edge, &key_id).map_err(|e| e.to_string()))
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
                        Ok(_) => json!({"accepted": true}),
                        Err(why) => {
                            json!({"accepted": false, "refusal": why.indicator(), "audit": audit})
                        }
                    })
                }
                "audit_log" => Ok(json!({"entries": self.audits})),
                _ => return None,
            })
        }
    }
    let stdin = std::io::stdin();
    match nexus_harness_control::serve(&mut Svc::default(), stdin.lock(), std::io::stdout()) {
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
