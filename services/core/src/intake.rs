//! WIRE-1 (#303): the shipped core's track intake over the mTLS bus.
//!
//! `nexus-core run` reads its settings from the environment only, opens the key store, trusts
//! the edges named in `NAD_TRUSTED_EDGES` (keys already loaded by the key ceremony, ADR-008),
//! subscribes to `nad.track.*` and opens every envelope with the N-4 checks. It writes one JSON
//! line per event to standard output (the core's own security log comes with Feature 3):
//!
//! ```text
//! {"event":"intake_started","trusted_edges":2}
//! {"event":"track_accepted","edge_node_id":"EDGE-…","track_id":"…","event_id":"…"}
//! {"event":"track_refused","audit":{…security.audit.v1, decision DENY…}}
//! {"event":"intake_counts","received":…,"accepted":…,"refused":…}   (every 10 s)
//! ```
//!
//! Fails closed: a missing setting, a key store that will not open or an edge whose keys are not
//! in the store stops the core before it subscribes ("refused to start"). Nothing secret is
//! printed: tracks are reported by id only, refusals by their audit event.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
use nexus_track_link::{LinkKeys, Receiver};
use nexus_uplink::{BusConfig, Intake, SharedStore};
use serde_json::{json, Value};

/// How often the running core reports its counts.
const COUNTS_EVERY: Duration = Duration::from_secs(10);

/// `EDGE-ID:key-id[,EDGE-ID:key-id…]` → pairs. Empty or malformed is an error, never "trust all".
pub fn trusted_edges(text: &str) -> Result<Vec<(String, String)>, String> {
    let pairs: Vec<(String, String)> = text
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|p| match p.split_once(':') {
            Some((e, k)) if !e.trim().is_empty() && !k.trim().is_empty() => {
                Ok((e.trim().to_string(), k.trim().to_string()))
            }
            _ => Err(format!(
                "TRUSTED_EDGES_MALFORMED: {p:?} is not EDGE-ID:key-id"
            )),
        })
        .collect::<Result<_, _>>()?;
    if pairs.is_empty() {
        return Err("TRUSTED_EDGES_MISSING: NAD_TRUSTED_EDGES names no edge".into());
    }
    Ok(pairs)
}

fn line(v: Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{v}");
    let _ = out.flush();
}

/// What the core needs before it subscribes.
struct Ready {
    bus: BusConfig,
    store: SharedStore,
    receiver: Receiver,
    edges: usize,
}

/// Everything before the first subscription; any error here means the core does not start.
fn prepare() -> Result<Ready, String> {
    let bus = BusConfig::from_env().map_err(|e| e.to_string())?;
    let edges = trusted_edges(&std::env::var("NAD_TRUSTED_EDGES").unwrap_or_default())?;
    let cfg = KeyStoreConfig::from_env().map_err(|e| e.to_string())?;
    let pin = pin_from_env("SOFTHSM_USER_PIN").map_err(|e| e.to_string())?;
    let store = KeyStore::open(&cfg, &pin, "core", &mut |e| {
        line(json!({"event": "key_store_audit", "audit": e}))
    })
    .map_err(|e| e.to_string())?;
    let mut receiver = Receiver::default();
    for (edge, key_id) in &edges {
        let keys = LinkKeys::load(&store, edge, key_id)
            .map_err(|e| format!("EDGE_KEYS_MISSING: {edge} key {key_id}: {e}"))?;
        receiver.trust(keys);
    }
    Ok(Ready {
        bus,
        store: Arc::new(Mutex::new(store)),
        receiver,
        edges: edges.len(),
    })
}

/// Runs until the process is stopped. Returns only if the core could not start.
pub fn run() -> Result<(), String> {
    let Ready {
        bus,
        store,
        receiver,
        edges: n,
    } = prepare()?;
    let intake = Intake::start(
        &bus,
        store,
        receiver,
        |t| {
            line(json!({
                "event": "track_accepted",
                "edge_node_id": t["edge_node_id"],
                "track_id": t["track_id"],
                "event_id": t["event_id"],
            }))
        },
        |a| line(json!({"event": "track_refused", "audit": a})),
    )
    .map_err(|e| e.to_string())?;
    line(json!({"event": "intake_started", "trusted_edges": n}));
    loop {
        std::thread::sleep(COUNTS_EVERY);
        let c = intake.counts();
        line(json!({"event": "intake_counts", "received": c.received,
                    "accepted": c.accepted, "refused": c.refused}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_edges_must_be_named_one_by_one() {
        assert_eq!(
            trusted_edges("EDGE-A:k1, EDGE-B:k2").unwrap(),
            vec![
                ("EDGE-A".into(), "k1".into()),
                ("EDGE-B".into(), "k2".into())
            ]
        );
        assert!(trusted_edges("")
            .unwrap_err()
            .starts_with("TRUSTED_EDGES_MISSING"));
        assert!(trusted_edges(" , ")
            .unwrap_err()
            .starts_with("TRUSTED_EDGES_MISSING"));
        for bad in ["*", "EDGE-A", "EDGE-A:", ":k1", "EDGE-A:k1,EDGE-B"] {
            assert!(
                trusted_edges(bad)
                    .unwrap_err()
                    .starts_with("TRUSTED_EDGES_MALFORMED"),
                "{bad}"
            );
        }
    }
}
