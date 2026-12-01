//! WIRE-1 (#303): the shipped core's track intake over the mTLS bus.
//!
//! `nexus-core run` reads its settings from the environment only, loads its signed mode (OP-1,
//! `NAD_MODE_CONFIG` and `NAD_MODE_KEY`), opens the key store, trusts the edges named in
//! `NAD_TRUSTED_EDGES` with **that mode's** link keys (keys already loaded by the key ceremony,
//! ADR-008; a training core never holds operational keys, so the two never connect),
//! subscribes to `nad.track.*` and opens every envelope with the N-4 checks. It writes one JSON
//! line per event to standard output (the core's own security log comes with Feature 3):
//!
//! ```text
//! {"event":"node_mode","mode":"OPERATIONAL","audit":{…NODE_MODE, set_by…}}
//! {"event":"intake_started","mode":"OPERATIONAL","trusted_edges":2}
//! {"event":"track_accepted","edge_node_id":"EDGE-…","track_id":"…","event_id":"…"}
//! {"event":"track_refused","audit":{…security.audit.v1, decision DENY…}}
//! {"event":"intake_counts","received":…,"accepted":…,"refused":…}   (every 10 s)
//! ```
//!
//! Fails closed: a missing or unsigned mode, a missing setting, a key store that will not open or
//! an edge whose keys (for this mode) are not in the store stops the core before it subscribes ("refused to start"). Nothing secret is
//! printed: tracks are reported by id only, refusals by their audit event.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
use nexus_node_mode::Mode;
use nexus_track_link::{LinkKeys, Receiver};
use nexus_uplink::{BusConfig, Intake, SharedStore};
use serde_json::{json, Value};

/// The core's node id in its signed mode configuration (OP-1).
pub const CORE_NODE_ID: &str = "CORE-01";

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
    mode: Mode,
    bus: BusConfig,
    store: SharedStore,
    receiver: Receiver,
    edges: usize,
}

/// Everything before the first subscription; any error here means the core does not start.
fn prepare() -> Result<Ready, String> {
    let mode = nexus_node_mode::load(
        std::env::var("NAD_MODE_CONFIG").ok().as_deref(),
        std::env::var("NAD_MODE_KEY").ok().as_deref(),
        CORE_NODE_ID,
    )
    .map_err(|e| format!("{e} ({})", e.code()))?;
    line(json!({
        "event": "node_mode",
        "mode": mode.mode.as_str(),
        "audit": nexus_security::access::audit_event(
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
        ),
    }));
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
        let keys = LinkKeys::load_in(&store, mode.mode, edge, key_id).map_err(|e| {
            format!(
                "EDGE_KEYS_MISSING: {edge} key {key_id} ({} keys): {e}",
                mode.mode.as_str()
            )
        })?;
        receiver.trust(keys);
    }
    Ok(Ready {
        mode: mode.mode,
        bus,
        store: Arc::new(Mutex::new(store)),
        receiver,
        edges: edges.len(),
    })
}

/// Runs until the process is stopped. Returns only if the core could not start.
pub fn run() -> Result<(), String> {
    let Ready {
        mode,
        bus,
        store,
        receiver,
        edges: n,
    } = prepare()?;
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get());
    // CORR-1: one system track per aircraft across edges. Its local frame is centred on
    // NAD_CORE_REF_LAT/NAD_CORE_REF_LON, or on the first accepted track.
    let fixed_ref = match (
        std::env::var("NAD_CORE_REF_LAT")
            .ok()
            .and_then(|v| v.parse::<f64>().ok()),
        std::env::var("NAD_CORE_REF_LON")
            .ok()
            .and_then(|v| v.parse::<f64>().ok()),
    ) {
        (Some(a), Some(b)) => Some((a, b)),
        _ => None,
    };
    let picture: Arc<Mutex<Option<nexus_system_picture::Picture>>> = Arc::new(Mutex::new(
        fixed_ref.map(|(a, b)| nexus_system_picture::Picture::new(a, b)),
    ));
    let pic = picture.clone();
    let intake = Intake::start(
        &bus,
        store,
        receiver,
        workers,
        move |t| {
            let system = {
                let mut g = pic.lock().unwrap_or_else(|e| e.into_inner());
                let p = g.get_or_insert_with(|| {
                    let k = &t["kinematics"];
                    nexus_system_picture::Picture::new(
                        k["latitude_deg"].as_f64().unwrap_or(0.0),
                        k["longitude_deg"].as_f64().unwrap_or(0.0),
                    )
                });
                p.update(&t).ok()
            };
            line(json!({
                "event": "track_accepted",
                "edge_node_id": t["edge_node_id"],
                "track_id": t["track_id"],
                "event_id": t["event_id"],
                "system_track": system.map(|id| format!("SYS-{id:06}")),
            }))
        },
        |a| line(json!({"event": "track_refused", "audit": a})),
        // SC-2: falling behind is a Caution, and catching up is logged; never silent.
        line,
    )
    .map_err(|e| e.to_string())?;
    line(json!({"event": "intake_started", "mode": mode.as_str(), "trusted_edges": n}));
    loop {
        std::thread::sleep(COUNTS_EVERY);
        let c = intake.counts();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let (system_tracks, joined, split) = {
            let mut g = picture.lock().unwrap_or_else(|e| e.into_inner());
            match g.as_mut() {
                Some(p) => {
                    p.tick(now);
                    (p.len(), p.counts.joined, p.counts.split)
                }
                None => (0, 0, 0),
            }
        };
        line(
            json!({"event": "system_picture", "system_tracks": system_tracks,
                    "joined": joined, "split": split}),
        );
        line(json!({"event": "intake_counts", "received": c.received,
                    "accepted": c.accepted, "refused": c.refused, "tracks": c.tracks,
                    "backlog": c.backlog, "backlog_max": c.backlog_max,
                    "lag_ms_p50": c.lag_ms_p50, "lag_ms_p99": c.lag_ms_p99,
                    "lag_ms_max": c.lag_ms_max, "behind": c.behind}));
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
