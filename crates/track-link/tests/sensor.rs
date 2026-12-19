//! FD-4 (#471) acceptance tests: `sensor.health.v1` on `nad.sensor.<edge>`, opened at the core
//! with the N-4 checks; anything else refused (`EDGE_MISMATCH` for the wrong edge, ADR-014).
//!
//! Needs the SoftHSM2 token like the N-4 tests (CI sets it; locally they print a skip line).

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
use nexus_track_link::sensor::{seal_sensor_health, sensor_subject, SENSOR_ENVELOPE};
use nexus_track_link::{seal_batch, LinkKeys, Receiver, Refusal, SealError};
use serde_json::{json, Value};

static TOKEN_LOCK: Mutex<()> = Mutex::new(());

fn store() -> Option<(std::sync::MutexGuard<'static, ()>, KeyStore)> {
    let guard = TOKEN_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    match (KeyStoreConfig::from_env(), pin_from_env("SOFTHSM_USER_PIN")) {
        (Ok(cfg), Ok(pin)) => {
            let s = KeyStore::open(&cfg, &pin, "fd4-test", &mut |e| panic!("audit: {e}")).unwrap();
            Some((guard, s))
        }
        _ if std::env::var_os("CI").is_some() => panic!("CI must run the FD-4 key store tests"),
        _ => {
            eprintln!("skipping FD-4 test locally: key store not configured");
            None
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn edge(n: u32) -> String {
    format!(
        "EDGE-US-S{}-{:02}",
        (b'A' + (std::process::id() % 26) as u8) as char,
        n % 100
    )
}

fn key_id() -> String {
    format!("s{}", now_ms() % 1_000_000_000)
}

fn uuid_v7(ms: u64, n: u64) -> String {
    let h = format!("{ms:012x}");
    format!(
        "{}-{}-7{:03x}-8{:03x}-{:012x}",
        &h[0..8],
        &h[8..12],
        n & 0xfff,
        (n >> 12) & 0xfff,
        n
    )
}

fn health(edge_id: &str, id: &str) -> Value {
    json!({
        "schema_version": "1.0.0",
        "message_id": id,
        "timestamp_utc": "2026-12-19T12:00:00Z",
        "edge_id": edge_id,
        "sensor": {"sac": 0, "sic": 1, "name": "RADAR-1", "kind": "RADAR"},
        "status": "WARNING",
        "radar": {"release": "NOGO", "turning": true, "rotation_period_s": 4.0, "last_north_marker_age_ms": 100,
                  "overloads": [], "monitoring_disconnected": false, "jamming_strobes": [], "message_counts": []},
        "feed": {"reports_per_s": 12.0, "baseline_per_s": 12.0, "longest_gap_ms": 100, "delay_ms": 40.0,
                 "late": false, "thin": false, "silent": false},
    })
}

fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

fn keys(store: &KeyStore, edge_id: &str) -> LinkKeys {
    LinkKeys::generate(store, edge_id, &key_id()).unwrap()
}

#[test]
fn sensor_health_is_sealed_and_opened_with_the_n4_checks() {
    let Some((_g, st)) = store() else { return };
    let e = edge(1);
    let k = keys(&st, &e);
    let mut core = Receiver::default();
    core.trust(k.clone());
    let t = now_ms();
    let env = seal_sensor_health(&st, &k, &health(&e, &uuid_v7(t, 1))).unwrap();
    assert_eq!(env["envelope"], SENSOR_ENVELOPE);
    let mut audits = Vec::new();
    let got = core
        .open_sensor_from(&st, &sensor_subject(&e), &bytes(&env), t, &mut |a| {
            audits.push(a)
        })
        .unwrap();
    assert_eq!(got["radar"]["release"], "NOGO");
    assert!(audits.is_empty());

    // Replay of the same message: refused.
    let r = core.open_sensor_from(&st, &sensor_subject(&e), &bytes(&env), t, &mut |a| {
        audits.push(a)
    });
    assert_eq!(r.unwrap_err(), Refusal::Replayed);
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0]["action"], "SENSOR_HEALTH_RECEIVE");
    k.destroy(&st).unwrap();
}

#[test]
fn the_wrong_edge_is_refused_as_edge_mismatch() {
    let Some((_g, st)) = store() else { return };
    let (a, b) = (edge(2), edge(3));
    let (ka, kb) = (keys(&st, &a), keys(&st, &b));
    let mut core = Receiver::default();
    core.trust(ka.clone());
    core.trust(kb.clone());
    let t = now_ms();
    let mut audits = Vec::new();

    // Edge A posting on edge B's subject.
    let env = seal_sensor_health(&st, &ka, &health(&a, &uuid_v7(t, 2))).unwrap();
    let r = core.open_sensor_from(&st, &sensor_subject(&b), &bytes(&env), t, &mut |x| {
        audits.push(x)
    });
    assert_eq!(r.unwrap_err(), Refusal::EdgeMismatch);
    assert_eq!(
        audits[0]["threat_indicators"][0], "EDGE_MISMATCH",
        "{}",
        audits[0]
    );

    // Edge A's payload re-labelled as edge B (subject and envelope both say B): the tag breaks.
    let mut moved = env.clone();
    moved["edge_id"] = json!(b);
    moved["key_id"] = json!(kb.key_id);
    let r = core.open_sensor_from(&st, &sensor_subject(&b), &bytes(&moved), t, &mut |x| {
        audits.push(x)
    });
    assert_eq!(r.unwrap_err(), Refusal::BadTag);

    // An edge cannot seal sensor health about another edge.
    assert!(matches!(
        seal_sensor_health(&st, &ka, &health(&b, &uuid_v7(t, 3))),
        Err(SealError::NotOurTrack(_))
    ));
    assert_eq!(core.refused(Refusal::EdgeMismatch), 1);
    ka.destroy(&st).unwrap();
    kb.destroy(&st).unwrap();
}

#[test]
fn anything_else_on_the_sensor_subject_is_refused() {
    let Some((_g, st)) = store() else { return };
    let e = edge(4);
    let k = keys(&st, &e);
    let mut core = Receiver::default();
    core.trust(k.clone());
    let t = now_ms();
    let mut sink = |_a: Value| {};
    let subj = sensor_subject(&e);

    // A track batch is not sensor health, and relabelling it does not help (AAD differs).
    let batch = seal_batch(&st, &k, &uuid_v7(t, 4), Vec::new()).unwrap();
    assert_eq!(
        core.open_sensor_from(&st, &subj, &bytes(&batch), t, &mut sink)
            .unwrap_err(),
        Refusal::MalformedEnvelope
    );
    let mut relabelled = batch.clone();
    relabelled["envelope"] = json!(SENSOR_ENVELOPE);
    assert_eq!(
        core.open_sensor_from(&st, &subj, &bytes(&relabelled), t, &mut sink)
            .unwrap_err(),
        Refusal::BadTag
    );

    // A message missing a required field, or of another schema version.
    let mut missing = health(&e, &uuid_v7(t, 5));
    missing.as_object_mut().unwrap().remove("feed");
    let env = seal_sensor_health(&st, &k, &missing).unwrap();
    assert_eq!(
        core.open_sensor_from(&st, &subj, &bytes(&env), t, &mut sink)
            .unwrap_err(),
        Refusal::MalformedMessage
    );
    let mut v2 = health(&e, &uuid_v7(t, 6));
    v2["schema_version"] = json!("2.0.0");
    let env = seal_sensor_health(&st, &k, &v2).unwrap();
    assert_eq!(
        core.open_sensor_from(&st, &subj, &bytes(&env), t, &mut sink)
            .unwrap_err(),
        Refusal::MalformedMessage
    );

    // Too old, and from the future.
    let old = seal_sensor_health(&st, &k, &health(&e, &uuid_v7(t - 74 * 3_600_000, 7))).unwrap();
    assert_eq!(
        core.open_sensor_from(&st, &subj, &bytes(&old), t, &mut sink)
            .unwrap_err(),
        Refusal::TooOld
    );
    let future = seal_sensor_health(&st, &k, &health(&e, &uuid_v7(t + 60_000, 8))).unwrap();
    assert_eq!(
        core.open_sensor_from(&st, &subj, &bytes(&future), t, &mut sink)
            .unwrap_err(),
        Refusal::FromFuture
    );

    // An edge the core does not trust.
    let stranger = edge(5);
    let ks = keys(&st, &stranger);
    let env = seal_sensor_health(&st, &ks, &health(&stranger, &uuid_v7(t, 9))).unwrap();
    assert_eq!(
        core.open_sensor_from(&st, &sensor_subject(&stranger), &bytes(&env), t, &mut sink)
            .unwrap_err(),
        Refusal::UnknownEdge
    );
    k.destroy(&st).unwrap();
    ks.destroy(&st).unwrap();
}
