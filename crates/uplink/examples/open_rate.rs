//! SC-2 (#313) sizing: how fast the key store seals and opens track messages, one per call.
//! Run: `cargo run --release -p nexus-uplink --example open_rate` with the key store settings.
use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
use nexus_track_link::{seal, LinkKeys, Receiver};
use serde_json::json;
use std::time::Instant;
fn main() {
    let cfg = KeyStoreConfig::from_env().unwrap();
    let pin = pin_from_env("SOFTHSM_USER_PIN").unwrap();
    let st = KeyStore::open(&cfg, &pin, "bench", &mut |_| {}).unwrap();
    let e = format!("EDGE-BENCH-{}", std::process::id());
    let keys = LinkKeys::generate(&st, &e, "b1").unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let n = 3000u64;
    let t = Instant::now();
    let envs: Vec<Vec<u8>> = (0..n).map(|i| {
        let h = format!("{now:012x}");
        let id = format!("{}-{}-7{:03x}-8{:03x}-{:012x}", &h[0..8], &h[8..12], i & 0xfff, (i >> 12) & 0xfff, i);
        seal(&st, &keys, json!({"schema_version":"2.0.0","event_id":id,"timestamp_utc":"2026-11-29T12:00:00.000Z",
          "edge_node_id":e,"track_id":format!("{e}-T{i:05}"),"classification":"UNKNOWN","iff_squawk":"1200",
          "kinematics":{"latitude_deg":32.9,"longitude_deg":-97.0,"altitude_baro_ft":3500.0,"altitude_geo_ft":null,
          "ground_speed_kts":180.0,"heading_deg":90.0,"vertical_rate_fpm":0.0},
          "sensor_fusion":{"source_count":1,"confidence_score":0.9,"covariance_m2":[1.0,0.0,0.0,0.0,1.0,0.0,0.0,0.0,1.0]},
          "signature_hmac":null})).unwrap().to_string().into_bytes()
    }).collect();
    let seal_s = t.elapsed().as_secs_f64();
    let mut r = Receiver::default();
    r.trust(LinkKeys::load(&st, &e, "b1").unwrap());
    let t = Instant::now();
    for m in &envs {
        r.open(&st, m, now, &mut |_| {}).unwrap();
    }
    let open_s = t.elapsed().as_secs_f64();
    println!(
        "seal {:.0}/s  open {:.0}/s (one session)",
        n as f64 / seal_s,
        n as f64 / open_s
    );
    keys.destroy(&st).unwrap();
}
