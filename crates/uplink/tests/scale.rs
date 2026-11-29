//! SC-2 (#313): the core intake at the maximum — ten edges, 750 tracks each, 10 updates a
//! second (7,500 tracks, 75,000 track messages a second), over a real mTLS NATS server and the
//! SoftHSM2 key store. Each edge sends one sealed batch per update (Product Owner, 2026-11-29).
//!
//! Every batch is sealed ahead and stamped with the moment it is due, then sent on schedule:
//! one machine cannot be ten edges and the core at once, so the run measures the core side.
//!
//! **Release build only** (`cargo test --release -p nexus-uplink --test scale -- --ignored`):
//! a debug build measures the compiler, not the design. Synthetic tracks only (G-2 R-3).
//! Results go to `test-harness/evidence/sc2-intake.json` when `NAD_EVIDENCE_DIR` is set.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nexus_bus::TlsFiles;
use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
use nexus_track_link::{LinkKeys, Receiver};
use nexus_uplink::{BusConfig, Intake, Sender};
use serde_json::{json, Value};

const EDGES: usize = 10;
const PER_EDGE: usize = 750;
const HZ: u64 = 10;
const SECONDS: u64 = 10;
/// Batches are sealed before the run starts, stamped with the time each will be sent, so the
/// run measures the core intake and the bus, not this test's own sealing.
const PREPARE_MS: u64 = 25_000;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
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

fn track(edge: &str, ms: u64, n: u64, i: usize) -> Value {
    json!({
        "schema_version": "2.0.0",
        "event_id": uuid_v7(ms, n),
        "timestamp_utc": "2026-11-29T12:00:00.000Z",
        "edge_node_id": edge,
        "track_id": format!("{edge}-T{i:05}"),
        "classification": "UNKNOWN",
        "iff_squawk": "1200",
        "kinematics": {
            "latitude_deg": 32.9 + i as f64 * 1e-4, "longitude_deg": -97.04, "altitude_baro_ft": 3500.0,
            "altitude_geo_ft": null, "ground_speed_kts": 180.0, "heading_deg": 90.0,
            "vertical_rate_fpm": 0.0,
        },
        "sensor_fusion": {
            "source_count": 2, "confidence_score": 0.9,
            "covariance_m2": [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0],
        },
        "signature_hmac": null,
    })
}

fn write(dir: &Path, name: &str, contents: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, contents).unwrap();
    p
}

struct Server(Child, PathBuf);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

#[test]
#[ignore = "SC-2 scale run: release build, --ignored"]
fn ten_edges_at_750_tracks_and_10_hz_are_opened_without_falling_behind() {
    let bin = std::env::var_os("NATS_SERVER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("nats-server"));
    let (Ok(cfg), Ok(pin)) = (KeyStoreConfig::from_env(), pin_from_env("SOFTHSM_USER_PIN")) else {
        panic!("the SC-2 scale run needs the key store settings");
    };
    if cfg!(debug_assertions) {
        panic!("run the SC-2 scale test in a release build");
    }
    let store = Arc::new(Mutex::new(
        KeyStore::open(&cfg, &pin, "sc2-scale", &mut |e| panic!("audit: {e}")).unwrap(),
    ));

    // One mTLS-only server; certificates from a fresh test CA.
    let port = nexus_test_net::free_port();
    let dir = std::env::temp_dir().join(format!("nad-sc2-{}-{port}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pki = nexus_test_pki::TestPki::generate().unwrap();
    pki.write_to(&dir).unwrap();
    for (name, cn) in [
        ("server", "core-hub"),
        ("core", "core-01"),
        ("edge", "edge"),
    ] {
        let c = pki.issue_service_cert(name, cn).unwrap();
        write(&dir, &format!("{name}.cert.pem"), &c.cert_pem);
        write(&dir, &format!("{name}.key.pem"), &c.key_pem);
    }
    let name = nexus_test_net::unique_name("nad-sc2");
    let d = dir.display();
    write(
        &dir,
        "server.conf",
        &format!(
            "server_name: {name}\nlisten: 127.0.0.1:{port}\nmax_payload: 8MB\ntls {{ cert_file: \"{d}/server.cert.pem\", \
             key_file: \"{d}/server.key.pem\", ca_file: \"{d}/ca.cert.pem\", verify: true, timeout: 2 }}\n"
        ),
    );
    let mut child = Command::new(&bin)
        .arg("-c")
        .arg(dir.join("server.conf"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    nexus_test_net::wait_nats(&mut child, port, &name, Duration::from_secs(10)).unwrap();
    let _server = Server(child, dir.clone());
    let bus = |who: &str| BusConfig {
        url: format!("tls://127.0.0.1:{port}"),
        tls: TlsFiles {
            ca: dir.join("ca.cert.pem"),
            cert: dir.join(format!("{who}.cert.pem")),
            key: dir.join(format!("{who}.key.pem")),
        },
    };

    // Ten edges' keys, trusted by the core.
    let run = now_ms() % 1_000_000;
    let edges: Vec<(String, LinkKeys)> = (0..EDGES)
        .map(|i| {
            let e = format!("EDGE-SC2-{run}-{i:02}");
            let k = LinkKeys::generate(&store.lock().unwrap(), &e, "s1").unwrap();
            (e, k)
        })
        .collect();
    let mut receiver = Receiver::default();
    for (_, k) in &edges {
        receiver.trust(k.clone());
    }
    let tracks = Arc::new(AtomicU64::new(0));
    let statuses = Arc::new(Mutex::new(Vec::new()));
    let (t2, s2) = (tracks.clone(), statuses.clone());
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get());
    let intake = Intake::start(
        &bus("core"),
        store.clone(),
        receiver,
        workers,
        move |_| {
            t2.fetch_add(1, Ordering::Relaxed);
        },
        |a| panic!("refused: {a}"),
        move |s| s2.lock().unwrap().push(s),
    )
    .unwrap();

    // Ten edges' batches, sealed ahead and stamped with the time each is due.
    let period_ms = 1_000 / HZ;
    let start_ms = now_ms() + PREPARE_MS;
    let prepared: Vec<Vec<(u64, Vec<u8>)>> = edges
        .iter()
        .enumerate()
        .map(|(i, (e, keys))| {
            (0..SECONDS * HZ)
                .map(|u| {
                    // Spread the edges over the period, as independent sites would be.
                    let due = start_ms + u * period_ms + i as u64 * period_ms / EDGES as u64;
                    let batch: Vec<Value> = (0..PER_EDGE)
                        .map(|t| track(e, due, u * PER_EDGE as u64 + t as u64, t))
                        .collect();
                    let g = store.lock().unwrap();
                    let env =
                        nexus_track_link::seal_batch(&g, keys, &uuid_v7(due, 1 << 40 | u), batch)
                            .unwrap()
                            .to_string()
                            .into_bytes();
                    (due, env)
                })
                .collect()
        })
        .collect();
    assert!(
        now_ms() < start_ms,
        "sealing ahead took longer than {PREPARE_MS} ms"
    );
    let late = Arc::new(AtomicU64::new(0));
    let senders: Vec<_> = edges
        .iter()
        .zip(prepared)
        .map(|((e, _), batches)| {
            let (e, late) = (e.clone(), late.clone());
            let cfg = bus("edge");
            std::thread::spawn(move || {
                let mut s = Sender::connect(&cfg, &e).unwrap();
                for (due, env) in batches {
                    let now = now_ms();
                    if now < due {
                        std::thread::sleep(Duration::from_millis(due - now));
                    } else if now - due > period_ms {
                        late.fetch_add(1, Ordering::Relaxed);
                    }
                    s.replay([env]).unwrap();
                }
            })
        })
        .collect();
    while now_ms() < start_ms {
        std::thread::sleep(Duration::from_millis(20));
    }

    // Sample the intake once a second while it runs.
    let mut samples = vec![];
    let expected = (EDGES * PER_EDGE) as u64 * HZ * SECONDS;
    let deadline = Instant::now() + Duration::from_secs(SECONDS + 15);
    while tracks.load(Ordering::Relaxed) < expected && Instant::now() < deadline {
        std::thread::sleep(Duration::from_secs(1));
        let c = intake.counts();
        samples.push(json!({"tracks": c.tracks, "backlog": c.backlog, "lag_ms_p50": c.lag_ms_p50,
                            "lag_ms_p99": c.lag_ms_p99, "lag_ms_max": c.lag_ms_max, "behind": c.behind}));
    }
    for s in senders {
        s.join().unwrap();
    }
    std::thread::sleep(Duration::from_millis(500));
    let done = intake.stop();
    let lag_max = samples
        .iter()
        .filter_map(|s| s["lag_ms_max"].as_u64())
        .max()
        .unwrap_or(0);
    let lag_p99 = samples
        .iter()
        .filter_map(|s| s["lag_ms_p99"].as_u64())
        .max()
        .unwrap_or(0);
    let evidence = json!({
        "case": "SC-2", "edges": EDGES, "tracks_per_edge": PER_EDGE, "hz": HZ, "seconds": SECONDS,
        "cpus": workers, "build": "release",
        "tracks_expected": expected, "tracks_accepted": done.tracks,
        "envelopes": done.received, "refused": done.refused,
        "backlog_max": done.backlog_max, "lag_ms_worst_p99": lag_p99, "lag_ms_max": lag_max,
        "sender_late_updates": late.load(Ordering::Relaxed),
        "behind_events": statuses.lock().unwrap().clone(),
        "per_second": samples,
    });
    eprintln!("{evidence}");
    if let Some(d) = std::env::var_os("NAD_EVIDENCE_DIR") {
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(Path::new(&d).join("sc2-intake.json"), evidence.to_string()).unwrap();
    }
    for (_, k) in edges {
        k.destroy(&store.lock().unwrap()).unwrap();
    }
    assert_eq!(done.tracks, expected, "every track opened, none lost");
    assert_eq!(done.refused, 0);
    assert_eq!(
        done.received,
        (EDGES as u64) * HZ * SECONDS,
        "one envelope per edge update"
    );
    assert!(
        !done.behind && statuses.lock().unwrap().is_empty(),
        "never fell behind"
    );
    // The story asks for lag measured and recorded (above), and falling behind reported. The
    // bound here is the "behind" rule itself: no second's p99 reaches the 3 s it takes to count
    // as behind. On a 2-core host running ten senders, the bus and the core together, the worst
    // second's p99 ranged from 46 ms to 1.1 s over 12 runs (host contention), median ~140 ms.
    assert!(
        lag_p99 < nexus_uplink::BEHIND_FOR_MS,
        "worst second's p99 lag {lag_p99} ms"
    );
}
