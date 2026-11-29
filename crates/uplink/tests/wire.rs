//! WIRE-1 (#303) acceptance tests: the sender and intake the shipped binaries run, against a
//! real mTLS NATS server and the SoftHSM2 key store.
//!
//! Needs `NAD_PKCS11_MODULE`, `NAD_TOKEN_LABEL`, `SOFTHSM_USER_PIN` and `nats-server`. Locally
//! without them the tests print a skip line; **in CI (`CI=true`) anything missing is a failure.**
//! All tracks are synthetic (G-2 R-3).
//!
//! | Acceptance criterion | Test |
//! |---|---|
//! | edge sends sealed tracks over mTLS NATS; the core opens them | `sealed_tracks_sent_by_the_edge_are_opened_by_the_core` |
//! | tampered, replayed, foreign, out-of-date refused and audited | `bad_messages_on_the_bus_are_refused_and_audited` |
//! | another edge's subject refused | `bad_messages_on_the_bus_are_refused_and_audited` |
//! | replay on rejoin in order, no duplicates or gaps | `replay_on_rejoin_arrives_in_order_without_duplicates_or_gaps` |
//! | no access rule loosened (mTLS only) | `no_plain_text_or_foreign_certificate_reaches_the_bus` |

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nexus_bus::TlsFiles;
use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
use nexus_track_link::{seal, LinkKeys, Receiver};
use nexus_uplink::{BusConfig, Intake, Sender, SharedStore, UplinkError};
use serde_json::{json, Value};

static TOKEN_LOCK: Mutex<()> = Mutex::new(());

fn open_store(who: &str) -> SharedStore {
    let cfg = KeyStoreConfig::from_env().unwrap();
    let pin = pin_from_env("SOFTHSM_USER_PIN").unwrap();
    Arc::new(Mutex::new(
        KeyStore::open(&cfg, &pin, who, &mut |e| panic!("audit: {e}")).unwrap(),
    ))
}

fn ready() -> Option<(std::sync::MutexGuard<'static, ()>, PathBuf)> {
    let guard = TOKEN_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let bin = std::env::var_os("NATS_SERVER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("nats-server"));
    let nats = Command::new(&bin)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let store = KeyStoreConfig::from_env().is_ok() && pin_from_env("SOFTHSM_USER_PIN").is_ok();
    match (nats, store) {
        (true, true) => Some((guard, bin)),
        _ if std::env::var_os("CI").is_some() => {
            panic!("CI must run the WIRE-1 tests: nats-server or key store settings missing")
        }
        _ => {
            eprintln!("skipping WIRE-1 test locally: nats-server or key store not configured");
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
        "EDGE-US-W{}-{:02}",
        (b'A' + (std::process::id() % 26) as u8) as char,
        n % 100
    )
}

fn key_id() -> String {
    format!("w{}", now_ms() % 1_000_000_000)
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

/// A synthetic `telemetry.track.v2` message, numbered `n`.
fn track(edge: &str, ms: u64, n: u64) -> Value {
    json!({
        "schema_version": "2.0.0",
        "event_id": uuid_v7(ms, n),
        "timestamp_utc": "2026-11-29T12:00:00.000Z",
        "edge_node_id": edge,
        "track_id": format!("{edge}-T{n:05}"),
        "classification": "UNKNOWN",
        "iff_squawk": "1200",
        "kinematics": {
            "latitude_deg": 32.9, "longitude_deg": -97.04, "altitude_baro_ft": 3500.0,
            "altitude_geo_ft": null, "ground_speed_kts": 180.0, "heading_deg": 90.0,
            "vertical_rate_fpm": 0.0,
        },
        "sensor_fusion": {
            "source_count": 1, "confidence_score": 0.9,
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

/// One mTLS-only NATS server (verify: true) and certificates from a fresh test CA.
struct Bus {
    child: Child,
    dir: PathBuf,
    url: String,
    port: u16,
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Bus {
    fn start(bin: &Path) -> Bus {
        let port = nexus_test_net::free_port();
        let dir = std::env::temp_dir().join(format!("nad-wire1-{}-{port}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pki = nexus_test_pki::TestPki::generate().unwrap();
        pki.write_to(&dir).unwrap();
        for (name, cn) in [
            ("server", "core-hub"),
            ("core", "core-01"),
            ("edge", "edge-01"),
        ] {
            let c = pki.issue_service_cert(name, cn).unwrap();
            write(&dir, &format!("{name}.cert.pem"), &c.cert_pem);
            write(&dir, &format!("{name}.key.pem"), &c.key_pem);
        }
        let name = nexus_test_net::unique_name("nad-wire1");
        let d = dir.display();
        let conf = write(
            &dir,
            "server.conf",
            &format!(
                "server_name: {name}\nlisten: 127.0.0.1:{port}\ntls {{ cert_file: \"{d}/server.cert.pem\", \
                 key_file: \"{d}/server.key.pem\", ca_file: \"{d}/ca.cert.pem\", verify: true, timeout: 2 }}\n"
            ),
        );
        let mut child = Command::new(bin)
            .arg("-c")
            .arg(&conf)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let up = nexus_test_net::wait_nats(&mut child, port, &name, Duration::from_secs(10));
        let bus = Bus {
            child,
            dir,
            url: format!("tls://127.0.0.1:{port}"),
            port,
        };
        up.expect("nats-server started");
        bus
    }

    fn cfg(&self, who: &str) -> BusConfig {
        BusConfig {
            url: self.url.clone(),
            tls: TlsFiles {
                ca: self.dir.join("ca.cert.pem"),
                cert: self.dir.join(format!("{who}.cert.pem")),
                key: self.dir.join(format!("{who}.key.pem")),
            },
        }
    }
}

/// The core: an intake trusting `trusted`, with accepted tracks and audits on channels.
fn core(
    bus: &Bus,
    store: &SharedStore,
    trusted: &[(&str, &str)],
) -> (Intake, mpsc::Receiver<Value>, mpsc::Receiver<Value>) {
    let mut receiver = Receiver::default();
    for (e, k) in trusted {
        receiver.trust(LinkKeys::load(&store.lock().unwrap(), e, k).unwrap());
    }
    let store = store.clone();
    let (tt, tr) = mpsc::channel();
    let (at, ar) = mpsc::channel();
    let intake = Intake::start(
        &bus.cfg("core"),
        store,
        receiver,
        2,
        move |t| {
            let _ = tt.send(t);
        },
        move |a| {
            let _ = at.send(a);
        },
        |_| {},
    )
    .expect("core intake starts over mTLS");
    (intake, tr, ar)
}

fn take(rx: &mpsc::Receiver<Value>, n: usize) -> Vec<Value> {
    let end = Instant::now() + Duration::from_secs(10);
    let mut out = vec![];
    while out.len() < n {
        let left = end.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(v) => out.push(v),
            Err(_) => panic!("only {} of {n} arrived", out.len()),
        }
    }
    out
}

fn ids(tracks: &[Value]) -> Vec<String> {
    tracks
        .iter()
        .map(|t| t["track_id"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn sealed_tracks_sent_by_the_edge_are_opened_by_the_core() {
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::start(&bin);
    let (e, k) = (edge(1), key_id());
    let shared = open_store("wire1");
    let st = shared.clone();
    let keys = LinkKeys::generate(&st.lock().unwrap(), &e, &k).unwrap();
    let (intake, tracks, audits) = core(&bus, &shared, &[(&e, &k)]);

    let mut sender = Sender::connect(&bus.cfg("edge"), &e).expect("edge connects over mTLS");
    let t = now_ms();
    let sent: Vec<Value> = (1..=5).map(|n| track(&e, t, n)).collect();
    for m in &sent {
        sender
            .send_track(&st.lock().unwrap(), &keys, m.clone())
            .unwrap();
    }
    assert_eq!(sender.sent(), 5);

    let got = take(&tracks, 5);
    for (g, s) in got.iter().zip(&sent) {
        let mut g = g.clone();
        assert!(g["signature_hmac"].is_string(), "signed in the key store");
        g["signature_hmac"] = Value::Null;
        assert_eq!(&g, s, "the core opened exactly what the edge sent");
    }
    assert!(audits.recv_timeout(Duration::from_millis(200)).is_err());
    let c = intake.counts();
    assert_eq!((c.received, c.accepted, c.refused), (5, 5, 0));
    let done = intake.stop();
    assert_eq!(done.accepted, 5);
    keys.destroy(&st.lock().unwrap()).unwrap();
}

#[test]
fn bad_messages_on_the_bus_are_refused_and_audited() {
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::start(&bin);
    let (e, k) = (edge(2), key_id());
    let (other, ok) = (edge(3), key_id());
    let (foreign, fk) = (edge(4), key_id());
    let shared = open_store("wire1");
    let st = shared.clone();
    let keys = LinkKeys::generate(&st.lock().unwrap(), &e, &k).unwrap();
    let other_keys = LinkKeys::generate(&st.lock().unwrap(), &other, &ok).unwrap();
    let foreign_keys = LinkKeys::generate(&st.lock().unwrap(), &foreign, &fk).unwrap();
    // The core trusts e and other; foreign is not one of ours.
    let (intake, tracks, audits) = core(&bus, &shared, &[(&e, &k), (&other, &ok)]);

    let t = now_ms();
    let env = |keys: &LinkKeys, m: Value| seal(&st.lock().unwrap(), keys, m).unwrap().to_string();
    let good = env(&keys, track(&e, t, 1));
    let mut tampered: Value = serde_json::from_str(&env(&keys, track(&e, t, 2))).unwrap();
    let s = tampered["sealed"].as_str().unwrap().to_string();
    let flip = if s.as_bytes()[20] == b'A' { "B" } else { "A" };
    tampered["sealed"] = json!(format!("{}{flip}{}", &s[..20], &s[21..]));
    let old = env(&keys, track(&e, t - 80 * 3_600_000, 3)); // older than 73 h
    let foreign_env = env(&foreign_keys, track(&foreign, t, 4));
    let others_on_my_subject = env(&other_keys, track(&other, t, 5));

    let mut sender = Sender::connect(&bus.cfg("edge"), &e).unwrap();
    let mut foreign_sender = Sender::connect(&bus.cfg("edge"), &foreign).unwrap();
    sender
        .replay([
            good.clone().into_bytes(),
            tampered.to_string().into_bytes(),
            good.into_bytes(), // replayed
            old.into_bytes(),
            others_on_my_subject.into_bytes(), // other edge's track on e's subject
        ])
        .unwrap();
    foreign_sender.replay([foreign_env.into_bytes()]).unwrap();

    assert_eq!(ids(&take(&tracks, 1)), vec![format!("{e}-T00001")]);
    let audits = take(&audits, 5);
    let mut why: Vec<String> = audits
        .iter()
        .map(|a| {
            assert_eq!(a["decision"], "DENY", "{a}");
            assert_eq!(a["automated_response_taken"], "MESSAGE_DROPPED", "{a}");
            a["threat_indicators"][0].as_str().unwrap().to_string()
        })
        .collect();
    why.sort();
    let mut want: Vec<String> = [
        "BAD_TAG",
        "REPLAYED",
        "TOO_OLD",
        "EDGE_MISMATCH",
        "UNKNOWN_EDGE",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    want.sort();
    assert_eq!(why, want);
    let text = audits.iter().map(Value::to_string).collect::<String>();
    assert!(
        !text.contains("T00005") && !text.contains("sealed"),
        "no payload in an audit"
    );
    let c = intake.counts();
    assert_eq!((c.received, c.accepted, c.refused), (6, 1, 5));
    drop(intake);
    for k in [keys, other_keys, foreign_keys] {
        k.destroy(&st.lock().unwrap()).unwrap();
    }
}

#[test]
fn replay_on_rejoin_arrives_in_order_without_duplicates_or_gaps() {
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::start(&bin);
    let (e, k) = (edge(5), key_id());
    let shared = open_store("wire1");
    let st = shared.clone();
    let keys = LinkKeys::generate(&st.lock().unwrap(), &e, &k).unwrap();
    let (intake, tracks, audits) = core(&bus, &shared, &[(&e, &k)]);

    // What the N-5 buffer holds after an isolation: 300 sealed messages, oldest first.
    let t = now_ms() - 3_600_000;
    let buffer: Vec<Vec<u8>> = (1..=300)
        .map(|n| {
            seal(&st.lock().unwrap(), &keys, track(&e, t + n, n))
                .unwrap()
                .to_string()
                .into_bytes()
        })
        .collect();
    let mut sender = Sender::connect(&bus.cfg("edge"), &e).unwrap();
    // The link drops after 200 are confirmed; on the next rejoin the edge resends from 151,
    // because it could not be sure about the last batch.
    assert_eq!(sender.replay(buffer[..200].to_vec()).unwrap(), 200);
    assert_eq!(sender.replay(buffer[150..].to_vec()).unwrap(), 150);

    let got = ids(&take(&tracks, 300));
    let want: Vec<String> = (1..=300).map(|n| format!("{e}-T{n:05}")).collect();
    assert_eq!(got, want, "every buffered track once, in order");
    let dups = take(&audits, 50);
    assert!(dups.iter().all(|a| a["threat_indicators"][0] == "REPLAYED"));
    assert!(tracks.recv_timeout(Duration::from_millis(300)).is_err());
    let c = intake.counts();
    assert_eq!((c.received, c.accepted, c.refused), (350, 300, 50));
    drop(intake);
    keys.destroy(&st.lock().unwrap()).unwrap();
}

#[test]
fn no_plain_text_or_foreign_certificate_reaches_the_bus() {
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::start(&bin);
    // Plain text to the same server: refused.
    let mut plain = bus.cfg("edge");
    plain.url = format!("nats://127.0.0.1:{}", bus.port);
    assert!(matches!(
        Sender::connect(&plain, &edge(6)),
        Err(UplinkError::Connect(_))
    ));
    // A certificate from another CA: refused by the server.
    let dir = bus.dir.join("other");
    std::fs::create_dir_all(&dir).unwrap();
    let pki = nexus_test_pki::TestPki::generate().unwrap();
    let c = pki.issue_service_cert("edge", "edge-99").unwrap();
    let mut wrong = bus.cfg("edge");
    wrong.tls.cert = write(&dir, "edge.cert.pem", &c.cert_pem);
    wrong.tls.key = write(&dir, "edge.key.pem", &c.key_pem);
    assert!(matches!(
        Sender::connect(&wrong, &edge(6)),
        Err(UplinkError::Connect(_))
    ));
    // The right certificate still works.
    assert!(Sender::connect(&bus.cfg("edge"), &edge(6)).is_ok());
}

/// SC-2 (#313): an intake whose messages are older than 1 s when opened, for 3 s, reports it is
/// behind (Caution) once, and reports catching up; never silent. Old-stamped batches stand in
/// for a backlog (the scale run in `tests/scale.rs` shows the real intake keeps up).
#[test]
fn falling_behind_is_reported_once_and_catching_up_is_logged() {
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::start(&bin);
    let shared = open_store("wire1");
    let st = shared.clone();
    let (e, k) = (edge(7), key_id());
    let keys = LinkKeys::generate(&st.lock().unwrap(), &e, &k).unwrap();
    let mut receiver = Receiver::default();
    receiver.trust(LinkKeys::load(&st.lock().unwrap(), &e, &k).unwrap());
    let (stx, srx) = mpsc::channel();
    let delivered = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let d2 = delivered.clone();
    let intake = Intake::start(
        &bus.cfg("core"),
        shared.clone(),
        receiver,
        2,
        move |_| {
            d2.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        },
        |a| panic!("refused: {a}"),
        move |s| {
            let _ = stx.send(s);
        },
    )
    .unwrap();
    let mut sender = Sender::connect(&bus.cfg("edge"), &e).unwrap();
    let mut n = 0u64;
    let mut send = |lag_ms: u64, sender: &mut Sender| {
        let t = now_ms() - lag_ms;
        n += 1;
        let tracks = (0..5).map(|i| track(&e, t, n * 10 + i)).collect();
        sender
            .send_batch(&st.lock().unwrap(), &keys, &uuid_v7(t, 1 << 30 | n), tracks)
            .map_err(|(e, _)| e)
            .unwrap();
    };
    // 4.5 s of batches that are 1.5 s old when they arrive.
    for _ in 0..45 {
        send(1_500, &mut sender);
        std::thread::sleep(Duration::from_millis(100));
    }
    let behind = srx
        .recv_timeout(Duration::from_secs(2))
        .expect("behind reported");
    assert_eq!(behind["event"], "intake_behind");
    assert_eq!(behind["level"], "CAUTION");
    assert!(behind["message"].as_str().unwrap().contains("behind"));
    assert!(intake.counts().behind);
    assert!(srx.try_recv().is_err(), "reported once, not per message");
    // Fresh again.
    for _ in 0..5 {
        send(0, &mut sender);
        std::thread::sleep(Duration::from_millis(100));
    }
    let back = srx
        .recv_timeout(Duration::from_secs(2))
        .expect("catching up reported");
    assert_eq!(back["event"], "intake_caught_up");
    let c = intake.counts();
    assert!(!c.behind);
    assert_eq!((c.accepted, c.tracks, c.refused), (50, 250, 0));
    assert_eq!(
        delivered.load(std::sync::atomic::Ordering::Relaxed),
        250,
        "every track of every batch handed on, not just counted"
    );
    drop(intake);
    keys.destroy(&st.lock().unwrap()).unwrap();
}
