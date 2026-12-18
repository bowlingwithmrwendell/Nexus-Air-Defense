//! WIRE-1 (#303): the **shipped** `nexus-core` binary (a normal build, no harness channel)
//! takes sealed tracks off a real mTLS NATS server, opens them and audits refusals.
//!
//! Needs `nats-server` and the SoftHSM2 key store settings; locally without them the tests print
//! a skip line; in CI (`CI=true`) anything missing is a failure. Synthetic tracks only (G-2 R-3).

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nexus_bus::TlsFiles;
use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
use nexus_node_mode::Mode;
use nexus_track_link::{seal, seal_batch, seal_batch_with_notes, LinkKeys};
use nexus_uplink::{BusConfig, Sender};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{json, Value};

static TOKEN_LOCK: Mutex<()> = Mutex::new(());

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
            panic!("CI must run the WIRE-1 core tests: nats-server or key store settings missing")
        }
        _ => {
            eprintln!("skipping WIRE-1 core test locally: nats-server or key store not configured");
            None
        }
    }
}

fn store() -> KeyStore {
    let cfg = KeyStoreConfig::from_env().unwrap();
    let pin = pin_from_env("SOFTHSM_USER_PIN").unwrap();
    KeyStore::open(&cfg, &pin, "wire1-core-test", &mut |e| panic!("audit: {e}")).unwrap()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn edge(n: u32) -> String {
    format!(
        "EDGE-US-C{}-{:02}",
        (b'A' + (std::process::id() % 26) as u8) as char,
        n % 100
    )
}

fn key_id() -> String {
    format!("c{}", now_ms() % 1_000_000_000)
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

/// The shipped core, started with `run` and the settings given.
struct Core {
    child: Child,
    lines: mpsc::Receiver<Value>,
}

impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read_lines(out: ChildStdout) -> mpsc::Receiver<Value> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for l in BufReader::new(out).lines().map_while(Result::ok) {
            let v = serde_json::from_str(&l).unwrap_or_else(|_| json!({ "raw": l }));
            if tx.send(v).is_err() {
                break;
            }
        }
    });
    rx
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The test's mode signing key (a throwaway; the real one is held by the ceremony, ADR-013).
fn mode_key() -> SigningKey {
    SigningKey::from_slice(&[0x5c; 32]).unwrap()
}

/// A signed mode configuration for `node` in `mode`, written next to the bus files.
fn mode_file(dir: &Path, node: &str, mode: &str, signer: &SigningKey) -> PathBuf {
    let text = json!({"node_id": node, "mode": mode, "set_by": "ops.test",
                      "issued_utc": "2026-11-29T10:00:00Z"})
    .to_string();
    let sig: Signature = signer.sign(text.as_bytes());
    let p = dir.join(format!(
        "mode-{node}-{mode}-{}.json",
        nexus_test_net::free_port()
    ));
    std::fs::write(
        &p,
        json!({"config": text, "signature": hex(sig.to_der().as_bytes())}).to_string(),
    )
    .unwrap();
    p
}

fn core_cmd(cfg: &BusConfig, trusted: &str) -> Command {
    core_cmd_in(cfg, trusted, "OPERATIONAL")
}

fn core_cmd_in(cfg: &BusConfig, trusted: &str, mode: &str) -> Command {
    let dir = cfg.tls.ca.parent().unwrap().to_path_buf();
    let signer = mode_key();
    let mut c = Command::new(env!("CARGO_BIN_EXE_nexus-core"));
    c.arg("run")
        .env("NAD_MODE_CONFIG", mode_file(&dir, "CORE-01", mode, &signer))
        .env("NAD_MODE_KEY", hex(&signer.verifying_key().to_sec1_bytes()))
        .env("NAD_BUS_URL", &cfg.url)
        .env("NAD_BUS_CA", &cfg.tls.ca)
        .env("NAD_BUS_CERT", &cfg.tls.cert)
        .env("NAD_BUS_KEY", &cfg.tls.key)
        .env("NAD_TRUSTED_EDGES", trusted)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

fn start_core(cfg: &BusConfig, trusted: &str) -> Core {
    start(core_cmd(cfg, trusted))
}

fn start(mut cmd: Command) -> Core {
    let mut child = cmd.spawn().unwrap();
    let lines = read_lines(child.stdout.take().unwrap());
    let core = Core { child, lines };
    core.next("intake_started");
    core
}

impl Core {
    /// The next line with this event (other events are skipped).
    fn next(&self, event: &str) -> Value {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let v = self
                .lines
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no {event} from the core"));
            if v["event"] == event {
                return v;
            }
        }
    }
}

#[test]
fn the_shipped_core_opens_sealed_tracks_and_audits_refusals() {
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::start(&bin);
    let st = store();
    let (e, k) = (edge(1), key_id());
    let (foreign, fk) = (edge(2), key_id());
    let keys = LinkKeys::generate(&st, &e, &k).unwrap();
    let foreign_keys = LinkKeys::generate(&st, &foreign, &fk).unwrap();
    let core = start_core(&bus.cfg("core"), &format!("{e}:{k}"));

    let mut sender = Sender::connect(&bus.cfg("edge"), &e).unwrap();
    let t = now_ms();
    for n in 1..=3 {
        sender.send_track(&st, &keys, track(&e, t, n)).unwrap();
    }
    let accepted: Vec<Value> = (0..3).map(|_| core.next("track_accepted")).collect();
    assert_eq!(
        accepted
            .iter()
            .map(|a| a["track_id"].clone())
            .collect::<Vec<_>>(),
        (1..=3)
            .map(|n| json!(format!("{e}-T{n:05}")))
            .collect::<Vec<_>>()
    );
    // Nothing from the track body beyond its ids reaches the log.
    assert!(accepted.iter().all(|a| a.get("kinematics").is_none()));

    // Replayed, then a foreign edge: refused and audited.
    let again = seal(&st, &keys, track(&e, t, 1)).unwrap().to_string();
    sender.replay([again.into_bytes()]).unwrap();
    let r = core.next("track_refused");
    assert_eq!(r["audit"]["decision"], "DENY", "{r}");
    assert_eq!(r["audit"]["threat_indicators"][0], "REPLAYED", "{r}");
    let mut fs = Sender::connect(&bus.cfg("edge"), &foreign).unwrap();
    fs.send_track(&st, &foreign_keys, track(&foreign, t, 9))
        .unwrap();
    let r = core.next("track_refused");
    assert_eq!(r["audit"]["decision"], "DENY", "{r}");
    assert_eq!(r["audit"]["threat_indicators"][0], "UNKNOWN_EDGE", "{r}");
    drop(core);
    keys.destroy(&st).unwrap();
    foreign_keys.destroy(&st).unwrap();
}

fn refused(cmd: &mut Command) -> String {
    // A core that starts after all keeps running: stop it after 10 s and fail, never hang.
    let mut child = cmd.spawn().unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    let running = child.try_wait().unwrap().is_none();
    if running {
        let _ = child.kill();
    }
    let out = child.wait_with_output().unwrap();
    assert!(!running && !out.status.success(), "the core must not start");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(!stdout.contains("intake_started"), "{stdout}");
    String::from_utf8_lossy(&out.stderr).to_string()
}

#[test]
fn the_shipped_core_refuses_to_start_without_safe_settings() {
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::start(&bin);
    let st = store();
    let (e, k) = (edge(3), key_id());
    let keys = LinkKeys::generate(&st, &e, &k).unwrap();
    let ok = bus.cfg("core");
    let good = format!("{e}:{k}");

    let err = refused(&mut core_cmd(&ok, ""));
    assert!(
        err.contains("refused to start: TRUSTED_EDGES_MISSING"),
        "{err}"
    );
    let err = refused(&mut core_cmd(&ok, "*"));
    assert!(err.contains("TRUSTED_EDGES_MALFORMED"), "{err}");
    let err = refused(&mut core_cmd(&ok, &format!("{e}:not-{k}")));
    assert!(err.contains("EDGE_KEYS_MISSING"), "{err}");
    let mut plain = ok.clone();
    plain.url = format!("nats://127.0.0.1:{}", bus.port);
    let err = refused(&mut core_cmd(&plain, &good));
    assert!(err.contains("BUS_NOT_TLS"), "{err}");
    let err = refused(core_cmd(&ok, &good).env_remove("NAD_BUS_CERT"));
    assert!(err.contains("BUS_CONFIG_MISSING: NAD_BUS_CERT"), "{err}");
    let err = refused(core_cmd(&ok, &good).env_remove("SOFTHSM_USER_PIN"));
    assert!(err.contains("refused to start"), "{err}");
    // A certificate from another CA: the bus refuses, so the core does not start.
    let other = nexus_test_pki::TestPki::generate().unwrap();
    let c = other.issue_service_cert("core", "core-99").unwrap();
    let mut wrong = ok.clone();
    wrong.tls.cert = write(&bus.dir, "wrong.cert.pem", &c.cert_pem);
    wrong.tls.key = write(&bus.dir, "wrong.key.pem", &c.key_pem);
    let err = refused(&mut core_cmd(&wrong, &good));
    assert!(err.contains("BUS_CONNECT_FAILED"), "{err}");
    // OP-1: no mode, an unsigned or foreign-signed mode, or another node's mode: no start.
    let err = refused(core_cmd(&ok, &good).env_remove("NAD_MODE_CONFIG"));
    assert!(err.contains("MODE_CONFIG_MISSING"), "{err}");
    let other_signer = SigningKey::from_slice(&[0x77; 32]).unwrap();
    let foreign = mode_file(&bus.dir, "CORE-01", "OPERATIONAL", &other_signer);
    let err = refused(core_cmd(&ok, &good).env("NAD_MODE_CONFIG", &foreign));
    assert!(err.contains("MODE_CONFIG_BAD_SIGNATURE"), "{err}");
    let edge_mode = mode_file(&bus.dir, "EDGE-US-01", "OPERATIONAL", &mode_key());
    let err = refused(core_cmd(&ok, &good).env("NAD_MODE_CONFIG", &edge_mode));
    assert!(err.contains("MODE_CONFIG_OTHER_NODE"), "{err}");
    // A training core holds no operational keys for this edge: it does not start.
    let err = refused(&mut core_cmd_in(&ok, &good, "TRAINING"));
    assert!(
        err.contains("EDGE_KEYS_MISSING") && err.contains("TRAINING"),
        "{err}"
    );
    // With everything right it starts, and says which mode it runs in.
    let core = start_core(&ok, &good);
    drop(core);
    keys.destroy(&st).unwrap();
}

#[test]
fn operational_and_training_never_connect_over_the_bus() {
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::start(&bin);
    let st = store();
    let (e, k) = (edge(4), key_id());
    // The same edge id has keys in both namespaces (as after two ceremonies).
    let op = LinkKeys::generate_in(&st, Mode::Operational, &e, &k).unwrap();
    let tr = LinkKeys::generate_in(&st, Mode::Training, &e, &k).unwrap();
    let core = start_core(&bus.cfg("core"), &format!("{e}:{k}")); // OPERATIONAL
    let mut sender = Sender::connect(&bus.cfg("edge"), &e).unwrap();
    let t = now_ms();
    // A training edge's track reaches the operational core and is refused: wrong keys.
    sender.send_track(&st, &tr, track(&e, t, 1)).unwrap();
    let r = core.next("track_refused");
    assert_eq!(r["audit"]["threat_indicators"][0], "BAD_TAG", "{r}");
    // The operational edge's track is accepted.
    sender.send_track(&st, &op, track(&e, t, 2)).unwrap();
    assert_eq!(
        core.next("track_accepted")["track_id"],
        format!("{e}-T00002")
    );
    drop(core);

    // A training core: the operational track is refused, the training one accepted.
    let core = start(core_cmd_in(
        &bus.cfg("core"),
        &format!("{e}:{k}"),
        "TRAINING",
    ));
    sender.send_track(&st, &op, track(&e, t, 3)).unwrap();
    let r = core.next("track_refused");
    assert_eq!(r["audit"]["threat_indicators"][0], "BAD_TAG", "{r}");
    sender.send_track(&st, &tr, track(&e, t, 4)).unwrap();
    assert_eq!(
        core.next("track_accepted")["track_id"],
        format!("{e}-T00004")
    );
    drop(core);
    op.destroy(&st).unwrap();
    tr.destroy(&st).unwrap();
}

/// CORR-1: the same aircraft from two edges whose coverage overlaps is one system track; a
/// second aircraft is another.
#[test]
fn two_edges_reporting_one_aircraft_give_one_system_track() {
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::start(&bin);
    let st = store();
    let (a, ka) = (edge(1), key_id());
    let (b, kb) = (edge(2), key_id());
    let keys_a = LinkKeys::generate(&st, &a, &ka).unwrap();
    let keys_b = LinkKeys::generate(&st, &b, &kb).unwrap();
    let core = start_core(&bus.cfg("core"), &format!("{a}:{ka},{b}:{kb}"));
    let with_cov = |mut v: Value, lat: f64| {
        v["sensor_fusion"] = json!({"source_count": 1, "confidence_score": 0.9,
            "covariance_matrix_3x3": [30000.0, 0.0, 0.0, 0.0, 30000.0, 0.0, 0.0, 0.0, 900.0]});
        v["kinematics"]["latitude_deg"] = json!(lat);
        v
    };
    let t = now_ms();
    let mut sa = Sender::connect(&bus.cfg("edge"), &a).unwrap();
    let mut sb = Sender::connect(&bus.cfg("edge"), &b).unwrap();
    sa.send_track(&st, &keys_a, with_cov(track(&a, t, 1), 32.9))
        .unwrap();
    let first = core.next("track_accepted");
    sb.send_track(&st, &keys_b, with_cov(track(&b, t, 7), 32.9))
        .unwrap();
    let second = core.next("track_accepted");
    sb.send_track(&st, &keys_b, with_cov(track(&b, t, 8), 33.4))
        .unwrap();
    let third = core.next("track_accepted");
    assert!(first["system_track"].is_string(), "{first}");
    assert_eq!(
        first["system_track"], second["system_track"],
        "same aircraft, two edges"
    );
    assert_ne!(
        first["system_track"], third["system_track"],
        "30 NM away: another aircraft"
    );
    drop(core);
    keys_a.destroy(&st).unwrap();
    keys_b.destroy(&st).unwrap();
}

/// CORE-6 (#367, TC-G-10 no-coverage path, on the shipped core): a site is two edges in
/// `NAD_SITES`. While either edge sends sealed messages (a track, or an empty presence batch)
/// the sector stays LIVE. When both stop, the core logs `site_lost`, then `coverage_gap` for
/// every console within 1 s, a WARNING and a P1, with the site's last track shown stale. The
/// site's own edge speaking again restores coverage.
#[test]
fn the_shipped_core_declares_no_coverage_when_both_edges_of_a_site_go_quiet() {
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::start(&bin);
    let st = store();
    let (a, ka) = (edge(1), key_id());
    let (b, kb) = (edge(2), key_id());
    let keys_a = LinkKeys::generate(&st, &a, &ka).unwrap();
    let keys_b = LinkKeys::generate(&st, &b, &kb).unwrap();
    let mut cmd = core_cmd(&bus.cfg("core"), &format!("{a}:{ka},{b}:{kb}"));
    cmd.env("NAD_SITES", format!("SW-04={a}+{b}"));
    let core = start(cmd);
    let watch = core.next("coverage_watch");
    assert_eq!(watch["sectors"][0]["coverage"], "LIVE", "{watch}");

    let mut sa = Sender::connect(&bus.cfg("edge"), &a).unwrap();
    let mut sb = Sender::connect(&bus.cfg("edge"), &b).unwrap();
    let presence = |keys: &LinkKeys| {
        seal_batch(&st, keys, &uuid_v7(now_ms(), 0), Vec::new())
            .unwrap()
            .to_string()
            .into_bytes()
    };
    // One aircraft, then 3 s of presence from the primary only (the standby is already gone).
    let mut t = track(&a, now_ms(), 1);
    t["sensor_fusion"] = json!({"source_count": 1, "confidence_score": 0.9,
        "covariance_matrix_3x3": [30000.0, 0.0, 0.0, 0.0, 30000.0, 0.0, 0.0, 0.0, 900.0]});
    sa.send_track(&st, &keys_a, t).unwrap();
    let acc = core.next("track_accepted");
    assert!(acc["system_track"].is_string(), "{acc}");
    let quiet_end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < quiet_end {
        sa.replay([presence(&keys_a)]).unwrap();
        std::thread::sleep(Duration::from_millis(250));
    }
    let seen: Vec<Value> = std::iter::from_fn(|| core.lines.try_recv().ok()).collect();
    assert!(
        !seen.iter().any(|v| v["event"] == "site_lost"),
        "presence kept the site live: {seen:?}"
    );

    // The primary stops too.
    let t0 = now_ms();
    let lost = core.next("site_lost");
    let gap = core.next("coverage_gap");
    let (lost_ms, gap_ms) = (
        lost["t_ms"].as_u64().unwrap(),
        gap["t_ms"].as_u64().unwrap(),
    );
    eprintln!(
        "site_lost {} ms after the primary stopped, coverage_gap {} ms after site_lost",
        lost_ms.saturating_sub(t0),
        gap_ms - lost_ms
    );
    assert!(gap_ms - lost_ms <= 1_000, "{lost} {gap}");
    assert!(gap_ms - t0 <= 3_000, "{gap}");
    assert_eq!(gap["sector"], "SW-04");
    assert_eq!(gap["consoles"], "ALL");
    assert_eq!(
        gap["stale_tracks"], 1,
        "the last track is shown stale: {gap}"
    );
    let mut alerts = vec![core.next("alert"), core.next("alert")];
    alerts.sort_by_key(|a| a["priority"].as_str().unwrap_or_default().to_string());
    assert_eq!(alerts[0]["priority"], "P1", "{alerts:?}");
    assert_eq!(alerts[1]["level"], "WARNING", "{alerts:?}");
    assert!(alerts.iter().all(|a| a["code"] == "SECTOR_NO_COVERAGE"));

    // A forged "alive" on the primary's subject (keys the core does not trust) is refused,
    // audited, and changes nothing: only the site's own keys can end the gap.
    let forged_k = key_id();
    let forged = LinkKeys::generate(&st, &a, &forged_k).unwrap();
    sa.replay([presence(&forged)]).unwrap();
    let r = core.next("track_refused");
    assert_eq!(r["audit"]["threat_indicators"][0], "UNKNOWN_KEY", "{r}");
    std::thread::sleep(Duration::from_millis(600));
    let after: Vec<Value> = std::iter::from_fn(|| core.lines.try_recv().ok()).collect();
    assert!(
        !after.iter().any(|v| v["event"] == "coverage_restored"),
        "a refused message restored coverage: {after:?}"
    );
    forged.destroy(&st).unwrap();

    // The standby comes back: coverage restored, with an Advisory.
    sb.replay([presence(&keys_b)]).unwrap();
    let back = core.next("coverage_restored");
    assert_eq!(back["sector"], "SW-04", "{back}");
    let cov = core.next("coverage");
    assert_eq!(cov["sectors"][0]["coverage"], "LIVE", "{cov}");

    drop(core);
    keys_a.destroy(&st).unwrap();
    keys_b.destroy(&st).unwrap();
}

/// CORE-6: a malformed site list, or a site edge the core does not trust, stops the core.
#[test]
fn the_shipped_core_refuses_a_bad_site_list() {
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::start(&bin);
    let st = store();
    let (a, ka) = (edge(3), key_id());
    let keys_a = LinkKeys::generate(&st, &a, &ka).unwrap();
    let trusted = format!("{a}:{ka}");
    let err = refused(core_cmd(&bus.cfg("core"), &trusted).env("NAD_SITES", "SW-04"));
    assert!(err.contains("SITES_MALFORMED"), "{err}");
    let err = refused(
        core_cmd(&bus.cfg("core"), &trusted)
            .env("NAD_SITES", format!("SW-04={a}+EDGE-NOT-TRUSTED")),
    );
    assert!(err.contains("SITE_EDGE_NOT_TRUSTED"), "{err}");
    let err = refused(
        core_cmd(&bus.cfg("core"), &trusted).env("NAD_SITES", format!("SW-04={a};SW-07={a}")),
    );
    assert!(err.contains("EDGE_IN_TWO_SITES"), "{err}");
    keys_a.destroy(&st).unwrap();
}

// ---- RH-4 (#420): neighbours tell the core about re-homing --------------------------------------

/// A signed site configuration (RH-1's form), signed with the test's configuration key.
fn site_file(
    dir: &Path,
    site: &str,
    hosts: &[&str],
    neighbours: &[&str],
    key: &SigningKey,
) -> PathBuf {
    let text = json!({
        "site_id": site, "hosts": hosts, "neighbours": neighbours,
        "sensors": [{"sac": 0, "sic": 1, "kind": "radar", "name": "radar-a", "lat": 32.9,
                     "lon": -97.04, "source": "127.0.0.1:39001"}],
        "set_by": "ops.test", "issued_utc": "2026-12-03T10:00:00Z"})
    .to_string();
    let sig: Signature = key.sign(text.as_bytes());
    let p = dir.join(format!("site-{site}-{}.json", nexus_test_net::free_port()));
    std::fs::write(
        &p,
        json!({"config": text, "signature": hex(sig.to_der().as_bytes())}).to_string(),
    )
    .unwrap();
    p
}

/// The neighbour's note in a sealed batch of its own (N-4), as `nexus-edge` sends it.
fn note_batch(st: &KeyStore, keys: &LinkKeys, n: u64, kind: nexus_rehome::NoteKind) -> Vec<u8> {
    let note = nexus_rehome::Note::new(kind, "SW-04").to_json();
    seal_batch_with_notes(st, keys, &uuid_v7(now_ms(), n), Vec::new(), vec![note])
        .unwrap()
        .to_string()
        .into_bytes()
}

impl Core {
    /// Every line for `ms`.
    fn lines_for(&self, ms: u64) -> Vec<Value> {
        let end = Instant::now() + Duration::from_millis(ms);
        let mut out = Vec::new();
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            if let Ok(v) = self.lines.recv_timeout(left) {
                out.push(v);
            }
        }
        out
    }

    /// Lines up to and including the first `event`.
    fn until(&self, event: &str) -> Vec<Value> {
        let end = Instant::now() + Duration::from_secs(10);
        let mut out = Vec::new();
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let v = self
                .lines
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no {event} from the core: {out:?}"));
            let done = v["event"] == event;
            out.push(v);
            if done {
                return out;
            }
        }
    }
}

fn of<'a>(lines: &'a [Value], event: &str) -> Vec<&'a Value> {
    lines.iter().filter(|v| v["event"] == event).collect()
}

/// The site SW-04 (edges `a`, `b`) with its signed list naming `n1`; `rogue` is trusted but not
/// listed. Returns the core command.
fn rehome_core(bus: &Bus, edges: &[(&str, &str)], a: &str, b: &str, n1: &str) -> Command {
    let trusted = edges
        .iter()
        .map(|(e, k)| format!("{e}:{k}"))
        .collect::<Vec<_>>()
        .join(",");
    let mut cmd = core_cmd(&bus.cfg("core"), &trusted);
    cmd.env("NAD_SITES", format!("SW-04={a}+{b}"));
    let f = site_file(&bus.dir, "SW-04", &[a, b], &[n1], &mode_key());
    cmd.env("NAD_REHOME_SITES", format!("SW-04={}", f.display()));
    cmd
}

/// RH-4 (TC-G-10 neighbour path, on the shipped core): the listed neighbour's `sensors_rehomed`
/// note, inside its sealed batch, makes the lost sector REHOMED with no track shown stale and no
/// NO COVERAGE. While the core still hears the site, the same note changes nothing and is
/// refused when its hold runs out. A trusted edge that is not listed, and a note sealed with
/// keys the core does not trust, are refused and audited and change nothing.
#[test]
fn a_listed_neighbours_rehome_note_moves_a_lost_sector_to_rehomed() {
    use nexus_rehome::NoteKind::SensorsRehomed;
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::start(&bin);
    let st = store();
    let ids: Vec<(String, String)> = (11..15).map(|n| (edge(n), key_id())).collect();
    let keys: Vec<LinkKeys> = ids
        .iter()
        .map(|(e, k)| LinkKeys::generate(&st, e, k).unwrap())
        .collect();
    let (a, b, n1, rogue) = (&ids[0].0, &ids[1].0, &ids[2].0, &ids[3].0);
    let pairs: Vec<(&str, &str)> = ids.iter().map(|(e, k)| (e.as_str(), k.as_str())).collect();
    let core = start(rehome_core(&bus, &pairs, a, b, n1));
    let w = core.until("rehome_notes_watch");
    assert_eq!(
        w.last().unwrap()["sectors"],
        json!([{"sector": "SW-04", "neighbours": [n1]}])
    );
    let mut s: Vec<Sender> = ids
        .iter()
        .map(|(e, _)| Sender::connect(&bus.cfg("edge"), e).unwrap())
        .collect();
    let presence = |k: &LinkKeys, n: u64| {
        seal_batch(&st, k, &uuid_v7(now_ms(), n), Vec::new())
            .unwrap()
            .to_string()
            .into_bytes()
    };
    let mut t = track(a, now_ms(), 1);
    t["sensor_fusion"] = json!({"source_count": 1, "confidence_score": 0.9,
        "covariance_matrix_3x3": [30000.0, 0.0, 0.0, 0.0, 30000.0, 0.0, 0.0, 0.0, 900.0]});
    s[0].send_track(&st, &keys[0], t).unwrap();
    core.next("track_accepted");

    // 1. While the site still speaks: the listed neighbour's note is held, changes nothing, and
    //    is refused when the hold runs out; the unlisted edge's note is refused at once.
    s[2].replay([note_batch(&st, &keys[2], 100, SensorsRehomed)])
        .unwrap();
    s[3].replay([note_batch(&st, &keys[3], 101, SensorsRehomed)])
        .unwrap();
    let mut live = Vec::new();
    for k in 0..8u64 {
        s[0].replay([presence(&keys[0], 200 + k)]).unwrap();
        live.extend(core.lines_for(250));
    }
    let held = of(&live, "rehome_note_held");
    assert_eq!(held.len(), 1, "{live:?}");
    assert_eq!(held[0]["from"], json!(n1));
    let refused: Vec<&Value> = of(&live, "rehome_note_refused");
    let reasons: Vec<(&Value, &Value)> =
        refused.iter().map(|r| (&r["from"], &r["reason"])).collect();
    assert_eq!(
        reasons,
        vec![
            (&json!(rogue), &json!("REHOME_NOTE_NOT_LISTED")),
            (&json!(n1), &json!("REHOME_NOTE_NOT_LOST")),
        ],
        "{live:?}"
    );
    for r in &refused {
        assert_eq!(r["audit"]["decision"], "DENY", "{r}");
        assert_eq!(r["audit"]["action"], "SECTOR_REHOME_NOTE", "{r}");
    }
    assert!(
        of(&live, "sensors_rehomed").is_empty() && of(&live, "site_lost").is_empty(),
        "a note for a LIVE sector changed coverage: {live:?}"
    );

    // 2. The site's edges stop. At once: the unlisted edge, and a note sealed with keys the
    //    core does not trust (on the neighbour's own subject). ~300 ms later the real neighbour.
    let t0 = now_ms();
    let forged = LinkKeys::generate(&st, n1, &key_id()).unwrap();
    s[2].replay([note_batch(&st, &forged, 300, SensorsRehomed)])
        .unwrap();
    s[3].replay([note_batch(&st, &keys[3], 301, SensorsRehomed)])
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    s[2].replay([note_batch(&st, &keys[2], 302, SensorsRehomed)])
        .unwrap();
    let lost = core.until("rehome_note_accepted");
    let rehomed = of(&lost, "sensors_rehomed")[0];
    let site_lost = of(&lost, "site_lost");
    assert_eq!(site_lost.len(), 1, "{lost:?}");
    let forged_refusal = of(&lost, "track_refused");
    assert_eq!(
        forged_refusal[0]["audit"]["threat_indicators"][0], "UNKNOWN_KEY",
        "{lost:?}"
    );
    let refusals = of(&lost, "rehome_note_refused");
    assert_eq!(refusals.len(), 1, "{lost:?}");
    assert_eq!(refusals[0]["reason"], "REHOME_NOTE_NOT_LISTED");
    let acc = of(&lost, "rehome_note_accepted");
    assert_eq!(acc.len(), 1, "{lost:?}");
    assert_eq!(acc[0]["from"], json!(n1));
    assert_eq!(acc[0]["audit"]["decision"], "ALLOW");
    assert_eq!(rehomed["neighbour"], json!(n1));
    // Since #394 (track IDs across a re-home, merged before RH-4): the site's old track stays
    // stale until the neighbour's own track for that aircraft arrives and is matched; this test
    // sends no neighbour track, so the one old track is still shown stale, never live.
    assert_eq!(
        rehomed["stale_tracks"], 1,
        "the old track waits for the neighbour's matching track: {rehomed}"
    );
    let (lost_ms, re_ms) = (
        site_lost[0]["t_ms"].as_u64().unwrap(),
        rehomed["t_ms"].as_u64().unwrap(),
    );
    eprintln!(
        "RH-4 rehome: site_lost {} ms after the edges stopped; REHOMED {} ms after site_lost; \
         note held {} ms",
        lost_ms.saturating_sub(t0),
        re_ms - lost_ms,
        acc[0]["held_ms"]
    );
    assert!(re_ms - lost_ms <= 100, "{lost:?}");
    // Bug #553: when site_lost is published before the note arrives, the core first sends a
    // coverage update saying LOST, then one saying REHOMED. The last one must be REHOMED, and any
    // earlier one in this window may only be LOST.
    let cov: Vec<&Value> = of(&lost, "coverage")
        .into_iter()
        .map(|c| &c["sectors"][0]["coverage"])
        .collect();
    assert_eq!(cov.last().copied(), Some(&json!("REHOMED")), "{lost:?}");
    assert!(
        cov[..cov.len() - 1].iter().all(|c| **c == json!("LOST")),
        "{lost:?}"
    );
    // CORE-6's deadline does not fire on a re-homed sector.
    let after = core.lines_for(1_500);
    assert!(of(&after, "coverage_gap").is_empty(), "{after:?}");

    drop(core);
    forged.destroy(&st).unwrap();
    for k in keys {
        k.destroy(&st).unwrap();
    }
}

/// RH-4 (TC-G-10 no-neighbour path, on the shipped core): the listed neighbour's
/// `rehome_no_neighbour_room` note gives NO COVERAGE (every console, WARNING, P1, last track
/// stale) at the moment the core declares the site lost, instead of CORE-6's deadline ~0.9 s
/// later.
#[test]
fn a_no_room_note_gives_no_coverage_at_the_loss() {
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::start(&bin);
    let st = store();
    let ids: Vec<(String, String)> = (21..24).map(|n| (edge(n), key_id())).collect();
    let keys: Vec<LinkKeys> = ids
        .iter()
        .map(|(e, k)| LinkKeys::generate(&st, e, k).unwrap())
        .collect();
    let (a, b, n1) = (&ids[0].0, &ids[1].0, &ids[2].0);
    let pairs: Vec<(&str, &str)> = ids.iter().map(|(e, k)| (e.as_str(), k.as_str())).collect();
    let core = start(rehome_core(&bus, &pairs, a, b, n1));
    let mut sa = Sender::connect(&bus.cfg("edge"), a).unwrap();
    let mut sn = Sender::connect(&bus.cfg("edge"), n1).unwrap();
    let mut t = track(a, now_ms(), 1);
    t["sensor_fusion"] = json!({"source_count": 1, "confidence_score": 0.9,
        "covariance_matrix_3x3": [30000.0, 0.0, 0.0, 0.0, 30000.0, 0.0, 0.0, 0.0, 900.0]});
    sa.send_track(&st, &keys[0], t).unwrap();
    core.next("track_accepted");
    let t0 = now_ms();
    std::thread::sleep(Duration::from_millis(300));
    sn.replay([note_batch(
        &st,
        &keys[2],
        1,
        nexus_rehome::NoteKind::NoNeighbourRoom,
    )])
    .unwrap();
    let lines = core.until("rehome_note_accepted");
    let gap = of(&lines, "coverage_gap")[0];
    let lost = of(&lines, "site_lost");
    assert_eq!(lost.len(), 1, "{lines:?}");
    let (lost_ms, gap_ms) = (
        lost[0]["t_ms"].as_u64().unwrap(),
        gap["t_ms"].as_u64().unwrap(),
    );
    eprintln!(
        "RH-4 no room: site_lost {} ms after the edges stopped; coverage_gap {} ms after site_lost \
         (CORE-6's deadline alone: ~900 ms)",
        lost_ms.saturating_sub(t0),
        gap_ms - lost_ms
    );
    assert!(gap_ms - lost_ms <= 100, "{lines:?}");
    assert_eq!(gap["consoles"], "ALL");
    assert_eq!(gap["stale_tracks"], 1, "{gap}");
    let acc = of(&lines, "rehome_note_accepted");
    assert_eq!(acc.len(), 1, "{lines:?}");
    assert_eq!(acc[0]["note"], "rehome_no_neighbour_room");
    let mut alerts: Vec<&Value> = of(&lines, "alert")
        .into_iter()
        .filter(|a| a["code"] == "SECTOR_NO_COVERAGE")
        .collect();
    alerts.sort_by_key(|a| a["priority"].as_str().unwrap_or_default().to_string());
    assert_eq!(alerts.len(), 2, "{lines:?}");
    assert_eq!(alerts[0]["priority"], "P1", "{alerts:?}");
    assert_eq!(alerts[1]["level"], "WARNING", "{alerts:?}");
    drop(core);
    for k in keys {
        k.destroy(&st).unwrap();
    }
}

/// RH-4: the core never takes a neighbour's word on an unproven list: an unsigned or altered
/// site configuration, one signed with another key, one whose hosts are not the sector's edges,
/// a sector not in NAD_SITES, or the lists without NAD_SITES, stop the core before it listens.
#[test]
fn the_shipped_core_refuses_an_unproven_neighbour_list() {
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::start(&bin);
    let st = store();
    let (a, ka) = (edge(31), key_id());
    let (b, kb) = (edge(32), key_id());
    let keys_a = LinkKeys::generate(&st, &a, &ka).unwrap();
    let keys_b = LinkKeys::generate(&st, &b, &kb).unwrap();
    let trusted = format!("{a}:{ka},{b}:{kb}");
    let dir = bus.dir.clone();
    let good = site_file(&dir, "SW-04", &[&a, &b], &["EDGE-N1"], &mode_key());
    let other_key = site_file(
        &dir,
        "SW-04",
        &[&a, &b],
        &["EDGE-N1"],
        &SigningKey::from_slice(&[0x77; 32]).unwrap(),
    );
    let altered = dir.join("site-altered.json");
    std::fs::write(
        &altered,
        std::fs::read_to_string(&good)
            .unwrap()
            .replace("EDGE-N1", "EDGE-N6"),
    )
    .unwrap();
    let wrong_hosts = site_file(
        &dir,
        "SW-04",
        &[&a, "EDGE-OTHER"],
        &["EDGE-N1"],
        &mode_key(),
    );
    let sites = format!("SW-04={a}+{b}");
    for (sites, lists, code) in [
        (
            Some(&sites),
            format!("SW-04={}", other_key.display()),
            "REHOME_CONFIG_BAD_SIGNATURE",
        ),
        (
            Some(&sites),
            format!("SW-04={}", altered.display()),
            "REHOME_CONFIG_BAD_SIGNATURE",
        ),
        (
            Some(&sites),
            format!("SW-04={}", wrong_hosts.display()),
            "REHOME_SITE_HOSTS_MISMATCH",
        ),
        (
            Some(&sites),
            format!("SW-09={}", good.display()),
            "REHOME_SITE_UNKNOWN",
        ),
        (Some(&sites), "SW-04".to_string(), "REHOME_SITES_MALFORMED"),
        (
            None,
            format!("SW-04={}", good.display()),
            "REHOME_SITES_WITHOUT_SITES",
        ),
    ] {
        let mut cmd = core_cmd(&bus.cfg("core"), &trusted);
        if let Some(s) = sites {
            cmd.env("NAD_SITES", s);
        }
        let err = refused(cmd.env("NAD_REHOME_SITES", &lists));
        assert!(err.contains(code), "{code}: {err}");
    }
    keys_a.destroy(&st).unwrap();
    keys_b.destroy(&st).unwrap();
}
