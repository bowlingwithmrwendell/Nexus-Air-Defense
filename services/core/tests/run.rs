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
use nexus_track_link::{seal, seal_batch, LinkKeys};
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
