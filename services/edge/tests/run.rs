//! WIRE-1 (#303): the **shipped** `nexus-edge` binary (a normal build, no harness channel).
//! Synthetic radar and ADS-B arrive over UDP from two bound sources; sealed tracks leave over a
//! real mTLS NATS server to a core intake; while the bus is down they are buffered (encrypted),
//! and on rejoin the buffer is replayed in order before anything new.
//!
//! Needs `nats-server` and the SoftHSM2 key store settings; locally without them the tests print
//! a skip line; in CI (`CI=true`) anything missing is a failure. Synthetic data only (G-2 R-3):
//! "live" below means the scenario's SIM flag is cleared, as OP-1's tests do.

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nexus_asterix::scenario::Scenario;
use nexus_bus::TlsFiles;
use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig, KeyStoreError, SecretKind};
use nexus_node_mode::Mode;
use nexus_track_link::{LinkKeys, Receiver};
use nexus_uplink::{BusConfig, Intake};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{json, Value};

static TOKEN_LOCK: Mutex<()> = Mutex::new(());
const SITE: (f64, f64) = (32.9, -97.04);
const AIRCRAFT: usize = 12;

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
            panic!("CI must run the WIRE-1 edge tests: nats-server or key store settings missing")
        }
        _ => {
            eprintln!("skipping WIRE-1 edge test locally: nats-server or key store not configured");
            None
        }
    }
}

fn store() -> Arc<Mutex<KeyStore>> {
    let cfg = KeyStoreConfig::from_env().unwrap();
    let pin = pin_from_env("SOFTHSM_USER_PIN").unwrap();
    Arc::new(Mutex::new(
        KeyStore::open(&cfg, &pin, "wire1-edge-test", &mut |e| panic!("audit: {e}")).unwrap(),
    ))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// A unique edge id per test run, so keys from different runs never collide.
fn edge(n: u32) -> String {
    format!(
        "EDGE-US-R{}{:02}-{}",
        n,
        std::process::id() % 100,
        now_ms() % 100_000
    )
}

fn write(dir: &Path, name: &str, contents: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, contents).unwrap();
    p
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn mode_key() -> SigningKey {
    SigningKey::from_slice(&[0x5d; 32]).unwrap()
}

fn mode_file(dir: &Path, node: &str, mode: &str) -> PathBuf {
    let text = json!({"node_id": node, "mode": mode, "set_by": "ops.test",
                      "issued_utc": "2026-11-29T10:00:00Z"})
    .to_string();
    let sig: Signature = mode_key().sign(text.as_bytes());
    write(
        dir,
        &format!("mode-{node}-{mode}.json"),
        &json!({"config": text, "signature": hex(sig.to_der().as_bytes())}).to_string(),
    )
}

/// One mTLS-only NATS server that can be stopped and started again on the same port.
struct Bus {
    bin: PathBuf,
    child: Option<Child>,
    dir: PathBuf,
    port: u16,
    name: String,
}

impl Drop for Bus {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Bus {
    fn new(bin: &Path) -> Bus {
        let port = nexus_test_net::free_port();
        let dir = std::env::temp_dir().join(format!("nad-wire1e-{}-{port}", std::process::id()));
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
        let name = nexus_test_net::unique_name("nad-wire1e");
        let d = dir.display();
        write(
            &dir,
            "server.conf",
            &format!(
                "server_name: {name}\nlisten: 127.0.0.1:{port}\ntls {{ cert_file: \"{d}/server.cert.pem\", \
                 key_file: \"{d}/server.key.pem\", ca_file: \"{d}/ca.cert.pem\", verify: true, timeout: 2 }}\n"
            ),
        );
        let mut bus = Bus {
            bin: bin.to_path_buf(),
            child: None,
            dir,
            port,
            name,
        };
        bus.start();
        bus
    }

    fn start(&mut self) {
        let mut child = Command::new(&self.bin)
            .arg("-c")
            .arg(self.dir.join("server.conf"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        nexus_test_net::wait_nats(&mut child, self.port, &self.name, Duration::from_secs(10))
            .expect("nats-server started");
        self.child = Some(child);
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn cfg(&self, who: &str) -> BusConfig {
        BusConfig {
            url: format!("tls://127.0.0.1:{}", self.port),
            tls: TlsFiles {
                ca: self.dir.join("ca.cert.pem"),
                cert: self.dir.join(format!("{who}.cert.pem")),
                key: self.dir.join(format!("{who}.key.pem")),
            },
        }
    }
}

/// The core side, in the test: an intake trusting this edge, with tracks on a channel.
struct CoreSide {
    intake: Intake,
    tracks: mpsc::Receiver<Value>,
    audits: mpsc::Receiver<Value>,
}

fn core(bus: &Bus, st: &Arc<Mutex<KeyStore>>, edge: &str, key_id: &str, mode: Mode) -> CoreSide {
    let mut receiver = Receiver::default();
    receiver.trust(LinkKeys::load_in(&st.lock().unwrap(), mode, edge, key_id).unwrap());
    let (tt, tr) = mpsc::channel();
    let (at, ar) = mpsc::channel();
    let intake = Intake::start(
        &bus.cfg("core"),
        st.clone(),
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
    .unwrap();
    CoreSide {
        intake,
        tracks: tr,
        audits: ar,
    }
}

/// The shipped edge process, with its output lines on a channel.
struct EdgeProc {
    child: Child,
    lines: mpsc::Receiver<Value>,
    buffer: PathBuf,
}

impl Drop for EdgeProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.buffer);
    }
}

impl EdgeProc {
    fn next(&self, event: &str, within: Duration) -> Value {
        let end = Instant::now() + within;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let v = self
                .lines
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no {event} from the edge"));
            if v["event"] == event {
                return v;
            }
        }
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

/// The two sensors: one UDP socket each, so each source is bound to exactly one sensor.
struct Sensors {
    radar: UdpSocket,
    adsb: UdpSocket,
}

impl Sensors {
    fn new() -> Sensors {
        Sensors {
            radar: UdpSocket::bind("127.0.0.1:0").unwrap(),
            adsb: UdpSocket::bind("127.0.0.1:0").unwrap(),
        }
    }
    fn feeds(&self) -> String {
        format!(
            "radar:0/1={},adsb:0/2={}",
            self.radar.local_addr().unwrap(),
            self.adsb.local_addr().unwrap()
        )
    }
    /// One radar scan and one ADS-B update of every aircraft, at scenario time `t`.
    fn send(&self, sc: &Scenario, t: f64, to: u16) {
        let to = format!("127.0.0.1:{to}");
        for b in sc.radar_blocks(0.0, t).unwrap() {
            self.radar.send_to(&b, &to).unwrap();
        }
        for b in sc.adsb_blocks(0.0, t).unwrap() {
            self.adsb.send_to(&b, &to).unwrap();
        }
    }
}

fn live_scenario() -> Scenario {
    let mut sc = Scenario::new(5, AIRCRAFT, SITE.0, SITE.1);
    sc.simulated = false; // OP-1: synthetic traffic marked live, for an OPERATIONAL edge
    sc
}

/// Link keys and the buffer key for `edge`, as the key ceremony leaves them.
fn ceremony(st: &Arc<Mutex<KeyStore>>, edge: &str, key_id: &str, mode: Mode) -> LinkKeys {
    let g = st.lock().unwrap();
    let label = nexus_ring_buffer::key_label(edge);
    match g.secret_key(&label, SecretKind::Aes) {
        Err(KeyStoreError::KeyNotFound(_)) => {
            g.generate_secret_key(&label, SecretKind::Aes).unwrap();
        }
        other => {
            other.unwrap();
        }
    }
    LinkKeys::generate_in(&g, mode, edge, key_id).unwrap()
}

fn edge_cmd(bus: &Bus, edge: &str, key_id: &str, mode: &str, feeds: &str) -> (Command, PathBuf) {
    let buffer = bus.dir.join(format!("buffer-{edge}"));
    let cfg = bus.cfg("edge");
    let mut c = Command::new(env!("CARGO_BIN_EXE_nexus-edge"));
    c.arg("run")
        .env("NAD_EDGE_ID", edge)
        .env("NAD_MODE_CONFIG", mode_file(&bus.dir, edge, mode))
        .env(
            "NAD_MODE_KEY",
            hex(&mode_key().verifying_key().to_sec1_bytes()),
        )
        .env("NAD_LINK_KEY_ID", key_id)
        .env("NAD_FEED_LISTEN", "127.0.0.1:0")
        .env("NAD_FEEDS", feeds)
        .env("NAD_SITE_LAT", SITE.0.to_string())
        .env("NAD_SITE_LON", SITE.1.to_string())
        .env("NAD_BUFFER_DIR", &buffer)
        .env("NAD_BUFFER_BYTES", "50000000")
        .env("NAD_BUS_URL", &cfg.url)
        .env("NAD_BUS_CA", &cfg.tls.ca)
        .env("NAD_BUS_CERT", &cfg.tls.cert)
        .env("NAD_BUS_KEY", &cfg.tls.key)
        .env("NAD_SEND_MS", "200")
        .env("NAD_COUNTS_MS", "500")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    (c, buffer)
}

fn start_edge(mut cmd: Command, buffer: PathBuf) -> (EdgeProc, u16) {
    let mut child = cmd.spawn().unwrap();
    let lines = read_lines(child.stdout.take().unwrap());
    let e = EdgeProc {
        child,
        lines,
        buffer,
    };
    let started = e.next("edge_started", Duration::from_secs(10));
    let port = started["feed_port"].as_u64().unwrap() as u16;
    (e, port)
}

/// The newest counts line the edge has written so far.
fn latest_counts(e: &EdgeProc) -> Value {
    let mut last = None;
    while let Ok(v) = e.lines.recv_timeout(Duration::from_millis(50)) {
        if v["event"] == "edge_counts" {
            last = Some(v);
        }
    }
    last.unwrap_or_else(|| e.next("edge_counts", Duration::from_secs(3)))
}

fn drain(rx: &mpsc::Receiver<Value>, quiet: Duration) -> Vec<Value> {
    let mut out = vec![];
    while let Ok(v) = rx.recv_timeout(quiet) {
        out.push(v);
    }
    out
}

/// Feeds the scenario at 10 Hz for `seconds`, from scenario time `t0`; returns the end time.
fn feed(s: &Sensors, sc: &Scenario, port: u16, t0: f64, seconds: f64) -> f64 {
    let mut t = t0;
    while t < t0 + seconds {
        s.send(sc, t, port);
        std::thread::sleep(Duration::from_millis(100));
        t += 0.1;
    }
    t
}

#[test]
fn the_shipped_edge_tracks_live_feeds_and_the_core_opens_its_sealed_tracks() {
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::new(&bin);
    let st = store();
    let (e, k) = (edge(1), format!("k{}", now_ms() % 1_000_000));
    let keys = ceremony(&st, &e, &k, Mode::Operational);
    let core = core(&bus, &st, &e, &k, Mode::Operational);
    let sensors = Sensors::new();
    let (cmd, buf) = edge_cmd(&bus, &e, &k, "OPERATIONAL", &sensors.feeds());
    let (edge_proc, port) = start_edge(cmd, buf);
    edge_proc.next("link_up", Duration::from_secs(10));

    let sc = live_scenario();
    feed(&sensors, &sc, port, 0.0, 3.0);
    let got = drain(&core.tracks, Duration::from_millis(800));
    // Every aircraft is a track, from this edge, opened by the core.
    let ids: std::collections::BTreeSet<_> = got
        .iter()
        .map(|t| t["track_id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids.len(), AIRCRAFT, "one track per aircraft: {ids:?}");
    assert!(got.iter().all(|t| t["edge_node_id"] == e.as_str()));
    // SC-2: tracks travel in signed batches; the batch's HMAC (checked by the core) covers them.
    assert!(got.iter().all(|t| t["signature_hmac"].is_null()));
    assert!(
        core.intake.counts().accepted < got.len() as u64,
        "batched, not one envelope per track"
    );
    assert!(core.audits.try_recv().is_err(), "nothing refused");

    // A datagram from an unbound source and simulated traffic: refused and counted.
    let stranger = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut sim = Scenario::new(5, AIRCRAFT, SITE.0, SITE.1);
    sim.simulated = true;
    for b in sim.adsb_blocks(0.0, 4.0).unwrap() {
        stranger.send_to(&b, ("127.0.0.1", port)).unwrap();
        sensors.adsb.send_to(&b, ("127.0.0.1", port)).unwrap();
    }
    std::thread::sleep(Duration::from_millis(1_200));
    let c = latest_counts(&edge_proc);
    assert_eq!(c["refused"]["UNKNOWN_SOURCE"], 1, "{c}");
    assert!(
        c["simulated_refused"].as_u64().unwrap() >= AIRCRAFT as u64,
        "{c}"
    );
    let counts = core.intake.counts();
    assert_eq!(counts.refused, 0);
    drop(edge_proc);
    drop(core);
    keys.destroy(&st.lock().unwrap()).unwrap();
}

#[test]
fn cut_from_the_bus_the_edge_buffers_and_replays_in_order_on_rejoin() {
    let Some((_l, bin)) = ready() else { return };
    let mut bus = Bus::new(&bin);
    let st = store();
    let (e, k) = (edge(2), format!("k{}", now_ms() % 1_000_000));
    let keys = ceremony(&st, &e, &k, Mode::Operational);
    let core1 = core(&bus, &st, &e, &k, Mode::Operational);
    let sensors = Sensors::new();
    let (cmd, buf) = edge_cmd(&bus, &e, &k, "OPERATIONAL", &sensors.feeds());
    let (edge_proc, port) = start_edge(cmd, buf);
    edge_proc.next("link_up", Duration::from_secs(10));
    let sc = live_scenario();
    let t = feed(&sensors, &sc, port, 0.0, 1.5);
    let before = drain(&core1.tracks, Duration::from_millis(500));
    assert!(!before.is_empty());
    drop(core1);

    // The bus goes down; the edge keeps tracking and buffers what it cannot send.
    bus.stop();
    let t = feed(&sensors, &sc, port, t, 3.0);
    edge_proc.next("link_down", Duration::from_secs(5));
    std::thread::sleep(Duration::from_millis(1_200));
    let while_down = latest_counts(&edge_proc);
    // SC-2: one batch envelope per update; each holds every track of that update.
    let buffered = while_down["buffered_tracks"].as_u64().unwrap();
    assert!(buffered >= AIRCRAFT as u64 * 5, "{while_down}");

    // The bus is back: a core listens first, then the edge rejoins and replays.
    bus.start();
    let core2 = core(&bus, &st, &e, &k, Mode::Operational);
    edge_proc.next("link_up", Duration::from_secs(10));
    let replay = edge_proc.next("buffer_replayed", Duration::from_secs(10));
    let replayed = replay["records"].as_u64().unwrap();
    feed(&sensors, &sc, port, t, 1.0);
    let after = drain(&core2.tracks, Duration::from_millis(800));
    let counts = latest_counts(&edge_proc);

    // Every buffered batch arrived once, oldest first, before anything new.
    assert_eq!(replayed, counts["buffered"].as_u64().unwrap(), "{counts}");
    let replayed = counts["buffered_tracks"].as_u64().unwrap();
    assert!(after.len() as u64 > replayed);
    let event_ms = |t: &Value| {
        u64::from_str_radix(&t["event_id"].as_str().unwrap().replace('-', "")[..12], 16).unwrap()
    };
    let replayed_part = &after[..replayed as usize];
    let mut last: HashMap<String, u64> = HashMap::new();
    for t in replayed_part {
        let id = t["track_id"].as_str().unwrap().to_string();
        let ms = event_ms(t);
        if let Some(prev) = last.insert(id.clone(), ms) {
            assert!(ms >= prev, "track {id} out of order in the replay");
        }
    }
    let newest_replayed = replayed_part.iter().map(event_ms).max().unwrap();
    let first_new = after[replayed as usize..]
        .iter()
        .map(event_ms)
        .min()
        .unwrap();
    assert!(
        first_new >= newest_replayed,
        "nothing new before the buffer was replayed"
    );
    let mut ids: BTreeMap<String, usize> = BTreeMap::new();
    for t in &after {
        *ids.entry(t["event_id"].as_str().unwrap().to_string())
            .or_default() += 1;
    }
    assert!(ids.values().all(|&n| n == 1), "no duplicates");
    assert_eq!(
        core2.intake.counts().refused,
        0,
        "nothing refused, no replays seen twice"
    );
    drop(edge_proc);
    drop(core2);
    keys.destroy(&st.lock().unwrap()).unwrap();
}

fn refused(cmd: &mut Command) -> String {
    // A edge that starts after all keeps running: stop it after 10 s and fail, never hang.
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
    assert!(!running && !out.status.success(), "the edge must not start");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(!stdout.contains("edge_started"), "{stdout}");
    String::from_utf8_lossy(&out.stderr).to_string()
}

#[test]
fn the_shipped_edge_refuses_to_start_without_safe_settings() {
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::new(&bin);
    let st = store();
    let (e, k) = (edge(3), format!("k{}", now_ms() % 1_000_000));
    let keys = ceremony(&st, &e, &k, Mode::Operational);
    let feeds = "radar:0/1=127.0.0.1:1,adsb:0/2=127.0.0.1:2";
    let cmd = || edge_cmd(&bus, &e, &k, "OPERATIONAL", feeds).0;

    let err = refused(cmd().env_remove("NAD_MODE_CONFIG"));
    assert!(err.contains("MODE_CONFIG_MISSING"), "{err}");
    let err = refused(cmd().env(
        "NAD_MODE_CONFIG",
        mode_file(&bus.dir, "EDGE-OTHER", "OPERATIONAL"),
    ));
    assert!(err.contains("MODE_CONFIG_OTHER_NODE"), "{err}");
    // A training edge has no training keys here: it does not start (never connects).
    let err = refused(&mut edge_cmd(&bus, &e, &k, "TRAINING", feeds).0);
    assert!(
        err.contains("LINK_KEYS_MISSING") && err.contains("TRAINING"),
        "{err}"
    );
    let err = refused(cmd().env("NAD_FEEDS", ""));
    assert!(err.contains("SETTING_MISSING: NAD_FEEDS"), "{err}");
    let err = refused(cmd().env("NAD_FEEDS", "radar:0/1=somewhere"));
    assert!(err.contains("FEEDS_MALFORMED"), "{err}");
    let err = refused(cmd().env("NAD_FEEDS", "radar:0/1=127.0.0.1:1,adsb:0/2=127.0.0.1:1"));
    assert!(
        err.contains("FEEDS_MALFORMED"),
        "one source, two sensors: {err}"
    );
    let err = refused(cmd().env("NAD_BUS_URL", format!("nats://127.0.0.1:{}", bus.port)));
    assert!(err.contains("BUS_NOT_TLS"), "{err}");
    let err = refused(cmd().env_remove("NAD_BUFFER_DIR"));
    assert!(err.contains("SETTING_MISSING: NAD_BUFFER_DIR"), "{err}");
    let err = refused(cmd().env("NAD_EDGE_ID", "EDGE-NO-KEYS").env(
        "NAD_MODE_CONFIG",
        mode_file(&bus.dir, "EDGE-NO-KEYS", "OPERATIONAL"),
    ));
    assert!(err.contains("LINK_KEYS_MISSING"), "{err}");
    keys.destroy(&st.lock().unwrap()).unwrap();
}

/// CORE-6 (#367, TC-G-10 no-neighbour path, on the shipped binaries): two sites, each a primary
/// and a standby `nexus-edge` with no traffic at all. Their sealed presence keeps both sites
/// LIVE (a quiet sky is not a lost site). Then both edges of each site are killed: site X has no
/// neighbour, site Y has one that never takes over. The core's coverage rule, fed only by what
/// the real intake accepted, declares each site lost and NO COVERAGE within 1 s of the loss.
#[test]
fn both_edges_of_a_site_lost_the_core_declares_no_coverage_within_1_s() {
    use nexus_core_state::coverage::{Coverage, CoverageRule, SiteConfig, SITE_SILENT_MS};
    let Some((_l, bin)) = ready() else { return };
    let bus = Bus::new(&bin);
    let st = store();
    let k = format!("k{}", now_ms() % 1_000_000);
    let ids: Vec<String> = (1..=4).map(edge).collect();
    let keys: Vec<LinkKeys> = ids
        .iter()
        .map(|e| ceremony(&st, e, &k, Mode::Operational))
        .collect();
    let mut receiver = Receiver::default();
    for e in &ids {
        receiver.trust(LinkKeys::load_in(&st.lock().unwrap(), Mode::Operational, e, &k).unwrap());
    }
    let intake = Intake::start(
        &bus.cfg("core"),
        st.clone(),
        receiver,
        2,
        |_| {},
        |_| {},
        |_| {},
    )
    .unwrap();
    let mut edges = Vec::new();
    let mut sensors = Vec::new();
    for e in &ids {
        let s = Sensors::new();
        let (mut cmd, buf) = edge_cmd(&bus, e, &k, "OPERATIONAL", &s.feeds());
        cmd.env("NAD_SEND_MS", "1000"); // the field default: presence fills the gaps
        let (p, _) = start_edge(cmd, buf);
        p.next("link_up", Duration::from_secs(10));
        edges.push(Some(p));
        sensors.push(s);
    }
    let sites = vec![
        SiteConfig {
            sector: "X".into(),
            edges: ids[0..2].to_vec(),
        },
        SiteConfig {
            sector: "Y".into(),
            edges: ids[2..4].to_vec(),
        },
    ];
    let mut rule = CoverageRule::new(sites, now_ms()).unwrap();
    rule.set_neighbour_available("X", false);
    let mut changes = Vec::new();
    let mut gaps: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut last: HashMap<String, u64> = HashMap::new();
    type Changes = Vec<(String, Coverage, u64)>;
    let mut step =
        |rule: &mut CoverageRule, changes: &mut Changes, gaps: &mut BTreeMap<String, Vec<u64>>| {
            let now = now_ms();
            for (e, at) in intake.last_seen() {
                if let Some(prev) = last.insert(e.clone(), at) {
                    if at > prev {
                        gaps.entry(e.clone()).or_default().push(at - prev);
                    }
                }
                if let Some(c) = rule.seen(&e, at) {
                    changes.push((c.sector, c.to, c.at_ms));
                }
            }
            for c in rule.tick(now) {
                changes.push((c.sector, c.to, c.at_ms));
            }
        };

    // 6 s of empty skies: nothing lost, presence at least every 250 ms (plus scheduling slack).
    let quiet_end = Instant::now() + Duration::from_secs(6);
    while Instant::now() < quiet_end {
        step(&mut rule, &mut changes, &mut gaps);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(changes.is_empty(), "a quiet sky lost a site: {changes:?}");
    for e in &ids {
        let g = &gaps[e];
        let worst = *g.iter().max().unwrap();
        eprintln!(
            "presence {e}: {} messages, worst gap {worst} ms",
            g.len() + 1
        );
        assert!(worst < SITE_SILENT_MS / 2, "{e}: presence gap {worst} ms");
    }

    // Both edges of both sites die together (standby first, as TC-G-10).
    for i in [1, 0, 3, 2] {
        drop(edges[i].take());
    }
    let t0 = now_ms();
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        step(&mut rule, &mut changes, &mut gaps);
        std::thread::sleep(Duration::from_millis(50));
    }
    let at = |sector: &str, to: Coverage| {
        changes
            .iter()
            .find(|(s, c, _)| s == sector && *c == to)
            .map(|(_, _, t)| *t)
            .unwrap_or_else(|| panic!("{sector}: no {to:?} in {changes:?}"))
    };
    for sector in ["X", "Y"] {
        let (lost, gap) = (at(sector, Coverage::Lost), at(sector, Coverage::NoCoverage));
        eprintln!(
            "sector {sector}: site_lost {} ms after the kill, coverage_gap {} ms after site_lost",
            lost - t0,
            gap - lost
        );
        assert!(
            gap - lost <= 1_000,
            "{sector}: NO COVERAGE {} ms after loss",
            gap - lost
        );
        assert!(
            gap - t0 <= 3_000,
            "{sector}: NO COVERAGE {} ms after the kill",
            gap - t0
        );
        assert_eq!(rule.status(sector), Some(Coverage::NoCoverage));
        let n = changes.iter().filter(|(s, _, _)| s == sector).count();
        assert_eq!(
            n, 2,
            "{sector}: lost then NO COVERAGE, no flapping: {changes:?}"
        );
    }
    assert!(
        at("X", Coverage::NoCoverage) - at("X", Coverage::Lost) <= 100,
        "no neighbour: at once"
    );
    assert_eq!(rule.lost_edges().len(), 4);
    drop(intake);
    for k in keys {
        k.destroy(&st.lock().unwrap()).unwrap();
    }
}

/// RH-4 (#420, TC-G-10 both paths): the neighbour edge itself tells the core. The real
/// `nexus-edge` (harness build: RH-1 and RH-2 run there today) watches a site whose two hosts
/// this test plays (signed beacons from the key store, and sealed presence to the core). When the
/// site goes quiet, the edge decides (RH-1 / RH-2), seals its note into a batch with its own link
/// keys and publishes it over the real mTLS bus. The core side is the real intake with the
/// core's own rule and note desk, as the shipped core runs them.
#[cfg(feature = "harness")]
mod rh4 {
    use super::*;
    use nexus_core_state::coverage::{
        parse_sites, Change, Coverage, CoverageRule, DECLARE_WITHIN_MS,
    };
    use nexus_core_state::rehome_notes::{NoteDesk, SignedNeighbours};
    use nexus_keystore::SecretKey;
    use nexus_standby::{Heartbeat, Mac};
    use nexus_uplink::Sender;
    use std::io::Write;

    /// The harness edge's own node id in its mode file (`link::EDGE_NODE_ID`).
    const HARNESS_EDGE: &str = "EDGE-US-SW-04";

    struct StoreMac {
        st: Arc<Mutex<KeyStore>>,
        key: SecretKey,
    }

    impl Mac for StoreMac {
        fn tag(&self, m: &[u8]) -> Result<Vec<u8>, String> {
            self.st
                .lock()
                .unwrap()
                .hmac_sha384(&self.key, m)
                .map_err(|e| e.to_string())
        }
        fn check(&self, m: &[u8], t: &[u8]) -> Result<bool, String> {
            self.st
                .lock()
                .unwrap()
                .hmac_sha384_verify(&self.key, m, t)
                .map_err(|e| e.to_string())
        }
    }

    /// The harness edge, driven over its control channel (F-5).
    struct Harness {
        child: Child,
        stdin: std::process::ChildStdin,
        out: BufReader<ChildStdout>,
        id: u64,
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    impl Harness {
        fn start(dir: &Path) -> Harness {
            let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-edge"))
                .arg("--harness")
                .env(
                    "NAD_MODE_CONFIG",
                    mode_file(dir, HARNESS_EDGE, "OPERATIONAL"),
                )
                .env(
                    "NAD_MODE_KEY",
                    hex(&mode_key().verifying_key().to_sec1_bytes()),
                )
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let stdin = child.stdin.take().unwrap();
            let out = BufReader::new(child.stdout.take().unwrap());
            let mut h = Harness {
                child,
                stdin,
                out,
                id: 0,
            };
            h.call("hello", json!({})).unwrap();
            h
        }

        fn call(&mut self, op: &str, args: Value) -> Result<Value, String> {
            self.id += 1;
            let mut req = args;
            req["id"] = json!(self.id);
            req["op"] = json!(op);
            writeln!(self.stdin, "{req}").unwrap();
            self.stdin.flush().unwrap();
            let mut l = String::new();
            self.out.read_line(&mut l).unwrap();
            let r: Value = serde_json::from_str(&l).unwrap_or_else(|_| panic!("{op}: {l:?}"));
            if r["ok"] == true {
                Ok(r["result"].clone())
            } else {
                Err(r.to_string())
            }
        }
    }

    /// One run: the site holds `site_tracks` (its beacons say so); the neighbour holds none and
    /// is rated 750. Returns the core's coverage changes for SW-04, its note lines, the edge's
    /// events, and when the site went quiet (Unix ms).
    /// SW-04's coverage changes, the core's note lines, the edge's events, when the site went
    /// quiet (Unix ms).
    /// …and (RH-5) the edge's own clock when the site went quiet.
    type Outcome = (Vec<Change>, Vec<Value>, Vec<Value>, u64, u64);

    /// RH-5 (#421): what happens to the site and to the core's witness statements.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Case {
        /// The site dies; the core posts its statements, as the shipped core does.
        Lost,
        /// Only the site's link to the neighbour is cut: no beacons reach it, but the site's
        /// sealed presence still reaches the core.
        CutLink,
        /// The site dies, but nothing from the core reaches the neighbour.
        CoreSilent,
        /// The site dies; the core is silent, and a forger who does not hold the neighbour's
        /// link keys posts "LOST" on its witness subject.
        Forged,
    }

    fn run_case(site_tracks: usize, case: Case) -> Option<Outcome> {
        let (_l, bin) = ready()?;
        let bus = Bus::new(&bin);
        let st = store();
        let (n1, kn) = (edge(41), format!("k{}", now_ms() % 1_000_000));
        let (a, ka) = (edge(42), format!("k{}", now_ms() % 1_000_000 + 1));
        let b = edge(43);
        let label = format!("nad-site-rh4-{}-{}-nbr-hmac", std::process::id(), now_ms());
        let (keys_n, keys_a, beacon_key) = {
            let g = st.lock().unwrap();
            (
                LinkKeys::generate_in(&g, Mode::Operational, &n1, &kn).unwrap(),
                LinkKeys::generate_in(&g, Mode::Operational, &a, &ka).unwrap(),
                g.generate_secret_key(&label, SecretKind::Hmac).unwrap(),
            )
        };
        let mac = StoreMac {
            st: st.clone(),
            key: beacon_key,
        };
        // The site's signed configuration: SW-04 = a + b, neighbour n1 (RH-1's form).
        let radar = UdpSocket::bind("127.0.0.1:0").unwrap();
        let adsb = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sensor = |sic: u8, kind: &str, s: &UdpSocket| {
            json!({"sac": 0, "sic": sic, "kind": kind, "name": format!("{kind}-a"),
                   "lat": SITE.0, "lon": SITE.1, "source": s.local_addr().unwrap().to_string()})
        };
        let text = json!({"site_id": "SW-04", "hosts": [a, b], "neighbours": [n1],
            "sensors": [sensor(1, "radar", &radar), sensor(2, "adsb", &adsb)],
            "set_by": "ops.test", "issued_utc": "2026-12-03T10:00:00Z"})
        .to_string();
        let sig: Signature = mode_key().sign(text.as_bytes());
        let config = write(
            &bus.dir,
            "site-SW-04.json",
            &json!({"config": text, "signature": hex(sig.to_der().as_bytes())}).to_string(),
        );
        let route = bus.dir.join("route-SW-04");

        // The core side: the intake trusting the site's edge and the neighbour, the core's rule
        // and its desk with the list verified exactly as the shipped core does.
        let mut receiver = Receiver::default();
        receiver.trust(keys_n.clone());
        receiver.trust(keys_a.clone());
        let intake = Intake::start(
            &bus.cfg("core"),
            st.clone(),
            receiver,
            2,
            |_| {},
            |_| {},
            |_| {},
        )
        .unwrap();
        let signed = nexus_rehome::load(
            Some(config.to_str().unwrap()),
            Some(&hex(&mode_key().verifying_key().to_sec1_bytes())),
            "SW-04",
        )
        .unwrap();
        let mut nb = SignedNeighbours::default();
        nb.insert("SW-04", signed.neighbours.clone());
        let mut desk = NoteDesk::new(nb);
        let mut rule = CoverageRule::new(
            parse_sites(&format!("SW-04={a}+{b}; SW-07={n1}")).unwrap(),
            now_ms(),
        )
        .unwrap();

        // The neighbour edge: watching SW-04, and told where the core is.
        let mut h = Harness::start(&bus.dir);
        let core = bus.cfg("edge");
        let w = h
            .call(
                "rehome_watch",
                json!({"node": n1, "site": "SW-04", "config": config, "route_file": route,
                       "key_label": label,
                       "core": {"bus_url": core.url, "bus_ca": core.tls.ca,
                                "bus_cert": core.tls.cert, "bus_key": core.tls.key,
                                "key_id": kn}}),
            )
            .unwrap();
        let beacon_to = format!("127.0.0.1:{}", w["beacon_port"]);
        let beacon_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut sa = Sender::connect(&bus.cfg("edge"), &a).unwrap();
        let mut sn = Sender::connect(&bus.cfg("edge"), &n1).unwrap();
        // RH-5: the core's witness statements, sealed with the neighbour's own link keys and
        // posted as the shipped core posts them; or a forger's, under keys it made itself.
        let mut poster = nexus_uplink::Poster::connect(&bus.cfg("core")).unwrap();
        let mut post = nexus_core_state::rehome_notes::WitnessPost::default();
        let forger = (case == Case::Forged).then(|| {
            let g = st.lock().unwrap();
            LinkKeys::generate_in(&g, Mode::Operational, &n1, &format!("{kn}-forged")).unwrap()
        });
        let mut edge_quiet: Option<u64> = None;

        let (mut changes, mut lines) = (Vec::new(), Vec::new());
        let started = Instant::now();
        let mut seq = 0u64;
        let mut quiet_at: Option<u64> = None;
        let mut core_tick = |rule: &mut CoverageRule, desk: &mut NoteDesk| {
            let now = now_ms();
            for (e, at) in intake.last_seen() {
                changes.extend(rule.seen(&e, at));
            }
            for n in intake.take_notes() {
                let j = desk.receive(rule, &n.edge, &n.note, n.batch_ms, now);
                changes.extend(j.changes);
                lines.extend(j.lines);
            }
            changes.extend(rule.tick(now));
            let j = desk.tick(rule, now);
            changes.extend(j.changes);
            lines.extend(j.lines);
            let keys = match case {
                Case::Lost | Case::CutLink => Some(&keys_n),
                Case::CoreSilent => None,
                Case::Forged => forger.as_ref(),
            };
            let due = post.due(desk, rule, now);
            if let Some(keys) = keys {
                let g = st.lock().unwrap();
                let items: Vec<(String, Vec<u8>)> = due
                    .into_iter()
                    .filter(|o| o.neighbour == n1)
                    .map(|o| {
                        let mut stmt = o.statement;
                        if case == Case::Forged {
                            stmt["state"] = json!("LOST");
                        }
                        let env = nexus_track_link::seal_witness(&g, keys, &o.id, stmt).unwrap();
                        (
                            nexus_track_link::witness_subject(&n1),
                            env.to_string().into_bytes(),
                        )
                    })
                    .collect();
                drop(g);
                if !items.is_empty() {
                    poster.post(items).unwrap();
                }
            }
        };
        // 2 s alive: both hosts beacon every 50 ms (serving, with the site's track count), the
        // primary's sealed presence every 250 ms; the neighbour's own presence too. Then quiet.
        while started.elapsed() < Duration::from_millis(5_500) {
            let alive = started.elapsed() < Duration::from_millis(2_000);
            if alive {
                seq += 1;
                for host in [&a, &b] {
                    let hb = Heartbeat {
                        node: host.clone(),
                        seq,
                        sent_ms: started.elapsed().as_millis() as u64,
                        attestation_ok: true,
                        rep_seq: nexus_rehome::beacon_tracks(site_tracks),
                    };
                    beacon_sock
                        .send_to(&hb.encode(&mac).unwrap(), &beacon_to)
                        .unwrap();
                }
            } else if quiet_at.is_none() {
                quiet_at = Some(now_ms());
                edge_quiet = h.call("now", json!({})).unwrap()["now_ms"].as_u64();
            }
            // The site's sealed presence to the core: while alive, and (RH-5) still, when only
            // its link to the neighbour is cut.
            if (alive || case == Case::CutLink) && seq.is_multiple_of(5) {
                let g = st.lock().unwrap();
                let p = nexus_track_link::seal_batch(&g, &keys_a, &uuid(seq), Vec::new()).unwrap();
                drop(g);
                sa.replay([p.to_string().into_bytes()]).unwrap();
            }
            if seq.is_multiple_of(5) {
                let g = st.lock().unwrap();
                let p =
                    nexus_track_link::seal_batch(&g, &keys_n, &uuid(seq + 1_000_000), Vec::new())
                        .unwrap();
                drop(g);
                let _ = sn.replay([p.to_string().into_bytes()]);
            }
            core_tick(&mut rule, &mut desk);
            std::thread::sleep(Duration::from_millis(50));
            if !alive {
                seq += 1;
            }
        }
        let events = h.call("events", json!({})).unwrap()["events"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        drop(h);
        drop(intake);
        {
            let g = st.lock().unwrap();
            g.destroy_secret(mac.key.clone()).unwrap();
        }
        keys_n.destroy(&st.lock().unwrap()).unwrap();
        keys_a.destroy(&st.lock().unwrap()).unwrap();
        if let Some(f) = forger {
            f.destroy(&st.lock().unwrap()).unwrap();
        }
        let sw04: Vec<Change> = changes
            .into_iter()
            .filter(|c| c.sector == "SW-04")
            .collect();
        Some((sw04, lines, events, quiet_at.unwrap(), edge_quiet.unwrap()))
    }

    fn uuid(n: u64) -> String {
        let h = format!("{:012x}", now_ms());
        format!(
            "{}-{}-7{:03x}-8{:03x}-{:012x}",
            &h[0..8],
            &h[8..12],
            n & 0xfff,
            (n >> 12) & 0xfff,
            n
        )
    }

    fn kinds(events: &[Value]) -> Vec<&str> {
        events.iter().filter_map(|e| e["kind"].as_str()).collect()
    }

    #[test]
    fn the_neighbour_that_takes_the_sensors_tells_the_core_and_the_sector_shows_rehomed() {
        let Some((ch, lines, events, quiet, _)) = run_case(8, Case::Lost) else {
            return;
        };
        let k = kinds(&events);
        assert!(k.contains(&"sensors_rehomed"), "{k:?}");
        let sent = events
            .iter()
            .find(|e| e["kind"] == "rehome_note_sent")
            .unwrap_or_else(|| panic!("no note sent: {events:?}"));
        assert_eq!(sent["note"], "sensors_rehomed");
        let to: Vec<Coverage> = ch.iter().map(|c| c.to).collect();
        assert_eq!(
            to,
            vec![Coverage::Lost, Coverage::Rehomed],
            "{ch:?} {lines:?}"
        );
        // RH-5: the neighbour claims only once the core holds the site LOST, so REHOMED comes
        // just after the loss, and before CORE-6's NO COVERAGE deadline.
        assert!(
            ch[1].at_ms - ch[0].at_ms < DECLARE_WITHIN_MS - 100,
            "REHOMED before the deadline: {ch:?}"
        );
        assert!(ch[1].neighbour.is_some(), "{ch:?}");
        let acc: Vec<&Value> = lines
            .iter()
            .filter(|l| l["kind"] == "rehome_note_accepted")
            .collect();
        assert_eq!(acc.len(), 1, "{lines:?}");
        eprintln!(
            "RH-4 edge->core rehome: note sent {} ms after the edge saw the loss ({} tries); \
             core: site_lost {} ms after the site went quiet, REHOMED {} ms after that, note \
             held {} ms",
            sent["ms"],
            sent["attempts"],
            ch[0].at_ms - quiet,
            ch[1].at_ms - ch[0].at_ms,
            acc[0]["held_ms"]
        );
    }

    #[test]
    fn the_neighbour_with_no_room_tells_the_core_and_no_coverage_comes_at_the_loss() {
        // 751 incoming tracks on a neighbour rated 750: it declines; it is the only signed
        // neighbour, so it is the one to say nobody has room.
        let Some((ch, lines, events, quiet, _)) = run_case(751, Case::Lost) else {
            return;
        };
        let k = kinds(&events);
        assert!(k.contains(&"rehome_no_neighbour_room"), "{k:?}");
        assert!(!k.contains(&"sensors_rehomed"), "{k:?}");
        let sent = events
            .iter()
            .find(|e| e["kind"] == "rehome_note_sent")
            .unwrap_or_else(|| panic!("no note sent: {events:?}"));
        assert_eq!(sent["note"], "rehome_no_neighbour_room");
        let to: Vec<Coverage> = ch.iter().map(|c| c.to).collect();
        assert_eq!(
            to,
            vec![Coverage::Lost, Coverage::NoCoverage],
            "{ch:?} {lines:?}"
        );
        // RH-5: the note comes once the core holds the site LOST; NO COVERAGE then comes at
        // once, well before CORE-6's own deadline.
        assert!(
            ch[1].at_ms - ch[0].at_ms < DECLARE_WITHIN_MS / 2,
            "NO COVERAGE soon after the loss: {ch:?}"
        );
        eprintln!(
            "RH-4 edge->core no room: note sent {} ms after the edge decided ({} tries); core: \
             site_lost {} ms after the site went quiet, NO COVERAGE {} ms after that",
            sent["ms"],
            sent["attempts"],
            ch[0].at_ms - quiet,
            ch[1].at_ms - ch[0].at_ms
        );
    }

    fn first<'a>(events: &'a [Value], kind: &str) -> Option<&'a Value> {
        events.iter().find(|e| e["kind"] == kind)
    }

    fn rehome_audits(events: &[Value]) -> Vec<&Value> {
        events
            .iter()
            .filter(|e| e["kind"] == "audit" && e["payload"]["action"] == "EDGE_SENSORS_REHOME")
            .map(|e| &e["payload"])
            .collect()
    }

    /// RH-5 (#421): both witnesses agree (the beacons stop and the core declares the site LOST):
    /// the neighbour claims, within RH-1's 2 s, and logs both witnesses with the decision.
    #[test]
    fn rh5_the_neighbour_claims_when_the_core_agrees_and_within_2_s() {
        let Some((ch, lines, events, _, edge_quiet)) = run_case(8, Case::Lost) else {
            return;
        };
        let w = first(&events, "rehome_witnesses").expect("witnesses logged");
        assert_eq!(w["verdict"], "WITNESSES_AGREE", "{w}");
        assert_eq!(w["core"]["says"], "LOST", "{w}");
        assert!(w["core"]["silent_ms"].as_u64().unwrap() >= 1_000, "{w}");
        assert_eq!(w["beacons"]["says"], "LOST");
        let moved = first(&events, "sensors_rehomed").expect("re-homed");
        assert_eq!(moved["witnesses"]["verdict"], "WITNESSES_AGREE");
        let took = moved["t_ms"].as_u64().unwrap() - edge_quiet;
        assert!(
            took <= 2_000,
            "re-homed {took} ms after the site went quiet"
        );
        let waited = w["waited_ms"].as_u64().unwrap();
        let allow = rehome_audits(&events)
            .into_iter()
            .find(|a| a["decision"] == "ALLOW")
            .expect("ALLOW audit");
        assert!(
            allow["automated_response_taken"]
                .as_str()
                .unwrap()
                .contains("WITNESSES_AGREE"),
            "{allow}"
        );
        let to: Vec<Coverage> = ch.iter().map(|c| c.to).collect();
        assert_eq!(
            to,
            vec![Coverage::Lost, Coverage::Rehomed],
            "{ch:?} {lines:?}"
        );
        eprintln!(
            "RH-5 both witnesses: the neighbour waited {waited} ms for the core after it saw the \
             loss; sensors re-homed {took} ms after the site went quiet"
        );
    }

    /// RH-5: only the site's link to the neighbour is cut; the core still hears the site. No
    /// re-home, audited, with an advisory naming the cut link. The core never sees a loss.
    #[test]
    fn rh5_a_cut_link_to_a_healthy_site_is_no_re_home() {
        let Some((ch, _lines, events, _, _)) = run_case(8, Case::CutLink) else {
            return;
        };
        assert!(
            first(&events, "sensors_rehomed").is_none(),
            "{:?}",
            kinds(&events)
        );
        assert!(
            first(&events, "site_edges_lost").is_some(),
            "the beacons did stop"
        );
        let not = first(&events, "rehome_not_taken").expect("not taken");
        assert_eq!(not["reason"], "REHOME_WITNESS_SITE_LIVE");
        let w = first(&events, "rehome_witnesses").unwrap();
        assert_eq!(w["core"]["says"], "LIVE", "{w}");
        assert!(w["core"]["silent_ms"].as_u64().unwrap() < 1_000, "{w}");
        let adv = events
            .iter()
            .find(|e| e["kind"] == "alert" && e["code"] == "REHOME_WITNESS_SITE_LIVE")
            .expect("advisory");
        assert_eq!(adv["level"], "ADVISORY");
        let msg = adv["message"].as_str().unwrap();
        assert!(
            msg.contains("SW-04") && msg.contains("appears cut"),
            "{msg}"
        );
        assert!(
            msg.contains(w["node"].as_str().unwrap()),
            "names the neighbour: {msg}"
        );
        let deny: Vec<&Value> = rehome_audits(&events)
            .into_iter()
            .filter(|a| a["decision"] == "DENY")
            .collect();
        assert!(
            deny.iter().any(|a| a["threat_indicators"]
                .as_array()
                .unwrap()
                .contains(&json!("REHOME_WITNESS_SITE_LIVE"))),
            "{deny:?}"
        );
        assert!(ch.is_empty(), "the core never lost the site: {ch:?}");
        assert!(first(&events, "rehome_note_sent").is_none());
    }

    /// RH-5 (refinement, recommended): the core unreachable from the neighbour. Stay safe: no
    /// claim; the core's own deadline gives NO COVERAGE.
    #[test]
    fn rh5_no_word_from_the_core_is_no_claim_and_the_core_gives_no_coverage() {
        let Some((ch, _lines, events, _, _)) = run_case(8, Case::CoreSilent) else {
            return;
        };
        assert!(
            first(&events, "sensors_rehomed").is_none(),
            "{:?}",
            kinds(&events)
        );
        let not = first(&events, "rehome_not_taken").expect("not taken");
        assert_eq!(not["reason"], "REHOME_WITNESS_MISSING");
        assert_eq!(
            first(&events, "rehome_witnesses").unwrap()["core"],
            json!(null)
        );
        assert!(events.iter().any(|e| e["kind"] == "alert"
            && e["level"] == "CAUTION"
            && e["code"] == "REHOME_WITNESS_MISSING"));
        let to: Vec<Coverage> = ch.iter().map(|c| c.to).collect();
        assert_eq!(to, vec![Coverage::Lost, Coverage::NoCoverage], "{ch:?}");
        assert!(ch[1].at_ms - ch[0].at_ms <= DECLARE_WITHIN_MS);
    }

    /// RH-5: a "LOST" witness sealed by anyone without the neighbour's own link keys is refused
    /// and changes nothing: no claim.
    #[test]
    fn rh5_a_forged_witness_is_refused_and_no_claim_is_made() {
        let Some((ch, _lines, events, _, _)) = run_case(8, Case::Forged) else {
            return;
        };
        let refused = first(&events, "rehome_witness_refused").expect("forgery refused");
        assert_eq!(refused["reason"], "UNKNOWN_KEY", "{refused}");
        assert!(
            first(&events, "sensors_rehomed").is_none(),
            "{:?}",
            kinds(&events)
        );
        assert_eq!(
            first(&events, "rehome_not_taken").unwrap()["reason"],
            "REHOME_WITNESS_MISSING"
        );
        let to: Vec<Coverage> = ch.iter().map(|c| c.to).collect();
        assert_eq!(to, vec![Coverage::Lost, Coverage::NoCoverage], "{ch:?}");
    }
}
