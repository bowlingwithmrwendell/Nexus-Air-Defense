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
