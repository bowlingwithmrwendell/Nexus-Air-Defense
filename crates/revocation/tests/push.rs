//! A-6 (#28) over real NATS: revocations reach a connected edge ahead of telemetry, in ≤ 1 s.
//!
//! **How revocations go "ahead of telemetry".** NATS has no priority inside one connection, so a
//! revocation sent on the same link as a telemetry flood waits in the same TCP buffer. Here the
//! edge has **two leaf-node connections** to the core, one per account:
//!
//! ```text
//!   edge-01 leaf ── SEC link (security account: revocations, acks) ──► core hub
//!                └─ TEL link (telemetry account: tracks, health)    ──►
//! ```
//!
//! Each link has its own certificate, mapped to its account by the hub (`verify_and_map`), so a
//! telemetry client cannot even see the security subjects. Every test starts its own hub and
//! leaf with fresh E-1 test certificates. Needs `nats-server` (CI installs a pinned release); a
//! missing server fails in CI and skips locally.
//!
//! | Task | Test |
//! |---|---|
//! | #101 signed list on its own stream, ahead of telemetry | `revocation_reaches_*`, `telemetry_account_*` |
//! | #102 refuse bad lists; end the revoked session ≤ 1 s | `revocation_reaches_*`, `unsigned_list_on_the_bus_*` |
//! | #103 load test, evidence saved | `revocation_lands_within_1_s_while_telemetry_saturates_*` |
//! | #104 acknowledgement; missing ack → P1 | `revocation_reaches_*`, `edge_that_never_acknowledges_*` |

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use futures_util::StreamExt;
use nexus_bus::async_nats::{self, jetstream};
use nexus_bus::{connect, TlsFiles};
use nexus_revocation::*;
use nexus_security::access::Decision;
use nexus_test_pki::{TestCert, TestPki};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey as SoftKey};
use serde_json::Value;
use tokio::sync::{mpsc, Mutex};

const ORG: &str = "Nexus Air Defense TEST CA - test builds only";

fn server_binary() -> Option<PathBuf> {
    let bin = std::env::var_os("NATS_SERVER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("nats-server"));
    let ok = Command::new(&bin)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        return Some(bin);
    }
    if std::env::var_os("CI").is_some() {
        panic!("CI must run the A-6 bus tests: nats-server not found");
    }
    eprintln!("skipping A-6 bus test locally: nats-server not installed");
    None
}

fn free_port() -> u16 {
    // Never the same port twice in this test run (see nexus-test-net).
    nexus_test_net::free_port()
}

fn write(dir: &Path, name: &str, contents: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, contents).unwrap();
    p
}

/// Service identities. Each name is a certificate; the hub or leaf maps it to one account.
const IDS: [(&str, &str); 8] = [
    ("hub", "core-hub"),
    ("leaf", "edge-01"),
    ("link_sec", "edge-01-link-sec"),
    ("link_tel", "edge-01-link-tel"),
    ("core_sec", "core-security"),
    ("core_tel", "core-telemetry"),
    ("edge_sec", "edge-01-security"),
    ("edge_tel", "edge-01-telemetry"),
];

fn dn(cn: &str) -> String {
    format!("CN={cn},OU=service,O={ORG}")
}

struct Cluster {
    dir: PathBuf,
    hub: Child,
    leaf: Child,
    hub_port: u16,
    edge_port: u16,
    _pki: TestPki,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for c in [&mut self.hub, &mut self.leaf] {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Cluster {
    fn start(bin: &Path) -> Self {
        let dir =
            std::env::temp_dir().join(format!("nad-a6-{}-{}", std::process::id(), free_port()));
        std::fs::create_dir_all(&dir).unwrap();
        let pki = TestPki::generate().unwrap();
        pki.write_to(&dir).unwrap();
        for (name, cn) in IDS {
            let c: TestCert = pki.issue_service_cert(name, cn).unwrap();
            write(&dir, &format!("{name}.cert.pem"), &c.cert_pem);
            write(&dir, &format!("{name}.key.pem"), &c.key_pem);
        }
        let ca = dir.join("ca.cert.pem").display().to_string();
        let d = dir.display().to_string();
        let tls = |who: &str| {
            format!(
                "tls {{ cert_file: \"{d}/{who}.cert.pem\", key_file: \"{d}/{who}.key.pem\", ca_file: \"{ca}\", verify_and_map: true, timeout: 2 }}"
            )
        };
        let users = |cns: &[&str]| {
            cns.iter()
                .map(|cn| format!("{{ user: \"{}\" }}", dn(cn)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let (hub_port, leaf_listen, edge_port) = (free_port(), free_port(), free_port());
        write(
            &dir,
            "hub.conf",
            &format!(
                "server_name: core-hub\nlisten: 127.0.0.1:{hub_port}\n{}\n\
                 jetstream {{ store_dir: \"{d}/hub-js\", domain: core }}\n\
                 accounts {{\n  SEC: {{ jetstream: enabled, users: [ {} ] }}\n  TEL: {{ users: [ {} ] }}\n}}\n\
                 leafnodes {{ listen: 127.0.0.1:{leaf_listen}\n {} }}\n",
                tls("hub"),
                users(&["core-security", "edge-01-link-sec"]),
                users(&["core-telemetry", "edge-01-link-tel"]),
                tls("hub"),
            ),
        );
        let remote = |acct: &str, who: &str| {
            format!(
                "{{ url: \"tls://127.0.0.1:{leaf_listen}\", account: {acct}, tls {{ cert_file: \"{d}/{who}.cert.pem\", key_file: \"{d}/{who}.key.pem\", ca_file: \"{ca}\" }} }}"
            )
        };
        write(
            &dir,
            "leaf.conf",
            &format!(
                "server_name: edge-01\nlisten: 127.0.0.1:{edge_port}\n{}\n\
                 accounts {{\n  SEC: {{ users: [ {} ] }}\n  TEL: {{ users: [ {} ] }}\n}}\n\
                 leafnodes {{ reconnect: 1, remotes: [ {}, {} ] }}\n",
                tls("leaf"),
                users(&["edge-01-security"]),
                users(&["edge-01-telemetry"]),
                remote("SEC", "link_sec"),
                remote("TEL", "link_tel"),
            ),
        );
        let spawn = |conf: &str, port: u16, name: &str| {
            let log = std::fs::File::create(dir.join(format!("{conf}.log"))).unwrap();
            let mut child = Command::new(bin)
                .arg("-c")
                .arg(dir.join(conf))
                .stdout(Stdio::null())
                .stderr(log)
                .spawn()
                .expect("start nats-server");
            if let Err(e) =
                nexus_test_net::wait_nats(&mut child, port, name, Duration::from_secs(10))
            {
                panic!("nats-server did not start ({conf}): {e:?}");
            }
            child
        };
        let hub = spawn("hub.conf", hub_port, "core-hub");
        let leaf = spawn("leaf.conf", edge_port, "edge-01");
        Self {
            dir,
            hub,
            leaf,
            hub_port,
            edge_port,
            _pki: pki,
        }
    }

    fn files(&self, who: &str) -> TlsFiles {
        TlsFiles {
            ca: self.dir.join("ca.cert.pem"),
            cert: self.dir.join(format!("{who}.cert.pem")),
            key: self.dir.join(format!("{who}.key.pem")),
        }
    }

    async fn core(&self, who: &str) -> async_nats::Client {
        connect(
            &format!("tls://127.0.0.1:{}", self.hub_port),
            &self.files(who),
        )
        .await
        .unwrap_or_else(|e| panic!("core {who}: {e}\n{}", self.logs()))
    }

    async fn edge(&self, who: &str) -> async_nats::Client {
        connect(
            &format!("tls://127.0.0.1:{}", self.edge_port),
            &self.files(who),
        )
        .await
        .unwrap_or_else(|e| panic!("edge {who}: {e}\n{}", self.logs()))
    }

    fn logs(&self) -> String {
        ["hub.conf.log", "leaf.conf.log"]
            .iter()
            .map(|f| std::fs::read_to_string(self.dir.join(f)).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Repeats a publish from `from` until `to` receives it: the link and its interest are up.
async fn wait_route(from: &async_nats::Client, to: &async_nats::Client, subject: &str) {
    // Bug #408: returns once the server has the subscription (flush alone does not).
    let mut sub = nexus_bus::subscribe_ready(to, subject.to_string())
        .await
        .unwrap();
    let t = Instant::now();
    loop {
        from.publish(subject.to_string(), "ping".into())
            .await
            .unwrap();
        from.flush().await.unwrap();
        if tokio::time::timeout(Duration::from_millis(200), sub.next())
            .await
            .is_ok()
        {
            return;
        }
        assert!(
            t.elapsed() < Duration::from_secs(15),
            "route for {subject} did not come up"
        );
    }
}

struct Soft(SoftKey);

impl ListSigner for Soft {
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let s: Signature = self.0.sign(m);
        Ok(s.to_bytes().to_vec())
    }
}

fn soft_key() -> (Soft, Vec<u8>) {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).unwrap();
    let k = SoftKey::from_slice(&b).unwrap();
    let public = k.verifying_key().to_sec1_bytes().to_vec();
    (Soft(k), public)
}

/// The edge side running on the security link: guard + listener + audit stream.
struct Edge {
    guard: Arc<Mutex<RevocationGuard>>,
    audit: mpsc::UnboundedReceiver<Value>,
}

async fn start_edge(c: &Cluster, core_public: &[u8]) -> Edge {
    let guard = Arc::new(Mutex::new(
        RevocationGuard::new(core_public, "edge-01").unwrap(),
    ));
    let (tx, audit) = mpsc::unbounded_channel();
    let client = c.edge("edge_sec").await;
    tokio::spawn(serve_edge(client, guard.clone(), tx));
    Edge { guard, audit }
}

/// The core's security side: authority, JetStream stream, ack subscription.
struct Core {
    auth: RevocationAuthority<Soft>,
    js: jetstream::Context,
    client: async_nats::Client,
    acks: async_nats::Subscriber,
}

async fn start_core(c: &Cluster, signer: Soft) -> Core {
    let client = c.core("core_sec").await;
    let js = jetstream::new(client.clone());
    js.get_or_create_stream(jetstream::stream::Config {
        name: "REVOCATIONS".into(),
        subjects: vec![SECURITY_SUBJECT.into()],
        max_messages: 1000,
        ..Default::default()
    })
    .await
    .unwrap();
    let acks = client
        .subscribe(format!("{ACK_SUBJECT_PREFIX}.*"))
        .await
        .unwrap();
    client.flush().await.unwrap();
    Core {
        auth: RevocationAuthority::new(signer, Duration::from_secs(60)).unwrap(),
        js,
        client,
        acks,
    }
}

impl Core {
    /// Signs and stores the list in the core's stream (acknowledged by JetStream), which also
    /// delivers it to every subscribed edge.
    async fn push(&mut self, list: Vec<u8>) {
        self.js
            .publish(SECURITY_SUBJECT, list.into())
            .await
            .unwrap()
            .await
            .expect("JetStream stored the list");
    }
}

/// Waits for an audit event matching `f`, or panics after `limit`.
async fn wait_event(edge: &mut Edge, limit: Duration, f: impl Fn(&Value) -> bool) -> Value {
    let t = Instant::now();
    loop {
        let left = limit.saturating_sub(t.elapsed());
        match tokio::time::timeout(left, edge.audit.recv()).await {
            Ok(Some(ev)) if f(&ev) => return ev,
            Ok(Some(_)) => continue,
            _ => panic!("no matching audit event within {limit:?}"),
        }
    }
}

/// Gets the edge holding list #1 (heartbeat) so sessions can open, and the route proven up.
async fn prime(core: &mut Core, edge: &mut Edge) {
    let t = Instant::now();
    loop {
        let l = core.auth.sign_next(SystemTime::now()).unwrap();
        core.push(l).await;
        let got = tokio::time::timeout(Duration::from_millis(300), async {
            loop {
                match edge.audit.recv().await {
                    Some(ev) if ev["action"] == "REVOCATION_LIST_APPLIED" => return,
                    Some(_) => continue,
                    None => panic!("edge listener stopped"),
                }
            }
        })
        .await;
        if got.is_ok() {
            return;
        }
        assert!(
            t.elapsed() < Duration::from_secs(15),
            "security route did not come up"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_reaches_connected_edge_ends_the_session_and_is_acknowledged_within_1_s() {
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(&bin);
    let (signer, public) = soft_key();
    let mut core = start_core(&c, signer).await;
    let mut edge = start_edge(&c, &public).await;
    prime(&mut core, &mut edge).await;

    let mut acks = AckTracker::new(["edge-01"]);
    let (d, _) = edge.guard.lock().await.open_session(
        "s-chen",
        "op.chen",
        "operator",
        "0a",
        "console-01",
        SystemTime::now(),
    );
    assert_eq!(d, Decision::Allow);

    let t0 = Instant::now();
    let list = core
        .auth
        .revoke("op.chen", "0a", SystemTime::now())
        .unwrap();
    let seq = core.auth.seq();
    acks.published(seq, SystemTime::now());
    core.push(list).await;
    let ended = wait_event(&mut edge, REVOCATION_TO_EDGE_MAX, |e| {
        e["action"] == "SESSION_END"
    })
    .await;
    let took = t0.elapsed();
    assert!(
        took <= REVOCATION_TO_EDGE_MAX,
        "session ended after {took:?}"
    );
    assert_eq!(ended["actor"]["principal_id"], "op.chen");
    assert_eq!(
        ended["threat_indicators"],
        serde_json::json!(["CREDENTIAL_REVOKED"])
    );
    let (d, _) = edge.guard.lock().await.open_session(
        "s-chen-2",
        "op.chen",
        "operator",
        "0a",
        "console-01",
        SystemTime::now(),
    );
    assert_eq!(
        d,
        Decision::Deny,
        "revoked operator signed in again at the edge"
    );

    // The edge's acknowledgement reaches the core on the same security link.
    loop {
        let m = tokio::time::timeout(Duration::from_secs(2), core.acks.next())
            .await
            .expect("no acknowledgement")
            .unwrap();
        let ack: Ack = serde_json::from_slice(&m.payload).unwrap();
        acks.acknowledged(&ack);
        if ack.seq == seq {
            break;
        }
    }
    assert_eq!(acks.confirmed("edge-01"), Some(seq));
    assert!(acks
        .overdue(
            Duration::from_secs(2),
            SystemTime::now() + Duration::from_secs(5)
        )
        .is_empty());
    eprintln!("A6_PUSH revoke -> session ended at edge in {took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsigned_list_on_the_bus_is_refused_logged_and_never_acknowledged() {
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(&bin);
    let (signer, public) = soft_key();
    let mut core = start_core(&c, signer).await;
    let mut edge = start_edge(&c, &public).await;
    prime(&mut core, &mut edge).await;
    let held = edge.guard.lock().await.held_seq();

    core.client
        .publish(SECURITY_SUBJECT, "nadrl1.7b7d".into())
        .await
        .unwrap();
    core.client.flush().await.unwrap();
    let ev = wait_event(&mut edge, Duration::from_secs(2), |e| {
        e["action"] == "REVOCATION_LIST_RECEIVED"
    })
    .await;
    assert_eq!(ev["decision"], "DENY");
    assert_eq!(
        ev["threat_indicators"],
        serde_json::json!(["REVOCATION_LIST_UNSIGNED"])
    );
    assert_eq!(edge.guard.lock().await.held_seq(), held);
    // Acks for the priming lists may still be queued; none may be newer than what is held.
    while let Ok(Some(m)) = tokio::time::timeout(Duration::from_millis(500), core.acks.next()).await
    {
        let ack: Ack = serde_json::from_slice(&m.payload).unwrap();
        assert!(Some(ack.seq) <= held, "a refused list was acknowledged");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn telemetry_account_cannot_see_or_send_on_the_security_link() {
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(&bin);
    let (signer, public) = soft_key();
    let mut core = start_core(&c, signer).await;
    let mut edge = start_edge(&c, &public).await;
    prime(&mut core, &mut edge).await;

    // A telemetry client at the core forges a list on the security subject: the edge never
    // receives it, because the two accounts do not share subjects.
    let tel = c.core("core_tel").await;
    let (rogue, _) = soft_key();
    let mut rogue_auth = RevocationAuthority::new(rogue, Duration::from_secs(60)).unwrap();
    for _ in 0..5 {
        tel.publish(
            SECURITY_SUBJECT,
            rogue_auth.sign_next(SystemTime::now()).unwrap().into(),
        )
        .await
        .unwrap();
    }
    tel.flush().await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(1), edge.audit.recv()).await;
    assert!(
        got.is_err(),
        "the security listener heard the telemetry account: {got:?}"
    );

    // And a telemetry client at the edge cannot listen to revocations or acknowledgements.
    let edge_tel = c.edge("edge_tel").await;
    // Bug #408: returns once the server has the subscription (flush alone does not).
    let mut spy = nexus_bus::subscribe_ready(&edge_tel, "security.>")
        .await
        .unwrap();
    let l = core
        .auth
        .revoke("op.chen", "0a", SystemTime::now())
        .unwrap();
    core.push(l).await;
    wait_event(&mut edge, REVOCATION_TO_EDGE_MAX, |e| {
        e["action"] == "REVOCATION_LIST_APPLIED"
    })
    .await;
    let seen = tokio::time::timeout(Duration::from_millis(500), spy.next()).await;
    assert!(seen.is_err(), "telemetry account saw security traffic");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edge_that_never_acknowledges_raises_a_p1_alert() {
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(&bin);
    let (signer, public) = soft_key();
    let mut core = start_core(&c, signer).await;
    let mut edge = start_edge(&c, &public).await;
    prime(&mut core, &mut edge).await;
    // edge-02 is expected but not running (cut off, crashed, or tampered with).
    let mut acks = AckTracker::new(["edge-01", "edge-02"]);
    let l = core
        .auth
        .revoke("op.chen", "0a", SystemTime::now())
        .unwrap();
    let seq = core.auth.seq();
    let sent = SystemTime::now();
    acks.published(seq, sent);
    core.push(l).await;
    let deadline = Duration::from_secs(2);
    let until = Instant::now() + deadline;
    while Instant::now() < until {
        if let Ok(Some(m)) =
            tokio::time::timeout(Duration::from_millis(100), core.acks.next()).await
        {
            acks.acknowledged(&serde_json::from_slice(&m.payload).unwrap());
        }
    }
    let alerts = acks.overdue(deadline, SystemTime::now());
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(
        (
            alerts[0].priority,
            alerts[0].edge_node.as_str(),
            alerts[0].seq
        ),
        ("P1", "edge-02", seq)
    );
    assert_eq!(acks.confirmed("edge-01"), Some(seq));
}

/// #103: saturate the telemetry link in both directions, then revoke repeatedly. Every
/// revocation must end the session at the edge within 1 s. Evidence is written to
/// `$NAD_EVIDENCE_DIR` (default `target/evidence`) and printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn revocation_lands_within_1_s_while_telemetry_saturates_the_backhaul() {
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(&bin);
    let (signer, public) = soft_key();
    let mut core = start_core(&c, signer).await;
    let mut edge = start_edge(&c, &public).await;
    prime(&mut core, &mut edge).await;

    // Telemetry flood: edge -> core (tracks) and core -> edge (bulk), 64 KiB messages.
    let (core_tel, edge_tel) = (c.core("core_tel").await, c.edge("edge_tel").await);
    wait_route(&edge_tel, &core_tel, "telemetry.track").await;
    wait_route(&core_tel, &edge_tel, "telemetry.bulk").await;
    let stop = Arc::new(AtomicBool::new(false));
    let bytes = Arc::new(AtomicU64::new(0));
    let mut tasks = vec![];
    for (client, subject) in [
        (core_tel.clone(), "telemetry.track"),
        (edge_tel.clone(), "telemetry.bulk"),
    ] {
        // Drain at the receiving side so the data really crosses the link.
        let mut sub = client.subscribe(subject).await.unwrap();
        let b = bytes.clone();
        tasks.push(tokio::spawn(async move {
            while let Some(m) = sub.next().await {
                b.fetch_add(m.payload.len() as u64, Ordering::Relaxed);
            }
        }));
    }
    let payload = bytes::Bytes::from(vec![0x5au8; 64 * 1024]);
    for (client, subject) in [
        (edge_tel.clone(), "telemetry.track"),
        (core_tel.clone(), "telemetry.bulk"),
    ] {
        for _ in 0..2 {
            let (client, stop, payload) = (client.clone(), stop.clone(), payload.clone());
            tasks.push(tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    if client.publish(subject, payload.clone()).await.is_err() {
                        break;
                    }
                }
            }));
        }
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let flood_start = (Instant::now(), bytes.load(Ordering::Relaxed));

    const N: usize = 20;
    let mut took = Vec::with_capacity(N);
    for i in 0..N {
        let who = format!("op.load{i:02}");
        let (d, _) = edge.guard.lock().await.open_session(
            &format!("s-{i}"),
            &who,
            "operator",
            &format!("{i:02x}"),
            "console-01",
            SystemTime::now(),
        );
        assert_eq!(d, Decision::Allow);
        let t0 = Instant::now();
        let l = core
            .auth
            .revoke(&who, &format!("{i:02x}"), SystemTime::now())
            .unwrap();
        core.push(l).await;
        let ev = wait_event(&mut edge, Duration::from_secs(5), |e| {
            e["action"] == "SESSION_END" && e["actor"]["principal_id"] == who.as_str()
        })
        .await;
        assert_eq!(ev["decision"], "QUARANTINE");
        took.push(t0.elapsed().as_secs_f64() * 1000.0);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (t, b0) = flood_start;
    let mbps = (bytes.load(Ordering::Relaxed) - b0) as f64 * 8.0 / 1e6 / t.elapsed().as_secs_f64();
    stop.store(true, Ordering::Relaxed);
    for t in tasks {
        t.abort();
    }

    let mut sorted = took.clone();
    sorted.sort_by(f64::total_cmp);
    let max = *sorted.last().unwrap();
    let evidence = serde_json::json!({
        "test": "TC-G-01 / A-6 #103: revocation under telemetry saturation",
        "story": "A-6 (#28)",
        "when_utc": nexus_security::access::audit_event(
            &nexus_security::access::LoginRequest { principal: "harness".into(), role: "test".into(), local: true, device_fingerprint: "ci".into(), source_ip: "127.0.0.1".into() },
            "EVIDENCE", "a6", Decision::Allow, &[], "NONE", SystemTime::now())["timestamp_utc"],
        "setup": "one host; NATS hub + leaf, mTLS; security and telemetry on separate leaf links; 4 publishers of 64 KiB telemetry, both directions",
        "telemetry_mbit_per_s": (mbps * 10.0).round() / 10.0,
        "revocations": N,
        "revoke_to_session_end_ms": { "p50": sorted[N / 2], "max": max, "all": took },
        "budget_ms": REVOCATION_TO_EDGE_MAX.as_millis() as u64,
        "pass": max <= REVOCATION_TO_EDGE_MAX.as_secs_f64() * 1000.0,
    });
    let dir = std::env::var_os("NAD_EVIDENCE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/evidence"));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("a6-revocation-under-load.json");
    std::fs::write(&file, serde_json::to_string_pretty(&evidence).unwrap()).unwrap();
    eprintln!("A6_LOAD {} -> {}", evidence, file.display());
    assert!(
        mbps > 100.0,
        "telemetry flood too light to count as saturation: {mbps:.0} Mbit/s"
    );
    assert!(
        max <= 1000.0,
        "a revocation took {max:.1} ms under load (budget 1000 ms)"
    );
}
