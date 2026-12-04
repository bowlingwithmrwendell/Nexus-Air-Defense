//! CORE-1 against a real three-server JetStream cluster (local, plain listeners: these tests are
//! about Raft and confirmation; mutual TLS is covered by E-3). Synthetic records only (G-4).
//!
//! TC-4.3-02 Zero data loss: every acknowledged write exists after the active node is lost.
//! TC-4.3-07 Quorum loss: writes stop safely, a P1 is raised, nothing diverges.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nexus_bus::async_nats::{self, ServerAddr};
use nexus_core_state::{config, Store, WriteError, REPLICAS, STREAM};
use serde_json::Value;

use nexus_core_state::node::FAILBACK_APPROVER_ROLE;
/// CORE-5: the stable period in these tests (60 s in service).
const FB_STABLE_MS: u64 = 2_000;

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
        panic!("CI must run the CORE-1 tests: nats-server not found");
    }
    eprintln!("skipping CORE-1 cluster test locally: nats-server not installed");
    None
}

/// At most this many three-server clusters run at once. With every test starting its own,
/// an overloaded machine can repeat a Raft election (seen once: a 14.4 s write pause, against
/// 4-8 s otherwise), so timing results would reflect the test machine, not the store.
const MAX_LIVE_CLUSTERS: usize = 4;
static LIVE: (std::sync::Mutex<usize>, std::sync::Condvar) =
    (std::sync::Mutex::new(0), std::sync::Condvar::new());

/// A slot among the live clusters; freed when the cluster is dropped.
struct Slot;

impl Slot {
    fn take() -> Slot {
        let (m, cv) = &LIVE;
        let mut n = m.lock().unwrap_or_else(|p| p.into_inner());
        while *n >= MAX_LIVE_CLUSTERS {
            n = cv.wait(n).unwrap_or_else(|p| p.into_inner());
        }
        *n += 1;
        Slot
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let (m, cv) = &LIVE;
        *m.lock().unwrap_or_else(|p| p.into_inner()) -= 1;
        cv.notify_one();
    }
}

struct Cluster {
    bin: PathBuf,
    dir: PathBuf,
    names: Vec<String>,
    ports: Vec<u16>,
    confs: Vec<PathBuf>,
    nodes: Vec<Option<Child>>,
    _slot: Slot,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for n in self.nodes.iter_mut().flatten() {
            let _ = n.kill();
            let _ = n.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Cluster {
    fn start(bin: PathBuf) -> Cluster {
        let slot = Slot::take();
        let tag = nexus_test_net::unique_name("core1");
        let dir = std::env::temp_dir().join(format!("nad-core1-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ports: Vec<u16> = (0..3).map(|_| nexus_test_net::free_port()).collect();
        let routes: Vec<u16> = (0..3).map(|_| nexus_test_net::free_port()).collect();
        let names: Vec<String> = (0..3).map(|i| format!("{tag}-n{i}")).collect();
        let mut confs = Vec::new();
        for i in 0..3 {
            let others: Vec<String> = (0..3)
                .filter(|j| *j != i)
                .map(|j| format!("\"nats-route://127.0.0.1:{}\"", routes[j]))
                .collect();
            let conf = format!(
                "server_name: {}\nlisten: 127.0.0.1:{}\njetstream {{ store_dir: \"{}\" }}\n\
                 cluster {{ name: {tag}, listen: 127.0.0.1:{}, routes: [{}] }}\n",
                names[i],
                ports[i],
                dir.join(format!("js{i}")).display(),
                routes[i],
                others.join(", ")
            );
            let p = dir.join(format!("n{i}.conf"));
            std::fs::write(&p, conf).unwrap();
            confs.push(p);
        }
        let mut c = Cluster {
            bin,
            dir,
            names,
            ports,
            confs,
            nodes: vec![None, None, None],
            _slot: slot,
        };
        for i in 0..3 {
            c.up(i);
        }
        c
    }

    fn up(&mut self, i: usize) {
        let mut child = Command::new(&self.bin)
            .arg("-c")
            .arg(&self.confs[i])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start nats-server");
        if let Err(e) = nexus_test_net::wait_nats(
            &mut child,
            self.ports[i],
            &self.names[i],
            Duration::from_secs(10),
        ) {
            let _ = child.kill();
            panic!("nats-server {i} did not start: {e:?}");
        }
        self.nodes[i] = Some(child);
    }

    fn down(&mut self, i: usize) {
        if let Some(mut n) = self.nodes[i].take() {
            let _ = n.kill();
            let _ = n.wait();
        }
    }

    fn index_of(&self, name: &str) -> usize {
        self.names
            .iter()
            .position(|n| n == name)
            .expect("known server")
    }

    async fn client(&self) -> async_nats::Client {
        let addrs: Vec<ServerAddr> = self
            .ports
            .iter()
            .map(|p| format!("127.0.0.1:{p}").parse().unwrap())
            .collect();
        async_nats::ConnectOptions::new()
            .retry_on_initial_connect()
            .connect(addrs)
            .await
            .unwrap()
    }
}

type Alarms = Arc<Mutex<Vec<Value>>>;

/// Opens the store once the cluster has elected its JetStream leader (a few seconds).
async fn open(c: &Cluster) -> (Store, Alarms) {
    let alarms: Alarms = Arc::new(Mutex::new(Vec::new()));
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let a = alarms.clone();
        match Store::open(c.client().await, move |e| a.lock().unwrap().push(e)).await {
            Ok(s) => return (s, alarms),
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Err(e) => panic!("store did not open: {e}"),
        }
    }
}

fn ids(records: &[nexus_core_state::Record]) -> Vec<String> {
    records.iter().filter_map(|r| r.id.clone()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_stream_has_three_replicas_on_file_storage() {
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(bin);
    let (mut s, _) = open(&c).await;
    let cfg = config();
    assert_eq!((cfg.name.as_str(), cfg.num_replicas), (STREAM, REPLICAS));
    assert_eq!(
        cfg.storage,
        async_nats::jetstream::stream::StorageType::File
    );
    let (leader, replicas) = s.cluster().await.unwrap();
    assert!(leader.is_some());
    assert_eq!(replicas, 3);
    assert!(matches!(
        s.write("track", "bad key", "x", b"{}".to_vec()).await,
        Err(WriteError::BadName(_))
    ));
}

/// TC-4.3-02: write continuously, lose the stream's leader mid-write, keep writing.
#[tokio::test(flavor = "multi_thread")]
async fn every_acknowledged_write_survives_losing_the_active_node() {
    let Some(bin) = server_binary() else { return };
    let mut c = Cluster::start(bin);
    let (mut s, _) = open(&c).await;
    let mut acked = Vec::new();
    let mut after_loss = 0;
    let mut stall = Duration::ZERO;
    for i in 0..300u32 {
        if i == 100 {
            let (leader, _) = s.cluster().await.unwrap();
            let k = c.index_of(&leader.unwrap());
            c.down(k);
        }
        let id = format!("w{i:04}");
        let body = format!("{{\"track\":\"T{i}\",\"lat\":32.9}}").into_bytes();
        // As the core does: an unconfirmed write is retried with the same id until confirmed.
        let deadline = Instant::now() + Duration::from_secs(20);
        let started = Instant::now();
        loop {
            match s
                .write("track", &format!("T{i:04}"), &id, body.clone())
                .await
            {
                Ok(_) => {
                    stall = stall.max(started.elapsed());
                    acked.push(id);
                    if i >= 100 {
                        after_loss += 1;
                    }
                    break;
                }
                Err(_) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(200)).await
                }
                Err(e) => panic!("write {i} not confirmed within 20 s: {e:?}"),
            }
        }
    }
    assert_eq!(
        after_loss, 200,
        "every write after the loss confirmed, after retries"
    );
    eprintln!("CORE1_STALL_MS {}", stall.as_millis());
    assert!(
        stall < Duration::from_secs(10),
        "one write waited {} ms",
        stall.as_millis()
    );
    let stored = ids(&s.read_all().await.unwrap());
    let unique: BTreeSet<&String> = stored.iter().collect();
    assert_eq!(unique.len(), stored.len(), "no write stored twice");
    let missing: Vec<&String> = acked.iter().filter(|a| !unique.contains(a)).collect();
    assert!(missing.is_empty(), "acknowledged but lost: {missing:?}");
}

/// TC-4.3-07: lose two of three replicas. Nothing is reported written, one P1, nothing
/// diverges; with one back, writes resume and retries are stored once.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_majority_writes_stop_safely_and_resume_when_it_returns() {
    let Some(bin) = server_binary() else { return };
    let mut c = Cluster::start(bin);
    let (mut s, alarms) = open(&c).await;
    let mut acked: Vec<String> = Vec::new();
    for i in 0..20u32 {
        let id = format!("a{i}");
        s.write("audit", "core", &id, b"{}".to_vec()).await.unwrap();
        acked.push(id);
    }
    // Two servers down: only one left, which cannot be a majority.
    c.down(0);
    c.down(1);
    let mut attempted = Vec::new();
    for i in 0..3u32 {
        let id = format!("b{i}");
        let t0 = Instant::now();
        let r = s.write("audit", "core", &id, b"{}".to_vec()).await;
        assert!(matches!(r, Err(WriteError::NotConfirmed(_))), "{r:?}");
        assert!(
            t0.elapsed() < Duration::from_secs(4),
            "a failed write does not hang"
        );
        attempted.push(id);
    }
    assert!(!s.has_quorum());
    let p1: Vec<Value> = alarms
        .lock()
        .unwrap()
        .iter()
        .filter(|a| a["code"] == "CORE_STATE_NO_QUORUM")
        .cloned()
        .collect();
    assert_eq!(p1.len(), 1, "one P1, not one per write");
    assert_eq!(p1[0]["priority"], "P1");

    // One server back: a majority again. Retry the unconfirmed writes with the same ids.
    c.up(0);
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut retried = 0;
    while retried < attempted.len() {
        let id = attempted[retried].clone();
        match s.write("audit", "core", &id, b"{}".to_vec()).await {
            Ok(_) => {
                acked.push(id);
                retried += 1;
            }
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(500)).await
            }
            Err(e) => panic!("writes did not resume: {e:?}"),
        }
    }
    assert!(s.has_quorum());
    let restored = alarms
        .lock()
        .unwrap()
        .iter()
        .filter(|a| a["code"] == "CORE_STATE_QUORUM_RESTORED")
        .count();
    assert_eq!(restored, 1);
    let stored = ids(&s.read_all().await.unwrap());
    let mut count: HashMap<&String, u32> = HashMap::new();
    for id in &stored {
        *count.entry(id).or_default() += 1;
    }
    assert!(
        count.values().all(|n| *n == 1),
        "nothing stored twice: {count:?}"
    );
    let known: BTreeSet<&String> = acked.iter().chain(attempted.iter()).collect();
    assert!(
        stored.iter().all(|id| known.contains(id)),
        "nothing unexpected stored"
    );
    assert!(
        acked.iter().all(|id| count.contains_key(id)),
        "every acknowledged write stored"
    );
}

/// Planned maintenance: the leader hands over first, then its server stops. Writes keep
/// being confirmed well inside the 5 s RTO (under 3.5 s), and nothing is lost or stored twice.
#[tokio::test(flavor = "multi_thread")]
async fn a_planned_hand_over_keeps_writes_inside_the_rto() {
    let Some(bin) = server_binary() else { return };
    let mut c = Cluster::start(bin);
    let (mut s, _) = open(&c).await;
    for i in 0..20u32 {
        s.write("track", "T", &format!("p{i}"), b"{}".to_vec())
            .await
            .unwrap();
    }
    let (old, _) = s.cluster().await.unwrap();
    let old = old.unwrap();
    let t0 = Instant::now();
    s.step_down().await.unwrap();
    let mut stall = Duration::ZERO;
    let mut acked = 20;
    for i in 20..120u32 {
        if i == 40 {
            let k = c.index_of(&old);
            c.down(k);
        }
        let id = format!("p{i}");
        let started = Instant::now();
        loop {
            match s.write("track", "T", &id, b"{}".to_vec()).await {
                Ok(_) => break,
                Err(_) if started.elapsed() < Duration::from_secs(20) => {
                    tokio::time::sleep(Duration::from_millis(50)).await
                }
                Err(e) => panic!("write {i}: {e:?}"),
            }
        }
        stall = stall.max(started.elapsed());
        acked += 1;
    }
    let (new, _) = s.cluster().await.unwrap();
    assert_ne!(new.as_deref(), Some(old.as_str()), "leadership moved");
    eprintln!(
        "PLANNED_STALL_MS {} (hand-over started {} ms before)",
        stall.as_millis(),
        t0.elapsed().as_millis()
    );
    // Usually about 53 ms. If the stopped server is the one this client is connected to,
    // one in-flight write can wait out the 2 s write timeout and be retried (seen 1 run in
    // 20: 2056 ms). An election (no hand-over) takes at least 4 s, so 3.5 s tells the two
    // apart every time while staying inside the 5 s RTO.
    assert!(
        stall < Duration::from_millis(3_500),
        "a planned hand-over kept one write waiting {} ms",
        stall.as_millis()
    );
    let stored = ids(&s.read_all().await.unwrap());
    let unique: BTreeSet<&String> = stored.iter().collect();
    assert_eq!((unique.len(), stored.len()), (acked, acked));
}

/// How long writes wait across a leader loss, with the client on a server that stays up (so
/// only the Raft election counts). Measurement only.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn stall_with_the_client_on_a_surviving_server() {
    let Some(bin) = server_binary() else { return };
    let mut c = Cluster::start(bin);
    let (mut s, _) = open(&c).await;
    let (leader, _) = s.cluster().await.unwrap();
    let k = c.index_of(&leader.unwrap());
    let keep = (k + 1) % 3;
    let client = async_nats::ConnectOptions::new()
        .connect(format!("127.0.0.1:{}", c.ports[keep]))
        .await
        .unwrap();
    let mut s2 = Store::open(client, |_| {}).await.unwrap();
    s2.write("t", "k", "warm", b"{}".to_vec()).await.unwrap();
    c.down(k);
    let t0 = Instant::now();
    let mut i = 0;
    loop {
        i += 1;
        if s2
            .write("t", "k", &format!("x{i}"), b"{}".to_vec())
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    eprintln!("ELECTION_STALL_MS {}", t0.elapsed().as_millis());
}

/// TC-4.3-05 on a real cluster: one consensus server stopped. The store's observations
/// mark the core DEGRADED (Caution) once it has been gone more than 5 s, and HEALTHY again
/// 10 s after it is back. Exact boundaries are in `degraded.rs`.
#[tokio::test(flavor = "multi_thread")]
async fn losing_a_node_for_more_than_5_s_marks_the_core_degraded() {
    use nexus_core_state::degraded::{Cause, Status};
    let Some(bin) = server_binary() else { return };
    let mut c = Cluster::start(bin);
    let (mut s, _) = open(&c).await;
    let (leader, _) = s.cluster().await.unwrap();
    let lead = c.index_of(&leader.unwrap());
    let follower = (lead + 1) % 3;
    // The client stays on the leader's server so only the follower's loss is seen.
    let client = async_nats::ConnectOptions::new()
        .connect(format!("127.0.0.1:{}", c.ports[lead]))
        .await
        .unwrap();
    let alarms: Alarms = Arc::new(Mutex::new(Vec::new()));
    let sink = alarms.clone();
    let mut s = Store::open(client, move |e| sink.lock().unwrap().push(e))
        .await
        .unwrap();
    let t0 = Instant::now();
    let now = |t0: Instant| t0.elapsed().as_millis() as u64;
    let mut changes = Vec::new();
    let mut i = 0u32;
    // The last check that saw all three nodes: the 5 s counts from after it. (Under load a
    // follower can briefly report "not current" just before it is stopped.)
    let mut last_full = 0u64;
    // Two seconds all good: no change.
    while now(t0) < 2_000 {
        i += 1;
        s.write("audit", "core", &format!("d{i}"), b"{}".to_vec())
            .await
            .unwrap();
        if let Some(ch) = s.check_health(now(t0), "CORE-01").await {
            changes.push(ch);
        }
        if s.last_nodes_up() == 3 {
            last_full = now(t0);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(changes.is_empty(), "{changes:?}");
    c.down(follower);
    let lost_at = now(t0);
    while s.status() == Status::Healthy && now(t0) < lost_at + 30_000 {
        i += 1;
        let _ = s
            .write("audit", "core", &format!("d{i}"), b"{}".to_vec())
            .await;
        if let Some(ch) = s.check_health(now(t0), "CORE-01").await {
            changes.push(ch);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let d = changes.last().expect("DEGRADED");
    assert_eq!(
        (d.to, d.cause, d.nodes_up),
        (Status::Degraded, Cause::NodeLost, 2)
    );
    let after = d.at_ms - lost_at;
    eprintln!("CORE2_DEGRADED_AFTER_MS {after}");
    assert!(
        d.at_ms - last_full > 5_000,
        "DEGRADED {} ms after the last check with all three nodes",
        d.at_ms - last_full
    );
    assert!(after < 9_000, "DEGRADED {after} ms after the loss");
    assert_eq!(d.alert("CORE-01").unwrap()["level"], "CAUTION");
    c.up(follower);
    let back_at = now(t0);
    while s.status() == Status::Degraded && now(t0) < back_at + 60_000 {
        i += 1;
        let _ = s
            .write("audit", "core", &format!("d{i}"), b"{}".to_vec())
            .await;
        if let Some(ch) = s.check_health(now(t0), "CORE-01").await {
            changes.push(ch);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let h = changes.last().unwrap();
    assert_eq!((h.to, h.cause), (Status::Healthy, Cause::Recovered));
    eprintln!("CORE2_HEALTHY_AFTER_MS {}", h.at_ms - back_at);
    assert!(h.at_ms - back_at >= 10_000);
    assert_eq!(changes.len(), 2, "{changes:?}");
    let a = alarms.lock().unwrap();
    let codes: Vec<&str> = a.iter().filter_map(|e| e["code"].as_str()).collect();
    assert_eq!(
        codes.iter().filter(|c| **c == "CORE_DEGRADED").count(),
        1,
        "one Caution: {codes:?}"
    );
    assert_eq!(codes.iter().filter(|c| **c == "CORE_STATUS").count(), 2);
}

/// CORE-3 (ADR-017): two cores racing for the ACTIVE lease from the same revision: exactly
/// one is confirmed, every time. An orderly release lets the other take it.
#[tokio::test(flavor = "multi_thread")]
async fn two_cores_racing_for_the_lease_never_both_win() {
    use nexus_core_state::lease::{Claim, Lease};
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(bin);
    let _ = open(&c).await; // waits for the cluster's JetStream leader
    let a = Lease::open(c.client().await).await.unwrap();
    let b = Lease::open(c.client().await).await.unwrap();
    for round in 0..20 {
        // Both saw the same state (nobody holding it) and both claim from it.
        let (_, seen) = a.holder().await.unwrap();
        let (ra, rb) = tokio::join!(a.claim("CORE-A", seen), b.claim("CORE-B", seen));
        let (ra, rb) = (ra.unwrap(), rb.unwrap());
        let wins = [&ra, &rb]
            .iter()
            .filter(|r| matches!(r, Claim::Confirmed { .. }))
            .count();
        assert_eq!(wins, 1, "round {round}: {ra:?} {rb:?}");
        let (holder, _) = a.holder().await.unwrap();
        let winner = if matches!(ra, Claim::Confirmed { .. }) {
            "CORE-A"
        } else {
            "CORE-B"
        };
        assert_eq!(holder.as_deref(), Some(winner));
        let loser_saw = if winner == "CORE-A" { &rb } else { &ra };
        assert_eq!(loser_saw, &Claim::HeldBy(winner.into()));
        // Orderly handover: the winner releases; nobody holds it; the next round races again.
        let w = if winner == "CORE-A" { &a } else { &b };
        w.release(winner).await.unwrap();
        assert_eq!(a.holder().await.unwrap().0, None);
    }
    // A claim from an old revision cannot take the lease from a holder it never saw.
    let (_, stale) = a.holder().await.unwrap();
    assert!(matches!(
        a.claim("CORE-A", stale).await.unwrap(),
        Claim::Confirmed { .. }
    ));
    assert_eq!(
        b.claim("CORE-B", stale).await.unwrap(),
        Claim::HeldBy("CORE-A".into())
    );
    // Releasing a lease you do not hold changes nothing.
    b.release("CORE-B").await.unwrap();
    assert_eq!(b.holder().await.unwrap().0.as_deref(), Some("CORE-A"));
}

/// A claim made while the store is electing a new leader stays unresolved (never a false
/// "confirmed") and is confirmed once the election ends.
#[tokio::test(flavor = "multi_thread")]
async fn a_lease_claim_during_a_store_election_waits_then_confirms() {
    use nexus_core_state::lease::{Claim, Lease, LeaseError};
    let Some(bin) = server_binary() else { return };
    let mut c = Cluster::start(bin);
    let (mut s, _) = open(&c).await;
    let a = Lease::open(c.client().await).await.unwrap();
    let (_, none) = a.holder().await.unwrap();
    assert!(matches!(
        a.claim("CORE-A", none).await.unwrap(),
        Claim::Confirmed { .. }
    ));
    // The standby opens its handle at start-up, as a real core does, and keeps the last
    // revision it saw while the active core was alive.
    let b = Lease::open_existing(c.client().await).await.unwrap();
    let (_, seen) = b.holder().await.unwrap();
    let _ = s.cluster().await.unwrap();
    // Lose the server leading the lease bucket's stream (KV_CORE_LEASE).
    let info = nexus_bus::async_nats::jetstream::new(c.client().await)
        .get_stream("KV_CORE_LEASE")
        .await
        .unwrap()
        .info()
        .await
        .unwrap()
        .clone();
    let lead = info.cluster.unwrap().leader.unwrap();
    c.down(c.index_of(&lead));
    let t0 = Instant::now();
    let mut unresolved = 0;
    let claim = loop {
        match b.claim("CORE-B", seen).await {
            Ok(cl) => break cl,
            Err(LeaseError::Unresolved(_)) => {
                unresolved += 1;
                assert!(
                    t0.elapsed() < Duration::from_secs(20),
                    "claim never resolved"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    };
    eprintln!(
        "CORE3_LEASE_CLAIM_MS {} after {unresolved} unresolved tries",
        t0.elapsed().as_millis()
    );
    assert!(matches!(claim, Claim::Confirmed { .. }), "{claim:?}");
    assert_eq!(b.holder().await.unwrap().0.as_deref(), Some("CORE-B"));
}

/// CORE-3 TC-4.3-01 / TC-4.3-02 with two real core nodes: core A (primary) and its site's
/// store server are lost together. Core B serves within the RTO, the operator's session is
/// still valid there (no re-login), writes resume once B holds the lease, and every
/// acknowledged write is in the store.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_site_outage_moves_service_and_sessions_and_loses_no_write() {
    use nexus_core_state::failover::Role;
    use nexus_core_state::node::{Node, NodeConfig};
    let Some(bin) = server_binary() else { return };
    let mut c = Cluster::start(bin);
    let (mut s, _) = open(&c).await; // cluster up, stream created
    let origin = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
        * 1000.0;
    // Each core prefers its own site's server, and can use the others.
    let urls = |first: usize| -> Vec<ServerAddr> {
        (0..3)
            .map(|k| (first + k) % 3)
            .map(|k| format!("127.0.0.1:{}", c.ports[k]).parse().unwrap())
            .collect()
    };
    let node = |id: &str, peer: &str, primary: bool, addrs: Vec<ServerAddr>| {
        Node::start(
            NodeConfig {
                core_id: id.into(),
                peer_id: peer.into(),
                primary,
                clock_origin_unix_ms: origin,
                failback_stable_ms: FB_STABLE_MS,
            },
            move || async move {
                async_nats::ConnectOptions::new()
                    .retain_servers_order()
                    .connect(addrs)
                    .await
                    .map_err(|e| e.to_string())
            },
        )
    };
    let mut a = node("CORE-A", "CORE-B", true, urls(0));
    let b = node("CORE-B", "CORE-A", false, urls(1));
    let deadline = Instant::now() + Duration::from_secs(20);
    while !(a.role() == Some(Role::Active) && b.role() == Some(Role::Standby) && b.ready()) {
        assert!(Instant::now() < deadline, "{:?} {:?}", a.role(), b.role());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    a.open_session("tok123", "op-7").unwrap();
    let mut n = 0u32;
    let mut write = |node: &Node, k: u32| {
        for _ in 0..k {
            n += 1;
            node.write("track", "T1", &format!("w{n:05}"), b"{}".to_vec())
                .unwrap();
        }
    };
    for _ in 0..50 {
        write(&a, 5);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // The site goes dark: core A and its store server together. Writes A had not yet
    // confirmed are lost with it, but none of them was acknowledged.
    let a_acked = a.acked();
    let t_out = a.now_ms();
    a.stop();
    c.down(0);
    // Edges now send to core B.
    let mut served = None;
    let mut resumed = None;
    let mut events = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    while resumed.is_none() || b.pending() > 0 {
        write(&b, 2);
        tokio::time::sleep(Duration::from_millis(10)).await;
        for e in b.drain_events() {
            if e["kind"] == "core_failover_complete" && served.is_none() {
                served = Some(e["t_ms"].as_u64().unwrap() - t_out);
                assert!(b.session_valid("tok123"), "session not known on core B");
            }
            if e["kind"] == "core_writes_resumed" {
                resumed = Some(e["t_ms"].as_u64().unwrap() - t_out);
            }
            events.push(e);
        }
        if resumed.is_some() {
            // Stop feeding so the buffer drains.
            if b.pending() == 0 {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "B never resumed writes: {events:?}"
        );
    }
    let served = served.expect("B never served");
    eprintln!(
        "CORE3_SERVING_MS {served} CORE3_WRITES_RESUMED_MS {}",
        resumed.unwrap()
    );
    assert!(served <= 5_000, "RTO at the operator's screen {served} ms");
    assert!(b.session_valid("tok123"), "no re-login");
    // Every acknowledged write, from either core, is in the store; none twice.
    let mut acked = a_acked;
    acked.extend(b.acked());
    let stored = ids(&s.read_all().await.unwrap());
    let unique: BTreeSet<&String> = stored.iter().collect();
    assert_eq!(unique.len(), stored.len(), "nothing stored twice");
    let lost: Vec<&String> = acked.iter().filter(|x| !unique.contains(x)).collect();
    assert!(lost.is_empty(), "acknowledged but lost: {lost:?}");
    assert!(acked.len() > 250, "writes flowed: {}", acked.len());
}

fn origin_now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
        * 1000.0
}

fn start_node(
    c: &Cluster,
    id: &str,
    peer: &str,
    primary: bool,
    first: usize,
    origin: f64,
) -> nexus_core_state::node::Node {
    use nexus_core_state::node::{Node, NodeConfig};
    let addrs: Vec<ServerAddr> = (0..3)
        .map(|k| (first + k) % 3)
        .map(|k| format!("127.0.0.1:{}", c.ports[k]).parse().unwrap())
        .collect();
    Node::start(
        NodeConfig {
            core_id: id.into(),
            peer_id: peer.into(),
            primary,
            clock_origin_unix_ms: origin,
            failback_stable_ms: FB_STABLE_MS,
        },
        move || async move {
            async_nats::ConnectOptions::new()
                .retain_servers_order()
                .connect(addrs)
                .await
                .map_err(|e| e.to_string())
        },
    )
}

async fn wait_roles(
    a: &nexus_core_state::node::Node,
    b: &nexus_core_state::node::Node,
    ra: nexus_core_state::failover::Role,
    rb: nexus_core_state::failover::Role,
    within: Duration,
) {
    let deadline = Instant::now() + within;
    // Both in the wanted roles and ready (each has seen the other core's lease).
    while !(a.role() == Some(ra) && b.role() == Some(rb) && a.ready() && b.ready()) {
        assert!(
            Instant::now() < deadline,
            "roles {:?} {:?}, wanted {ra:?} {rb:?}",
            a.role(),
            b.role()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// CORE-3 TC-4.3-05: the active core's store loses a node for good (core A itself stays
/// up). Failover starts once the node has been gone more than 5 s, within 100 ms of that
/// boundary, cause CORE_DEGRADED; core A hands over in order and core B takes over.
#[tokio::test(flavor = "multi_thread")]
async fn a_degraded_active_core_hands_over_to_the_other_core() {
    use nexus_core_state::failover::Role;
    let Some(bin) = server_binary() else { return };
    let mut c = Cluster::start(bin);
    let (mut st, _) = open(&c).await;
    let origin = origin_now();
    // Both cores on the two servers that stay up; the third is the one lost.
    let a = start_node(&c, "CORE-A", "CORE-B", true, 0, origin);
    let b = start_node(&c, "CORE-B", "CORE-A", false, 1, origin);
    wait_roles(&a, &b, Role::Active, Role::Standby, Duration::from_secs(20)).await;
    for i in 0..20 {
        a.write("audit", "core", &format!("d{i}"), b"{}".to_vec())
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    // The lost server must be a follower of the state stream: if it led it, the election
    // would reveal the loss by itself and hide whether the lease stream's count is used.
    let lost = c.names[2].clone();
    for _ in 0..10 {
        if st.cluster().await.unwrap().0.as_deref() != Some(lost.as_str()) {
            break;
        }
        let _ = st.step_down().await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_ne!(
        st.cluster().await.unwrap().0.as_deref(),
        Some(lost.as_str())
    );
    let t_loss = a.now_ms();
    c.down(2);
    let mut started = None;
    let deadline = Instant::now() + Duration::from_secs(20);
    while started.is_none() {
        for e in a.drain_events() {
            if e["kind"] == "core_failover_started" {
                started = Some((e["t_ms"].as_u64().unwrap() - t_loss, e["cause"].clone()));
            }
        }
        assert!(Instant::now() < deadline, "no failover");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (after, cause) = started.unwrap();
    eprintln!("CORE3_DEGRADED_FAILOVER_MS {after} {cause}");
    assert_eq!(cause, "CORE_DEGRADED NODE_LOST");
    // The rule counts from its first check that saw the node missing, which follows the
    // loss by up to one tick (50 ms) plus the store's report.
    assert!(
        (5_000..=5_600).contains(&after),
        "failover {after} ms after the loss"
    );
    wait_roles(&a, &b, Role::Standby, Role::Active, Duration::from_secs(15)).await;
    let mut kinds = Vec::new();
    for e in b.drain_events() {
        kinds.push(e["kind"].as_str().unwrap_or("").to_string());
        if e["kind"] == "core_failover_complete" {
            assert_eq!(e["cause"], "PLANNED_HANDOVER");
        }
    }
    assert!(
        kinds.contains(&"core_writes_resumed".to_string()),
        "{kinds:?}"
    );
    b.write("audit", "core", "after", b"{}".to_vec()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !b.acked().contains(&"after".to_string()) {
        assert!(Instant::now() < deadline, "B does not write");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// CORE-3 TC-4.3-07 through the core: two of three store servers lost. Nothing new is
/// acknowledged, every attempt is rejected NO_QUORUM, one P1; nothing diverges.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_store_majority_the_core_acknowledges_nothing() {
    use nexus_core_state::failover::Role;
    let Some(bin) = server_binary() else { return };
    let mut c = Cluster::start(bin);
    let _ = open(&c).await;
    let origin = origin_now();
    let a = start_node(&c, "CORE-A", "CORE-B", true, 0, origin);
    let b = start_node(&c, "CORE-B", "CORE-A", false, 1, origin);
    wait_roles(&a, &b, Role::Active, Role::Standby, Duration::from_secs(20)).await;
    let _ = a.drain_events();
    c.down(1);
    c.down(2);
    let before = a.acked().len();
    for i in 0..10 {
        a.write("audit", "core", &format!("q{i}"), b"{}".to_vec())
            .unwrap();
    }
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(a.acked().len(), before, "acknowledged without a majority");
    let ev = a.drain_events();
    let rejected: Vec<&Value> = ev
        .iter()
        .filter(|e| e["kind"] == "write_rejected")
        .collect();
    assert!(!rejected.is_empty());
    assert!(
        rejected.iter().any(|e| e["reason"] == "NO_QUORUM"),
        "{rejected:?}"
    );
    let p1 = ev
        .iter()
        .filter(|e| e["kind"] == "alert" && e["priority"] == "P1")
        .count();
    assert_eq!(p1, 1, "{ev:?}");
    assert!(a.pending() >= 10, "writes kept for retry, not dropped");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn probe_peer_info_when_idle() {
    let Some(bin) = server_binary() else { return };
    let mut c = Cluster::start(bin);
    let (mut s, _) = open(&c).await;
    s.write("t", "k", "x", b"{}".to_vec()).await.unwrap();
    let (leader, _) = s.cluster().await.unwrap();
    let k = (c.index_of(&leader.unwrap()) + 1) % 3;
    c.down(k);
    let js = nexus_bus::async_nats::jetstream::new(c.client().await);
    let t0 = Instant::now();
    for _ in 0..24 {
        let mut st = js.get_stream("CORE_STATE").await.unwrap();
        let info = st.info().await.unwrap();
        let peers: Vec<String> = info
            .cluster
            .as_ref()
            .unwrap()
            .replicas
            .iter()
            .map(|p| {
                format!(
                    "{} cur={} off={} active={}ms lag={:?}",
                    p.name,
                    p.current,
                    p.offline,
                    p.active.as_millis(),
                    p.lag
                )
            })
            .collect();
        eprintln!("{:>5} ms {:?}", t0.elapsed().as_millis(), peers);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// CORE-3 fencing: if the lease is taken from the active core (here by force, as a core
/// that wrongly judged it lost would), the active core stops writing within a renewal.
#[tokio::test(flavor = "multi_thread")]
async fn an_active_core_whose_lease_is_taken_stops_writing_at_once() {
    use nexus_core_state::failover::Role;
    use nexus_core_state::lease::{Claim, Lease};
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(bin);
    let _ = open(&c).await;
    let origin = origin_now();
    let a = start_node(&c, "CORE-A", "CORE-B", true, 0, origin);
    let deadline = Instant::now() + Duration::from_secs(20);
    while a.role() != Some(Role::Active) {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let intruder = Lease::open_existing(c.client().await).await.unwrap();
    // The active core renews every 100 ms, so read and claim until the claim lands.
    let mut t0 = Instant::now();
    for _ in 0..20 {
        let (_, rev) = intruder.holder().await.unwrap();
        t0 = Instant::now();
        if matches!(
            intruder.claim("CORE-X", rev).await.unwrap(),
            Claim::Confirmed { .. }
        ) {
            break;
        }
    }
    assert_eq!(
        intruder.holder().await.unwrap().0.as_deref(),
        Some("CORE-X")
    );
    while a.role() == Some(Role::Active) {
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "still writing without the lease"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    eprintln!("CORE3_FENCED_MS {}", t0.elapsed().as_millis());
    assert_eq!(a.role(), Some(Role::Standby));
    let before = a.acked().len();
    a.write("audit", "core", "fenced", b"{}".to_vec()).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        a.acked().len(),
        before,
        "a fenced core acknowledged a write"
    );
}

/// CORE-3: a standby never takes a lease that is still being renewed, even when it hears
/// no heartbeat (a cut heartbeat path); it takes it once renewals stop for 300 ms.
#[tokio::test(flavor = "multi_thread")]
async fn a_standby_takes_only_a_lease_that_is_no_longer_renewed() {
    use nexus_core_state::failover::Role;
    use nexus_core_state::lease::{Claim, Lease};
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(bin);
    let _ = open(&c).await;
    // "CORE-A" holds and renews the lease, but sends no heartbeats.
    let holder = Lease::open(c.client().await).await.unwrap();
    let (_, r0) = holder.holder().await.unwrap();
    let Claim::Confirmed { mut revision } = holder.claim("CORE-A", r0).await.unwrap() else {
        panic!("could not set up the holder")
    };
    let b = start_node(&c, "CORE-B", "CORE-A", false, 1, origin_now());
    // Longer than B's 10 s start-up grace, so B both tries and stands down while renewed.
    let renewing_until = Instant::now() + Duration::from_secs(13);
    let mut b_was_active_while_renewed = false;
    while Instant::now() < renewing_until {
        revision = holder
            .renew("CORE-A", revision, Duration::from_millis(500))
            .await
            .unwrap()
            .unwrap();
        if b.role() == Some(Role::Active) {
            b_was_active_while_renewed = true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        !b_was_active_while_renewed,
        "B took a lease that was being renewed"
    );
    assert_eq!(holder.holder().await.unwrap().0.as_deref(), Some("CORE-A"));
    // Renewals stop (CORE-A is gone): B takes it.
    let t0 = Instant::now();
    while b.role() != Some(Role::Active) {
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "B never took the abandoned lease"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    eprintln!("CORE3_STALE_TAKEOVER_MS {}", t0.elapsed().as_millis());
    assert_eq!(holder.holder().await.unwrap().0.as_deref(), Some("CORE-B"));
}

/// CORE-3: the active core's site is lost moments after the pair starts, possibly before the
/// standby has heard a single heartbeat. The standby still serves well within the RTO
/// (the start-up grace ends once it sees the other core holding the lease).
#[tokio::test(flavor = "multi_thread")]
async fn a_site_lost_just_after_start_still_fails_over_within_the_rto() {
    use nexus_core_state::failover::Role;
    let Some(bin) = server_binary() else { return };
    let mut c = Cluster::start(bin);
    let _ = open(&c).await;
    let origin = origin_now();
    let mut a = start_node(&c, "CORE-A", "CORE-B", true, 0, origin);
    let b = start_node(&c, "CORE-B", "CORE-A", false, 1, origin);
    wait_roles(&a, &b, Role::Active, Role::Standby, Duration::from_secs(20)).await;
    let t_out = a.now_ms();
    a.stop();
    c.down(0);
    let deadline = Instant::now() + Duration::from_secs(15);
    let served = loop {
        if let Some(e) = b
            .drain_events()
            .into_iter()
            .find(|e| e["kind"] == "core_failover_complete")
        {
            break e["t_ms"].as_u64().unwrap() - t_out;
        }
        assert!(Instant::now() < deadline, "B never served");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    eprintln!("CORE3_EARLY_OUTAGE_SERVING_MS {served}");
    assert!(served <= 5_000, "serving {served} ms after the outage");
}

/// Collects a node's events until `pred` matches one, or the time runs out.
async fn collect_until(
    n: &nexus_core_state::node::Node,
    all: &mut Vec<Value>,
    within: Duration,
    pred: impl Fn(&Value) -> bool,
) -> Option<Value> {
    let deadline = Instant::now() + within;
    loop {
        for e in n.drain_events() {
            let hit = pred(&e);
            all.push(e.clone());
            if hit {
                return Some(e);
            }
        }
        if Instant::now() > deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// CORE-4 TC-4.3-03: a predicted failure score of 0.86, corroborated by a metric past its
/// alarm level, fails over only after 3 evaluations spanning at least 30 s; the cause names
/// the score and the corroboration; the decision is audited; the other core takes over in
/// order within the RTO.
#[tokio::test(flavor = "multi_thread")]
async fn a_sustained_corroborated_prediction_fails_over_in_order() {
    use nexus_core_state::failover::Role;
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(bin);
    let _ = open(&c).await;
    let origin = origin_now();
    let a = start_node(&c, "CORE-A", "CORE-B", true, 0, origin);
    let b = start_node(&c, "CORE-B", "CORE-A", false, 1, origin);
    wait_roles(&a, &b, Role::Active, Role::Standby, Duration::from_secs(20)).await;
    let _ = (a.drain_events(), b.drain_events());
    a.set_metric("cpu_utilization_pct", 95.0);
    a.set_predicted_score(0.86);
    let mut ev = Vec::new();
    let started = collect_until(&a, &mut ev, Duration::from_secs(50), |e| {
        e["kind"] == "core_failover_started"
    })
    .await
    .expect("no failover on a sustained, corroborated score");
    let evals: Vec<&Value> = ev
        .iter()
        .filter(|e| e["kind"] == "predictor_eval")
        .collect();
    let first = evals[0]["t_ms"].as_u64().unwrap();
    let at = started["t_ms"].as_u64().unwrap();
    eprintln!(
        "CORE4_PREDICTED_FAILOVER_AFTER_MS {} evals {}",
        at - first,
        evals.len()
    );
    assert!(evals.len() >= 3, "{} evaluations", evals.len());
    assert!(
        at - first >= 30_000,
        "failed over {} ms after the first evaluation",
        at - first
    );
    let cause = started["cause"].as_str().unwrap();
    assert!(
        cause.contains("0.86")
            && cause.contains("corroborated_by=METRIC_ALARM:cpu_utilization_pct"),
        "{cause}"
    );
    let allow: Vec<&Value> = ev
        .iter()
        .filter(|e| e["kind"] == "audit" && e["payload"]["decision"] == "ALLOW")
        .collect();
    assert_eq!(allow.len(), 1, "one ALLOW decision audited");
    assert_eq!(allow[0]["payload"]["action"], "CORE_FAILOVER_DECISION");
    // Earlier evaluations were audited as waiting, not as allowed.
    assert!(ev.iter().any(|e| e["kind"] == "audit"
        && e["payload"]["automated_response_taken"] == "AWAITING_SUSTAINED_SCORE"));
    let mut bev = Vec::new();
    let served = collect_until(&b, &mut bev, Duration::from_secs(10), |e| {
        e["kind"] == "core_failover_complete"
    })
    .await
    .expect("core B never took over");
    assert_eq!(served["cause"], "PLANNED_HANDOVER");
    let rto = served["t_ms"].as_u64().unwrap() - at;
    eprintln!("CORE4_HANDOVER_RTO_MS {rto}");
    assert!(rto <= 5_000);
    wait_roles(&a, &b, Role::Standby, Role::Active, Duration::from_secs(15)).await;
}

/// CORE-4 TC-G-07: a score alone never fails over. A sustained, uncorroborated 0.9 is held
/// for the operator: one Caution with "Fail over now", decisions audited as held; pressing
/// "Fail over now" then hands over in order, audited with the supervisor's name.
#[tokio::test(flavor = "multi_thread")]
async fn an_uncorroborated_prediction_waits_for_the_operator() {
    use nexus_core_state::failover::Role;
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(bin);
    let _ = open(&c).await;
    let origin = origin_now();
    let a = start_node(&c, "CORE-A", "CORE-B", true, 0, origin);
    let b = start_node(&c, "CORE-B", "CORE-A", false, 1, origin);
    wait_roles(&a, &b, Role::Active, Role::Standby, Duration::from_secs(20)).await;
    let _ = (a.drain_events(), b.drain_events());
    a.set_metric("cpu_utilization_pct", 40.0);
    a.set_predicted_score(0.9);
    let mut ev = Vec::new();
    // 55 s: the score is sustained at the 4th evaluation (~30 s) and evaluated at least
    // twice more after it, so a Caution per evaluation would show.
    let failed_over = collect_until(&a, &mut ev, Duration::from_secs(55), |e| {
        e["kind"] == "core_failover_started"
    })
    .await;
    assert!(
        failed_over.is_none(),
        "failed over on an uncorroborated score"
    );
    let held = ev
        .iter()
        .filter(|e| {
            e["kind"] == "audit" && e["payload"]["automated_response_taken"] == "HELD_FOR_OPERATOR"
        })
        .count();
    assert!(
        held >= 2,
        "only {held} held decisions: the window is too short to test this"
    );
    assert_eq!(a.role(), Some(Role::Active));
    let cautions: Vec<&Value> = ev
        .iter()
        .filter(|e| e["kind"] == "alert" && e["action"] == "FAIL_OVER_NOW")
        .collect();
    assert_eq!(cautions.len(), 1, "one Caution, not one per evaluation");
    assert_eq!(cautions[0]["priority"], "CAUTION");
    assert!(ev.iter().any(|e| e["kind"] == "audit"
        && e["payload"]["automated_response_taken"] == "HELD_FOR_OPERATOR"
        && e["payload"]["decision"] == "DENY"));
    // The supervisor presses "Fail over now".
    a.fail_over_now("sup.okafor");
    let mut ev2 = Vec::new();
    let started = collect_until(&a, &mut ev2, Duration::from_secs(5), |e| {
        e["kind"] == "core_failover_started"
    })
    .await
    .expect("Fail over now did nothing");
    assert_eq!(started["cause"], "OPERATOR_FAIL_OVER_NOW");
    assert!(ev2.iter().any(|e| e["kind"] == "audit"
        && e["payload"]["actor"]["principal_id"] == "sup.okafor"
        && e["payload"]["decision"] == "ALLOW"
        && e["payload"]["automated_response_taken"] == "OPERATOR_FAIL_OVER_NOW"));
    wait_roles(&a, &b, Role::Standby, Role::Active, Duration::from_secs(10)).await;
}

/// CORE-5 TC-4.3-08: core A's site goes dark, core B takes over and keeps writing. A
/// failback asked before A is back is refused (audited). A returns, stands by, copies the
/// store and reports nothing missing; only then is the failback accepted, and A serves
/// after its resync, with no acknowledged write lost. A failback asked of the primary
/// itself is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_failback_waits_for_the_primary_to_resync_then_hands_back_in_order() {
    use nexus_core_state::failover::Role;
    let Some(bin) = server_binary() else { return };
    let mut c = Cluster::start(bin);
    let (mut s, _) = open(&c).await;
    let origin = origin_now();
    let mut a = start_node(&c, "CORE-A", "CORE-B", true, 0, origin);
    let b = start_node(&c, "CORE-B", "CORE-A", false, 1, origin);
    wait_roles(&a, &b, Role::Active, Role::Standby, Duration::from_secs(20)).await;
    assert_eq!(
        a.failback("sup.okafor", FAILBACK_APPROVER_ROLE),
        Err("ALREADY_ON_PRIMARY".into()),
        "already on the primary"
    );
    for i in 0..20 {
        a.write("track", "T1", &format!("a{i:03}"), b"{}".to_vec())
            .unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while a.pending() > 0 {
        assert!(Instant::now() < deadline, "A's writes not confirmed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut acked = a.acked();

    // A's site goes dark; B takes over.
    a.stop();
    c.down(0);
    let deadline = Instant::now() + Duration::from_secs(30);
    while b.role() != Some(Role::Active) {
        assert!(Instant::now() < deadline, "B never took the lease");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for i in 0..300 {
        b.write("track", "T1", &format!("b{i:03}"), b"{}".to_vec())
            .unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while b.pending() > 0 {
        assert!(Instant::now() < deadline, "B's writes not confirmed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut b_events = Vec::new();
    assert_eq!(
        b.failback("sup.okafor", FAILBACK_APPROVER_ROLE),
        Err("PRIMARY_NOT_RESYNCED".into()),
        "failback before A is back"
    );
    let refused = collect_until(&b, &mut b_events, Duration::from_secs(1), |e| {
        e["kind"] == "audit"
            && e["payload"]["automated_response_taken"]
                .as_str()
                .is_some_and(|r| r.contains("FAILBACK_REFUSED"))
    })
    .await;
    assert!(refused.is_some(), "refusal audited: {b_events:?}");

    // A's store server has been gone more than 5 s: B's degraded rule fires, and with no
    // other core running B stays active (CORE-5 fix). Waiting for it here keeps the rule
    // from firing at a random later point (it would then hold with FAILBACK_NEEDS_APPROVAL,
    // #415: before that fix it handed the lease to A, unapproved).
    let already = b_events
        .iter()
        .find(|e| e["kind"] == "core_handover_held")
        .cloned();
    let held = match already {
        Some(e) => e,
        None => collect_until(&b, &mut b_events, Duration::from_secs(15), |e| {
            e["kind"] == "core_handover_held"
        })
        .await
        .unwrap_or_else(|| panic!("degraded rule never held: {b_events:?}")),
    };
    assert_eq!(held["reason"], "NO_OTHER_CORE");
    assert_eq!(b.role(), Some(Role::Active), "B stays active");

    // A's site returns. A stands by (B holds the lease) and copies the store.
    c.up(0);
    let mut a = start_node(&c, "CORE-A", "CORE-B", true, 0, origin);
    let mut a_events = Vec::new();
    let resynced = collect_until(&a, &mut a_events, Duration::from_secs(40), |e| {
        e["kind"] == "core_resynced"
    })
    .await
    .unwrap_or_else(|| panic!("A never resynced: {a_events:?}"));
    assert_eq!(a.role(), Some(Role::Standby), "A stands by while it copies");
    assert_eq!(resynced["missing_after"], 0);
    assert!(
        resynced["copied_writes"].as_u64().unwrap() >= 320,
        "copied everything: {resynced}"
    );
    eprintln!(
        "CORE5_RESYNC copied={} took_ms={}",
        resynced["copied_writes"], resynced["took_ms"]
    );
    // B hears that A is ready.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !b.peer_resynced() {
        assert!(Instant::now() < deadline, "B never heard A was resynced");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // A goes down again before anyone asks: "ready" goes stale within 500 ms, and a
    // failback is refused, never handed to a core that is not there.
    a.stop();
    // B's degraded rule (A's store server was lost for more than 5 s) may just have handed
    // over to A, which was running then: B takes the lease back once A is silent.
    let deadline = Instant::now() + Duration::from_secs(30);
    while b.role() != Some(Role::Active) {
        assert!(Instant::now() < deadline, "B never became active again");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(!b.peer_resynced(), "stale readiness still counted");
    assert_eq!(
        b.failback("sup.okafor", FAILBACK_APPROVER_ROLE),
        Err("PRIMARY_NOT_RESYNCED".into()),
        "failback to a core that went away"
    );
    assert_eq!(b.role(), Some(Role::Active), "B keeps serving");
    // A comes back again and resyncs; B keeps writing meanwhile.
    let a = start_node(&c, "CORE-A", "CORE-B", true, 0, origin);
    let mut k = 0u32;
    let deadline = Instant::now() + Duration::from_secs(40);
    while !b.peer_resynced() {
        assert!(
            Instant::now() < deadline,
            "B never heard A was resynced again: A {:?} resynced={}, B {:?}, A events {:?}",
            a.role(),
            a.resynced(),
            b.role(),
            a.drain_events()
        );
        k += 1;
        b.write("track", "T2", &format!("c{k:04}"), b"{}".to_vec())
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Writes still flowing: the failback is accepted while A keeps up.
    for _ in 0..10 {
        k += 1;
        b.write("track", "T2", &format!("c{k:04}"), b"{}".to_vec())
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let resynced = collect_until(&a, &mut a_events, Duration::from_secs(5), |e| {
        e["kind"] == "core_resynced"
    })
    .await
    .unwrap_or_else(|| panic!("A never resynced the second time: {a_events:?}"));
    assert_eq!(resynced["missing_after"], 0);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !b.peer_resynced() {
        assert!(
            Instant::now() < deadline,
            "B lost A's readiness while writing"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let asked = a.now_ms();
    assert_eq!(b.failback("sup.okafor", FAILBACK_APPROVER_ROLE), Ok(()));
    let started = collect_until(&b, &mut b_events, Duration::from_secs(2), |e| {
        e["kind"] == "core_failover_started"
    })
    .await
    .expect("B started the failback");
    assert_eq!(started["cause"], "CONTROLLED_FAILBACK");
    assert_eq!(started["by"], "sup.okafor");
    let served = collect_until(&a, &mut a_events, Duration::from_secs(10), |e| {
        e["kind"] == "core_failover_complete"
    })
    .await
    .unwrap_or_else(|| panic!("A never served again: {a_events:?}"));
    let served_at = served["t_ms"].as_u64().unwrap();
    assert!(
        served_at > resynced["t_ms"].as_u64().unwrap(),
        "traffic moved only after the resync"
    );
    eprintln!("CORE5_FAILBACK_MS {}", served_at - asked);
    wait_roles(&a, &b, Role::Active, Role::Standby, Duration::from_secs(20)).await;
    assert!(
        b_events.iter().any(|e| e["kind"] == "audit"
            && e["payload"]["automated_response_taken"] == "CONTROLLED_FAILBACK"),
        "acceptance audited"
    );
    // A writes again; nothing acknowledged by either core is lost.
    a.write("track", "T1", "a-after", b"{}".to_vec()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while a.pending() > 0 {
        assert!(
            Instant::now() < deadline,
            "A's write after failback not confirmed"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    acked.extend(b.acked());
    acked.extend(a.acked());
    let stored: BTreeSet<String> = ids(&s.read_all().await.unwrap()).into_iter().collect();
    let lost: Vec<&String> = acked.iter().filter(|x| !stored.contains(*x)).collect();
    assert!(lost.is_empty(), "acknowledged but lost: {lost:?}");
}

/// CORE-5 found: 12 s into a site outage the surviving core went DEGRADED (a store node
/// lost for more than 5 s) and handed over to the core that was down, leaving the screen
/// unserved for about 550 ms and writes paused for about 1.6 s. The store is shared, so
/// handing over cannot help: with no other core running, the core stays active.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_site_outage_never_hands_over_to_a_core_that_is_down() {
    use nexus_core_state::failover::Role;
    let Some(bin) = server_binary() else { return };
    let mut c = Cluster::start(bin);
    let _ = open(&c).await;
    let origin = origin_now();
    let mut a = start_node(&c, "CORE-A", "CORE-B", true, 0, origin);
    let b = start_node(&c, "CORE-B", "CORE-A", false, 1, origin);
    wait_roles(&a, &b, Role::Active, Role::Standby, Duration::from_secs(20)).await;
    a.stop();
    c.down(0);
    let mut events = Vec::new();
    collect_until(&b, &mut events, Duration::from_secs(30), |e| {
        e["kind"] == "core_writes_resumed"
    })
    .await
    .expect("B took over");
    // The event can be seen a tick before the role it leads to.
    let deadline = Instant::now() + Duration::from_secs(2);
    while b.role() != Some(Role::Active) {
        assert!(Instant::now() < deadline, "B never reported ACTIVE");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // From here on, B must stay active through the degraded rule's 5 s and beyond.
    let mut k = 0;
    let until = Instant::now() + Duration::from_secs(15);
    while Instant::now() < until {
        k += 1;
        b.write("track", "T1", &format!("p{k:05}"), b"{}".to_vec())
            .unwrap();
        if b.role() != Some(Role::Active) {
            events.extend(b.drain_events());
            let seen: Vec<_> = events
                .iter()
                .filter(|e| e["kind"] != "write_rejected")
                .map(|e| format!("{} {} {}", e["t_ms"], e["kind"], e["cause"]))
                .collect();
            panic!("B left ACTIVE ({:?}): {seen:#?}", b.role());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    events.extend(b.drain_events());
    let started: Vec<_> = events
        .iter()
        .filter(|e| e["kind"] == "core_failover_started")
        .collect();
    assert!(started.is_empty(), "handed over to nobody: {started:?}");
    let held = events
        .iter()
        .find(|e| e["kind"] == "core_handover_held")
        .unwrap_or_else(|| panic!("degraded rule did not fire: {events:?}"));
    assert_eq!(held["reason"], "NO_OTHER_CORE");
    assert!(
        events.iter().any(|e| e["code"] == "CORE_DEGRADED"),
        "the DEGRADED alert still stands"
    );
}

/// Brings up A (primary) and B, loses core A (its store server stays up), lets B take over
/// and open a session, and restarts A, which stands by. Returns (A, B).
async fn core_a_lost_and_restored(
    c: &Cluster,
    origin: f64,
) -> (nexus_core_state::node::Node, nexus_core_state::node::Node) {
    use nexus_core_state::failover::Role;
    let mut a = start_node(c, "CORE-A", "CORE-B", true, 0, origin);
    let b = start_node(c, "CORE-B", "CORE-A", false, 1, origin);
    wait_roles(&a, &b, Role::Active, Role::Standby, Duration::from_secs(20)).await;
    a.open_session("tok-before", "op-7").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while a.pending() > 0 {
        assert!(Instant::now() < deadline, "A's session not written");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    a.stop();
    drop(a);
    let deadline = Instant::now() + Duration::from_secs(20);
    while b.role() != Some(Role::Active) {
        assert!(Instant::now() < deadline, "B never became active");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // An operator signs in while A is away.
    b.open_session("tok-during", "op-9").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while b.pending() > 0 {
        assert!(Instant::now() < deadline, "B's session not written");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let a = start_node(c, "CORE-A", "CORE-B", true, 0, origin);
    let deadline = Instant::now() + Duration::from_secs(20);
    while !(a.role() == Some(Role::Standby) && a.ready()) {
        assert!(Instant::now() < deadline, "restored A: {:?}", a.role());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (a, b)
}

/// CORE-5: only a shift supervisor may fail back (refusal audited); the restored primary is
/// ready only after its copy has held complete for the stable period; it has every session
/// opened while it was away, so nobody signs in again after failback.
#[tokio::test(flavor = "multi_thread")]
async fn failback_needs_a_supervisor_and_the_stable_period_and_keeps_sessions() {
    use nexus_core_state::failover::Role;
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(bin);
    let _ = open(&c).await;
    let origin = origin_now();
    let (a, b) = core_a_lost_and_restored(&c, origin).await;
    let t_restored = a.now_ms();
    let mut a_events = Vec::new();
    let mut b_events = Vec::new();

    // Its copy completes quickly, but readiness waits for the stable period.
    let resynced = collect_until(&a, &mut a_events, Duration::from_secs(10), |e| {
        e["kind"] == "core_resynced"
    })
    .await
    .expect("A never resynced");
    let ready = collect_until(&a, &mut a_events, Duration::from_secs(15), |e| {
        e["kind"] == "core_failback_ready"
    })
    .await
    .expect("A never ready");
    let (r_at, ready_at) = (
        resynced["t_ms"].as_u64().unwrap(),
        ready["t_ms"].as_u64().unwrap(),
    );
    eprintln!(
        "CORE5_RESYNCED_MS {} READY_MS {}",
        r_at.saturating_sub(t_restored),
        ready_at.saturating_sub(t_restored)
    );
    assert!(
        ready_at - r_at >= FB_STABLE_MS,
        "ready {} ms after the copy completed",
        ready_at - r_at
    );
    assert!(
        a.session_valid("tok-during"),
        "session opened while A was away"
    );
    assert!(a.session_valid("tok-before"));

    // An operator who is not a supervisor is refused, and the refusal audited.
    let deadline = Instant::now() + Duration::from_secs(3);
    while !b.peer_resynced() {
        assert!(Instant::now() < deadline, "B never saw A ready");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        b.failback("op-9", "ATC_OPERATOR"),
        Err("NOT_SUPERVISOR".into())
    );
    let refused = collect_until(&b, &mut b_events, Duration::from_secs(1), |e| {
        e["kind"] == "audit"
            && e["payload"]["automated_response_taken"]
                .as_str()
                .is_some_and(|r| r.contains("FAILBACK_REFUSED NOT_SUPERVISOR"))
    })
    .await;
    assert!(refused.is_some(), "refusal audited: {b_events:?}");
    assert_eq!(b.role(), Some(Role::Active), "nothing moved");

    // The supervisor's failback goes through; the session stays valid on A.
    assert_eq!(b.failback("sup.okafor", FAILBACK_APPROVER_ROLE), Ok(()));
    wait_roles(&a, &b, Role::Active, Role::Standby, Duration::from_secs(15)).await;
    let done = collect_until(&b, &mut b_events, Duration::from_secs(5), |e| {
        e["kind"] == "core_failback_complete"
    })
    .await;
    assert!(done.is_some(), "failback complete logged: {b_events:?}");
    assert!(a.session_valid("tok-during"), "no re-login after failback");
}

/// CORE-5: an accepted failback that the primary never completes (lost again at that moment)
/// aborts 1 s after it starts: the active core stays active, never stops serving, raises a
/// P2 and keeps writing.
#[tokio::test(flavor = "multi_thread")]
async fn a_failback_the_primary_does_not_complete_aborts_and_the_active_core_carries_on() {
    use nexus_core_state::failover::Role;
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(bin);
    let _ = open(&c).await;
    let origin = origin_now();
    let (mut a, b) = core_a_lost_and_restored(&c, origin).await;
    let deadline = Instant::now() + Duration::from_secs(15);
    while !b.peer_resynced() {
        assert!(Instant::now() < deadline, "B never saw A ready");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Accepted, then the primary is lost in the same instant.
    let t0 = b.now_ms();
    assert_eq!(b.failback("sup.okafor", FAILBACK_APPROVER_ROLE), Ok(()));
    a.stop();
    let mut ev = Vec::new();
    let started = collect_until(&b, &mut ev, Duration::from_secs(2), |e| {
        e["kind"] == "core_failback_started"
    })
    .await
    .expect("failback never started");
    // The P2 alert is raised right after the abort event; waiting on it keeps both
    // (collect_until stops at its match).
    let alert = collect_until(&b, &mut ev, Duration::from_secs(5), |e| {
        e["kind"] == "alert" && e["code"] == "CORE_FAILBACK_ABORTED"
    })
    .await
    .expect("failback never aborted");
    assert_eq!(alert["priority"], "P2");
    let aborted = ev
        .iter()
        .find(|e| e["kind"] == "core_failback_aborted")
        .cloned()
        .expect("abort logged");
    let after = aborted["t_ms"].as_u64().unwrap() - started["t_ms"].as_u64().unwrap();
    eprintln!("CORE5_ABORTED_AFTER_MS {after}");
    assert!(
        (1_000..=1_500).contains(&after),
        "aborted {after} ms after it started"
    );
    let deadline = Instant::now() + Duration::from_millis(200);
    while b.role() != Some(Role::Active) {
        assert!(Instant::now() < deadline, "B not active: {:?}", b.role());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !ev.iter().any(|e| e["kind"] == "core_role"
            && e["role"] == "STANDBY"
            && e["t_ms"].as_u64().unwrap_or(0) >= t0),
        "B never stopped serving"
    );
    b.write("track", "T1", "after-abort", b"{}".to_vec())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !b.acked().contains(&"after-abort".to_string()) {
        assert!(
            Instant::now() < deadline,
            "B does not write after the abort"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// #415 (CORE-5): the primary's whole site (core A and its store server) is cut and restored
/// after `NAD_415_RESTORE_AFTER_MS` (default 5000). By default service is first moved to
/// core B with "Fail over now" (the C-7 test's order: the primary is standing by when its
/// site is cut); `NAD_415_START=a-active` cuts core A's site while A is active instead
/// (TC-4.3-08's order). Whatever the delay, the lease may move back to the primary only
/// through an approved failback: once core B has held the lease, core A never becomes
/// active again in this test (nobody approves a failback here). Every core event of both
/// cores is printed (`--nocapture`), with one summary line, `REPRO415 …`, for counting runs.
///
/// The default is the case that failed before the fix (3 of 7 runs): restored at 5 s, the
/// store server is back but not yet current, so B's "store server lost > 5 s" rule fires
/// some 20-470 ms later, when the restarted primary may already be heard: B handed it the
/// lease, unapproved, with no stable period.
#[tokio::test(flavor = "multi_thread")]
async fn a_primary_site_cut_and_restored_never_fails_back_without_approval() {
    use nexus_core_state::failover::Role;
    let Some(bin) = server_binary() else { return };
    let delay_ms: u64 = std::env::var("NAD_415_RESTORE_AFTER_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5_000);
    let mut c = Cluster::start(bin);
    let _ = open(&c).await;
    let origin = origin_now();
    let mut a = start_node(&c, "CORE-A", "CORE-B", true, 0, origin);
    let b = start_node(&c, "CORE-B", "CORE-A", false, 1, origin);
    wait_roles(&a, &b, Role::Active, Role::Standby, Duration::from_secs(20)).await;
    for k in 0..20 {
        a.write("track", "T1", &format!("pre{k:03}"), b"{}".to_vec())
            .unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while a.pending() > 0 {
        assert!(Instant::now() < deadline, "A's writes not confirmed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let b_first = std::env::var("NAD_415_START").as_deref() != Ok("a-active");
    if b_first {
        // Wait until A has heard B (the hand-over needs another core running).
        tokio::time::sleep(Duration::from_millis(600)).await;
        a.fail_over_now("sup.repro415");
        wait_roles(&a, &b, Role::Standby, Role::Active, Duration::from_secs(20)).await;
        // As the C-7 test: the primary's copy is complete and stable before its site goes.
        let deadline = Instant::now() + Duration::from_secs(15);
        while !b.peer_resynced() {
            assert!(
                Instant::now() < deadline,
                "A never ready after the hand-over"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    let _ = a.drain_events();
    let _ = b.drain_events();

    // The site goes dark: core A and its store server at once.
    let t_cut = b.now_ms();
    a.stop();
    drop(a);
    c.down(0);
    // (time, core, what): every event and every role either core reports.
    let mut log: Vec<(u64, &str, String)> = Vec::new();
    let mut b_role = b.role();
    let mut a_role: Option<Role> = None;
    let note_events = |log: &mut Vec<(u64, &str, String)>, core: &'static str, evs: Vec<Value>| {
        for e in evs {
            if e["kind"] == "write_rejected" || e["kind"] == "audit" {
                continue;
            }
            log.push((e["t_ms"].as_u64().unwrap_or(0), core, e.to_string()));
        }
    };
    let restore_at = Instant::now() + Duration::from_millis(delay_ms);
    while Instant::now() < restore_at {
        note_events(&mut log, "B", b.drain_events());
        if b.role() != b_role {
            b_role = b.role();
            log.push((b.now_ms(), "B", format!("role {b_role:?}")));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // The site comes back: its store server, then its core (the primary, as configured).
    c.up(0);
    let t_restore = b.now_ms();
    let a = start_node(&c, "CORE-A", "CORE-B", true, 0, origin);
    log.push((t_restore, "A", "site restored; core A restarted".into()));
    let until = Instant::now() + Duration::from_secs(15);
    while Instant::now() < until {
        note_events(&mut log, "B", b.drain_events());
        note_events(&mut log, "A", a.drain_events());
        if b.role() != b_role {
            b_role = b.role();
            log.push((b.now_ms(), "B", format!("role {b_role:?}")));
        }
        if a.role() != a_role {
            a_role = a.role();
            log.push((a.now_ms(), "A", format!("role {a_role:?}")));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    log.sort_by_key(|(t, _, _)| *t);
    let first = |core: &str, pat: &str| {
        log.iter()
            .find(|(_, c, w)| *c == core && w.contains(pat))
            .map(|(t, _, _)| t.saturating_sub(t_cut))
    };
    let b_serving = first("B", "\"core_failover_complete\"");
    let b_held = first("B", "\"core_writes_resumed\"");
    // Started with B active: B held the lease before the cut.
    let b_held = if b_first { Some(0) } else { b_held };
    let b_degraded = first("B", "\"to\":\"DEGRADED\"");
    let b_handover = first("B", "\"core_failover_started\"");
    let b_held_back = first("B", "\"core_handover_held\"");
    let a_active = first("A", "role Some(Active)");
    let a_ready = first("A", "\"core_failback_ready\"");
    let b_standby_after_held = b_held.and_then(|h| {
        log.iter()
            .find(|(t, c, w)| {
                *c == "B" && w.contains("role Some(Standby)") && t.saturating_sub(t_cut) > h
            })
            .map(|(t, _, _)| t.saturating_sub(t_cut))
    });
    let outcome = match (b_held, a_active) {
        (Some(_), Some(_)) => "UNAPPROVED_FAILBACK",
        (Some(_), None) => "B_ACTIVE_A_STANDBY",
        (None, Some(_)) => "A_KEPT_LEASE",
        (None, None) => "NO_CORE_ACTIVE",
    };
    eprintln!(
        "--- #415 events (ms after the cut; restore at {} ms) ---",
        t_restore - t_cut
    );
    for (t, core, what) in &log {
        eprintln!("{:>6} {core} {what}", t.saturating_sub(t_cut));
    }
    eprintln!(
        "REPRO415 start={} delay_ms={delay_ms} outcome={outcome} restored={} b_serving={b_serving:?} \
         b_active={b_held:?} b_degraded={b_degraded:?} b_handover={b_handover:?} \
         b_handover_held={b_held_back:?} b_standby_after_active={b_standby_after_held:?} \
         a_active={a_active:?} a_failback_ready={a_ready:?} final=A:{:?},B:{:?}",
        if b_first { "b-active" } else { "a-active" },
        t_restore - t_cut,
        a.role(),
        b.role()
    );
    assert!(
        b_held.is_none() || (a_active.is_none() && b_standby_after_held.is_none()),
        "{outcome}: core B held the lease, then lost it with no failback approved"
    );
    assert!(
        b_handover.is_none(),
        "core B handed over with no failback approved"
    );
    if b_degraded.is_some() {
        // B stayed active through its DEGRADED rule: the hold is logged with its reason.
        assert!(
            b_held_back.is_some(),
            "DEGRADED neither handed over nor held"
        );
    }
    assert_ne!(
        outcome, "NO_CORE_ACTIVE",
        "nobody active 15 s after the restore"
    );
}

/// #449: on the secondary, "Fail over now" goes to the primary, so it is a failback: refused
/// `PRIMARY_NOT_RESYNCED` (and audited) until the restored primary is failback ready, then
/// carried out as a failback (the primary active, the secondary standing by).
#[tokio::test(flavor = "multi_thread")]
async fn fail_over_now_on_the_secondary_waits_for_the_primary_to_be_failback_ready() {
    use nexus_core_state::failover::Role;
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(bin);
    let _ = open(&c).await;
    let origin = origin_now();
    let (a, b) = core_a_lost_and_restored(&c, origin).await;
    // B must have heard the restored A, or the refusal would be NO_OTHER_CORE.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !b.peer_resynced(),
        "A already failback ready: the stable period ({FB_STABLE_MS} ms) has not passed"
    );
    let t_asked = b.now_ms();
    assert_eq!(
        b.request_fail_over_now("sup.okafor", FAILBACK_APPROVER_ROLE),
        Err("PRIMARY_NOT_RESYNCED".into())
    );
    let mut b_events = Vec::new();
    let refused = collect_until(&b, &mut b_events, Duration::from_secs(1), |e| {
        e["kind"] == "audit"
            && e["payload"]["automated_response_taken"] == "FAIL_OVER_REFUSED PRIMARY_NOT_RESYNCED"
    })
    .await;
    assert!(refused.is_some(), "refusal audited: {b_events:?}");
    let p = &refused.unwrap()["payload"];
    assert_eq!(p["actor"]["principal_id"], "sup.okafor");
    assert_eq!(p["decision"], "DENY");
    // Nothing moved.
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    b_events.extend(b.drain_events());
    assert_eq!(
        (a.role(), b.role()),
        (Some(Role::Standby), Some(Role::Active))
    );
    assert!(
        !b_events
            .iter()
            .any(|e| e["kind"] == "core_failover_started"),
        "no hand-over started: {b_events:?}"
    );

    // Once A is failback ready, the same control goes through, as a failback.
    let deadline = Instant::now() + Duration::from_secs(15);
    while !b.peer_resynced() {
        assert!(Instant::now() < deadline, "A never failback ready");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let ready_after = b.now_ms() - t_asked;
    let t_ok = b.now_ms();
    assert_eq!(
        b.request_fail_over_now("sup.okafor", FAILBACK_APPROVER_ROLE),
        Ok(())
    );
    wait_roles(&a, &b, Role::Active, Role::Standby, Duration::from_secs(15)).await;
    let back_ms = b.now_ms() - t_ok;
    let started = collect_until(&b, &mut b_events, Duration::from_secs(2), |e| {
        e["kind"] == "core_failback_started"
    })
    .await;
    assert!(started.is_some(), "carried out as a failback: {b_events:?}");
    b_events.extend(b.drain_events());
    assert!(b_events.iter().any(|e| e["kind"] == "audit"
        && e["payload"]["automated_response_taken"] == "OPERATOR_FAIL_OVER_NOW"
        && e["payload"]["decision"] == "ALLOW"));
    eprintln!("BUG449_READY_AFTER_REFUSAL_MS {ready_after} PRIMARY_ACTIVE_AFTER_MS {back_ms}");
}
