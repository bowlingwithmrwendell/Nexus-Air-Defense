//! CORE-7 on a real cluster: five servers over three sites (two operating sites with two
//! servers each, one third site with one), configured only by `sites::Plan::server_conf`,
//! clients and routes mutual TLS. TC-4.3-07 with each site lost in turn.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nexus_bus::{connect_cluster, TlsFiles};
use nexus_core_state::sites::{Plan, Role, Server, Site, Tls};
use nexus_core_state::{Store, WriteError};
use nexus_test_pki::TestPki;
use serde_json::Value;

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
        panic!("nats-server is required in CI");
    }
    eprintln!("skipping CORE-7 site tests: nats-server not installed");
    None
}

struct Sites {
    bin: PathBuf,
    dir: PathBuf,
    plan: Plan,
    /// server name → (client port, config path, running process)
    servers: Vec<(String, String, u16, PathBuf, Option<Child>)>,
    client: TlsFiles,
}

impl Drop for Sites {
    fn drop(&mut self) {
        for s in &mut self.servers {
            if let Some(mut c) = s.4.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn write(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    p
}

impl Sites {
    fn start(bin: PathBuf) -> Sites {
        let tag = nexus_test_net::unique_name("core7");
        let dir = std::env::temp_dir().join(format!("nad-core7-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pki = TestPki::generate().unwrap();
        pki.write_to(&dir).unwrap();
        let node = pki.issue_service_cert("node", "core-node").unwrap();
        write(&dir, "node.cert.pem", &node.cert_pem);
        write(&dir, "node.key.pem", &node.key_pem);
        let d = dir.display().to_string();
        let tls = Tls {
            cert_file: format!("{d}/node.cert.pem"),
            key_file: format!("{d}/node.key.pem"),
            ca_file: format!("{d}/ca.cert.pem"),
        };
        let mut layout = Vec::new();
        let mut site = |id: &str, role: Role, names: &[&str]| {
            let servers = names
                .iter()
                .map(|n| Server {
                    name: format!("{tag}-{n}"),
                    listen: format!("127.0.0.1:{}", nexus_test_net::free_port()),
                    route_listen: format!("127.0.0.1:{}", nexus_test_net::free_port()),
                    monitor_port: nexus_test_net::free_port(),
                    store_dir: format!("{d}/js-{n}"),
                    tls: tls.clone(),
                })
                .collect();
            layout.push(Site {
                id: id.into(),
                role,
                servers,
            });
        };
        site("east", Role::Operating, &["e1", "e2"]);
        site("west", Role::Operating, &["w1", "w2"]);
        site("third", Role::Witness, &["t1"]);
        let plan = Plan {
            cluster: tag.clone(),
            sites: layout,
            rtt_ms: vec![
                ("east".into(), "west".into(), 35.0),
                ("east".into(), "third".into(), 12.0),
                ("west".into(), "third".into(), 24.0),
            ],
        };
        let mut servers = Vec::new();
        for s in &plan.sites {
            for v in &s.servers {
                let conf = plan.server_conf(&v.name).expect("plan passes its checks");
                let p = write(&dir, &format!("{}.conf", v.name), &conf);
                let port: u16 = v.listen.rsplit(':').next().unwrap().parse().unwrap();
                servers.push((v.name.clone(), s.id.clone(), port, p, None));
            }
        }
        let client = TlsFiles {
            ca: dir.join("ca.cert.pem"),
            cert: dir.join(format!("{}.cert.pem", pki.operator.name)),
            key: dir.join(format!("{}.key.pem", pki.operator.name)),
        };
        let mut s = Sites {
            bin,
            dir,
            plan,
            servers,
            client,
        };
        for i in 0..s.servers.len() {
            s.up(i);
        }
        s
    }

    fn up(&mut self, i: usize) {
        let (name, _, port, conf, _) = &self.servers[i];
        let mut child = Command::new(&self.bin)
            .arg("-c")
            .arg(conf)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start nats-server");
        // The server is mTLS-only, so readiness is its client port accepting TCP.
        let deadline = Instant::now() + Duration::from_secs(10);
        while std::net::TcpStream::connect(("127.0.0.1", *port)).is_err() {
            if let Ok(Some(st)) = child.try_wait() {
                panic!("nats-server {name} exited: {st}");
            }
            assert!(
                Instant::now() < deadline,
                "nats-server {name} did not start"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        self.servers[i].4 = Some(child);
    }

    fn down(&mut self, i: usize) {
        if let Some(mut c) = self.servers[i].4.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn indexes(&self, site: &str) -> Vec<usize> {
        (0..self.servers.len())
            .filter(|i| self.servers[*i].1 == site)
            .collect()
    }

    fn site_of(&self, server: &str) -> String {
        self.servers
            .iter()
            .find(|s| s.0 == server)
            .map(|s| s.1.clone())
            .unwrap_or_else(|| panic!("unknown server {server}"))
    }

    fn urls(&self) -> Vec<String> {
        self.servers
            .iter()
            .map(|s| format!("tls://127.0.0.1:{}", s.2))
            .collect()
    }
}

type Alarms = Arc<Mutex<Vec<Value>>>;

async fn open(s: &Sites) -> (Store, Alarms) {
    let alarms: Alarms = Arc::new(Mutex::new(Vec::new()));
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let a = alarms.clone();
        let attempt = async {
            let client = connect_cluster(&s.urls(), &s.client)
                .await
                .map_err(|e| e.to_string())?;
            Store::open(client, move |e| a.lock().unwrap().push(e)).await
        };
        match attempt.await {
            Ok(st) => return (st, alarms),
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(500)).await
            }
            Err(e) => panic!("store did not open: {e}"),
        }
    }
}

/// The stream's leader and replicas, by site.
async fn replica_sites(st: &mut Store, s: &Sites) -> Vec<String> {
    let (leader, peers) = st.members().await.unwrap();
    let mut v: Vec<String> = leader
        .iter()
        .chain(peers.iter())
        .map(|n| s.site_of(n))
        .collect();
    v.sort();
    v
}

async fn write_until_confirmed(st: &mut Store, id: &str) {
    let started = Instant::now();
    loop {
        match st.write("audit", "core", id, b"{}".to_vec()).await {
            Ok(_) => return,
            Err(_) if started.elapsed() < Duration::from_secs(20) => {
                tokio::time::sleep(Duration::from_millis(100)).await
            }
            Err(e) => panic!("write {id} not confirmed within 20 s: {e:?}"),
        }
    }
}

/// Waits until the stream reports all three replicas present and current again.
async fn wait_all_current(st: &mut Store) {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut t = 0;
    loop {
        t += 1;
        if st.observe(t).await.nodes_up == 3 {
            return;
        }
        assert!(Instant::now() < deadline, "replicas did not all catch up");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_three_replicas_are_on_three_different_sites() {
    let Some(bin) = server_binary() else { return };
    let s = Sites::start(bin);
    let (mut st, _) = open(&s).await;
    assert_eq!(replica_sites(&mut st, &s).await, ["east", "third", "west"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_without_a_certificate_is_refused() {
    let Some(bin) = server_binary() else { return };
    let s = Sites::start(bin);
    let plain = nexus_bus::async_nats::ConnectOptions::new()
        .connect(format!("127.0.0.1:{}", s.servers[0].2))
        .await;
    assert!(plain.is_err(), "plain-text client accepted");
    let tls_no_cert = nexus_bus::async_nats::ConnectOptions::new()
        .require_tls(true)
        .add_root_certificates(s.client.ca.clone())
        .connect(format!("tls://127.0.0.1:{}", s.servers[0].2))
        .await;
    assert!(
        tls_no_cert.is_err(),
        "client without a certificate accepted"
    );
}

/// TC-4.3-07 with each site lost in turn: writes continue, nothing acknowledged is lost,
/// nothing is stored twice. Then two sites lost: writes stop safely with one P1.
#[tokio::test(flavor = "multi_thread")]
async fn losing_any_one_site_keeps_writing_and_loses_nothing() {
    let Some(bin) = server_binary() else { return };
    let mut s = Sites::start(bin);
    let (mut st, alarms) = open(&s).await;
    let mut acked = Vec::new();
    let mut n = 0u32;
    for site in ["east", "west", "third"] {
        for _ in 0..20 {
            n += 1;
            let id = format!("s{n:04}");
            write_until_confirmed(&mut st, &id).await;
            acked.push(id);
        }
        for i in s.indexes(site) {
            s.down(i);
        }
        let lost = Instant::now();
        for _ in 0..20 {
            n += 1;
            let id = format!("s{n:04}");
            write_until_confirmed(&mut st, &id).await;
            acked.push(id);
        }
        eprintln!(
            "CORE7_SITE_LOST {site}: 20 writes confirmed in {} ms",
            lost.elapsed().as_millis()
        );
        for i in s.indexes(site) {
            s.up(i);
        }
        wait_all_current(&mut st).await;
        assert_eq!(replica_sites(&mut st, &s).await, ["east", "third", "west"]);
    }
    let p1_before = alarms
        .lock()
        .unwrap()
        .iter()
        .filter(|a| a["code"] == "CORE_STATE_NO_QUORUM")
        .count();
    // Two sites lost: no majority anywhere. Keep one operating site.
    for site in ["west", "third"] {
        for i in s.indexes(site) {
            s.down(i);
        }
    }
    for k in 0..3 {
        let r = st
            .write("audit", "core", &format!("x{k}"), b"{}".to_vec())
            .await;
        assert!(matches!(r, Err(WriteError::NotConfirmed(_))), "{r:?}");
    }
    let p1_after = alarms
        .lock()
        .unwrap()
        .iter()
        .filter(|a| a["code"] == "CORE_STATE_NO_QUORUM")
        .count();
    assert_eq!(p1_after, p1_before + 1, "one P1 for the lost majority");
    for site in ["west", "third"] {
        for i in s.indexes(site) {
            s.up(i);
        }
    }
    wait_all_current(&mut st).await;
    // Bug #556: right after two sites rejoin, JetStream itself can still answer "temporarily
    // unavailable" (503, 10008) for longer than read_all's own 5 s retry on a loaded runner.
    // This test proves nothing acknowledged is lost and nothing is stored twice, not read
    // speed after a double-site recovery, so it waits up to 30 s for the store to answer.
    let recovered = Instant::now();
    let records = loop {
        match st.read_all().await {
            Ok(r) => break r,
            Err(e) if recovered.elapsed() < Duration::from_secs(30) => {
                eprintln!("CORE7_READ_AFTER_RECOVERY retry: {e}");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Err(e) => panic!("store not readable 30 s after recovery: {e}"),
        }
    };
    eprintln!(
        "CORE7_READ_AFTER_RECOVERY: readable after {} ms",
        recovered.elapsed().as_millis()
    );
    let stored: Vec<String> = records.into_iter().filter_map(|r| r.id).collect();
    let mut count: HashMap<&String, u32> = HashMap::new();
    for id in &stored {
        *count.entry(id).or_default() += 1;
    }
    assert!(count.values().all(|c| *c == 1), "nothing stored twice");
    let have: BTreeSet<&String> = stored.iter().collect();
    let missing: Vec<&String> = acked.iter().filter(|a| !have.contains(a)).collect();
    assert!(missing.is_empty(), "acknowledged but lost: {missing:?}");
    assert!(
        stored
            .iter()
            .all(|id| id.starts_with('s') || id.starts_with('x')),
        "nothing unexpected"
    );
    let _ = &s.plan;
}
