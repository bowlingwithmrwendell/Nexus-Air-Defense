//! E-3 (#62) spike: NATS + JetStream with mutual TLS, a hub (core) and a leaf node (edge site).
//!
//! Every test starts its own `nats-server` hub and leaf with fresh E-1 test certificates, so
//! nothing is shared or stored. Needs `nats-server` on the PATH (or `NATS_SERVER`); CI installs a
//! pinned, checksum-verified release. Locally without it the tests print a skip line; **in CI
//! (`CI=true`) a missing server is a failure, never a silent skip.**
//!
//! | Task | Test |
//! |---|---|
//! | #97 hub + leaf running | every test (they start both) |
//! | #98 mTLS, invalid client refused | `valid_card_connects_*`, `client_without_certificate_*`, `expired_and_wrong_issuer_*`, `finding_revoked_*` |
//! | #99 leaf serves while cut, mirrors in order | `leaf_keeps_serving_while_cut_off_then_core_mirrors_in_order` |
//! | #100 p99 latency vs 50 ms | `p99_publish_to_deliver_latency_*` |

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use async_nats::jetstream::{self, stream};
use futures_util::StreamExt;
use nexus_bus::{connect, TlsFiles};
use nexus_test_pki::{TestCert, TestPki};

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
        panic!("CI must run the E-3 spike tests: nats-server not found");
    }
    eprintln!("skipping E-3 spike test locally: nats-server not installed");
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

/// A hub (core) and a leaf node (edge site), both mTLS-only, with their own test PKI.
struct Cluster {
    bin: PathBuf,
    dir: PathBuf,
    pki: TestPki,
    hub_conf: PathBuf,
    hub: Option<Child>,
    leaf: Option<Child>,
    hub_port: u16,
    edge_port: u16,
}

impl Cluster {
    fn start(bin: PathBuf) -> Self {
        let dir =
            std::env::temp_dir().join(format!("nad-e3-{}-{}", std::process::id(), free_port()));
        std::fs::create_dir_all(&dir).unwrap();
        let pki = TestPki::generate().unwrap();
        pki.write_to(&dir).unwrap();
        let ca = dir.join("ca.cert.pem");
        let hub_cert = pki.issue_service_cert("hub", "core-hub").unwrap();
        let leaf_cert = pki.issue_service_cert("leaf", "edge-01").unwrap();
        for c in [&hub_cert, &leaf_cert] {
            write(&dir, &format!("{}.cert.pem", c.name), &c.cert_pem);
            write(&dir, &format!("{}.key.pem", c.name), &c.key_pem);
        }
        let (hub_port, leaf_listen, edge_port) = (free_port(), free_port(), free_port());
        let d = dir.display();
        let tls = |who: &str| {
            format!(
                "tls {{ cert_file: \"{d}/{who}.cert.pem\", key_file: \"{d}/{who}.key.pem\", ca_file: \"{}\", verify: true, timeout: 2 }}",
                ca.display()
            )
        };
        let hub_conf = write(
            &dir,
            "hub.conf",
            &format!(
                "server_name: core-hub\nlisten: 127.0.0.1:{hub_port}\n{}\n\
                 jetstream {{ store_dir: \"{d}/hub-js\", domain: core }}\n\
                 leafnodes {{ listen: 127.0.0.1:{leaf_listen}\n {} }}\n",
                tls("hub"),
                tls("hub")
            ),
        );
        write(
            &dir,
            "leaf.conf",
            &format!(
                "server_name: edge-01\nlisten: 127.0.0.1:{edge_port}\n{}\n\
                 jetstream {{ store_dir: \"{d}/leaf-js\", domain: edge }}\n\
                 leafnodes {{ reconnect: 1, remotes: [ {{ url: \"tls://127.0.0.1:{leaf_listen}\",\n \
                 tls {{ cert_file: \"{d}/leaf.cert.pem\", key_file: \"{d}/leaf.key.pem\", ca_file: \"{}\" }} }} ] }}\n",
                tls("leaf"),
                ca.display()
            ),
        );
        let mut c = Self {
            bin,
            dir,
            pki,
            hub_conf,
            hub: None,
            leaf: None,
            hub_port,
            edge_port,
        };
        c.start_hub();
        c.leaf = Some(c.spawn("leaf.conf", edge_port, "edge-01"));
        c
    }

    fn spawn(&self, conf: &str, port: u16, name: &str) -> Child {
        let mut child = Command::new(&self.bin)
            .arg("-c")
            .arg(self.dir.join(conf))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start nats-server");
        if let Err(e) = nexus_test_net::wait_nats(&mut child, port, name, Duration::from_secs(10)) {
            panic!("nats-server did not start ({conf}): {e:?}");
        }
        child
    }

    fn start_hub(&mut self) {
        let conf = self
            .hub_conf
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        self.hub = Some(self.spawn(&conf, self.hub_port, "core-hub"));
    }

    /// Cuts the edge off from the core by stopping the hub (as a backhaul loss looks to the leaf).
    fn stop_hub(&mut self) {
        if let Some(mut h) = self.hub.take() {
            let _ = h.kill();
            let _ = h.wait();
        }
    }

    fn files(&self, card: &TestCert) -> TlsFiles {
        TlsFiles {
            ca: self.dir.join("ca.cert.pem"),
            cert: self.dir.join(format!("{}.cert.pem", card.name)),
            key: self.dir.join(format!("{}.key.pem", card.name)),
        }
    }

    fn hub_url(&self) -> String {
        format!("tls://127.0.0.1:{}", self.hub_port)
    }

    fn edge_url(&self) -> String {
        format!("tls://127.0.0.1:{}", self.edge_port)
    }

    /// Waits until a message published at the edge reaches a subscriber at the core.
    async fn wait_linked(&self) {
        let core = connect(&self.hub_url(), &self.files(&self.pki.operator))
            .await
            .unwrap();
        let edge = connect(&self.edge_url(), &self.files(&self.pki.operator))
            .await
            .unwrap();
        // Bug #408: returns once the server has the subscription (flush alone does not).
        let mut sub = nexus_bus::subscribe_ready(&core, "link.check")
            .await
            .unwrap();
        let t = Instant::now();
        loop {
            edge.publish("link.check", "ping".into()).await.unwrap();
            edge.flush().await.unwrap();
            if tokio::time::timeout(Duration::from_millis(200), sub.next())
                .await
                .is_ok()
            {
                return;
            }
            assert!(
                t.elapsed() < Duration::from_secs(15),
                "leaf link did not come up"
            );
        }
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for c in [self.hub.take(), self.leaf.take()].into_iter().flatten() {
            let mut c = c;
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// ---- #98: mutual TLS ----

#[tokio::test(flavor = "multi_thread")]
async fn valid_card_connects_to_hub_and_leaf_and_messages_flow_edge_to_core() {
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(bin);
    c.wait_linked().await;
    let core = connect(&c.hub_url(), &c.files(&c.pki.operator))
        .await
        .unwrap();
    let edge = connect(&c.edge_url(), &c.files(&c.pki.supervisor))
        .await
        .unwrap();
    // Bug #408: returns once the server has the subscription (flush alone does not).
    let mut sub = nexus_bus::subscribe_ready(&core, "telemetry.track")
        .await
        .unwrap();
    // Repeat until the core's new subscription has reached the edge (plain NATS drops messages
    // published before interest arrives; JetStream is what keeps them, see the mirror test).
    let t = Instant::now();
    let msg = loop {
        edge.publish("telemetry.track", "T-1".into()).await.unwrap();
        edge.flush().await.unwrap();
        if let Ok(Some(m)) = tokio::time::timeout(Duration::from_millis(200), sub.next()).await {
            break m;
        }
        assert!(
            t.elapsed() < Duration::from_secs(15),
            "message never reached the core"
        );
    };
    assert_eq!(&msg.payload[..], b"T-1");
}

#[tokio::test(flavor = "multi_thread")]
async fn client_without_certificate_is_refused() {
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(bin);
    for url in [c.hub_url(), c.edge_url()] {
        let got = async_nats::ConnectOptions::new()
            .require_tls(true)
            .add_root_certificates(c.dir.join("ca.cert.pem"))
            .connection_timeout(Duration::from_secs(3))
            .connect(&url)
            .await;
        assert!(
            got.is_err(),
            "{url}: a client with no certificate was let in"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_text_connection_is_refused() {
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(bin);
    let got = async_nats::ConnectOptions::new()
        .connection_timeout(Duration::from_secs(3))
        .connect(format!("nats://127.0.0.1:{}", c.hub_port))
        .await;
    assert!(got.is_err(), "a plain-text client was let in");
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_and_wrong_issuer_certificates_are_refused() {
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(bin);
    for card in [&c.pki.expired, &c.pki.wrong_issuer] {
        for url in [c.hub_url(), c.edge_url()] {
            let got = connect(&url, &c.files(card)).await;
            assert!(
                got.is_err(),
                "{} certificate was let in at {url}",
                card.name
            );
        }
    }
}

/// FINDING for ADR-002 and A-6: NATS TLS checks the chain and the dates, but not a revocation
/// list (it supports OCSP, which needs a responder we do not run). So a revoked card still gets
/// onto the bus. Revocation must be enforced above the transport: A-6 pushes the signed list
/// and the edge refuses revoked credentials. If this test ever fails, NATS has started refusing
/// revoked certificates on its own: update ADR-002 and this test.
#[tokio::test(flavor = "multi_thread")]
async fn finding_revoked_certificate_is_not_refused_by_tls_alone() {
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(bin);
    let got = connect(&c.hub_url(), &c.files(&c.pki.revoked)).await;
    assert!(
        got.is_ok(),
        "NATS now refuses revoked certificates: update ADR-002 (E-3 finding)"
    );
}

// ---- #99: the leaf keeps working while cut off, then the core catches up in order ----

#[tokio::test(flavor = "multi_thread")]
async fn leaf_keeps_serving_while_cut_off_then_core_mirrors_in_order() {
    let Some(bin) = server_binary() else { return };
    let mut c = Cluster::start(bin);
    c.wait_linked().await;
    let card = c.files(&c.pki.operator);

    // Edge stream in the edge's own JetStream domain; core mirrors it across the leaf link.
    let edge = connect(&c.edge_url(), &card).await.unwrap();
    let edge_js = jetstream::with_domain(edge.clone(), "edge");
    edge_js
        .create_stream(stream::Config {
            name: "TELEMETRY".into(),
            subjects: vec!["telemetry.>".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let core = connect(&c.hub_url(), &card).await.unwrap();
    let core_js = jetstream::with_domain(core.clone(), "core");
    core_js
        .create_stream(stream::Config {
            name: "TELEMETRY_FROM_EDGE01".into(),
            mirror: Some(stream::Source {
                name: "TELEMETRY".into(),
                external: Some(stream::External {
                    api_prefix: "$JS.edge.API".into(),
                    delivery_prefix: None,
                }),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();

    let publish = |from: u32, to: u32| {
        let js = edge_js.clone();
        async move {
            for i in from..to {
                js.publish("telemetry.track", i.to_string().into())
                    .await
                    .expect("publish")
                    .await
                    .expect("stored at the edge");
            }
        }
    };
    let mirrored = |want: u64| {
        let js = core_js.clone();
        async move {
            let t = Instant::now();
            loop {
                let mut s = js.get_stream("TELEMETRY_FROM_EDGE01").await.unwrap();
                if s.info().await.unwrap().state.messages >= want {
                    return;
                }
                assert!(
                    t.elapsed() < Duration::from_secs(30),
                    "core mirror stuck below {want}"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    };

    publish(0, 50).await;
    mirrored(50).await;

    // Cut the core off. The edge must keep accepting and storing telemetry locally.
    c.stop_hub();
    drop(core);
    tokio::time::timeout(Duration::from_secs(30), publish(50, 150))
        .await
        .expect("edge stopped serving while cut off from the core");

    // Restore the core: the mirror catches up with everything, in order, no gaps or duplicates.
    c.start_hub();
    let core = connect(&c.hub_url(), &card).await.unwrap();
    let core_js = jetstream::with_domain(core.clone(), "core");
    let t = Instant::now();
    loop {
        let mut s = core_js.get_stream("TELEMETRY_FROM_EDGE01").await.unwrap();
        if s.info().await.unwrap().state.messages >= 150 {
            break;
        }
        assert!(
            t.elapsed() < Duration::from_secs(60),
            "core mirror did not catch up after reconnect"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let s = core_js.get_stream("TELEMETRY_FROM_EDGE01").await.unwrap();
    for seq in 1..=150u64 {
        let m = s.get_raw_message(seq).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&m.payload).unwrap(),
            (seq - 1).to_string(),
            "message {seq} out of order"
        );
    }
    let _ = mirrored;
}

// ---- #100: latency against the 50 ms edge budget ----

#[tokio::test(flavor = "multi_thread")]
async fn p99_publish_to_deliver_latency_edge_to_core_is_within_50_ms() {
    let Some(bin) = server_binary() else { return };
    let c = Cluster::start(bin);
    c.wait_linked().await;
    let core = connect(&c.hub_url(), &c.files(&c.pki.operator))
        .await
        .unwrap();
    let edge = connect(&c.edge_url(), &c.files(&c.pki.operator))
        .await
        .unwrap();
    // Bug #408: returns once the server has the subscription (flush alone does not).
    let mut sub = nexus_bus::subscribe_ready(&core, "lat.track")
        .await
        .unwrap();
    // Warm-up: wait until the core's interest has reached the edge, so no timed message is
    // dropped while the route is still being set up (plain NATS is at-most-once).
    let t = Instant::now();
    loop {
        edge.publish("lat.track", "warm".into()).await.unwrap();
        edge.flush().await.unwrap();
        if tokio::time::timeout(Duration::from_millis(200), sub.next())
            .await
            .is_ok()
        {
            break;
        }
        assert!(
            t.elapsed() < Duration::from_secs(15),
            "route edge->core did not come up"
        );
    }

    const N: usize = 2000;
    let start = Instant::now();
    let pubber = tokio::spawn(async move {
        for _ in 0..N {
            let sent = start.elapsed().as_micros() as u64;
            edge.publish("lat.track", sent.to_be_bytes().to_vec().into())
                .await
                .unwrap();
            edge.flush().await.unwrap();
            tokio::time::sleep(Duration::from_micros(500)).await;
        }
    });
    let mut lat = Vec::with_capacity(N);
    while lat.len() < N {
        let m = tokio::time::timeout(Duration::from_secs(10), sub.next())
            .await
            .unwrap()
            .unwrap();
        if m.payload.len() != 8 {
            continue; // a late warm-up message
        }
        let sent = u64::from_be_bytes(m.payload[..8].try_into().unwrap());
        lat.push(start.elapsed().as_micros() as u64 - sent);
    }
    pubber.await.unwrap();
    lat.sort_unstable();
    let p = |q: f64| lat[((lat.len() as f64 * q) as usize).min(lat.len() - 1)] as f64 / 1000.0;
    eprintln!(
        "E3_LATENCY edge->core over mTLS leaf link: n={N} p50={:.2} ms p99={:.2} ms max={:.2} ms",
        p(0.50),
        p(0.99),
        p(1.0)
    );
    assert!(
        p(0.99) < 50.0,
        "p99 {:.2} ms is over the 50 ms edge budget",
        p(0.99)
    );
}
