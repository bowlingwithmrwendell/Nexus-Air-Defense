//! A-9 (#30), tasks #154 and #156: the chained log in a real JetStream stream.
//!
//! | Check | Test |
//! |---|---|
//! | entries written in order and verified from storage | `log_written_to_jetstream_verifies_*` |
//! | delete and purge refused for the log's own writer | `writer_cannot_delete_or_purge_*` |
//! | a stray message cannot slip into the chain unnoticed | `stray_message_*` |
//! | the core mirror holds the same chain, kept 3 years, append-only | `core_mirror_*` |
//!
//! Needs `nats-server` (CI installs a pinned release); missing in CI is a failure.

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use nexus_bus::async_nats::{self, jetstream};
use nexus_worm_log::*;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::json;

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
        panic!("CI must run the A-9 WORM log tests: nats-server not found");
    }
    eprintln!("skipping A-9 stream test locally: nats-server not installed");
    None
}

/// Local JetStream server. `writer` may publish and read but not delete, purge or change
/// streams (ADR-004 step 2); `admin` is unrestricted. Throwaway passwords, nothing real.
struct Server {
    child: Child,
    dir: PathBuf,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Server {
    fn start(bin: &PathBuf) -> Self {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let dir = std::env::temp_dir().join(format!("nad-a9-{}-{port}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let conf = format!(
            "listen: 127.0.0.1:{port}\njetstream {{ store_dir: \"{}\" }}\n\
             accounts {{ AUDIT: {{ jetstream: enabled, users: [\n\
               {{ user: writer, password: w, permissions: {{ publish: {{ allow: [\">\"], deny: [\"$JS.API.STREAM.DELETE.>\", \"$JS.API.STREAM.PURGE.>\", \"$JS.API.STREAM.MSG.DELETE.>\", \"$JS.API.STREAM.UPDATE.>\"] }} }} }},\n\
               {{ user: admin, password: a }}\n\
             ] }} }}\n",
            dir.join("js").display()
        );
        let path = dir.join("a9.conf");
        std::fs::write(&path, conf).unwrap();
        let child = Command::new(bin)
            .arg("-c")
            .arg(&path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start nats-server");
        let t = Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(
                t.elapsed() < Duration::from_secs(10),
                "nats-server did not start"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        Self { child, dir, port }
    }

    async fn js(&self, user: &str, pass: &str) -> jetstream::Context {
        let c = async_nats::ConnectOptions::with_user_and_password(user.into(), pass.into())
            .connect(format!("127.0.0.1:{}", self.port))
            .await
            .unwrap();
        jetstream::new(c)
    }
}

struct Soft(SigningKey);
impl CheckpointSigner for &Soft {
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let s: Signature = self.0.sign(m);
        Ok(s.to_bytes().to_vec())
    }
}

fn soft() -> Soft {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).unwrap();
    Soft(SigningKey::from_slice(&b).unwrap())
}

fn event(i: u64) -> serde_json::Value {
    json!({"schema_version": "1.0.0", "audit_id": format!("a9-{i}"),
           "timestamp_utc": "2026-11-24T12:00:00.000Z",
           "actor": {"principal_id": "op.alvarez", "role": "operator",
                     "device_fingerprint": "edge-a-console", "source_ip": "10.20.4.17"},
           "action": "SESSION_OPEN", "resource": "edge/edge-a/session/s1", "decision": "ALLOW",
           "threat_indicators": [], "automated_response_taken": "NONE"})
}

/// Writes `n` events through the chain to the edge stream as `writer`.
async fn write_log(srv: &Server, signer: &Soft, n: u64) -> JetStreamLog {
    let js = srv.js("writer", "w").await;
    let mut log = JetStreamLog::open(js, "edge-a").await.unwrap();
    let mut chain = Chain::new("edge-a", signer);
    for i in 0..n {
        log.write(&chain.append(event(i)).unwrap()).await.unwrap();
    }
    log.write(&[chain.checkpoint().unwrap()]).await.unwrap();
    log
}

#[tokio::test]
async fn log_written_to_jetstream_verifies_from_storage() {
    let Some(bin) = server_binary() else { return };
    let srv = Server::start(&bin);
    let s = soft();
    write_log(&srv, &s, 150).await;
    let js = srv.js("writer", "w").await;
    let entries = read_all(&js, EDGE_STREAM).await.unwrap();
    let r = verify(&entries, "edge-a", s.0.verifying_key()).unwrap();
    assert_eq!((r.records, r.checkpoints, r.unsigned_tail), (150, 2, 0));
    let info = js
        .get_stream(EDGE_STREAM)
        .await
        .unwrap()
        .info()
        .await
        .unwrap()
        .config
        .clone();
    assert!(info.deny_delete && info.deny_purge && !info.allow_rollup);
}

#[tokio::test]
async fn writer_cannot_delete_or_purge_its_own_log() {
    let Some(bin) = server_binary() else { return };
    let srv = Server::start(&bin);
    let s = soft();
    write_log(&srv, &s, 5).await;
    for user in [("writer", "w"), ("admin", "a")] {
        let js = srv.js(user.0, user.1).await;
        let stream = js.get_stream(EDGE_STREAM).await.unwrap();
        assert!(
            stream.delete_message(2).await.is_err(),
            "{} deleted a record",
            user.0
        );
        assert!(stream.purge().await.is_err(), "{} purged the log", user.0);
    }
    // The writer's account cannot delete the whole stream either (ADR-004 step 2).
    let js = srv.js("writer", "w").await;
    let r = tokio::time::timeout(Duration::from_secs(3), js.delete_stream(EDGE_STREAM)).await;
    assert!(!matches!(r, Ok(Ok(_))), "writer deleted the log stream");
    let entries = read_all(&js, EDGE_STREAM).await.unwrap();
    assert_eq!(
        verify(&entries, "edge-a", s.0.verifying_key())
            .unwrap()
            .records,
        5
    );
}

#[tokio::test]
async fn stray_message_stops_the_writer_and_shows_in_verification() {
    let Some(bin) = server_binary() else { return };
    let srv = Server::start(&bin);
    let s = soft();
    let mut log = write_log(&srv, &s, 3).await;
    // Someone else publishes into the log subject.
    let other = srv.js("writer", "w").await;
    other
        .publish(
            "security.audit.edge-a",
            "{\"kind\":\"record\",\"seq\":5}".into(),
        )
        .await
        .unwrap()
        .await
        .unwrap();
    // The real writer refuses to continue after an unexpected message (no silent interleave).
    let mut chain = Chain::new("edge-a", &s);
    let err = log.write(&chain.append(event(9)).unwrap()).await;
    assert!(err.is_err(), "writer appended after a stray message");
    let entries = read_all(&other, EDGE_STREAM).await.unwrap();
    let b = verify(&entries, "edge-a", s.0.verifying_key()).unwrap_err();
    assert_eq!(b.at, 4, "{b:?}");
}

#[tokio::test]
async fn core_mirror_holds_the_same_chain_kept_3_years_and_append_only() {
    let Some(bin) = server_binary() else { return };
    let srv = Server::start(&bin);
    let s = soft();
    write_log(&srv, &s, 120).await;
    // On a real core the mirror pulls over the security link (A-6); here, the same server.
    let admin = srv.js("admin", "a").await;
    let cfg = core_mirror_config(EDGE_STREAM, "edge-a", 1);
    assert_eq!(cfg.name, "SECURITY_AUDIT_FROM_EDGE_A");
    assert_eq!(
        cfg.max_age,
        Duration::from_secs(3 * 365 * 24 * 3600 + 24 * 3600)
    );
    admin.create_stream(cfg).await.unwrap();
    let t = Instant::now();
    let mirror = loop {
        let m = read_all(&admin, "SECURITY_AUDIT_FROM_EDGE_A")
            .await
            .unwrap();
        if m.len() >= 122 || t.elapsed() > Duration::from_secs(10) {
            break m;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let edge = read_all(&admin, EDGE_STREAM).await.unwrap();
    assert_eq!(mirror, edge, "mirror differs from the edge log");
    let r = verify(&mirror, "edge-a", s.0.verifying_key()).unwrap();
    assert_eq!(r.records, 120);
    let m = admin
        .get_stream("SECURITY_AUDIT_FROM_EDGE_A")
        .await
        .unwrap();
    assert!(m.delete_message(1).await.is_err());
    assert!(m.purge().await.is_err());
}
