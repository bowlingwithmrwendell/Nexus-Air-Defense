//! E-5 (#63) evidence for ADR-004: what a JetStream "deny delete" stream really refuses.
//!
//! Checks the vendor documentation (docs.nats.io, stream configuration) against a real server,
//! so the ADR does not rest on documentation alone (G-2 R-1):
//!
//! | Claim | Test |
//! |---|---|
//! | `deny_delete` blocks deleting a message | `deny_delete_and_deny_purge_refuse_*` |
//! | `deny_purge` blocks a purge | `deny_delete_and_deny_purge_refuse_*` |
//! | neither can be switched off later | `deny_flags_cannot_be_turned_off_*` |
//! | the **whole stream can still be deleted** unless account permissions forbid it | `whole_stream_delete_*` |
//!
//! Needs `nats-server` (CI installs a pinned release); missing in CI is a failure.

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use nexus_bus::async_nats::{self, jetstream};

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
        panic!("CI must run the E-5 WORM tests: nats-server not found");
    }
    eprintln!("skipping E-5 WORM test locally: nats-server not installed");
    None
}

/// One local JetStream server with two users: `writer` (may append, may not delete or purge
/// streams) and `admin` (no restrictions). Plain local listener: these tests are about stream
/// rules, not transport (mTLS is covered by E-3).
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
        let dir = std::env::temp_dir().join(format!("nad-e5-{}-{port}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Throwaway passwords for a throwaway local server; nothing real.
        let conf = format!(
            "listen: 127.0.0.1:{port}\njetstream {{ store_dir: \"{}\" }}\n\
             accounts {{ AUDIT: {{ jetstream: enabled, users: [\n\
               {{ user: writer, password: w, permissions: {{ publish: {{ allow: [\">\"], deny: [\"$JS.API.STREAM.DELETE.>\", \"$JS.API.STREAM.PURGE.>\", \"$JS.API.STREAM.MSG.DELETE.>\", \"$JS.API.STREAM.UPDATE.>\"] }} }} }},\n\
               {{ user: admin, password: a }}\n\
             ] }} }}\n",
            dir.join("js").display()
        );
        let path = dir.join("worm.conf");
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

fn worm_config() -> jetstream::stream::Config {
    jetstream::stream::Config {
        name: "SECURITY_AUDIT".into(),
        subjects: vec!["security.audit.>".into()],
        deny_delete: true,
        deny_purge: true,
        allow_rollup: false,
        storage: jetstream::stream::StorageType::File,
        ..Default::default()
    }
}

async fn append(js: &jetstream::Context, n: usize) {
    for i in 0..n {
        js.publish("security.audit.edge-01", format!("event {i}").into())
            .await
            .unwrap()
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn deny_delete_and_deny_purge_refuse_even_the_account_admin() {
    let Some(bin) = server_binary() else { return };
    let s = Server::start(&bin);
    let admin = s.js("admin", "a").await;
    let stream = admin.create_stream(worm_config()).await.unwrap();
    append(&admin, 5).await;

    assert!(
        stream.delete_message(3).await.is_err(),
        "deny_delete let a message be deleted"
    );
    assert!(
        stream.purge().await.is_err(),
        "deny_purge let the stream be purged"
    );
    let info = admin
        .get_stream("SECURITY_AUDIT")
        .await
        .unwrap()
        .info()
        .await
        .unwrap()
        .clone();
    assert_eq!(info.state.messages, 5);
}

#[tokio::test]
async fn deny_flags_cannot_be_turned_off_after_creation() {
    let Some(bin) = server_binary() else { return };
    let s = Server::start(&bin);
    let admin = s.js("admin", "a").await;
    admin.create_stream(worm_config()).await.unwrap();
    // Control: an ordinary change (retention age) is accepted, so a refusal below is about
    // the deny flags and nothing else.
    admin
        .update_stream(jetstream::stream::Config {
            max_age: Duration::from_secs(365 * 24 * 3600),
            ..worm_config()
        })
        .await
        .expect("an ordinary update was refused");
    for weaker in [
        jetstream::stream::Config {
            deny_delete: false,
            max_age: Duration::from_secs(365 * 24 * 3600),
            ..worm_config()
        },
        jetstream::stream::Config {
            deny_purge: false,
            max_age: Duration::from_secs(365 * 24 * 3600),
            ..worm_config()
        },
    ] {
        assert!(
            admin.update_stream(weaker).await.is_err(),
            "a deny flag was switched off"
        );
    }
}

#[tokio::test]
async fn whole_stream_delete_works_for_admin_so_account_permissions_must_forbid_it() {
    let Some(bin) = server_binary() else { return };
    let s = Server::start(&bin);
    let admin = s.js("admin", "a").await;
    let writer = s.js("writer", "w").await;
    admin.create_stream(worm_config()).await.unwrap();
    append(&writer, 3).await;

    // The writer (the service that logs) can append but cannot delete, purge or reconfigure.
    // A permissions violation either errors or never gets an answer; both mean "refused".
    let refused = match tokio::time::timeout(
        Duration::from_secs(2),
        writer.delete_stream("SECURITY_AUDIT"),
    )
    .await
    {
        Ok(r) => r.is_err(),
        Err(_) => true,
    };
    assert!(refused, "the logging service could delete the audit stream");
    assert_eq!(
        admin
            .get_stream("SECURITY_AUDIT")
            .await
            .unwrap()
            .info()
            .await
            .unwrap()
            .state
            .messages,
        3
    );

    // FINDING for ADR-004: deny_delete does NOT protect the stream itself. An unrestricted
    // account user can delete the whole stream. If NATS ever blocks this, this test fails and
    // the ADR must be updated.
    assert!(
        admin.delete_stream("SECURITY_AUDIT").await.is_ok(),
        "NATS now refuses whole-stream delete on a deny_delete stream: update ADR-004"
    );
}
