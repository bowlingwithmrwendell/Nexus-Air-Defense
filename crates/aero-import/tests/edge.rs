//! R-3 (#130) acceptance tests: the core's imported bundle reaches the edge, is checked again
//! there, and the edge keeps its last good copy.
//!
//! | Acceptance criterion | Tests |
//! |---|---|
//! | Pushed with the same checks as A-6 (signature, newer cycle only) | `the_imported_bundle_applies_at_the_edge`, `the_edge_refuses_what_the_core_would`, `over_the_security_link` |
//! | Edge keeps its last good copy while isolated (72 h) | `isolated_for_72_hours_the_copy_stays_in_use`, `a_restarted_edge_reloads_its_copy` |
//! | Expired cycle: data stays in use, consoles get a Caution | `an_expired_cycle_stays_in_use_with_a_caution` |

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexus_aero_import::edge::{caution_text, AeroGuard, AERO_SUBJECT};
use nexus_aero_import::*;
use nexus_signin::TrustStore;
use nexus_test_pki::{TestCert, TestPki};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use serde_json::{json, Value};

const CORE: &str = "core-01";
const DAY: Duration = Duration::from_secs(86_400);

struct TestKey(SigningKey);
impl BundleSigner for TestKey {
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let s: Signature = self.0.sign(m);
        Ok(s.to_bytes().to_vec())
    }
}

fn import_key() -> TestKey {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).unwrap();
    TestKey(SigningKey::from_slice(&b).unwrap())
}

fn public(k: &TestKey) -> Vec<u8> {
    k.0.verifying_key().to_sec1_bytes().to_vec()
}

fn day(offset: i64) -> String {
    let days = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 86_400) as i64
        + offset;
    let d = time::Date::from_julian_day(days as i32 + 2_440_588).unwrap();
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

fn bundle(from: i64) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema_version": "1.0.0",
        "cycle_effective": day(from),
        "cycle_expires": day(from + 28),
        "source": {"publication": "FAA NASR 28-day subscription", "file": "APT_BASE.csv",
                   "sha256": "799c7bcc".repeat(8), "licence": "Public domain (FAA digital products)"},
        "record_count": 2,
        "records": [{"lid": "DAL"}, {"lid": "DFW"}],
    }))
    .unwrap()
}

fn card_sign(card: &TestCert, msg: &[u8]) -> Vec<u8> {
    let k = SigningKey::from_pkcs8_pem(&card.key_pem).unwrap();
    let s: Signature = k.sign(msg);
    s.to_der().as_bytes().to_vec()
}

/// The R-2 import at the core, two people; returns the signed bundle it now holds.
fn import_at_core(key: &TestKey, from: i64) -> Vec<u8> {
    let pki = TestPki::generate().unwrap();
    let officer = pki
        .issue_card("officer", OFFICER_ROLE, "Test Data Officer 01")
        .unwrap();
    let trust = TrustStore::new(&pki.ca.cert_der, &pki.crl_der).unwrap();
    let mut imp = Importer::new(CORE, &public(key), trust).unwrap();
    let wire = seal(key, &bundle(from)).unwrap();
    let now = SystemTime::now();
    let c = imp.challenge(now);
    let msg = request_bytes(CORE, &c, &wire, &officer.cert_der, &pki.supervisor.cert_der);
    let r = imp.import(
        &ImportRequest {
            wire: &wire,
            challenge: c,
            officer_cert: &officer.cert_der,
            officer_sig: Some(&card_sign(&officer, &msg)),
            supervisor_cert: Some(&pki.supervisor.cert_der),
            supervisor_sig: Some(&card_sign(&pki.supervisor, &msg)),
        },
        now,
    );
    r.result.expect("core import").wire
}

fn assert_audit(e: &Value, decision: &str, indicator: Option<&str>) {
    let schema = nexus_schemas::schema("security.audit.v1").unwrap();
    for f in schema["required"].as_array().unwrap() {
        assert!(
            e.get(f.as_str().unwrap()).is_some(),
            "audit missing {f}: {e}"
        );
    }
    assert_eq!(e["action"], "AERO_DATA_RECEIVED");
    assert_eq!(e["decision"], decision);
    match indicator {
        Some(i) => assert_eq!(e["threat_indicators"], json!([i])),
        None => assert_eq!(e["threat_indicators"], json!([])),
    }
}

#[test]
fn the_imported_bundle_applies_at_the_edge() {
    let key = import_key();
    let wire = import_at_core(&key, 0);
    let mut edge = AeroGuard::new("edge-a", &public(&key)).unwrap();
    assert_eq!(
        edge.status(SystemTime::now()).caution.as_deref(),
        Some("Aeronautical data not loaded"),
        "no data is never silent"
    );
    let a = edge.apply(&wire, SystemTime::now());
    assert_eq!(a.result.unwrap(), day(0));
    assert_audit(&a.audit[0], "ALLOW", None);
    let held = edge.held().unwrap();
    assert_eq!(
        held.wire, wire,
        "byte for byte what the two people approved"
    );
    assert_eq!(held.record_count, 2);
    let s = edge.status(SystemTime::now());
    assert_eq!((s.expired, s.caution), (false, None));
}

#[test]
fn the_edge_refuses_what_the_core_would() {
    let key = import_key();
    let current = import_at_core(&key, 0);
    let mut edge = AeroGuard::new("edge-a", &public(&key)).unwrap();
    edge.apply(&current, SystemTime::now()).result.unwrap();

    let text = String::from_utf8(current.clone()).unwrap();
    let (unsigned, _) = text.rsplit_once('.').unwrap();
    let mut tampered = current.clone();
    tampered[30] = if tampered[30] == b'0' { b'1' } else { b'0' };
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (b"nadaero1".to_vec(), "AERO_BUNDLE_MALFORMED"),
        (format!("{unsigned}.").into_bytes(), "AERO_BUNDLE_UNSIGNED"),
        (tampered, "AERO_BUNDLE_SIGNATURE_INVALID"),
        (
            seal(&import_key(), &bundle(1)).unwrap(),
            "AERO_BUNDLE_SIGNATURE_INVALID",
        ),
        (current.clone(), "AERO_BUNDLE_ROLLBACK"),
        (seal(&key, &bundle(-1)).unwrap(), "AERO_BUNDLE_ROLLBACK"),
        (
            seal(&key, &bundle(29)).unwrap(),
            "AERO_BUNDLE_WRONGLY_DATED",
        ),
    ];
    for (w, want) in cases {
        let a = edge.apply(&w, SystemTime::now());
        assert_eq!(a.result.unwrap_err().indicator(), want);
        assert_audit(&a.audit[0], "DENY", Some(want));
        assert!(a.audit[0]["automated_response_taken"]
            .as_str()
            .unwrap()
            .starts_with("BUNDLE_REFUSED_KEPT_LAST_GOOD"));
        assert_eq!(edge.held().unwrap().wire, current, "last good copy kept");
    }
    // The next cycle, posted 28 days early, replaces it.
    let next = seal(&key, &bundle(28)).unwrap();
    assert_eq!(
        edge.apply(&next, SystemTime::now()).result.unwrap(),
        day(28)
    );
}

#[test]
fn isolated_for_72_hours_the_copy_stays_in_use() {
    // Nothing reaches the edge while it is cut off; the guard needs nothing from the core.
    let key = import_key();
    let mut edge = AeroGuard::new("edge-a", &public(&key)).unwrap();
    edge.apply(&import_at_core(&key, -10), SystemTime::now())
        .result
        .unwrap();
    let later = SystemTime::now() + 3 * DAY;
    let s = edge.status(later);
    assert_eq!(s.cycle_effective.as_deref(), Some(day(-10).as_str()));
    assert_eq!((s.expired, s.caution), (false, None));
    assert!(edge.held().is_some());
}

#[test]
fn an_expired_cycle_stays_in_use_with_a_caution() {
    let key = import_key();
    let mut edge = AeroGuard::new("edge-a", &public(&key)).unwrap();
    edge.apply(&import_at_core(&key, -27), SystemTime::now())
        .result
        .unwrap();
    let s = edge.status(SystemTime::now());
    assert!(!s.expired, "last day of the cycle is still current");
    let s = edge.status(SystemTime::now() + DAY);
    assert!(s.expired);
    assert_eq!(s.caution.as_deref(), Some(caution_text(&day(-27)).as_str()));
    assert_eq!(
        s.caution.unwrap(),
        format!("Aeronautical data out of date — cycle {} expired", day(-27))
    );
    assert_eq!(
        s.cycle_effective.as_deref(),
        Some(day(-27).as_str()),
        "still in use"
    );
    assert!(edge.held().is_some());
    assert_eq!(
        s_json_keys(&edge),
        ["caution", "cycle_effective", "cycle_expires", "expired"]
    );
}

fn s_json_keys(edge: &AeroGuard) -> Vec<String> {
    let v = edge.status(SystemTime::now()).to_json();
    let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
    k.sort();
    k
}

#[test]
fn a_restarted_edge_reloads_its_copy() {
    let key = import_key();
    let dir = std::env::temp_dir().join(format!("nad-r3-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("aero.signed");
    let mut edge = AeroGuard::new("edge-a", &public(&key)).unwrap();
    edge.apply(&import_at_core(&key, -27), SystemTime::now())
        .result
        .unwrap();
    edge.save(&path).unwrap();

    // Restart two days later, still cut off: the expired copy loads and stays in use.
    let mut restarted = AeroGuard::new("edge-a", &public(&key)).unwrap();
    let later = SystemTime::now() + 2 * DAY;
    let a = restarted.load(&path, later);
    assert_eq!(a.result.unwrap(), day(-27));
    assert!(restarted
        .status(later)
        .caution
        .unwrap()
        .contains("out of date"));

    // A changed file is refused, and so is one signed by another key.
    let mut bytes = std::fs::read(&path).unwrap();
    let i = bytes.len() / 2;
    bytes[i] = if bytes[i] == b'0' { b'1' } else { b'0' };
    std::fs::write(&path, &bytes).unwrap();
    let mut fresh = AeroGuard::new("edge-a", &public(&key)).unwrap();
    assert_eq!(
        fresh.load(&path, later).result.unwrap_err(),
        ImportRefusal::BundleSignatureInvalid
    );
    assert!(fresh.held().is_none());
    std::fs::write(&path, seal(&import_key(), &bundle(0)).unwrap()).unwrap();
    assert!(fresh.load(&path, later).result.is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn over_the_security_link() {
    use futures_util::StreamExt;
    use std::process::{Command, Stdio};
    let bin = std::env::var_os("NATS_SERVER").unwrap_or_else(|| "nats-server".into());
    if !Command::new(&bin)
        .arg("--version")
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        if std::env::var_os("CI").is_some() {
            panic!("CI must run the R-3 push test: nats-server not found");
        }
        eprintln!("skipping: nats-server not installed");
        return;
    }
    let key = import_key();
    let wire = import_at_core(&key, 0);

    let dir = std::env::temp_dir().join(format!("nad-r3-bus-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pki = TestPki::generate().unwrap();
    pki.write_to(&dir).unwrap();
    let mut files = vec![];
    for (name, cn) in [
        ("server", "core-hub"),
        ("core", "core-01"),
        ("edge", "edge-a"),
    ] {
        let c = pki.issue_service_cert(name, cn).unwrap();
        std::fs::write(dir.join(format!("{name}.cert.pem")), &c.cert_pem).unwrap();
        std::fs::write(dir.join(format!("{name}.key.pem")), &c.key_pem).unwrap();
        files.push(nexus_bus::TlsFiles {
            ca: dir.join("ca.cert.pem"),
            cert: dir.join(format!("{name}.cert.pem")),
            key: dir.join(format!("{name}.key.pem")),
        });
    }
    let port = nexus_test_net::free_port();
    let name = nexus_test_net::unique_name("nad");
    let d = dir.display();
    std::fs::write(
        dir.join("server.conf"),
        format!(
            "server_name: {name}\nlisten: 127.0.0.1:{port}\ntls {{ cert_file: \"{d}/server.cert.pem\", key_file: \
             \"{d}/server.key.pem\", ca_file: \"{d}/ca.cert.pem\", verify: true, timeout: 2 }}\n"
        ),
    )
    .unwrap();
    let mut server = Command::new(&bin)
        .arg("-c")
        .arg(dir.join("server.conf"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    if let Err(e) = nexus_test_net::wait_nats(&mut server, port, &name, Duration::from_secs(10)) {
        let _ = server.kill();
        panic!("nats-server did not start: {e:?}");
    }
    let url = format!("tls://127.0.0.1:{port}");
    let mut tampered = wire.clone();
    let i = tampered.len() / 3;
    tampered[i] = if tampered[i] == b'0' { b'1' } else { b'0' };

    let received: Vec<Vec<u8>> = tokio::runtime::Runtime::new().unwrap().block_on(async {
        let core = nexus_bus::connect(&url, &files[1]).await.unwrap();
        let edge = nexus_bus::connect(&url, &files[2]).await.unwrap();
        // Bug #408: returns once the server has the subscription (flush alone does not).
        let mut sub = nexus_bus::subscribe_ready(&edge, AERO_SUBJECT)
            .await
            .unwrap();
        wait_for_interest(&core, &mut sub, AERO_SUBJECT).await;
        for m in [&wire, &tampered, &wire] {
            core.publish(AERO_SUBJECT, m.clone().into()).await.unwrap();
        }
        core.flush().await.unwrap();
        let mut out = vec![];
        while out.len() < 3 {
            let m = tokio::time::timeout(Duration::from_secs(5), sub.next())
                .await
                .unwrap()
                .unwrap();
            if m.payload.as_ref() != PROBE {
                out.push(m.payload.to_vec());
            }
        }
        out
    });
    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&dir);

    let mut guard = AeroGuard::new("edge-a", &public(&key)).unwrap();
    let results: Vec<_> = received
        .iter()
        .map(|w| {
            guard
                .apply(w, SystemTime::now())
                .result
                .map_err(|r| r.indicator())
        })
        .collect();
    assert_eq!(
        results,
        vec![
            Ok(day(0)),
            Err("AERO_BUNDLE_SIGNATURE_INVALID"),
            Err("AERO_BUNDLE_ROLLBACK"),
        ]
    );
    assert_eq!(guard.held().unwrap().wire, wire);
}

/// `flush()` only writes the client's buffer; it does not wait for the server to take the
/// subscription. Publish a probe until `to` receives one, so the real messages are not dropped
/// for lack of interest. Probes that arrive later are skipped by the caller.
async fn wait_for_interest(
    from: &nexus_bus::async_nats::Client,
    sub: &mut nexus_bus::async_nats::Subscriber,
    subject: &str,
) {
    use futures_util::StreamExt;
    let t = std::time::Instant::now();
    loop {
        from.publish(subject.to_string(), PROBE.into())
            .await
            .unwrap();
        from.flush().await.unwrap();
        if let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(200), sub.next()).await {
            return;
        }
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "subscription never reached the server"
        );
    }
}

const PROBE: &[u8] = b"interest-probe";

/// WIRE-2 (#307): over the real mTLS bus, the core resends until each edge confirms. Edge A
/// listens from the start, edge B joins late (it "was not listening"), edge C never listens.
#[test]
fn the_core_resends_until_each_edge_confirms_and_names_the_one_that_never_does() {
    use futures_util::StreamExt;
    use nexus_aero_import::resend::{ack_subject, EdgeState, Policy, Resend};
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex};
    let bin = std::env::var_os("NATS_SERVER").unwrap_or_else(|| "nats-server".into());
    if !Command::new(&bin)
        .arg("--version")
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        if std::env::var_os("CI").is_some() {
            panic!("CI must run the WIRE-2 resend test: nats-server not found");
        }
        eprintln!("skipping: nats-server not installed");
        return;
    }
    let key = import_key();
    let wire = import_at_core(&key, 0);
    let port = nexus_test_net::free_port();
    let dir = std::env::temp_dir().join(format!("nad-wire2-{}-{port}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pki = TestPki::generate().unwrap();
    pki.write_to(&dir).unwrap();
    let tls = |name: &'static str, cn: &'static str| {
        let c = pki.issue_service_cert(name, cn).unwrap();
        std::fs::write(dir.join(format!("{name}.cert.pem")), &c.cert_pem).unwrap();
        std::fs::write(dir.join(format!("{name}.key.pem")), &c.key_pem).unwrap();
        nexus_bus::TlsFiles {
            ca: dir.join("ca.cert.pem"),
            cert: dir.join(format!("{name}.cert.pem")),
            key: dir.join(format!("{name}.key.pem")),
        }
    };
    tls("server", "core-hub");
    let core_tls = tls("core", "core-01");
    let edge_tls = tls("edge", "edge-a");
    let name = nexus_test_net::unique_name("nad-wire2");
    let d = dir.display();
    std::fs::write(
        dir.join("server.conf"),
        format!(
            "server_name: {name}\nlisten: 127.0.0.1:{port}\ntls {{ cert_file: \"{d}/server.cert.pem\", key_file: \
             \"{d}/server.key.pem\", ca_file: \"{d}/ca.cert.pem\", verify: true, timeout: 2 }}\n"
        ),
    )
    .unwrap();
    let mut server = Command::new(&bin)
        .arg("-c")
        .arg(dir.join("server.conf"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    if let Err(e) = nexus_test_net::wait_nats(&mut server, port, &name, Duration::from_secs(10)) {
        let _ = server.kill();
        panic!("nats-server did not start: {e:?}");
    }
    let url = format!("tls://127.0.0.1:{port}");
    let edges: Vec<String> = ["EDGE-A", "EDGE-B", "EDGE-C"].map(String::from).to_vec();
    let policy = Policy {
        first_retry_ms: 100,
        max_retry_ms: 400,
        max_sends: 6,
    };

    let (resend, applied) = tokio::runtime::Runtime::new().unwrap().block_on(async {
        // An edge: applies every bundle (same checks as R-3) and confirms what it holds.
        let edge = |id: &'static str| {
            let (url, tls, public) = (url.clone(), edge_tls.clone(), public(&key));
            async move {
                let c = nexus_bus::connect(&url, &tls).await.unwrap();
                // Bug #408: returns once the server has the subscription (flush alone does not).
                let mut sub = nexus_bus::subscribe_ready(&c, AERO_SUBJECT).await.unwrap();
                let guard = Arc::new(Mutex::new(AeroGuard::new(id, &public).unwrap()));
                let applied = Arc::new(Mutex::new(0u32));
                let (g, a) = (guard.clone(), applied.clone());
                tokio::spawn(async move {
                    while let Some(m) = sub.next().await {
                        let ack = {
                            let mut g = g.lock().unwrap();
                            if g.apply(&m.payload, SystemTime::now()).result.is_ok() {
                                *a.lock().unwrap() += 1;
                            }
                            g.confirmation(&m.payload)
                        };
                        if let Some(ack) = ack {
                            c.publish(ack_subject(id), ack.into()).await.unwrap();
                            c.flush().await.unwrap();
                        }
                    }
                });
                applied
            }
        };
        let core = nexus_bus::connect(&url, &core_tls).await.unwrap();
        // Bug #408: returns once the server has the subscription (flush alone does not).
        let mut acks = nexus_bus::subscribe_ready(&core, "security.aero.ack.*")
            .await
            .unwrap();
        let a_applied = edge("EDGE-A").await;
        tokio::time::sleep(Duration::from_millis(100)).await; // A's subscription reaches the server

        let t0 = std::time::Instant::now();
        let ms = || t0.elapsed().as_millis() as u64;
        let mut r = Resend::new(&wire, &day(0), &edges, ms(), policy);
        let mut b_applied = None;
        while !r.settled() {
            if !r.due(ms()).is_empty() {
                core.publish(AERO_SUBJECT, wire.clone().into())
                    .await
                    .unwrap();
                core.flush().await.unwrap();
            }
            // Edge B starts listening only after it has missed the first three sends.
            if b_applied.is_none()
                && matches!(r.state("EDGE-B"), Some(EdgeState::Waiting { sends: 3, .. }))
            {
                b_applied = Some(edge("EDGE-B").await);
            }
            if let Ok(Some(m)) = tokio::time::timeout(Duration::from_millis(20), acks.next()).await
            {
                r.confirm(m.subject.as_str(), &m.payload, ms()).unwrap();
            }
            assert!(
                t0.elapsed() < Duration::from_secs(20),
                "never settled: {}",
                r.status()
            );
        }
        let applied = (
            *a_applied.lock().unwrap(),
            *b_applied.unwrap().lock().unwrap(),
        );
        (r, applied)
    });
    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&dir);

    let mut resend = resend;
    assert!(
        matches!(
            resend.state("EDGE-A"),
            Some(EdgeState::Confirmed { sends: 1, .. })
        ),
        "{}",
        resend.status()
    );
    match resend.state("EDGE-B") {
        Some(EdgeState::Confirmed { sends, .. }) => {
            assert!(*sends >= 4, "B confirmed only once it listened")
        }
        other => panic!("B should be confirmed: {other:?}"),
    }
    assert_eq!(
        resend.state("EDGE-C"),
        Some(&EdgeState::NotConfirmed { sends: 6 })
    );
    // Each listening edge applied the bundle once; the resends were refused as not newer and
    // still confirmed.
    assert_eq!(applied, (1, 1));
    let cautions = resend.cautions();
    assert_eq!(cautions.len(), 1);
    assert_eq!(cautions[0]["edge_node_id"], "EDGE-C");
    assert_eq!(cautions[0]["level"], "CAUTION");
}

/// WIRE-2: an edge confirms the bundle it holds, also when a resend of it is refused as not
/// newer; it never confirms a bundle it does not hold.
#[test]
fn an_edge_confirms_only_the_bundle_it_holds_even_on_a_resend() {
    use nexus_aero_import::resend::confirmation;
    let key = import_key();
    let wire = import_at_core(&key, 0);
    let newer = import_at_core(&key, 1);
    let mut guard = AeroGuard::new("EDGE-A", &public(&key)).unwrap();
    assert_eq!(guard.confirmation(&wire), None, "nothing held yet");
    guard.apply(&wire, SystemTime::now()).result.unwrap();
    assert_eq!(
        guard.confirmation(&wire),
        Some(confirmation("EDGE-A", &wire))
    );
    assert!(
        guard.apply(&wire, SystemTime::now()).result.is_err(),
        "a resend is not newer"
    );
    assert_eq!(
        guard.confirmation(&wire),
        Some(confirmation("EDGE-A", &wire)),
        "and still confirmed"
    );
    assert_eq!(guard.confirmation(&newer), None, "not held");
    let mut tampered = wire.clone();
    let i = tampered.len() / 3;
    tampered[i] = if tampered[i] == b'0' { b'1' } else { b'0' };
    assert_eq!(guard.confirmation(&tampered), None);
}
