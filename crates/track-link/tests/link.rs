//! N-4 (#206) acceptance tests: real SoftHSM2 key store, and a real mTLS NATS server.
//!
//! Needs `NAD_PKCS11_MODULE`, `NAD_TOKEN_LABEL` and `SOFTHSM_USER_PIN` (CI sets all three), and
//! `nats-server` for the bus test. Locally without them the tests print a skip line; **in CI
//! (`CI=true`) anything missing is a failure, never a silent skip.**
//!
//! | Acceptance criterion | Tests |
//! |---|---|
//! | `signature_hmac` from a key in the key store | `a_sealed_track_opens_at_the_core_signed_and_unchanged` |
//! | AES-256-GCM over the mTLS bus | `over_the_mtls_bus_good_tracks_arrive_and_tampered_ones_are_refused` |
//! | core refuses and audits bad signature, bad tag, replay, unknown edge | `every_bad_message_is_refused_and_audited` and the time/replay tests |
//! | no key in a log or a message | `no_key_appears_in_an_envelope_an_audit_or_debug_output` |

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use cryptoki::object::{Attribute, KeyType, ObjectClass};
use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig, SecretKind};
use nexus_track_link::{seal, sign, subject, LinkKeys, Receiver, Refusal, SealError, ENVELOPE};
use serde_json::{json, Value};

/// One test at a time on the token (PKCS#11 login is per process).
static TOKEN_LOCK: Mutex<()> = Mutex::new(());

fn store() -> Option<(std::sync::MutexGuard<'static, ()>, KeyStore)> {
    let guard = TOKEN_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    match (KeyStoreConfig::from_env(), pin_from_env("SOFTHSM_USER_PIN")) {
        (Ok(cfg), Ok(pin)) => {
            let s = KeyStore::open(&cfg, &pin, "n4-test", &mut |e| panic!("audit: {e}")).unwrap();
            Some((guard, s))
        }
        _ if std::env::var_os("CI").is_some() => {
            panic!("CI must run the N-4 key store tests: key store settings missing")
        }
        _ => {
            eprintln!("skipping N-4 test locally: key store not configured");
            None
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// A unique two-digit edge id per test, so keys from different tests never collide.
fn edge(n: u32) -> String {
    format!(
        "EDGE-US-T{}-{:02}",
        (b'A' + (std::process::id() % 26) as u8) as char,
        n % 100
    )
}

fn key_id() -> String {
    format!("t{}", now_ms() % 1_000_000_000)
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

/// A `telemetry.track.v2` message as the edge's tracker makes it, before signing.
fn track(edge: &str, ms: u64, n: u64) -> Value {
    json!({
        "schema_version": "2.0.0",
        "event_id": uuid_v7(ms, n),
        "timestamp_utc": "2026-11-26T12:00:00.000Z",
        "edge_node_id": edge,
        "track_id": format!("{edge}-T{n:05}"),
        "classification": "UNKNOWN",
        "iff_squawk": "1200",
        "kinematics": {
            "latitude_deg": 32.896_828_571_428_57,
            "longitude_deg": -97.037_996_666_666_67,
            "altitude_baro_ft": 3500.0,
            "altitude_geo_ft": null,
            "ground_speed_kts": 0.1 + 0.2,
            "heading_deg": 359.999_999_999_999_94,
            "vertical_rate_fpm": -700.0,
        },
        "sensor_fusion": {
            "source_count": 2,
            "confidence_score": 0.950_000_000_000_000_1,
            "covariance_m2": [2.2250738585072014e-308, 5e-324, 0.0, 1e-7, 1.7976931348623157e308,
                              0.0, 0.0, 0.0, 1e12],
        },
        "signature_hmac": null,
    })
}

struct Audits(Vec<Value>);

impl Audits {
    fn sink(&mut self) -> impl FnMut(Value) + '_ {
        |e| self.0.push(e)
    }
    fn last_indicator(&self) -> &str {
        self.0.last().unwrap()["threat_indicators"][0]
            .as_str()
            .unwrap()
    }
}

/// Encrypts `msg` exactly as the edge would, but lets a test choose what goes in.
fn seal_raw(store: &KeyStore, edge: &str, key_id: &str, msg: &[u8]) -> Vec<u8> {
    let (_, aes) = LinkKeys::labels(edge, key_id);
    let aes = store.secret_key(&aes, SecretKind::Aes).unwrap();
    let aad = format!("{ENVELOPE}|{}:{edge}|{}:{key_id}", edge.len(), key_id.len());
    let sealed = store.aes_gcm_seal(&aes, aad.as_bytes(), msg).unwrap();
    envelope(edge, key_id, &sealed)
}

fn envelope(edge: &str, key_id: &str, sealed: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "envelope": ENVELOPE, "edge_id": edge, "key_id": key_id, "sealed": B64.encode(sealed)
    }))
    .unwrap()
}

fn sealed_bytes(env: &[u8]) -> Vec<u8> {
    let v: Value = serde_json::from_slice(env).unwrap();
    B64.decode(v["sealed"].as_str().unwrap()).unwrap()
}

#[test]
fn a_sealed_track_opens_at_the_core_signed_and_unchanged() {
    let Some((_l, store)) = store() else { return };
    let (e, k) = (edge(1), key_id());
    let keys = LinkKeys::generate(&store, &e, &k).unwrap();
    let mut core = Receiver::default();
    core.trust(LinkKeys::load(&store, &e, &k).unwrap());

    let t = now_ms();
    let msg = track(&e, t, 1);
    let env = seal(&store, &keys, msg.clone()).unwrap();
    assert_eq!(env["envelope"], ENVELOPE);
    assert_eq!(env["edge_id"], e.as_str());
    let text = env.to_string();
    assert!(
        !text.contains("track_id") && !text.contains("latitude"),
        "payload not encrypted"
    );

    let mut audits = Audits(vec![]);
    let got = core
        .open(&store, text.as_bytes(), t, &mut audits.sink())
        .expect("a good track is accepted");
    let sig = got["signature_hmac"].as_str().unwrap();
    assert_eq!(sig.len(), 96);
    assert!(sig
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    // Everything but the signature arrives exactly as sent, floats included to the last bit.
    let mut without = got.clone();
    without["signature_hmac"] = Value::Null;
    assert_eq!(without, msg);
    assert_eq!(
        got["sensor_fusion"]["covariance_m2"][1]
            .as_f64()
            .unwrap()
            .to_bits(),
        5e-324f64.to_bits()
    );
    assert!(audits.0.is_empty());
    assert_eq!(core.accepted(), 1);
    keys.destroy(&store).unwrap();
}

#[test]
fn the_edge_will_not_seal_another_edges_track() {
    let Some((_l, store)) = store() else { return };
    let (e, k) = (edge(2), key_id());
    let keys = LinkKeys::generate(&store, &e, &k).unwrap();
    let other = track(&edge(3), now_ms(), 1);
    assert!(matches!(
        seal(&store, &keys, other),
        Err(SealError::NotOurTrack(_))
    ));
    assert!(matches!(
        seal(&store, &keys, json!([1])),
        Err(SealError::NotOurTrack(_))
    ));
    keys.destroy(&store).unwrap();
}

#[test]
fn every_bad_message_is_refused_and_audited() {
    let Some((_l, store)) = store() else { return };
    let (a, b, k) = (edge(4), edge(5), key_id());
    let ka = LinkKeys::generate(&store, &a, &k).unwrap();
    let kb = LinkKeys::generate(&store, &b, &k).unwrap();
    let stranger = LinkKeys::generate(&store, &edge(6), &k).unwrap();
    let mut core = Receiver::default();
    core.trust(LinkKeys::load(&store, &a, &k).unwrap());
    core.trust(LinkKeys::load(&store, &b, &k).unwrap());
    let t = now_ms();
    let good = seal(&store, &ka, track(&a, t, 1))
        .unwrap()
        .to_string()
        .into_bytes();
    let mut audits = Audits(vec![]);

    let expect = |core: &mut Receiver, bytes: &[u8], why: Refusal, audits: &mut Audits| {
        assert_eq!(core.open(&store, bytes, t, &mut audits.sink()), Err(why));
        assert_eq!(audits.last_indicator(), why.code());
    };

    // Not an envelope at all.
    expect(
        &mut core,
        b"not json",
        Refusal::MalformedEnvelope,
        &mut audits,
    );
    expect(
        &mut core,
        br#"{"envelope":"other.v9"}"#,
        Refusal::MalformedEnvelope,
        &mut audits,
    );
    // An edge the core has no keys for, and a key id it does not hold.
    let from_stranger = seal(&store, &stranger, track(&edge(6), t, 1))
        .unwrap()
        .to_string();
    expect(
        &mut core,
        from_stranger.as_bytes(),
        Refusal::UnknownEdge,
        &mut audits,
    );
    let mut wrong_key: Value = serde_json::from_slice(&good).unwrap();
    wrong_key["key_id"] = json!("v999");
    expect(
        &mut core,
        wrong_key.to_string().as_bytes(),
        Refusal::UnknownKey,
        &mut audits,
    );
    // Tampered in transit: one flipped bit anywhere in nonce, ciphertext or tag.
    let sealed = sealed_bytes(&good);
    for i in [0, 11, 12, sealed.len() / 2, sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[i] ^= 0x80;
        expect(
            &mut core,
            &envelope(&a, &k, &bad),
            Refusal::BadTag,
            &mut audits,
        );
    }
    // Edge A's sealed payload moved into edge B's envelope.
    expect(
        &mut core,
        &envelope(&b, &k, &sealed),
        Refusal::BadTag,
        &mut audits,
    );
    // Decrypts, but is not a track message.
    let junk = seal_raw(&store, &a, &k, br#"{"hello":"core"}"#);
    expect(&mut core, &junk, Refusal::MalformedMessage, &mut audits);
    let mut no_sig = track(&a, t, 2);
    no_sig["signature_hmac"] = json!("abc");
    let no_sig = seal_raw(&store, &a, &k, no_sig.to_string().as_bytes());
    expect(&mut core, &no_sig, Refusal::MalformedMessage, &mut audits);
    // Signed with the wrong key (B's), encrypted with the right one (A's).
    let forged = sign(&store, &kb, track(&b, t, 3)).unwrap();
    let mut forged_a = forged.clone();
    forged_a["edge_node_id"] = json!(a);
    let forged_a = seal_raw(&store, &a, &k, forged_a.to_string().as_bytes());
    expect(&mut core, &forged_a, Refusal::BadSignature, &mut audits);
    // Signed correctly, then one value changed before encryption.
    let mut changed = sign(&store, &ka, track(&a, t, 4)).unwrap();
    changed["classification"] = json!("FRIENDLY");
    let changed = seal_raw(&store, &a, &k, changed.to_string().as_bytes());
    expect(&mut core, &changed, Refusal::BadSignature, &mut audits);
    // Edge A's keys, but the message says it is edge B's track.
    let mut claims_b = track(&b, t, 5);
    claims_b["edge_node_id"] = json!(b);
    let tag_input = {
        let mut v = claims_b.clone();
        v.as_object_mut().unwrap().remove("signature_hmac");
        nexus_worm_log::canonical(&v)
    };
    let (h, _) = LinkKeys::labels(&a, &k);
    let h = store.secret_key(&h, SecretKind::Hmac).unwrap();
    claims_b["signature_hmac"] = json!(nexus_worm_log::hex(
        &store.hmac_sha384(&h, tag_input.as_bytes()).unwrap()
    ));
    let claims_b = seal_raw(&store, &a, &k, claims_b.to_string().as_bytes());
    expect(&mut core, &claims_b, Refusal::EdgeMismatch, &mut audits);

    // The good one still gets in, once.
    assert!(core.open(&store, &good, t, &mut audits.sink()).is_ok());
    expect(&mut core, &good, Refusal::Replayed, &mut audits);
    // The same event re-sealed (fresh nonce, different bytes) is still a replay.
    let resealed = seal(&store, &ka, track(&a, t, 1))
        .unwrap()
        .to_string()
        .into_bytes();
    assert_ne!(resealed, good);
    expect(&mut core, &resealed, Refusal::Replayed, &mut audits);

    assert_eq!(core.accepted(), 1);
    let schema = nexus_schemas::schema("security.audit.v1").unwrap();
    for e in &audits.0 {
        for f in schema["required"].as_array().unwrap() {
            assert!(
                e.get(f.as_str().unwrap()).is_some(),
                "audit missing {f}: {e}"
            );
        }
        assert_eq!(e["decision"], "DENY");
        assert_eq!(e["action"], "TRACK_MESSAGE_RECEIVE");
        assert_eq!(e["automated_response_taken"], "MESSAGE_DROPPED");
    }
    for k in [ka, kb, stranger] {
        k.destroy(&store).unwrap();
    }
}

#[test]
fn messages_too_old_or_from_the_future_are_refused_and_old_ids_are_forgotten() {
    let Some((_l, store)) = store() else { return };
    let (e, k) = (edge(7), key_id());
    let keys = LinkKeys::generate(&store, &e, &k).unwrap();
    let hour = 3_600_000;
    let mut core = Receiver::new(73 * hour, 5_000);
    core.trust(LinkKeys::load(&store, &e, &k).unwrap());
    let t = now_ms();
    let mut audits = Audits(vec![]);
    let mut open = |core: &mut Receiver, event_ms: u64, n: u64, now: u64| {
        let env = seal(&store, &keys, track(&e, event_ms, n))
            .unwrap()
            .to_string();
        core.open(&store, env.as_bytes(), now, &mut audits.sink())
    };

    // A 72-hour-old buffered track (N-5/N-6 replay on rejoin) is still accepted.
    assert!(open(&mut core, t - 72 * hour, 1, t).is_ok());
    assert_eq!(
        open(&mut core, t - 73 * hour - 1, 2, t),
        Err(Refusal::TooOld)
    );
    assert!(open(&mut core, t + 4_000, 3, t).is_ok());
    assert_eq!(open(&mut core, t + 6_000, 4, t), Err(Refusal::FromFuture));
    assert_eq!(core.remembered(), 2);
    // Two hours later the 72-hour-old id is past the limit: forgotten, and refused as too old,
    // so forgetting it lets nothing back in.
    let later = t + 2 * hour;
    assert!(open(&mut core, later, 5, later).is_ok());
    assert_eq!(core.remembered(), 2);
    assert_eq!(
        open(&mut core, t - 72 * hour, 1, later),
        Err(Refusal::TooOld)
    );
    assert_eq!(core.refused(Refusal::TooOld), 2);
    assert_eq!(core.refused(Refusal::FromFuture), 1);
    keys.destroy(&store).unwrap();
}

#[test]
fn no_key_appears_in_an_envelope_an_audit_or_debug_output() {
    let Some((_l, store)) = store() else { return };
    let (e, k) = (edge(8), key_id());
    // Test-only keys with known values, so we can look for them. The real ones are generated
    // in the store and cannot be read at all (keystore tests).
    let hmac_value: Vec<u8> = (0..48).map(|i| 0xA0 ^ i).collect();
    let aes_value: Vec<u8> = (0..32).map(|i| 0x5C ^ i).collect();
    let (hl, al) = LinkKeys::labels(&e, &k);
    let session = store.session_for_tests();
    let made = [
        (hl.as_str(), KeyType::GENERIC_SECRET, &hmac_value, true),
        (al.as_str(), KeyType::AES, &aes_value, false),
    ]
    .map(|(label, kt, value, mac)| {
        session
            .create_object(&[
                Attribute::Class(ObjectClass::SECRET_KEY),
                Attribute::KeyType(kt),
                Attribute::Token(false),
                Attribute::Sensitive(true),
                Attribute::Extractable(false),
                Attribute::Label(label.as_bytes().to_vec()),
                Attribute::Value(value.clone()),
                Attribute::Sign(mac),
                Attribute::Verify(mac),
                Attribute::Encrypt(!mac),
                Attribute::Decrypt(!mac),
            ])
            .unwrap()
    });
    let keys = LinkKeys::load(&store, &e, &k).unwrap();
    let mut core = Receiver::default();
    core.trust(keys.clone());
    let t = now_ms();
    let env = seal(&store, &keys, track(&e, t, 1)).unwrap().to_string();
    let mut audits = Audits(vec![]);
    core.open(&store, env.as_bytes(), t, &mut audits.sink())
        .unwrap();
    core.open(&store, env.as_bytes(), t, &mut audits.sink())
        .unwrap_err();
    let mut bad = sealed_bytes(env.as_bytes());
    bad[20] ^= 1;
    core.open(&store, &envelope(&e, &k, &bad), t, &mut audits.sink())
        .unwrap_err();

    let everything = format!(
        "{env}\n{}\n{keys:?}\n{:?}",
        audits
            .0
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n"),
        LinkKeys::load(&store, &e, &k).unwrap()
    );
    for (name, v) in [("HMAC", &hmac_value), ("AES", &aes_value)] {
        for shown in [
            nexus_worm_log::hex(v),
            B64.encode(v),
            format!("{v:?}"),
            String::from_utf8_lossy(&v[..8]).into_owned(),
        ] {
            assert!(
                !everything.contains(&shown),
                "{name} key visible as {shown}"
            );
        }
    }
    for h in made {
        session.destroy_object(h).unwrap();
    }
}

// ---- over the real bus ------------------------------------------------------------------------

fn nats_server() -> Option<PathBuf> {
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
        Some(bin)
    } else if std::env::var_os("CI").is_some() {
        panic!("CI must run the N-4 bus test: nats-server not found")
    } else {
        eprintln!("skipping N-4 bus test locally: nats-server not installed");
        None
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write(dir: &Path, name: &str, contents: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, contents).unwrap();
    p
}

struct Server(Child, PathBuf);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

#[test]
fn over_the_mtls_bus_good_tracks_arrive_and_tampered_ones_are_refused() {
    let Some(bin) = nats_server() else { return };
    let Some((_l, store)) = store() else { return };
    let (e, k) = (edge(9), key_id());
    let keys = LinkKeys::generate(&store, &e, &k).unwrap();

    // One mTLS-only server (verify: true): the core and the edge each connect with a test
    // service certificate from a fresh test CA.
    let dir = std::env::temp_dir().join(format!("nad-n4-{}-{}", std::process::id(), free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let pki = nexus_test_pki::TestPki::generate().unwrap();
    pki.write_to(&dir).unwrap();
    let ca = dir.join("ca.cert.pem");
    let certs: Vec<_> = [
        ("server", "core-hub"),
        ("core", "core-01"),
        ("edge", "edge-09"),
    ]
    .iter()
    .map(|(name, cn)| {
        let c = pki.issue_service_cert(name, cn).unwrap();
        write(&dir, &format!("{name}.cert.pem"), &c.cert_pem);
        write(&dir, &format!("{name}.key.pem"), &c.key_pem);
        nexus_bus::TlsFiles {
            ca: ca.clone(),
            cert: dir.join(format!("{name}.cert.pem")),
            key: dir.join(format!("{name}.key.pem")),
        }
    })
    .collect();
    let port = free_port();
    let d = dir.display();
    let conf = write(
        &dir,
        "server.conf",
        &format!(
            "listen: 127.0.0.1:{port}\ntls {{ cert_file: \"{d}/server.cert.pem\", key_file: \
             \"{d}/server.key.pem\", ca_file: \"{}\", verify: true, timeout: 2 }}\n",
            ca.display()
        ),
    );
    let child = Command::new(&bin)
        .arg("-c")
        .arg(&conf)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _server = Server(child, dir.clone());
    let started = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "nats-server did not start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let rt = tokio::runtime::Runtime::new().unwrap();
    let url = format!("tls://127.0.0.1:{port}");
    let t = now_ms();
    let good: Vec<Vec<u8>> = (1..=3)
        .map(|n| {
            seal(&store, &keys, track(&e, t, n))
                .unwrap()
                .to_string()
                .into_bytes()
        })
        .collect();
    let mut tampered = sealed_bytes(&good[0]);
    tampered[30] ^= 4;
    let tampered = envelope(&e, &k, &tampered);

    let received: Vec<Vec<u8>> = rt.block_on(async {
        use futures_util::StreamExt;
        let core = nexus_bus::connect(&url, &certs[1])
            .await
            .expect("core connects (mTLS)");
        let edge_client = nexus_bus::connect(&url, &certs[2])
            .await
            .expect("edge connects (mTLS)");
        let mut sub = core.subscribe(subject(&e)).await.unwrap();
        core.flush().await.unwrap();
        wait_for_interest(&edge_client, &mut sub, &subject(&e)).await;
        // Three good tracks, one tampered on the way, and the first one sent again.
        for m in good.iter().chain([&tampered, &good[0]]) {
            edge_client
                .publish(subject(&e), m.clone().into())
                .await
                .unwrap();
        }
        edge_client.flush().await.unwrap();
        let mut out = vec![];
        while out.len() < 5 {
            let m = tokio::time::timeout(Duration::from_secs(5), sub.next())
                .await
                .expect("message on the bus")
                .unwrap();
            if m.payload.as_ref() != PROBE {
                out.push(m.payload.to_vec());
            }
        }
        out
    });

    let mut core = Receiver::default();
    core.trust(LinkKeys::load(&store, &e, &k).unwrap());
    let mut audits = Audits(vec![]);
    let results: Vec<_> = received
        .iter()
        .map(|m| {
            core.open(&store, m, t, &mut audits.sink())
                .map(|v| v["track_id"].clone())
        })
        .collect();
    assert_eq!(
        results,
        vec![
            Ok(json!(format!("{e}-T00001"))),
            Ok(json!(format!("{e}-T00002"))),
            Ok(json!(format!("{e}-T00003"))),
            Err(Refusal::BadTag),
            Err(Refusal::Replayed),
        ]
    );
    assert_eq!(audits.0.len(), 2);
    keys.destroy(&store).unwrap();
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
