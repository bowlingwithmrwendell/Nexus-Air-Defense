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

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use cryptoki::object::{Attribute, KeyType, ObjectClass};
use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig, SecretKind};
use nexus_track_link::{
    seal, sign, subject, LinkKeys, Receiver, Refusal, SealError, ENVELOPE, MAX_NOTES,
};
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

/// A `telemetry.track.v2` message as an edge not yet on FD-1 makes it, before signing. The core
/// still reads version 2 during the change to version 3.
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
    // Never the same port twice in this test run (see nexus-test-net).
    nexus_test_net::free_port()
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
    let name = nexus_test_net::unique_name("nad-n4");
    let d = dir.display();
    let conf = write(
        &dir,
        "server.conf",
        &format!(
            "server_name: {name}\nlisten: 127.0.0.1:{port}\ntls {{ cert_file: \"{d}/server.cert.pem\", key_file: \
             \"{d}/server.key.pem\", ca_file: \"{}\", verify: true, timeout: 2 }}\n",
            ca.display()
        ),
    );
    let mut child = Command::new(&bin)
        .arg("-c")
        .arg(&conf)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let up = nexus_test_net::wait_nats(&mut child, port, &name, Duration::from_secs(10));
    let _server = Server(child, dir.clone());
    if let Err(e) = up {
        panic!("nats-server did not start: {e:?}");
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
        // Bug #408: returns once the server has the subscription (flush alone does not).
        let mut sub = nexus_bus::subscribe_ready(&core, subject(&e))
            .await
            .unwrap();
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

// ---- SC-2 (#313): one batch envelope per edge update ------------------------------------------

use nexus_track_link::{seal_batch, BATCH_ENVELOPE};

fn batch_of(store: &KeyStore, keys: &LinkKeys, e: &str, t: u64, from: u64, n: u64) -> Vec<u8> {
    let tracks = (from..from + n).map(|i| track(e, t, i)).collect();
    seal_batch(store, keys, &uuid_v7(t, 900_000 + from), tracks)
        .unwrap()
        .to_string()
        .into_bytes()
}

#[test]
fn a_batch_of_750_tracks_opens_with_one_seal_and_every_track_intact() {
    let Some((_l, store)) = store() else { return };
    let (e, k) = (edge(30), key_id());
    let keys = LinkKeys::generate(&store, &e, &k).unwrap();
    let t = now_ms();
    let env = batch_of(&store, &keys, &e, t, 1, 750);
    let mut core = Receiver::default();
    core.trust(LinkKeys::load(&store, &e, &k).unwrap());
    let mut audits = Audits(vec![]);
    let tracks = core
        .open_batch_from(&store, &subject(&e), &env, t, &mut audits.sink())
        .unwrap();
    assert_eq!(tracks.len(), 750);
    for (i, got) in tracks.iter().enumerate() {
        assert_eq!(got, &track(&e, t, i as u64 + 1), "track {i} unchanged");
    }
    assert_eq!((core.accepted(), core.tracks_accepted()), (1, 750));
    assert!(audits.0.is_empty());
    keys.destroy(&store).unwrap();
}

#[test]
fn bad_batches_are_refused_whole_and_audited_once() {
    let Some((_l, store)) = store() else { return };
    let (e, k) = (edge(31), key_id());
    let (other, ok) = (edge(32), key_id());
    let keys = LinkKeys::generate(&store, &e, &k).unwrap();
    let other_keys = LinkKeys::generate(&store, &other, &ok).unwrap();
    let t = now_ms();
    let mut core = Receiver::default();
    core.trust(LinkKeys::load(&store, &e, &k).unwrap());
    core.trust(LinkKeys::load(&store, &other, &ok).unwrap());
    let good = batch_of(&store, &keys, &e, t, 1, 10);
    let mut tampered = sealed_bytes(&good);
    tampered[40] ^= 1;
    let tampered = serde_json::to_vec(&json!({"envelope": BATCH_ENVELOPE, "edge_id": e,
        "key_id": k, "sealed": B64.encode(tampered)}))
    .unwrap();
    // A single-track payload relabelled as a batch: the tag binds the envelope kind.
    let single = seal(&store, &keys, track(&e, t, 50)).unwrap();
    let mut relabelled = single.clone();
    relabelled["envelope"] = json!(BATCH_ENVELOPE);
    // The same tracks again in a new batch (new batch id): their event ids were seen.
    let again = seal_batch(
        &store,
        &keys,
        &uuid_v7(t, 999_999),
        (1..=10).map(|i| track(&e, t, i)).collect(),
    )
    .unwrap()
    .to_string()
    .into_bytes();
    let old = batch_of(&store, &keys, &e, t - 80 * 3_600_000, 100, 3);
    let other_on_mine = batch_of(&store, &other_keys, &other, t, 200, 3);
    let mut audits = Audits(vec![]);
    let mut open = |env: &[u8], subj: &str| {
        core.open_batch_from(&store, subj, env, t, &mut audits.sink())
            .map(|v| v.len())
    };
    assert_eq!(open(&good, &subject(&e)), Ok(10));
    assert_eq!(open(&tampered, &subject(&e)), Err(Refusal::BadTag));
    assert_eq!(
        open(&relabelled.to_string().into_bytes(), &subject(&e)),
        Err(Refusal::BadTag)
    );
    assert_eq!(
        open(&good, &subject(&e)),
        Err(Refusal::Replayed),
        "same batch twice"
    );
    assert_eq!(
        open(&again, &subject(&e)),
        Err(Refusal::Replayed),
        "same tracks, new batch"
    );
    assert_eq!(open(&old, &subject(&e)), Err(Refusal::TooOld));
    assert_eq!(
        open(&other_on_mine, &subject(&e)),
        Err(Refusal::EdgeMismatch)
    );
    assert_eq!(audits.0.len(), 6, "one audit per refused batch");
    assert!(audits.0.iter().all(|a| a["decision"] == "DENY"));
    // A single envelope is not a batch, and a batch is not a single envelope.
    assert_eq!(
        core.open_batch_from(
            &store,
            &subject(&e),
            &single.to_string().into_bytes(),
            t,
            &mut |_| {}
        ),
        Err(Refusal::MalformedEnvelope)
    );
    let fresh = batch_of(&store, &keys, &e, t, 300, 2);
    assert_eq!(
        core.open(&store, &fresh, t, &mut |_| {}),
        Err(Refusal::MalformedEnvelope)
    );
    keys.destroy(&store).unwrap();
    other_keys.destroy(&store).unwrap();
}

#[test]
fn a_batch_can_only_carry_the_sending_edges_tracks() {
    let Some((_l, store)) = store() else { return };
    let (e, k) = (edge(33), key_id());
    let keys = LinkKeys::generate(&store, &e, &k).unwrap();
    let t = now_ms();
    let foreign = track(&edge(34), t, 1);
    assert!(matches!(
        seal_batch(
            &store,
            &keys,
            &uuid_v7(t, 1),
            vec![track(&e, t, 2), foreign]
        ),
        Err(SealError::NotOurTrack(_))
    ));
    keys.destroy(&store).unwrap();
}

/// RH-4 (#420): a neighbour's note rides inside its sealed batch (same HMAC and AES-GCM as the
/// tracks), comes out unchanged with the batch's time, and is never returned from a batch that
/// fails any check. A batch without notes is exactly the batch SC-2 always made.
#[test]
fn notes_ride_inside_the_sealed_batch_and_nowhere_else() {
    let Some((_l, store)) = store() else { return };
    let (e, k) = (edge(40), key_id());
    let (other, ok) = (edge(41), key_id());
    let keys = LinkKeys::generate(&store, &e, &k).unwrap();
    let other_keys = LinkKeys::generate(&store, &other, &ok).unwrap();
    let t = now_ms();
    let note = json!({"note_schema": "nad.rehome-note.v1", "kind": "sensors_rehomed",
                      "site": "SW-04"});
    let mut core = Receiver::default();
    core.trust(LinkKeys::load(&store, &e, &k).unwrap());
    core.trust(LinkKeys::load(&store, &other, &ok).unwrap());
    let mut audits = Audits(vec![]);

    let tracks: Vec<Value> = (1..=2).map(|i| track(&e, t, i)).collect();
    let env = nexus_track_link::seal_batch_with_notes(
        &store,
        &keys,
        &uuid_v7(t, 950_001),
        tracks.clone(),
        vec![note.clone()],
    )
    .unwrap()
    .to_string()
    .into_bytes();
    // The note is sealed: nothing of it shows in the envelope.
    assert!(!String::from_utf8_lossy(&env).contains("sensors_rehomed"));
    let got = core
        .open_batch_with_notes_from(&store, &subject(&e), &env, t, &mut audits.sink())
        .unwrap();
    assert_eq!(got.tracks, tracks);
    assert_eq!(got.notes, vec![note.clone()]);
    assert_eq!(got.batch_ms, t);

    // No notes: the same bytes as seal_batch, and an empty list when opened.
    let plain =
        nexus_track_link::seal_batch(&store, &keys, &uuid_v7(t, 950_002), Vec::new()).unwrap();
    let opened = core
        .open_batch_with_notes_from(
            &store,
            &subject(&e),
            plain.to_string().as_bytes(),
            t,
            &mut audits.sink(),
        )
        .unwrap();
    assert!(opened.notes.is_empty() && opened.tracks.is_empty());
    assert!(audits.0.is_empty());

    // Changed in transit, or posted on another edge's subject: refused whole, no note out.
    let mut sealed = sealed_bytes(&env);
    let last = sealed.len() - 20;
    sealed[last] ^= 1;
    let tampered = serde_json::to_vec(&json!({"envelope": BATCH_ENVELOPE, "edge_id": e,
        "key_id": k, "sealed": B64.encode(sealed)}))
    .unwrap();
    assert_eq!(
        core.open_batch_with_notes_from(&store, &subject(&e), &tampered, t, &mut audits.sink()),
        Err(Refusal::BadTag)
    );
    let fresh = nexus_track_link::seal_batch_with_notes(
        &store,
        &keys,
        &uuid_v7(t, 950_003),
        Vec::new(),
        vec![note.clone()],
    )
    .unwrap()
    .to_string()
    .into_bytes();
    assert_eq!(
        core.open_batch_with_notes_from(&store, &subject(&other), &fresh, t, &mut audits.sink()),
        Err(Refusal::EdgeMismatch)
    );
    // Replayed: refused (a note is never applied twice through the same batch).
    assert_eq!(
        core.open_batch_with_notes_from(&store, &subject(&e), &env, t, &mut audits.sink()),
        Err(Refusal::Replayed)
    );
    assert_eq!(audits.0.len(), 3);
    assert!(audits.0.iter().all(|a| a["decision"] == "DENY"));

    // The edge never seals something that is not a short list of objects.
    for bad in [
        vec![json!("sensors_rehomed")],
        vec![note.clone(); MAX_NOTES + 1],
    ] {
        assert!(nexus_track_link::seal_batch_with_notes(
            &store,
            &keys,
            &uuid_v7(t, 950_004),
            Vec::new(),
            bad
        )
        .is_err());
    }
    keys.destroy(&store).unwrap();
    other_keys.destroy(&store).unwrap();
}

/// RH-5 (#421): the core's witness statement to one neighbour opens only for that neighbour,
/// with its own keys, on its own subject, once, while current. A batch the edge sealed itself
/// is never read as a witness.
#[test]
fn a_witness_opens_only_for_its_neighbour_once_and_while_current() {
    use nexus_track_link::{open_witness, seal_witness, witness_subject, WitnessSeen};
    let Some((_g, st)) = store() else {
        return;
    };
    let (n1, n2) = (edge(71), edge(72));
    let kid = key_id();
    let k1 = LinkKeys::generate(&st, &n1, &kid).unwrap();
    let k2 = LinkKeys::generate(&st, &n2, &kid).unwrap();
    let stmt = json!({"schema": "nad.rehome-witness.v1", "site": "SW-04", "state": "LOST",
                      "silent_ms": 1050});
    let now = now_ms();
    let env = seal_witness(&st, &k1, &uuid_v7(now, 1), stmt.clone()).unwrap();
    let bytes = env.to_string().into_bytes();
    let mut seen = WitnessSeen::default();
    let open = |b: &[u8], keys: &LinkKeys, subj: &str, t: u64, seen: &mut WitnessSeen| {
        open_witness(&st, keys, subj, b, t, seen)
    };
    assert_eq!(
        open(&bytes, &k1, &witness_subject(&n1), now, &mut seen),
        Ok(stmt.clone())
    );
    // Once only.
    assert_eq!(
        open(&bytes, &k1, &witness_subject(&n1), now, &mut seen),
        Err(Refusal::Replayed)
    );
    let mut fresh = WitnessSeen::default();
    // On another subject, or for another neighbour: refused.
    assert_eq!(
        open(&bytes, &k1, &witness_subject(&n2), now, &mut fresh),
        Err(Refusal::EdgeMismatch)
    );
    assert_eq!(
        open(&bytes, &k2, &witness_subject(&n2), now, &mut fresh),
        Err(Refusal::EdgeMismatch)
    );
    // Too old, or from the future.
    assert_eq!(
        open(&bytes, &k1, &witness_subject(&n1), now + 2_001, &mut fresh),
        Err(Refusal::TooOld)
    );
    assert_eq!(
        open(&bytes, &k1, &witness_subject(&n1), now - 1_001, &mut fresh),
        Err(Refusal::FromFuture)
    );
    // Altered in transit.
    let mut bad = env.clone();
    let mut sealed = B64.decode(bad["sealed"].as_str().unwrap()).unwrap();
    let last = sealed.len() - 1;
    sealed[last] ^= 1;
    bad["sealed"] = json!(B64.encode(sealed));
    assert_eq!(
        open(
            bad.to_string().as_bytes(),
            &k1,
            &witness_subject(&n1),
            now,
            &mut fresh
        ),
        Err(Refusal::BadTag)
    );
    // Sealed with someone else's keys under the neighbour's name and key id: refused.
    let forged = {
        let mut f = seal_witness(&st, &k2, &uuid_v7(now, 2), stmt.clone()).unwrap();
        f["edge_id"] = json!(n1);
        f
    };
    assert_eq!(
        open(
            forged.to_string().as_bytes(),
            &k1,
            &witness_subject(&n1),
            now,
            &mut fresh
        ),
        Err(Refusal::BadTag)
    );
    // The neighbour's own batch (same keys) reflected back on its witness subject: refused.
    let own = nexus_track_link::seal_batch_with_notes(
        &st,
        &k1,
        &uuid_v7(now, 3),
        Vec::new(),
        vec![stmt.clone()],
    )
    .unwrap();
    assert_eq!(
        open(
            own.to_string().as_bytes(),
            &k1,
            &witness_subject(&n1),
            now,
            &mut fresh
        ),
        Err(Refusal::MalformedEnvelope)
    );
    let mut relabelled = own.clone();
    relabelled["envelope"] = json!(nexus_track_link::WITNESS_ENVELOPE);
    assert_eq!(
        open(
            relabelled.to_string().as_bytes(),
            &k1,
            &witness_subject(&n1),
            now,
            &mut fresh
        ),
        Err(Refusal::BadTag),
        "the envelope name is bound into the seal"
    );
    k1.destroy(&st).unwrap();
    k2.destroy(&st).unwrap();
}

/// FD-1: the same track as `telemetry.track.v3`: the `iff` block in place of `iff_squawk`.
fn track_v3(edge: &str, ms: u64, n: u64) -> Value {
    let mut v = track(edge, ms, n);
    let o = v.as_object_mut().unwrap();
    o.remove("iff_squawk");
    o.insert("schema_version".into(), json!("3.0.0"));
    o.insert(
        "iff".into(),
        json!({"mode1": null, "mode2": null, "mode3a": "1200", "mode_c_fl": null,
               "mode_s_address": "F0A001", "mode4_result": null, "mode5_summary": null}),
    );
    v
}

#[test]
fn fd1_the_core_reads_version_3_and_version_2_but_nothing_mixed_or_unknown() {
    let Some((_l, store)) = store() else { return };
    let (e, k) = (edge(73), key_id());
    let keys = LinkKeys::generate(&store, &e, &k).unwrap();
    let mut core = Receiver::default();
    core.trust(LinkKeys::load(&store, &e, &k).unwrap());
    let t = now_ms();
    let mut audits = Audits(vec![]);

    // Version 3 opens, its iff block intact.
    let v3 = track_v3(&e, t, 1);
    let env = seal(&store, &keys, v3.clone()).unwrap().to_string();
    let got = core
        .open(&store, env.as_bytes(), t, &mut audits.sink())
        .expect("a v3 track is accepted");
    assert_eq!(got["iff"], v3["iff"]);
    // Version 2 still opens during the change (an edge not yet updated).
    let env = seal(&store, &keys, track(&e, t, 2)).unwrap().to_string();
    assert!(core
        .open(&store, env.as_bytes(), t, &mut audits.sink())
        .is_ok());
    assert!(audits.0.is_empty());

    // Signed correctly, but not one version or the other: refused and audited.
    let refuse = |core: &mut Receiver, msg: Value, audits: &mut Audits| {
        let signed = sign(&store, &keys, msg).unwrap();
        let bytes = seal_raw(&store, &e, &k, signed.to_string().as_bytes());
        assert_eq!(
            core.open(&store, &bytes, t, &mut audits.sink()),
            Err(Refusal::MalformedMessage)
        );
        assert_eq!(audits.last_indicator(), Refusal::MalformedMessage.code());
    };
    let mut no_iff = track_v3(&e, t, 3);
    no_iff.as_object_mut().unwrap().remove("iff");
    refuse(&mut core, no_iff, &mut audits);
    // Says version 2 but carries version 3's fields (no iff_squawk).
    let mut mixed = track_v3(&e, t, 4);
    mixed["schema_version"] = json!("2.0.0");
    refuse(&mut core, mixed, &mut audits);
    // Says version 3 but carries version 2's fields (no iff).
    let mut mixed = track(&e, t, 5);
    mixed["schema_version"] = json!("3.0.0");
    refuse(&mut core, mixed, &mut audits);
    // A version the core does not know.
    let mut v4 = track_v3(&e, t, 6);
    v4["schema_version"] = json!("4.0.0");
    refuse(&mut core, v4, &mut audits);
    assert_eq!(core.accepted(), 2);
    keys.destroy(&store).unwrap();
}
