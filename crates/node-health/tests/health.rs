//! N-10 (#212) acceptance tests.
//!
//! | Acceptance criterion | Tests |
//! |---|---|
//! | CPU, memory, thermal and link latency in `system.health.v2` at a fixed interval | `a_message_from_this_machine_is_valid`, `the_sampler_reads_the_kernel_files`, the edge services test (interval) |
//! | Every message schema-valid; an invalid one refused at the core and logged | `the_core_refuses_and_audits_every_bad_message` (+ the harness validates against the JSON Schema file) |
//! | Recorded locally while isolated, sent on rejoin | `isolated_messages_wait_and_go_out_in_order_on_rejoin`, `over_the_bus_after_a_cut` |

use std::time::{Duration, SystemTime};

use nexus_node_health::*;
use serde_json::{json, Value};

fn reading() -> Reading {
    Reading {
        cpu_utilization_pct: 12.5,
        memory_utilization_pct: 40.0,
        thermal_c: Some(48.0),
        packet_loss_pct: 0.0,
        backhaul_latency_ms: Some(18.0),
        hsm_attestation_valid: true,
    }
}

fn msg(ts: &str) -> Value {
    health_v2("EDGE-US-SW-04", "us-southwest", ts, "HEALTHY", &reading())
}

#[test]
fn a_message_from_this_machine_is_valid() {
    let mut s = Sampler::default();
    s.cpu_pct();
    std::thread::sleep(Duration::from_millis(50));
    let r = Reading {
        cpu_utilization_pct: s.cpu_pct().expect("Linux /proc/stat"),
        memory_utilization_pct: s.memory_pct().expect("Linux /proc/meminfo"),
        thermal_c: s.thermal_c(),
        packet_loss_pct: 0.0,
        backhaul_latency_ms: None,
        hsm_attestation_valid: false,
    };
    let m = health_v2(
        "EDGE-US-SW-04",
        "us-southwest",
        "2026-11-26T12:00:00.000Z",
        "ISOLATED",
        &r,
    );
    assert_eq!(validate_v2(&m), Ok(()), "{m}");
    assert_eq!(m["schema_version"], "2.0.0");
    assert!(
        m["predicted_failure_probability_1h"].is_null(),
        "the edge never predicts"
    );
    assert!(
        m["metrics"]["backhaul_latency_ms"].is_null(),
        "nothing to measure while cut"
    );
}

#[test]
fn the_sampler_reads_the_kernel_files() {
    let dir = std::env::temp_dir().join(format!("nad-n10-{}", std::process::id()));
    let (proc_dir, thermal) = (dir.join("proc"), dir.join("thermal"));
    for z in [
        "thermal_zone0",
        "thermal_zone1",
        "thermal_zone2",
        "cooling_device0",
    ] {
        std::fs::create_dir_all(thermal.join(z)).unwrap();
    }
    std::fs::create_dir_all(&proc_dir).unwrap();
    std::fs::write(thermal.join("thermal_zone0/temp"), "41000\n").unwrap();
    std::fs::write(thermal.join("thermal_zone1/temp"), "57500\n").unwrap();
    std::fs::write(thermal.join("thermal_zone2/temp"), "255000\n").unwrap(); // broken sensor
    std::fs::write(thermal.join("cooling_device0/temp"), "99000\n").unwrap(); // not a zone
    std::fs::write(
        proc_dir.join("meminfo"),
        "MemTotal: 8000000 kB\nMemAvailable: 2000000 kB\n",
    )
    .unwrap();
    std::fs::write(proc_dir.join("stat"), "cpu  100 0 100 800 0 0 0 0\n").unwrap();
    let mut s = Sampler::at(&proc_dir, &thermal);
    assert_eq!(s.cpu_pct(), None, "first call has nothing to compare");
    std::fs::write(proc_dir.join("stat"), "cpu  130 0 120 850 0 0 0 0\n").unwrap();
    assert_eq!(s.cpu_pct(), Some(50.0));
    assert_eq!(s.memory_pct(), Some(75.0));
    assert_eq!(
        s.thermal_c(),
        Some(57.5),
        "hottest real zone; broken sensor ignored"
    );
    // No thermal sensors at all: null, never a made-up temperature.
    assert_eq!(Sampler::at(&proc_dir, dir.join("none")).thermal_c(), None);
    // A thermal folder with no readable zone (only a cooling device): still null.
    let empty = dir.join("thermal-empty/cooling_device0");
    std::fs::create_dir_all(&empty).unwrap();
    assert_eq!(
        Sampler::at(&proc_dir, dir.join("thermal-empty")).thermal_c(),
        None
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn isolated_messages_wait_and_go_out_in_order_on_rejoin() {
    let mut out = Outbox::new(HEALTH_INTERVAL, ISOLATION_WINDOW);
    let mut sent = vec![];
    // Connected: each goes out at once.
    out.record(msg("2026-11-26T12:00:00.000Z"));
    assert_eq!(
        out.flush(&mut |m| {
            sent.push(m.clone());
            true
        }),
        1
    );
    // Isolated: sending fails; messages wait, recorded locally.
    for s in 1..=5 {
        out.record(msg(&format!("2026-11-26T12:00:{:02}.000Z", s * 10)));
        assert_eq!(out.flush(&mut |_| false), 0);
    }
    assert_eq!(out.waiting(), 5);
    // Link flaps: two go, then it fails again; nothing lost or sent twice.
    let mut k = 0;
    assert_eq!(
        out.flush(&mut |m| {
            k += 1;
            if k <= 2 {
                sent.push(m.clone());
                true
            } else {
                false
            }
        }),
        2
    );
    assert_eq!(out.waiting(), 3);
    // Rejoin: the rest, oldest first.
    assert_eq!(
        out.flush(&mut |m| {
            sent.push(m.clone());
            true
        }),
        3
    );
    let times: Vec<&str> = sent
        .iter()
        .map(|m| m["timestamp_utc"].as_str().unwrap())
        .collect();
    let mut sorted = times.clone();
    sorted.sort();
    assert_eq!(times, sorted, "oldest first");
    sorted.dedup();
    assert_eq!(sorted.len(), 6, "no duplicates, none lost");
    assert_eq!(out.counts(), (6, 6, 0, 0));
}

#[test]
fn the_outbox_keeps_72_hours_and_says_what_it_dropped() {
    // 72 h at 10 s is 25,920 messages; one more drops the oldest, counted.
    let mut out = Outbox::new(HEALTH_INTERVAL, ISOLATION_WINDOW);
    for i in 0..25_921u32 {
        out.record(json!({"n": i}));
    }
    assert_eq!(out.counts(), (25_921, 0, 25_920, 1));
    let mut first = None;
    out.flush(&mut |m| {
        first.get_or_insert(m["n"].as_u64().unwrap());
        false
    });
    assert_eq!(first, Some(1), "only the oldest gave way");
}

#[test]
fn the_core_refuses_and_audits_every_bad_message() {
    let mut core = HealthReceiver::default();
    core.know("EDGE-US-SW-04");
    let now = SystemTime::now();
    let mut audits = vec![];
    let good = msg("2026-11-26T12:00:00.000Z");
    assert!(core
        .accept(good.to_string().as_bytes(), now, &mut |e| audits.push(e))
        .is_ok());

    let set = |path: &[&str], v: Value| {
        let mut m = msg("2026-11-26T12:00:10.000Z");
        let mut at = &mut m;
        for p in &path[..path.len() - 1] {
            at = &mut at[*p];
        }
        at[path[path.len() - 1]] = v;
        m
    };
    let drop = |path: &[&str]| {
        let mut m = msg("2026-11-26T12:00:10.000Z");
        match path {
            [k] => {
                m.as_object_mut().unwrap().remove(*k);
            }
            [a, k] => {
                m[*a].as_object_mut().unwrap().remove(*k);
            }
            _ => unreachable!(),
        }
        m
    };
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (b"not json".to_vec(), "HEALTH_MESSAGE_INVALID"),
        (
            set(&["schema_version"], json!("1.0.0")).to_string().into(),
            "HEALTH_MESSAGE_INVALID",
        ),
        (
            set(&["status"], json!("FINE")).to_string().into(),
            "HEALTH_MESSAGE_INVALID",
        ),
        (
            set(&["timestamp_utc"], json!("noon")).to_string().into(),
            "HEALTH_MESSAGE_INVALID",
        ),
        (
            set(&["metrics", "cpu_utilization_pct"], json!(101))
                .to_string()
                .into(),
            "HEALTH_MESSAGE_INVALID",
        ),
        (
            set(&["metrics", "memory_utilization_pct"], json!(-1))
                .to_string()
                .into(),
            "HEALTH_MESSAGE_INVALID",
        ),
        (
            set(&["metrics", "thermal_c"], json!("hot"))
                .to_string()
                .into(),
            "HEALTH_MESSAGE_INVALID",
        ),
        (
            set(&["metrics", "thermal_c"], json!(400))
                .to_string()
                .into(),
            "HEALTH_MESSAGE_INVALID",
        ),
        (
            set(&["metrics", "backhaul_latency_ms"], json!(-5))
                .to_string()
                .into(),
            "HEALTH_MESSAGE_INVALID",
        ),
        (
            set(&["metrics", "hsm_attestation_valid"], json!("yes"))
                .to_string()
                .into(),
            "HEALTH_MESSAGE_INVALID",
        ),
        (
            set(&["predicted_failure_probability_1h"], json!(1.5))
                .to_string()
                .into(),
            "HEALTH_MESSAGE_INVALID",
        ),
        (
            set(&["metrics", "extra"], json!(1)).to_string().into(),
            "HEALTH_MESSAGE_INVALID",
        ),
        (
            set(&["extra"], json!(1)).to_string().into(),
            "HEALTH_MESSAGE_INVALID",
        ),
        (
            drop(&["region"]).to_string().into(),
            "HEALTH_MESSAGE_INVALID",
        ),
        (
            drop(&["metrics", "thermal_c"]).to_string().into(),
            "HEALTH_MESSAGE_INVALID",
        ),
        (
            set(&["node_id"], json!("EDGE-XX-ZZ-99")).to_string().into(),
            "HEALTH_UNKNOWN_NODE",
        ),
        (good.to_string().into(), "HEALTH_NOT_NEWER"),
        (
            msg("2026-11-26T11:59:59.000Z").to_string().into(),
            "HEALTH_NOT_NEWER",
        ),
    ];
    let n = cases.len();
    for (bytes, want) in cases {
        let r = core.accept(&bytes, now, &mut |e| audits.push(e));
        assert_eq!(
            r.unwrap_err().indicator(),
            want,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
    }
    assert_eq!(
        audits.len(),
        n,
        "every refusal logged, nothing for the good one"
    );
    let schema = nexus_schemas::schema("security.audit.v1").unwrap();
    for e in &audits {
        for f in schema["required"].as_array().unwrap() {
            assert!(e.get(f.as_str().unwrap()).is_some(), "{e}");
        }
        assert_eq!(e["decision"], "DENY");
        assert_eq!(e["action"], "HEALTH_MESSAGE_RECEIVE");
    }
    assert!(audits[4]["automated_response_taken"]
        .as_str()
        .unwrap()
        .contains("field=cpu_utilization_pct"));
    // Nulls are allowed where the schema allows them.
    let mut ok = msg("2026-11-26T12:01:00.000Z");
    ok["metrics"]["thermal_c"] = Value::Null;
    ok["metrics"]["backhaul_latency_ms"] = Value::Null;
    assert!(core
        .accept(ok.to_string().as_bytes(), now, &mut |_| {})
        .is_ok());
    assert_eq!(core.accepted(), 2);
}

#[test]
fn over_the_bus_after_a_cut() {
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
            panic!("CI must run the N-10 bus test: nats-server not found");
        }
        eprintln!("skipping: nats-server not installed");
        return;
    }
    let dir = std::env::temp_dir().join(format!("nad-n10-bus-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pki = nexus_test_pki::TestPki::generate().unwrap();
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
    let subj = subject("EDGE-US-SW-04");

    let received: Vec<Vec<u8>> = tokio::runtime::Runtime::new().unwrap().block_on(async {
        let core = nexus_bus::connect(&url, &files[1]).await.unwrap();
        let edge = nexus_bus::connect(&url, &files[2]).await.unwrap();
        // Bug #408: returns once the server has the subscription (flush alone does not).
        let mut sub = nexus_bus::subscribe_ready(&core, subj.clone())
            .await
            .unwrap();
        let mut out = Outbox::new(HEALTH_INTERVAL, ISOLATION_WINDOW);
        let mut linked = true;
        for s in 0..6 {
            out.record(msg(&format!("2026-11-26T12:00:{:02}.000Z", s * 10)));
            // Cut for messages 2..=4: the edge records them and sends nothing.
            linked = !(2..=4).contains(&s);
            let mut batch = vec![];
            out.flush(&mut |m| {
                if linked {
                    batch.push(m.to_string());
                }
                linked
            });
            for m in batch {
                edge.publish(subj.clone(), m.into_bytes().into())
                    .await
                    .unwrap();
            }
        }
        assert!(linked && out.waiting() == 0);
        edge.flush().await.unwrap();
        let mut got = vec![];
        while got.len() < 6 {
            let m = tokio::time::timeout(Duration::from_secs(5), sub.next())
                .await
                .unwrap()
                .unwrap();
            got.push(m.payload.to_vec());
        }
        got
    });
    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&dir);

    let mut core = HealthReceiver::default();
    core.know("EDGE-US-SW-04");
    for b in &received {
        core.accept(b, SystemTime::now(), &mut |e| panic!("refused: {e}"))
            .unwrap();
    }
    assert_eq!(core.accepted(), 6, "every message arrived, in order, once");
}
