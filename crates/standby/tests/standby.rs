//! N-7 (#209): heartbeat detection, signed heartbeats and replication frames.

use nexus_standby::*;

/// Software HMAC-SHA-384 for these tests only; the edge uses the key store.
struct SoftMac(ring::hmac::Key);

impl SoftMac {
    fn new(seed: u8) -> Self {
        SoftMac(ring::hmac::Key::new(ring::hmac::HMAC_SHA384, &[seed; 48]))
    }
}

impl Mac for SoftMac {
    fn tag(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        Ok(ring::hmac::sign(&self.0, m).as_ref().to_vec())
    }
    fn check(&self, m: &[u8], t: &[u8]) -> Result<bool, String> {
        Ok(ring::hmac::verify(&self.0, m, t).is_ok())
    }
}

const CFG: DetectorConfig = DetectorConfig::BLUEPRINT;
const PEER: &str = "edge-us-sw-04a";

fn hb(seq: u64, ok: bool) -> Heartbeat {
    Heartbeat {
        node: PEER.into(),
        seq,
        sent_ms: seq * 50,
        attestation_ok: ok,
        rep_seq: seq * 3,
    }
}

/// Feeds heartbeats every 50 ms up to `last_ms`, polling every millisecond. Returns verdicts.
fn run(d: &mut Detector, beats: &[u64], until: u64) -> Vec<Verdict> {
    let mut out = vec![];
    let mut seq = 0;
    for t in 0..=until {
        if beats.contains(&t) {
            seq += 1;
            d.on_heartbeat(&hb(seq, true), t).unwrap();
        }
        out.extend(d.poll(t));
    }
    out
}

#[test]
fn third_missed_heartbeat_fails_the_primary_at_its_due_time() {
    let mut d = Detector::new(CFG, PEER);
    let v = run(&mut d, &[0, 50, 100, 150], 1000);
    assert_eq!(
        v,
        vec![
            Verdict::Missed {
                misses: 1,
                at_ms: 200
            },
            Verdict::Missed {
                misses: 2,
                at_ms: 250
            },
            Verdict::Failed {
                cause: Cause::MissedHeartbeats,
                at_ms: 300,
                observed_ms: 320,
                last_heartbeat_ms: Some(150),
                rep_seq: 12,
            },
        ]
    );
    // Nothing more once failed.
    assert!(d.poll(10_000).is_empty());
}

#[test]
fn two_missed_heartbeats_only_warn() {
    let mut d = Detector::new(CFG, PEER);
    // 100 and 150 dropped: the next one arrives on time at 200.
    let v = run(&mut d, &[0, 50, 200, 250, 300, 350, 400], 420);
    assert_eq!(
        v,
        vec![
            Verdict::Missed {
                misses: 1,
                at_ms: 100
            },
            Verdict::Missed {
                misses: 2,
                at_ms: 150
            },
        ]
    );
    assert!(!d.failed());
}

#[test]
fn a_heartbeat_within_the_grace_still_counts() {
    let mut d = Detector::new(CFG, PEER);
    // Each one 19 ms late: never missed.
    let v = run(&mut d, &[0, 69, 138, 207, 276], 280);
    assert!(v.is_empty(), "{v:?}");
}

#[test]
fn a_late_heartbeat_resets_the_count() {
    let mut d = Detector::new(CFG, PEER);
    // Two misses, then one arrives: the count starts again from that one.
    let v = run(&mut d, &[0, 125], 400);
    assert!(
        matches!(
            v[..],
            [
                Verdict::Missed {
                    misses: 1,
                    at_ms: 50
                },
                Verdict::Missed {
                    misses: 2,
                    at_ms: 100
                },
                Verdict::Missed {
                    misses: 1,
                    at_ms: 175
                },
                Verdict::Missed {
                    misses: 2,
                    at_ms: 225
                },
                Verdict::Failed {
                    at_ms: 275,
                    last_heartbeat_ms: Some(125),
                    ..
                },
            ]
        ),
        "{v:?}"
    );
}

#[test]
fn not_armed_before_the_first_heartbeat() {
    let mut d = Detector::new(CFG, PEER);
    assert_eq!(d.next_deadline(), None);
    assert!(d.poll(100_000).is_empty());
}

#[test]
fn failed_attestation_fails_at_once() {
    let mut d = Detector::new(CFG, PEER);
    d.on_heartbeat(&hb(1, true), 0).unwrap();
    let v = d.on_heartbeat(&hb(2, false), 37).unwrap();
    assert_eq!(
        v,
        Some(Verdict::Failed {
            cause: Cause::AttestationFailed,
            at_ms: 37,
            observed_ms: 37,
            last_heartbeat_ms: Some(37),
            rep_seq: 6,
        })
    );
    assert!(d.poll(10_000).is_empty());
}

#[test]
fn replayed_or_foreign_heartbeats_do_not_count() {
    let mut d = Detector::new(CFG, PEER);
    d.on_heartbeat(&hb(5, true), 0).unwrap();
    assert_eq!(d.on_heartbeat(&hb(5, true), 40), Err(Refused::Replay));
    assert_eq!(d.on_heartbeat(&hb(4, true), 40), Err(Refused::Replay));
    let mut other = hb(6, true);
    other.node = "edge-us-sw-04c".into();
    assert_eq!(d.on_heartbeat(&other, 40), Err(Refused::WrongNode));
    // None of those kept the primary alive: still failed at 0 + 150.
    let v: Vec<_> = (0..=200).flat_map(|t| d.poll(t)).collect();
    assert!(matches!(v[2], Verdict::Failed { at_ms: 150, .. }), "{v:?}");
}

#[test]
fn heartbeat_round_trip_and_refusals() {
    let mac = SoftMac::new(1);
    let h = hb(42, false);
    let wire = h.encode(&mac).unwrap();
    assert_eq!(Heartbeat::decode(&wire, &mac).unwrap(), Ok(h.clone()));

    // Wrong key: refused.
    assert_eq!(
        Heartbeat::decode(&wire, &SoftMac::new(2)).unwrap(),
        Err(Refused::BadTag)
    );
    // Every single bit flipped, anywhere: refused.
    for i in 0..wire.len() * 8 {
        let mut w = wire.clone();
        w[i / 8] ^= 1 << (i % 8);
        assert!(Heartbeat::decode(&w, &mac).unwrap().is_err(), "bit {i}");
    }
    // Truncated or padded: refused.
    assert_eq!(
        Heartbeat::decode(&wire[..wire.len() - 1], &mac).unwrap(),
        Err(Refused::Malformed)
    );
    let mut long = wire.clone();
    long.push(0);
    assert_eq!(
        Heartbeat::decode(&long, &mac).unwrap(),
        Err(Refused::Malformed)
    );
    // The attestation byte is covered by the tag: flipping "fail" to "ok" is refused.
    let mut w = wire.clone();
    w[28] = 1;
    assert_eq!(Heartbeat::decode(&w, &mac).unwrap(), Err(Refused::BadTag));
}

#[test]
fn frames_round_trip_in_order() {
    let mac = SoftMac::new(3);
    let ops = vec![
        Op::Block {
            now_ms: 10,
            bytes: vec![48, 0, 5, 1, 2],
        },
        Op::Tick { now_ms: 15 },
        Op::Block {
            now_ms: 20,
            bytes: vec![21; 300],
        },
    ];
    let mut wire = vec![];
    for (i, op) in ops.iter().enumerate() {
        wire.extend(frame(i as u64 + 1, op, &mac).unwrap());
    }
    let mut r = FrameReader::new();
    let mut cur = std::io::Cursor::new(wire);
    let mut got = vec![];
    while let Some(op) = r.next(&mut cur, &mac).unwrap() {
        got.push(op);
    }
    assert_eq!(got, ops);
    assert_eq!(r.applied(), 3);
}

#[test]
fn frames_lost_repeated_moved_or_forged_stop_the_stream() {
    let mac = SoftMac::new(3);
    let f = |seq: u64| frame(seq, &Op::Tick { now_ms: seq }, &mac).unwrap();
    let read_all = |wire: Vec<u8>, key: &SoftMac| {
        let mut r = FrameReader::new();
        let mut cur = std::io::Cursor::new(wire);
        let mut n = 0;
        loop {
            match r.next(&mut cur, key) {
                Ok(Some(_)) => n += 1,
                Ok(None) => return (n, None),
                Err(e) => return (n, Some(e)),
            }
        }
    };
    // Lost frame 2.
    let (n, e) = read_all([f(1), f(3)].concat(), &mac);
    assert_eq!(
        (n, e),
        (
            1,
            Some(FrameError::OutOfSequence {
                expected: 2,
                got: 3
            })
        )
    );
    // Repeated frame 1.
    let (n, e) = read_all([f(1), f(1)].concat(), &mac);
    assert_eq!(
        (n, e),
        (
            1,
            Some(FrameError::OutOfSequence {
                expected: 2,
                got: 1
            })
        )
    );
    // Another key.
    let (n, e) = read_all(f(1), &SoftMac::new(9));
    assert_eq!((n, e), (0, Some(FrameError::BadTag)));
    // Any bit of the body flipped.
    let one = f(1);
    for i in 32..(one.len() - TAG_LEN) * 8 {
        let mut w = one.clone();
        w[i / 8] ^= 1 << (i % 8);
        let (n, e) = read_all(w, &mac);
        assert_eq!(n, 0, "bit {i}");
        assert!(e.is_some(), "bit {i}");
    }
    // A cut-off frame is an error, not a clean end.
    let (n, e) = read_all(one[..one.len() - 3].to_vec(), &mac);
    assert_eq!(n, 0);
    assert!(matches!(e, Some(FrameError::Io(_))));
    // An absurd length is refused before anything is read into memory.
    let (_, e) = read_all(vec![0xff, 0xff, 0xff, 0xff], &mac);
    assert_eq!(e, Some(FrameError::Malformed));
}

#[test]
fn virtual_ip_last_claim_wins() {
    let dir = std::env::temp_dir().join(format!("nad-vip-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let vip = Vip::new(dir.join("vip"));
    assert_eq!(vip.owner().unwrap(), None);
    vip.claim("edge-us-sw-04a").unwrap();
    assert_eq!(vip.owner().unwrap().as_deref(), Some("edge-us-sw-04a"));
    Vip::new(dir.join("vip")).claim("edge-us-sw-04b").unwrap();
    assert_eq!(vip.owner().unwrap().as_deref(), Some("edge-us-sw-04b"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_snapshot_opens_the_stream_and_only_opens_it() {
    let mac = SoftMac::new(4);
    let snap = Op::Snapshot {
        now_ms: 5,
        bytes: vec![7; 1 << 20],
    }; // 1 MiB: about 1,500 tracks
    let wire = [
        frame(1, &snap, &mac).unwrap(),
        frame(2, &Op::Tick { now_ms: 6 }, &mac).unwrap(),
    ]
    .concat();
    let mut r = FrameReader::new();
    let mut cur = std::io::Cursor::new(wire);
    assert_eq!(r.next(&mut cur, &mac).unwrap(), Some(snap));
    assert_eq!(
        r.next(&mut cur, &mac).unwrap(),
        Some(Op::Tick { now_ms: 6 })
    );
    // A snapshot later in the stream would replace the standby's state mid-way: refused.
    let late = [
        frame(1, &Op::Tick { now_ms: 1 }, &mac).unwrap(),
        frame(
            2,
            &Op::Snapshot {
                now_ms: 2,
                bytes: vec![1],
            },
            &mac,
        )
        .unwrap(),
    ]
    .concat();
    let mut r = FrameReader::new();
    let mut cur = std::io::Cursor::new(late);
    r.next(&mut cur, &mac).unwrap();
    assert_eq!(r.next(&mut cur, &mac), Err(FrameError::Malformed));
    // Blocks keep their own limit.
    assert!(frame(
        1,
        &Op::Block {
            now_ms: 0,
            bytes: vec![0; MAX_BLOCK + 1]
        },
        &mac
    )
    .is_err());
}

#[test]
fn a_fenced_host_cannot_claim_the_virtual_ip() {
    let dir = std::env::temp_dir().join(format!("nad-fence-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let vip = Vip::new(dir.join("vip"));
    vip.claim("edge-us-sw-04a").unwrap();
    std::fs::create_dir_all(vip.fence_dir()).unwrap();
    std::fs::write(
        vip.fence_dir().join("edge-us-sw-04a"),
        b"fenced by edge-us-sw-04b",
    )
    .unwrap();
    assert!(vip.fenced("edge-us-sw-04a") && !vip.fenced("edge-us-sw-04b"));
    vip.claim("edge-us-sw-04b").unwrap();
    assert!(matches!(
        vip.claim("edge-us-sw-04a"),
        Err(ClaimError::Fenced)
    ));
    assert_eq!(
        vip.owner().unwrap().as_deref(),
        Some("edge-us-sw-04b"),
        "the fenced claim changed nothing"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
