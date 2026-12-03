//! HZ-1 (#382, TC-G-03): the edge clock jumps backwards and forwards while the edge is
//! isolated and while it replays. The buffer hands records out by sequence number only, so
//! nothing is reordered, dropped or sent twice, whatever times the records carry.

use std::path::PathBuf;

use nexus_ring_buffer::{Ring, Sealer};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};

struct Aes(LessSafeKey, SystemRandom);
impl Aes {
    fn new() -> Self {
        Aes(
            LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[9; 32]).unwrap()),
            SystemRandom::new(),
        )
    }
}
impl Sealer for Aes {
    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let mut n = [0u8; 12];
        self.1.fill(&mut n).unwrap();
        let mut b = plaintext.to_vec();
        self.0
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(n), Aad::from(aad), &mut b)
            .unwrap();
        let mut out = n.to_vec();
        out.extend(b);
        Ok(out)
    }
    fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Option<Vec<u8>>, String> {
        if sealed.len() < 28 {
            return Ok(None);
        }
        let (n, body) = sealed.split_at(12);
        let mut b = body.to_vec();
        Ok(self
            .0
            .open_in_place(
                Nonce::assume_unique_for_key(n.try_into().unwrap()),
                Aad::from(aad),
                &mut b,
            )
            .ok()
            .map(|p| p.to_vec()))
    }
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nad-hz1-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn payload(k: u64) -> Vec<u8> {
    let mut v = format!("event-{k}:").into_bytes();
    v.resize(600, b'.');
    v
}

const CAP: u64 = 2_000_000;

/// A wall clock that is stepped while records are written: back 2.5 s, forward 7 s, back a
/// whole day, forward 2 s, back 1 ms... (synthetic times).
fn jumping_clock(k: u64) -> u64 {
    let base = 1_796_000_000_000u64 + k * 100;
    match k / 25 % 6 {
        0 => base,
        1 => base - 2_500,
        2 => base + 7_000,
        3 => base - 86_400_000,
        4 => base + 2_000,
        _ => base - 1,
    }
}

#[test]
fn records_written_while_the_clock_jumps_replay_in_sequence_order_all_of_them_once() {
    let d = dir("jumps");
    let n = 300u64;
    {
        let (mut r, _) = Ring::open(&d, CAP, Aes::new()).unwrap();
        for k in 0..n {
            assert!(r.append(jumping_clock(k), &payload(k)).unwrap().is_empty());
        }
        // The times really are out of order: a replay by time would reorder these.
        let (all, _) = r.records().unwrap();
        let times: Vec<u64> = all.iter().map(|x| x.ts_ms).collect();
        assert!(
            times.windows(2).any(|w| w[1] < w[0]),
            "the clock went backwards"
        );
    }
    // Replay in batches; the clock keeps jumping (the records' times are fixed already), and
    // the edge restarts half way through the replay.
    let mut got = Vec::new();
    let mut restarts = 0;
    loop {
        let (mut r, report) = Ring::open(&d, CAP, Aes::new()).unwrap();
        assert_eq!(report.bad_records, 0);
        loop {
            let (batch, bad) = r.pending(37).unwrap();
            assert_eq!(bad, 0);
            let Some(last) = batch.last().map(|x| x.seq) else {
                break;
            };
            got.extend(batch.iter().map(|x| (x.seq, x.payload.clone(), x.ts_ms)));
            r.ack_through(last).unwrap();
            if restarts == 0 && got.len() >= 150 {
                break;
            }
        }
        assert_eq!(r.stats().dropped_records, 0, "nothing dropped");
        if r.stats().pending == 0 {
            break;
        }
        restarts += 1;
        assert!(restarts < 3);
    }
    let seqs: Vec<u64> = got.iter().map(|g| g.0).collect();
    assert_eq!(
        seqs,
        (0..n).collect::<Vec<_>>(),
        "every record once, by sequence number"
    );
    for (k, (_, p, ts)) in got.iter().enumerate() {
        assert_eq!(p, &payload(k as u64), "record {k} is the one written {k}th");
        assert_eq!(
            *ts,
            jumping_clock(k as u64),
            "its time is carried, not used for order"
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_backwards_jump_right_after_a_segment_starts_still_reads_back_in_order() {
    // Segments are named by their first sequence number, never by time.
    let d = dir("segments");
    let (mut r, _) = Ring::open(&d, CAP, Aes::new()).unwrap();
    let mut t = 1_796_000_000_000u64;
    for k in 0..400u64 {
        t = if k % 7 == 0 { t - 3_000 } else { t + 900 };
        r.append(t, &payload(k)).unwrap();
    }
    let starts = r.segment_starts();
    assert!(starts.len() > 2, "{starts:?}");
    assert!(starts.windows(2).all(|w| w[0] < w[1]));
    let (all, _) = r.records().unwrap();
    assert_eq!(
        all.iter().map(|x| x.seq).collect::<Vec<_>>(),
        (0..400).collect::<Vec<_>>()
    );
    let _ = std::fs::remove_dir_all(&d);
}
