//! N-6 (#208): what the core has confirmed is remembered; the rest is handed out oldest first.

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
    let d = std::env::temp_dir().join(format!("nad-n6-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn payload(k: u64) -> Vec<u8> {
    let mut v = format!("event-{k}:").into_bytes();
    v.resize(600, b'.');
    v
}

/// Small capacity so the 300 records below span many segments.
const CAP: u64 = 2_000_000;

#[test]
fn replay_hands_out_everything_oldest_first_and_resumes_after_what_was_confirmed() {
    let d = dir("resume");
    let (mut r, _) = Ring::open(&d, CAP, Aes::new()).unwrap();
    for k in 0..300u64 {
        r.append(10_000 + k, &payload(k)).unwrap();
    }
    let (all, bad) = r.pending(1_000).unwrap();
    assert_eq!((all.len(), bad), (300, 0));
    assert!(all
        .windows(2)
        .all(|w| w[1].seq == w[0].seq + 1 && w[1].ts_ms > w[0].ts_ms));

    // The core confirms the first 120 in batches of 50 (the last batch only partly).
    let mut sent = Vec::new();
    for _ in 0..3 {
        let (batch, _) = r.pending(50).unwrap();
        sent.extend(batch.iter().map(|x| x.seq));
        let upto = batch.last().unwrap().seq.min(119);
        r.ack_through(upto).unwrap();
        if upto == 119 {
            break;
        }
    }
    assert_eq!(r.acked(), Some(119));
    assert_eq!(r.stats().pending, 180);

    // Restart: replay resumes at 120, with nothing skipped and nothing repeated.
    drop(r);
    let (r, rep) = Ring::open(&d, CAP, Aes::new()).unwrap();
    assert_eq!(rep.acked, Some(119));
    let (rest, _) = r.pending(1_000).unwrap();
    assert_eq!(rest.first().unwrap().seq, 120);
    assert_eq!(rest.len(), 180);
    assert_eq!(rest.last().unwrap().payload, payload(299));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn confirmed_segments_are_deleted_and_new_records_come_after_them() {
    let d = dir("delete");
    let (mut r, _) = Ring::open(&d, CAP, Aes::new()).unwrap();
    for k in 0..300u64 {
        r.append(k, &payload(k)).unwrap();
    }
    let files_before = std::fs::read_dir(&d).unwrap().count();
    let released = r.ack_through(299).unwrap();
    assert_eq!(released, 300);
    let files_after = std::fs::read_dir(&d).unwrap().count();
    assert!(
        files_after < files_before,
        "confirmed segments removed ({files_before} -> {files_after})"
    );
    assert_eq!(r.stats().pending, 0);
    assert!(r.pending(10).unwrap().0.is_empty());
    drop(r);
    // After a restart with everything confirmed, new records are numbered after the old ones
    // and are handed out (never mistaken for confirmed).
    let (mut r, _) = Ring::open(&d, CAP, Aes::new()).unwrap();
    r.append(999, &payload(999)).unwrap();
    let (p, _) = r.pending(10).unwrap();
    assert_eq!(p.len(), 1);
    assert!(
        p[0].seq >= 300,
        "seq {} reused a confirmed number",
        p[0].seq
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_stale_or_impossible_confirmation_changes_nothing_wrongly() {
    let d = dir("stale");
    let (mut r, _) = Ring::open(&d, CAP, Aes::new()).unwrap();
    for k in 0..10u64 {
        r.append(k, &payload(k)).unwrap();
    }
    r.ack_through(5).unwrap();
    assert_eq!(
        r.ack_through(3).unwrap(),
        0,
        "going backwards releases nothing"
    );
    assert_eq!(r.acked(), Some(5));
    r.ack_through(1_000).unwrap();
    assert_eq!(r.acked(), Some(9), "capped at the last record that exists");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_damaged_confirmation_file_means_replay_everything_not_skip_anything() {
    // Safe direction: sending again is refused at the core as REPLAYED; skipping would lose data.
    let d = dir("badack");
    let (mut r, _) = Ring::open(&d, CAP, Aes::new()).unwrap();
    for k in 0..10u64 {
        r.append(k, &payload(k)).unwrap();
    }
    r.ack_through(6).unwrap();
    drop(r);
    std::fs::write(d.join("acked"), b"\x01\x02").unwrap();
    let (r, rep) = Ring::open(&d, CAP, Aes::new()).unwrap();
    assert_eq!(rep.acked, None);
    assert_eq!(r.pending(100).unwrap().0.len(), 10);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn with_every_segment_gone_new_records_still_come_after_the_confirmed_position() {
    // The segment files can disappear (set aside as damaged, removed by hand); the confirmed
    // position stays. New records must never reuse a number at or below it, or replay would
    // skip them as already confirmed.
    let d = dir("gone");
    let (mut r, _) = Ring::open(&d, CAP, Aes::new()).unwrap();
    for k in 0..50u64 {
        r.append(k, &payload(k)).unwrap();
    }
    r.ack_through(49).unwrap();
    drop(r);
    for e in std::fs::read_dir(&d).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "nadbuf") {
            std::fs::remove_file(p).unwrap();
        }
    }
    let (mut r, rep) = Ring::open(&d, CAP, Aes::new()).unwrap();
    assert_eq!((rep.segments, rep.acked), (0, Some(49)));
    r.append(500, &payload(500)).unwrap();
    let (p, _) = r.pending(10).unwrap();
    assert_eq!(p.len(), 1, "the new record is handed out");
    assert_eq!(p[0].seq, 50);
    std::fs::remove_dir_all(&d).unwrap();
}
