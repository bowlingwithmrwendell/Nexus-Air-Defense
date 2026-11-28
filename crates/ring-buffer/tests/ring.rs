//! N-5 (#207): the ring buffer. AES-256-GCM through `ring` here for speed (the key-store sealer
//! is tested against real SoftHSM in `keystore.rs`). Synthetic data only (G-2 R-3).

use std::path::{Path, PathBuf};

use nexus_ring_buffer::{Dropped, Ring, Sealer, Sizing};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};

struct Aes(LessSafeKey, SystemRandom);

impl Aes {
    fn new(key: [u8; 32]) -> Self {
        Aes(
            LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).unwrap()),
            SystemRandom::new(),
        )
    }
}

impl Sealer for Aes {
    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let mut n = [0u8; 12];
        self.1.fill(&mut n).map_err(|_| "rng".to_string())?;
        let mut buf = plaintext.to_vec();
        self.0
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(n), Aad::from(aad), &mut buf)
            .map_err(|_| "seal".to_string())?;
        let mut out = n.to_vec();
        out.extend(buf);
        Ok(out)
    }
    fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Option<Vec<u8>>, String> {
        if sealed.len() < 28 {
            return Ok(None);
        }
        let (n, body) = sealed.split_at(12);
        let mut buf = body.to_vec();
        Ok(self
            .0
            .open_in_place(
                Nonce::assume_unique_for_key(n.try_into().unwrap()),
                Aad::from(aad),
                &mut buf,
            )
            .ok()
            .map(|p| p.to_vec()))
    }
}

const KEY: [u8; 32] = [7; 32];

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nad-n5-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// A track message the size of a sealed N-4 envelope (~1,150 bytes), naming its track.
fn message(track: u32, ts: u64) -> Vec<u8> {
    let head = format!(
        r#"{{"track_id":"EDGE-US-SW-04-T{track:05}","callsign":"TST{track:03}","t":{ts},"pad":""#
    );
    let mut m = head.into_bytes();
    m.resize(1_140, b'x');
    m.extend_from_slice(b"\"}");
    m
}

fn all_bytes(d: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(d).unwrap() {
        out.extend(std::fs::read(e.unwrap().path()).unwrap());
    }
    out
}

fn entropy(bytes: &[u8]) -> f64 {
    let mut n = [0u64; 256];
    for b in bytes {
        n[*b as usize] += 1;
    }
    let len = bytes.len() as f64;
    n.iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

#[test]
fn records_come_back_in_order_after_a_restart() {
    let d = dir("order");
    let (mut r, rep) = Ring::open(&d, 10_000_000, Aes::new(KEY)).unwrap();
    assert_eq!(rep.records, 0);
    for k in 0..500u64 {
        assert!(r
            .append(1_000 + k * 5_000, &message((k % 7) as u32, k))
            .unwrap()
            .is_empty());
    }
    drop(r);
    let (r, rep) = Ring::open(&d, 10_000_000, Aes::new(KEY)).unwrap();
    assert_eq!((rep.records, rep.bad_records), (500, 0));
    let (recs, bad) = r.records().unwrap();
    assert_eq!(bad, 0);
    assert_eq!(recs.len(), 500);
    for (k, rec) in recs.iter().enumerate() {
        assert_eq!(rec.seq, k as u64);
        assert_eq!(rec.ts_ms, 1_000 + k as u64 * 5_000);
        assert_eq!(rec.payload, message((k % 7) as u32, k as u64));
    }
    let s = r.stats();
    assert_eq!(
        (s.oldest_ms, s.newest_ms),
        (Some(1_000), Some(1_000 + 499 * 5_000))
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn nothing_on_disk_is_readable_without_the_key() {
    // TC-4.1-07: copy the buffer files and scan them: no track ID, callsign, edge name or JSON.
    let d = dir("scan");
    let (mut r, _) = Ring::open(&d, 10_000_000, Aes::new(KEY)).unwrap();
    for k in 0..300u64 {
        r.append(k * 5_000, &message((k % 12) as u32, k)).unwrap();
    }
    let bytes = all_bytes(&d);
    for needle in [
        "EDGE-US-SW-04",
        "T00003",
        "TST003",
        "track_id",
        "callsign",
        "{\"track",
        "xxxxxx",
    ] {
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
            "{needle:?} is readable on disk"
        );
    }
    let e = entropy(&bytes);
    assert!(e > 7.9, "entropy {e:.3} bits per byte");
    // With another key nothing comes back, and the files are left as they are.
    let (r2, rep) = Ring::open(&d, 10_000_000, Aes::new([8; 32])).unwrap();
    assert_eq!(rep.records, 0, "nothing readable with the wrong key");
    assert_eq!(r2.records().unwrap().0.len(), 0);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn an_altered_or_moved_record_is_never_returned() {
    let d = dir("tamper");
    let (mut r, _) = Ring::open(&d, 10_000_000, Aes::new(KEY)).unwrap();
    for k in 0..20u64 {
        r.append(k, &message(1, k)).unwrap();
    }
    drop(r);
    let seg = std::fs::read_dir(&d)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut b = std::fs::read(&seg).unwrap();
    // Flip one byte inside the 10th record's ciphertext.
    let rec = 12 + 28 + 8 + 1_142;
    b[8 + 9 * rec + 40] ^= 1;
    std::fs::write(&seg, &b).unwrap();
    let (r, rep) = Ring::open(&d, 10_000_000, Aes::new(KEY)).unwrap();
    assert_eq!(rep.records, 9, "records before the altered one are kept");
    assert_eq!(rep.bad_records, 1);
    let (recs, _) = r.records().unwrap();
    assert!(recs.iter().all(|x| x.payload == message(1, x.ts_ms)));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn records_swapped_whole_are_caught_by_their_order() {
    // Moving complete records (frame and all) keeps each one's check intact; the order cannot.
    let d = dir("swap");
    let (mut r, _) = Ring::open(&d, 10_000_000, Aes::new(KEY)).unwrap();
    for k in 0..10u64 {
        r.append(k, &message(5, k)).unwrap();
    }
    drop(r);
    let seg = std::fs::read_dir(&d)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let b = std::fs::read(&seg).unwrap();
    let rec = 12 + 28 + 8 + 1_142;
    let (r3, r4) = (8 + 3 * rec, 8 + 4 * rec);
    let mut swapped = b.clone();
    swapped[r3..r3 + rec].copy_from_slice(&b[r4..r4 + rec]);
    swapped[r4..r4 + rec].copy_from_slice(&b[r3..r3 + rec]);
    std::fs::write(&seg, &swapped).unwrap();
    let (r, rep) = Ring::open(&d, 10_000_000, Aes::new(KEY)).unwrap();
    assert_eq!(rep.records, 3, "records before the swap are kept");
    assert_eq!(rep.bad_records, 1);
    let (recs, _) = r.records().unwrap();
    assert!(recs.windows(2).all(|w| w[1].seq > w[0].seq));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn an_encrypted_body_moved_under_another_header_is_refused() {
    // Headers stay in order; only the sealed bodies of records 3 and 4 trade places. The
    // sequence number is bound into each seal, so both fail their check.
    let d = dir("bodies");
    let (mut r, _) = Ring::open(&d, 10_000_000, Aes::new(KEY)).unwrap();
    for k in 0..10u64 {
        r.append(k, &message(6, k)).unwrap();
    }
    drop(r);
    let seg = std::fs::read_dir(&d)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let b = std::fs::read(&seg).unwrap();
    let rec = 12 + 28 + 8 + 1_142;
    let (b3, b4) = (8 + 3 * rec + 12, 8 + 4 * rec + 12);
    let body = rec - 12;
    let mut moved = b.clone();
    moved[b3..b3 + body].copy_from_slice(&b[b4..b4 + body]);
    moved[b4..b4 + body].copy_from_slice(&b[b3..b3 + body]);
    std::fs::write(&seg, &moved).unwrap();
    let (_, rep) = Ring::open(&d, 10_000_000, Aes::new(KEY)).unwrap();
    assert_eq!((rep.records, rep.bad_records), (3, 1));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_record_cut_short_by_a_power_loss_is_dropped_and_the_rest_kept() {
    let d = dir("torn");
    let (mut r, _) = Ring::open(&d, 10_000_000, Aes::new(KEY)).unwrap();
    for k in 0..10u64 {
        r.append(k, &message(2, k)).unwrap();
    }
    drop(r);
    let seg = std::fs::read_dir(&d)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let len = std::fs::metadata(&seg).unwrap().len();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&seg)
        .unwrap()
        .set_len(len - 300)
        .unwrap();
    let (mut r, rep) = Ring::open(&d, 10_000_000, Aes::new(KEY)).unwrap();
    assert_eq!((rep.records, rep.bad_records), (9, 1));
    let rec = 12 + 28 + 8 + 1_142;
    assert_eq!(
        std::fs::metadata(&seg).unwrap().len(),
        8 + 9 * rec as u64,
        "the cut-off record is trimmed away"
    );
    // Writing carries on after the last good record, with no gap in numbering; a short record
    // would leave old bytes behind it if the tail had not been trimmed.
    r.append(99, b"short").unwrap();
    let (recs, bad) = r.records().unwrap();
    assert_eq!(bad, 0);
    assert_eq!(recs.len(), 10);
    assert_eq!(recs.last().unwrap().seq, 9);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn when_full_the_oldest_go_first_and_every_drop_is_reported() {
    let d = dir("overflow");
    // Room for 100 records: 100 tracks, one record each per hour, for one hour.
    let size = Sizing {
        tracks: 100,
        interval_s: 3_600,
        hours: 1,
        payload_bytes: 1_142,
    };
    assert_eq!(size.records(), 100);
    let cap = size.bytes();
    let (mut r, _) = Ring::open(&d, cap, Aes::new(KEY)).unwrap();
    let mut dropped: Vec<Dropped> = Vec::new();
    for k in 0..100u64 {
        assert!(
            r.append(k * 1_000, &message(1, k)).unwrap().is_empty(),
            "no drop before full ({k})"
        );
    }
    for k in 100..250u64 {
        dropped.extend(r.append(k * 1_000, &message(1, k)).unwrap());
    }
    let s = r.stats();
    assert!(s.bytes <= cap, "never more than the capacity on disk");
    let (recs, _) = r.records().unwrap();
    let lost: u64 = dropped.iter().map(|x| x.records).sum();
    assert_eq!(
        lost + recs.len() as u64,
        250,
        "every record is kept or reported dropped"
    );
    assert_eq!(s.dropped_records, lost);
    // The newest are kept, contiguous, ending with the last one written.
    assert_eq!(recs.last().unwrap().ts_ms, 249_000);
    assert!(recs.windows(2).all(|w| w[1].seq == w[0].seq + 1));
    // Drops cover the oldest records, in order, with their time ranges.
    let mut next = 0;
    for x in &dropped {
        assert_eq!(x.from_ms, next * 1_000);
        assert_eq!(x.to_ms, (next + x.records - 1) * 1_000);
        next += x.records;
    }
    assert_eq!(recs.first().unwrap().ts_ms, next * 1_000);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn seventy_two_hours_fit_with_no_drop_then_the_newest_are_kept_time_compressed() {
    // TC-4.1-08 / TC-S-08, time-compressed: 3 tracks × one record every 5 s × 72 h (155,520
    // records of real size, about 185 MB), then one more hour.
    let size = Sizing {
        tracks: 3,
        interval_s: 5,
        hours: 72,
        payload_bytes: 1_142,
    };
    let d = dir("72h");
    let (mut r, _) = Ring::open(&d, size.bytes(), Aes::new(KEY)).unwrap();
    let per_step = size.tracks;
    let steps_72h = 72 * 3_600 / size.interval_s;
    let mut first_drop = None;
    for step in 0..steps_72h + 720 {
        let ts = step * size.interval_s * 1_000;
        for track in 0..per_step {
            let got = r.append(ts, &message(track as u32, ts)).unwrap();
            if !got.is_empty() && first_drop.is_none() {
                first_drop = Some(step);
            }
        }
    }
    let first = first_drop.expect("past 72 h the buffer drops");
    assert!(
        first >= steps_72h,
        "no drop before 72 h (first at step {first} of {steps_72h})"
    );
    let s = r.stats();
    assert!(s.bytes <= size.bytes());
    // Keep the newest: the last hour is all there.
    assert_eq!(s.newest_ms, Some((steps_72h + 719) * 5_000));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_write_error_is_returned_not_hidden_and_stored_records_are_kept() {
    let d = dir("ioerr");
    // Small segments so the next append must start a new file.
    let (mut r, _) = Ring::open(&d, 32 * 5_000, Aes::new(KEY)).unwrap();
    for k in 0..4u64 {
        r.append(k, &message(3, k)).unwrap();
    }
    // The disk goes away under the buffer (stands in for a full or failed disk).
    let aside = d.with_extension("moved");
    std::fs::rename(&d, &aside).unwrap();
    let err = (0..10u64).find_map(|k| r.append(10 + k, &message(3, k)).err());
    assert!(
        matches!(err, Some(nexus_ring_buffer::RingError::Io(_))),
        "{err:?}"
    );
    std::fs::rename(&aside, &d).unwrap();
    let (r, rep) = Ring::open(&d, 32 * 5_000, Aes::new(KEY)).unwrap();
    assert!(rep.records >= 4, "what was stored is still there");
    assert_eq!(rep.bad_records, 0);
    drop(r);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_damaged_segment_header_is_set_aside_never_overwritten() {
    let d = dir("header");
    let (mut r, _) = Ring::open(&d, 10_000_000, Aes::new(KEY)).unwrap();
    r.append(1, &message(4, 1)).unwrap();
    drop(r);
    let seg = std::fs::read_dir(&d)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut b = std::fs::read(&seg).unwrap();
    b[0] = b'X';
    std::fs::write(&seg, &b).unwrap();
    let (_, rep) = Ring::open(&d, 10_000_000, Aes::new(KEY)).unwrap();
    assert_eq!(rep.damaged_segments.len(), 1);
    let kept = seg.with_extension("nadbuf.bad");
    assert_eq!(std::fs::read(&kept).unwrap(), b, "kept byte for byte");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn the_default_size_is_750_tracks_per_edge_about_46_gb() {
    // Product Owner, 2026-11-27: 750 tracks per edge.
    let s = Sizing::DEFAULT;
    assert_eq!(s.tracks, 750);
    assert_eq!(s.records(), 750 * 72 * 3_600 / 5);
    let gb = s.bytes() as f64 / 1e9;
    assert!((45.0..48.0).contains(&gb), "{gb:.1} GB");
}

#[test]
fn a_record_bigger_than_the_buffer_is_refused() {
    let d = dir("toobig");
    let (mut r, _) = Ring::open(&d, 2_000, Aes::new(KEY)).unwrap();
    assert!(matches!(
        r.append(0, &[0u8; 5_000]),
        Err(nexus_ring_buffer::RingError::TooBig { .. })
    ));
    std::fs::remove_dir_all(&d).unwrap();
}
