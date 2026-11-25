//! A-9 (#30), task #156: the chain makes every change below the storage layer visible.
//!
//! | Attack on the stored log | Caught as |
//! |---|---|
//! | change one record's content | `WORM_RECORD_ALTERED` |
//! | remove, insert, duplicate or reorder records | `WORM_SEQUENCE_BREAK` |
//! | change a record and recompute every hash after it (root on the box) | `WORM_CHECKPOINT_INVALID` |
//! | forge a checkpoint with another key, or copy one from another node | `WORM_CHECKPOINT_INVALID` |
//!
//! One test signs checkpoints in the real SoftHSM2 key store and must run in CI.

use nexus_worm_log::*;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde_json::{json, Value};

struct Soft(SigningKey);

impl Soft {
    fn new() -> Self {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).unwrap();
        Soft(SigningKey::from_slice(&b).unwrap())
    }
    fn key(&self) -> VerifyingKey {
        *self.0.verifying_key()
    }
}

impl CheckpointSigner for &Soft {
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let s: Signature = self.0.sign(m);
        Ok(s.to_bytes().to_vec())
    }
}

struct Down;
impl CheckpointSigner for Down {
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, String> {
        Err("key store unavailable".into())
    }
}

fn event(i: u64) -> Value {
    json!({
        "schema_version": "1.0.0",
        "audit_id": format!("0190c3a1-0000-7000-8000-{i:012x}"),
        "timestamp_utc": "2026-11-24T12:00:00.000Z",
        "actor": {"principal_id": format!("op.{i}"), "role": "operator",
                  "device_fingerprint": "edge-a-console", "source_ip": "10.20.4.17"},
        "action": "TRACK_OVERRIDE",
        "resource": "edge/edge-a/control",
        "decision": if i.is_multiple_of(2) { "ALLOW" } else { "DENY" },
        "threat_indicators": [],
        "automated_response_taken": "NONE"
    })
}

/// 250 records: checkpoints after 100 and 200, 50 unsigned at the end.
fn log(signer: &Soft) -> Vec<Value> {
    let mut chain = Chain::new("edge-a", signer);
    let mut out = vec![];
    for i in 0..250 {
        for e in chain.append(event(i)).unwrap() {
            out.push(e.to_json());
        }
    }
    out
}

fn index_of_record(entries: &[Value], seq: u64) -> usize {
    entries
        .iter()
        .position(|e| e["kind"] == "record" && e["seq"] == seq)
        .unwrap()
}

fn reason(entries: &[Value], key: &VerifyingKey) -> BreakReason {
    verify(entries, "edge-a", key)
        .expect_err("tampering went unnoticed")
        .reason
}

#[test]
fn clean_log_verifies_with_its_checkpoints() {
    let s = Soft::new();
    let entries = log(&s);
    let r = verify(&entries, "edge-a", &s.key()).unwrap();
    assert_eq!((r.records, r.checkpoints, r.unsigned_tail), (250, 2, 50));
    // Every wrapped event is still exactly a security.audit.v1 event.
    let schema = nexus_schemas::schema("security.audit.v1").unwrap();
    for e in entries.iter().filter(|e| e["kind"] == "record") {
        for k in e["event"].as_object().unwrap().keys() {
            assert!(schema["properties"].get(k).is_some(), "{k}");
        }
    }
}

#[test]
fn changed_record_is_reported() {
    let s = Soft::new();
    let mut e = log(&s);
    let i = index_of_record(&e, 42);
    e[i]["event"]["decision"] = json!("ALLOW");
    e[i]["event"]["actor"]["principal_id"] = json!("op.someone-else");
    let b = verify(&e, "edge-a", &s.key()).unwrap_err();
    assert_eq!((b.at, b.reason.indicator()), (i, "WORM_RECORD_ALTERED"));
}

#[test]
fn removed_inserted_duplicated_or_reordered_records_are_reported() {
    let s = Soft::new();
    let base = log(&s);
    let i = index_of_record(&base, 10);

    let mut removed = base.clone();
    removed.remove(i);
    let mut duplicated = base.clone();
    duplicated.insert(i, base[i].clone());
    let mut reordered = base.clone();
    reordered.swap(i, i + 1);
    let mut inserted = base.clone();
    let mut fake = base[i].clone();
    fake["seq"] = json!(11);
    inserted.insert(i + 1, fake);
    let mut cut_end = base.clone();
    cut_end.truncate(index_of_record(&base, 150)); // a cut tail is checked against the mirror
    for (name, e) in [
        ("removed", removed),
        ("duplicated", duplicated),
        ("reordered", reordered),
        ("inserted", inserted),
    ] {
        assert!(
            matches!(
                reason(&e, &s.key()),
                BreakReason::Sequence { .. } | BreakReason::Link
            ),
            "{name}"
        );
    }
    // A shortened log still verifies on its own: the core mirror's count is what shows it.
    assert_eq!(verify(&cut_end, "edge-a", &s.key()).unwrap().records, 149);
}

#[test]
fn rebuilding_the_chain_after_an_edit_is_caught_by_the_signed_checkpoint() {
    // Someone with root edits record 42 and recomputes every hash after it. Every link and
    // hash is now consistent; only the key store could sign a matching checkpoint.
    let s = Soft::new();
    let mut e = log(&s);
    let mut prev = GENESIS.to_string();
    for entry in e.iter_mut() {
        if entry["kind"] != "record" {
            continue;
        }
        if entry["seq"] == 42 {
            entry["event"]["decision"] = json!("ALLOW");
        }
        entry["prev_hash"] = json!(prev);
        let h = record_hash(&prev, &entry["event"]);
        entry["hash"] = json!(h);
        prev = h;
    }
    let b = verify(&e, "edge-a", &s.key()).unwrap_err();
    assert_eq!(b.reason, BreakReason::Checkpoint);
    assert_eq!(e[b.at]["kind"], "checkpoint");
}

#[test]
fn forged_or_borrowed_checkpoints_are_reported() {
    let s = Soft::new();
    let other = Soft::new();
    // Signed with another key.
    assert_eq!(reason(&log(&s), &other.key()), BreakReason::Checkpoint);
    // A real checkpoint from another node's log.
    let mut chain_b = Chain::new("edge-b", &s);
    let mut e = vec![];
    for i in 0..100 {
        e.extend(chain_b.append(event(i)).unwrap().iter().map(Entry::to_json));
    }
    assert_eq!(reason(&e, &s.key()), BreakReason::Checkpoint);
    // Garbage in the log.
    let mut g = log(&s);
    g.insert(3, json!("not an entry"));
    assert_eq!(reason(&g, &s.key()), BreakReason::Unreadable);
}

#[test]
fn key_order_inside_an_event_does_not_change_its_hash() {
    let a = json!({"b": 1, "a": {"y": 2, "x": [ {"q": 1, "p": 2} ]}});
    let b = json!({"a": {"x": [ {"p": 2, "q": 1} ], "y": 2}, "b": 1});
    assert_eq!(record_hash(GENESIS, &a), record_hash(GENESIS, &b));
    assert_ne!(
        record_hash(GENESIS, &a),
        record_hash(GENESIS, &json!({"b": 2}))
    );
}

#[test]
fn key_store_down_means_no_checkpoint_fail_closed() {
    let mut c = Chain::new("edge-a", Down);
    for i in 0..99 {
        c.append(event(i)).unwrap();
    }
    assert!(
        c.append(event(99)).is_err(),
        "100th record needs a checkpoint"
    );
    assert!(c.checkpoint().is_err());
}

#[test]
fn checkpoints_signed_in_the_real_key_store_verify() {
    use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
    struct Hsm<'a>(&'a KeyStore, nexus_keystore::SigningKey);
    impl CheckpointSigner for Hsm<'_> {
        fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
            self.0.sign(&self.1, m).map_err(|e| e.to_string())
        }
    }
    let cfg = KeyStoreConfig::from_env().expect("NAD_PKCS11_MODULE etc. must be set (CI)");
    let pin = pin_from_env("SOFTHSM_USER_PIN").expect("SOFTHSM_USER_PIN must be set (CI)");
    let store = KeyStore::open(&cfg, &pin, "edge-a", &mut |_| {}).unwrap();
    let key = store
        .generate_signing_key("a9-worm-checkpoint-test")
        .unwrap();
    let public = store.public_key(&key).unwrap();
    let mut chain = Chain::new("edge-a", Hsm(&store, key));
    let mut e = vec![];
    for i in 0..120 {
        e.extend(chain.append(event(i)).unwrap().iter().map(Entry::to_json));
    }
    e.push(chain.checkpoint().unwrap().to_json());
    let r = verify(&e, "edge-a", &node_key(&public).unwrap()).unwrap();
    assert_eq!((r.records, r.checkpoints, r.unsigned_tail), (120, 2, 0));
}

#[test]
fn renumbered_record_is_reported() {
    // Links and hashes intact; only the sequence number was edited.
    let s = Soft::new();
    let mut e = log(&s);
    let i = index_of_record(&e, 7);
    e[i]["seq"] = json!(70);
    assert_eq!(
        reason(&e, &s.key()),
        BreakReason::Sequence {
            expected: 7,
            got: 70
        }
    );
}

// ---- A-9b (#169): continuing a stored chain after a restart --------------------------

#[test]
fn a_restarted_writer_continues_the_stored_chain_and_the_whole_log_verifies() {
    let s = Soft::new();
    let mut before = log(&s); // 250 records, 2 checkpoints
    let (seq, hash) = resume_point(&before, "edge-a", &s.key()).unwrap();
    assert_eq!(seq, 250);
    let mut chain = Chain::resume("edge-a", &s, seq, &hash);
    for i in 250..260 {
        for e in chain.append(event(i)).unwrap() {
            before.push(e.to_json());
        }
    }
    before.push(chain.checkpoint().unwrap().to_json());
    let r = verify(&before, "edge-a", &s.key()).unwrap();
    assert_eq!((r.records, r.checkpoints, r.unsigned_tail), (260, 3, 0));
}

#[test]
fn an_empty_store_resumes_from_the_start() {
    let s = Soft::new();
    assert_eq!(
        resume_point(&[], "edge-a", &s.key()).unwrap(),
        (0, GENESIS.to_string())
    );
}

#[test]
fn a_stored_log_that_does_not_check_out_is_never_continued() {
    let s = Soft::new();
    let mut entries = log(&s);
    let i = index_of_record(&entries, 120);
    entries[i]["event"]["decision"] = json!("ALLOW_TAMPERED");
    assert!(resume_point(&entries, "edge-a", &s.key()).is_err());
    // Signed by another node's key: refused too.
    let other = Soft::new();
    assert!(resume_point(&log(&s), "edge-a", &other.key()).is_err());
}

#[test]
fn a_writer_resumed_at_the_wrong_point_breaks_the_chain() {
    // Planted-bug guard: resuming from a stale position must not verify.
    let s = Soft::new();
    let mut entries = log(&s);
    let mut chain = Chain::resume("edge-a", &s, 249, GENESIS);
    for e in chain.append(event(999)).unwrap() {
        entries.push(e.to_json());
    }
    assert!(verify(&entries, "edge-a", &s.key()).is_err());
}
