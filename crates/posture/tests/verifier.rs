//! E-6 (#60) acceptance tests for the core-side check, with a software stand-in for the TPM
//! that signs quotes exactly as a TPM does. Runs anywhere. The same checks against real
//! swtpm quotes are in `swtpm.rs`.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use nexus_posture::attest::{build_quote, pcr_bitmap, ALG_SHA256};
use nexus_posture::{
    check_device, Baseline, Nonce, PostureSource, PostureVerifier, Quote, Refusal,
    SourceUnreachable,
};
use nexus_security::access::Decision;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{EncodePublicKey, LineEnding};
use serde_json::{json, Value};
use std::cell::RefCell;

/// A pretend TPM: a fixed test key (not a secret) and settable PCR values.
struct SoftTpm {
    ak: SigningKey,
    pcrs: RefCell<BTreeMap<u8, [u8; 32]>>,
    last: RefCell<Option<Quote>>,
}

impl SoftTpm {
    fn new(seed: u8) -> Self {
        Self {
            ak: SigningKey::from_bytes(&[seed; 32].into()).unwrap(),
            pcrs: RefCell::new((0..8).map(|i| (i, [0u8; 32])).collect()),
            last: RefCell::new(None),
        }
    }
    fn ak_pem(&self) -> String {
        self.ak
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap()
    }
    fn sign_quote(&self, nonce: &[u8], pcrs: &[u8]) -> Quote {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for p in pcrs {
            h.update(self.pcrs.borrow()[p]);
        }
        let attest = build_quote(
            nonce,
            &[(ALG_SHA256, pcr_bitmap(pcrs.iter().copied()))],
            &h.finalize(),
        );
        let sig: Signature = self.ak.sign(&attest);
        Quote {
            attest,
            signature: sig.to_der().as_bytes().to_vec(),
        }
    }
}

impl PostureSource for SoftTpm {
    fn quote(&self, nonce: &Nonce, pcrs: &[u8]) -> Result<Quote, SourceUnreachable> {
        let q = self.sign_quote(&nonce.0, pcrs);
        *self.last.borrow_mut() = Some(q.clone());
        Ok(q)
    }
}

struct Down;
impl PostureSource for Down {
    fn quote(&self, _: &Nonce, _: &[u8]) -> Result<Quote, SourceUnreachable> {
        Err(SourceUnreachable("connection refused".into()))
    }
}

fn baseline() -> Baseline {
    Baseline {
        pcrs: (0..8).map(|i| (i, [0u8; 32])).collect(),
    }
}

fn verifier(tpm: &SoftTpm) -> PostureVerifier {
    PostureVerifier::new(&tpm.ak_pem(), baseline(), Duration::from_secs(30)).unwrap()
}

fn assert_audit(event: &Value, decision: &str, indicator: Option<&str>) {
    let schema = nexus_schemas::schema("security.audit.v1").unwrap();
    for f in schema["required"].as_array().unwrap() {
        assert!(event.get(f.as_str().unwrap()).is_some(), "missing {f}");
    }
    for k in event.as_object().unwrap().keys() {
        assert!(schema["properties"].get(k).is_some(), "{k} not in schema");
    }
    assert_eq!(event["action"], "DEVICE_POSTURE_CHECK");
    assert_eq!(event["decision"], decision);
    match indicator {
        Some(i) => assert_eq!(event["threat_indicators"], json!([i])),
        None => assert_eq!(event["threat_indicators"], json!([])),
    }
}

// ---- #82: a quote with a fresh nonce the core can check ----

#[test]
fn healthy_device_with_fresh_quote_is_allowed() {
    let tpm = SoftTpm::new(1);
    let mut v = verifier(&tpm);
    let (decision, event) = check_device(&tpm, &mut v, "edge-01");
    assert_eq!(decision, Decision::Allow);
    assert_audit(&event, "ALLOW", None);
}

// ---- #83: known-good baseline; bad posture refused and logged ----

#[test]
fn changed_measurement_is_bad_posture_and_refused() {
    let tpm = SoftTpm::new(1);
    tpm.pcrs.borrow_mut().insert(7, [0xab; 32]); // e.g. Secure Boot policy changed
    let mut v = verifier(&tpm);
    let (decision, event) = check_device(&tpm, &mut v, "edge-01");
    assert_eq!(decision, Decision::Deny);
    assert_audit(&event, "DENY", Some("DEVICE_POSTURE_MISMATCH"));
    assert_eq!(event["automated_response_taken"], "DEVICE_REFUSED");
}

#[test]
fn quote_over_different_pcrs_is_refused() {
    let tpm = SoftTpm::new(1);
    let mut v = verifier(&tpm);
    let n = v.issue_nonce(Instant::now());
    let q = tpm.sign_quote(&n.0, &[0, 1, 2]); // leaves out PCRs the baseline needs
    assert_eq!(
        v.verify(&q, Instant::now()),
        Err(Refusal::WrongPcrSelection)
    );
}

#[test]
fn baseline_json_round_trip_and_bad_input_refused() {
    let zero = "00".repeat(32);
    let good = json!({"algorithm": "sha256", "pcrs": {"0": zero, "7": "ab".repeat(32)}});
    let b = Baseline::from_json(&good).unwrap();
    assert_eq!(b.indexes(), vec![0, 7]);
    for bad in [
        json!({"algorithm": "sha1", "pcrs": {"0": zero}}),
        json!({"algorithm": "sha256", "pcrs": {}}),
        json!({"algorithm": "sha256", "pcrs": {"0": "zz"}}),
        json!({"algorithm": "sha256", "pcrs": {"0": "00"}}),
        json!({"algorithm": "sha256", "pcrs": {"99": zero}}),
    ] {
        assert!(Baseline::from_json(&bad).is_err(), "{bad} accepted");
    }
}

// ---- #84: replayed or stale quotes refused; unreachable source fails closed ----

#[test]
fn replayed_quote_is_refused() {
    let tpm = SoftTpm::new(1);
    let mut v = verifier(&tpm);
    let (first, _) = check_device(&tpm, &mut v, "edge-01");
    assert_eq!(first, Decision::Allow);
    let captured = tpm.last.borrow().clone().unwrap();
    assert_eq!(
        v.verify(&captured, Instant::now()),
        Err(Refusal::ReplayedOrUnknownNonce)
    );
}

#[test]
fn quote_for_a_nonce_the_core_never_issued_is_refused() {
    let tpm = SoftTpm::new(1);
    let mut v = verifier(&tpm);
    let q = tpm.sign_quote(&[0x42; 32], &v.pcrs());
    assert_eq!(
        v.verify(&q, Instant::now()),
        Err(Refusal::ReplayedOrUnknownNonce)
    );
}

#[test]
fn stale_quote_is_refused() {
    let tpm = SoftTpm::new(1);
    let mut v = verifier(&tpm);
    let issued = Instant::now();
    let n = v.issue_nonce(issued);
    let q = tpm.sign_quote(&n.0, &v.pcrs());
    let later = issued + Duration::from_secs(31);
    assert_eq!(v.verify(&q, later), Err(Refusal::StaleQuote));
    // And it cannot be retried afterwards.
    assert_eq!(v.verify(&q, issued), Err(Refusal::ReplayedOrUnknownNonce));
}

#[test]
fn every_refusal_uses_up_the_nonce() {
    let tpm = SoftTpm::new(1);
    tpm.pcrs.borrow_mut().insert(0, [1; 32]);
    let mut v = verifier(&tpm);
    let n = v.issue_nonce(Instant::now());
    let q = tpm.sign_quote(&n.0, &v.pcrs());
    assert_eq!(v.verify(&q, Instant::now()), Err(Refusal::BadPosture));
    assert_eq!(
        v.verify(&q, Instant::now()),
        Err(Refusal::ReplayedOrUnknownNonce)
    );
}

#[test]
fn unreachable_posture_source_is_refused_fail_closed() {
    let tpm = SoftTpm::new(1);
    let mut v = verifier(&tpm);
    let (decision, event) = check_device(&Down, &mut v, "edge-01");
    assert_eq!(decision, Decision::Deny);
    assert_audit(&event, "DENY", Some("POSTURE_SOURCE_UNREACHABLE"));
    assert_eq!(
        event["automated_response_taken"],
        "DEVICE_REFUSED_FAIL_CLOSED"
    );
}

#[test]
fn quote_signed_by_another_key_is_refused() {
    let enrolled = SoftTpm::new(1);
    let impostor = SoftTpm::new(2);
    let mut v = verifier(&enrolled);
    let (decision, event) = check_device(&impostor, &mut v, "edge-01");
    assert_eq!(decision, Decision::Deny);
    assert_audit(&event, "DENY", Some("ATTESTATION_SIGNATURE_INVALID"));
}

#[test]
fn tampered_quote_is_refused() {
    let tpm = SoftTpm::new(1);
    tpm.pcrs.borrow_mut().insert(7, [0xab; 32]);
    let mut v = verifier(&tpm);
    let n = v.issue_nonce(Instant::now());
    let mut q = tpm.sign_quote(&n.0, &v.pcrs());
    // Swap in the "good" digest without re-signing: the signature no longer matches.
    let good = baseline().expected_digest();
    let len = q.attest.len();
    q.attest[len - 32..].copy_from_slice(&good);
    assert_eq!(v.verify(&q, Instant::now()), Err(Refusal::BadSignature));
}

#[test]
fn nonces_are_random_and_single_use() {
    let tpm = SoftTpm::new(1);
    let mut v = verifier(&tpm);
    let now = Instant::now();
    let a = v.issue_nonce(now);
    let b = v.issue_nonce(now);
    assert_ne!(a, b);
}
