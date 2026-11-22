//! Shared test helpers: software stand-ins for the key store and the TPM, plus card signing.
#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use nexus_posture::attest::{build_quote, pcr_bitmap, ALG_SHA256};
use nexus_posture::{Baseline, Nonce, PostureSource, PostureVerifier, Quote, SourceUnreachable};
use nexus_signin::{Challenge, SignInRequest, SignInService, TokenSigner, TrustStore};
use nexus_test_pki::{TestCert, TestPki};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePublicKey, LineEnding};
use serde_json::Value;

pub const TTL: Duration = Duration::from_secs(15 * 60);

/// Software token signer (stand-in for the key store). Fixed test key, not a secret.
pub struct SoftSigner(pub SigningKey);

impl SoftSigner {
    pub fn new() -> Self {
        Self(SigningKey::from_bytes(&[3u8; 32].into()).unwrap())
    }
}

impl TokenSigner for SoftSigner {
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let s: Signature = self.0.sign(m);
        Ok(s.to_bytes().to_vec())
    }
    fn verify(&self, m: &[u8], sig: &[u8]) -> Result<bool, String> {
        let Ok(s) = Signature::from_slice(sig) else {
            return Ok(false);
        };
        Ok(self.0.verifying_key().verify(m, &s).is_ok())
    }
}

/// A key store that has gone away: every call fails.
pub struct DownSigner;
impl TokenSigner for DownSigner {
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, String> {
        Err("key store unavailable: PKCS#11 library not found".into())
    }
    fn verify(&self, _: &[u8], _: &[u8]) -> Result<bool, String> {
        Err("key store unavailable: PKCS#11 library not found".into())
    }
}

/// Software TPM: fixed attestation key and settable PCRs. Counts quotes.
pub struct SoftTpm {
    ak: SigningKey,
    pub pcrs: RefCell<BTreeMap<u8, [u8; 32]>>,
    pub quotes: RefCell<u32>,
}

impl SoftTpm {
    pub fn new() -> Self {
        Self {
            ak: SigningKey::from_bytes(&[7u8; 32].into()).unwrap(),
            pcrs: RefCell::new((0..8).map(|i| (i, [0u8; 32])).collect()),
            quotes: RefCell::new(0),
        }
    }
    pub fn verifier(&self) -> PostureVerifier {
        let pem = self
            .ak
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let baseline = Baseline {
            pcrs: (0..8).map(|i| (i, [0u8; 32])).collect(),
        };
        PostureVerifier::new(&pem, baseline, Duration::from_secs(30)).unwrap()
    }
}

impl PostureSource for SoftTpm {
    fn quote(&self, nonce: &Nonce, pcrs: &[u8]) -> Result<Quote, SourceUnreachable> {
        use sha2::{Digest, Sha256};
        *self.quotes.borrow_mut() += 1;
        let mut h = Sha256::new();
        for p in pcrs {
            h.update(self.pcrs.borrow()[p]);
        }
        let attest = build_quote(
            &nonce.0,
            &[(ALG_SHA256, pcr_bitmap(pcrs.iter().copied()))],
            &h.finalize(),
        );
        let sig: Signature = self.ak.sign(&attest);
        Ok(Quote {
            attest,
            signature: sig.to_der().as_bytes().to_vec(),
        })
    }
}

pub struct DownTpm;
impl PostureSource for DownTpm {
    fn quote(&self, _: &Nonce, _: &[u8]) -> Result<Quote, SourceUnreachable> {
        Err(SourceUnreachable("swtpm: connection refused".into()))
    }
}

/// The card answers the challenge with its own private key (what a PIV card does on-chip).
pub fn card_sign(card: &TestCert, challenge: &Challenge) -> Vec<u8> {
    let key = SigningKey::from_pkcs8_pem(&card.key_pem).unwrap();
    let sig: Signature = key.sign(&challenge.0);
    sig.to_der().as_bytes().to_vec()
}

pub fn trust(pki: &TestPki) -> TrustStore {
    TrustStore::new(&pki.ca.cert_der, &pki.crl_der).unwrap()
}

/// A service with SoftSigner and one enrolled device "edge-01" backed by `tpm`.
pub fn service(pki: &TestPki, tpm: &SoftTpm) -> SignInService<SoftSigner> {
    let mut s = SignInService::new(trust(pki), SoftSigner::new(), TTL).unwrap();
    s.enrol_device("edge-01", tpm.verifier());
    s
}

/// Runs a full sign-in for `card` from device "edge-01".
pub fn sign_in<S: TokenSigner>(
    svc: &mut SignInService<S>,
    card: &TestCert,
    device: &dyn PostureSource,
    now: SystemTime,
) -> nexus_signin::Outcome<nexus_signin::Grant> {
    let challenge = svc.challenge(now);
    let sig = card_sign(card, &challenge);
    let req = SignInRequest {
        card_cert: &card.cert_der,
        challenge,
        card_signature: &sig,
        device_id: "edge-01",
        source_ip: "10.0.0.5",
    };
    svc.sign_in(&req, device, now)
}

/// Every event must match `security.audit.v1` (fields from the one schema file).
pub fn assert_audit(event: &Value, decision: &str, indicator: Option<&str>) {
    let schema = nexus_schemas::schema("security.audit.v1").unwrap();
    for f in schema["required"].as_array().unwrap() {
        assert!(
            event.get(f.as_str().unwrap()).is_some(),
            "missing {f} in {event}"
        );
    }
    for k in event.as_object().unwrap().keys() {
        assert!(schema["properties"].get(k).is_some(), "{k} not in schema");
    }
    assert_eq!(event["decision"], decision, "{event}");
    match indicator {
        Some(i) => assert_eq!(
            event["threat_indicators"],
            serde_json::json!([i]),
            "{event}"
        ),
        None => assert_eq!(event["threat_indicators"], serde_json::json!([]), "{event}"),
    }
}
