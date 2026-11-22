//! Device posture and hardware attestation (E-6, #60; FR-3.2).
//!
//! Before a token is used (A-1a), the core asks the device's TPM for a **quote**: a statement,
//! signed inside the TPM by its attestation key (AK), of the device's boot measurements (PCRs),
//! bound to a **fresh nonce** the core just made. The core then checks it:
//!
//! ```text
//!  core (PostureVerifier)                          device (PostureSource: swtpm now, TPM 2.0 later)
//!  1. nonce = issue_nonce()  ───── nonce ──────►  2. TPM signs { nonce, PCR digest } with the AK
//!  3. check: AK signature, nonce issued here and   ◄──── quote ────
//!     unused, not older than max_age, PCR
//!     selection and digest == known-good baseline
//!  4. ALLOW, or DENY + security.audit.v1 event
//! ```
//!
//! **Bad posture** means the quoted PCR digest differs from the known-good [`Baseline`]: something
//! measured at boot (firmware, boot loader, kernel, config) is not what was enrolled.
//!
//! Every refusal is logged. If the posture source cannot be reached, the device is refused
//! (fail closed) — there is no "assume healthy".
//!
//! The device side is the [`PostureSource`] trait. [`tpm_tools::TpmToolsSource`] implements it
//! with the standard `tpm2-tools`; its TCTI string picks the TPM:
//!
//! ```text
//! swtpm:host=127.0.0.1,port=2321     tests and CI (software TPM)
//! device:/dev/tpmrm0                 a real TPM 2.0, later — same code
//! ```

pub mod attest;
pub mod tpm_tools;

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant, SystemTime};

use nexus_security::access::{audit_event, Decision, LoginRequest};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub use attest::{parse_quote, QuoteInfo};

/// Default longest time between issuing a nonce and receiving its quote.
pub const DEFAULT_MAX_QUOTE_AGE: Duration = Duration::from_secs(30);

/// A 32-byte challenge, used once.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nonce(pub [u8; 32]);

impl std::fmt::Debug for Nonce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Nonce({})", hex(&self.0))
    }
}

/// A quote from the device: the TPM's attestation bytes and its DER ECDSA signature over them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quote {
    pub attest: Vec<u8>,
    pub signature: Vec<u8>,
}

/// The device side. Implemented for swtpm and real TPMs by [`tpm_tools::TpmToolsSource`].
pub trait PostureSource {
    /// Asks the TPM to quote the baseline's PCRs with `nonce`.
    fn quote(&self, nonce: &Nonce, pcrs: &[u8]) -> Result<Quote, SourceUnreachable>;
}

/// The posture source did not answer (TPM, swtpm or tools missing, down or failing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceUnreachable(pub String);

/// The known-good measurements for a device: SHA-256 PCR values, by index.
///
/// JSON form (what enrolment records):
///
/// ```json
/// { "algorithm": "sha256",
///   "pcrs": { "0": "00…00", "1": "00…00", "7": "a3…9f" } }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Baseline {
    pub pcrs: BTreeMap<u8, [u8; 32]>,
}

impl Baseline {
    /// Parses the JSON form above. Refuses anything else (unknown algorithm, bad hex, no PCRs).
    pub fn from_json(v: &Value) -> Result<Self, String> {
        if v["algorithm"] != "sha256" {
            return Err("baseline algorithm must be \"sha256\"".into());
        }
        let map = v["pcrs"].as_object().ok_or("baseline needs \"pcrs\"")?;
        let mut pcrs = BTreeMap::new();
        for (k, val) in map {
            let idx: u8 = k.parse().map_err(|_| format!("bad PCR index {k:?}"))?;
            if idx > 23 {
                return Err(format!("PCR index {idx} out of range"));
            }
            let bytes = unhex(val.as_str().unwrap_or("")).ok_or(format!("PCR {idx}: bad hex"))?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| format!("PCR {idx}: must be 32 bytes"))?;
            pcrs.insert(idx, arr);
        }
        if pcrs.is_empty() {
            return Err("baseline has no PCRs".into());
        }
        Ok(Self { pcrs })
    }

    /// PCR indexes, ascending (the order a TPM hashes them in).
    pub fn indexes(&self) -> Vec<u8> {
        self.pcrs.keys().copied().collect()
    }

    /// The digest a quote of these PCRs must carry: SHA-256 of the values in index order.
    pub fn expected_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        for v in self.pcrs.values() {
            h.update(v);
        }
        h.finalize().into()
    }

    fn selection(&self) -> Vec<(u16, Vec<u8>)> {
        vec![(
            attest::ALG_SHA256,
            attest::pcr_bitmap(self.pcrs.keys().copied()),
        )]
    }
}

/// Why a device was refused. Each maps to a `security.audit.v1` threat indicator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The posture source could not be reached (fail closed).
    SourceUnreachable(String),
    /// The signature is not the enrolled attestation key's.
    BadSignature,
    /// Not a well-formed TPM quote.
    Malformed(&'static str),
    /// The nonce was never issued here, or was already used (replay).
    ReplayedOrUnknownNonce,
    /// The nonce was issued too long ago (stale quote).
    StaleQuote,
    /// The quote covers different PCRs from the baseline.
    WrongPcrSelection,
    /// The PCR digest differs from the known-good baseline.
    BadPosture,
}

impl Refusal {
    /// The `threat_indicators` entry written to the audit log.
    pub fn indicator(&self) -> &'static str {
        match self {
            Self::SourceUnreachable(_) => "POSTURE_SOURCE_UNREACHABLE",
            Self::BadSignature => "ATTESTATION_SIGNATURE_INVALID",
            Self::Malformed(_) => "ATTESTATION_MALFORMED",
            Self::ReplayedOrUnknownNonce => "ATTESTATION_REPLAYED",
            Self::StaleQuote => "ATTESTATION_STALE",
            Self::WrongPcrSelection => "ATTESTATION_WRONG_PCRS",
            Self::BadPosture => "DEVICE_POSTURE_MISMATCH",
        }
    }
}

/// The core side: holds the enrolled AK public key, the baseline and the open nonces.
pub struct PostureVerifier {
    ak: VerifyingKey,
    baseline: Baseline,
    max_age: Duration,
    issued: HashMap<Nonce, Instant>,
}

impl PostureVerifier {
    /// `ak_pem`: the device's attestation key (SubjectPublicKeyInfo PEM, P-256) from enrolment.
    pub fn new(ak_pem: &str, baseline: Baseline, max_age: Duration) -> Result<Self, String> {
        let ak = VerifyingKey::from_public_key_pem(ak_pem)
            .map_err(|e| format!("attestation key: {e}"))?;
        Ok(Self {
            ak,
            baseline,
            max_age,
            issued: HashMap::new(),
        })
    }

    /// The baseline's PCR indexes, to pass to [`PostureSource::quote`].
    pub fn pcrs(&self) -> Vec<u8> {
        self.baseline.indexes()
    }

    /// A fresh random nonce, remembered until used or expired.
    pub fn issue_nonce(&mut self, now: Instant) -> Nonce {
        self.forget_expired(now);
        let mut n = [0u8; 32];
        getrandom::fill(&mut n).expect("operating system random number generator");
        let nonce = Nonce(n);
        self.issued.insert(nonce, now);
        nonce
    }

    /// Checks a quote. Once a quote with a valid AK signature names a nonce, that nonce is
    /// used up, whatever the rest of the check decides: the same quote can never pass twice.
    pub fn verify(&mut self, quote: &Quote, now: Instant) -> Result<(), Refusal> {
        let sig = Signature::from_der(&quote.signature).map_err(|_| Refusal::BadSignature)?;
        self.ak
            .verify(&quote.attest, &sig)
            .map_err(|_| Refusal::BadSignature)?;
        let info = parse_quote(&quote.attest).map_err(|m| Refusal::Malformed(m.0))?;

        let nonce: [u8; 32] = info
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| Refusal::ReplayedOrUnknownNonce)?;
        let issued_at = self
            .issued
            .remove(&Nonce(nonce))
            .ok_or(Refusal::ReplayedOrUnknownNonce)?;
        if now.saturating_duration_since(issued_at) > self.max_age {
            return Err(Refusal::StaleQuote);
        }

        if info.selection != self.baseline.selection() {
            return Err(Refusal::WrongPcrSelection);
        }
        if info.pcr_digest != self.baseline.expected_digest() {
            return Err(Refusal::BadPosture);
        }
        Ok(())
    }

    fn forget_expired(&mut self, now: Instant) {
        let max = self.max_age;
        self.issued
            .retain(|_, at| now.saturating_duration_since(*at) <= max);
    }
}

/// One full posture check of a device: nonce → quote → verify. Always returns an audit event.
///
/// Any failure, including an unreachable source, is `DENY` (fail closed).
pub fn check_device(
    source: &dyn PostureSource,
    verifier: &mut PostureVerifier,
    device_id: &str,
) -> (Decision, Value) {
    let nonce = verifier.issue_nonce(Instant::now());
    let result = source
        .quote(&nonce, &verifier.pcrs())
        .map_err(|e| Refusal::SourceUnreachable(e.0))
        .and_then(|q| verifier.verify(&q, Instant::now()));
    let (decision, indicators, response): (Decision, Vec<&str>, &str) = match &result {
        Ok(()) => (Decision::Allow, vec![], "NONE"),
        Err(r @ Refusal::SourceUnreachable(_)) => (
            Decision::Deny,
            vec![r.indicator()],
            "DEVICE_REFUSED_FAIL_CLOSED",
        ),
        Err(r) => (Decision::Deny, vec![r.indicator()], "DEVICE_REFUSED"),
    };
    (
        decision,
        posture_event(device_id, decision, &indicators, response),
    )
}

/// `security.audit.v1` event for a posture check (blueprint 3.3).
pub fn posture_event(
    device_id: &str,
    decision: Decision,
    indicators: &[&str],
    response: &str,
) -> Value {
    let actor = LoginRequest {
        principal: format!("device:{device_id}"),
        role: "DEVICE".into(),
        local: false,
        device_fingerprint: device_id.into(),
        source_ip: "unknown".into(),
    };
    audit_event(
        &actor,
        "DEVICE_POSTURE_CHECK",
        &format!("device/{device_id}"),
        decision,
        indicators,
        response,
        SystemTime::now(),
    )
}

/// Lower-case hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Parses lower- or upper-case hex; `None` if not valid hex.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().trim_start_matches("0x");
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}
