//! Card sign-in at the command core (A-1a, #24; FR-3.1, FR-3.2).
//!
//! ```text
//!  operator + card + device                          command core (SignInService)
//!  1. ask for a challenge ◄─────────────── challenge()            random, single use, ≤ 60 s
//!  2. card signs the challenge ──────────► sign_in(card cert, signature, device)
//!                                           a. card cert: test CA refused in production (E-1),
//!                                              signed by the CA root, in date, not revoked,
//!                                              a card (client auth), has a role
//!                                           b. card proved it holds the private key
//!                                           c. device posture: fresh TPM quote vs baseline (E-6)
//!                                           d. token ≤ 15 min, signed in the key store (E-2)
//!  3. every request ─────── token ───────► use_token(token, device)
//!                                           signature, expiry, device, posture AGAIN
//! ```
//!
//! Every decision returns a `security.audit.v1` event:
//!
//! | Outcome | Decision |
//! |---|---|
//! | sign-in accepted, token use accepted | `ALLOW` |
//! | sign-in refused (bad card, bad device, key store down…) | `DENY` |
//! | token use refused (expired, tampered, bad posture…) | `QUARANTINE` (blueprint 4.4, TC-4.4-02) |
//!
//! Nothing here stores a token or credential: a token is checked from its own signature each
//! time, so there is nothing to cache on an edge (A-2). If the key store or the posture source
//! cannot be reached, the answer is a refusal (fail closed). There is no fallback.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexus_keystore::{KeyStore, SigningKey};
use nexus_posture::{hex, unhex, PostureSource, PostureVerifier, Refusal as PostureRefusal};
use nexus_security::access::{audit_event, Decision, LoginRequest};
use nexus_security::authz::valid_site;
pub use nexus_security::authz::Identity;
use nexus_security::issuer::{check_issuer_allowed, IssuerRefusal};
use nexus_security::MAX_GRANT_SECONDS;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde_json::{json, Value};
use x509_parser::oid_registry::{
    Oid, OID_PKCS1_RSASSAPSS, OID_PKCS1_SHA256WITHRSA, OID_PKCS1_SHA384WITHRSA,
    OID_PKCS1_SHA512WITHRSA, OID_SIG_ECDSA_WITH_SHA256, OID_SIG_ECDSA_WITH_SHA384,
};
use x509_parser::prelude::*;

/// Token format version prefix.
const TOKEN_PREFIX: &str = "nad1";
/// Token audience.
const AUDIENCE: &str = "nexus-core";
/// Longest time between issuing a challenge and the card's answer.
pub const CHALLENGE_MAX_AGE: Duration = Duration::from_secs(60);

/// Why a sign-in or a token use was refused. Each maps to a `security.audit.v1` indicator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    CertUnreadable,
    TestCaInProduction,
    CertWrongIssuer,
    CertWeakAlgorithm,
    CertExpired,
    CertNotACard,
    CertNoRole,
    /// A-11: the card names more than one role or more than one site.
    CertAttributeAmbiguous,
    /// A-11: the card's site is not a well-formed site name.
    CertSiteInvalid,
    CertRevoked,
    RevocationListStale,
    CardProofInvalid,
    ChallengeUnknownOrReplayed,
    ChallengeStale,
    UnknownDevice,
    Posture(PostureRefusal),
    KeyStoreUnavailable(String),
    TokenMalformed,
    TokenSignatureInvalid,
    TokenExpired,
    TokenWrongDevice,
}

impl Refusal {
    /// The `threat_indicators` entry for the audit log.
    pub fn indicator(&self) -> &'static str {
        match self {
            Self::CertUnreadable => "CARD_CERT_UNREADABLE",
            Self::TestCaInProduction => "TEST_CA_IN_PRODUCTION",
            Self::CertWrongIssuer => "CARD_CERT_WRONG_ISSUER",
            Self::CertWeakAlgorithm => "CARD_CERT_WEAK_ALGORITHM",
            Self::CertExpired => "CARD_CERT_EXPIRED",
            Self::CertNotACard => "CARD_CERT_NOT_A_CARD",
            Self::CertNoRole => "CARD_CERT_NO_ROLE",
            Self::CertAttributeAmbiguous => "CARD_CERT_ATTRIBUTE_AMBIGUOUS",
            Self::CertSiteInvalid => "CARD_CERT_SITE_INVALID",
            Self::CertRevoked => "CARD_CERT_REVOKED",
            Self::RevocationListStale => "REVOCATION_LIST_STALE",
            Self::CardProofInvalid => "CARD_PROOF_INVALID",
            Self::ChallengeUnknownOrReplayed => "CHALLENGE_REPLAYED",
            Self::ChallengeStale => "CHALLENGE_STALE",
            Self::UnknownDevice => "DEVICE_UNKNOWN",
            Self::Posture(p) => p.indicator(),
            Self::KeyStoreUnavailable(_) => "KEYSTORE_UNAVAILABLE",
            Self::TokenMalformed => "TOKEN_MALFORMED",
            Self::TokenSignatureInvalid => "TOKEN_SIGNATURE_INVALID",
            Self::TokenExpired => "TOKEN_EXPIRED",
            Self::TokenWrongDevice => "TOKEN_WRONG_DEVICE",
        }
    }

    /// Refusals that come from something being unreachable (logged as fail-closed).
    fn is_unreachable(&self) -> bool {
        matches!(
            self,
            Self::KeyStoreUnavailable(_) | Self::Posture(PostureRefusal::SourceUnreachable(_))
        )
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.indicator())
    }
}

/// Signs and checks tokens. The real one is the key store (E-2); tests may swap in a failing one.
pub trait TokenSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String>;
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<bool, String>;
}

/// Token signing key held in the PKCS#11 key store (SoftHSM2 now, YubiHSM later).
pub struct KeyStoreSigner<'a> {
    pub store: &'a KeyStore,
    pub key: SigningKey,
}

impl TokenSigner for KeyStoreSigner<'_> {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        self.store
            .sign(&self.key, message)
            .map_err(|e| e.to_string())
    }
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<bool, String> {
        self.store
            .verify(&self.key, message, signature)
            .map_err(|e| e.to_string())
    }
}

/// A single-use challenge for the card to sign.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Challenge(pub [u8; 32]);

impl fmt::Debug for Challenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Challenge({})", hex(&self.0))
    }
}

/// What a sign-in attempt carries. No password, no PIN: the card's signature is the proof.
#[derive(Debug, Clone)]
pub struct SignInRequest<'a> {
    /// The card's certificate (DER).
    pub card_cert: &'a [u8],
    /// The challenge from [`SignInService::challenge`].
    pub challenge: Challenge,
    /// The card's DER ECDSA signature over the challenge bytes.
    pub card_signature: &'a [u8],
    /// The device signing in, as enrolled for posture checks.
    pub device_id: &'a str,
    pub source_ip: &'a str,
}

/// An issued token and who it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub token: String,
    pub principal: String,
    pub role: String,
    /// A-11: the card's site, carried in the token as `site`. `None`: the holder may view but
    /// holds no action anywhere (`nexus_security::authz`).
    pub site: Option<String>,
    pub expires_at: u64,
}

/// The outcome of a sign-in or token use, always with its audit event.
#[derive(Debug, Clone)]
pub struct Outcome<T> {
    pub result: Result<T, Refusal>,
    pub decision: Decision,
    pub audit: Value,
}

/// Longest isolation an edge is built for (Architecture 4.1: 72-hour buffer).
pub const ISOLATION_COVER: std::time::Duration = std::time::Duration::from_secs(72 * 3600);
/// Margin on top (ADR-006): clock drift, and a list issued just before the cut.
pub const CA_LIST_MARGIN: std::time::Duration = std::time::Duration::from_secs(6 * 3600);
/// How long the CA's revocation list must stay valid (ADR-006, A-7c): 78 hours. The CA is set
/// to this (A-1c). The edge's check does not change: a list past its `next_update` is refused.
pub const CA_LIST_VALIDITY: std::time::Duration =
    std::time::Duration::from_secs(ISOLATION_COVER.as_secs() + CA_LIST_MARGIN.as_secs());

/// The CA root that card certificates must chain to, plus its current revocation list.
pub struct TrustStore {
    ca_der: Vec<u8>,
    revoked: Vec<Vec<u8>>,
    crl_next_update: i64,
}

impl TrustStore {
    /// `ca_der`: the CA root certificate. `crl_der`: its revocation list, which must be signed
    /// by that CA. Refuses a non-CA root, a test CA in production, or a CRL not from this CA.
    pub fn new(ca_der: &[u8], crl_der: &[u8]) -> Result<Self, Refusal> {
        check_issuer_allowed(ca_der).map_err(issuer_refusal)?;
        let (_, ca) = X509Certificate::from_der(ca_der).map_err(|_| Refusal::CertUnreadable)?;
        if !ca.is_ca() {
            return Err(Refusal::CertNotACard);
        }
        let (_, crl) = parse_x509_crl(crl_der).map_err(|_| Refusal::CertUnreadable)?;
        if crl.issuer() != ca.subject() || crl.verify_signature(ca.public_key()).is_err() {
            return Err(Refusal::CertWrongIssuer);
        }
        let next = crl
            .next_update()
            .ok_or(Refusal::RevocationListStale)?
            .timestamp();
        Ok(Self {
            revoked: crl
                .iter_revoked_certificates()
                .map(|r| r.raw_serial().to_vec())
                .collect(),
            crl_next_update: next,
            ca_der: ca_der.to_vec(),
        })
    }

    /// When the held revocation list stops being trusted (Unix seconds).
    pub fn list_next_update(&self) -> i64 {
        self.crl_next_update
    }

    /// Whether the held list, at `now` (Unix seconds), would still be valid after a full
    /// [`ISOLATION_COVER`]. The core checks this before sending a list to its edges (ADR-006);
    /// a list that falls short raises a caution there. It never changes the edge's check.
    pub fn list_covers_isolation(&self, now: i64) -> bool {
        self.crl_next_update - now >= ISOLATION_COVER.as_secs() as i64
    }

    /// Checks a card certificate at `now` (Unix seconds). Returns `(principal, role)`.
    /// Also used at the edge for the isolated two-person co-sign (A-5a), so there is one
    /// card check, not two (R-2).
    /// Checks a sign-in card: [`TrustStore::check_card_for`] with the sign-in roles
    /// (`operator`, `supervisor`, and since A-11 `engineer`). Unchanged by R-2: no other role
    /// can sign in.
    pub fn check_card(&self, cert_der: &[u8], now: i64) -> Result<(String, String), Refusal> {
        self.check_card_for(cert_der, now, SIGN_IN_ROLES)
    }

    /// Every card check (CA root, signature, dates, revocation list in date, not revoked,
    /// a card and not a CA), accepting only a role in `roles`. R-2 uses it for the aerodrome
    /// import (`data-officer` with a `supervisor` co-sign) without widening sign-in.
    pub fn check_card_for(
        &self,
        cert_der: &[u8],
        now: i64,
        roles: &[&str],
    ) -> Result<(String, String), Refusal> {
        self.check_identity(cert_der, now, roles)
            .map(|id| (id.principal, id.role))
    }

    /// A-11: [`TrustStore::check_card_for`], also reading the certificate's site (its locality,
    /// `L`). The role is the certificate's one OU and the site its one `L`: two of either is
    /// refused as ambiguous, and a malformed site is refused. No `L` is accepted here, as
    /// `site: None`, which holds no action (`nexus_security::authz`). Service certificates
    /// (E-3) pass with `roles = SERVICE_ROLES`.
    pub fn check_identity(
        &self,
        cert_der: &[u8],
        now: i64,
        roles: &[&str],
    ) -> Result<Identity, Refusal> {
        check_issuer_allowed(cert_der).map_err(issuer_refusal)?;
        let (_, ca) =
            X509Certificate::from_der(&self.ca_der).map_err(|_| Refusal::CertUnreadable)?;
        let (rest, cert) =
            X509Certificate::from_der(cert_der).map_err(|_| Refusal::CertUnreadable)?;
        if !rest.is_empty() {
            return Err(Refusal::CertUnreadable);
        }
        if now >= self.crl_next_update {
            return Err(Refusal::RevocationListStale);
        }
        if cert.issuer() != ca.subject() {
            return Err(Refusal::CertWrongIssuer);
        }
        if !strong_algorithm(&cert.signature_algorithm.algorithm) {
            return Err(Refusal::CertWeakAlgorithm);
        }
        if cert.verify_signature(Some(ca.public_key())).is_err() {
            return Err(Refusal::CertWrongIssuer);
        }
        let at = ASN1Time::from_timestamp(now).map_err(|_| Refusal::CertExpired)?;
        if !cert.validity().is_valid_at(at) || !ca.validity().is_valid_at(at) {
            return Err(Refusal::CertExpired);
        }
        let client_auth = matches!(cert.extended_key_usage(), Ok(Some(e)) if e.value.client_auth);
        if cert.is_ca() || !client_auth {
            return Err(Refusal::CertNotACard);
        }
        if self.revoked.iter().any(|s| s == cert.raw_serial()) {
            return Err(Refusal::CertRevoked);
        }
        let first = |it: &mut dyn Iterator<Item = &AttributeTypeAndValue<'_>>| {
            it.next().and_then(|a| a.as_str().ok()).map(str::to_string)
        };
        // A-11: one role and at most one site per certificate. A card that names two of
        // either could be read either way, so it is refused (fail closed).
        if cert.subject().iter_organizational_unit().count() > 1
            || cert.subject().iter_locality().count() > 1
        {
            return Err(Refusal::CertAttributeAmbiguous);
        }
        let role = first(&mut cert.subject().iter_organizational_unit())
            .filter(|r| roles.contains(&r.as_str()))
            .ok_or(Refusal::CertNoRole)?;
        let principal = first(&mut cert.subject().iter_common_name()).ok_or(Refusal::CertNoRole)?;
        let site = match cert.subject().iter_locality().next() {
            None => None,
            Some(l) => match l.as_str() {
                Ok(s) if valid_site(s) => Some(s.to_string()),
                _ => return Err(Refusal::CertSiteInvalid),
            },
        };
        Ok(Identity {
            principal,
            role,
            site,
        })
    }
}

/// The roles that may sign in to a console (A-1a; A-11 adds `engineer`). Nothing else,
/// whatever its card says. Signing in only opens a session: what each role may then do is
/// `nexus_security::authz` (an engineer pushes configuration and never controls tracks).
pub const SIGN_IN_ROLES: &[&str] = &["operator", "supervisor", "engineer"];

/// A-11: the role an automated service's certificate carries. Services never sign in at a
/// console; they present their own certificate, checked with [`TrustStore::check_identity`].
pub const SERVICE_ROLES: &[&str] = &["service"];

/// Signature algorithms accepted on card certificates. SHA-1 and anything else is refused.
fn strong_algorithm(oid: &Oid<'_>) -> bool {
    [
        OID_SIG_ECDSA_WITH_SHA256,
        OID_SIG_ECDSA_WITH_SHA384,
        OID_PKCS1_SHA256WITHRSA,
        OID_PKCS1_SHA384WITHRSA,
        OID_PKCS1_SHA512WITHRSA,
        OID_PKCS1_RSASSAPSS,
    ]
    .iter()
    .any(|a| a == oid)
}

fn issuer_refusal(e: IssuerRefusal) -> Refusal {
    match e {
        IssuerRefusal::Unreadable => Refusal::CertUnreadable,
        IssuerRefusal::TestCaInProductionBuild => Refusal::TestCaInProduction,
    }
}

/// The core's sign-in service.
pub struct SignInService<S: TokenSigner> {
    trust: TrustStore,
    signer: S,
    token_ttl: Duration,
    devices: HashMap<String, PostureVerifier>,
    challenges: HashMap<Challenge, SystemTime>,
}

impl<S: TokenSigner> SignInService<S> {
    /// Refuses a token lifetime over 15 minutes (FR-3.2): the limit cannot be configured away.
    pub fn new(trust: TrustStore, signer: S, token_ttl: Duration) -> Result<Self, String> {
        if token_ttl.is_zero() || token_ttl.as_secs() > MAX_GRANT_SECONDS {
            return Err(format!(
                "token lifetime must be 1..={MAX_GRANT_SECONDS} s, got {} s",
                token_ttl.as_secs()
            ));
        }
        Ok(Self {
            trust,
            signer,
            token_ttl,
            devices: HashMap::new(),
            challenges: HashMap::new(),
        })
    }

    /// Enrols a device for posture checks (its attestation key and known-good baseline).
    pub fn enrol_device(&mut self, device_id: &str, verifier: PostureVerifier) {
        self.devices.insert(device_id.to_string(), verifier);
    }

    /// A fresh random challenge for a card to sign. Single use, valid for 60 s.
    pub fn challenge(&mut self, now: SystemTime) -> Challenge {
        self.challenges
            .retain(|_, at| now.duration_since(*at).unwrap_or_default() <= CHALLENGE_MAX_AGE);
        let mut c = [0u8; 32];
        getrandom::fill(&mut c).expect("operating system random number generator");
        let challenge = Challenge(c);
        self.challenges.insert(challenge, now);
        challenge
    }

    /// Signs an operator in. Always returns an audit event; any failure is `DENY`.
    pub fn sign_in(
        &mut self,
        req: &SignInRequest<'_>,
        device: &dyn PostureSource,
        now: SystemTime,
    ) -> Outcome<Grant> {
        let mut who = (String::from("unknown"), String::from("unknown"));
        let result = self.try_sign_in(req, device, now, &mut who);
        let (decision, response) = match &result {
            Ok(_) => (Decision::Allow, "TOKEN_ISSUED"),
            Err(r) if r.is_unreachable() => (Decision::Deny, "SIGN_IN_REFUSED_FAIL_CLOSED"),
            Err(_) => (Decision::Deny, "SIGN_IN_REFUSED"),
        };
        let indicators: Vec<&str> = result
            .as_ref()
            .err()
            .map(Refusal::indicator)
            .into_iter()
            .collect();
        let audit = event(
            &who.0,
            &who.1,
            req.device_id,
            req.source_ip,
            "CORE_SIGN_IN",
            "core/sign-in",
            decision,
            &indicators,
            response,
            now,
        );
        Outcome {
            result,
            decision,
            audit,
        }
    }

    fn try_sign_in(
        &mut self,
        req: &SignInRequest<'_>,
        device: &dyn PostureSource,
        now: SystemTime,
        who: &mut (String, String),
    ) -> Result<Grant, Refusal> {
        let now_s = unix(now);
        // a. The card certificate.
        let Identity {
            principal,
            role,
            site,
        } = self
            .trust
            .check_identity(req.card_cert, now_s, SIGN_IN_ROLES)?;
        *who = (principal.clone(), role.clone());
        // b. The card holds the private key: it signed our fresh, unused challenge.
        let issued = self
            .challenges
            .remove(&req.challenge)
            .ok_or(Refusal::ChallengeUnknownOrReplayed)?;
        if now.duration_since(issued).unwrap_or(Duration::MAX) > CHALLENGE_MAX_AGE {
            return Err(Refusal::ChallengeStale);
        }
        verify_card_proof(req.card_cert, &req.challenge.0, req.card_signature)?;
        // c. The device's posture.
        self.check_posture(req.device_id, device)?;
        // d. The token, signed in the key store.
        let exp = now_s as u64 + self.token_ttl.as_secs();
        let mut jti = [0u8; 16];
        getrandom::fill(&mut jti).expect("operating system random number generator");
        let mut claims: BTreeMap<&str, Value> = [
            ("aud", json!(AUDIENCE)),
            ("device", json!(req.device_id)),
            ("exp", json!(exp)),
            ("iat", json!(now_s)),
            ("jti", json!(hex(&jti))),
            ("role", json!(role)),
            ("sub", json!(principal)),
        ]
        .into_iter()
        .collect();
        // A-11: the site from the card, signed into the token with everything else.
        if let Some(site) = &site {
            claims.insert("site", json!(site));
        }
        let claims = serde_json::to_vec(&claims).expect("claims serialise");
        let sig = self
            .signer
            .sign(&claims)
            .map_err(Refusal::KeyStoreUnavailable)?;
        Ok(Grant {
            token: format!("{TOKEN_PREFIX}.{}.{}", hex(&claims), hex(&sig)),
            principal,
            role,
            site,
            expires_at: exp,
        })
    }

    /// Checks a token on use, including device posture every time. Any failure is `QUARANTINE`.
    pub fn use_token(
        &mut self,
        token: &str,
        device: &dyn PostureSource,
        device_id: &str,
        service: &str,
        now: SystemTime,
    ) -> Outcome<(String, String)> {
        let mut who = (String::from("unknown"), String::from("unknown"));
        let result = self.try_use_token(token, device, device_id, now, &mut who);
        let (decision, response) = match &result {
            Ok(_) => (Decision::Allow, "NONE"),
            Err(r) if r.is_unreachable() => {
                (Decision::Quarantine, "SESSION_QUARANTINED_FAIL_CLOSED")
            }
            Err(_) => (Decision::Quarantine, "SESSION_QUARANTINED"),
        };
        let indicators: Vec<&str> = result
            .as_ref()
            .err()
            .map(Refusal::indicator)
            .into_iter()
            .collect();
        let audit = event(
            &who.0,
            &who.1,
            device_id,
            "unknown",
            "TOKEN_USE",
            &format!("core/{service}"),
            decision,
            &indicators,
            response,
            now,
        );
        Outcome {
            result,
            decision,
            audit,
        }
    }

    fn try_use_token(
        &mut self,
        token: &str,
        device: &dyn PostureSource,
        device_id: &str,
        now: SystemTime,
        who: &mut (String, String),
    ) -> Result<(String, String), Refusal> {
        let mut parts = token.split('.');
        let (prefix, claims_hex, sig_hex) =
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some(p), Some(c), Some(s), None) => (p, c, s),
                _ => return Err(Refusal::TokenMalformed),
            };
        if prefix != TOKEN_PREFIX {
            return Err(Refusal::TokenMalformed);
        }
        let claims_raw = unhex(claims_hex).ok_or(Refusal::TokenMalformed)?;
        let sig = unhex(sig_hex).ok_or(Refusal::TokenMalformed)?;
        match self.signer.verify(&claims_raw, &sig) {
            Ok(true) => {}
            Ok(false) => return Err(Refusal::TokenSignatureInvalid),
            Err(e) => return Err(Refusal::KeyStoreUnavailable(e)),
        }
        let claims: Value =
            serde_json::from_slice(&claims_raw).map_err(|_| Refusal::TokenMalformed)?;
        let text = |k: &str| {
            claims[k]
                .as_str()
                .map(str::to_string)
                .ok_or(Refusal::TokenMalformed)
        };
        let num = |k: &str| claims[k].as_u64().ok_or(Refusal::TokenMalformed);
        *who = (text("sub")?, text("role")?);
        if text("aud")? != AUDIENCE {
            return Err(Refusal::TokenMalformed);
        }
        let (iat, exp, now_s) = (num("iat")?, num("exp")?, unix(now) as u64);
        if exp <= iat || exp - iat > MAX_GRANT_SECONDS || now_s >= exp || now_s + 60 < iat {
            return Err(Refusal::TokenExpired);
        }
        if text("device")? != device_id {
            return Err(Refusal::TokenWrongDevice);
        }
        self.check_posture(device_id, device)?;
        Ok(who.clone())
    }

    fn check_posture(
        &mut self,
        device_id: &str,
        device: &dyn PostureSource,
    ) -> Result<(), Refusal> {
        let verifier = self
            .devices
            .get_mut(device_id)
            .ok_or(Refusal::UnknownDevice)?;
        let nonce = verifier.issue_nonce(std::time::Instant::now());
        let quote = device
            .quote(&nonce, &verifier.pcrs())
            .map_err(|e| Refusal::Posture(PostureRefusal::SourceUnreachable(e.0)))?;
        verifier
            .verify(&quote, std::time::Instant::now())
            .map_err(Refusal::Posture)
    }
}

/// The card proved it holds the certificate's private key by signing the challenge.
/// Cards are P-256 (PIV on FIPS keys, ADR-003); any other key type is refused.
/// A certificate's serial number as lowercase hex, the form revocation lists use (A-6).
/// Read without checking the certificate; callers check it first (A-7b).
pub fn card_serial(cert_der: &[u8]) -> Option<String> {
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    Some(
        cert.raw_serial()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// The common name a certificate **claims**, without checking it. For audit text only (A-5b:
/// naming who tried to co-sign); never for an access decision.
pub fn claimed_common_name(cert_der: &[u8]) -> Option<String> {
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    let cn = cert.subject().iter_common_name().next()?.as_str().ok()?;
    Some(cn.to_string())
}

/// Checks the card's own signature (DER ECDSA) over `challenge` with the key in its certificate.
pub fn verify_card_proof(
    cert_der: &[u8],
    challenge: &[u8],
    signature: &[u8],
) -> Result<(), Refusal> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|_| Refusal::CertUnreadable)?;
    let key = VerifyingKey::from_public_key_der(cert.public_key().raw)
        .map_err(|_| Refusal::CardProofInvalid)?;
    let sig = Signature::from_der(signature).map_err(|_| Refusal::CardProofInvalid)?;
    key.verify(challenge, &sig)
        .map_err(|_| Refusal::CardProofInvalid)
}

fn unix(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
fn event(
    principal: &str,
    role: &str,
    device: &str,
    source_ip: &str,
    action: &str,
    resource: &str,
    decision: Decision,
    indicators: &[&str],
    response: &str,
    now: SystemTime,
) -> Value {
    let actor = LoginRequest {
        principal: principal.into(),
        role: role.into(),
        local: false,
        device_fingerprint: device.into(),
        source_ip: source_ip.into(),
    };
    audit_event(
        &actor, action, resource, decision, indicators, response, now,
    )
}
