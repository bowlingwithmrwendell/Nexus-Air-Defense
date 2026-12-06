//! Two-person control while isolated (A-5a, #27; Design Principle 4, DD-01).
//!
//! ```text
//!  isolated edge                    operator card            supervisor card (on site)
//!  1. challenge() ─── 32 random bytes, single use, ≤ 60 s
//!  2. both cards sign the SAME request: {edge, challenge, operator cert, supervisor cert, minutes}
//!  3. grant_control():
//!       edge is isolated · operator holds an on-site console session
//!       challenge known, fresh, used once
//!       both signers on site · co-signer present
//!       operator card: CA root, in date, not revoked, a card  (the core's own check, A-1a)
//!       supervisor card: same checks AND role = supervisor
//!       two different people · both card signatures over the request verify
//!     ──► grant ≤ 15 min, signed in the EDGE KEY STORE, audited with both identities
//!  4. control() while isolated: ALLOW only with a grant whose key-store signature verifies,
//!     for this person, at this edge, not yet expired
//! ```
//!
//! Any failed check is `DENY` with `TWO_PERSON_CHECK_FAILED` plus the specific reason.

use std::collections::HashMap;
use std::time::{Duration, SystemTime};

use nexus_signin::{verify_card_proof, Refusal, TrustStore};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::json;

/// Longest time between issuing a co-sign challenge and the cards' answer.
pub const COSIGN_CHALLENGE_MAX_AGE: Duration = Duration::from_secs(60);
/// Longest grant (Design Principle 4): 15 minutes.
pub const MAX_GRANT_MINUTES: u64 = 15;

/// Signs grants. The real one is the edge's key store (E-2).
pub trait GrantSigner: Send {
    /// Raw r‖s ECDSA P-256 over SHA-256 of `message`.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String>;
    /// The key's public point (key-store DER form or bare SEC1).
    fn public_key(&self) -> Result<Vec<u8>, String>;
}

/// A co-sign attempt as the console's card readers deliver it.
#[derive(Debug, Clone)]
pub struct CoSignRequest<'a> {
    pub challenge: [u8; 32],
    pub minutes: u64,
    pub operator_cert: &'a [u8],
    /// DER ECDSA signature by the operator's card over [`request_bytes`]; `None` = no card.
    pub operator_sig: Option<&'a [u8]>,
    pub operator_on_site: bool,
    pub supervisor_cert: Option<&'a [u8]>,
    pub supervisor_sig: Option<&'a [u8]>,
    pub supervisor_on_site: bool,
}

/// The bytes both cards sign.
pub fn request_bytes(
    edge: &str,
    challenge: &[u8; 32],
    operator_cert: &[u8],
    supervisor_cert: &[u8],
    minutes: u64,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "challenge": crate::hex(challenge),
        "edge": edge,
        "minutes": minutes,
        "operator_cert": digest_hex(operator_cert),
        "supervisor_cert": digest_hex(supervisor_cert),
        "type": "nad-isolated-control-cosign-v1",
    }))
    .expect("request serialises")
}

/// A control grant, signed by the edge key store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub principal: String,
    pub supervisor: String,
    /// Serials of the two cards that made this grant (A-7b: either may be revoked later).
    pub operator_serial: String,
    pub supervisor_serial: String,
    pub edge: String,
    pub expires_at: u64,
    pub challenge: String,
    pub sig: Vec<u8>,
}

impl Grant {
    fn message(&self) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "challenge": self.challenge,
            "edge": self.edge,
            "expires_at": self.expires_at,
            "operator_serial": self.operator_serial,
            "principal": self.principal,
            "supervisor": self.supervisor,
            "supervisor_serial": self.supervisor_serial,
            "type": "nad-isolated-control-grant-v1",
        }))
        .expect("grant serialises")
    }
}

/// The edge's co-sign desk: trust store, challenges, grant key.
pub struct CoSign {
    trust: TrustStore,
    signer: Box<dyn GrantSigner>,
    grant_key: VerifyingKey,
    challenges: HashMap<[u8; 32], SystemTime>,
}

impl std::fmt::Debug for CoSign {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoSign")
            .field("open_challenges", &self.challenges.len())
            .finish_non_exhaustive()
    }
}

impl CoSign {
    /// `trust`: the CA root and its latest revocation list, as the core last sent them.
    pub fn new(trust: TrustStore, signer: Box<dyn GrantSigner>) -> Result<Self, String> {
        let grant_key = crate::point_key(&signer.public_key()?)?;
        Ok(Self {
            trust,
            signer,
            grant_key,
            challenges: HashMap::new(),
        })
    }

    pub(crate) fn challenge(&mut self, now: SystemTime) -> [u8; 32] {
        self.challenges
            .retain(|_, t| now.duration_since(*t).unwrap_or_default() <= COSIGN_CHALLENGE_MAX_AGE);
        let mut c = [0u8; 32];
        getrandom::fill(&mut c).expect("operating system random number generator");
        self.challenges.insert(c, now);
        c
    }

    /// Runs every check. `Ok(grant)` or the reason to refuse.
    pub(crate) fn check(
        &mut self,
        edge: &str,
        session_principal: &str,
        req: &CoSignRequest<'_>,
        now: SystemTime,
    ) -> Result<Grant, &'static str> {
        // Single use: the challenge is gone whatever happens next.
        let issued = self
            .challenges
            .remove(&req.challenge)
            .ok_or(Refusal::ChallengeUnknownOrReplayed.indicator())?;
        if now.duration_since(issued).unwrap_or(Duration::MAX) > COSIGN_CHALLENGE_MAX_AGE {
            return Err(Refusal::ChallengeStale.indicator());
        }
        if req.minutes == 0 {
            return Err("GRANT_LENGTH_INVALID");
        }
        if !req.operator_on_site {
            return Err("OPERATOR_NOT_ON_SITE");
        }
        let (Some(sup_cert), Some(sup_sig)) = (req.supervisor_cert, req.supervisor_sig) else {
            return Err("NO_COSIGN");
        };
        if !req.supervisor_on_site {
            return Err("COSIGNER_NOT_ON_SITE");
        }
        let Some(op_sig) = req.operator_sig else {
            return Err("NO_OPERATOR_CARD");
        };
        let t = unix(now) as i64;
        let (op, _) = self
            .trust
            .check_card(req.operator_cert, t)
            .map_err(|r| r.indicator())?;
        if op != session_principal {
            return Err("CARD_NOT_SESSION_HOLDER");
        }
        let (sup, sup_role) = self
            .trust
            .check_card(sup_cert, t)
            .map_err(|r| r.indicator())?;
        if sup_role != "supervisor" {
            return Err("COSIGNER_NOT_SUPERVISOR");
        }
        if sup == op || sup_cert == req.operator_cert {
            return Err("SAME_PERSON");
        }
        let msg = request_bytes(
            edge,
            &req.challenge,
            req.operator_cert,
            sup_cert,
            req.minutes,
        );
        verify_card_proof(req.operator_cert, &msg, op_sig).map_err(|r| r.indicator())?;
        verify_card_proof(sup_cert, &msg, sup_sig).map_err(|_| "COSIGNER_CARD_PROOF_INVALID")?;
        let mut grant = Grant {
            principal: op,
            supervisor: sup,
            operator_serial: nexus_signin::card_serial(req.operator_cert).unwrap_or_default(),
            supervisor_serial: nexus_signin::card_serial(sup_cert).unwrap_or_default(),
            edge: edge.into(),
            expires_at: unix(now) + req.minutes.min(MAX_GRANT_MINUTES) * 60,
            challenge: crate::hex(&req.challenge),
            sig: vec![],
        };
        grant.sig = self
            .signer
            .sign(&grant.message())
            .map_err(|_| "KEYSTORE_UNAVAILABLE")?;
        // Check our own key store's work: a grant that does not verify is never given.
        if !self.grant_valid(&grant, edge, &grant.principal, now) {
            return Err("GRANT_SIGNATURE_INVALID");
        }
        Ok(grant)
    }

    /// C-6: the same card check as [`CoSign::check`] (CA root, dates, revocation list, a card),
    /// returning (name, role) or the refusal indicator. Decides nothing on its own: the grant
    /// is still given only by the full check.
    pub(crate) fn card(
        &self,
        cert_der: &[u8],
        now: SystemTime,
    ) -> Result<(String, String), &'static str> {
        self.trust
            .check_card(cert_der, unix(now) as i64)
            .map_err(|r| r.indicator())
    }

    /// Whether `grant` is a valid, unexpired grant for `principal` at `edge`.
    pub(crate) fn grant_valid(
        &self,
        grant: &Grant,
        edge: &str,
        principal: &str,
        now: SystemTime,
    ) -> bool {
        grant.edge == edge
            && grant.principal == principal
            && unix(now) < grant.expires_at
            && Signature::from_slice(&grant.sig)
                .map(|s| self.grant_key.verify(&grant.message(), &s).is_ok())
                .unwrap_or(false)
    }
}

/// HZ-3 (#381): a configuration push's two-person co-sign, as the console's card readers
/// deliver it. Both cards sign [`config_request_bytes`]: the pusher's own card (the session
/// holder) and a supervisor's, a different person. It grants nothing beyond this one push.
#[derive(Debug, Clone)]
pub struct ConfigCoSign<'a> {
    pub challenge: [u8; 32],
    /// SHA-256 of the configuration being pushed, lowercase hex: the co-signer approves this
    /// configuration, not "a push".
    pub config_digest: &'a str,
    pub requester_cert: &'a [u8],
    pub requester_sig: Option<&'a [u8]>,
    pub cosigner_cert: Option<&'a [u8]>,
    pub cosigner_sig: Option<&'a [u8]>,
}

/// The bytes both cards sign for a configuration push. Its own `type`, so a co-sign for a
/// push can never be presented as one for isolated control, or the other way round.
pub fn config_request_bytes(
    edge: &str,
    challenge: &[u8; 32],
    requester_cert: &[u8],
    cosigner_cert: &[u8],
    config_digest: &str,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "challenge": crate::hex(challenge),
        "config_digest": config_digest,
        "cosigner_cert": digest_hex(cosigner_cert),
        "edge": edge,
        "requester_cert": digest_hex(requester_cert),
        "type": "nad-config-push-cosign-v1",
    }))
    .expect("request serialises")
}

/// A configuration push both cards approved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigApproval {
    pub requester: String,
    pub cosigner: String,
    pub requester_serial: String,
    pub cosigner_serial: String,
}

impl CoSign {
    /// HZ-3: every check of a configuration push's co-sign. `Ok` with both people, or the
    /// reason to refuse. The same card checks as A-5a; the co-signer must be a supervisor.
    pub(crate) fn check_config(
        &mut self,
        edge: &str,
        session_principal: &str,
        req: &ConfigCoSign<'_>,
        now: SystemTime,
    ) -> Result<ConfigApproval, &'static str> {
        // Single use: the challenge is gone whatever happens next.
        let issued = self
            .challenges
            .remove(&req.challenge)
            .ok_or(Refusal::ChallengeUnknownOrReplayed.indicator())?;
        if now.duration_since(issued).unwrap_or(Duration::MAX) > COSIGN_CHALLENGE_MAX_AGE {
            return Err(Refusal::ChallengeStale.indicator());
        }
        if req.config_digest.len() != 64
            || !req
                .config_digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("CONFIG_DIGEST_INVALID");
        }
        let (Some(co_cert), Some(co_sig)) = (req.cosigner_cert, req.cosigner_sig) else {
            return Err("NO_COSIGN");
        };
        let Some(req_sig) = req.requester_sig else {
            return Err("NO_REQUESTER_CARD");
        };
        let t = unix(now) as i64;
        let (who, _) = self
            .trust
            .check_card(req.requester_cert, t)
            .map_err(|r| r.indicator())?;
        if who != session_principal {
            return Err("CARD_NOT_SESSION_HOLDER");
        }
        let (co, co_role) = self
            .trust
            .check_card(co_cert, t)
            .map_err(|r| r.indicator())?;
        if co_role != "supervisor" {
            return Err("COSIGNER_NOT_SUPERVISOR");
        }
        if co == who || co_cert == req.requester_cert {
            return Err("SAME_PERSON");
        }
        let msg = config_request_bytes(
            edge,
            &req.challenge,
            req.requester_cert,
            co_cert,
            req.config_digest,
        );
        verify_card_proof(req.requester_cert, &msg, req_sig).map_err(|r| r.indicator())?;
        verify_card_proof(co_cert, &msg, co_sig).map_err(|_| "COSIGNER_CARD_PROOF_INVALID")?;
        Ok(ConfigApproval {
            requester: who,
            cosigner: co,
            requester_serial: nexus_signin::card_serial(req.requester_cert).unwrap_or_default(),
            cosigner_serial: nexus_signin::card_serial(co_cert).unwrap_or_default(),
        })
    }
}

pub(crate) fn grant_response(g: &Grant, now: SystemTime) -> String {
    format!(
        "CONTROL_GRANTED {} min; co-signed by {}",
        g.expires_at.saturating_sub(unix(now)).div_ceil(60),
        g.supervisor
    )
}

pub(crate) fn unix(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn digest_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    crate::hex(&Sha256::digest(b))
}
