//! C-6 (#377): the isolated co-sign (A-5a/A-5b), step by step from the site's console.
//!
//! The console has one card reader. Each step is one card in the reader and one press, and the
//! card is the one the console's mutual-TLS handshake verified for that request:
//!
//! ```text
//!  1. operator's card    "Ask a supervisor to co-sign"  REQUEST  the operator holds an on-site
//!                                                                session; a single-use challenge
//!                                                                is issued (the step lasts ≤ 60 s)
//!  2. supervisor's card  "Co-sign"                      APPROVE  a DIFFERENT person, a supervisor's
//!                                                                card (CA, dates, revocation list),
//!                                                                read on this same console: that is
//!                                                                "on site". Their card signs the
//!                                                                request.
//!  3. operator's card    "Confirm with your card"       CONFIRM  the requesting operator's own card
//!                                                                signs; A-5a's grant_control makes
//!                                                                every check again and grants
//!                                                                ≤ 15 min, or refuses
//!
//!  renewal = steps 1-3 again before the grant ends (A-5b: CONTROL_RENEWED); nothing else extends it
//!  expiry  = A-5b: control ends on the second the grant ends (control_refusal); VIEW ONLY at once
//! ```
//!
//! Every step, allowed or refused, and a step left unfinished for 60 s, is a
//! `security.audit.v1` event naming the card holder. Nothing here can give control by itself:
//! only [`EdgeSessions::grant_control`] does, with both card signatures over the same request.

use std::time::{Duration, SystemTime};

use nexus_security::access::{audit_event, Decision, LinkState, LoginRequest};
use serde_json::Value;

use crate::cosign::{unix, COSIGN_CHALLENGE_MAX_AGE};
use crate::{request_bytes, CoSignRequest, EdgeSessions, MAX_GRANT_MINUTES};

/// The card reader on the site's console. It signs `message` with the card whose certificate
/// is `cert_der`, only while that card is in the reader (the real one asks for the card's PIN
/// on the reader itself). `None`: no such card in the reader, or the holder did not sign.
pub trait CardReader {
    fn sign(&self, cert_der: &[u8], message: &[u8]) -> Option<Vec<u8>>;
}

/// The three steps a card holder can take at the console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleStep {
    /// The operator asks for a co-sign (and a renewal is asked the same way).
    Request,
    /// A supervisor on site co-signs it with their card.
    Approve,
    /// The operator confirms with their card; the grant is decided.
    Confirm,
}

impl ConsoleStep {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "COSIGN_REQUEST",
            Self::Approve => "COSIGN_APPROVE",
            Self::Confirm => "COSIGN_CONFIRM",
        }
    }
}

/// What the console shows about the co-sign, for the card in the reader. Names come from
/// verified cards only; no token, challenge or signature is ever in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoSignView {
    /// `NONE`, `WAITING_FOR_SUPERVISOR` or `WAITING_FOR_OPERATOR`.
    pub step: &'static str,
    /// The operator who asked, while a request is open.
    pub operator: Option<String>,
    /// The supervisor who co-signed it, once they have.
    pub supervisor: Option<String>,
    /// Seconds left to finish the open request (it lapses after 60 s).
    pub step_expires_in_s: Option<u64>,
    /// What this card may do now: `REQUEST`, `APPROVE`, `CONFIRM` or `NONE`. The node checks
    /// again on every step; this only decides which button the console shows.
    pub may: &'static str,
    /// How the last co-sign of this isolation ended: `GRANTED`, `RENEWED`, `EXPIRED`, `LAPSED`
    /// or `REFUSED`.
    pub last: Option<&'static str>,
    /// With `last`: the refusal's reason, or who co-signed the grant.
    pub last_reason: Option<&'static str>,
    pub last_operator: Option<String>,
    pub last_supervisor: Option<String>,
}

#[derive(Debug, Clone)]
struct Pending {
    operator: String,
    operator_cert: Vec<u8>,
    challenge: [u8; 32],
    started: SystemTime,
    isolated_at: Option<u64>,
    supervisor: Option<Approval>,
}

#[derive(Debug, Clone)]
struct Approval {
    name: String,
    cert: Vec<u8>,
    sig: Vec<u8>,
}

#[derive(Debug, Clone)]
struct Last {
    outcome: &'static str,
    reason: Option<&'static str>,
    operator: String,
    supervisor: Option<String>,
    expires_at: Option<u64>,
    isolated_at: Option<u64>,
}

/// The console's co-sign desk: at most one open request at a time (one console, one reader).
#[derive(Debug, Clone)]
pub struct ConsoleCoSign {
    pending: Option<Pending>,
    last: Option<Last>,
    minutes: u64,
}

impl Default for ConsoleCoSign {
    fn default() -> Self {
        Self::new()
    }
}

/// The step's outcome: the decision, a code for the console, and the audit events (in order).
#[derive(Debug, Clone)]
pub struct StepResult {
    pub decision: Decision,
    /// `WAITING_FOR_SUPERVISOR`, `WAITING_FOR_OPERATOR`, `CONTROL_GRANTED`, `CONTROL_RENEWED`,
    /// or the refusal's indicator.
    pub code: &'static str,
    pub audit: Vec<Value>,
}

impl ConsoleCoSign {
    /// A 15-minute grant (Design Principle 4).
    pub fn new() -> Self {
        Self {
            pending: None,
            last: None,
            minutes: MAX_GRANT_MINUTES,
        }
    }

    /// Harness only: a shorter grant, so expiry can be watched in a test (1..=15 minutes).
    pub fn with_minutes(mut self, minutes: u64) -> Self {
        self.minutes = minutes.clamp(1, MAX_GRANT_MINUTES);
        self
    }

    fn lapsed(&self, e: &EdgeSessions, now: SystemTime) -> bool {
        self.pending.as_ref().is_some_and(|p| {
            e.link != LinkState::Isolated
                || p.isolated_at != e.isolated_at
                || now.duration_since(p.started).unwrap_or(Duration::MAX) > COSIGN_CHALLENGE_MAX_AGE
        })
    }

    fn actor(e: &EdgeSessions, card: &str, role: &str) -> LoginRequest {
        match e.sessions.get(card) {
            Some(s) => s.actor(),
            None => LoginRequest {
                principal: card.into(),
                role: role.into(),
                local: true,
                device_fingerprint: "console".into(),
                source_ip: "console".into(),
            },
        }
    }

    fn event(
        e: &EdgeSessions,
        actor: &LoginRequest,
        step: ConsoleStep,
        decision: Decision,
        indicator: Option<&str>,
        text: &str,
        now: SystemTime,
    ) -> Value {
        let inds: Vec<&str> = match indicator {
            Some(i) => vec!["TWO_PERSON_CHECK_FAILED", i],
            None => vec![],
        };
        audit_event(
            actor,
            step.as_str(),
            &format!("edge/{}/control-grant", e.edge_node),
            decision,
            &inds,
            text,
            now,
        )
    }

    fn refuse(
        e: &EdgeSessions,
        card: &str,
        step: ConsoleStep,
        ind: &'static str,
        text: String,
        now: SystemTime,
    ) -> StepResult {
        let actor = Self::actor(e, card, "unknown");
        StepResult {
            decision: Decision::Deny,
            code: ind,
            audit: vec![Self::event(
                e,
                &actor,
                step,
                Decision::Deny,
                Some(ind),
                &text,
                now,
            )],
        }
    }

    /// Ends an open request that has lapsed (60 s), or that the link changed under. Audited.
    /// Call it on every tick and before every step.
    pub fn tick(&mut self, e: &EdgeSessions, now: SystemTime) -> Vec<Value> {
        if e.link != LinkState::Isolated {
            self.last = None;
        }
        if !self.lapsed(e, now) {
            return vec![];
        }
        let p = self.pending.take().expect("lapsed() saw it");
        let sup = p.supervisor.as_ref().map(|a| a.name.clone());
        if e.link == LinkState::Isolated && p.isolated_at == e.isolated_at {
            self.last = Some(Last {
                outcome: "LAPSED",
                reason: Some("COSIGN_STEP_LAPSED"),
                operator: p.operator.clone(),
                supervisor: sup.clone(),
                expires_at: None,
                isolated_at: e.isolated_at,
            });
        }
        let actor = Self::actor(e, &p.operator, "unknown");
        vec![Self::event(
            e,
            &actor,
            ConsoleStep::Request,
            Decision::Deny,
            Some("COSIGN_STEP_LAPSED"),
            &format!(
                "COSIGN_LAPSED; requested by {}; co-signed by {}",
                p.operator,
                sup.as_deref().unwrap_or("none")
            ),
            now,
        )]
    }

    /// One step by the card holder `card` (name from the verified card) whose certificate is
    /// `cert` (from the same handshake). Every outcome is audited.
    pub fn step(
        &mut self,
        e: &mut EdgeSessions,
        step: ConsoleStep,
        card: &str,
        cert: &[u8],
        reader: Option<&dyn CardReader>,
        now: SystemTime,
    ) -> StepResult {
        let mut lapsed = self.tick(e, now);
        let mut r = match step {
            ConsoleStep::Request => self.request(e, card, cert, now),
            ConsoleStep::Approve => self.approve(e, card, cert, reader, now),
            ConsoleStep::Confirm => self.confirm(e, card, cert, reader, now),
        };
        lapsed.append(&mut r.audit);
        r.audit = lapsed;
        r
    }

    /// Checks shared by every step: the log can be written, the edge is cut off, it has a
    /// co-sign desk, and the certificate is the named card's.
    fn common(e: &EdgeSessions, card: &str, cert: &[u8]) -> Result<(), &'static str> {
        if e.audit_down {
            return Err("AUDIT_LOG_UNAVAILABLE");
        }
        if e.link != LinkState::Isolated {
            return Err("EDGE_CONNECTED");
        }
        if e.cosign.is_none() {
            return Err("COSIGN_UNAVAILABLE");
        }
        if nexus_signin::claimed_common_name(cert).as_deref() != Some(card) {
            return Err("CARD_MISMATCH");
        }
        Ok(())
    }

    fn request(
        &mut self,
        e: &mut EdgeSessions,
        card: &str,
        cert: &[u8],
        now: SystemTime,
    ) -> StepResult {
        let st = ConsoleStep::Request;
        let refused = |ind| format!("COSIGN_REQUEST_REFUSED; asked by {card}: {ind}");
        if let Err(ind) = Self::common(e, card, cert) {
            return Self::refuse(e, card, st, ind, refused(ind), now);
        }
        let Some(s) = e.sessions.get(card) else {
            // A-5a: only an operator signed in on site before the cut can ask.
            return Self::refuse(e, card, st, "NO_SESSION", refused("NO_SESSION"), now);
        };
        if !s.origin.is_local() {
            let ind = "OPERATOR_NOT_ON_SITE";
            return Self::refuse(e, card, st, ind, refused(ind), now);
        }
        if let Some(p) = &self.pending {
            if p.operator != card {
                let ind = "COSIGN_IN_PROGRESS";
                let text = format!("{}; open request by {}", refused(ind), p.operator);
                return Self::refuse(e, card, st, ind, text, now);
            }
        }
        let renewal = e.grants.contains_key(card);
        let Some(challenge) = e.cosign_challenge(now) else {
            let ind = "COSIGN_UNAVAILABLE";
            return Self::refuse(e, card, st, ind, refused(ind), now);
        };
        // The same operator asking again starts again: the old challenge is simply never used.
        self.pending = Some(Pending {
            operator: card.into(),
            operator_cert: cert.to_vec(),
            challenge,
            started: now,
            isolated_at: e.isolated_at,
            supervisor: None,
        });
        let actor = Self::actor(e, card, "unknown");
        let what = if renewal { "renewal" } else { "control" };
        let ev = Self::event(
            e,
            &actor,
            st,
            Decision::Allow,
            None,
            &format!("WAITING_FOR_SUPERVISOR; {what} asked by {card}"),
            now,
        );
        StepResult {
            decision: Decision::Allow,
            code: "WAITING_FOR_SUPERVISOR",
            audit: vec![ev],
        }
    }

    fn approve(
        &mut self,
        e: &mut EdgeSessions,
        card: &str,
        cert: &[u8],
        reader: Option<&dyn CardReader>,
        now: SystemTime,
    ) -> StepResult {
        let st = ConsoleStep::Approve;
        let asked = self
            .pending
            .as_ref()
            .map(|p| p.operator.clone())
            .unwrap_or_else(|| "nobody".into());
        let refused = |ind| format!("COSIGN_REFUSED; co-signer {card} for {asked}: {ind}");
        if let Err(ind) = Self::common(e, card, cert) {
            return Self::refuse(e, card, st, ind, refused(ind), now);
        }
        let Some(p) = &self.pending else {
            let ind = "NO_COSIGN_REQUEST";
            return Self::refuse(e, card, st, ind, refused(ind), now);
        };
        if p.supervisor.is_some() {
            let ind = "ALREADY_COSIGNED";
            return Self::refuse(e, card, st, ind, refused(ind), now);
        }
        // Never the same person twice: not the same name, and not the same card.
        if card == p.operator || cert == p.operator_cert.as_slice() {
            return Self::refuse(e, card, st, "SAME_PERSON", refused("SAME_PERSON"), now);
        }
        let desk = e.cosign.as_ref().expect("common() checked");
        let (name, role) = match desk.card(cert, now) {
            Ok(v) => v,
            Err(ind) => return Self::refuse(e, card, st, ind, refused(ind), now),
        };
        if name != card {
            return Self::refuse(e, card, st, "CARD_MISMATCH", refused("CARD_MISMATCH"), now);
        }
        if name == p.operator {
            return Self::refuse(e, card, st, "SAME_PERSON", refused("SAME_PERSON"), now);
        }
        if role != "supervisor" {
            let ind = "COSIGNER_NOT_SUPERVISOR";
            return Self::refuse(e, card, st, ind, refused(ind), now);
        }
        let msg = request_bytes(
            &e.edge_node,
            &p.challenge,
            &p.operator_cert,
            cert,
            self.minutes,
        );
        let Some(sig) = reader.and_then(|r| r.sign(cert, &msg)) else {
            let ind = "CARD_DID_NOT_SIGN";
            return Self::refuse(e, card, st, ind, refused(ind), now);
        };
        let operator = p.operator.clone();
        if let Some(p) = self.pending.as_mut() {
            p.supervisor = Some(Approval {
                name: name.clone(),
                cert: cert.to_vec(),
                sig,
            });
        }
        let actor = LoginRequest {
            principal: name,
            role,
            local: true,
            device_fingerprint: "console".into(),
            source_ip: "console".into(),
        };
        let ev = Self::event(
            e,
            &actor,
            st,
            Decision::Allow,
            None,
            &format!("WAITING_FOR_OPERATOR; co-signed by {card} for {operator}"),
            now,
        );
        StepResult {
            decision: Decision::Allow,
            code: "WAITING_FOR_OPERATOR",
            audit: vec![ev],
        }
    }

    fn confirm(
        &mut self,
        e: &mut EdgeSessions,
        card: &str,
        cert: &[u8],
        reader: Option<&dyn CardReader>,
        now: SystemTime,
    ) -> StepResult {
        let st = ConsoleStep::Confirm;
        let refused = |ind| format!("COSIGN_CONFIRM_REFUSED; by {card}: {ind}");
        if let Err(ind) = Self::common(e, card, cert) {
            return Self::refuse(e, card, st, ind, refused(ind), now);
        }
        let Some(p) = &self.pending else {
            let ind = "NO_COSIGN_REQUEST";
            return Self::refuse(e, card, st, ind, refused(ind), now);
        };
        if card != p.operator || cert != p.operator_cert.as_slice() {
            let ind = "NOT_THE_REQUESTING_OPERATOR";
            return Self::refuse(e, card, st, ind, refused(ind), now);
        }
        let Some(a) = &p.supervisor else {
            return Self::refuse(e, card, st, "NO_COSIGN", refused("NO_COSIGN"), now);
        };
        let msg = request_bytes(&e.edge_node, &p.challenge, cert, &a.cert, self.minutes);
        let Some(op_sig) = reader.and_then(|r| r.sign(cert, &msg)) else {
            let ind = "CARD_DID_NOT_SIGN";
            return Self::refuse(e, card, st, ind, refused(ind), now);
        };
        // The request is used up whatever A-5a decides: its challenge is single use.
        let p = self.pending.take().expect("checked above");
        let a = p.supervisor.expect("checked above");
        let renewal = e.grants.contains_key(card);
        let req = CoSignRequest {
            challenge: p.challenge,
            minutes: self.minutes,
            operator_cert: &p.operator_cert,
            operator_sig: Some(&op_sig),
            // Both cards were read on this site's own console (Origin::Console), within 60 s.
            operator_on_site: true,
            supervisor_cert: Some(&a.cert),
            supervisor_sig: Some(&a.sig),
            supervisor_on_site: true,
        };
        let (d, ev) = e.grant_control(card, &req, now);
        let (outcome, code, reason) = if d == Decision::Allow {
            if renewal {
                ("RENEWED", "CONTROL_RENEWED", None)
            } else {
                ("GRANTED", "CONTROL_GRANTED", None)
            }
        } else {
            let ind = ev["threat_indicators"]
                .as_array()
                .and_then(|a| a.last())
                .and_then(Value::as_str)
                .map(static_code)
                .unwrap_or("REFUSED");
            ("REFUSED", ind, Some(ind))
        };
        self.last = Some(Last {
            outcome,
            reason,
            operator: p.operator,
            supervisor: Some(a.name),
            expires_at: e.grants.get(card).map(|g| g.expires_at),
            isolated_at: e.isolated_at,
        });
        StepResult {
            decision: d,
            code,
            audit: vec![ev],
        }
    }

    /// What the console shows for the card `card` (certificate `cert`) now. `None` while the
    /// edge is connected or has no co-sign desk: there is nothing to co-sign. Reads only.
    pub fn view(
        &self,
        e: &EdgeSessions,
        card: &str,
        cert: &[u8],
        now: SystemTime,
    ) -> Option<CoSignView> {
        if e.link != LinkState::Isolated {
            return None;
        }
        let desk = e.cosign.as_ref()?;
        let pending = self.pending.as_ref().filter(|_| !self.lapsed(e, now));
        let own = nexus_signin::claimed_common_name(cert).as_deref() == Some(card);
        let usable = own && !e.audit_down;
        let (step, may) = match pending {
            Some(p) if p.supervisor.is_none() => {
                let other = card != p.operator && cert != p.operator_cert.as_slice();
                let sup = other
                    && desk
                        .card(cert, now)
                        .is_ok_and(|(n, r)| n == card && r == "supervisor");
                let may = if usable && sup { "APPROVE" } else { "NONE" };
                ("WAITING_FOR_SUPERVISOR", may)
            }
            Some(p) => {
                let me = card == p.operator && cert == p.operator_cert.as_slice();
                let may = if usable && me { "CONFIRM" } else { "NONE" };
                ("WAITING_FOR_OPERATOR", may)
            }
            None => {
                let on_site = e.sessions.get(card).is_some_and(|s| s.origin.is_local());
                let may = if usable && on_site { "REQUEST" } else { "NONE" };
                ("NONE", may)
            }
        };
        let last = self
            .last
            .as_ref()
            .filter(|l| l.isolated_at == e.isolated_at);
        let last_outcome = last.map(|l| match (l.outcome, l.expires_at) {
            ("GRANTED" | "RENEWED", Some(t)) if unix(now) >= t => "EXPIRED",
            (o, _) => o,
        });
        Some(CoSignView {
            step,
            operator: pending.map(|p| p.operator.clone()),
            supervisor: pending.and_then(|p| p.supervisor.as_ref().map(|a| a.name.clone())),
            step_expires_in_s: pending.map(|p| {
                let used = now.duration_since(p.started).unwrap_or_default();
                COSIGN_CHALLENGE_MAX_AGE.saturating_sub(used).as_secs()
            }),
            may,
            last: last_outcome,
            last_reason: last.and_then(|l| l.reason),
            last_operator: last.map(|l| l.operator.clone()),
            last_supervisor: last.and_then(|l| l.supervisor.clone()),
        })
    }
}

/// A-5a's refusal indicators are static strings already; this keeps the type `'static` for
/// the few that pass through JSON, and folds anything unexpected into `REFUSED`.
fn static_code(s: &str) -> &'static str {
    const KNOWN: &[&str] = &[
        "NO_SESSION",
        "AUDIT_LOG_UNAVAILABLE",
        "EDGE_CONNECTED",
        "OPERATOR_NOT_ON_SITE",
        "COSIGN_UNAVAILABLE",
        "CHALLENGE_REPLAYED",
        "CHALLENGE_STALE",
        "GRANT_LENGTH_INVALID",
        "NO_COSIGN",
        "COSIGNER_NOT_ON_SITE",
        "NO_OPERATOR_CARD",
        "CARD_NOT_SESSION_HOLDER",
        "COSIGNER_NOT_SUPERVISOR",
        "SAME_PERSON",
        "COSIGNER_CARD_PROOF_INVALID",
        "CARD_PROOF_INVALID",
        "CARD_CERT_UNREADABLE",
        "TEST_CA_IN_PRODUCTION",
        "CARD_CERT_WRONG_ISSUER",
        "CARD_CERT_WEAK_ALGORITHM",
        "CARD_CERT_EXPIRED",
        "CARD_CERT_NOT_A_CARD",
        "CARD_CERT_NO_ROLE",
        "CARD_CERT_REVOKED",
        "REVOCATION_LIST_STALE",
        "KEYSTORE_UNAVAILABLE",
        "GRANT_SIGNATURE_INVALID",
    ];
    KNOWN
        .iter()
        .find(|k| **k == s)
        .copied()
        .unwrap_or("REFUSED")
}
