//! Edge sessions (A-3, #34; Design Principles 1–3, Architecture 4.1).
//!
//! ```text
//!  operator signs in at the core (A-1a) ──► core token (≤ 15 min, signed in the key store)
//!        │
//!        ▼
//!  edge: CoreTokenCheck ── signature with the core's PUBLIC key, audience, expiry, device
//!        │ ok
//!        ▼
//!  EdgeSessions ── CONTROL while connected
//!        │
//!        │ islanded()  (E-4 link monitor reports ISOLATED)
//!        ▼
//!   console session on site ─► READ_ONLY (can still see the air picture)
//!   remote session          ─► ended
//!   API token               ─► ended
//! ```
//!
//! Rules (strict access by default):
//!
//! * A session opens **only** from a token the core signed. The edge holds the core's
//!   public key, never a credential, so there is nothing to sign in "from cache" (A-2).
//! * While isolated, no session opens at all.
//! * Control needs a session in `CONTROL` mode **and** a connected edge **and** an unexpired
//!   token. Anything else is `DENY`.
//! * A-11: **and** the holder's role holds that action at this edge's own site
//!   (`nexus_security::authz`, [`EdgeSessions::with_site`]). Default deny: an unknown action or
//!   role, no site on either side, or another site's card is refused and audited.
//! * Seeing never stops: every open session, read-only included, can view.
//! * Rejoining the core changes no mode. Sessions stay `READ_ONLY` until the operator signs
//!   in again at the core (A-8, #35): a **new** token for the same person, issued after the
//!   edge was cut off. Re-presenting an older token, or another person's, restores nothing.
//! * While isolated, control comes back **only** through the two-person co-sign (A-5a,
//!   [`cosign`]): the operator's card plus an on-site supervisor's card, ≤ 15 minutes,
//!   granted under the edge key store's signature.
//! * On reconnect, verified revocations come first (A-7a, #29): until a revocation list
//!   signed **after** the cut has been applied, no remote session or API token is accepted and
//!   telemetry replay waits ([`EdgeSessions::may_replay`]). That list ends every revoked
//!   person's sessions at once, and everything they did while the edge was cut off is flagged
//!   `REVOKED_WHILE_ISOLATED` with a P1 alert to Security Operations.
//! * Every open, refusal, mode change, end, grant and control attempt returns a
//!   `security.audit.v1` event.
//! * C-6 (#377): the console asks for the co-sign in three card steps ([`console_cosign`]);
//!   only [`EdgeSessions::grant_control`] can grant.
//! * HZ-3 (#381, [`insider`]): an insider with valid credentials. Bulk track overrides (Q5: 5 in
//!   10 minutes by one person) are flagged and raise a P1; a configuration push needs both
//!   cards ([`EdgeSessions::config_push`]): without a co-sign it is refused, flagged and raises
//!   a P1. P1s wait in [`EdgeSessions::take_alerts`] for the node to raise them.

pub mod console_cosign;
pub mod cosign;
pub mod insider;

pub use console_cosign::{CardReader, CoSignView, ConsoleCoSign, ConsoleStep, StepResult};
pub use cosign::{
    config_request_bytes, request_bytes, CoSign, CoSignRequest, ConfigApproval, ConfigCoSign,
    Grant, GrantSigner, MAX_GRANT_MINUTES,
};
pub use insider::{InsiderWatch, Thresholds};

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use nexus_revocation::RevocationGuard;
use nexus_security::access::{audit_event, Decision, LinkState, LoginRequest};
use nexus_security::authz;
use nexus_security::MAX_GRANT_SECONDS;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::{json, Value};

/// Token format version prefix (must match the core, `nexus-signin`).
pub const TOKEN_PREFIX: &str = "nad1";
/// Token audience (must match the core).
pub const AUDIENCE: &str = "nexus-core";
/// Clock skew tolerated for a token issued "in the future".
pub const MAX_SKEW_SECS: u64 = 60;

/// Why a core token was refused at the edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenRefusal {
    Malformed,
    SignatureInvalid,
    WrongAudience,
    Expired,
    WrongDevice,
}

impl TokenRefusal {
    pub fn indicator(self) -> &'static str {
        match self {
            Self::Malformed => "TOKEN_MALFORMED",
            Self::SignatureInvalid => "TOKEN_SIGNATURE_INVALID",
            Self::WrongAudience => "TOKEN_WRONG_AUDIENCE",
            Self::Expired => "TOKEN_EXPIRED",
            Self::WrongDevice => "TOKEN_WRONG_DEVICE",
        }
    }
}

/// What a verified token says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenClaims {
    pub principal: String,
    pub role: String,
    pub device: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub token_id: String,
    /// A-11: the holder's site, from their card through the core. `None` holds no action.
    pub site: Option<String>,
}

/// Checks core tokens with the core's public key only.
#[derive(Debug, Clone)]
pub struct CoreTokenCheck {
    core_key: VerifyingKey,
}

impl CoreTokenCheck {
    /// `core_public_key`: as the key store gives it (DER OCTET STRING around the point) or the
    /// bare SEC1 point. Only the exact DER form is unwrapped (see A-6's 1-in-256 fix).
    pub fn new(core_public_key: &[u8]) -> Result<Self, String> {
        Ok(Self {
            core_key: point_key(core_public_key)?,
        })
    }

    /// Verifies a token for use from `device_id` at `now`.
    pub fn verify(
        &self,
        token: &str,
        device_id: &str,
        now: SystemTime,
    ) -> Result<TokenClaims, TokenRefusal> {
        let mut parts = token.split('.');
        let (prefix, claims_hex, sig_hex) =
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some(p), Some(c), Some(s), None) => (p, c, s),
                _ => return Err(TokenRefusal::Malformed),
            };
        if prefix != TOKEN_PREFIX {
            return Err(TokenRefusal::Malformed);
        }
        let claims_raw = unhex(claims_hex).ok_or(TokenRefusal::Malformed)?;
        let sig = unhex(sig_hex)
            .and_then(|s| Signature::from_slice(&s).ok())
            .ok_or(TokenRefusal::SignatureInvalid)?;
        // Signature first: nothing in the claims is trusted, or even parsed, before this.
        self.core_key
            .verify(&claims_raw, &sig)
            .map_err(|_| TokenRefusal::SignatureInvalid)?;
        let claims: Value =
            serde_json::from_slice(&claims_raw).map_err(|_| TokenRefusal::Malformed)?;
        let text = |k: &str| {
            claims[k]
                .as_str()
                .map(str::to_string)
                .ok_or(TokenRefusal::Malformed)
        };
        let num = |k: &str| claims[k].as_u64().ok_or(TokenRefusal::Malformed);
        if text("aud")? != AUDIENCE {
            return Err(TokenRefusal::WrongAudience);
        }
        let (iat, exp, now_s) = (num("iat")?, num("exp")?, unix(now));
        if exp <= iat
            || exp - iat > MAX_GRANT_SECONDS
            || now_s >= exp
            || now_s + MAX_SKEW_SECS < iat
        {
            return Err(TokenRefusal::Expired);
        }
        let device = text("device")?;
        if device != device_id {
            return Err(TokenRefusal::WrongDevice);
        }
        Ok(TokenClaims {
            principal: text("sub")?,
            role: text("role")?,
            device,
            issued_at: iat,
            expires_at: exp,
            token_id: text("jti")?,
            // A-11: absent is allowed (the holder then holds no action); present but not
            // text is a malformed token.
            site: match claims.get("site") {
                None => None,
                Some(v) => Some(v.as_str().ok_or(TokenRefusal::Malformed)?.to_string()),
            },
        })
    }
}

/// Where a session comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The site's own console.
    Console,
    /// An operator console outside the site.
    Remote,
    /// A service or script using an API token.
    Api,
}

impl Origin {
    fn is_local(self) -> bool {
        matches!(self, Origin::Console)
    }
}

/// What a session may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Control,
    ReadOnly,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Control => "CONTROL",
            Mode::ReadOnly => "READ_ONLY",
        }
    }
}

#[derive(Debug, Clone)]
struct Session {
    claims: TokenClaims,
    origin: Origin,
    source_ip: String,
    mode: Mode,
}

impl Session {
    fn actor(&self) -> LoginRequest {
        LoginRequest {
            principal: self.claims.principal.clone(),
            role: self.claims.role.clone(),
            local: self.origin.is_local(),
            device_fingerprint: self.claims.device.clone(),
            source_ip: self.source_ip.clone(),
        }
    }
}

/// What islanding did to the sessions.
#[derive(Debug, Clone, Default)]
pub struct IslandingReport {
    /// Session ids now `READ_ONLY`.
    pub read_only: Vec<String>,
    /// Session ids ended (remote sessions and API tokens).
    pub ended: Vec<String>,
    /// One `security.audit.v1` event per session changed, in id order.
    pub audit: Vec<Value>,
}

/// C-5 (#376): a session as the console shows it. Never holds a token or credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleView {
    /// CONTROL (true) or VIEW ONLY (false).
    pub control: bool,
    /// Why: `SIGNED_IN` or `COSIGN_GRANT` with control; otherwise the refusal, e.g.
    /// `NOT_SIGNED_IN`, `EDGE_ISOLATED`, `SIGN_IN_AGAIN`, `TOKEN_EXPIRED`.
    pub reason: &'static str,
    /// Whether a sign-in at the core can be tried now (never while isolated: no cached logins).
    pub can_sign_in: bool,
    /// With control: when it ends (Unix seconds).
    pub expires_at: Option<u64>,
}

/// The edge's sessions.
#[derive(Debug)]
pub struct EdgeSessions {
    edge_node: String,
    check: CoreTokenCheck,
    link: LinkState,
    /// When the edge last went isolated (Unix seconds). A sign-in that restores control
    /// after rejoining must be newer than this (A-8).
    isolated_at: Option<u64>,
    sessions: BTreeMap<String, Session>,
    /// A-5a: the co-sign desk. Without one, no grant is ever given (fail closed).
    cosign: Option<CoSign>,
    /// Grants made while isolated, by principal.
    grants: BTreeMap<String, Grant>,
    /// A-5b: every grant (and renewal) of this isolation, with who received it, for the
    /// review flags raised on reconnect.
    grant_log: Vec<(Grant, LoginRequest)>,
    /// A-7a: the core's signed revocation lists, checked at the edge (A-6).
    revocations: Option<RevocationGuard>,
    /// A-9b: the security log cannot be written. No new control until it can (fail closed).
    audit_down: bool,
    /// A-7a: set on rejoin; cleared once a list signed after the cut is applied.
    sync_pending: bool,
    /// A-7a: control actions allowed while isolated: (principal, Unix seconds, action).
    isolated_actions: Vec<IsolatedAction>,
    /// When the edge last rejoined (A-7b: the isolation window in the P1).
    rejoined_at: Option<u64>,
    /// A-11: the site this edge serves. Unset: no control action is allowed (fail closed).
    site: Option<String>,
    /// HZ-3: per-person counts of track overrides, against the (signed) thresholds.
    insider: InsiderWatch,
    /// HZ-3: P1 alerts raised and not yet taken by the node ([`EdgeSessions::take_alerts`]).
    alerts: Vec<Value>,
}

/// One control action taken under an isolated grant, with both cards that allowed it.
#[derive(Debug, Clone)]
struct IsolatedAction {
    principal: String,
    at: u64,
    action: String,
    operator_serial: String,
    supervisor: String,
    supervisor_serial: String,
}

/// What applying a revocation list did (A-7a).
#[derive(Debug, Clone)]
pub struct RevocationReport {
    /// The list's sequence number, or the indicator it was refused with.
    pub result: Result<u64, String>,
    /// Whether the edge may now accept non-local sessions and replay telemetry.
    pub synced: bool,
    /// Sessions ended because their person is revoked.
    pub ended: Vec<String>,
    /// Actions taken while isolated by a now-revoked person: (principal, Unix seconds, action).
    pub flagged: Vec<(String, u64, String)>,
    /// P1 alerts for Security Operations, one per revoked person who acted while isolated.
    pub alerts: Vec<Value>,
    /// `security.audit.v1` events, in order.
    pub audit: Vec<Value>,
}

impl EdgeSessions {
    pub fn new(edge_node: &str, check: CoreTokenCheck) -> Self {
        Self {
            edge_node: edge_node.into(),
            check,
            link: LinkState::Connected,
            isolated_at: None,
            sessions: BTreeMap::new(),
            cosign: None,
            grants: BTreeMap::new(),
            grant_log: Vec::new(),
            revocations: None,
            audit_down: false,
            sync_pending: false,
            isolated_actions: Vec::new(),
            rejoined_at: None,
            site: None,
            insider: InsiderWatch::default(),
            alerts: Vec::new(),
        }
    }

    /// HZ-3: the insider thresholds (Q5 by default; from the node's signed configuration).
    pub fn with_insider(mut self, thresholds: Thresholds) -> Self {
        self.insider = InsiderWatch::new(thresholds);
        self
    }

    /// HZ-3: the thresholds in force.
    pub fn insider_thresholds(&self) -> &Thresholds {
        self.insider.thresholds()
    }

    /// HZ-3: P1 alerts raised since the last call, oldest first. Each is also in the audit
    /// event of the action that raised it, so dropping one here cannot hide it.
    pub fn take_alerts(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.alerts)
    }

    /// HZ-3: one P1, for Security Operations and ATC Shift Supervisors.
    fn raise_insider_p1(&mut self, who: &LoginRequest, reason: &str, detail: Value) -> String {
        let mut alert = json!({
            "priority": "P1",
            "to": ["SECURITY_OPERATIONS", "ATC_SHIFT_SUPERVISOR"],
            "edge": self.edge_node,
            "principal": who.principal,
            "role": who.role,
            "reason": reason,
        });
        if let (Some(a), Some(d)) = (alert.as_object_mut(), detail.as_object()) {
            a.extend(d.clone());
        }
        let text = format!("P1_RAISED {alert}");
        self.alerts.push(alert);
        text
    }

    /// A-11: the site this edge serves (from its signed site configuration). Control actions
    /// are decided by `nexus_security::authz` against it: without it, none is allowed.
    pub fn with_site(mut self, site: &str) -> Self {
        self.site = Some(site.to_string());
        self
    }

    /// Adds the core's revocation lists (A-6) to this edge (A-7a).
    pub fn with_revocations(mut self, guard: RevocationGuard) -> Self {
        self.revocations = Some(guard);
        self
    }

    /// Whether telemetry replay may start: connected, and revocations applied since rejoining.
    pub fn may_replay(&self) -> bool {
        self.link == LinkState::Connected && !self.sync_pending
    }

    /// Applies a signed revocation list from the core (A-6 format). Connected: ends revoked
    /// sessions at once (A-6). After rejoining: this is the step that must come first (A-7a).
    pub fn apply_revocations(&mut self, wire: &[u8], now: SystemTime) -> RevocationReport {
        let mut report = RevocationReport {
            result: Err("REVOCATION_GUARD_MISSING".into()),
            synced: !self.sync_pending,
            ended: vec![],
            flagged: vec![],
            alerts: vec![],
            audit: vec![],
        };
        let Some(guard) = self.revocations.as_mut() else {
            return report;
        };
        let applied = guard.apply(wire, now);
        report.audit.extend(applied.audit);
        match applied.result {
            Ok(seq) => report.result = Ok(seq),
            Err(r) => {
                report.result = Err(r.indicator().into());
                return report;
            }
        }
        let issued_at = guard.held_list().map(|l| l.issued_at).unwrap_or(0);
        // A list signed before the cut cannot know what was revoked while cut off.
        if self.sync_pending && self.isolated_at.is_some_and(|t| issued_at < t) {
            report.result = Err("REVOCATION_LIST_PREDATES_RECONNECT".into());
        }
        // End revoked people's sessions, whatever the link state.
        let guard = self.revocations.as_ref().expect("checked above");
        let revoked: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| guard.is_revoked(&s.claims.principal, ""))
            .map(|(id, _)| id.clone())
            .collect();
        for id in revoked {
            let s = self.sessions.remove(&id).expect("listed above");
            report.audit.push(audit_event(
                &s.actor(),
                "SESSION_END",
                &format!("edge/{}/session/{id}", self.edge_node),
                Decision::Quarantine,
                &["CREDENTIAL_REVOKED"],
                "SESSION_ENDED",
                now,
            ));
            self.grants.remove(&s.claims.principal);
            report.ended.push(id);
        }
        if report.result.is_err() {
            return report;
        }
        // Flag what was done while isolated under a credential now revoked: the operator's
        // person or card, or the supervisor's person or card that co-signed it (A-7b).
        let window = json!({"from": self.isolated_at, "to": self.rejoined_at});
        let mut by_person: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for a in std::mem::take(&mut self.isolated_actions) {
            let op = guard.is_revoked(&a.principal, &a.operator_serial);
            let sup = guard.is_revoked(&a.supervisor, &a.supervisor_serial);
            if !op && !sup {
                continue;
            }
            let actor = LoginRequest {
                principal: a.principal.clone(),
                role: "unknown".into(),
                local: true,
                device_fingerprint: "unknown".into(),
                source_ip: "unknown".into(),
            };
            let whose = if op {
                "OPERATOR_REVOKED"
            } else {
                "COSIGNER_REVOKED"
            };
            report.audit.push(audit_event(
                &actor,
                &a.action,
                &format!("edge/{}/control", self.edge_node),
                Decision::Quarantine,
                &["REVOKED_WHILE_ISOLATED", whose],
                &format!(
                    "ACTION_FLAGGED_FOR_REVIEW taken_at={}; co-signed by {}",
                    a.at, a.supervisor
                ),
                now,
            ));
            let entry = json!({"action": a.action, "at": a.at, "by": a.principal,
                "cosigned_by": a.supervisor});
            for (revoked, card) in [
                (op, (&a.principal, &a.operator_serial)),
                (sup, (&a.supervisor, &a.supervisor_serial)),
            ] {
                if revoked {
                    by_person
                        .entry(format!("{}|{}", card.0, card.1))
                        .or_default()
                        .push(entry.clone());
                }
            }
            report.flagged.push((a.principal, a.at, a.action));
        }
        for (key, actions) in by_person {
            let (who, serial) = key.split_once('|').unwrap_or((&key, ""));
            let alert = json!({
                "priority": "P1",
                "to": "SECURITY_OPERATIONS",
                "edge": self.edge_node,
                "principal": who,
                "card_serial": serial,
                "reason": "REVOKED_WHILE_ISOLATED",
                "isolation": window,
                "actions": actions.len(),
                "flagged": actions,
            });
            // The alert itself goes into the tamper-proof log (A-7b): nobody can quietly drop it.
            let actor = LoginRequest {
                principal: who.into(),
                role: "unknown".into(),
                local: false,
                device_fingerprint: "unknown".into(),
                source_ip: "unknown".into(),
            };
            report.audit.push(audit_event(
                &actor,
                "P1_ALERT",
                &format!("edge/{}/alerts", self.edge_node),
                Decision::Quarantine,
                &["REVOKED_WHILE_ISOLATED", "P1_SECURITY_OPERATIONS"],
                &format!("P1_RAISED {alert}"),
                now,
            ));
            report.alerts.push(alert);
        }
        if self.link == LinkState::Connected {
            self.sync_pending = false;
        }
        report.synced = !self.sync_pending;
        report
    }

    /// A-9b: whether the security log can be written. While it cannot, every control action
    /// and every co-sign is refused with `AUDIT_LOG_UNAVAILABLE`; viewing is not affected.
    pub fn set_audit_available(&mut self, available: bool) {
        self.audit_down = !available;
    }

    /// Whether control is blocked because the security log cannot be written (A-9b).
    pub fn audit_available(&self) -> bool {
        !self.audit_down
    }

    /// Adds the two-person co-sign desk (A-5a).
    pub fn with_cosign(mut self, desk: CoSign) -> Self {
        self.cosign = Some(desk);
        self
    }

    /// A single-use challenge for both cards to sign. `None` if this edge has no co-sign desk.
    pub fn cosign_challenge(&mut self, now: SystemTime) -> Option<[u8; 32]> {
        self.cosign.as_mut().map(|d| d.challenge(now))
    }

    /// The two-person co-sign while isolated (A-5a). Grants control for ≤ 15 minutes or
    /// refuses with `TWO_PERSON_CHECK_FAILED` and the reason. Always audited.
    pub fn grant_control(
        &mut self,
        session_id: &str,
        req: &CoSignRequest<'_>,
        now: SystemTime,
    ) -> (Decision, Value) {
        let resource = format!("edge/{}/control-grant", self.edge_node);
        let actor = match self.sessions.get(session_id) {
            Some(s) => s.actor(),
            None => LoginRequest {
                principal: "unknown".into(),
                role: "unknown".into(),
                local: req.operator_on_site,
                device_fingerprint: "unknown".into(),
                source_ip: "unknown".into(),
            },
        };
        // A-5b: name both people in every event. The co-signer's name is only what their
        // certificate claims; it is never used to decide anything.
        let claimed = req
            .supervisor_cert
            .and_then(nexus_signin::claimed_common_name)
            .unwrap_or_else(|| "none".into());
        let refused_text = format!("CONTROL_REFUSED; co-signer claimed: {claimed}");
        let refusal = |ind: &str| {
            let ev = audit_event(
                &actor,
                "CONTROL_GRANT",
                &resource,
                Decision::Deny,
                &["TWO_PERSON_CHECK_FAILED", ind],
                &refused_text,
                now,
            );
            (Decision::Deny, ev)
        };
        let Some(s) = self.sessions.get(session_id) else {
            return refusal("NO_SESSION");
        };
        if self.audit_down {
            return refusal("AUDIT_LOG_UNAVAILABLE");
        }
        if self.link != LinkState::Isolated {
            return refusal("EDGE_CONNECTED");
        }
        if !s.origin.is_local() {
            return refusal("OPERATOR_NOT_ON_SITE");
        }
        let principal = s.claims.principal.clone();
        let edge = self.edge_node.clone();
        let Some(desk) = self.cosign.as_mut() else {
            return refusal("COSIGN_UNAVAILABLE");
        };
        match desk.check(&edge, &principal, req, now) {
            Ok(grant) => {
                // A-5b: renewing needs this same full co-sign; there is no other way to extend.
                let renewal = self.grants.contains_key(&principal);
                let mut response = cosign::grant_response(&grant, now);
                if renewal {
                    response = response.replacen("CONTROL_GRANTED", "CONTROL_RENEWED", 1);
                }
                let ev = audit_event(
                    &actor,
                    "CONTROL_GRANT",
                    &resource,
                    Decision::Allow,
                    &[],
                    &response,
                    now,
                );
                self.grant_log.push((grant.clone(), actor.clone()));
                self.grants.insert(principal, grant);
                (Decision::Allow, ev)
            }
            Err(ind) => refusal(ind),
        }
    }

    pub fn link(&self) -> LinkState {
        self.link
    }

    fn resource(&self, id: &str) -> String {
        format!("edge/{}/session/{id}", self.edge_node)
    }

    /// Opens a session from a core token. Refused while isolated or if the token fails.
    pub fn open(
        &mut self,
        session_id: &str,
        token: &str,
        device_id: &str,
        origin: Origin,
        source_ip: &str,
        now: SystemTime,
    ) -> (Decision, Value) {
        let unknown = LoginRequest {
            principal: "unknown".into(),
            role: "unknown".into(),
            local: origin.is_local(),
            device_fingerprint: device_id.into(),
            source_ip: source_ip.into(),
        };
        let resource = self.resource(session_id);
        let refuse = |actor: &LoginRequest, ind: &str| {
            let ev = audit_event(
                actor,
                "SESSION_OPEN",
                &resource,
                Decision::Deny,
                &[ind],
                "SESSION_REFUSED",
                now,
            );
            (Decision::Deny, ev)
        };
        if self.link == LinkState::Isolated {
            let ind = if origin.is_local() {
                "NO_CACHED_LOGIN"
            } else {
                "EDGE_ISOLATED_REMOTE"
            };
            return refuse(&unknown, ind);
        }
        if self.sync_pending && !origin.is_local() {
            return refuse(&unknown, "REVOCATIONS_NOT_YET_APPLIED");
        }
        let claims = match self.check.verify(token, device_id, now) {
            Ok(c) => c,
            Err(r) => return refuse(&unknown, r.indicator()),
        };
        // A-10 (TC-4.4-04): a token issued before its holder was revoked is still in date for
        // up to 15 minutes. The held revocation list ends that: every reuse is refused.
        if self
            .revocations
            .as_ref()
            .is_some_and(|g| g.is_revoked(&claims.principal, ""))
        {
            let who = LoginRequest {
                principal: claims.principal.clone(),
                ..unknown.clone()
            };
            return refuse(&who, "CREDENTIAL_REVOKED");
        }
        // A-8: an existing session id is only taken over by its own person, with a sign-in
        // made after the edge was last cut off (and not the token it already holds).
        let mut action = "SESSION_OPEN";
        if let Some(old) = self.sessions.get(session_id) {
            let fresh = self.isolated_at.is_none_or(|t| claims.issued_at >= t)
                && claims.token_id != old.claims.token_id;
            // The same person with a new sign-in may also renew a session that has control.
            let ind = if old.claims.principal != claims.principal {
                Some("SESSION_ID_IN_USE")
            } else if !fresh {
                Some("SIGN_IN_NOT_NEW")
            } else {
                None
            };
            if let Some(ind) = ind {
                let actor = LoginRequest {
                    principal: claims.principal.clone(),
                    role: claims.role.clone(),
                    local: origin.is_local(),
                    device_fingerprint: claims.device.clone(),
                    source_ip: source_ip.into(),
                };
                return refuse(&actor, ind);
            }
            action = "SESSION_REAUTHENTICATED";
        }
        let s = Session {
            claims,
            origin,
            source_ip: source_ip.into(),
            mode: Mode::Control,
        };
        let ev = audit_event(
            &s.actor(),
            action,
            &resource,
            Decision::Allow,
            &[],
            "NONE",
            now,
        );
        self.sessions.insert(session_id.into(), s);
        (Decision::Allow, ev)
    }

    /// The edge lost the core (E-4). Every console session goes `READ_ONLY`; remote sessions
    /// and API tokens end. Calling it again while already isolated changes nothing.
    pub fn islanded(&mut self, now: SystemTime) -> IslandingReport {
        let mut report = IslandingReport::default();
        if self.link == LinkState::Isolated {
            return report;
        }
        self.link = LinkState::Isolated;
        self.isolated_at = Some(unix(now));
        self.grants.clear();
        self.grant_log.clear();
        self.isolated_actions.clear();
        let ids: Vec<String> = self.sessions.keys().cloned().collect();
        for id in ids {
            let resource = self.resource(&id);
            let s = &self.sessions[&id];
            if s.origin.is_local() {
                let ev = audit_event(
                    &s.actor(),
                    "SESSION_MODE_CHANGE",
                    &resource,
                    Decision::Deny,
                    &["EDGE_ISOLATED"],
                    "SESSION_READ_ONLY",
                    now,
                );
                self.sessions.get_mut(&id).expect("listed").mode = Mode::ReadOnly;
                report.read_only.push(id);
                report.audit.push(ev);
            } else {
                let ind = match s.origin {
                    Origin::Api => "EDGE_ISOLATED_API_TOKEN",
                    _ => "EDGE_ISOLATED_REMOTE",
                };
                let ev = audit_event(
                    &s.actor(),
                    "SESSION_END",
                    &resource,
                    Decision::Deny,
                    &[ind],
                    "SESSION_ENDED",
                    now,
                );
                self.sessions.remove(&id);
                report.ended.push(id);
                report.audit.push(ev);
            }
        }
        report
    }

    /// The edge is back in touch with the core. **No session regains control here**: that
    /// needs a fresh sign-in at the core (A-8), passed to [`EdgeSessions::open`] with the
    /// same session id.
    ///
    /// Returns one review flag per grant made during the isolation (A-5b, feeds A-7b).
    pub fn rejoined(&mut self, now: SystemTime) -> Vec<Value> {
        if self.link == LinkState::Isolated {
            // A-7a: revocations first. Only meaningful if this edge receives lists.
            self.sync_pending = self.revocations.is_some();
        }
        self.link = LinkState::Connected;
        self.rejoined_at = Some(unix(now));
        // Isolated grants end with isolation; control now needs a new core sign-in (A-8).
        self.grants.clear();
        let resource = format!("edge/{}/control-grant", self.edge_node);
        std::mem::take(&mut self.grant_log)
            .into_iter()
            .map(|(g, actor)| {
                audit_event(
                    &actor,
                    "CONTROL_GRANT_REVIEW",
                    &resource,
                    Decision::Allow,
                    &["ISOLATED_GRANT_REVIEW"],
                    &format!(
                        "FLAGGED_FOR_REVIEW; co-signed by {}; expires_at={}",
                        g.supervisor, g.expires_at
                    ),
                    now,
                )
            })
            .collect()
    }

    /// Ends every grant that has run out (A-5b). Its session is read-only again at once; each
    /// expiry is audited with both people. Call it on every tick.
    pub fn expire_grants(&mut self, now: SystemTime) -> Vec<Value> {
        let t = unix(now);
        let done: Vec<String> = self
            .grants
            .iter()
            .filter(|(_, g)| t >= g.expires_at)
            .map(|(p, _)| p.clone())
            .collect();
        let resource = format!("edge/{}/control-grant", self.edge_node);
        let mut out = vec![];
        for p in done {
            let g = self.grants.remove(&p).expect("listed above");
            let actor = self
                .grant_log
                .iter()
                .rev()
                .find(|(lg, _)| lg.principal == p)
                .map(|(_, a)| a.clone())
                .unwrap_or_else(|| LoginRequest {
                    principal: p.clone(),
                    role: "unknown".into(),
                    local: true,
                    device_fingerprint: "unknown".into(),
                    source_ip: "unknown".into(),
                });
            out.push(audit_event(
                &actor,
                "CONTROL_GRANT_EXPIRED",
                &resource,
                Decision::Deny,
                &["GRANT_EXPIRED"],
                &format!("SESSION_READ_ONLY; co-signed by {}", g.supervisor),
                now,
            ));
        }
        out
    }

    /// The session's mode, or `None` if there is no such session.
    pub fn mode(&self, session_id: &str) -> Option<Mode> {
        self.sessions.get(session_id).map(|s| s.mode)
    }

    /// Seeing never stops: any open session may view the air picture.
    pub fn can_view(&self, session_id: &str) -> bool {
        self.sessions.contains_key(session_id)
    }

    /// Number of open sessions.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// The one rule for control, used by [`EdgeSessions::control`] and
    /// [`EdgeSessions::console_view`] alike: (under an isolated co-sign grant, refusal).
    fn control_refusal(&self, s: &Session, now: SystemTime) -> (bool, Option<&'static str>) {
        let isolated_grant = self.link == LinkState::Isolated
            && match (self.grants.get(&s.claims.principal), &self.cosign) {
                (Some(g), Some(desk)) => {
                    desk.grant_valid(g, &self.edge_node, &s.claims.principal, now)
                }
                _ => false,
            };
        let refusal = if self.audit_down {
            // A-9b: an action that cannot be recorded is not taken.
            Some("AUDIT_LOG_UNAVAILABLE")
        } else if isolated_grant {
            None
        } else if self.link == LinkState::Isolated && self.grants.contains_key(&s.claims.principal)
        {
            Some("GRANT_EXPIRED")
        } else if s.mode != Mode::Control {
            Some("SESSION_READ_ONLY")
        } else if self.link == LinkState::Isolated {
            Some("EDGE_ISOLATED")
        } else if unix(now) >= s.claims.expires_at {
            Some("TOKEN_EXPIRED")
        } else {
            None
        };
        (isolated_grant, refusal)
    }

    /// C-5 (#376): what the console shows for `session_id` at `now`: CONTROL only when a
    /// control action would be allowed right now (the same rule as [`EdgeSessions::control`]),
    /// otherwise VIEW ONLY with the reason. Reads only; audits nothing; holds no token.
    pub fn console_view(&self, session_id: &str, now: SystemTime) -> ConsoleView {
        let can_sign_in = self.link != LinkState::Isolated;
        let Some(s) = self.sessions.get(session_id) else {
            return ConsoleView {
                control: false,
                reason: "NOT_SIGNED_IN",
                can_sign_in,
                expires_at: None,
            };
        };
        let (isolated_grant, refusal) = self.control_refusal(s, now);
        let reason = match refusal {
            None if isolated_grant => "COSIGN_GRANT",
            None => "SIGNED_IN",
            // Read-only after islanding: while cut off it is the isolation; once rejoined the
            // operator must sign in again at the core (A-8).
            Some("SESSION_READ_ONLY") if self.link == LinkState::Isolated => "EDGE_ISOLATED",
            Some("SESSION_READ_ONLY") => "SIGN_IN_AGAIN",
            Some(r) => r,
        };
        // Control lasts until the sign-in's token ends, or under a co-sign until the grant does.
        let until = match self.grants.get(&s.claims.principal) {
            Some(g) if isolated_grant => g.expires_at,
            _ => s.claims.expires_at,
        };
        ConsoleView {
            control: refusal.is_none(),
            reason,
            can_sign_in,
            expires_at: refusal.is_none().then_some(until),
        }
    }

    /// Decides a control action (e.g. `TRACK_OVERRIDE`) for a session.
    pub fn control(
        &mut self,
        session_id: &str,
        action: &str,
        now: SystemTime,
    ) -> (Decision, Value) {
        let resource = format!("edge/{}/control", self.edge_node);
        let Some(s) = self.sessions.get(session_id) else {
            let actor = LoginRequest {
                principal: "unknown".into(),
                role: "unknown".into(),
                local: false,
                device_fingerprint: "unknown".into(),
                source_ip: "unknown".into(),
            };
            let ev = audit_event(
                &actor,
                action,
                &resource,
                Decision::Deny,
                &["NO_SESSION"],
                "ACTION_REFUSED",
                now,
            );
            return (Decision::Deny, ev);
        };
        let (isolated_grant, refusal) = self.control_refusal(s, now);
        // A-11: and the role, action and site rule (default deny; FR-3.1, Q4).
        let refusal = refusal.or_else(|| {
            let id = authz::Identity {
                principal: s.claims.principal.clone(),
                role: s.claims.role.clone(),
                site: s.claims.site.clone(),
            };
            authz::authorize(&id, action, self.site.as_deref())
                .err()
                .map(authz::Refusal::indicator)
        });
        let actor = s.actor();
        let principal = s.claims.principal.clone();
        let (decision, inds, response): (Decision, Vec<&str>, String) = match refusal {
            Some(r) => (Decision::Deny, vec![r], "ACTION_REFUSED".into()),
            // HZ-3: allowed for this role at this site, but a push needs both cards: this path
            // has only one. Refused, flagged and a P1 (Q5: any push without a co-sign).
            None if action == authz::Action::ConfigPush.as_str() => {
                let p1 = self.raise_insider_p1(
                    &actor,
                    "CONFIG_PUSH_NOT_COSIGNED",
                    json!({"why": "NO_COSIGN"}),
                );
                (
                    Decision::Deny,
                    vec![
                        "CONFIG_PUSH_NOT_COSIGNED",
                        "TWO_PERSON_CHECK_FAILED",
                        "P1_SECURITY_OPERATIONS",
                    ],
                    format!("ACTION_REFUSED; {p1}"),
                )
            }
            None => {
                match authz::Action::parse(action).filter(|a| insider::counts_as_override(*a)) {
                    Some(_) => {
                        let c = self.insider.track_override(&principal, unix_ms(now));
                        let window_s = self.insider.thresholds().window_s;
                        if c.raise_p1 {
                            let p1 = self.raise_insider_p1(
                                &actor,
                                "BULK_TRACK_OVERRIDE",
                                json!({"count": c.in_window, "window_s": window_s}),
                            );
                            (
                                Decision::Allow,
                                vec!["BULK_TRACK_OVERRIDE", "P1_SECURITY_OPERATIONS"],
                                p1,
                            )
                        } else if c.flagged {
                            (
                                Decision::Allow,
                                vec!["BULK_TRACK_OVERRIDE"],
                                format!("FLAGGED {} track overrides in {window_s} s", c.in_window),
                            )
                        } else {
                            (Decision::Allow, vec![], "NONE".into())
                        }
                    }
                    None => (Decision::Allow, vec![], "NONE".into()),
                }
            }
        };
        let ev = audit_event(&actor, action, &resource, decision, &inds, &response, now);
        let Some(s) = self.sessions.get(session_id) else {
            return (decision, ev);
        };
        if isolated_grant && decision == Decision::Allow {
            let who = s.claims.principal.clone();
            let g = self.grants.get(&who).expect("isolated_grant checked it");
            self.isolated_actions.push(IsolatedAction {
                principal: who.clone(),
                at: unix(now),
                action: action.into(),
                operator_serial: g.operator_serial.clone(),
                supervisor: g.supervisor.clone(),
                supervisor_serial: g.supervisor_serial.clone(),
            });
        }
        (decision, ev)
    }

    /// HZ-3: a configuration push with its two-person co-sign. The same rule as any control
    /// action first (session, connection, role and site); then both cards. Anything short of a
    /// valid co-sign is refused, flagged and raises a P1. Always audited, naming both people.
    pub fn config_push(
        &mut self,
        session_id: &str,
        req: &ConfigCoSign<'_>,
        now: SystemTime,
    ) -> (Decision, Value) {
        let action = authz::Action::ConfigPush.as_str();
        let resource = format!("edge/{}/config/{}", self.edge_node, req.config_digest);
        let Some(s) = self.sessions.get(session_id) else {
            return self.control(session_id, action, now);
        };
        let actor = s.actor();
        let (_, refusal) = self.control_refusal(s, now);
        let refusal = refusal.or_else(|| {
            let id = authz::Identity {
                principal: s.claims.principal.clone(),
                role: s.claims.role.clone(),
                site: s.claims.site.clone(),
            };
            authz::authorize(&id, action, self.site.as_deref())
                .err()
                .map(authz::Refusal::indicator)
        });
        if let Some(r) = refusal {
            // Not someone who may push here at all: refused as any control action (A-11).
            let ev = audit_event(
                &actor,
                action,
                &resource,
                Decision::Deny,
                &[r],
                "ACTION_REFUSED",
                now,
            );
            return (Decision::Deny, ev);
        }
        let principal = s.claims.principal.clone();
        let edge = self.edge_node.clone();
        let checked = match self.cosign.as_mut() {
            Some(desk) => desk.check_config(&edge, &principal, req, now),
            None => Err("COSIGN_UNAVAILABLE"),
        };
        match checked {
            Ok(ok) => {
                let ev = audit_event(
                    &actor,
                    action,
                    &resource,
                    Decision::Allow,
                    &[],
                    &format!(
                        "CONFIG_PUSHED {}; co-signed by {} (card {}); pushed with card {}",
                        req.config_digest, ok.cosigner, ok.cosigner_serial, ok.requester_serial
                    ),
                    now,
                );
                (Decision::Allow, ev)
            }
            Err(why) => {
                let claimed = req
                    .cosigner_cert
                    .and_then(nexus_signin::claimed_common_name)
                    .unwrap_or_else(|| "none".into());
                let p1 = self.raise_insider_p1(
                    &actor,
                    "CONFIG_PUSH_NOT_COSIGNED",
                    json!({"why": why, "config_digest": req.config_digest,
                           "cosigner_claimed": claimed}),
                );
                let ev = audit_event(
                    &actor,
                    action,
                    &resource,
                    Decision::Deny,
                    &[
                        "CONFIG_PUSH_NOT_COSIGNED",
                        "TWO_PERSON_CHECK_FAILED",
                        why,
                        "P1_SECURITY_OPERATIONS",
                    ],
                    &format!("ACTION_REFUSED; co-signer claimed: {claimed}; {p1}"),
                    now,
                );
                (Decision::Deny, ev)
            }
        }
    }
}

/// A P-256 key from the key store's public key (DER OCTET STRING or bare SEC1 point).
/// Only the exact DER form is unwrapped (see A-6's 1-in-256 fix).
pub(crate) fn point_key(public_key: &[u8]) -> Result<VerifyingKey, String> {
    let point = match public_key {
        [0x04, 0x41, rest @ ..] if rest.len() == 65 && rest[0] == 0x04 => rest,
        p => p,
    };
    VerifyingKey::from_sec1_bytes(point).map_err(|_| "public key is not a P-256 point".to_string())
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Lowercase hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
