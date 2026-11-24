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
//! * Seeing never stops: every open session, read-only included, can view.
//! * Rejoining the core changes no mode. Sessions stay `READ_ONLY` until the operator signs
//!   in again at the core (A-8, #35): a **new** token for the same person, issued after the
//!   edge was cut off. Re-presenting an older token, or another person's, restores nothing.
//! * Every open, refusal, mode change, end and control attempt returns a
//!   `security.audit.v1` event.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use nexus_security::access::{audit_event, Decision, LinkState, LoginRequest};
use nexus_security::MAX_GRANT_SECONDS;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::Value;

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
        let point = match core_public_key {
            [0x04, 0x41, rest @ ..] if rest.len() == 65 && rest[0] == 0x04 => rest,
            p => p,
        };
        let core_key = VerifyingKey::from_sec1_bytes(point)
            .map_err(|_| "core public key is not a P-256 point".to_string())?;
        Ok(Self { core_key })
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
}

impl EdgeSessions {
    pub fn new(edge_node: &str, check: CoreTokenCheck) -> Self {
        Self {
            edge_node: edge_node.into(),
            check,
            link: LinkState::Connected,
            isolated_at: None,
            sessions: BTreeMap::new(),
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
        let claims = match self.check.verify(token, device_id, now) {
            Ok(c) => c,
            Err(r) => return refuse(&unknown, r.indicator()),
        };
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
    pub fn rejoined(&mut self) {
        self.link = LinkState::Connected;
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

    /// Decides a control action (e.g. `TRACK_OVERRIDE`) for a session.
    pub fn control(&self, session_id: &str, action: &str, now: SystemTime) -> (Decision, Value) {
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
        let refusal = if s.mode != Mode::Control {
            Some("SESSION_READ_ONLY")
        } else if self.link == LinkState::Isolated {
            Some("EDGE_ISOLATED")
        } else if unix(now) >= s.claims.expires_at {
            Some("TOKEN_EXPIRED")
        } else {
            None
        };
        let (decision, inds, response): (Decision, Vec<&str>, &str) = match refusal {
            Some(r) => (Decision::Deny, vec![r], "ACTION_REFUSED"),
            None => (Decision::Allow, vec![], "NONE"),
        };
        let ev = audit_event(
            &s.actor(),
            action,
            &resource,
            decision,
            &inds,
            response,
            now,
        );
        (decision, ev)
    }
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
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
