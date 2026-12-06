//! The operator console, served **only over mutual TLS** from the node (C-1, #213; FR-4.1,
//! ADR-001, Design Principle 1).
//!
//! ```text
//!   kiosk browser ──TLS 1.2/1.3──► console server (on the node)
//!     │                               ├─ no client certificate ........ handshake refused, nothing sent
//!     │                               ├─ not from our CA / expired ..... refused
//!     │                               ├─ revoked, or the CRL is stale .. refused (ADR-006)
//!     │                               ├─ test-CA card in a normal build  refused (E-1)
//!     │                               └─ valid card ─► GET / , /app.js , /theme.css  (nothing else)
//!     │                                   GET /tracks → the node's newest air picture (C-2)
//!     └─ every reply: no-store, strict CSP, no cookies; "/" also clears site data, so no
//!        login, token or cache from one session is there for the next
//! ```
//!
//! C-2: `/tracks` is read-only. C-3 (#215): the one request that is not a read is
//! `POST /alerts/<id>/ack` ("I've seen it"), approved by the Product Owner on 2026-11-28
//! (option A). It changes no track, setting or control. The operator's name comes from their
//! card (the client certificate's common name), never from the request, and the node decides
//! and audits every acknowledgment. Every other POST, and every other method, is refused.
//!
//! C-5 (#376): sign-in and session state. `GET /session` is this card holder's CONTROL or
//! VIEW ONLY, decided by the node; `POST /signin` (the console's header, no body) asks the node
//! to sign the card holder in at the core. The name is the card's, from the handshake. The
//! session lives on the node; the browser gets a state and a reason code, never a token, and no
//! cookie, so there is nothing about a login to cache (Principle 1, TC-4.1-05 console side).
//!
//! ```text
//!   GET /session  ─► {"card":"Test Operator 01","state":"CONTROL"|"VIEW_ONLY","reason":"…",
//!                     "can_sign_in":true|false,"expires_in_s":899|null}
//!   POST /signin  ─► node: sign in at the core ─► {"decision":"ALLOW"|"DENY","reason":"…",
//!                                                  "session":{…as above…}}
//!   no sign-in on this node, unknown reason, anything odd ─► VIEW_ONLY (fail closed)
//! ```
//!
//! C-7 (#378): failover controls. `GET /failover` is the core's failover state for the panel,
//! with whether this card holder may act. `POST /failover/now` ("Fail over now", CORE-4) and
//! `POST /failover/failback` (approve failback, CORE-5) are single actions, sent like an
//! acknowledgment (the console's header, no body). The name AND the role come from the card
//! (common name and organisational unit), never from the request; every request reaches the
//! core, which allows only a shift supervisor and audits each one, allowed or refused, by name.
//!
//! ```text
//!   card OU "supervisor" ─► ATC_SHIFT_SUPERVISOR ─► core may allow
//!   any other card ───────► its own role ────────► core refuses NOT_SUPERVISOR, audited
//! ```
//!
//! C-6 (#377): the isolated co-sign. While the site is cut off, `/session` also carries
//! `"cosign"`: the open request, who asked and who co-signed (names from verified cards), the
//! seconds left for it, and which one step the card in the reader may take. Three POSTs, each
//! sent like the sign-in (the console's header, no body), each taken by the card in the
//! handshake: the node gets its name AND its certificate, never anything from the request.
//!
//! ```text
//!   POST /cosign/request  operator's card    ─► node: open a request (≤ 60 s)
//!   POST /cosign/approve  supervisor's card  ─► node: a different person, a supervisor; card signs
//!   POST /cosign/confirm  operator's card    ─► node: card signs; A-5a grants ≤ 15 min or refuses
//!   each ─► {"decision","reason","session":{…as /session, with "cosign"…}}   no token, no cookie
//! ```
//!
//! Plain Rust over `std` sockets: one thread per connection, a tiny GET-only responder for three
//! fixed files. There is no general web server here to misconfigure.

use std::collections::HashMap;
use std::fmt;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    DigitallySignedStruct, DistinguishedName, RootCertStore, ServerConfig, ServerConnection,
    SignatureScheme, StreamOwned,
};

/// The only files the console has, with their content types.
pub const FILES: [(&str, &str); 3] = [
    ("index.html", "text/html; charset=utf-8"),
    ("app.js", "text/javascript; charset=utf-8"),
    ("theme.css", "text/css; charset=utf-8"),
];

/// No script, style or connection from anywhere but this node; no inline code; no frames.
pub const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
                       connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Longest request head read before the connection is dropped.
const MAX_HEAD: usize = 8 * 1024;
/// A client that stalls longer than this is dropped.
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Why the server would not start. It never starts half-configured (fail closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupError {
    /// A setting or file is missing or unreadable.
    Missing(String),
    /// A certificate, key or revocation list could not be used.
    Bad(String),
}

impl fmt::Display for SetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(what) => write!(f, "console server not configured: {what}"),
            Self::Bad(what) => write!(f, "console server refused its settings: {what}"),
        }
    }
}

impl std::error::Error for SetupError {}

fn bad(what: &str) -> impl Fn(rustls::pki_types::pem::Error) -> SetupError + '_ {
    move |e| SetupError::Bad(format!("{what}: {e}"))
}

/// Builds the TLS settings: TLS 1.2 and 1.3 (ring), client certificate **required**, checked
/// against `ca_pem`, the revocation lists in `crl_pem` (an expired list refuses everyone), and
/// the E-1 rule that a normal build refuses test-CA certificates.
pub fn tls_config(
    ca_pem: &[u8],
    crl_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ServerConfig>, SetupError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    let cas: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca_pem)
        .collect::<Result<_, _>>()
        .map_err(bad("CA certificate"))?;
    if cas.is_empty() {
        return Err(SetupError::Bad("no CA certificate".into()));
    }
    for ca in cas {
        nexus_security::issuer::check_issuer_allowed(ca.as_ref())
            .map_err(|e| SetupError::Bad(format!("CA certificate: {e:?}")))?;
        roots
            .add(ca)
            .map_err(|e| SetupError::Bad(format!("CA certificate: {e}")))?;
    }
    let crls: Vec<CertificateRevocationListDer<'static>> =
        CertificateRevocationListDer::pem_slice_iter(crl_pem)
            .collect::<Result<_, _>>()
            .map_err(bad("revocation list"))?;
    if crls.is_empty() {
        // Without a list the server cannot tell a revoked card from a good one.
        return Err(SetupError::Bad("no revocation list".into()));
    }
    let inner = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .with_crls(crls)
        .enforce_revocation_expiration()
        .build()
        .map_err(|e| SetupError::Bad(format!("client verifier: {e}")))?;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(bad("server certificate"))?;
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(bad("server key"))?;
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| SetupError::Bad(format!("protocol versions: {e}")))?
        .with_client_cert_verifier(Arc::new(NodeCardsOnly { inner }))
        .with_single_cert(chain, key)
        .map_err(|e| SetupError::Bad(format!("server certificate and key: {e}")))?;
    Ok(Arc::new(config))
}

/// rustls-webpki's checks, then the E-1 test-CA rule. Client authentication is mandatory.
#[derive(Debug)]
struct NodeCardsOnly {
    inner: Arc<dyn ClientCertVerifier>,
}

impl ClientCertVerifier for NodeCardsOnly {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let ok = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        nexus_security::issuer::check_issuer_allowed(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )
        })?;
        Ok(ok)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Where `/tracks` comes from: the node's newest air picture as JSON (C-2). Read-only.
pub trait TrackFeed: Send + Sync {
    /// The newest frame, or None before the first one.
    fn latest(&self) -> Option<Arc<str>>;
}

/// C-3: where an acknowledgment goes: the node, which checks the operator's edge session,
/// records it on the alert and audits it. Returns (allowed, reply as JSON).
pub trait AlertAck: Send + Sync {
    fn ack(&self, id: u64, principal: &str) -> (bool, String);
}

/// The header the console sends with an acknowledgment. A browser form cannot set it, so a
/// page elsewhere cannot make the kiosk acknowledge anything (with `form-action 'none'`).
pub const ACK_HEADER: &str = "x-nexus-ack";

/// C-5 (#376): a card holder's session as the console shows it. There is no field for a token
/// or credential, so none can reach the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionView {
    /// CONTROL (true) or VIEW ONLY (false), decided by the node.
    pub control: bool,
    /// Why, as an upper-case code (e.g. `SIGNED_IN`, `NOT_SIGNED_IN`, `EDGE_ISOLATED`).
    pub reason: String,
    /// Whether a card sign-in can be tried now (never while the edge is cut off).
    pub can_sign_in: bool,
    /// With control: seconds until it ends.
    pub expires_in_s: Option<u64>,
}

/// C-5: where sign-in and session state go: the node, which signs the card holder in at the
/// core, keeps the session (never the browser) and audits every attempt.
pub trait SignIn: Send + Sync {
    /// The card holder's session now.
    fn view(&self, principal: &str) -> SessionView;
    /// Signs the card holder in at the core. Returns (allowed, reason code).
    fn sign_in(&self, principal: &str) -> (bool, String);
}

/// C-5: the session state the console polls, and the one sign-in request.
pub const SESSION_PATH: &str = "/session";
pub const SIGNIN_PATH: &str = "/signin";

/// C-6 (#377): the co-sign as the console shows it, for the card in the reader. Names come from
/// verified cards; everything else is a code. No challenge, signature or token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoSignState {
    /// `NONE`, `WAITING_FOR_SUPERVISOR` or `WAITING_FOR_OPERATOR`.
    pub step: String,
    pub operator: Option<String>,
    pub supervisor: Option<String>,
    pub step_expires_in_s: Option<u64>,
    /// `REQUEST`, `APPROVE`, `CONFIRM` or `NONE`: the one button this card is shown.
    pub may: String,
    /// `GRANTED`, `RENEWED`, `EXPIRED`, `LAPSED` or `REFUSED`, for this isolation.
    pub last: Option<String>,
    pub last_reason: Option<String>,
    pub last_operator: Option<String>,
    pub last_supervisor: Option<String>,
}

/// C-6: one co-sign step from the console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoSignStep {
    Request,
    Approve,
    Confirm,
}

/// C-6: where the co-sign goes: the node, which checks both cards, has them sign through the
/// console's card reader, decides with the A-5a two-person check, and audits every step.
/// `cert_der` is the card's certificate from the mTLS handshake.
pub trait CoSignDesk: Send + Sync {
    /// The co-sign for this card now; `None` when there is nothing to co-sign (connected).
    fn state(&self, principal: &str, cert_der: &[u8]) -> Option<CoSignState>;
    /// One step. Returns (allowed, reason code).
    fn step(&self, step: CoSignStep, principal: &str, cert_der: &[u8]) -> (bool, String);
}

/// C-6: the three co-sign steps' paths.
pub const COSIGN_PATHS: [(&str, CoSignStep); 3] = [
    ("/cosign/request", CoSignStep::Request),
    ("/cosign/approve", CoSignStep::Approve),
    ("/cosign/confirm", CoSignStep::Confirm),
];

/// C-6: a card holder's name as the page may show it: printable, at most 64 characters.
/// Anything else is replaced (fail closed: the page never shows what it cannot trust).
pub fn shown_name(name: &str) -> &str {
    let ok = !name.is_empty()
        && name.chars().count() <= 64
        && name
            .chars()
            .all(|c| !c.is_control() && c != '<' && c != '>');
    if ok {
        name
    } else {
        "UNKNOWN"
    }
}

/// C-6: the `"cosign"` part of `/session`. Only known codes pass; names are filtered.
pub fn cosign_value(c: Option<&CoSignState>) -> serde_json::Value {
    let Some(c) = c else {
        return serde_json::Value::Null;
    };
    let one_of = |v: &str, ok: &[&'static str]| -> &'static str {
        ok.iter().find(|k| **k == v).copied().unwrap_or(ok[0])
    };
    let name = |n: &Option<String>| n.as_deref().map(shown_name).map(str::to_string);
    serde_json::json!({
        "step": one_of(&c.step, &["NONE", "WAITING_FOR_SUPERVISOR", "WAITING_FOR_OPERATOR"]),
        "operator": name(&c.operator),
        "supervisor": name(&c.supervisor),
        "step_expires_in_s": c.step_expires_in_s,
        "may": one_of(&c.may, &["NONE", "REQUEST", "APPROVE", "CONFIRM"]),
        "last": c.last.as_deref().map(|l| one_of(l, &["REFUSED", "GRANTED", "RENEWED", "EXPIRED", "LAPSED"])),
        "last_reason": c.last_reason.as_deref().map(reason_code),
        "last_operator": name(&c.last_operator),
        "last_supervisor": name(&c.last_supervisor),
    })
}

/// C-5: only an upper-case code passes to the browser; anything else from the node (a token,
/// a message, a name) is replaced, so nothing about a login can leak into the page.
pub fn reason_code(reason: &str) -> &str {
    let ok = !reason.is_empty()
        && reason.len() <= 40
        && reason.bytes().all(|b| b.is_ascii_uppercase() || b == b'_');
    if ok {
        reason
    } else {
        "REFUSED"
    }
}

/// C-5: the `/session` body. `view` None (a node without sign-in) is VIEW ONLY (fail closed).
pub fn session_json(principal: &str, view: Option<&SessionView>) -> String {
    session_value(principal, view, None).to_string()
}

/// C-5/C-6: the `/session` body as JSON, with the co-sign (`null` when there is none).
pub fn session_value(
    principal: &str,
    view: Option<&SessionView>,
    cosign: Option<&CoSignState>,
) -> serde_json::Value {
    let none = SessionView {
        control: false,
        reason: "NO_SIGN_IN_ON_THIS_NODE".into(),
        can_sign_in: false,
        expires_in_s: None,
    };
    let v = view.unwrap_or(&none);
    let reason = reason_code(&v.reason);
    // CONTROL needs the node's yes AND a code the console knows means signed in.
    let control = v.control && matches!(reason, "SIGNED_IN" | "COSIGN_GRANT");
    serde_json::json!({
        "card": principal,
        "state": if control { "CONTROL" } else { "VIEW_ONLY" },
        "reason": reason,
        "can_sign_in": v.can_sign_in,
        "expires_in_s": if control { v.expires_in_s } else { None },
        "cosign": cosign_value(cosign),
    })
}

/// C-7: the two single-action failover controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailoverAction {
    /// "Fail over now" (CORE-4): an orderly hand-over to the other core.
    FailOverNow,
    /// Approve failback (CORE-5): traffic back to the restored, resynced primary.
    Failback,
}

impl FailoverAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FailOverNow => "FAIL_OVER_NOW",
            Self::Failback => "FAILBACK",
        }
    }
}

/// C-7: where the failover controls go: the core, which decides and audits every request.
/// `role` is [`card_console_role`] of the holder's card.
pub trait FailoverControl: Send + Sync {
    /// The failover panel as JSON, for this card holder (including whether they may act).
    fn state(&self, principal: &str, role: &str) -> String;
    /// Carries out or refuses `action`. Returns (allowed, reply as JSON).
    fn act(&self, action: FailoverAction, principal: &str, role: &str) -> (bool, String);
}

/// C-7: the role a failover control needs (the core's `FAILBACK_APPROVER_ROLE`).
pub const SHIFT_SUPERVISOR_ROLE: &str = "ATC_SHIFT_SUPERVISOR";

/// C-7: the role passed to the core for a card's organisational unit. Only a supervisor card is
/// a shift supervisor; every other card keeps its own role, so the core refuses it by name.
pub fn card_console_role(card_ou: Option<&str>) -> String {
    match card_ou {
        Some("supervisor") => SHIFT_SUPERVISOR_ROLE.to_string(),
        Some(ou) if !ou.is_empty() => ou.to_string(),
        _ => "NO_ROLE".to_string(),
    }
}

/// The card holder as the mTLS handshake verified them: name (CN) and console role (from OU).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    pub name: String,
    pub role: String,
}

impl Card {
    /// From a verified client certificate; None without a common name.
    pub fn from_cert(cert_der: &[u8]) -> Option<Card> {
        Some(Card {
            name: card_holder(cert_der)?,
            role: card_console_role(card_ou(cert_der).as_deref()),
        })
    }
}

/// The console's three files, read once at start, and the node's track feed if it has one.
/// Nothing else on disk can be served.
pub struct Site {
    files: HashMap<&'static str, (Vec<u8>, &'static str)>,
    feed: Option<Arc<dyn TrackFeed>>,
    signin: Option<Arc<dyn SignIn>>,
    acks: Option<Arc<dyn AlertAck>>,
    failover: Option<Arc<dyn FailoverControl>>,
    cosign: Option<Arc<dyn CoSignDesk>>,
}

impl Site {
    /// Reads `index.html`, `app.js` and `theme.css` from `dir`. All three must be there.
    pub fn load(dir: &Path) -> Result<Self, SetupError> {
        let mut files = HashMap::new();
        for (name, kind) in FILES {
            let body = std::fs::read(dir.join(name))
                .map_err(|e| SetupError::Missing(format!("{}: {e}", dir.join(name).display())))?;
            files.insert(name, (body, kind));
        }
        Ok(Self {
            files,
            feed: None,
            signin: None,
            acks: None,
            failover: None,
            cosign: None,
        })
    }

    /// C-6: the isolated co-sign goes to `desk` (the node).
    pub fn with_cosign(mut self, desk: Arc<dyn CoSignDesk>) -> Self {
        self.cosign = Some(desk);
        self
    }

    /// C-5: sign-in and session state go to `signin` (the node).
    pub fn with_signin(mut self, signin: Arc<dyn SignIn>) -> Self {
        self.signin = Some(signin);
        self
    }

    /// C-7: the failover panel and its controls go to `control` (the core).
    pub fn with_failover(mut self, control: Arc<dyn FailoverControl>) -> Self {
        self.failover = Some(control);
        self
    }

    /// C-3: acknowledgments go to `acks` (the node).
    pub fn with_acks(mut self, acks: Arc<dyn AlertAck>) -> Self {
        self.acks = Some(acks);
        self
    }

    /// Serves the node's air picture at `/tracks` (C-2).
    pub fn with_feed(mut self, feed: Arc<dyn TrackFeed>) -> Self {
        self.feed = Some(feed);
        self
    }
}

/// One reply, and whether the connection stays open for the next request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub bytes: Vec<u8>,
    pub keep_alive: bool,
}

/// The reply to one request head (everything up to the blank line), with no card holder.
pub fn respond(site: &Site, head: &[u8]) -> Reply {
    respond_as(site, head, None)
}

/// The card holder's name: the common name of the client certificate's subject.
pub fn card_holder(cert_der: &[u8]) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).ok()?;
    let cn = cert
        .subject()
        .iter_common_name()
        .next()?
        .as_str()
        .ok()?
        .trim();
    (!cn.is_empty()).then(|| cn.to_string())
}

/// C-7: the card's organisational unit (its role on the card), if any.
pub fn card_ou(cert_der: &[u8]) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).ok()?;
    let ou = cert
        .subject()
        .iter_organizational_unit()
        .next()?
        .as_str()
        .ok()?
        .trim();
    (!ou.is_empty()).then(|| ou.to_string())
}

/// C-3: `/alerts/<id>/ack` with a decimal id, else None.
fn ack_target(path: &str) -> Option<u64> {
    let id = path.strip_prefix("/alerts/")?.strip_suffix("/ack")?;
    if id.is_empty() || id.len() > 12 || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    id.parse().ok()
}

/// The reply to one request head, from card holder `principal` (from the mTLS handshake).
/// Pure, so it is tested without a network.
pub fn respond_as(site: &Site, head: &[u8], principal: Option<&str>) -> Reply {
    let card = principal.map(|p| Card {
        name: p.to_string(),
        role: card_console_role(None),
    });
    respond_card(site, head, card.as_ref())
}

/// The reply to one request head, from the verified `card` (name and role from the mTLS
/// handshake). Pure, so it is tested without a network.
pub fn respond_card(site: &Site, head: &[u8], card: Option<&Card>) -> Reply {
    respond_card_cert(site, head, card, None)
}

/// As [`respond_card`], with the card's certificate from the same handshake (C-6: the co-sign
/// needs the card itself, not only its name). Pure, so it is tested without a network.
pub fn respond_card_cert(
    site: &Site,
    head: &[u8],
    card: Option<&Card>,
    cert: Option<&[u8]>,
) -> Reply {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.lines();
    let mut parts = lines.next().unwrap_or_default().split(' ');
    let (method, target, version) = (parts.next(), parts.next(), parts.next());
    let close = |code, reason, body: &[u8]| Reply {
        bytes: reply(
            code,
            reason,
            "text/plain; charset=utf-8",
            body,
            false,
            false,
        ),
        keep_alive: false,
    };
    if !matches!(version, Some("HTTP/1.1" | "HTTP/1.0")) || parts.next().is_some() {
        return close(400, "Bad Request", b"bad request");
    }
    if method == Some("POST") {
        let target = target.unwrap_or_default();
        // C-6: the co-sign steps, in their own function (beside C-3/C-5/C-7's POSTs).
        if let Some((_, step)) = COSIGN_PATHS.iter().find(|(p, _)| *p == target) {
            return cosign_post(site, &text, *step, card, cert);
        }
        return post(site, &text, target, card);
    }
    if !matches!(method, Some("GET" | "HEAD")) {
        return close(405, "Method Not Allowed", b"GET only");
    }
    // HTTP/1.1 keeps the connection for the next poll unless the browser says otherwise.
    let keep_alive = version == Some("HTTP/1.1")
        && !lines.any(|l| {
            let l = l.to_ascii_lowercase();
            l.starts_with("connection:") && l.contains("close")
        });
    let path = target.unwrap_or_default();
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let mut out = match path {
        // C-5: this card holder's CONTROL or VIEW ONLY, from the node. The name is the card's.
        SESSION_PATH => {
            let Some(who) = card.map(|c| c.name.as_str()) else {
                return close(403, "Forbidden", b"no card holder");
            };
            let view = site.signin.as_ref().map(|s| s.view(who));
            // C-6: the co-sign for this card, from the node, with its certificate.
            let cosign = cosign_state(site, who, cert);
            let body = session_value(who, view.as_ref(), cosign.as_ref()).to_string();
            reply(
                200,
                "OK",
                "application/json",
                body.as_bytes(),
                false,
                keep_alive,
            )
        }
        "/tracks" => match site.feed.as_ref().and_then(|f| f.latest()) {
            Some(frame) => reply(
                200,
                "OK",
                "application/json",
                frame.as_bytes(),
                false,
                keep_alive,
            ),
            None => reply(
                503,
                "Service Unavailable",
                "text/plain; charset=utf-8",
                b"no air picture yet",
                false,
                keep_alive,
            ),
        },
        // C-7: the failover panel. Only where the node has failover controls (a core).
        "/failover" => match (site.failover.as_ref(), card) {
            (None, _) => return close(404, "Not Found", b"not found"),
            (Some(_), None) => return close(403, "Forbidden", b"no card holder"),
            (Some(f), Some(c)) => reply(
                200,
                "OK",
                "application/json",
                f.state(&c.name, &c.role).as_bytes(),
                false,
                keep_alive,
            ),
        },
        // Browsers ask for an icon on their own; answer "nothing" rather than log a 404.
        "/favicon.ico" => reply(
            204,
            "No Content",
            "text/plain; charset=utf-8",
            b"",
            false,
            keep_alive,
        ),
        _ => {
            let name = match path {
                "/" | "/index.html" => "index.html",
                "/app.js" => "app.js",
                "/theme.css" => "theme.css",
                _ => return close(404, "Not Found", b"not found"),
            };
            let (body, kind) = &site.files[name];
            reply(200, "OK", kind, body, name == "index.html", keep_alive)
        }
    };
    if method == Some("HEAD") {
        let head_end = out
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map_or(out.len(), |i| i + 4);
        out.truncate(head_end);
    }
    Reply {
        bytes: out,
        keep_alive,
    }
}

/// C-7: `/failover/now` or `/failover/failback`, else None.
fn failover_target(path: &str) -> Option<FailoverAction> {
    match path {
        "/failover/now" => Some(FailoverAction::FailOverNow),
        "/failover/failback" => Some(FailoverAction::Failback),
        _ => None,
    }
}

/// The only POSTs: one acknowledgment (C-3) or one failover control (C-7). No body, the
/// console's header, a named card holder.
fn post(site: &Site, head: &str, target: &str, card: Option<&Card>) -> Reply {
    let principal = card.map(|c| c.name.as_str());
    let close = |code, reason, body: &[u8]| Reply {
        bytes: reply(
            code,
            reason,
            "text/plain; charset=utf-8",
            body,
            false,
            false,
        ),
        keep_alive: false,
    };
    if target == SIGNIN_PATH {
        return sign_in(site, head, principal);
    }
    let ack = ack_target(target);
    let control = failover_target(target);
    if ack.is_none() && control.is_none() {
        return close(405, "Method Not Allowed", b"GET only");
    }
    let headers: Vec<String> = head.lines().skip(1).map(str::to_ascii_lowercase).collect();
    let header = |name: &str| {
        headers.iter().find_map(|l| {
            l.strip_prefix(&format!("{name}:"))
                .map(|v| v.trim().to_string())
        })
    };
    if header(ACK_HEADER).as_deref() != Some("1") {
        return close(403, "Forbidden", b"actions come from the console only");
    }
    // No body is read: anything announcing one is refused rather than left in the stream.
    if header("content-length").is_some_and(|v| v != "0") || header("transfer-encoding").is_some() {
        return close(400, "Bad Request", b"no body");
    }
    let (allowed, body) = match (ack, control) {
        (Some(id), _) => {
            let (Some(acks), Some(who)) = (site.acks.as_ref(), principal) else {
                return close(403, "Forbidden", b"no card holder");
            };
            acks.ack(id, who)
        }
        (None, Some(action)) => {
            let Some(f) = site.failover.as_ref() else {
                return close(404, "Not Found", b"not found");
            };
            let Some(c) = card else {
                return close(403, "Forbidden", b"no card holder");
            };
            // Every request from a card holder reaches the core, which decides and audits it.
            f.act(action, &c.name, &c.role)
        }
        (None, None) => unreachable!("checked above"),
    };
    let (code, reason) = if allowed {
        (200, "OK")
    } else {
        (403, "Forbidden")
    };
    Reply {
        bytes: reply(
            code,
            reason,
            "application/json",
            body.as_bytes(),
            false,
            false,
        ),
        keep_alive: false,
    }
}

/// C-5: one card sign-in, sent like an acknowledgment (the console's header, no body). The
/// name is the card's, from the handshake; the node signs it in at the core and audits it.
/// The reply carries the decision, a reason code and the new session state, never a token,
/// and sets no cookie.
fn sign_in(site: &Site, head: &str, principal: Option<&str>) -> Reply {
    let close = |code, reason, body: &[u8]| Reply {
        bytes: reply(
            code,
            reason,
            "text/plain; charset=utf-8",
            body,
            false,
            false,
        ),
        keep_alive: false,
    };
    let headers: Vec<String> = head.lines().skip(1).map(str::to_ascii_lowercase).collect();
    let header = |name: &str| {
        headers.iter().find_map(|l| {
            l.strip_prefix(&format!("{name}:"))
                .map(|v| v.trim().to_string())
        })
    };
    if header(ACK_HEADER).as_deref() != Some("1") {
        return close(403, "Forbidden", b"sign-in comes from the console only");
    }
    if header("content-length").is_some_and(|v| v != "0") || header("transfer-encoding").is_some() {
        return close(400, "Bad Request", b"no body");
    }
    let Some(who) = principal else {
        return close(403, "Forbidden", b"no card holder");
    };
    let Some(node) = site.signin.as_ref() else {
        return close(404, "Not Found", b"no sign-in on this node");
    };
    let (allowed, reason) = node.sign_in(who);
    let view = node.view(who);
    let session: serde_json::Value =
        serde_json::from_str(&session_json(who, Some(&view))).expect("session_json is JSON");
    let body = serde_json::json!({
        "decision": if allowed { "ALLOW" } else { "DENY" },
        "reason": reason_code(&reason),
        "session": session,
    })
    .to_string();
    let (code, text) = if allowed {
        (200, "OK")
    } else {
        (403, "Forbidden")
    };
    Reply {
        bytes: reply(
            code,
            text,
            "application/json",
            body.as_bytes(),
            false,
            false,
        ),
        keep_alive: false,
    }
}

/// C-6: the co-sign for this card holder, if the node has a desk and the card is known.
fn cosign_state(site: &Site, who: &str, cert: Option<&[u8]>) -> Option<CoSignState> {
    site.cosign.as_ref()?.state(who, cert?)
}

/// C-6: one co-sign step, sent like the sign-in (the console's header, no body). The name and
/// the certificate are the card's, from the handshake; the node checks, signs with the card,
/// decides and audits. The reply is the decision, a code and the new session state.
fn cosign_post(
    site: &Site,
    head: &str,
    step: CoSignStep,
    card: Option<&Card>,
    cert: Option<&[u8]>,
) -> Reply {
    let close = |code, reason, body: &[u8]| Reply {
        bytes: reply(
            code,
            reason,
            "text/plain; charset=utf-8",
            body,
            false,
            false,
        ),
        keep_alive: false,
    };
    let headers: Vec<String> = head.lines().skip(1).map(str::to_ascii_lowercase).collect();
    let header = |name: &str| {
        headers.iter().find_map(|l| {
            l.strip_prefix(&format!("{name}:"))
                .map(|v| v.trim().to_string())
        })
    };
    if header(ACK_HEADER).as_deref() != Some("1") {
        return close(403, "Forbidden", b"co-sign comes from the console only");
    }
    if header("content-length").is_some_and(|v| v != "0") || header("transfer-encoding").is_some() {
        return close(400, "Bad Request", b"no body");
    }
    let (Some(c), Some(cert)) = (card, cert) else {
        return close(403, "Forbidden", b"no card holder");
    };
    let Some(desk) = site.cosign.as_ref() else {
        return close(404, "Not Found", b"no co-sign on this node");
    };
    let (allowed, reason) = desk.step(step, &c.name, cert);
    let view = site.signin.as_ref().map(|s| s.view(&c.name));
    let state = desk.state(&c.name, cert);
    let body = serde_json::json!({
        "decision": if allowed { "ALLOW" } else { "DENY" },
        "reason": reason_code(&reason),
        "session": session_value(&c.name, view.as_ref(), state.as_ref()),
    })
    .to_string();
    let (code, text) = if allowed {
        (200, "OK")
    } else {
        (403, "Forbidden")
    };
    Reply {
        bytes: reply(
            code,
            text,
            "application/json",
            body.as_bytes(),
            false,
            false,
        ),
        keep_alive: false,
    }
}

fn reply(
    code: u16,
    reason: &str,
    kind: &str,
    body: &[u8],
    fresh_session: bool,
    keep_alive: bool,
) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: {kind}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Pragma: no-cache\r\n\
         Content-Security-Policy: {CSP}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Strict-Transport-Security: max-age=31536000\r\n\
         Permissions-Policy: camera=(), microphone=(), geolocation=(), usb=(), payment=()\r\n\
         Cross-Origin-Opener-Policy: same-origin\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\n\
         Connection: {}\r\n",
        body.len(),
        if keep_alive { "keep-alive" } else { "close" }
    );
    if fresh_session {
        // Opening the console wipes anything a browser kept for this origin (C-1: no login or
        // token survives between sessions, even if a browser was not in kiosk mode).
        head.push_str("Clear-Site-Data: \"cache\", \"cookies\", \"storage\"\r\n");
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

/// Accepts connections until `stop` is set. Each connection: mTLS handshake, one request,
/// one reply, close. A failed handshake gets nothing.
pub fn serve(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    site: Arc<Site>,
    stop: Arc<AtomicBool>,
) {
    listener
        .set_nonblocking(true)
        .expect("listener can be non-blocking");
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((tcp, _)) => {
                let (config, site) = (config.clone(), site.clone());
                std::thread::spawn(move || {
                    let _ = handle(tcp, config, &site);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

/// Most requests one connection may carry before it is closed (the console polls ~10/s).
const MAX_REQUESTS_PER_CONNECTION: u32 = 100_000;

fn handle(tcp: TcpStream, config: Arc<ServerConfig>, site: &Site) -> std::io::Result<()> {
    tcp.set_nonblocking(false)?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))?;
    let conn = ServerConnection::new(config).map_err(std::io::Error::other)?;
    let mut tls = StreamOwned::new(conn, tcp);
    // The handshake runs on first read; a refused certificate ends here with an error.
    let mut buf = [0u8; 1024];
    let mut pending: Vec<u8> = Vec::new();
    for _ in 0..MAX_REQUESTS_PER_CONNECTION {
        let end = loop {
            if let Some(i) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            if pending.len() > MAX_HEAD {
                return Ok(());
            }
            let n = tls.read(&mut buf)?;
            if n == 0 {
                return Ok(());
            }
            pending.extend_from_slice(&buf[..n]);
        };
        let head: Vec<u8> = pending.drain(..end).collect();
        // C-3, C-7: the card holder and role, from the certificate the handshake verified.
        let cert = tls
            .conn
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref().to_vec());
        let card = cert.as_deref().and_then(Card::from_cert);
        let r = respond_card_cert(site, &head, card.as_ref(), cert.as_deref());
        tls.write_all(&r.bytes)?;
        tls.flush()?;
        if !r.keep_alive {
            break;
        }
    }
    tls.conn.send_close_notify();
    tls.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site() -> Site {
        let mut files = HashMap::new();
        for (name, kind) in FILES {
            files.insert(name, (format!("<{name}>").into_bytes(), kind));
        }
        Site {
            files,
            feed: None,
            signin: None,
            acks: None,
            failover: None,
            cosign: None,
        }
    }

    fn text(site: &Site, req: &str) -> String {
        String::from_utf8(respond(site, req.as_bytes()).bytes).unwrap()
    }

    fn get(path: &str) -> String {
        text(&site(), &format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n"))
    }

    struct Fixed(Option<&'static str>);
    impl TrackFeed for Fixed {
        fn latest(&self) -> Option<Arc<str>> {
            self.0.map(Arc::from)
        }
    }

    #[test]
    fn serves_the_three_files_and_nothing_else() {
        assert!(get("/").starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(get("/").ends_with("<index.html>"));
        assert!(get("/app.js").contains("Content-Type: text/javascript"));
        assert!(get("/theme.css?v=1").ends_with("<theme.css>"));
        for p in [
            "/../Cargo.toml",
            "/index.html/..",
            "//app.js",
            "/APP.JS",
            "/etc/passwd",
            "/app.js%00",
            "/.git/config",
            "http://x/app.js",
            "",
        ] {
            let r = get(p);
            assert!(
                r.starts_with("HTTP/1.1 404") || r.starts_with("HTTP/1.1 400"),
                "{p}"
            );
        }
    }

    #[test]
    fn every_reply_says_do_not_store_and_sets_no_cookie() {
        for p in ["/", "/app.js", "/nope"] {
            let r = get(p);
            assert!(r.contains("Cache-Control: no-store\r\n"), "{p}");
            assert!(
                r.contains(&format!("Content-Security-Policy: {CSP}\r\n")),
                "{p}"
            );
            assert!(!r.to_ascii_lowercase().contains("set-cookie"), "{p}");
        }
        assert!(get("/").contains("Clear-Site-Data: \"cache\", \"cookies\", \"storage\""));
        assert!(!get("/app.js").contains("Clear-Site-Data"));
        assert!(!CSP.contains("unsafe"), "no inline or eval");
    }

    #[test]
    fn only_get_and_head() {
        for m in ["POST", "PUT", "DELETE", "OPTIONS", "TRACE", "CONNECT"] {
            let r = text(&site(), &format!("{m} / HTTP/1.1\r\n\r\n"));
            assert!(r.starts_with("HTTP/1.1 405"), "{m}");
        }
        let head = text(&site(), "HEAD / HTTP/1.1\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 200") && head.ends_with("\r\n\r\n"));
        assert!(text(&site(), "GET / HTTP/2\r\n\r\n").starts_with("HTTP/1.1 400"));
        assert!(text(&site(), "garbage").starts_with("HTTP/1.1 400"));
    }

    #[test]
    fn tracks_come_from_the_feed_read_only() {
        let s = site().with_feed(Arc::new(Fixed(Some(r#"{"link":"ISOLATED","tracks":[]}"#))));
        let r = text(&s, "GET /tracks HTTP/1.1\r\n\r\n");
        assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
        assert!(r.contains("Content-Type: application/json\r\n"));
        assert!(r.contains("Cache-Control: no-store\r\n"));
        assert!(r.ends_with(r#"{"link":"ISOLATED","tracks":[]}"#));
        assert!(
            !r.contains("Clear-Site-Data"),
            "polling must not wipe the page"
        );
        for m in ["POST", "PUT", "PATCH", "DELETE"] {
            let r = text(&s, &format!("{m} /tracks HTTP/1.1\r\n\r\n"));
            assert!(r.starts_with("HTTP/1.1 405"), "{m}");
        }
        let none = site().with_feed(Arc::new(Fixed(None)));
        assert!(text(&none, "GET /tracks HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 503"));
        assert!(
            get("/tracks").starts_with("HTTP/1.1 503"),
            "no feed, no tracks"
        );
    }

    /// C-3: records each acknowledgment; allows only "Test Operator 01".
    struct Desk(std::sync::Mutex<Vec<(u64, String)>>);
    impl AlertAck for Desk {
        fn ack(&self, id: u64, principal: &str) -> (bool, String) {
            self.0.lock().unwrap().push((id, principal.to_string()));
            let ok = principal == "Test Operator 01";
            (
                ok,
                format!(r#"{{"decision":"{}"}}"#, if ok { "ALLOW" } else { "DENY" }),
            )
        }
    }

    fn ack_req(path: &str, extra: &str) -> String {
        format!("POST {path} HTTP/1.1\r\nHost: x\r\n{extra}\r\n")
    }

    #[test]
    fn the_one_post_is_an_acknowledgment_named_from_the_card() {
        let desk = Arc::new(Desk(std::sync::Mutex::new(Vec::new())));
        let s = site().with_acks(desk.clone());
        let go = |path: &str, extra: &str, who: Option<&str>| {
            String::from_utf8(respond_as(&s, ack_req(path, extra).as_bytes(), who).bytes).unwrap()
        };
        let ok = go(
            "/alerts/7/ack",
            "X-Nexus-Ack: 1\r\n",
            Some("Test Operator 01"),
        );
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(ok.ends_with(r#"{"decision":"ALLOW"}"#));
        assert!(ok.contains("Cache-Control: no-store\r\n"));
        // A name in the request counts for nothing (found by a planted bug).
        let spoof = go(
            "/alerts/7/ack",
            "X-Nexus-Ack: 1\r\nX-Operator: Test Operator 01\r\nX-Principal: Test Operator 01\r\n",
            Some("Someone Else"),
        );
        assert!(spoof.starts_with("HTTP/1.1 403"), "{spoof}");
        desk.0.lock().unwrap().pop();
        let no = go("/alerts/7/ack", "x-nexus-ack: 1\r\n", Some("Someone Else"));
        assert!(no.starts_with("HTTP/1.1 403"), "the node refused: {no}");
        assert_eq!(
            *desk.0.lock().unwrap(),
            vec![
                (7, "Test Operator 01".to_string()),
                (7, "Someone Else".to_string())
            ],
            "the name is the card's, passed to the node"
        );
        // Refused before reaching the node:
        let before = desk.0.lock().unwrap().len();
        for (path, extra, who, code) in [
            ("/alerts/7/ack", "", Some("Test Operator 01"), "403"), // no console header
            (
                "/alerts/7/ack",
                "X-Nexus-Ack: yes\r\n",
                Some("Test Operator 01"),
                "403",
            ),
            ("/alerts/7/ack", "X-Nexus-Ack: 1\r\n", None, "403"), // no card holder
            (
                "/alerts/7/ack",
                "X-Nexus-Ack: 1\r\nContent-Length: 5\r\n",
                Some("a"),
                "400",
            ),
            (
                "/alerts/7/ack",
                "X-Nexus-Ack: 1\r\nTransfer-Encoding: chunked\r\n",
                Some("a"),
                "400",
            ),
            ("/alerts/x/ack", "X-Nexus-Ack: 1\r\n", Some("a"), "405"),
            ("/alerts//ack", "X-Nexus-Ack: 1\r\n", Some("a"), "405"),
            ("/alerts/7/ack/", "X-Nexus-Ack: 1\r\n", Some("a"), "405"),
            ("/alerts/-7/ack", "X-Nexus-Ack: 1\r\n", Some("a"), "405"),
            (
                "/alerts/1234567890123/ack",
                "X-Nexus-Ack: 1\r\n",
                Some("a"),
                "405",
            ),
            ("/alerts/7", "X-Nexus-Ack: 1\r\n", Some("a"), "405"),
            ("/tracks", "X-Nexus-Ack: 1\r\n", Some("a"), "405"),
            ("/", "X-Nexus-Ack: 1\r\n", Some("a"), "405"),
        ] {
            let r = go(path, extra, who);
            assert!(
                r.starts_with(&format!("HTTP/1.1 {code}")),
                "{path} {extra:?}: {r}"
            );
            assert!(!respond_as(&s, ack_req(path, extra).as_bytes(), who).keep_alive);
        }
        assert_eq!(
            desk.0.lock().unwrap().len(),
            before,
            "none of those reached the node"
        );
        // A server with no node to acknowledge to refuses too.
        let r = String::from_utf8(
            respond_as(
                &site(),
                ack_req("/alerts/7/ack", "X-Nexus-Ack: 1\r\n").as_bytes(),
                Some("a"),
            )
            .bytes,
        )
        .unwrap();
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        // Still no other method on the acknowledgment path.
        for m in ["PUT", "PATCH", "DELETE", "GET"] {
            let r = text(
                &s,
                &format!("{m} /alerts/7/ack HTTP/1.1\r\nX-Nexus-Ack: 1\r\n\r\n"),
            );
            assert!(
                r.starts_with("HTTP/1.1 405") || r.starts_with("HTTP/1.1 404"),
                "{m}: {r}"
            );
        }
    }

    /// C-7: stands in for the core: records every request; allows only the shift supervisor.
    #[allow(clippy::type_complexity)]
    struct Core(std::sync::Mutex<Vec<(Option<FailoverAction>, String, String)>>);
    impl FailoverControl for Core {
        fn state(&self, principal: &str, role: &str) -> String {
            self.0
                .lock()
                .unwrap()
                .push((None, principal.into(), role.into()));
            format!(r#"{{"may_act":{}}}"#, role == SHIFT_SUPERVISOR_ROLE)
        }
        fn act(&self, action: FailoverAction, principal: &str, role: &str) -> (bool, String) {
            self.0
                .lock()
                .unwrap()
                .push((Some(action), principal.into(), role.into()));
            if role == SHIFT_SUPERVISOR_ROLE {
                (true, r#"{"decision":"ALLOW"}"#.into())
            } else {
                (
                    false,
                    r#"{"decision":"DENY","reason":"NOT_SUPERVISOR"}"#.into(),
                )
            }
        }
    }

    fn sup() -> Card {
        Card {
            name: "Test Supervisor 01".into(),
            role: card_console_role(Some("supervisor")),
        }
    }

    fn op() -> Card {
        Card {
            name: "Test Operator 01".into(),
            role: card_console_role(Some("operator")),
        }
    }

    fn as_card(s: &Site, req: &str, card: Option<&Card>) -> String {
        String::from_utf8(respond_card(s, req.as_bytes(), card).bytes).unwrap()
    }

    #[test]
    fn only_a_supervisor_card_is_a_shift_supervisor() {
        assert_eq!(card_console_role(Some("supervisor")), SHIFT_SUPERVISOR_ROLE);
        assert_eq!(card_console_role(Some("operator")), "operator");
        // A card cannot name the core's role for itself.
        assert_eq!(
            card_console_role(Some("ATC_SHIFT_SUPERVISOR")),
            "ATC_SHIFT_SUPERVISOR"
        );
        assert_eq!(card_console_role(Some("")), "NO_ROLE");
        assert_eq!(card_console_role(None), "NO_ROLE");
        assert_ne!(card_console_role(Some("Supervisor")), SHIFT_SUPERVISOR_ROLE);
    }

    #[test]
    fn the_failover_panel_shows_the_cores_state_to_every_card_holder() {
        let core = Arc::new(Core(std::sync::Mutex::new(Vec::new())));
        let s = site().with_failover(core.clone());
        let r = as_card(&s, "GET /failover HTTP/1.1\r\n\r\n", Some(&op()));
        assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
        assert!(r.contains("Cache-Control: no-store\r\n"));
        assert!(
            !r.contains("Clear-Site-Data"),
            "polling must not wipe the page"
        );
        assert!(r.ends_with(r#"{"may_act":false}"#));
        let r = as_card(&s, "GET /failover HTTP/1.1\r\n\r\n", Some(&sup()));
        assert!(r.ends_with(r#"{"may_act":true}"#));
        // A role in the request counts for nothing.
        let r = as_card(
            &s,
            "GET /failover HTTP/1.1\r\nX-Role: ATC_SHIFT_SUPERVISOR\r\n\r\n",
            Some(&op()),
        );
        assert!(r.ends_with(r#"{"may_act":false}"#));
        assert!(as_card(&s, "GET /failover HTTP/1.1\r\n\r\n", None).starts_with("HTTP/1.1 403"));
        // An edge's console (no failover controls) has no panel.
        assert!(get("/failover").starts_with("HTTP/1.1 404"));
    }

    #[test]
    fn a_failover_control_is_one_post_named_and_roled_from_the_card_and_always_reaches_the_core() {
        let core = Arc::new(Core(std::sync::Mutex::new(Vec::new())));
        let s = site().with_failover(core.clone());
        let post =
            |path: &str, extra: &str, card: Option<&Card>| as_card(&s, &ack_req(path, extra), card);
        let ok = post("/failover/now", "X-Nexus-Ack: 1\r\n", Some(&sup()));
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(ok.contains("Cache-Control: no-store\r\n"));
        let ok = post("/failover/failback", "x-nexus-ack: 1\r\n", Some(&sup()));
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        // A forged request from an operator's card reaches the core, which refuses (and audits).
        let forged = post(
            "/failover/now",
            "X-Nexus-Ack: 1\r\nX-Role: ATC_SHIFT_SUPERVISOR\r\nX-Principal: Test Supervisor 01\r\n",
            Some(&op()),
        );
        assert!(forged.starts_with("HTTP/1.1 403"), "{forged}");
        assert!(forged.ends_with(r#"{"decision":"DENY","reason":"NOT_SUPERVISOR"}"#));
        let forged = post("/failover/failback", "X-Nexus-Ack: 1\r\n", Some(&op()));
        assert!(forged.starts_with("HTTP/1.1 403"), "{forged}");
        let seen = core.0.lock().unwrap().clone();
        assert_eq!(
            seen,
            vec![
                (
                    Some(FailoverAction::FailOverNow),
                    "Test Supervisor 01".to_string(),
                    SHIFT_SUPERVISOR_ROLE.to_string()
                ),
                (
                    Some(FailoverAction::Failback),
                    "Test Supervisor 01".to_string(),
                    SHIFT_SUPERVISOR_ROLE.to_string()
                ),
                (
                    Some(FailoverAction::FailOverNow),
                    "Test Operator 01".to_string(),
                    "operator".to_string()
                ),
                (
                    Some(FailoverAction::Failback),
                    "Test Operator 01".to_string(),
                    "operator".to_string()
                ),
            ],
            "name and role are the card's, passed to the core"
        );
        // Refused before reaching the core: not the console, a body, no card, not a control.
        for (path, extra, card, code) in [
            ("/failover/now", "", Some(sup()), "403"),
            ("/failover/now", "X-Nexus-Ack: yes\r\n", Some(sup()), "403"),
            ("/failover/now", "X-Nexus-Ack: 1\r\n", None, "403"),
            (
                "/failover/now",
                "X-Nexus-Ack: 1\r\nContent-Length: 2\r\n",
                Some(sup()),
                "400",
            ),
            (
                "/failover/failback",
                "X-Nexus-Ack: 1\r\nTransfer-Encoding: chunked\r\n",
                Some(sup()),
                "400",
            ),
            ("/failover", "X-Nexus-Ack: 1\r\n", Some(sup()), "405"),
            ("/failover/now/", "X-Nexus-Ack: 1\r\n", Some(sup()), "405"),
            ("/failover/NOW", "X-Nexus-Ack: 1\r\n", Some(sup()), "405"),
            (
                "/failover/failback?x=1",
                "X-Nexus-Ack: 1\r\n",
                Some(sup()),
                "405",
            ),
        ] {
            let r = post(path, extra, card.as_ref());
            assert!(
                r.starts_with(&format!("HTTP/1.1 {code}")),
                "{path} {extra:?}: {r}"
            );
        }
        assert_eq!(
            core.0.lock().unwrap().len(),
            4,
            "none of those reached the core"
        );
        // A node without failover controls (an edge) refuses them.
        let r = as_card(
            &site(),
            &ack_req("/failover/now", "X-Nexus-Ack: 1\r\n"),
            Some(&sup()),
        );
        assert!(r.starts_with("HTTP/1.1 404"), "{r}");
        // Only POST on the control paths.
        for m in ["GET", "PUT", "DELETE", "PATCH"] {
            let r = as_card(
                &s,
                &format!("{m} /failover/now HTTP/1.1\r\nX-Nexus-Ack: 1\r\n\r\n"),
                Some(&sup()),
            );
            assert!(
                r.starts_with("HTTP/1.1 404") || r.starts_with("HTTP/1.1 405"),
                "{m}: {r}"
            );
        }
        assert_eq!(core.0.lock().unwrap().len(), 4);
    }

    #[test]
    fn the_card_role_is_the_certificates_organisational_unit() {
        let pki = nexus_test_pki::TestPki::generate().expect("test PKI");
        for (c, name, role) in [
            (&pki.operator, "Test Operator 01", "operator"),
            (&pki.supervisor, "Test Supervisor 01", SHIFT_SUPERVISOR_ROLE),
        ] {
            let der =
                rustls::pki_types::CertificateDer::from_pem_slice(c.cert_pem.as_bytes()).unwrap();
            assert_eq!(
                Card::from_cert(der.as_ref()),
                Some(Card {
                    name: name.into(),
                    role: role.into()
                })
            );
        }
        assert_eq!(Card::from_cert(b"not a certificate"), None);
    }

    #[test]
    fn the_card_holder_is_the_certificates_common_name() {
        let pki = nexus_test_pki::TestPki::generate().expect("test PKI");
        let der =
            rustls::pki_types::CertificateDer::from_pem_slice(pki.operator.cert_pem.as_bytes())
                .unwrap();
        assert_eq!(
            card_holder(der.as_ref()).as_deref(),
            Some("Test Operator 01")
        );
        assert_eq!(card_holder(b"not a certificate"), None);
    }

    /// C-5: stands in for the node: signs in only "Test Operator 01", records every attempt.
    struct Node {
        signed_in: std::sync::Mutex<Vec<String>>,
        attempts: std::sync::Mutex<Vec<String>>,
        /// What the node says for a reason (to prove only codes pass).
        reason: &'static str,
    }

    impl Node {
        fn new(reason: &'static str) -> Arc<Self> {
            Arc::new(Node {
                signed_in: std::sync::Mutex::new(Vec::new()),
                attempts: std::sync::Mutex::new(Vec::new()),
                reason,
            })
        }
    }

    impl SignIn for Node {
        fn view(&self, principal: &str) -> SessionView {
            let on = self
                .signed_in
                .lock()
                .unwrap()
                .iter()
                .any(|p| p == principal);
            SessionView {
                control: on,
                reason: if on { self.reason } else { "NOT_SIGNED_IN" }.into(),
                can_sign_in: true,
                expires_in_s: on.then_some(899),
            }
        }
        fn sign_in(&self, principal: &str) -> (bool, String) {
            self.attempts.lock().unwrap().push(principal.into());
            if principal == "Test Operator 01" {
                self.signed_in.lock().unwrap().push(principal.into());
                (true, "SESSION_OPEN".into())
            } else {
                (false, "nad1.deadbeef.cafe token for someone".into())
            }
        }
    }

    fn json_of(r: &str) -> serde_json::Value {
        serde_json::from_str(r.split_once("\r\n\r\n").unwrap().1).unwrap()
    }

    #[test]
    fn the_session_is_the_cards_and_view_only_until_signed_in() {
        let node = Node::new("SIGNED_IN");
        let s = site().with_signin(node.clone());
        let get_as = |who: Option<&str>| {
            String::from_utf8(respond_as(&s, b"GET /session HTTP/1.1\r\n\r\n", who).bytes).unwrap()
        };
        let r = get_as(Some("Test Operator 01"));
        assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
        assert!(r.contains("Cache-Control: no-store\r\n"));
        assert!(!r.to_ascii_lowercase().contains("set-cookie"));
        assert!(
            !r.contains("Clear-Site-Data"),
            "polling must not wipe the page"
        );
        assert_eq!(
            json_of(&r),
            serde_json::json!({"card": "Test Operator 01", "state": "VIEW_ONLY",
                "reason": "NOT_SIGNED_IN", "can_sign_in": true, "expires_in_s": null,
                "cosign": null})
        );
        assert!(get_as(None).starts_with("HTTP/1.1 403"), "no card holder");
        // A node without sign-in (a core's console, C-1's plain server): VIEW ONLY.
        let plain = String::from_utf8(
            respond_as(
                &site(),
                b"GET /session HTTP/1.1\r\n\r\n",
                Some("Test Operator 01"),
            )
            .bytes,
        )
        .unwrap();
        let v = json_of(&plain);
        assert_eq!(v["state"], "VIEW_ONLY");
        assert_eq!(v["reason"], "NO_SIGN_IN_ON_THIS_NODE");
        assert_eq!(v["can_sign_in"], false);
        for m in ["PUT", "DELETE", "PATCH"] {
            let r = text(&s, &format!("{m} /session HTTP/1.1\r\n\r\n"));
            assert!(r.starts_with("HTTP/1.1 405"), "{m}");
        }
    }

    #[test]
    fn signing_in_is_one_post_named_from_the_card_and_returns_no_token() {
        let node = Node::new("SIGNED_IN");
        let s = site().with_signin(node.clone());
        let go = |extra: &str, who: Option<&str>| {
            String::from_utf8(respond_as(&s, ack_req(SIGNIN_PATH, extra).as_bytes(), who).bytes)
                .unwrap()
        };
        let ok = go("X-Nexus-Ack: 1\r\n", Some("Test Operator 01"));
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(ok.contains("Cache-Control: no-store\r\n"));
        assert!(!ok.to_ascii_lowercase().contains("set-cookie"));
        let v = json_of(&ok);
        assert_eq!(v["decision"], "ALLOW");
        assert_eq!(v["session"]["state"], "CONTROL");
        assert_eq!(v["session"]["expires_in_s"], 899);
        let r = String::from_utf8(
            respond_as(
                &s,
                b"GET /session HTTP/1.1\r\n\r\n",
                Some("Test Operator 01"),
            )
            .bytes,
        )
        .unwrap();
        assert_eq!(json_of(&r)["state"], "CONTROL");
        // A name in the request counts for nothing: the card says who it is.
        let spoof = go(
            "X-Nexus-Ack: 1\r\nX-Principal: Test Operator 01\r\n",
            Some("Someone Else"),
        );
        assert!(spoof.starts_with("HTTP/1.1 403"), "{spoof}");
        let v = json_of(&spoof);
        assert_eq!(v["decision"], "DENY");
        assert_eq!(v["session"]["state"], "VIEW_ONLY");
        assert_eq!(v["session"]["card"], "Someone Else");
        // The node's refusal text held a token: only a code reaches the browser.
        assert_eq!(v["reason"], "REFUSED");
        assert!(!spoof.contains("nad1."), "{spoof}");
        // Refused before reaching the node:
        let before = node.attempts.lock().unwrap().len();
        for (extra, who, code) in [
            ("", Some("Test Operator 01"), "403"),
            ("X-Nexus-Ack: yes\r\n", Some("Test Operator 01"), "403"),
            ("X-Nexus-Ack: 1\r\n", None, "403"),
            (
                "X-Nexus-Ack: 1\r\nContent-Length: 9\r\n",
                Some("Test Operator 01"),
                "400",
            ),
            (
                "X-Nexus-Ack: 1\r\nTransfer-Encoding: chunked\r\n",
                Some("Test Operator 01"),
                "400",
            ),
        ] {
            let r = go(extra, who);
            assert!(r.starts_with(&format!("HTTP/1.1 {code}")), "{extra:?}: {r}");
        }
        assert_eq!(node.attempts.lock().unwrap().len(), before);
        assert_eq!(
            *node.attempts.lock().unwrap(),
            vec!["Test Operator 01".to_string(), "Someone Else".to_string()]
        );
        // No sign-in on this node: nothing to send it to.
        let r = String::from_utf8(
            respond_as(
                &site(),
                ack_req(SIGNIN_PATH, "X-Nexus-Ack: 1\r\n").as_bytes(),
                Some("Test Operator 01"),
            )
            .bytes,
        )
        .unwrap();
        assert!(r.starts_with("HTTP/1.1 404"), "{r}");
        // Only POST signs in.
        for m in ["GET", "PUT", "DELETE"] {
            let r = text(
                &s,
                &format!("{m} /signin HTTP/1.1\r\nX-Nexus-Ack: 1\r\n\r\n"),
            );
            assert!(
                r.starts_with("HTTP/1.1 404") || r.starts_with("HTTP/1.1 405"),
                "{m}: {r}"
            );
        }
    }

    #[test]
    fn control_is_shown_only_for_a_known_signed_in_code() {
        // Fail closed: the node's yes counts only with a code the console knows.
        for (reason, state) in [
            ("SIGNED_IN", "CONTROL"),
            ("COSIGN_GRANT", "CONTROL"),
            ("SOMETHING_NEW", "VIEW_ONLY"),
            ("signed_in", "VIEW_ONLY"),
            ("", "VIEW_ONLY"),
        ] {
            let v = SessionView {
                control: true,
                reason: reason.into(),
                can_sign_in: true,
                expires_in_s: Some(10),
            };
            let j: serde_json::Value =
                serde_json::from_str(&session_json("Test Operator 01", Some(&v))).unwrap();
            assert_eq!(j["state"], state, "{reason:?}");
            if state == "VIEW_ONLY" {
                assert_eq!(j["expires_in_s"], serde_json::Value::Null);
            }
        }
        assert_eq!(reason_code("TOKEN_EXPIRED"), "TOKEN_EXPIRED");
        for bad in [
            "nad1.ab.cd",
            "token=x",
            "Bearer x",
            "A B",
            &"A".repeat(41),
            "",
        ] {
            assert_eq!(reason_code(bad), "REFUSED", "{bad}");
        }
    }

    /// C-6: stands in for the node's co-sign desk: records every step with the card's name and
    /// certificate; allows a step only from the certificate it expects for that step.
    #[allow(clippy::type_complexity)]
    struct Desk6 {
        seen: std::sync::Mutex<Vec<(CoSignStep, String, Vec<u8>)>>,
        state: CoSignState,
    }

    impl CoSignDesk for Desk6 {
        fn state(&self, _: &str, cert: &[u8]) -> Option<CoSignState> {
            (cert != b"connected").then(|| self.state.clone())
        }
        fn step(&self, step: CoSignStep, who: &str, cert: &[u8]) -> (bool, String) {
            self.seen
                .lock()
                .unwrap()
                .push((step, who.to_string(), cert.to_vec()));
            match (step, cert) {
                (CoSignStep::Request, b"op-cert") => (true, "WAITING_FOR_SUPERVISOR".into()),
                (CoSignStep::Approve, b"sup-cert") => (true, "WAITING_FOR_OPERATOR".into()),
                (CoSignStep::Confirm, b"op-cert") => (true, "CONTROL_GRANTED".into()),
                _ => (false, "SAME_PERSON challenge=abcd sig=00".into()),
            }
        }
    }

    fn desk6() -> Arc<Desk6> {
        Arc::new(Desk6 {
            seen: std::sync::Mutex::new(Vec::new()),
            state: CoSignState {
                step: "WAITING_FOR_SUPERVISOR".into(),
                operator: Some("Test Operator 01".into()),
                supervisor: None,
                step_expires_in_s: Some(58),
                may: "APPROVE".into(),
                last: None,
                last_reason: None,
                last_operator: None,
                last_supervisor: None,
            },
        })
    }

    fn as_cert(s: &Site, req: &str, card: Option<&Card>, cert: Option<&[u8]>) -> String {
        String::from_utf8(respond_card_cert(s, req.as_bytes(), card, cert).bytes).unwrap()
    }

    #[test]
    fn the_session_carries_the_co_sign_for_the_card_in_the_reader() {
        let desk = desk6();
        let s = site()
            .with_signin(Node::new("COSIGN_GRANT"))
            .with_cosign(desk.clone());
        let r = as_cert(
            &s,
            "GET /session HTTP/1.1\r\n\r\n",
            Some(&sup()),
            Some(b"sup-cert"),
        );
        assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
        let v = json_of(&r);
        assert_eq!(
            v["cosign"],
            serde_json::json!({"step": "WAITING_FOR_SUPERVISOR", "operator": "Test Operator 01",
                "supervisor": null, "step_expires_in_s": 58, "may": "APPROVE", "last": null,
                "last_reason": null, "last_operator": null, "last_supervisor": null})
        );
        // Connected (the node says there is nothing to co-sign), or no certificate: null.
        let r = as_cert(
            &s,
            "GET /session HTTP/1.1\r\n\r\n",
            Some(&op()),
            Some(b"connected"),
        );
        assert_eq!(json_of(&r)["cosign"], serde_json::Value::Null);
        let r = as_cert(&s, "GET /session HTTP/1.1\r\n\r\n", Some(&op()), None);
        assert_eq!(json_of(&r)["cosign"], serde_json::Value::Null);
        assert!(
            desk.seen.lock().unwrap().is_empty(),
            "reading changes nothing"
        );
    }

    #[test]
    fn co_sign_codes_and_names_are_filtered_fail_closed() {
        let mut c = desk6().state.clone();
        c.step = "GRANT_EVERYTHING".into();
        c.may = "ADMIN".into();
        c.last = Some("nad1.ab.cd".into());
        c.last_reason = Some("token=abc".into());
        c.operator = Some("<img src=x>".into());
        c.supervisor = Some("x".repeat(65));
        c.last_operator = Some("Test Operator 01".into());
        let v = cosign_value(Some(&c));
        assert_eq!(v["step"], "NONE");
        assert_eq!(v["may"], "NONE", "an unknown step is no button");
        assert_eq!(v["last"], "REFUSED");
        assert_eq!(v["last_reason"], "REFUSED");
        assert_eq!(v["operator"], "UNKNOWN");
        assert_eq!(v["supervisor"], "UNKNOWN");
        assert_eq!(v["last_operator"], "Test Operator 01");
        assert_eq!(shown_name("Test Supervisor 01"), "Test Supervisor 01");
        assert_eq!(shown_name(""), "UNKNOWN");
        assert_eq!(shown_name("a\nb"), "UNKNOWN");
        assert_eq!(cosign_value(None), serde_json::Value::Null);
    }

    #[test]
    fn each_co_sign_step_is_one_post_taken_by_the_card_in_the_handshake() {
        let desk = desk6();
        let s = site()
            .with_signin(Node::new("COSIGN_GRANT"))
            .with_cosign(desk.clone());
        let post = |path: &str, extra: &str, card: Option<&Card>, cert: Option<&[u8]>| {
            as_cert(&s, &ack_req(path, extra), card, cert)
        };
        let ok = post(
            "/cosign/request",
            "X-Nexus-Ack: 1\r\n",
            Some(&op()),
            Some(b"op-cert"),
        );
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(ok.contains("Cache-Control: no-store\r\n"));
        assert!(!ok.to_ascii_lowercase().contains("set-cookie"));
        let v = json_of(&ok);
        assert_eq!(v["decision"], "ALLOW");
        assert_eq!(v["reason"], "WAITING_FOR_SUPERVISOR");
        assert_eq!(v["session"]["card"], "Test Operator 01");
        assert_eq!(v["session"]["cosign"]["step"], "WAITING_FOR_SUPERVISOR");
        let ok = post(
            "/cosign/approve",
            "x-nexus-ack: 1\r\n",
            Some(&sup()),
            Some(b"sup-cert"),
        );
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        let ok = post(
            "/cosign/confirm",
            "X-Nexus-Ack: 1\r\n",
            Some(&op()),
            Some(b"op-cert"),
        );
        assert_eq!(json_of(&ok)["reason"], "CONTROL_GRANTED");
        // A name or certificate in the request counts for nothing: the operator's card stays
        // the operator's, and the node's refusal text (with a challenge in it) is a code only.
        let forged = post(
            "/cosign/approve",
            "X-Nexus-Ack: 1\r\nX-Principal: Test Supervisor 01\r\nX-Card-Cert: sup-cert\r\n",
            Some(&op()),
            Some(b"op-cert"),
        );
        assert!(forged.starts_with("HTTP/1.1 403"), "{forged}");
        let v = json_of(&forged);
        assert_eq!(
            (v["decision"].as_str(), v["reason"].as_str()),
            (Some("DENY"), Some("REFUSED"))
        );
        assert!(
            !forged.contains("challenge") && !forged.contains("sig="),
            "{forged}"
        );
        assert_eq!(
            *desk.seen.lock().unwrap(),
            vec![
                (
                    CoSignStep::Request,
                    "Test Operator 01".to_string(),
                    b"op-cert".to_vec()
                ),
                (
                    CoSignStep::Approve,
                    "Test Supervisor 01".to_string(),
                    b"sup-cert".to_vec()
                ),
                (
                    CoSignStep::Confirm,
                    "Test Operator 01".to_string(),
                    b"op-cert".to_vec()
                ),
                (
                    CoSignStep::Approve,
                    "Test Operator 01".to_string(),
                    b"op-cert".to_vec()
                ),
            ],
            "name and certificate are the handshake's, passed to the node"
        );
        // Refused before reaching the node: not the console, a body, no card or certificate.
        for (path, extra, card, cert, code) in [
            (
                "/cosign/request",
                "",
                Some(op()),
                Some(&b"op-cert"[..]),
                "403",
            ),
            (
                "/cosign/request",
                "X-Nexus-Ack: yes\r\n",
                Some(op()),
                Some(&b"op-cert"[..]),
                "403",
            ),
            (
                "/cosign/approve",
                "X-Nexus-Ack: 1\r\n",
                None,
                Some(&b"sup-cert"[..]),
                "403",
            ),
            (
                "/cosign/approve",
                "X-Nexus-Ack: 1\r\n",
                Some(sup()),
                None,
                "403",
            ),
            (
                "/cosign/confirm",
                "X-Nexus-Ack: 1\r\nContent-Length: 4\r\n",
                Some(op()),
                Some(&b"op-cert"[..]),
                "400",
            ),
            (
                "/cosign/confirm",
                "X-Nexus-Ack: 1\r\nTransfer-Encoding: chunked\r\n",
                Some(op()),
                Some(&b"op-cert"[..]),
                "400",
            ),
            (
                "/cosign/grant",
                "X-Nexus-Ack: 1\r\n",
                Some(op()),
                Some(&b"op-cert"[..]),
                "405",
            ),
            (
                "/cosign/request/",
                "X-Nexus-Ack: 1\r\n",
                Some(op()),
                Some(&b"op-cert"[..]),
                "405",
            ),
            (
                "/cosign",
                "X-Nexus-Ack: 1\r\n",
                Some(op()),
                Some(&b"op-cert"[..]),
                "405",
            ),
        ] {
            let r = post(path, extra, card.as_ref(), cert);
            assert!(
                r.starts_with(&format!("HTTP/1.1 {code}")),
                "{path} {extra:?}: {r}"
            );
        }
        assert_eq!(
            desk.seen.lock().unwrap().len(),
            4,
            "none of those reached the node"
        );
        // A node without a co-sign desk refuses the steps.
        let r = as_cert(
            &site(),
            &ack_req("/cosign/request", "X-Nexus-Ack: 1\r\n"),
            Some(&op()),
            Some(b"op-cert"),
        );
        assert!(r.starts_with("HTTP/1.1 404"), "{r}");
        // Only POST takes a step.
        for m in ["GET", "PUT", "DELETE"] {
            let r = as_cert(
                &s,
                &format!("{m} /cosign/confirm HTTP/1.1\r\nX-Nexus-Ack: 1\r\n\r\n"),
                Some(&op()),
                Some(b"op-cert"),
            );
            assert!(
                r.starts_with("HTTP/1.1 404") || r.starts_with("HTTP/1.1 405"),
                "{m}: {r}"
            );
        }
        assert_eq!(desk.seen.lock().unwrap().len(), 4);
    }

    #[test]
    fn the_browser_icon_request_gets_nothing() {
        let r = get("/favicon.ico");
        assert!(r.starts_with("HTTP/1.1 204 No Content"), "{r}");
        assert!(r.ends_with("\r\n\r\n"), "no body");
    }

    #[test]
    fn http_1_1_keeps_the_connection_unless_asked_not_to() {
        let s = site();
        assert!(respond(&s, b"GET / HTTP/1.1\r\n\r\n").keep_alive);
        assert!(text(&s, "GET / HTTP/1.1\r\n\r\n").contains("Connection: keep-alive\r\n"));
        assert!(!respond(&s, b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n").keep_alive);
        assert!(!respond(&s, b"GET / HTTP/1.0\r\n\r\n").keep_alive);
        assert!(
            !respond(&s, b"POST / HTTP/1.1\r\n\r\n").keep_alive,
            "errors close"
        );
        assert!(!respond(&s, b"GET /nope HTTP/1.1\r\n\r\n").keep_alive);
    }
}
