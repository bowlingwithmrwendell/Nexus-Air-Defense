//! NAD sign-in gateway (A-1b, #48; ADR-003, Product Owner decision 2026-11-23).
//!
//! ```text
//!  operator card ──TLS 1.3──► gateway ──internal HTTP──► Keycloak ──► FreeIPA
//!                              1. card proves it holds its key (TLS handshake)
//!                              2. chain to the FreeIPA CA, dates, client-auth use (webpki)
//!                                 test CA refused in production builds (E-1)
//!                              3. only the token endpoint, only POST
//!                              4. drops any certificate header the client sent; adds the
//!                                 verified card certificate itself
//!                              5. Keycloak decides user, groups, revocation (OCSP), token
//!                              6. ONE security.audit.v1 record per attempt, whatever happened
//! ```
//!
//! Why it exists: the A-1b spike showed Keycloak records only some refusals, and a card from
//! another CA leaves no trace at all. Every attempt passes through here, so every attempt is
//! audited. **Fail closed:** no card, a bad card or an unreachable Keycloak means no token, and
//! there is no other way in (no password, no cache). A refresh token is never passed on.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{HeaderValue, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use nexus_security::access::{audit_event, Decision, LoginRequest};
use nexus_security::issuer::{check_issuer_allowed, IssuerRefusal};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, RootCertStore, ServerConfig,
    SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use x509_parser::prelude::*;

/// Header Keycloak's `nginx` certificate lookup reads: the URL-encoded PEM of the card.
pub const CERT_HEADER: &str = "ssl-client-cert";
/// Largest request or response body passed through.
const BODY_LIMIT: usize = 64 * 1024;

/// Where the audit records go (A-9 routes them to the WORM log).
pub type AuditSink = Arc<dyn Fn(Value) + Send + Sync>;

/// Gateway settings. Nothing here is a secret except the server's own TLS key.
#[derive(Clone)]
pub struct Config {
    /// This gateway's name in audit records.
    pub node: String,
    /// The TLS certificate chain and key operators' consoles connect to (PEM).
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Vec<u8>,
    /// The CA whose cards are accepted: FreeIPA's CA (PEM, one or more certificates).
    pub card_ca_pem: Vec<u8>,
    /// Keycloak's internal HTTP address. Must not be reachable except through the gateway.
    pub upstream: SocketAddr,
    /// `Host` header for Keycloak.
    pub upstream_host: String,
    /// The one path passed through, e.g. `/realms/nad/protocol/openid-connect/token`.
    pub token_path: String,
    /// How long to wait for Keycloak before failing closed.
    pub upstream_timeout: Duration,
}

impl fmt::Debug for Config {
    // Never print the server key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("node", &self.node)
            .field("upstream", &self.upstream)
            .field("token_path", &self.token_path)
            .finish_non_exhaustive()
    }
}

/// Why a card was refused before Keycloak was asked. Each maps to an audit indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardRefusal {
    Missing,
    WrongIssuer,
    Expired,
    NotACard,
    TestCaInProduction,
    Invalid,
}

impl CardRefusal {
    pub fn indicator(self) -> &'static str {
        match self {
            Self::Missing => "CARD_CERT_MISSING",
            Self::WrongIssuer => "CARD_CERT_WRONG_ISSUER",
            Self::Expired => "CARD_CERT_EXPIRED",
            Self::NotACard => "CARD_CERT_NOT_A_CARD",
            Self::TestCaInProduction => "TEST_CA_IN_PRODUCTION",
            Self::Invalid => "CARD_CERT_INVALID",
        }
    }
}

/// Asks every console for a card during the handshake and checks that the card holds its key
/// (the TLS signature), but leaves the chain check until after the handshake. That way a bad
/// card gets an audit record with its name and serial instead of a silent TLS abort. Nothing
/// is ever passed to Keycloak until [`check_card`] has accepted the chain.
#[derive(Debug)]
struct ProveKeyNowCheckChainAfter {
    inner: Arc<dyn ClientCertVerifier>,
}

impl ClientCertVerifier for ProveKeyNowCheckChainAfter {
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        false
    }
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }
    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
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

/// A card that passed the gateway's own checks.
#[derive(Debug, Clone)]
pub struct Card {
    pub principal: String,
    pub serial: String,
    pub der: Vec<u8>,
}

struct Shared {
    cfg: Config,
    chain: Arc<dyn ClientCertVerifier>,
    audit: AuditSink,
}

/// The running gateway's TLS settings and card checker.
pub struct Gateway {
    shared: Arc<Shared>,
    acceptor: TlsAcceptor,
}

impl Gateway {
    /// Builds the gateway. Refuses to start without a card CA, a server certificate and key.
    pub fn new(cfg: Config, audit: AuditSink) -> Result<Self, String> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(&cfg.card_ca_pem) {
            let c = c.map_err(|e| format!("card CA: {e}"))?;
            roots.add(c).map_err(|e| format!("card CA: {e}"))?;
        }
        if roots.is_empty() {
            return Err("card CA: no certificate".into());
        }
        let chain = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| format!("card CA: {e}"))?;
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(&cfg.server_cert_pem)
                .collect::<Result<_, _>>()
                .map_err(|e| format!("server certificate: {e}"))?;
        let key = PrivateKeyDer::from_pem_slice(&cfg.server_key_pem)
            .map_err(|e| format!("server key: {e}"))?;
        let tls = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_client_cert_verifier(Arc::new(ProveKeyNowCheckChainAfter {
                inner: chain.clone(),
            }))
            .with_single_cert(certs, key)
            .map_err(|e| format!("server certificate: {e}"))?;
        Ok(Self {
            shared: Arc::new(Shared { cfg, chain, audit }),
            acceptor: TlsAcceptor::from(Arc::new(tls)),
        })
    }

    /// Serves connections on `listener` until the task is dropped.
    pub async fn serve(self, listener: TcpListener) {
        loop {
            let Ok((tcp, peer)) = listener.accept().await else {
                continue;
            };
            let acceptor = self.acceptor.clone();
            let shared = self.shared.clone();
            tokio::spawn(async move { handle_connection(shared, acceptor, tcp, peer).await });
        }
    }

    /// Checks a card certificate chain at `now` (also used by the connection handler).
    pub fn check_card(
        &self,
        end_entity: &[u8],
        intermediates: &[Vec<u8>],
        now: SystemTime,
    ) -> Result<Card, CardRefusal> {
        check_card(&self.shared.chain, end_entity, intermediates, now)
    }
}

fn check_card(
    chain: &Arc<dyn ClientCertVerifier>,
    end_entity: &[u8],
    intermediates: &[Vec<u8>],
    now: SystemTime,
) -> Result<Card, CardRefusal> {
    match check_issuer_allowed(end_entity) {
        Ok(()) => {}
        Err(IssuerRefusal::TestCaInProductionBuild) => return Err(CardRefusal::TestCaInProduction),
        Err(IssuerRefusal::Unreadable) => return Err(CardRefusal::Invalid),
    }
    let ee = CertificateDer::from(end_entity.to_vec());
    let mids: Vec<CertificateDer<'static>> = intermediates
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let t = UnixTime::since_unix_epoch(
        now.duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default(),
    );
    chain
        .verify_client_cert(&ee, &mids, t)
        .map_err(|e| match e {
            rustls::Error::InvalidCertificate(c) => match c {
                CertificateError::UnknownIssuer | CertificateError::BadSignature => {
                    CardRefusal::WrongIssuer
                }
                CertificateError::Expired
                | CertificateError::ExpiredContext { .. }
                | CertificateError::NotValidYet
                | CertificateError::NotValidYetContext { .. } => CardRefusal::Expired,
                CertificateError::InvalidPurpose
                | CertificateError::InvalidPurposeContext { .. } => CardRefusal::NotACard,
                _ => CardRefusal::Invalid,
            },
            _ => CardRefusal::Invalid,
        })?;
    let (principal, serial) = names(end_entity);
    Ok(Card {
        principal,
        serial,
        der: end_entity.to_vec(),
    })
}

/// Common name and serial (hex) of a certificate, for the audit record.
fn names(der: &[u8]) -> (String, String) {
    match X509Certificate::from_der(der) {
        Ok((_, c)) => (
            c.subject()
                .iter_common_name()
                .next()
                .and_then(|a| a.as_str().ok())
                .unwrap_or("unknown")
                .to_string(),
            c.raw_serial().iter().map(|b| format!("{b:02x}")).collect(),
        ),
        Err(_) => ("unknown".into(), "unknown".into()),
    }
}

/// What one attempt produced, for its single audit record.
struct Attempt {
    principal: String,
    serial: String,
    peer: SocketAddr,
}

impl Shared {
    fn record(
        &self,
        a: &Attempt,
        action: &str,
        decision: Decision,
        indicators: &[&str],
        response: &str,
    ) {
        let actor = LoginRequest {
            principal: a.principal.clone(),
            role: "unknown".into(),
            local: false,
            device_fingerprint: "unknown".into(),
            source_ip: a.peer.ip().to_string(),
        };
        let resource = format!("signin-gateway/{}/card/{}", self.cfg.node, a.serial);
        (self.audit)(audit_event(
            &actor,
            action,
            &resource,
            decision,
            indicators,
            response,
            SystemTime::now(),
        ));
    }
}

async fn handle_connection(
    shared: Arc<Shared>,
    acceptor: TlsAcceptor,
    tcp: TcpStream,
    peer: SocketAddr,
) {
    let unknown = Attempt {
        principal: "unknown".into(),
        serial: "unknown".into(),
        peer,
    };
    let tls = match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
        Ok(Ok(tls)) => tls,
        // A failed handshake is an attempt too: wrong protocol, a card that could not prove its
        // key, or a client that gave up.
        Ok(Err(_)) | Err(_) => {
            shared.record(
                &unknown,
                "CARD_SIGN_IN",
                Decision::Deny,
                &["TLS_HANDSHAKE_FAILED"],
                "SIGN_IN_REFUSED",
            );
            return;
        }
    };
    let card = {
        let (_, conn) = tls.get_ref();
        match conn.peer_certificates() {
            None | Some([]) => Err((CardRefusal::Missing, unknown)),
            Some([ee, rest @ ..]) => {
                let mids: Vec<Vec<u8>> = rest.iter().map(|c| c.to_vec()).collect();
                check_card(&shared.chain, ee, &mids, SystemTime::now()).map_err(|r| {
                    let (principal, serial) = names(ee);
                    (
                        r,
                        Attempt {
                            principal,
                            serial,
                            peer,
                        },
                    )
                })
            }
        }
    };
    let card = Arc::new(card);
    let svc = hyper::service::service_fn(move |req| {
        let (shared, card) = (shared.clone(), card.clone());
        async move { Ok::<_, std::convert::Infallible>(one_request(&shared, &card, peer, req).await) }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        .serve_connection(TokioIo::new(tls), svc)
        .await;
}

fn json_response(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(body.to_string())));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

fn refused(status: StatusCode, description: &str) -> Response<Full<Bytes>> {
    json_response(
        status,
        json!({"error": "access_denied", "error_description": description}),
    )
}

async fn one_request(
    shared: &Shared,
    card: &Result<Card, (CardRefusal, Attempt)>,
    peer: SocketAddr,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let card = match card {
        Ok(c) => c,
        Err((r, attempt)) => {
            shared.record(
                attempt,
                "CARD_SIGN_IN",
                Decision::Deny,
                &[r.indicator()],
                "SIGN_IN_REFUSED",
            );
            let status = if *r == CardRefusal::Missing {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::FORBIDDEN
            };
            return refused(status, "card refused");
        }
    };
    let attempt = Attempt {
        principal: card.principal.clone(),
        serial: card.serial.clone(),
        peer,
    };
    if req.method() != Method::POST || req.uri().path() != shared.cfg.token_path {
        shared.record(
            &attempt,
            "CARD_SIGN_IN",
            Decision::Deny,
            &["PATH_NOT_ALLOWED"],
            "SIGN_IN_REFUSED",
        );
        return json_response(StatusCode::NOT_FOUND, json!({"error": "not_found"}));
    }
    let content_type = req.headers().get(CONTENT_TYPE).cloned();
    let body = match Limited::new(req.into_body(), BODY_LIMIT).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            shared.record(
                &attempt,
                "CARD_SIGN_IN",
                Decision::Deny,
                &["REQUEST_TOO_LARGE"],
                "SIGN_IN_REFUSED",
            );
            return refused(StatusCode::PAYLOAD_TOO_LARGE, "request too large");
        }
    };
    match tokio::time::timeout(
        shared.cfg.upstream_timeout,
        forward(&shared.cfg, card, peer, content_type, body),
    )
    .await
    {
        Ok(Ok((status, bytes))) => decide(shared, &attempt, status, &bytes),
        Ok(Err(_)) | Err(_) => {
            shared.record(
                &attempt,
                "CARD_SIGN_IN",
                Decision::Deny,
                &["KEYCLOAK_UNAVAILABLE"],
                "SIGN_IN_REFUSED_FAIL_CLOSED",
            );
            json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "temporarily_unavailable", "error_description": "sign-in service unavailable"}),
            )
        }
    }
}

/// Builds the request Keycloak sees. Nothing from the client's headers is copied except the
/// content type, so a client cannot inject a certificate header or forwarding headers.
async fn forward(
    cfg: &Config,
    card: &Card,
    peer: SocketAddr,
    content_type: Option<HeaderValue>,
    body: Bytes,
) -> Result<(StatusCode, Bytes), String> {
    let tcp = TcpStream::connect(cfg.upstream)
        .await
        .map_err(|e| e.to_string())?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(conn);
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(&cfg.token_path)
        .header(HOST, &cfg.upstream_host)
        .header(CERT_HEADER, url_encode(&pem(&card.der)))
        .header("x-forwarded-for", peer.ip().to_string())
        .header("x-forwarded-proto", "https")
        .header(CONTENT_LENGTH, body.len());
    if let Some(ct) = content_type {
        req = req.header(CONTENT_TYPE, ct);
    }
    let req = req.body(Full::new(body)).map_err(|e| e.to_string())?;
    let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
    let status = resp.status();
    let bytes = Limited::new(resp.into_body(), BODY_LIMIT)
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    Ok((status, bytes))
}

/// Turns Keycloak's answer into the client's answer and the attempt's audit record.
fn decide(
    shared: &Shared,
    attempt: &Attempt,
    status: StatusCode,
    body: &[u8],
) -> Response<Full<Bytes>> {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    if status == StatusCode::OK {
        if let Some(Value::Object(mut obj)) = parsed {
            if obj.get("access_token").and_then(Value::as_str).is_some() {
                // Defence in depth: Keycloak is set to issue none, but a refresh token is never
                // passed on even if a misconfiguration produces one.
                let stripped = obj.remove("refresh_token").is_some();
                obj.remove("refresh_expires_in");
                let indicators: &[&str] = if stripped {
                    &["REFRESH_TOKEN_STRIPPED"]
                } else {
                    &[]
                };
                shared.record(
                    attempt,
                    "CARD_SIGN_IN",
                    Decision::Allow,
                    indicators,
                    "TOKEN_ISSUED",
                );
                return json_response(StatusCode::OK, Value::Object(obj));
            }
        }
        shared.record(
            attempt,
            "CARD_SIGN_IN",
            Decision::Deny,
            &["KEYCLOAK_BAD_RESPONSE"],
            "SIGN_IN_REFUSED_FAIL_CLOSED",
        );
        return refused(StatusCode::BAD_GATEWAY, "sign-in refused");
    }
    let description = parsed
        .as_ref()
        .and_then(|v| v["error_description"].as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let error = parsed
        .as_ref()
        .and_then(|v| v["error"].as_str())
        .unwrap_or("")
        .to_string();
    let (indicator, response) = if description.contains("revoked") {
        ("CARD_CERT_REVOKED", "SIGN_IN_REFUSED")
    } else if description.contains("ocsp") || description.contains("crl") {
        ("REVOCATION_CHECK_FAILED", "SIGN_IN_REFUSED_FAIL_CLOSED")
    } else if description.contains("expired") || description.contains("not valid") {
        ("CARD_CERT_EXPIRED", "SIGN_IN_REFUSED")
    } else if parsed.is_none() || error == "access_denied" {
        // Keycloak's deny step answers a direct grant with an HTML page (spike finding 3).
        ("NO_NAD_ROLE", "SIGN_IN_REFUSED")
    } else if error == "invalid_grant" || description.contains("user") {
        ("CARD_USER_UNKNOWN", "SIGN_IN_REFUSED")
    } else {
        ("KEYCLOAK_REFUSED", "SIGN_IN_REFUSED")
    };
    shared.record(
        attempt,
        "CARD_SIGN_IN",
        Decision::Deny,
        &[indicator],
        response,
    );
    // The client always gets a plain OAuth error, never Keycloak's HTML or its wording.
    refused(
        if status.is_server_error() {
            StatusCode::BAD_GATEWAY
        } else {
            StatusCode::FORBIDDEN
        },
        "sign-in refused",
    )
}

fn pem(der: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len() * 4 / 3 + 4);
    for chunk in der.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                b64.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                b64.push('=');
            }
        }
    }
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("ascii"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// Percent-encodes everything except RFC 3986 unreserved characters (as nginx's
/// `$ssl_client_escaped_cert`).
pub fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_round_trips_through_rustls() {
        let der: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        for len in [1, 2, 3, 998, 999, 1000] {
            let p = pem(&der[..len]);
            let back: Vec<_> = CertificateDer::pem_slice_iter(p.as_bytes()).collect();
            assert_eq!(back.len(), 1);
            assert_eq!(back[0].as_ref().unwrap().as_ref(), &der[..len]);
        }
    }

    #[test]
    fn url_encoding_leaves_only_unreserved_characters() {
        let e = url_encode("-----BEGIN CERTIFICATE-----\nAb+/=\n");
        assert_eq!(e, "-----BEGIN%20CERTIFICATE-----%0AAb%2B%2F%3D%0A");
    }
}
