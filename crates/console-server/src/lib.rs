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
//!     └─ every reply: no-store, strict CSP, no cookies; "/" also clears site data, so no
//!        login, token or cache from one session is there for the next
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

/// The console's three files, read once at start. Nothing else on disk can be served.
pub struct Site {
    files: HashMap<&'static str, (Vec<u8>, &'static str)>,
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
        Ok(Self { files })
    }
}

/// The reply to one request head (everything up to the blank line). Pure, so it is tested
/// without a network.
pub fn respond(site: &Site, head: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let mut parts = text.lines().next().unwrap_or_default().split(' ');
    let (method, target, version) = (parts.next(), parts.next(), parts.next());
    if !matches!(version, Some("HTTP/1.1" | "HTTP/1.0")) || parts.next().is_some() {
        return reply(
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            b"bad request",
            false,
        );
    }
    if !matches!(method, Some("GET" | "HEAD")) {
        return reply(
            405,
            "Method Not Allowed",
            "text/plain; charset=utf-8",
            b"GET only",
            false,
        );
    }
    let path = target.unwrap_or_default();
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let name = match path {
        "/" | "/index.html" => "index.html",
        "/app.js" => "app.js",
        "/theme.css" => "theme.css",
        _ => {
            return reply(
                404,
                "Not Found",
                "text/plain; charset=utf-8",
                b"not found",
                false,
            )
        }
    };
    let (body, kind) = &site.files[name];
    let mut out = reply(200, "OK", kind, body, name == "index.html");
    if method == Some("HEAD") {
        let head_end = out
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map_or(out.len(), |i| i + 4);
        out.truncate(head_end);
    }
    out
}

fn reply(code: u16, reason: &str, kind: &str, body: &[u8], fresh_session: bool) -> Vec<u8> {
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
         Connection: close\r\n",
        body.len()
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

fn handle(tcp: TcpStream, config: Arc<ServerConfig>, site: &Site) -> std::io::Result<()> {
    tcp.set_nonblocking(false)?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))?;
    let conn = ServerConnection::new(config).map_err(std::io::Error::other)?;
    let mut tls = StreamOwned::new(conn, tcp);
    // The handshake runs on first read; a refused certificate ends here with an error.
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tls.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(&buf[..n]);
        if head.len() > MAX_HEAD {
            return Ok(());
        }
    }
    tls.write_all(&respond(site, &head))?;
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
        Site { files }
    }

    fn get(path: &str) -> String {
        String::from_utf8(respond(
            &site(),
            format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes(),
        ))
        .unwrap()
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
            assert!(
                get(p).starts_with("HTTP/1.1 404") || get(p).starts_with("HTTP/1.1 400"),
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
            let r = String::from_utf8(respond(
                &site(),
                format!("{m} / HTTP/1.1\r\n\r\n").as_bytes(),
            ))
            .unwrap();
            assert!(r.starts_with("HTTP/1.1 405"), "{m}");
        }
        let head = String::from_utf8(respond(&site(), b"HEAD / HTTP/1.1\r\n\r\n")).unwrap();
        assert!(head.starts_with("HTTP/1.1 200") && head.ends_with("\r\n\r\n"));
        assert!(String::from_utf8(respond(&site(), b"GET / HTTP/2\r\n\r\n"))
            .unwrap()
            .starts_with("HTTP/1.1 400"));
        assert!(String::from_utf8(respond(&site(), b"garbage"))
            .unwrap()
            .starts_with("HTTP/1.1 400"));
    }
}
