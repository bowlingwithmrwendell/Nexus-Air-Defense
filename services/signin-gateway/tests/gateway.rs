//! A-1b (#48) gateway tests: every attempt is audited exactly once, nothing bad reaches Keycloak.
//!
//! A fake Keycloak stands in for the real one (the real one runs in the `a1b-spike` workflow).
//! Cards come from the E-1 test CA.
//!
//! | Task | Tests |
//! |---|---|
//! | #113 role decisions come back as one audited answer | `valid_card_*`, `keycloak_html_denial_*` |
//! | #114 refuse other CA, expired, revoked; fail closed; no refresh token | `card_from_another_ca_*`, `expired_card_*`, `revoked_*`, `keycloak_down_*`, `refresh_token_*` |
//! | #115 audit every attempt; nothing loosened | every test checks its single audit record; `injected_certificate_header_*`, `no_card_*`, `plain_text_*`, `other_paths_*` |

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use nexus_signin_gateway::{url_encode, Config, Gateway, CERT_HEADER};
use nexus_test_pki::{TestCert, TestPki};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN_PATH: &str = "/realms/nad/protocol/openid-connect/token";

#[derive(Clone)]
enum Mode {
    Token { refresh: bool },
    JsonError(&'static str, &'static str),
    Html,
    Hang,
}

/// What the fake Keycloak received.
#[derive(Default)]
struct Seen {
    requests: Vec<(String, Vec<(String, String)>)>,
}

struct Fixture {
    pki: TestPki,
    addr: SocketAddr,
    audit: Arc<Mutex<Vec<Value>>>,
    seen: Arc<Mutex<Seen>>,
    mode: Arc<Mutex<Mode>>,
    _server_cert: TestCert,
}

async fn fake_keycloak(mode: Arc<Mutex<Mode>>, seen: Arc<Mutex<Seen>>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let (mode, seen) = (mode.clone(), seen.clone());
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let (mode, seen) = (mode.clone(), seen.clone());
                    async move {
                        let headers = req
                            .headers()
                            .iter()
                            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                            .collect();
                        seen.lock()
                            .unwrap()
                            .requests
                            .push((req.uri().path().to_string(), headers));
                        let m = mode.lock().unwrap().clone();
                        let (status, body, ct) = match m {
                            Mode::Token { refresh } => {
                                let mut t = json!({"access_token": "aaa.bbb.ccc", "expires_in": 900, "token_type": "Bearer"});
                                if refresh {
                                    t["refresh_token"] = json!("rrr");
                                    t["refresh_expires_in"] = json!(1800);
                                }
                                (200, t.to_string(), "application/json")
                            }
                            Mode::JsonError(e, d) => (
                                400,
                                json!({"error": e, "error_description": d}).to_string(),
                                "application/json",
                            ),
                            Mode::Html => (
                                401,
                                "<html><head><title>Sign in to nad</title></head></html>".into(),
                                "text/html",
                            ),
                            Mode::Hang => {
                                tokio::time::sleep(Duration::from_secs(30)).await;
                                (200, "{}".into(), "application/json")
                            }
                        };
                        let mut r = Response::new(Full::new(Bytes::from(body)));
                        *r.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
                        r.headers_mut().insert("content-type", ct.parse().unwrap());
                        Ok::<_, std::convert::Infallible>(r)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    addr
}

impl Fixture {
    async fn start(mode: Mode) -> Self {
        Self::start_with(mode, None).await
    }

    async fn start_with(mode: Mode, upstream: Option<SocketAddr>) -> Self {
        let pki = TestPki::generate().unwrap();
        let server_cert = pki.issue_service_cert("gateway", "signin-gateway").unwrap();
        let mode = Arc::new(Mutex::new(mode));
        let seen = Arc::new(Mutex::new(Seen::default()));
        let upstream = match upstream {
            Some(a) => a,
            None => fake_keycloak(mode.clone(), seen.clone()).await,
        };
        let audit = Arc::new(Mutex::new(Vec::new()));
        let sink = audit.clone();
        let gw = Gateway::new(
            Config {
                node: "core-signin-01".into(),
                server_cert_pem: server_cert.cert_pem.clone().into_bytes(),
                server_key_pem: server_cert.key_pem.clone().into_bytes(),
                card_ca_pem: pki.ca.cert_pem.clone().into_bytes(),
                upstream,
                upstream_host: "localhost:8443".into(),
                token_path: TOKEN_PATH.into(),
                upstream_timeout: Duration::from_secs(2),
            },
            Arc::new(move |ev| sink.lock().unwrap().push(ev)),
        )
        .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(gw.serve(l));
        Self {
            pki,
            addr,
            audit,
            seen,
            mode,
            _server_cert: server_cert,
        }
    }

    /// Sends one HTTP request over TLS, with `card` as the client certificate if given.
    /// Returns (status, body), or None if the connection failed.
    async fn send(
        &self,
        card: Option<&TestCert>,
        method: &str,
        path: &str,
        extra: &str,
    ) -> Option<(u16, String)> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.pki.ca.cert_der.clone()))
            .unwrap();
        let b = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
        let cfg = match card {
            Some(c) => b
                .with_client_auth_cert(
                    vec![CertificateDer::from(c.cert_der.clone())],
                    PrivateKeyDer::from_pem_slice(c.key_pem.as_bytes()).unwrap(),
                )
                .unwrap(),
            None => b.with_no_client_auth(),
        };
        let tcp = TcpStream::connect(self.addr).await.ok()?;
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .ok()?;
        let body = "grant_type=password&client_id=nad-console";
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
            body.len()
        );
        tls.write_all(req.as_bytes()).await.ok()?;
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), tls.read_to_end(&mut out)).await;
        let text = String::from_utf8_lossy(&out).to_string();
        let status = text.split(' ').nth(1)?.parse().ok()?;
        let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        Some((status, body))
    }

    /// Waits for exactly `n` audit records and returns them.
    async fn audit(&self, n: usize) -> Vec<Value> {
        let t = Instant::now();
        while self.audit.lock().unwrap().len() < n && t.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await; // and no extra record follows
        let a = self.audit.lock().unwrap().clone();
        assert_eq!(a.len(), n, "expected {n} audit record(s): {a:#?}");
        for ev in &a {
            check_schema(ev);
        }
        a
    }

    fn forwarded(&self) -> usize {
        self.seen.lock().unwrap().requests.len()
    }
}

fn check_schema(ev: &Value) {
    let schema = nexus_schemas::schema("security.audit.v1").unwrap();
    for f in schema["required"].as_array().unwrap() {
        assert!(ev.get(f.as_str().unwrap()).is_some(), "missing {f} in {ev}");
    }
    for k in ev.as_object().unwrap().keys() {
        assert!(schema["properties"].get(k).is_some(), "{k} not in schema");
    }
    assert_eq!(ev["action"], "CARD_SIGN_IN");
}

fn serial(c: &TestCert) -> String {
    nexus_test_pki::hex(&c.serial)
}

#[tokio::test]
async fn valid_card_gets_keycloaks_token_and_one_allow_record_with_name_and_serial() {
    let f = Fixture::start(Mode::Token { refresh: false }).await;
    let (status, body) = f
        .send(Some(&f.pki.operator), "POST", TOKEN_PATH, "")
        .await
        .unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["access_token"],
        "aaa.bbb.ccc"
    );
    let a = f.audit(1).await;
    assert_eq!(a[0]["decision"], "ALLOW");
    assert_eq!(a[0]["automated_response_taken"], "TOKEN_ISSUED");
    assert_eq!(a[0]["actor"]["principal_id"], "Test Operator 01");
    assert_eq!(a[0]["actor"]["source_ip"], "127.0.0.1");
    assert!(a[0]["resource"]
        .as_str()
        .unwrap()
        .ends_with(&serial(&f.pki.operator)));
    // Keycloak got the card certificate from the gateway, URL-encoded PEM.
    let seen = f.seen.lock().unwrap();
    let headers = &seen.requests[0].1;
    let certs: Vec<_> = headers.iter().filter(|(k, _)| k == CERT_HEADER).collect();
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].1, url_encode(&f.pki.operator.cert_pem));
}

#[tokio::test]
async fn injected_certificate_header_is_dropped_and_replaced_by_the_real_card() {
    let f = Fixture::start(Mode::Token { refresh: false }).await;
    let forged = format!(
        "{CERT_HEADER}: {}\r\nX-Forwarded-For: 10.6.6.6\r\n",
        url_encode(&f.pki.supervisor.cert_pem)
    );
    let (status, _) = f
        .send(Some(&f.pki.operator), "POST", TOKEN_PATH, &forged)
        .await
        .unwrap();
    assert_eq!(status, 200);
    let headers = f.seen.lock().unwrap().requests[0].1.clone();
    let certs: Vec<_> = headers
        .iter()
        .filter(|(k, _)| k == CERT_HEADER)
        .map(|(_, v)| v)
        .collect();
    assert_eq!(
        certs,
        vec![&url_encode(&f.pki.operator.cert_pem)],
        "a client-supplied certificate header reached Keycloak"
    );
    let xff: Vec<_> = headers
        .iter()
        .filter(|(k, _)| k == "x-forwarded-for")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(xff, vec!["127.0.0.1"]);
    f.audit(1).await;
}

#[tokio::test]
async fn no_card_is_refused_never_forwarded_and_audited() {
    let f = Fixture::start(Mode::Token { refresh: false }).await;
    let (status, body) = f.send(None, "POST", TOKEN_PATH, "").await.unwrap();
    assert_eq!(status, 401);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["error"],
        "access_denied"
    );
    let a = f.audit(1).await;
    assert_eq!(
        (
            a[0]["decision"].as_str(),
            a[0]["threat_indicators"][0].as_str()
        ),
        (Some("DENY"), Some("CARD_CERT_MISSING"))
    );
    assert_eq!(f.forwarded(), 0);
}

#[tokio::test]
async fn card_from_another_ca_is_refused_with_its_name_and_never_forwarded() {
    let f = Fixture::start(Mode::Token { refresh: false }).await;
    let (status, _) = f
        .send(Some(&f.pki.wrong_issuer), "POST", TOKEN_PATH, "")
        .await
        .unwrap();
    assert_eq!(status, 403);
    let a = f.audit(1).await;
    assert_eq!(a[0]["threat_indicators"][0], "CARD_CERT_WRONG_ISSUER");
    assert_eq!(
        a[0]["actor"]["principal_id"],
        "Test Operator 03 (wrong issuer)"
    );
    assert!(a[0]["resource"]
        .as_str()
        .unwrap()
        .ends_with(&serial(&f.pki.wrong_issuer)));
    assert_eq!(f.forwarded(), 0);
}

#[tokio::test]
async fn expired_card_is_refused_and_never_forwarded() {
    let f = Fixture::start(Mode::Token { refresh: false }).await;
    let (status, _) = f
        .send(Some(&f.pki.expired), "POST", TOKEN_PATH, "")
        .await
        .unwrap();
    assert_eq!(status, 403);
    assert_eq!(
        f.audit(1).await[0]["threat_indicators"][0],
        "CARD_CERT_EXPIRED"
    );
    assert_eq!(f.forwarded(), 0);
}

#[tokio::test]
async fn revoked_card_refused_by_keycloak_is_audited_as_revoked() {
    let f = Fixture::start(Mode::JsonError(
        "invalid_request",
        "Certificate's been revoked.",
    ))
    .await;
    let (status, body) = f
        .send(Some(&f.pki.revoked), "POST", TOKEN_PATH, "")
        .await
        .unwrap();
    assert_eq!(status, 403);
    assert!(
        !body.contains("revoked"),
        "Keycloak's wording leaked to the client: {body}"
    );
    let a = f.audit(1).await;
    assert_eq!(
        (
            a[0]["decision"].as_str(),
            a[0]["threat_indicators"][0].as_str()
        ),
        (Some("DENY"), Some("CARD_CERT_REVOKED"))
    );
}

#[tokio::test]
async fn revocation_check_failure_is_audited_as_fail_closed() {
    let f = Fixture::start(Mode::JsonError("invalid_request", "OCSP check failed")).await;
    let (status, _) = f
        .send(Some(&f.pki.operator), "POST", TOKEN_PATH, "")
        .await
        .unwrap();
    assert_eq!(status, 403);
    let a = f.audit(1).await;
    assert_eq!(a[0]["threat_indicators"][0], "REVOCATION_CHECK_FAILED");
    assert_eq!(
        a[0]["automated_response_taken"],
        "SIGN_IN_REFUSED_FAIL_CLOSED"
    );
}

#[tokio::test]
async fn keycloak_html_denial_becomes_an_oauth_error_and_a_no_role_record() {
    let f = Fixture::start(Mode::Html).await;
    let (status, body) = f
        .send(Some(&f.pki.operator), "POST", TOKEN_PATH, "")
        .await
        .unwrap();
    assert_eq!(status, 403);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["error"],
        "access_denied",
        "{body}"
    );
    assert_eq!(f.audit(1).await[0]["threat_indicators"][0], "NO_NAD_ROLE");
}

#[tokio::test]
async fn keycloak_down_fails_closed_with_503_and_a_record() {
    // Nothing listens on this port.
    let dead: SocketAddr = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let f = Fixture::start_with(Mode::Token { refresh: false }, Some(dead)).await;
    let (status, _) = f
        .send(Some(&f.pki.operator), "POST", TOKEN_PATH, "")
        .await
        .unwrap();
    assert_eq!(status, 503);
    let a = f.audit(1).await;
    assert_eq!(a[0]["threat_indicators"][0], "KEYCLOAK_UNAVAILABLE");
    assert_eq!(
        a[0]["automated_response_taken"],
        "SIGN_IN_REFUSED_FAIL_CLOSED"
    );
}

#[tokio::test]
async fn keycloak_hanging_fails_closed_within_the_timeout() {
    let f = Fixture::start(Mode::Hang).await;
    let t = Instant::now();
    let (status, _) = f
        .send(Some(&f.pki.operator), "POST", TOKEN_PATH, "")
        .await
        .unwrap();
    assert_eq!(status, 503);
    assert!(t.elapsed() < Duration::from_secs(5));
    assert_eq!(
        f.audit(1).await[0]["threat_indicators"][0],
        "KEYCLOAK_UNAVAILABLE"
    );
}

#[tokio::test]
async fn refresh_token_is_never_passed_on_even_if_keycloak_sends_one() {
    let f = Fixture::start(Mode::Token { refresh: true }).await;
    let (status, body) = f
        .send(Some(&f.pki.operator), "POST", TOKEN_PATH, "")
        .await
        .unwrap();
    assert_eq!(status, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(
        v.get("refresh_token").is_none() && v.get("refresh_expires_in").is_none(),
        "{body}"
    );
    assert_eq!(
        f.audit(1).await[0]["threat_indicators"][0],
        "REFRESH_TOKEN_STRIPPED"
    );
}

#[tokio::test]
async fn other_paths_and_methods_are_refused_and_never_forwarded() {
    let f = Fixture::start(Mode::Token { refresh: false }).await;
    for (m, p) in [
        ("GET", TOKEN_PATH),
        ("POST", "/admin/realms/nad/users"),
        ("POST", "/realms/master/protocol/openid-connect/token"),
    ] {
        let (status, _) = f.send(Some(&f.pki.operator), m, p, "").await.unwrap();
        assert_eq!(status, 404, "{m} {p}");
    }
    let a = f.audit(3).await;
    assert!(a
        .iter()
        .all(|e| e["threat_indicators"][0] == "PATH_NOT_ALLOWED"));
    assert_eq!(f.forwarded(), 0);
}

#[tokio::test]
async fn plain_text_and_aborted_handshakes_are_audited_too() {
    let f = Fixture::start(Mode::Token { refresh: false }).await;
    let mut tcp = TcpStream::connect(f.addr).await.unwrap();
    tcp.write_all(b"POST /realms/nad/protocol/openid-connect/token HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), tcp.read_to_end(&mut buf)).await;
    drop(tcp);
    let a = f.audit(1).await;
    assert_eq!(a[0]["threat_indicators"][0], "TLS_HANDSHAKE_FAILED");
    assert_eq!(f.forwarded(), 0);
    let _ = &f.mode;
}

#[test]
fn gateway_refuses_to_start_without_a_card_ca() {
    let pki = TestPki::generate().unwrap();
    let c = pki.issue_service_cert("gateway", "signin-gateway").unwrap();
    let r = Gateway::new(
        Config {
            node: "x".into(),
            server_cert_pem: c.cert_pem.into_bytes(),
            server_key_pem: c.key_pem.into_bytes(),
            card_ca_pem: Vec::new(),
            upstream: "127.0.0.1:1".parse().unwrap(),
            upstream_host: "x".into(),
            token_path: TOKEN_PATH.into(),
            upstream_timeout: Duration::from_secs(1),
        },
        Arc::new(|_| {}),
    );
    assert!(r.is_err());
}
