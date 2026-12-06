//! C-1 (#213): the console over real mutual TLS. A fresh test PKI per test; the server runs on a
//! loopback port; the client is rustls with or without a card.
//!
//! | Acceptance criterion | Tests |
//! |---|---|
//! | Served only over mTLS; a browser without a client certificate gets nothing | `no_card_gets_nothing`, `plain_http_gets_nothing`, the refused-card tests |
//! | No login or token kept between sessions | `the_page_says_store_nothing_and_clears_the_site` (+ console/test for the code) |
//! | C-5: sign-in is the card's; the session stays on the node, never in the browser | `signing_in_over_mtls_is_the_cards_and_leaves_nothing_in_the_browser` |
//! | C-7: the failover controls get the name and role from the card, never the request | `failover_controls_take_name_and_role_from_the_card` |
//! | C-6: a co-sign step gets the card's name AND its certificate from the handshake | `co_sign_steps_take_the_card_from_the_handshake` |

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use nexus_console_server::{serve, tls_config, Site};
use nexus_test_pki::{TestCert, TestPki};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

fn crl_pem(der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN X509 CRL-----\n{}\n-----END X509 CRL-----\n",
        lines.join("\n")
    )
}

/// A node's air picture, as the edge's display feed hands it over (C-2).
struct TestFeed;
const PICTURE: &str = r#"{"frame_ms":100,"picture_ms":90,"link":"ISOLATED","tracks":[{"id":"EDGE-US-SW-04-T00001","e":1.5,"n":-2.0,"stale":false}]}"#;
impl nexus_console_server::TrackFeed for TestFeed {
    fn latest(&self) -> Option<Arc<str>> {
        Some(Arc::from(PICTURE))
    }
}

/// C-5: stands in for the node: a sign-in opens a session for the card holder's name.
#[derive(Default)]
struct TestNode(std::sync::Mutex<Vec<String>>);
impl nexus_console_server::SignIn for TestNode {
    fn view(&self, principal: &str) -> nexus_console_server::SessionView {
        let on = self.0.lock().unwrap().iter().any(|p| p == principal);
        nexus_console_server::SessionView {
            control: on,
            reason: if on { "SIGNED_IN" } else { "NOT_SIGNED_IN" }.into(),
            can_sign_in: true,
            expires_in_s: on.then_some(900),
        }
    }
    fn sign_in(&self, principal: &str) -> (bool, String) {
        self.0.lock().unwrap().push(principal.into());
        (true, "SESSION_OPEN".into())
    }
}

/// C-7: stands in for the core: answers with the name and role it was given.
struct TestCore;
impl nexus_console_server::FailoverControl for TestCore {
    fn state(&self, principal: &str, role: &str) -> String {
        format!(r#"{{"state":"{principal}|{role}"}}"#)
    }
    fn act(
        &self,
        action: nexus_console_server::FailoverAction,
        principal: &str,
        role: &str,
    ) -> (bool, String) {
        let ok = role == nexus_console_server::SHIFT_SUPERVISOR_ROLE;
        (
            ok,
            format!(r#"{{"act":"{}|{principal}|{role}"}}"#, action.as_str()),
        )
    }
}

/// C-6: stands in for the node's co-sign desk: says which test card's certificate it was given.
struct TestDesk {
    operator: Vec<u8>,
    supervisor: Vec<u8>,
}
impl TestDesk {
    fn which(&self, cert: &[u8]) -> &'static str {
        if cert == self.operator.as_slice() {
            "CERT_IS_OPERATOR"
        } else if cert == self.supervisor.as_slice() {
            "CERT_IS_SUPERVISOR"
        } else {
            "CERT_UNKNOWN"
        }
    }
}
impl nexus_console_server::CoSignDesk for TestDesk {
    fn state(&self, _: &str, cert: &[u8]) -> Option<nexus_console_server::CoSignState> {
        Some(nexus_console_server::CoSignState {
            step: "NONE".into(),
            operator: None,
            supervisor: None,
            step_expires_in_s: None,
            may: "NONE".into(),
            last: Some("REFUSED".into()),
            last_reason: Some(self.which(cert).into()),
            last_operator: None,
            last_supervisor: None,
        })
    }
    fn step(&self, _: nexus_console_server::CoSignStep, _: &str, cert: &[u8]) -> (bool, String) {
        (true, self.which(cert).into())
    }
}

struct Console {
    port: u16,
    stop: Arc<AtomicBool>,
    pki: TestPki,
    dir: std::path::PathBuf,
}

impl Drop for Console {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start_with_crl(pki: TestPki, crl: Option<String>) -> Console {
    start_site(pki, crl, None)
}

/// Starts a console server; its files are placeholders, or copied from `files_from`.
fn start_site(pki: TestPki, crl: Option<String>, files_from: Option<&std::path::Path>) -> Console {
    let dir = std::env::temp_dir().join(format!(
        "nad-c1-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("index.html"),
        "<!doctype html><canvas id=\"scope\"></canvas>",
    )
    .unwrap();
    std::fs::write(dir.join("app.js"), "export {};").unwrap();
    std::fs::write(dir.join("theme.css"), "body{}").unwrap();
    if let Some(src) = files_from {
        for f in ["index.html", "app.js", "theme.css"] {
            std::fs::copy(src.join(f), dir.join(f)).unwrap();
        }
    }
    let server = pki.issue_service_cert("console", "edge-console").unwrap();
    let crl = crl.unwrap_or_else(|| pki.crl_pem.clone());
    let config = tls_config(
        pki.ca.cert_pem.as_bytes(),
        crl.as_bytes(),
        server.cert_pem.as_bytes(),
        server.key_pem.as_bytes(),
    )
    .expect("server settings");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let site = Arc::new(
        Site::load(&dir)
            .unwrap()
            .with_feed(Arc::new(TestFeed))
            .with_signin(Arc::new(TestNode::default()))
            .with_failover(Arc::new(TestCore))
            .with_cosign(Arc::new(TestDesk {
                operator: pki.operator.cert_der.clone(),
                supervisor: pki.supervisor.cert_der.clone(),
            })),
    );
    let s = stop.clone();
    std::thread::spawn(move || serve(listener, config, site, s));
    Console {
        port,
        stop,
        pki,
        dir,
    }
}

fn start() -> Console {
    start_with_crl(TestPki::generate().unwrap(), None)
}

/// One GET over TLS. `Err` = the connection was refused or produced no reply.
fn get(c: &Console, card: Option<&TestCert>, path: &str) -> Result<String, String> {
    send(
        c,
        card,
        &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    )
}

/// One request over TLS, as given. `Err` = the connection was refused or produced no reply.
fn send(c: &Console, card: Option<&TestCert>, request: &str) -> Result<String, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(c.pki.ca.cert_pem.as_bytes()).unwrap())
        .unwrap();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let config = match card {
        Some(card) => builder
            .with_client_auth_cert(
                CertificateDer::pem_slice_iter(card.cert_pem.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap(),
                PrivateKeyDer::from_pem_slice(card.key_pem.as_bytes()).unwrap(),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    let tcp = TcpStream::connect(("127.0.0.1", c.port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let conn = ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
        .unwrap();
    let mut tls = StreamOwned::new(conn, tcp);
    tls.write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    match tls.read_to_end(&mut out) {
        Ok(_) if !out.is_empty() => Ok(String::from_utf8_lossy(&out).into_owned()),
        Ok(_) => Err("no reply".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[test]
fn a_valid_card_gets_the_console() {
    let c = start();
    let page = get(&c, Some(&c.pki.operator), "/").expect("operator card is served");
    assert!(page.starts_with("HTTP/1.1 200 OK"), "{page}");
    assert!(page.contains("<canvas id=\"scope\">"));
    let sup = get(&c, Some(&c.pki.supervisor), "/app.js").unwrap();
    assert!(sup.starts_with("HTTP/1.1 200 OK") && sup.ends_with("export {};"));
}

#[test]
fn no_card_gets_nothing() {
    let c = start();
    let r = get(&c, None, "/");
    assert!(r.is_err(), "served without a client certificate: {r:?}");
    assert!(!format!("{r:?}").contains("canvas"));
}

#[test]
fn expired_revoked_and_foreign_cards_are_refused() {
    let c = start();
    for (name, card) in [
        ("expired", &c.pki.expired),
        ("revoked", &c.pki.revoked),
        ("wrong issuer", &c.pki.wrong_issuer),
    ] {
        let r = get(&c, Some(card), "/");
        assert!(r.is_err(), "{name} card was served: {r:?}");
    }
    // A card revoked after the server started is refused once the server has the new list:
    // proven by starting with a list naming the operator.
    let pki = TestPki::generate().unwrap();
    let crl = crl_pem(
        &pki.crl_revoking(std::slice::from_ref(&pki.operator.serial))
            .unwrap(),
    );
    let c2 = start_with_crl(pki, Some(crl));
    assert!(get(&c2, Some(&c2.pki.operator), "/").is_err());
    assert!(get(&c2, Some(&c2.pki.supervisor), "/").is_ok());
}

#[test]
fn a_stale_revocation_list_refuses_everyone() {
    let pki = TestPki::generate().unwrap();
    let crl = crl_pem(&pki.crl_valid_for_hours(0).unwrap());
    std::thread::sleep(Duration::from_millis(1100));
    let c = start_with_crl(pki, Some(crl));
    let r = get(&c, Some(&c.pki.operator), "/");
    assert!(r.is_err(), "served with a stale revocation list: {r:?}");
}

#[test]
fn a_revocation_list_not_signed_by_our_ca_refuses_everyone() {
    // A forged list: same CA name (every test CA has it), different key. The server cannot
    // trust it to say who is revoked, so every card is refused (fail closed).
    let other = TestPki::generate().unwrap();
    let c = start_with_crl(TestPki::generate().unwrap(), Some(other.crl_pem.clone()));
    let r = get(&c, Some(&c.pki.operator), "/");
    assert!(r.is_err(), "served on a forged revocation list: {r:?}");
}

#[test]
fn plain_http_gets_nothing() {
    let c = start();
    let mut tcp = TcpStream::connect(("127.0.0.1", c.port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut out = Vec::new();
    let _ = tcp.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out);
    assert!(
        !text.contains("HTTP/1.1 200") && !text.contains("canvas"),
        "{text}"
    );
}

#[test]
fn the_page_says_store_nothing_and_clears_the_site() {
    let c = start();
    let page = get(&c, Some(&c.pki.operator), "/").unwrap();
    assert!(page.contains("Cache-Control: no-store\r\n"));
    assert!(page.contains("Clear-Site-Data: \"cache\", \"cookies\", \"storage\"\r\n"));
    assert!(!page.to_ascii_lowercase().contains("set-cookie"));
    assert!(page.contains("Content-Security-Policy: default-src 'none'"));
}

#[test]
fn the_server_will_not_start_half_configured() {
    let pki = TestPki::generate().unwrap();
    let s = pki.issue_service_cert("console", "edge-console").unwrap();
    let (ca, cert, key) = (
        pki.ca.cert_pem.as_bytes(),
        s.cert_pem.as_bytes(),
        s.key_pem.as_bytes(),
    );
    let crl = pki.crl_pem.as_bytes();
    assert!(tls_config(ca, crl, cert, key).is_ok());
    assert!(tls_config(b"", crl, cert, key).is_err(), "no CA");
    assert!(
        tls_config(ca, b"", cert, key).is_err(),
        "no revocation list"
    );
    assert!(
        tls_config(ca, crl, b"", key).is_err(),
        "no server certificate"
    );
    assert!(tls_config(ca, crl, cert, b"").is_err(), "no server key");
    assert!(Site::load(std::path::Path::new("/nonexistent")).is_err());
}

#[test]
fn the_built_console_is_served_byte_for_byte() {
    // CI builds console/ first and sets NAD_CONSOLE_DIST; locally without it this is skipped.
    let Some(dist) = std::env::var_os("NAD_CONSOLE_DIST") else {
        if std::env::var_os("CI").is_some() {
            panic!("CI must serve the built console: NAD_CONSOLE_DIST not set");
        }
        eprintln!("skipping: console not built (set NAD_CONSOLE_DIST)");
        return;
    };
    let dist = std::path::PathBuf::from(dist);
    let c = start_site(TestPki::generate().unwrap(), None, Some(&dist));
    for (path, file, kind) in [
        ("/", "index.html", "text/html"),
        ("/app.js", "app.js", "text/javascript"),
        ("/theme.css", "theme.css", "text/css"),
    ] {
        let r = get(&c, Some(&c.pki.operator), path).unwrap();
        let (head, body) = r.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{path}: {head}");
        assert!(
            head.contains(&format!("Content-Type: {kind}")),
            "{path}: {head}"
        );
        assert_eq!(
            body,
            std::fs::read_to_string(dist.join(file)).unwrap(),
            "{path}"
        );
    }
    assert!(get(&c, None, "/app.js").is_err(), "no card, no app");
}

#[test]
fn the_air_picture_needs_a_card_too() {
    let c = start();
    let r = get(&c, Some(&c.pki.operator), "/tracks").unwrap();
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    assert!(r.contains("Content-Type: application/json"));
    assert!(r.ends_with(PICTURE));
    assert!(get(&c, None, "/tracks").is_err(), "no card, no tracks");
    assert!(get(&c, Some(&c.pki.revoked), "/tracks").is_err());
}

#[test]
fn one_connection_carries_many_polls() {
    // The console polls about ten times a second; each poll must not cost a new handshake.
    let c = start();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(c.pki.ca.cert_pem.as_bytes()).unwrap())
        .unwrap();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            CertificateDer::pem_slice_iter(c.pki.operator.cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            PrivateKeyDer::from_pem_slice(c.pki.operator.key_pem.as_bytes()).unwrap(),
        )
        .unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", c.port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let conn = ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
        .unwrap();
    let mut tls = StreamOwned::new(conn, tcp);
    let started = std::time::Instant::now();
    for _ in 0..50 {
        tls.write_all(b"GET /tracks HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        // Read exactly one reply: head, then Content-Length bytes.
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            tls.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap();
        assert!(head.contains("Connection: keep-alive"), "{head}");
        let len: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .unwrap()
            .parse()
            .unwrap();
        let mut body = vec![0u8; len];
        tls.read_exact(&mut body).unwrap();
        assert_eq!(body, PICTURE.as_bytes());
    }
    let per_poll = started.elapsed() / 50;
    assert!(
        per_poll < Duration::from_millis(20),
        "{per_poll:?} per poll"
    );
}

#[test]
fn signing_in_over_mtls_is_the_cards_and_leaves_nothing_in_the_browser() {
    let c = start();
    let session = |card: &TestCert| {
        let r = get(&c, Some(card), "/session").unwrap();
        assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
        r
    };
    assert!(session(&c.pki.operator).contains(r#""state":"VIEW_ONLY""#));
    let signin = "POST /signin HTTP/1.1\r\nHost: localhost\r\nX-Nexus-Ack: 1\r\n\
                  Content-Length: 0\r\nConnection: close\r\n\r\n";
    let r = send(&c, Some(&c.pki.operator), signin).unwrap();
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    assert!(r.contains(r#""decision":"ALLOW""#), "{r}");
    assert!(
        r.contains(r#""card":"Test Operator 01""#),
        "the name is the card's: {r}"
    );
    // On a new connection (a fresh page) the operator's card is still the operator's session;
    // the supervisor's card on the same console has none of it.
    let op = session(&c.pki.operator);
    assert!(op.contains(r#""state":"CONTROL""#), "{op}");
    let sup = session(&c.pki.supervisor);
    assert!(sup.contains(r#""state":"VIEW_ONLY""#) && sup.contains("Test Supervisor 01"));
    // Nothing for the browser to keep: no cookie, no-store, and no token in any reply.
    for r in [&r, &op, &sup] {
        assert!(r.contains("Cache-Control: no-store\r\n"));
        assert!(!r.to_ascii_lowercase().contains("set-cookie"), "{r}");
        assert!(
            !r.contains("nad1.") && !r.to_ascii_lowercase().contains("token"),
            "{r}"
        );
    }
    // No card, or a refused card: no session state and no sign-in at all.
    assert!(get(&c, None, "/session").is_err());
    assert!(send(&c, Some(&c.pki.revoked), signin).is_err());
}

#[test]
fn co_sign_steps_take_the_card_from_the_handshake() {
    let c = start();
    let step = |card: &TestCert, path: &str, extra: &str| {
        send(
            &c,
            Some(card),
            &format!(
                "POST {path} HTTP/1.1\r\nHost: localhost\r\nX-Nexus-Ack: 1\r\n{extra}Connection: close\r\n\r\n"
            ),
        )
        .unwrap()
    };
    let r = step(&c.pki.operator, "/cosign/request", "");
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    assert!(r.contains(r#""reason":"CERT_IS_OPERATOR""#), "{r}");
    assert!(r.contains(r#""card":"Test Operator 01""#), "{r}");
    let r = step(&c.pki.supervisor, "/cosign/approve", "");
    assert!(r.contains(r#""reason":"CERT_IS_SUPERVISOR""#), "{r}");
    // The operator's card, claiming the supervisor in the request, is still the operator's.
    let r = step(
        &c.pki.operator,
        "/cosign/approve",
        "X-Principal: Test Supervisor 01\r\nX-Card-Cert: supervisor\r\n",
    );
    assert!(r.contains(r#""reason":"CERT_IS_OPERATOR""#), "{r}");
    // The session poll carries the co-sign for the card in the handshake.
    let r = get(&c, Some(&c.pki.supervisor), "/session").unwrap();
    assert!(r.contains(r#""last_reason":"CERT_IS_SUPERVISOR""#), "{r}");
    assert!(r.contains("Cache-Control: no-store\r\n"));
    assert!(!r.to_ascii_lowercase().contains("set-cookie"), "{r}");
    // A refused card takes no step at all.
    assert!(send(
        &c,
        Some(&c.pki.revoked),
        "POST /cosign/request HTTP/1.1\r\nHost: localhost\r\nX-Nexus-Ack: 1\r\n\r\n"
    )
    .is_err());
}

#[test]
fn failover_controls_take_name_and_role_from_the_card() {
    let c = start();
    let post = |card: Option<&TestCert>, path: &str, extra: &str| {
        send(
            &c,
            card,
            &format!(
                "POST {path} HTTP/1.1\r\nHost: localhost\r\nX-Nexus-Ack: 1\r\n{extra}Connection: close\r\n\r\n"
            ),
        )
    };
    let r = get(&c, Some(&c.pki.operator), "/failover").unwrap();
    assert!(
        r.ends_with(r#"{"state":"Test Operator 01|operator"}"#),
        "{r}"
    );
    let r = get(&c, Some(&c.pki.supervisor), "/failover").unwrap();
    assert!(
        r.ends_with(r#"{"state":"Test Supervisor 01|ATC_SHIFT_SUPERVISOR"}"#),
        "{r}"
    );
    let r = post(Some(&c.pki.supervisor), "/failover/now", "").unwrap();
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    assert!(r.ends_with(r#"{"act":"FAIL_OVER_NOW|Test Supervisor 01|ATC_SHIFT_SUPERVISOR"}"#));
    // An operator's card claiming the role in the request is still an operator.
    let r = post(
        Some(&c.pki.operator),
        "/failover/failback",
        "X-Role: ATC_SHIFT_SUPERVISOR\r\nX-Principal: Test Supervisor 01\r\n",
    )
    .unwrap();
    assert!(r.starts_with("HTTP/1.1 403"), "{r}");
    assert!(
        r.ends_with(r#"{"act":"FAILBACK|Test Operator 01|operator"}"#),
        "{r}"
    );
    // No card, or a revoked one: nothing at all.
    assert!(post(None, "/failover/now", "").is_err());
    assert!(post(Some(&c.pki.revoked), "/failover/now", "").is_err());
    assert!(get(&c, None, "/failover").is_err());
}
