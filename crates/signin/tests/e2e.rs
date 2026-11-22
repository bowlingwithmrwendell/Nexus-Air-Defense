//! A-1a (#24) end to end with the real pieces: E-1 test cards, the SoftHSM2 key store (E-2)
//! signing tokens, and a real swtpm (E-6) quoting device posture.
//!
//! Needs SoftHSM2 (`NAD_PKCS11_MODULE`, `NAD_TOKEN_LABEL`, `SOFTHSM_USER_PIN`) plus `swtpm`
//! and `tpm2-tools`. CI has all of them. Locally without them the test prints a skip line;
//! **in CI (`CI=true`) anything missing is a failure, never a silent skip.**

mod common;

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use common::{assert_audit, sign_in, trust, TTL};
use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
use nexus_posture::tpm_tools::TpmToolsSource;
use nexus_posture::{Baseline, PostureVerifier};
use nexus_security::access::Decision;
use nexus_signin::{KeyStoreSigner, SignInService};
use nexus_test_pki::TestPki;

fn ready() -> Option<(KeyStoreConfig, nexus_keystore::AuthPin)> {
    let tools = [
        "swtpm",
        "tpm2_quote",
        "tpm2_createak",
        "tpm2_pcrread",
        "tpm2_pcrextend",
    ]
    .iter()
    .all(|t| {
        Command::new("sh")
            .args(["-c", &format!("command -v {t}")])
            .stdout(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    });
    let store = KeyStoreConfig::from_env()
        .ok()
        .zip(pin_from_env("SOFTHSM_USER_PIN").ok());
    match (tools, store) {
        (true, Some(s)) => Some(s),
        _ => {
            if std::env::var_os("CI").is_some() {
                panic!("CI must run the A-1a end-to-end test: SoftHSM2 settings or swtpm/tpm2-tools missing");
            }
            eprintln!("skipping A-1a end-to-end test locally: SoftHSM2 or swtpm not available");
            None
        }
    }
}

/// A running swtpm with an enrolled attestation key (same steps as E-6's tests).
struct Swtpm {
    child: Child,
    dir: PathBuf,
    tcti: String,
}

impl Swtpm {
    fn start() -> Self {
        let port = loop {
            let p = TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            if p < u16::MAX && TcpListener::bind(("127.0.0.1", p + 1)).is_ok() {
                break p;
            }
        };
        let dir = std::env::temp_dir().join(format!("nad-a1a-swtpm-{}-{port}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let child = Command::new("swtpm")
            .args([
                "socket",
                "--tpm2",
                "--tpmstate",
                &format!("dir={}", dir.display()),
                "--server",
                &format!("type=tcp,port={port},bindaddr=127.0.0.1"),
                "--ctrl",
                &format!("type=tcp,port={},bindaddr=127.0.0.1", port + 1),
                "--flags",
                "not-need-init,startup-clear",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start swtpm");
        let started = Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "swtpm did not start"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let me = Self {
            child,
            dir,
            tcti: format!("swtpm:host=127.0.0.1,port={port}"),
        };
        me.tool(&["tpm2_createek", "-c", "ek.ctx", "-G", "ecc", "-u", "ek.pub"]);
        me.tool(&["tpm2_flushcontext", "-t"]);
        me.tool(&[
            "tpm2_createak",
            "-C",
            "ek.ctx",
            "-c",
            "ak.ctx",
            "-G",
            "ecc",
            "-g",
            "sha256",
            "-s",
            "ecdsa",
            "-u",
            "ak.pem",
            "-f",
            "pem",
            "-n",
            "ak.name",
        ]);
        me.tool(&["tpm2_flushcontext", "-t"]);
        me
    }

    fn tool(&self, args: &[&str]) {
        let out = Command::new(args[0])
            .args(&args[1..])
            .current_dir(&self.dir)
            .env("TPM2TOOLS_TCTI", &self.tcti)
            .output()
            .expect(args[0]);
        assert!(
            out.status.success(),
            "{} failed: {}",
            args[0],
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn verifier(&self) -> PostureVerifier {
        self.tool(&["tpm2_pcrread", "sha256:0,1,2,3,4,5,6,7", "-o", "pcrs.bin"]);
        let raw = std::fs::read(self.dir.join("pcrs.bin")).unwrap();
        let baseline = Baseline {
            pcrs: (0..8u8)
                .map(|i| {
                    (
                        i,
                        raw[i as usize * 32..i as usize * 32 + 32]
                            .try_into()
                            .unwrap(),
                    )
                })
                .collect(),
        };
        let ak = std::fs::read_to_string(self.dir.join("ak.pem")).unwrap();
        PostureVerifier::new(&ak, baseline, Duration::from_secs(30)).unwrap()
    }

    fn source(&self) -> TpmToolsSource {
        TpmToolsSource::new(self.tcti.clone(), self.dir.join("ak.ctx"))
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn card_sign_in_with_real_key_store_and_real_tpm() {
    let Some((cfg, pin)) = ready() else { return };
    let pki = TestPki::generate().unwrap();
    let tpm = Swtpm::start();
    let store = KeyStore::open(&cfg, &pin, "core-01", &mut |e| {
        panic!("unexpected audit: {e}")
    })
    .unwrap();
    let label = format!("a1a-token-key-{}", std::process::id());
    let key = store.generate_signing_key(&label).unwrap();

    let mut svc = SignInService::new(
        trust(&pki),
        KeyStoreSigner {
            store: &store,
            key: store.signing_key(&label).unwrap(),
        },
        TTL,
    )
    .unwrap();
    svc.enrol_device("edge-01", tpm.verifier());
    let device = tpm.source();
    let t0 = SystemTime::now();

    // Valid card, healthy device: token signed inside SoftHSM2.
    let out = sign_in(&mut svc, &pki.operator, &device, t0);
    assert_audit(&out.audit, "ALLOW", None);
    let grant = out.result.unwrap();

    // Each use re-checks posture with a fresh swtpm quote.
    let used = svc.use_token(&grant.token, &device, "edge-01", "track-api", t0);
    assert_eq!(used.decision, Decision::Allow, "{}", used.audit);

    // Revoked card refused.
    assert_audit(
        &sign_in(&mut svc, &pki.revoked, &device, t0).audit,
        "DENY",
        Some("CARD_CERT_REVOKED"),
    );

    // Expired token quarantined (TC-4.4-02), using the clock instead of waiting 15 minutes.
    let late = svc.use_token(
        &grant.token,
        &device,
        "edge-01",
        "track-api",
        t0 + Duration::from_secs(901),
    );
    assert_audit(&late.audit, "QUARANTINE", Some("TOKEN_EXPIRED"));

    // Boot measurement changes: the next use is quarantined (TC-4.4-02).
    tpm.tool(&["tpm2_pcrextend", &format!("7:sha256={}", "ab".repeat(32))]);
    let bad = svc.use_token(&grant.token, &device, "edge-01", "track-api", t0);
    assert_audit(&bad.audit, "QUARANTINE", Some("DEVICE_POSTURE_MISMATCH"));

    drop(svc);
    store.destroy(key).unwrap();
}
