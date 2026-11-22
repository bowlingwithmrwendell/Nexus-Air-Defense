//! E-6 (#60) acceptance tests against a real software TPM (swtpm) through `tpm2-tools`.
//!
//! Each test starts its own swtpm, enrols it (endorsement key, attestation key, known-good PCR
//! baseline read from the TPM), then checks quotes exactly as the core will.
//!
//! Needs `swtpm` and `tpm2-tools` (CI installs both). Locally without them the tests print a
//! skip line; **in CI (`CI=true`) missing tools are a failure, never a silent skip.**

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use nexus_posture::tpm_tools::TpmToolsSource;
use nexus_posture::{check_device, Baseline, PostureSource, PostureVerifier, Refusal};
use nexus_security::access::Decision;

fn tools_present() -> bool {
    let ok = ["swtpm", "tpm2_quote", "tpm2_createak", "tpm2_pcrread"]
        .iter()
        .all(|t| {
            Command::new("sh")
                .args(["-c", &format!("command -v {t}")])
                .stdout(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        });
    if !ok {
        if std::env::var_os("CI").is_some() {
            panic!("CI must run the swtpm tests: swtpm / tpm2-tools not installed");
        }
        eprintln!("skipping swtpm test locally: swtpm / tpm2-tools not installed");
    }
    ok
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The swtpm TCTI always uses `port` for commands and `port + 1` for control.
fn free_port_pair() -> (u16, u16) {
    loop {
        let p = free_port();
        if p < u16::MAX && TcpListener::bind(("127.0.0.1", p + 1)).is_ok() {
            return (p, p + 1);
        }
    }
}

/// One running swtpm with an enrolled attestation key. Stopped when dropped.
struct Swtpm {
    child: Child,
    dir: PathBuf,
    tcti: String,
}

impl Swtpm {
    fn start() -> Self {
        let dir =
            std::env::temp_dir().join(format!("nad-swtpm-{}-{}", std::process::id(), free_port()));
        std::fs::create_dir_all(&dir).unwrap();
        let (port, ctrl) = free_port_pair();
        let child = Command::new("swtpm")
            .args([
                "socket",
                "--tpm2",
                "--tpmstate",
                &format!("dir={}", dir.display()),
                "--server",
                &format!("type=tcp,port={port},bindaddr=127.0.0.1"),
                "--ctrl",
                &format!("type=tcp,port={ctrl},bindaddr=127.0.0.1"),
                "--flags",
                "not-need-init,startup-clear",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start swtpm");
        let tcti = format!("swtpm:host=127.0.0.1,port={port}");
        let started = Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "swtpm did not start"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let me = Self { child, dir, tcti };
        // Enrolment: endorsement key, then an ECDSA P-256 attestation key under it.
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

    fn source(&self) -> TpmToolsSource {
        TpmToolsSource::new(self.tcti.clone(), self.dir.join("ak.ctx"))
    }

    /// Known-good baseline = the PCR values read from this TPM at enrolment.
    fn baseline(&self) -> Baseline {
        self.tool(&["tpm2_pcrread", "sha256:0,1,2,3,4,5,6,7", "-o", "pcrs.bin"]);
        let raw = std::fs::read(self.dir.join("pcrs.bin")).unwrap();
        assert_eq!(raw.len(), 8 * 32);
        Baseline {
            pcrs: (0..8u8)
                .map(|i| {
                    let start = i as usize * 32;
                    (i, raw[start..start + 32].try_into().unwrap())
                })
                .collect(),
        }
    }

    fn verifier(&self) -> PostureVerifier {
        let ak = std::fs::read_to_string(self.dir.join("ak.pem")).unwrap();
        PostureVerifier::new(&ak, self.baseline(), Duration::from_secs(30)).unwrap()
    }

    /// Simulates a changed boot measurement (e.g. different firmware or boot loader).
    fn extend_pcr(&self, pcr: u8) {
        self.tool(&[
            "tpm2_pcrextend",
            &format!("{pcr}:sha256={}", "ab".repeat(32)),
        ]);
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn dir(&self) -> &Path {
        &self.dir
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn swtpm_quote_with_fresh_nonce_is_checked_and_allowed() {
    if !tools_present() {
        return;
    }
    let tpm = Swtpm::start();
    let mut v = tpm.verifier();
    let (decision, event) = check_device(&tpm.source(), &mut v, "edge-01");
    assert_eq!(decision, Decision::Allow, "{event}");
    assert_eq!(event["decision"], "ALLOW");
}

#[test]
fn swtpm_with_changed_measurement_is_refused_and_logged() {
    if !tools_present() {
        return;
    }
    let tpm = Swtpm::start();
    let mut v = tpm.verifier(); // baseline taken before the change
    tpm.extend_pcr(7);
    let (decision, event) = check_device(&tpm.source(), &mut v, "edge-01");
    assert_eq!(decision, Decision::Deny);
    assert_eq!(event["threat_indicators"][0], "DEVICE_POSTURE_MISMATCH");
}

#[test]
fn replayed_swtpm_quote_is_refused() {
    if !tools_present() {
        return;
    }
    let tpm = Swtpm::start();
    let mut v = tpm.verifier();
    let nonce = v.issue_nonce(Instant::now());
    let quote = tpm.source().quote(&nonce, &v.pcrs()).unwrap();
    assert_eq!(v.verify(&quote, Instant::now()), Ok(()));
    assert_eq!(
        v.verify(&quote, Instant::now()),
        Err(Refusal::ReplayedOrUnknownNonce)
    );
}

#[test]
fn stale_swtpm_quote_is_refused() {
    if !tools_present() {
        return;
    }
    let tpm = Swtpm::start();
    let mut v = tpm.verifier();
    let issued = Instant::now();
    let nonce = v.issue_nonce(issued);
    let quote = tpm.source().quote(&nonce, &v.pcrs()).unwrap();
    assert_eq!(
        v.verify(&quote, issued + Duration::from_secs(31)),
        Err(Refusal::StaleQuote)
    );
}

#[test]
fn unreachable_swtpm_is_refused_fail_closed() {
    if !tools_present() {
        return;
    }
    let mut tpm = Swtpm::start();
    let mut v = tpm.verifier();
    let source = tpm.source();
    tpm.stop();
    let (decision, event) = check_device(&source, &mut v, "edge-01");
    assert_eq!(decision, Decision::Deny);
    assert_eq!(event["threat_indicators"][0], "POSTURE_SOURCE_UNREACHABLE");
    assert_eq!(
        event["automated_response_taken"],
        "DEVICE_REFUSED_FAIL_CLOSED"
    );
    assert!(tpm.dir().exists());
}
