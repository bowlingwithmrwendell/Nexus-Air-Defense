//! [`PostureSource`] backed by the standard `tpm2-tools` (`tpm2_quote`).
//!
//! The TCTI string chooses the TPM, so the same code serves tests and real hardware:
//!
//! ```text
//! TpmToolsSource::new("swtpm:host=127.0.0.1,port=2321", ak_ctx)   // swtpm in CI
//! TpmToolsSource::new("device:/dev/tpmrm0", ak_ctx)                // real TPM 2.0
//! ```
//!
//! Any failure (tools missing, TPM down, command error, timeout) is [`SourceUnreachable`],
//! which the verifier turns into a refusal: fail closed.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::{hex, Nonce, PostureSource, Quote, SourceUnreachable};

/// Longest a quote may take before the source counts as unreachable.
pub const QUOTE_TIMEOUT: Duration = Duration::from_secs(10);

/// A TPM reached through `tpm2-tools`.
#[derive(Debug, Clone)]
pub struct TpmToolsSource {
    tcti: String,
    ak_context: PathBuf,
}

impl TpmToolsSource {
    /// `tcti`: which TPM; `ak_context`: the attestation key context file made at enrolment.
    pub fn new(tcti: impl Into<String>, ak_context: impl Into<PathBuf>) -> Self {
        Self {
            tcti: tcti.into(),
            ak_context: ak_context.into(),
        }
    }

    fn run(&self, args: &[&str]) -> Result<(), SourceUnreachable> {
        let mut child = Command::new(args[0])
            .args(&args[1..])
            .env("TPM2TOOLS_TCTI", &self.tcti)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| SourceUnreachable(format!("{}: {e}", args[0])))?;
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => return Ok(()),
                Ok(Some(status)) => {
                    let mut err = String::new();
                    if let Some(mut e) = child.stderr.take() {
                        use std::io::Read;
                        let _ = e.read_to_string(&mut err);
                    }
                    let last = err.lines().last().unwrap_or("").to_string();
                    return Err(SourceUnreachable(format!("{} {status}: {last}", args[0])));
                }
                Ok(None) if started.elapsed() > QUOTE_TIMEOUT => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(SourceUnreachable(format!("{} timed out", args[0])));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(e) => return Err(SourceUnreachable(e.to_string())),
            }
        }
    }
}

impl PostureSource for TpmToolsSource {
    fn quote(&self, nonce: &Nonce, pcrs: &[u8]) -> Result<Quote, SourceUnreachable> {
        let dir = WorkDir::new()?;
        let msg = dir.path().join("quote.msg");
        let sig = dir.path().join("quote.sig");
        let list = format!(
            "sha256:{}",
            pcrs.iter().map(u8::to_string).collect::<Vec<_>>().join(",")
        );
        let ak = self.ak_context.to_string_lossy().into_owned();
        let nonce_hex = hex(&nonce.0);
        let result = self.run(&[
            "tpm2_quote",
            "-c",
            &ak,
            "-l",
            &list,
            "-q",
            &nonce_hex,
            "-g",
            "sha256",
            "-m",
            &msg.to_string_lossy(),
            "-s",
            &sig.to_string_lossy(),
            "-f",
            "plain",
        ]);
        // Free the TPM's object slots whatever happened (swtpm has only a few).
        let _ = self.run(&["tpm2_flushcontext", "-t"]);
        result?;
        let read = |p: &Path| {
            std::fs::read(p).map_err(|e| SourceUnreachable(format!("{}: {e}", p.display())))
        };
        Ok(Quote {
            attest: read(&msg)?,
            signature: read(&sig)?,
        })
    }
}

/// A private temporary directory for one quote, removed afterwards.
struct WorkDir(PathBuf);

impl WorkDir {
    fn new() -> Result<Self, SourceUnreachable> {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).map_err(|e| SourceUnreachable(e.to_string()))?;
        let p = std::env::temp_dir().join(format!("nad-quote-{}", hex(&rnd)));
        std::fs::create_dir(&p).map_err(|e| SourceUnreachable(e.to_string()))?;
        Ok(Self(p))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
