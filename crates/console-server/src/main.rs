//! `nexus-console-server`: serves the operator console over mutual TLS from this node (C-1).
//!
//! Every setting comes from the environment; if any is missing or unusable the server does not
//! start (fail closed):
//!
//! | Variable | What |
//! |---|---|
//! | `NAD_CONSOLE_LISTEN` | address, e.g. `127.0.0.1:8443` |
//! | `NAD_CONSOLE_CA` | CA root (PEM) that operator cards must chain to |
//! | `NAD_CONSOLE_CRL` | the CA's revocation list (PEM); a stale list refuses everyone |
//! | `NAD_CONSOLE_CERT`, `NAD_CONSOLE_KEY` | this node's server certificate and key (PEM) |
//! | `NAD_CONSOLE_DIR` | the built console: `index.html`, `app.js`, `theme.css` |

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use nexus_console_server::{serve, tls_config, SetupError, Site};

fn setting(name: &str) -> Result<String, SetupError> {
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| SetupError::Missing(format!("{name} is not set")))
}

fn read(name: &str) -> Result<Vec<u8>, SetupError> {
    let path = setting(name)?;
    std::fs::read(&path).map_err(|e| SetupError::Missing(format!("{name} ({path}): {e}")))
}

fn start() -> Result<(), SetupError> {
    let config = tls_config(
        &read("NAD_CONSOLE_CA")?,
        &read("NAD_CONSOLE_CRL")?,
        &read("NAD_CONSOLE_CERT")?,
        &read("NAD_CONSOLE_KEY")?,
    )?;
    let site = Site::load(&PathBuf::from(setting("NAD_CONSOLE_DIR")?))?;
    let addr = setting("NAD_CONSOLE_LISTEN")?;
    let listener = std::net::TcpListener::bind(&addr)
        .map_err(|e| SetupError::Bad(format!("listen on {addr}: {e}")))?;
    println!("nexus-console-server: mTLS only, listening on {addr}");
    serve(
        listener,
        config,
        Arc::new(site),
        Arc::new(AtomicBool::new(false)),
    );
    Ok(())
}

fn main() -> ExitCode {
    match start() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nexus-console-server: {e}");
            ExitCode::from(2)
        }
    }
}
