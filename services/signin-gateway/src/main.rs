//! `nexus-signin-gateway`: runs the NAD sign-in gateway. Settings come from the environment;
//! a missing setting stops the program (no defaults for anything security-relevant).
//!
//! | Variable | Example |
//! |---|---|
//! | `NAD_GW_LISTEN` | `0.0.0.0:8443` |
//! | `NAD_GW_NODE` | `core-signin-01` |
//! | `NAD_GW_CERT`, `NAD_GW_KEY` | gateway TLS certificate chain and key (PEM files) |
//! | `NAD_GW_CARD_CA` | FreeIPA CA certificate (PEM file) |
//! | `NAD_GW_UPSTREAM` | Keycloak's internal address, `127.0.0.1:8080` |
//! | `NAD_GW_UPSTREAM_HOST` | `Host` header for Keycloak, e.g. `localhost:8443` |
//! | `NAD_GW_TOKEN_PATH` | `/realms/nad/protocol/openid-connect/token` |
//!
//! Every attempt is written to standard output as one `security.audit.v1` JSON line.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use nexus_signin_gateway::{Config, Gateway};

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        eprintln!("nexus-signin-gateway: {name} is not set; refusing to start");
        std::process::exit(2)
    })
}

fn file(name: &str) -> Vec<u8> {
    let path = var(name);
    std::fs::read(&path).unwrap_or_else(|e| {
        eprintln!("nexus-signin-gateway: cannot read {name} ({path}): {e}; refusing to start");
        std::process::exit(2)
    })
}

#[tokio::main]
async fn main() {
    let listen = var("NAD_GW_LISTEN");
    let cfg = Config {
        node: var("NAD_GW_NODE"),
        server_cert_pem: file("NAD_GW_CERT"),
        server_key_pem: file("NAD_GW_KEY"),
        card_ca_pem: file("NAD_GW_CARD_CA"),
        upstream: var("NAD_GW_UPSTREAM").parse().unwrap_or_else(|e| {
            eprintln!("nexus-signin-gateway: NAD_GW_UPSTREAM: {e}; refusing to start");
            std::process::exit(2)
        }),
        upstream_host: var("NAD_GW_UPSTREAM_HOST"),
        token_path: var("NAD_GW_TOKEN_PATH"),
        upstream_timeout: Duration::from_secs(10),
    };
    let audit = Arc::new(|ev: serde_json::Value| {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{ev}");
        let _ = out.flush();
    });
    let gw = Gateway::new(cfg, audit).unwrap_or_else(|e| {
        eprintln!("nexus-signin-gateway: {e}; refusing to start");
        std::process::exit(2)
    });
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| {
            eprintln!("nexus-signin-gateway: cannot listen on {listen}: {e}");
            std::process::exit(2)
        });
    eprintln!("nexus-signin-gateway: listening on {listen}");
    tokio::select! {
        _ = gw.serve(listener) => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}
