//! Edge ↔ core message bus: NATS + JetStream, **mutual TLS only** (E-3, #62; ADR-002).
//!
//! ```text
//!   COMMAND CORE                                   EDGE SITE
//!   ┌──────────────────────┐   leaf link (mTLS)   ┌──────────────────────┐
//!   │ NATS hub             │◄════════════════════►│ NATS leaf node       │
//!   │ JetStream domain core│                      │ JetStream domain edge│
//!   │  mirror of edge data │ ◄── in order on ──── │  local streams keep  │
//!   └──────────────────────┘     reconnect        │  working when cut    │
//!                                                  └──────────────────────┘
//! ```
//!
//! [`connect`] is the only way this crate opens a connection, and it always:
//! - requires TLS (no plain-text fallback),
//! - presents a client certificate (the server refuses anyone without one),
//! - trusts only the CA root it is given.
//!
//! There is no user, password or token login here: identity on the bus is the certificate.

use std::path::PathBuf;

pub use async_nats;

/// Where this service's TLS material is. Holds paths only, never key bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFiles {
    /// CA root that the server's certificate must chain to.
    pub ca: PathBuf,
    /// This service's certificate (PEM).
    pub cert: PathBuf,
    /// This service's private key (PEM).
    pub key: PathBuf,
}

/// Opens a mutual-TLS connection, one attempt (the client's default: no hidden retries).
/// Fails if TLS cannot be set up or the server refuses; never falls back to plain text.
pub async fn connect(
    url: &str,
    tls: &TlsFiles,
) -> Result<async_nats::Client, async_nats::ConnectError> {
    async_nats::ConnectOptions::new()
        .require_tls(true)
        .add_root_certificates(tls.ca.clone())
        .add_client_certificate(tls.cert.clone(), tls.key.clone())
        .connect(url)
        .await
}

/// Like [`connect`], for a cluster: the client may use any of `urls` and moves to another
/// when its server is lost (CORE-7: the core's servers across sites). Mutual TLS only.
pub async fn connect_cluster(
    urls: &[String],
    tls: &TlsFiles,
) -> Result<async_nats::Client, async_nats::ConnectError> {
    let addrs = urls
        .iter()
        .map(|u| u.parse::<async_nats::ServerAddr>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            async_nats::ConnectError::with_source(async_nats::ConnectErrorKind::ServerParse, e)
        })?;
    async_nats::ConnectOptions::new()
        .require_tls(true)
        .add_root_certificates(tls.ca.clone())
        .add_client_certificate(tls.cert.clone(), tls.key.clone())
        .connect(addrs)
        .await
}
