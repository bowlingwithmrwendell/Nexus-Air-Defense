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

/// How long [`subscribe_ready`] waits for the server's round trip.
pub const SUBSCRIBE_READY_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Why [`subscribe_ready`] failed.
#[derive(Debug)]
pub enum SubscribeError {
    /// The client could not send the subscription or the probe.
    Client(String),
    /// The server did not confirm within [`SUBSCRIBE_READY_LIMIT`].
    NotConfirmed,
}

impl std::fmt::Display for SubscribeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Client(e) => write!(f, "subscribe failed: {e}"),
            Self::NotConfirmed => write!(f, "server did not confirm the subscription in time"),
        }
    }
}

impl std::error::Error for SubscribeError {}

/// Subscribes to `subject` and returns only once the **server** has registered the
/// subscription, so a message another connection publishes after this returns is delivered.
///
/// Bug #408: `subscribe()` then `flush()` only empties this client's write buffer. Under load
/// the server took another connection's publishes before this one's `SUB` and dropped them, as
/// it had no subscriber yet. Here the client then subscribes to a private inbox and publishes
/// one empty probe to it: the server handles one connection's commands in order, so hearing
/// the probe back proves the first subscription is in place. The probe never goes to
/// `subject`, so no other subscriber sees it.
pub async fn subscribe_ready(
    client: &async_nats::Client,
    subject: impl async_nats::subject::ToSubject,
) -> Result<async_nats::Subscriber, SubscribeError> {
    use futures_util::StreamExt;
    let err = |e: &dyn std::fmt::Display| SubscribeError::Client(e.to_string());
    let sub = client.subscribe(subject).await.map_err(|e| err(&e))?;
    let inbox = client.new_inbox();
    let mut probe = client.subscribe(inbox.clone()).await.map_err(|e| err(&e))?;
    client
        .publish(inbox, Default::default())
        .await
        .map_err(|e| err(&e))?;
    client.flush().await.map_err(|e| err(&e))?;
    match tokio::time::timeout(SUBSCRIBE_READY_LIMIT, probe.next()).await {
        Ok(Some(_)) => {
            let _ = probe.unsubscribe().await;
            Ok(sub)
        }
        _ => Err(SubscribeError::NotConfirmed),
    }
}
