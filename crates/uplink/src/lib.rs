//! Sealed tracks over the mTLS bus in the **shipped** edge and core (WIRE-1, #303; FR-1.3).
//!
//! ```text
//!  SHIPPED EDGE                                              SHIPPED CORE
//!  track ─► N-4 seal (key store) ─► Sender ══ mTLS NATS ══► Intake ─► Receiver::open_from
//!                                   subject nad.track.<edge>          │  subject = envelope edge?
//!  N-5 buffer ─► Sender::replay (in order, one connection)            │  tag, HMAC, age, replay
//!                                                                     ├─ accepted ─► on_track
//!                                                                     └─ refused ──► on_audit (DENY)
//! ```
//!
//! Before this crate, sealing (N-4) and replay (N-6) were proven only through the test-only
//! harness channel; the binaries that ship never touched the bus (carried from Sprints 5 and 6).
//! [`Sender`] and [`Intake`] are what the shipped binaries run.
//!
//! Rules kept:
//! * **mTLS only.** Every connection goes through [`nexus_bus::connect`]; a `nats://` or empty URL
//!   is refused before anything is opened ([`BusConfig::from_env`]).
//! * **Fail closed.** A message that cannot be sealed is not sent; a message the core cannot
//!   prove good is refused, audited and dropped.
//! * **Order on rejoin.** [`Sender::replay`] publishes on one connection in the order given and
//!   reports how many were confirmed, so the caller deletes only what reached the bus.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// The key store shared between the parts of one node that use it (one PKCS#11 login per
/// process), as the edge already shares it between N-4 sealing and the N-5 buffer.
pub type SharedStore = Arc<Mutex<KeyStore>>;
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use nexus_bus::{async_nats, TlsFiles};
use nexus_keystore::KeyStore;
use nexus_track_link::{LinkKeys, Receiver, Refusal};
use serde_json::Value;

/// How long a send may wait for the server's confirmation before the link counts as down.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(2);

/// Subject the core listens on: every edge's `nad.track.<edge>`.
pub const INTAKE_SUBJECT: &str = "nad.track.*";

/// Where the bus is and this node's TLS files. Paths only; no key bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusConfig {
    pub url: String,
    pub tls: TlsFiles,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// A setting the shipped binary needs is not set.
    Missing(&'static str),
    /// The URL is not `tls://…`: plain text is never offered.
    NotTls,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Missing(k) => write!(f, "BUS_CONFIG_MISSING: {k} is not set"),
            ConfigError::NotTls => write!(f, "BUS_NOT_TLS: NAD_BUS_URL must start with tls://"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl BusConfig {
    /// `NAD_BUS_URL` (`tls://host:port`), `NAD_BUS_CA`, `NAD_BUS_CERT`, `NAD_BUS_KEY`.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Same as [`BusConfig::from_env`] with any lookup (tests).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let need = |k: &'static str| {
            get(k)
                .filter(|v| !v.trim().is_empty())
                .ok_or(ConfigError::Missing(k))
        };
        let url = need("NAD_BUS_URL")?;
        if !url.starts_with("tls://") {
            return Err(ConfigError::NotTls);
        }
        Ok(Self {
            url,
            tls: TlsFiles {
                ca: PathBuf::from(need("NAD_BUS_CA")?),
                cert: PathBuf::from(need("NAD_BUS_CERT")?),
                key: PathBuf::from(need("NAD_BUS_KEY")?),
            },
        })
    }
}

/// Why a send did not reach the bus. Never carries payload or key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UplinkError {
    Connect(String),
    Seal(String),
    Publish(String),
    Subscribe(String),
}

impl std::fmt::Display for UplinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UplinkError::Connect(e) => write!(f, "BUS_CONNECT_FAILED: {e}"),
            UplinkError::Seal(e) => write!(f, "TRACK_NOT_SEALED: {e}"),
            UplinkError::Publish(e) => write!(f, "BUS_PUBLISH_FAILED: {e}"),
            UplinkError::Subscribe(e) => write!(f, "BUS_SUBSCRIBE_FAILED: {e}"),
        }
    }
}

impl std::error::Error for UplinkError {}

/// Plain text is never offered: anything but `tls://` is refused before a socket opens.
fn checked(cfg: &BusConfig) -> Result<(), UplinkError> {
    if cfg.url.starts_with("tls://") {
        Ok(())
    } else {
        Err(UplinkError::Connect(ConfigError::NotTls.to_string()))
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, UplinkError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| UplinkError::Connect(e.to_string()))
}

/// The edge's side: seals and publishes tracks on `nad.track.<edge>`.
pub struct Sender {
    rt: tokio::runtime::Runtime,
    client: async_nats::Client,
    subject: String,
    sent: u64,
}

impl Sender {
    /// Connects over mTLS (one attempt, no plain-text fallback).
    pub fn connect(cfg: &BusConfig, edge_id: &str) -> Result<Self, UplinkError> {
        checked(cfg)?;
        let rt = runtime()?;
        let client = rt
            .block_on(nexus_bus::connect(&cfg.url, &cfg.tls))
            .map_err(|e| UplinkError::Connect(e.to_string()))?;
        Ok(Self {
            rt,
            client,
            subject: nexus_track_link::subject(edge_id),
            sent: 0,
        })
    }

    /// Envelopes confirmed on the bus by this sender.
    pub fn sent(&self) -> u64 {
        self.sent
    }

    /// Seals one `telemetry.track.v2` message (N-4) and publishes it; returns once the server
    /// has it. A message that cannot be sealed is not sent.
    pub fn send_track(
        &mut self,
        store: &KeyStore,
        keys: &LinkKeys,
        track: Value,
    ) -> Result<(), UplinkError> {
        let env = nexus_track_link::seal(store, keys, track)
            .map_err(|e| UplinkError::Seal(e.to_string()))?;
        let bytes = serde_json::to_vec(&env).map_err(|e| UplinkError::Seal(e.to_string()))?;
        self.replay([bytes]).map(|_| ())
    }

    /// Publishes envelopes already sealed (the N-5 buffer on rejoin, N-6) in the order given,
    /// on this one connection, and waits for the server to confirm them (at most
    /// [`SEND_TIMEOUT`]). `Ok(n)`: all `n` reached the server. `Err`: treat none as delivered and
    /// drop this sender; any that did arrive are refused by the core as replays (counted, never
    /// applied twice), so the edge keeps everything it could not confirm.
    pub fn replay<I>(&mut self, envelopes: I) -> Result<u64, UplinkError>
    where
        I: IntoIterator<Item = Vec<u8>>,
    {
        let Sender {
            rt,
            client,
            subject,
            sent,
        } = self;
        let work = async {
            let mut n = 0u64;
            for env in envelopes {
                client
                    .publish(subject.clone(), env.into())
                    .await
                    .map_err(|e| UplinkError::Publish(e.to_string()))?;
                n += 1;
            }
            client
                .flush()
                .await
                .map_err(|e| UplinkError::Publish(e.to_string()))?;
            Ok(n)
        };
        // A lost server is noticed within SEND_TIMEOUT, never waited out: the client would
        // otherwise hold the messages for a reconnect the caller does not know about. The caller
        // drops this sender (and with it anything it still held) and keeps the messages itself.
        let n = rt
            .block_on(async { tokio::time::timeout(SEND_TIMEOUT, work).await })
            .map_err(|_| UplinkError::Publish("BUS_TIMEOUT: not confirmed in time".into()))??;
        *sent += n;
        Ok(n)
    }
}

/// Counts the core keeps for the intake (no payloads).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IntakeCounts {
    pub received: u64,
    pub accepted: u64,
    pub refused: u64,
}

/// The core's side: subscribes to every edge's tracks and opens each one (N-4 checks plus the
/// subject check), on its own thread.
pub struct Intake {
    stop: Arc<AtomicBool>,
    counts: Arc<Mutex<IntakeCounts>>,
    thread: Option<JoinHandle<Receiver>>,
}

impl Intake {
    /// Connects, subscribes (confirmed with the server before this returns) and starts the
    /// loop. `on_track` gets each accepted track; `on_audit` gets each refusal's
    /// `security.audit.v1` event.
    pub fn start<T, A>(
        cfg: &BusConfig,
        store: SharedStore,
        receiver: Receiver,
        mut on_track: T,
        mut on_audit: A,
    ) -> Result<Self, UplinkError>
    where
        T: FnMut(Value) + Send + 'static,
        A: FnMut(Value) + Send + 'static,
    {
        checked(cfg)?;
        let rt = runtime()?;
        let (client, mut sub) = rt.block_on(async {
            let client = nexus_bus::connect(&cfg.url, &cfg.tls)
                .await
                .map_err(|e| UplinkError::Connect(e.to_string()))?;
            let sub = client
                .subscribe(INTAKE_SUBJECT)
                .await
                .map_err(|e| UplinkError::Subscribe(e.to_string()))?;
            client
                .flush()
                .await
                .map_err(|e| UplinkError::Subscribe(e.to_string()))?;
            Ok::<_, UplinkError>((client, sub))
        })?;
        let stop = Arc::new(AtomicBool::new(false));
        let counts = Arc::new(Mutex::new(IntakeCounts::default()));
        let (stop2, counts2) = (stop.clone(), counts.clone());
        let thread = std::thread::Builder::new()
            .name("core-intake".into())
            .spawn(move || {
                let mut receiver = receiver;
                rt.block_on(async {
                    let _keep = client;
                    while !stop2.load(Ordering::Relaxed) {
                        let msg = match tokio::time::timeout(Duration::from_millis(50), sub.next())
                            .await
                        {
                            Ok(Some(m)) => m,
                            Ok(None) => break,
                            Err(_) => continue,
                        };
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as u64;
                        let mut audit = None;
                        let guard = store.lock().unwrap_or_else(|p| p.into_inner());
                        let r = receiver.open_from(
                            &guard,
                            msg.subject.as_str(),
                            &msg.payload,
                            now,
                            &mut |e| audit = Some(e),
                        );
                        drop(guard);
                        {
                            let mut c = counts2.lock().unwrap_or_else(|p| p.into_inner());
                            c.received += 1;
                            match r {
                                Ok(_) => c.accepted += 1,
                                Err(_) => c.refused += 1,
                            }
                        }
                        match r {
                            Ok(track) => on_track(track),
                            Err(_) => on_audit(audit.unwrap_or(Value::Null)),
                        }
                    }
                });
                receiver
            })
            .map_err(|e| UplinkError::Subscribe(e.to_string()))?;
        Ok(Self {
            stop,
            counts,
            thread: Some(thread),
        })
    }

    /// Counts so far.
    pub fn counts(&self) -> IntakeCounts {
        self.counts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Stops the loop and hands back the receiver (with its per-reason counts).
    pub fn stop(mut self) -> Receiver {
        self.stop.store(true, Ordering::Relaxed);
        self.thread
            .take()
            .expect("running")
            .join()
            .expect("intake thread")
    }
}

impl Drop for Intake {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Every refusal code, for reports.
pub const REFUSALS: [Refusal; 10] = [
    Refusal::MalformedEnvelope,
    Refusal::UnknownEdge,
    Refusal::UnknownKey,
    Refusal::BadTag,
    Refusal::MalformedMessage,
    Refusal::BadSignature,
    Refusal::EdgeMismatch,
    Refusal::Replayed,
    Refusal::TooOld,
    Refusal::FromFuture,
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup<'a>(m: &'a HashMap<&'a str, &'a str>) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| m.get(k).map(|v| v.to_string())
    }

    #[test]
    fn plain_text_and_missing_settings_are_refused() {
        let mut m = HashMap::from([
            ("NAD_BUS_URL", "tls://127.0.0.1:4222"),
            ("NAD_BUS_CA", "/ca.pem"),
            ("NAD_BUS_CERT", "/c.pem"),
            ("NAD_BUS_KEY", "/k.pem"),
        ]);
        assert!(BusConfig::from_lookup(lookup(&m)).is_ok());
        m.insert("NAD_BUS_URL", "nats://127.0.0.1:4222");
        assert_eq!(BusConfig::from_lookup(lookup(&m)), Err(ConfigError::NotTls));
        m.insert("NAD_BUS_URL", "tls://127.0.0.1:4222");
        m.insert("NAD_BUS_KEY", " ");
        assert_eq!(
            BusConfig::from_lookup(lookup(&m)),
            Err(ConfigError::Missing("NAD_BUS_KEY"))
        );
        m.remove("NAD_BUS_CA");
        assert_eq!(
            BusConfig::from_lookup(lookup(&m)),
            Err(ConfigError::Missing("NAD_BUS_CA"))
        );
    }
}
