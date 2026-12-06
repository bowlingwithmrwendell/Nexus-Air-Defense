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

use std::collections::BTreeMap;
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
use serde_json::{json, Value};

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

    /// SC-2: seals all of one update's tracks into one batch envelope and publishes it. Returns
    /// the envelope's bytes as sent, so the caller can buffer exactly that if the send fails.
    pub fn send_batch(
        &mut self,
        store: &KeyStore,
        keys: &LinkKeys,
        batch_id: &str,
        tracks: Vec<Value>,
    ) -> Result<Vec<u8>, (UplinkError, Option<Vec<u8>>)> {
        let env = nexus_track_link::seal_batch(store, keys, batch_id, tracks)
            .map_err(|e| (UplinkError::Seal(e.to_string()), None))?;
        let bytes = env.to_string().into_bytes();
        self.replay([bytes.clone()])
            .map(|_| bytes.clone())
            .map_err(|e| (e, Some(bytes)))
    }

    /// RH-4 (#420): seals `notes` (and any `tracks`) into one batch envelope (N-4) and
    /// publishes it; returns once the server has it. A note is never sent unsealed.
    pub fn send_notes(
        &mut self,
        store: &KeyStore,
        keys: &LinkKeys,
        batch_id: &str,
        tracks: Vec<Value>,
        notes: Vec<Value>,
    ) -> Result<(), UplinkError> {
        let env = nexus_track_link::seal_batch_with_notes(store, keys, batch_id, tracks, notes)
            .map_err(|e| UplinkError::Seal(e.to_string()))?;
        self.replay([env.to_string().into_bytes()]).map(|_| ())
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

/// RH-5 (#421): publishes sealed envelopes on given subjects (the core's witness statements to
/// each signed neighbour, `nad.witness.<edge>`), over mTLS, confirmed by the server.
pub struct Poster {
    rt: tokio::runtime::Runtime,
    client: async_nats::Client,
}

impl Poster {
    pub fn connect(cfg: &BusConfig) -> Result<Self, UplinkError> {
        checked(cfg)?;
        let rt = runtime()?;
        let client = rt
            .block_on(nexus_bus::connect(&cfg.url, &cfg.tls))
            .map_err(|e| UplinkError::Connect(e.to_string()))?;
        Ok(Self { rt, client })
    }

    /// Publishes each (subject, envelope) and waits for the server (at most [`SEND_TIMEOUT`]).
    pub fn post(&mut self, items: Vec<(String, Vec<u8>)>) -> Result<u64, UplinkError> {
        let client = &self.client;
        let work = async {
            let mut n = 0u64;
            for (subject, env) in items {
                client
                    .publish(subject, env.into())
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
        self.rt
            .block_on(async { tokio::time::timeout(SEND_TIMEOUT, work).await })
            .map_err(|_| UplinkError::Publish("BUS_TIMEOUT: not confirmed in time".into()))?
    }
}

/// RH-5 (#421): one subscription (a neighbour's `nad.witness.<edge>`); every message is handed
/// to `on_msg` (subject, payload) on its own thread until this is dropped.
pub struct Listener {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Listener {
    /// Connects and subscribes (confirmed with the server before this returns).
    pub fn start<F>(cfg: &BusConfig, subject: &str, mut on_msg: F) -> Result<Self, UplinkError>
    where
        F: FnMut(String, Vec<u8>) + Send + 'static,
    {
        checked(cfg)?;
        let rt = runtime()?;
        let (client, mut sub) = rt.block_on(async {
            let client = nexus_bus::connect(&cfg.url, &cfg.tls)
                .await
                .map_err(|e| UplinkError::Connect(e.to_string()))?;
            let sub = client
                .subscribe(subject.to_string())
                .await
                .map_err(|e| UplinkError::Subscribe(e.to_string()))?;
            client
                .flush()
                .await
                .map_err(|e| UplinkError::Subscribe(e.to_string()))?;
            Ok::<_, UplinkError>((client, sub))
        })?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let thread = std::thread::Builder::new()
            .name("witness-listener".into())
            .spawn(move || {
                rt.block_on(async {
                    let _keep = client;
                    while !stop2.load(Ordering::Relaxed) {
                        match tokio::time::timeout(Duration::from_millis(50), sub.next()).await {
                            Ok(Some(m)) => on_msg(m.subject.to_string(), m.payload.to_vec()),
                            Ok(None) => break,
                            Err(_) => continue,
                        }
                    }
                });
            })
            .map_err(|e| UplinkError::Subscribe(e.to_string()))?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Counts the core keeps for the intake (no payloads).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct IntakeCounts {
    /// Envelopes taken off the bus.
    pub received: u64,
    /// Envelopes accepted (a batch counts once).
    pub accepted: u64,
    pub refused: u64,
    /// Tracks accepted, single or inside batches.
    pub tracks: u64,
    /// Envelopes waiting for a worker now.
    pub backlog: usize,
    /// Most envelopes ever waiting at once.
    pub backlog_max: usize,
    /// Lag of the envelopes opened since the last `counts()`: from the edge stamping them
    /// (event or batch time) to the core accepting them, in ms. `None` before any.
    pub lag_ms_p50: Option<u64>,
    pub lag_ms_p99: Option<u64>,
    pub lag_ms_max: Option<u64>,
    /// True while the intake is behind (see [`BEHIND_MS`]).
    pub behind: bool,
}

/// SC-2: the intake is **behind** when envelopes wait longer than this before they are opened,
/// for [`BEHIND_FOR_MS`] or more. It is reported (a Caution), and reported again when it catches
/// up; never silent.
pub const BEHIND_MS: u64 = 1_000;
pub const BEHIND_FOR_MS: u64 = 3_000;

/// What the workers share: counts, lags since the last read, and the "behind" state.
#[derive(Default)]
struct Shared {
    counts: IntakeCounts,
    lags: Vec<u64>,
    over_since: Option<u64>,
    refused_by: BTreeMap<&'static str, u64>,
    /// CORE-6: when each edge's last envelope (track batch or presence) was accepted.
    last_seen: BTreeMap<String, u64>,
    /// RH-4: notes from accepted batches, until the core takes them.
    notes: Vec<ReceivedNote>,
}

/// RH-4 (#420): a note that arrived inside an accepted sealed batch.
#[derive(Debug, Clone, PartialEq)]
pub struct ReceivedNote {
    /// The edge whose keys sealed the batch (the subject was checked against it): the sender.
    pub edge: String,
    pub note: Value,
    /// The batch's own time (its UUIDv7), Unix ms.
    pub batch_ms: u64,
    /// When the core accepted the batch, Unix ms.
    pub at_ms: u64,
}

/// RH-4: the most notes the intake keeps waiting for the core (more are dropped and counted in
/// `refused_by` as `NOTES_OVERFLOW`; the core takes them every 50 ms).
pub const NOTES_WAITING_MAX: usize = 1_000;

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// The core's side: subscribes to every edge's tracks and opens each envelope (N-4 checks plus
/// the subject check), single messages and SC-2 batches alike. Envelopes are handed to worker
/// threads by edge, so one edge's messages stay in order on one worker (and its replay state)
/// while different edges are opened in parallel.
pub struct Intake {
    stop: Arc<AtomicBool>,
    shared: Arc<Mutex<Shared>>,
    queued: Arc<std::sync::atomic::AtomicUsize>,
    threads: Vec<JoinHandle<()>>,
}

/// Which worker takes an edge's envelopes (stable for the life of the intake).
fn worker_for(subject: &str, workers: usize) -> usize {
    // FNV-1a: stable, no dependency, good enough to spread ten edge names.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in subject.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (h % workers as u64) as usize
}

impl Intake {
    /// Connects, subscribes (confirmed with the server before this returns) and starts
    /// `workers` threads (at least 1). `on_track` gets each accepted track; `on_audit` gets each
    /// refusal's `security.audit.v1` event; `on_status` gets `intake_behind` and
    /// `intake_caught_up` events.
    pub fn start<T, A, S>(
        cfg: &BusConfig,
        store: SharedStore,
        receiver: Receiver,
        workers: usize,
        on_track: T,
        on_audit: A,
        on_status: S,
    ) -> Result<Self, UplinkError>
    where
        T: FnMut(Value) + Send + 'static,
        A: FnMut(Value) + Send + 'static,
        S: FnMut(Value) + Send + 'static,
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
        let workers = workers.max(1);
        let stop = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(Mutex::new(Shared::default()));
        let queued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let on_track = Arc::new(Mutex::new(on_track));
        let on_audit = Arc::new(Mutex::new(on_audit));
        let on_status = Arc::new(Mutex::new(on_status));
        let mut senders = Vec::with_capacity(workers);
        let mut threads = Vec::with_capacity(workers + 1);
        for w in 0..workers {
            let (tx, rx) = std::sync::mpsc::channel::<(String, Vec<u8>, u64)>();
            senders.push(tx);
            let mut receiver = receiver.clone();
            let (store, shared, queued, stop) =
                (store.clone(), shared.clone(), queued.clone(), stop.clone());
            let (on_track, on_audit, on_status) =
                (on_track.clone(), on_audit.clone(), on_status.clone());
            let t = std::thread::Builder::new()
                .name(format!("core-intake-{w}"))
                .spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let Ok((subject, payload, _arrived)) =
                            rx.recv_timeout(Duration::from_millis(50))
                        else {
                            continue;
                        };
                        queued.fetch_sub(1, Ordering::Relaxed);
                        let now = epoch_ms();
                        let batch = payload
                            .windows(BATCH_MARK.len())
                            .take(256)
                            .any(|w| w == BATCH_MARK);
                        let mut audit = None;
                        let mut notes = Vec::new();
                        let opened: Result<Vec<Value>, _> = {
                            let g = store.lock().unwrap_or_else(|p| p.into_inner());
                            if batch {
                                receiver
                                    .open_batch_with_notes_from(
                                        &g,
                                        &subject,
                                        &payload,
                                        now,
                                        &mut |e| audit = Some(e),
                                    )
                                    .map(|b| {
                                        notes = b
                                            .notes
                                            .into_iter()
                                            .map(|n| (n, b.batch_ms))
                                            .collect();
                                        b.tracks
                                    })
                            } else {
                                receiver
                                    .open_from(&g, &subject, &payload, now, &mut |e| {
                                        audit = Some(e)
                                    })
                                    .map(|t| vec![t])
                            }
                        };
                        let lag = opened.as_ref().ok().and_then(|ts| {
                            ts.iter()
                                .filter_map(|t| t["event_id"].as_str())
                                .filter_map(nexus_track_link::uuid_v7_ms)
                                .min()
                                .map(|ms| now.saturating_sub(ms))
                        });
                        let mut status = None;
                        {
                            let mut sh = shared.lock().unwrap_or_else(|p| p.into_inner());
                            sh.counts.received += 1;
                            match &opened {
                                Ok(ts) => {
                                    sh.counts.accepted += 1;
                                    sh.counts.tracks += ts.len() as u64;
                                    // Only an envelope that passed every check counts: the
                                    // subject was checked against its edge (EdgeMismatch).
                                    if let Some(edge) = subject.strip_prefix("nad.track.") {
                                        sh.last_seen.insert(edge.to_string(), now);
                                        for (note, batch_ms) in notes {
                                            if sh.notes.len() >= NOTES_WAITING_MAX {
                                                *sh.refused_by
                                                    .entry("NOTES_OVERFLOW")
                                                    .or_default() += 1;
                                                continue;
                                            }
                                            sh.notes.push(ReceivedNote {
                                                edge: edge.to_string(),
                                                note,
                                                batch_ms,
                                                at_ms: now,
                                            });
                                        }
                                    }
                                }
                                Err(why) => {
                                    sh.counts.refused += 1;
                                    *sh.refused_by.entry(why.code()).or_default() += 1;
                                }
                            }
                            if let Some(l) = lag {
                                sh.lags.push(l);
                                if l > BEHIND_MS {
                                    let since = *sh.over_since.get_or_insert(now);
                                    if !sh.counts.behind && now - since >= BEHIND_FOR_MS {
                                        sh.counts.behind = true;
                                        status = Some(json!({"event": "intake_behind",
                                            "level": "CAUTION", "lag_ms": l,
                                            "backlog": queued.load(Ordering::Relaxed),
                                            "message": format!("Core intake is behind: track \
                                                messages are {:.1} s old when opened", l as f64 / 1000.0)}));
                                    }
                                } else {
                                    sh.over_since = None;
                                    if sh.counts.behind {
                                        sh.counts.behind = false;
                                        status = Some(json!({"event": "intake_caught_up",
                                            "lag_ms": l}));
                                    }
                                }
                            }
                        }
                        if let Some(st) = status {
                            (on_status.lock().unwrap_or_else(|p| p.into_inner()))(st);
                        }
                        match opened {
                            Ok(ts) => {
                                let mut f = on_track.lock().unwrap_or_else(|p| p.into_inner());
                                for t in ts {
                                    f(t);
                                }
                            }
                            Err(_) => (on_audit.lock().unwrap_or_else(|p| p.into_inner()))(
                                audit.unwrap_or(Value::Null),
                            ),
                        }
                    }
                })
                .map_err(|e| UplinkError::Subscribe(e.to_string()))?;
            threads.push(t);
        }
        // The bus side: takes each message off the subscription and hands it to its edge's
        // worker at once, so a slow open never holds the subscription up unseen.
        let (stop2, shared2, queued2) = (stop.clone(), shared.clone(), queued.clone());
        let t = std::thread::Builder::new()
            .name("core-intake-bus".into())
            .spawn(move || {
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
                        let subject = msg.subject.to_string();
                        let w = worker_for(&subject, workers);
                        let q = queued2.fetch_add(1, Ordering::Relaxed) + 1;
                        {
                            let mut sh = shared2.lock().unwrap_or_else(|p| p.into_inner());
                            sh.counts.backlog_max = sh.counts.backlog_max.max(q);
                        }
                        let _ = senders[w].send((subject, msg.payload.to_vec(), epoch_ms()));
                    }
                });
            })
            .map_err(|e| UplinkError::Subscribe(e.to_string()))?;
        threads.push(t);
        Ok(Self {
            stop,
            shared,
            queued,
            threads,
        })
    }

    /// CORE-6: each edge and when its last accepted envelope (tracks or presence) was opened,
    /// in ms since the epoch. Refused envelopes never count.
    pub fn last_seen(&self) -> BTreeMap<String, u64> {
        let sh = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        sh.last_seen.clone()
    }

    /// RH-4 (#420): every note accepted since the last call, oldest first. Each note passed
    /// the N-4 checks of the batch it came in; what it may change is the core's rule.
    pub fn take_notes(&self) -> Vec<ReceivedNote> {
        let mut sh = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        std::mem::take(&mut sh.notes)
    }

    /// Counts so far, with the lag of what was opened since the last call.
    pub fn counts(&self) -> IntakeCounts {
        let mut sh = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        let mut lags = std::mem::take(&mut sh.lags);
        lags.sort_unstable();
        let pick =
            |q: f64| (!lags.is_empty()).then(|| lags[((lags.len() - 1) as f64 * q) as usize]);
        let mut c = sh.counts.clone();
        c.backlog = self.queued.load(Ordering::Relaxed);
        c.lag_ms_p50 = pick(0.5);
        c.lag_ms_p99 = pick(0.99);
        c.lag_ms_max = lags.last().copied();
        c
    }

    /// Refusals so far, by reason code.
    pub fn refused_by(&self) -> BTreeMap<&'static str, u64> {
        self.shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .refused_by
            .clone()
    }

    /// Stops the bus thread and the workers; returns the final counts.
    pub fn stop(mut self) -> IntakeCounts {
        self.halt();
        self.counts()
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

impl Drop for Intake {
    fn drop(&mut self) {
        self.halt();
    }
}

/// How a batch envelope starts (`{"edge_id":…,"envelope":"nad.track-batch.v1"`… in canonical
/// order the envelope name comes early): used only to pick the check, which then verifies it.
const BATCH_MARK: &[u8] = b"nad.track-batch.v1";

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
