//! CORE-1 (blueprint 4.3; SP-4 and ADR-016): the core's state store.
//!
//! ```text
//!  core ──write(kind, key, bytes, id)──► JetStream stream CORE_STATE, 3 replicas (Raft)
//!                                          │ the leader stores it, a majority confirms it
//!        ◄──────── Written { seq } ────────┘ only then; anything else is NotConfirmed
//!
//!  no majority (2 of 3 replicas gone) ─► every write NotConfirmed within WRITE_TIMEOUT
//!                                       ─► one P1 "CORE_STATE_NO_QUORUM"; writes resume, and
//!                                          one "CORE_STATE_QUORUM_RESTORED", when it is back
//! ```
//!
//! - **RPO 0:** a write the caller was told is `Written` is on a majority of replicas, so losing
//!   any one replica (or, with three sites, any one site) loses nothing (TC-4.3-02).
//! - **Fail safe:** without a majority, nothing is reported written, and nothing diverges: the
//!   stream's Raft group refuses to commit (TC-4.3-07).
//! - **Retries are safe:** every write carries an id (`Nats-Msg-Id`); the same id written twice
//!   within [`DUPLICATE_WINDOW`] is stored once.
//!
//! The connection comes from `nexus_bus::connect` (mutual TLS) in the field; this crate takes
//! an already-open client so the tests can drive a local cluster.

use std::time::{Duration, Instant};

use nexus_bus::async_nats::{self, jetstream, HeaderMap};
use serde_json::{json, Value};

pub mod coverage;
pub mod degraded;
pub mod failover;
pub mod lease;
pub mod node;
pub mod rehome_notes;
pub mod resync;
pub mod sites;

/// The stream that holds the core's state.
pub const STREAM: &str = "CORE_STATE";
/// Subjects: `core.state.<kind>.<key>`.
pub const SUBJECT_PREFIX: &str = "core.state";
/// Replicas (SP-4 decision 1): three, one per site once the third site exists (CORE-7).
pub const REPLICAS: usize = 3;
/// How long a write waits for the majority's confirmation before it counts as not written.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a health observation waits for the stream's answer (CORE-2/CORE-3: checked
/// every 50 ms, so a stream without a leader must not slow the checks down).
pub const OBSERVE_TIMEOUT: Duration = Duration::from_millis(200);
/// How long one read in [`Store::read_all`] is retried across a leader change.
pub const READ_RETRY_FOR: Duration = Duration::from_secs(5);
/// A write id seen again within this window is stored once.
pub const DUPLICATE_WINDOW: Duration = Duration::from_secs(120);

/// Why a write did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteError {
    /// No confirmation from a majority in time (or the server said no). Not written.
    NotConfirmed(String),
    /// The kind or key would make a bad subject.
    BadName(String),
}

impl WriteError {
    pub fn code(&self) -> &'static str {
        match self {
            WriteError::NotConfirmed(_) => "CORE_STATE_WRITE_NOT_CONFIRMED",
            WriteError::BadName(_) => "CORE_STATE_BAD_NAME",
        }
    }
}

/// A confirmed write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    pub seq: u64,
    /// The id had been written before (a retry); nothing new was stored.
    pub duplicate: bool,
}

/// One stored record, as read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub seq: u64,
    pub subject: String,
    pub id: Option<String>,
    pub payload: Vec<u8>,
}

/// The stream configuration (exposed so a test and the ADR can check it).
pub fn config() -> jetstream::stream::Config {
    jetstream::stream::Config {
        name: STREAM.into(),
        subjects: vec![format!("{SUBJECT_PREFIX}.>")],
        num_replicas: REPLICAS,
        storage: jetstream::stream::StorageType::File,
        duplicate_window: DUPLICATE_WINDOW,
        // State is history: nothing is removed by age here (retention is decided per kind
        // later, with the 3-year audit rule of FR-3.3 in mind).
        ..Default::default()
    }
}

fn token_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// The core's state store.
pub struct Store {
    js: jetstream::Context,
    stream: jetstream::stream::Stream,
    quorum: bool,
    alarm: Box<dyn FnMut(Value) + Send>,
    /// Slowest commit since the last `observe` (CORE-2), in ms.
    slowest_ms: Option<f64>,
    rule: degraded::DegradedRule,
    last_nodes_up: usize,
}

impl Store {
    /// Opens (creating if needed) the stream. `alarm` receives the P1 and recovery events.
    pub async fn open(
        client: async_nats::Client,
        alarm: impl FnMut(Value) + Send + 'static,
    ) -> Result<Store, String> {
        let js = jetstream::new(client);
        let stream = js
            .get_or_create_stream(config())
            .await
            .map_err(|e| format!("CORE_STATE_OPEN: {e}"))?;
        Ok(Store {
            js,
            stream,
            quorum: true,
            alarm: Box::new(alarm),
            slowest_ms: None,
            rule: degraded::DegradedRule::new(),
            last_nodes_up: REPLICAS,
        })
    }

    /// True until a write goes unconfirmed; true again after the next confirmed write.
    pub fn has_quorum(&self) -> bool {
        self.quorum
    }

    /// Writes one record. `Ok` only once a majority of replicas has it.
    pub async fn write(
        &mut self,
        kind: &str,
        key: &str,
        id: &str,
        payload: Vec<u8>,
    ) -> Result<Written, WriteError> {
        if !token_ok(kind) || !token_ok(key) || id.is_empty() || id.len() > 128 {
            return Err(WriteError::BadName(format!("{kind}/{key}/{id}")));
        }
        let mut h = HeaderMap::new();
        h.insert("Nats-Msg-Id", id);
        let subject = format!("{SUBJECT_PREFIX}.{kind}.{key}");
        let attempt = async {
            let ack = self
                .js
                .publish_with_headers(subject, h, payload.into())
                .await
                .map_err(|e| e.to_string())?;
            ack.await.map_err(|e| e.to_string())
        };
        let started = Instant::now();
        let r = match tokio::time::timeout(WRITE_TIMEOUT, attempt).await {
            Ok(Ok(ack)) => Ok(Written {
                seq: ack.sequence,
                duplicate: ack.duplicate,
            }),
            Ok(Err(e)) => Err(WriteError::NotConfirmed(e)),
            Err(_) => Err(WriteError::NotConfirmed(format!(
                "no confirmation within {} ms",
                WRITE_TIMEOUT.as_millis()
            ))),
        };
        // Commit time for the degraded rule. An unconfirmed write counts as at least the full
        // timeout: it certainly did not commit within 50 ms.
        let ms = match &r {
            Ok(_) => started.elapsed().as_secs_f64() * 1_000.0,
            Err(_) => started.elapsed().max(WRITE_TIMEOUT).as_secs_f64() * 1_000.0,
        };
        self.slowest_ms = Some(self.slowest_ms.map_or(ms, |m| m.max(ms)));
        match (&r, self.quorum) {
            (Err(WriteError::NotConfirmed(why)), true) => {
                self.quorum = false;
                (self.alarm)(
                    json!({"kind": "alert", "level": "WARNING", "priority": "P1",
                    "code": "CORE_STATE_NO_QUORUM",
                    "message": "Core state store: writes are not being confirmed by a majority; nothing is reported written until they are",
                    "detail": why}),
                );
            }
            (Ok(_), false) => {
                self.quorum = true;
                (self.alarm)(
                    json!({"kind": "event", "code": "CORE_STATE_QUORUM_RESTORED",
                    "message": "Core state store: writes confirmed by a majority again"}),
                );
            }
            _ => {}
        }
        r
    }

    /// Every stored record, oldest first (for checks and recovery; not for the hot path).
    /// Right after a leader change the stream can answer "temporarily unavailable" (503);
    /// each read is retried for up to [`READ_RETRY_FOR`] before giving up.
    pub async fn read_all(&mut self) -> Result<Vec<Record>, String> {
        let info = self.stream.info().await.map_err(|e| e.to_string())?;
        let (first, last) = (info.state.first_sequence, info.state.last_sequence);
        let mut out = Vec::new();
        if last == 0 {
            return Ok(out);
        }
        for seq in first..=last {
            let started = Instant::now();
            let m = loop {
                match self.stream.get_raw_message(seq).await {
                    Ok(m) => break m,
                    Err(_) if started.elapsed() < READ_RETRY_FOR => {
                        tokio::time::sleep(Duration::from_millis(100)).await
                    }
                    Err(e) => return Err(format!("read {seq}: {e}")),
                }
            };
            out.push(Record {
                seq,
                subject: m.subject.to_string(),
                id: m.headers.get("Nats-Msg-Id").map(|v| v.as_str().to_string()),
                payload: m.payload.to_vec(),
            });
        }
        Ok(out)
    }

    /// CORE-5: the store's sequence range (first, last), from the stream's leader, within
    /// `within`.
    pub async fn range(&mut self, within: Duration) -> Result<(u64, u64), String> {
        match tokio::time::timeout(within, self.stream.info()).await {
            Ok(Ok(info)) => Ok((info.state.first_sequence, info.state.last_sequence)),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("CORE_STATE_RANGE: no answer in time".into()),
        }
    }

    /// CORE-5: copies records `from..=to` (at most `max`) into `picture`, oldest first, for
    /// at most `budget` (the standby's loss check runs on the same loop, so copying must never
    /// hold it up). Stops at a record not answered in time (an election): the rest is copied
    /// next time. Returns how many were copied.
    pub async fn copy_into(
        &mut self,
        picture: &mut resync::Picture,
        from: u64,
        to: u64,
        max: usize,
        budget: Duration,
    ) -> usize {
        let until = Instant::now() + budget;
        let mut n = 0;
        let mut seq = from;
        while seq <= to && n < max {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match tokio::time::timeout(left, self.stream.get_raw_message(seq)).await {
                Ok(Ok(m)) => {
                    let id = m.headers.get("Nats-Msg-Id").map(|v| v.as_str().to_string());
                    // Sessions opened while this core was away: an operator must not have to
                    // sign in again after failback.
                    if let Some(token) = m
                        .subject
                        .as_str()
                        .strip_prefix(&format!("{SUBJECT_PREFIX}.session."))
                    {
                        picture.note_session(token);
                    }
                    picture.insert(seq, id);
                    n += 1;
                    seq += 1;
                }
                _ => break,
            }
        }
        n
    }

    /// Planned hand-over: asks the stream's current leader to step down so another replica
    /// takes over now, instead of after a Raft election timeout (4–9 s) when its server
    /// stops. Call before stopping the leader's server for maintenance.
    pub async fn step_down(&mut self) -> Result<(), String> {
        let subject = format!("STREAM.LEADER.STEPDOWN.{STREAM}");
        let r: Value = self
            .js
            .request(subject, &json!({}))
            .await
            .map_err(|e| format!("CORE_STATE_STEPDOWN: {e}"))?;
        if r["success"] == true {
            Ok(())
        } else {
            Err(format!("CORE_STATE_STEPDOWN: {}", r["error"]))
        }
    }

    /// One observation for the degraded rule (CORE-2): consensus nodes present and current,
    /// and the slowest commit since the last call. If the stream cannot be asked within
    /// OBSERVE_TIMEOUT (no leader), no node is counted as present.
    pub async fn observe(&mut self, at_ms: u64) -> degraded::Observation {
        let nodes_up = match tokio::time::timeout(OBSERVE_TIMEOUT, self.stream.info()).await {
            Ok(Ok(info)) => match &info.cluster {
                Some(c) if c.leader.is_some() => {
                    1 + c
                        .replicas
                        .iter()
                        .filter(|p| p.current && !p.offline)
                        .count()
                }
                Some(_) => 0,
                None => 1,
            },
            _ => 0,
        };
        self.last_nodes_up = nodes_up;
        degraded::Observation {
            at_ms,
            nodes_up,
            commit_ms: self.slowest_ms.take(),
        }
    }

    /// CORE-2: observes the store and applies the degraded rule. On a change, sends the
    /// `CORE_STATUS` event and, going DEGRADED, the Caution to the alarm sink. Call about
    /// every second.
    pub async fn check_health(&mut self, at_ms: u64, core_id: &str) -> Option<degraded::Change> {
        self.check_health_with(at_ms, core_id, None).await
    }

    /// As [`Store::check_health`], counting a node missing if `other_nodes_up` (another
    /// stream on the same servers, such as the lease, CORE-3) says so. An idle stream
    /// notices a lost follower only after about 10 s; a stream written every 100 ms
    /// notices at once.
    pub async fn check_health_with(
        &mut self,
        at_ms: u64,
        core_id: &str,
        other_nodes_up: Option<usize>,
    ) -> Option<degraded::Change> {
        let mut o = self.observe(at_ms).await;
        if let Some(n) = other_nodes_up {
            o.nodes_up = o.nodes_up.min(n);
            self.last_nodes_up = o.nodes_up;
        }
        let c = self.rule.observe(o)?;
        (self.alarm)(c.event(core_id));
        if let Some(a) = c.alert(core_id) {
            (self.alarm)(a);
        }
        Some(c)
    }

    /// Nodes present at the last observation.
    pub fn last_nodes_up(&self) -> usize {
        self.last_nodes_up
    }

    /// The core's status under the degraded rule.
    pub fn status(&self) -> degraded::Status {
        self.rule.status()
    }

    /// The stream's Raft leader and the other replicas, by server name (CORE-7 checks
    /// that they sit on three different sites).
    pub async fn members(&mut self) -> Result<(Option<String>, Vec<String>), String> {
        let info = self.stream.info().await.map_err(|e| e.to_string())?;
        Ok(match &info.cluster {
            Some(c) => (
                c.leader.clone(),
                c.replicas.iter().map(|p| p.name.clone()).collect(),
            ),
            None => (None, Vec::new()),
        })
    }

    /// The stream's current Raft leader and replica count, by server name.
    pub async fn cluster(&mut self) -> Result<(Option<String>, usize), String> {
        let info = self.stream.info().await.map_err(|e| e.to_string())?;
        Ok(match &info.cluster {
            Some(c) => (c.leader.clone(), c.replicas.len() + 1),
            None => (None, 1),
        })
    }
}
