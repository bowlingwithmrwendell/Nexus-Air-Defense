//! CORE-3 (ADR-017): one regional core's failover loop.
//!
//! Runs on its own thread with its own runtime. Every 50 ms it:
//! - sends a heartbeat `{core, role}` on `core.heartbeat` (plain core NATS, which keeps
//!   working while JetStream elects a leader) and reads the other core's;
//! - feeds the [`Failover`] role machine and carries out its actions: serve consoles, claim
//!   or release the ACTIVE lease, accept writes;
//! - while ACTIVE: applies the degraded rule (CORE-2), checks the lease is still its own
//!   (fencing), and writes the buffered state writes in order, each retried with its own id
//!   until a majority confirms it (RPO 0).
//!
//! Sessions: a session is a state write of kind `session`. Both cores also subscribe to
//! those subjects, so the standby knows every session and validates it without the store:
//! operators are not asked to sign in again after a failover, even mid-election.

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use nexus_bus::async_nats;
use serde_json::{json, Value};

use crate::failover::{Action, Event, Failover, Role};
use crate::lease::{Claim, Lease};
use crate::Store;

/// Heartbeat subject on core NATS.
pub const HEARTBEAT_SUBJECT: &str = "core.heartbeat";
/// The loop's period.
pub const TICK_MS: u64 = 50;
/// Writes held while the lease is pending (ADR-017, proposed): beyond this, refuse with a P1.
pub const BUFFER_MAX: usize = 10_000;

/// One core's settings.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub core_id: String,
    pub peer_id: String,
    /// Starts by claiming the lease (the primary) or standing by.
    pub primary: bool,
    /// Event times are ms since this Unix time (ms), so two cores' events compare.
    pub clock_origin_unix_ms: f64,
}

#[derive(Debug, Clone)]
struct Pending {
    kind: String,
    key: String,
    id: String,
    payload: Vec<u8>,
}

#[derive(Default)]
struct Shared {
    role: Option<Role>,
    events: Vec<Value>,
    acked: Vec<String>,
    queue: VecDeque<Pending>,
    sessions: HashSet<String>,
    /// Heartbeats from the other core not yet fed to the role machine.
    peer_beats: Vec<(u64, Role)>,
    /// A request to read every stored id back (checks), and its answer.
    read_requested: bool,
    /// The pair is ready: this core is active, or it has seen the other core holding the
    /// lease (its start-up grace is over).
    ready: bool,
    stored: Option<Result<Vec<String>, String>>,
    stop: bool,
}

/// A running core node. Dropping it stops the loop.
pub struct Node {
    shared: Arc<Mutex<Shared>>,
    thread: Option<std::thread::JoinHandle<()>>,
    origin: f64,
}

fn now_ms(origin: f64) -> u64 {
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64() * 1000.0)
        .unwrap_or(0.0);
    (unix - origin).max(0.0) as u64
}

impl Node {
    /// Connects with `connect` (called on the node's own runtime) and starts the loop.
    pub fn start<F, Fut>(cfg: NodeConfig, connect: F) -> Node
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<async_nats::Client, String>>,
    {
        let shared = Arc::new(Mutex::new(Shared::default()));
        let sh = shared.clone();
        let origin = cfg.clock_origin_unix_ms;
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            rt.block_on(async move {
                if let Err(e) = run(cfg, connect, sh.clone()).await {
                    let mut s = sh.lock().unwrap();
                    let t = now_ms(origin);
                    s.events
                        .push(json!({"kind": "core_node_failed", "t_ms": t, "error": e}));
                }
            });
        });
        Node {
            shared,
            thread: Some(thread),
            origin,
        }
    }

    pub fn now_ms(&self) -> u64 {
        now_ms(self.origin)
    }

    /// True once this core is active or has seen the other core holding the lease. Before
    /// that, a loss of the other core's site is noticed only after the store's election.
    pub fn ready(&self) -> bool {
        self.shared.lock().unwrap().ready
    }

    /// The node's role (None until it has connected).
    pub fn role(&self) -> Option<Role> {
        self.shared.lock().unwrap().role
    }

    /// Queues a state write. It is acknowledged (see [`Node::acked`]) only after a majority
    /// confirms it. Refused when the buffer is full.
    pub fn write(&self, kind: &str, key: &str, id: &str, payload: Vec<u8>) -> Result<(), String> {
        let mut s = self.shared.lock().unwrap();
        if s.queue.len() >= BUFFER_MAX {
            let t = now_ms(self.origin);
            s.events
                .push(json!({"kind": "write_rejected", "t_ms": t, "id": id,
                                 "reason": "BUFFER_FULL"}));
            return Err("BUFFER_FULL".into());
        }
        s.queue.push_back(Pending {
            kind: kind.into(),
            key: key.into(),
            id: id.into(),
            payload,
        });
        Ok(())
    }

    /// Ids acknowledged so far, in order.
    pub fn acked(&self) -> Vec<String> {
        self.shared.lock().unwrap().acked.clone()
    }

    /// Writes still waiting for confirmation.
    pub fn pending(&self) -> usize {
        self.shared.lock().unwrap().queue.len()
    }

    /// Takes the events raised since the last call.
    pub fn drain_events(&self) -> Vec<Value> {
        std::mem::take(&mut self.shared.lock().unwrap().events)
    }

    /// Every write id in the store, oldest first, read through this core (for checks such
    /// as TC-4.3-02). Waits up to `within`.
    pub fn stored_ids(&self, within: Duration) -> Result<Vec<String>, String> {
        {
            let mut s = self.shared.lock().unwrap();
            s.stored = None;
            s.read_requested = true;
        }
        let deadline = std::time::Instant::now() + within;
        loop {
            if let Some(r) = self.shared.lock().unwrap().stored.take() {
                return r;
            }
            if std::time::Instant::now() > deadline {
                return Err("store read not answered in time".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// True if an event of `kind` names one of `ids` (without taking the events).
    pub fn has_event_for(&self, kind: &str, ids: &HashSet<String>) -> bool {
        self.shared
            .lock()
            .unwrap()
            .events
            .iter()
            .any(|e| e["kind"] == kind && e["id"].as_str().is_some_and(|i| ids.contains(i)))
    }

    /// Opens an operator session: a state write every core sees.
    pub fn open_session(&self, token: &str, operator: &str) -> Result<(), String> {
        let body = json!({"operator": operator}).to_string().into_bytes();
        self.write("session", token, &format!("session-{token}"), body)
    }

    /// True if this core knows the session (no re-login needed).
    pub fn session_valid(&self, token: &str) -> bool {
        self.shared.lock().unwrap().sessions.contains(token)
    }

    pub fn stop(&mut self) {
        self.shared.lock().unwrap().stop = true;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn run<F, Fut>(cfg: NodeConfig, connect: F, sh: Arc<Mutex<Shared>>) -> Result<(), String>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<async_nats::Client, String>>,
{
    let origin = cfg.clock_origin_unix_ms;
    let t = || now_ms(origin);
    let emit = {
        let sh = sh.clone();
        move |v: Value| sh.lock().unwrap().events.push(v)
    };
    let client = connect().await?;
    let alarm = {
        let sh = sh.clone();
        move |mut e: Value| {
            e["t_ms"] = json!(now_ms(origin));
            if e["kind"] == "alert" {
                // The harness reads alerts by priority (TC-4.3-07).
                e["origin"] = json!("core-state");
            }
            sh.lock().unwrap().events.push(e)
        }
    };
    // At start-up the store's servers may still be electing their JetStream leader: keep
    // trying for up to 30 s before giving up.
    let started = std::time::Instant::now();
    let alarm = Arc::new(Mutex::new(alarm));
    let (mut store, lease) = loop {
        let a = alarm.clone();
        let opened = async {
            let st = Store::open(client.clone(), move |e| (a.lock().unwrap())(e)).await?;
            let l = Lease::open(client.clone()).await?;
            Ok::<_, String>((st, l))
        };
        match opened.await {
            Ok(v) => break v,
            Err(e) if started.elapsed() > Duration::from_secs(30) => return Err(e),
            Err(_) => tokio::time::sleep(Duration::from_millis(250)).await,
        }
    };
    let mut hb = client
        .subscribe(HEARTBEAT_SUBJECT)
        .await
        .map_err(|e| e.to_string())?;
    let mut sessions = client
        .subscribe(format!("{}.session.*", crate::SUBJECT_PREFIX))
        .await
        .map_err(|e| e.to_string())?;
    // Heartbeats in and out run as their own tasks, so a store call that waits for seconds
    // (an election) never silences this core's heartbeat or delays reading the other's.
    {
        let sh = sh.clone();
        let peer = cfg.peer_id.clone();
        tokio::spawn(async move {
            while let Some(m) = hb.next().await {
                let Ok(v) = serde_json::from_slice::<Value>(&m.payload) else {
                    continue;
                };
                if v["core"] != peer.as_str() {
                    continue;
                }
                let role = match v["role"].as_str() {
                    Some("ACTIVE") => Role::Active,
                    Some("SERVING") => Role::Serving,
                    Some("HANDING_OVER") => Role::HandingOver,
                    _ => Role::Standby,
                };
                sh.lock().unwrap().peer_beats.push((now_ms(origin), role));
            }
        });
    }
    {
        let sh = sh.clone();
        tokio::spawn(async move {
            while let Some(m) = sessions.next().await {
                if let Some(token) = m.subject.as_str().rsplit('.').next() {
                    sh.lock().unwrap().sessions.insert(token.to_string());
                }
            }
        });
    }
    {
        let sh = sh.clone();
        let client = client.clone();
        let me = cfg.core_id.clone();
        tokio::spawn(async move {
            let mut every =
                tokio::time::interval(Duration::from_millis(crate::failover::HEARTBEAT_EVERY_MS));
            loop {
                every.tick().await;
                let role = sh.lock().unwrap().role;
                if let Some(r) = role {
                    let body = json!({"core": me, "role": r.as_str()}).to_string();
                    let _ = client.publish(HEARTBEAT_SUBJECT, body.into()).await;
                }
            }
        });
    }

    // The primary starts by claiming the lease from nobody (or keeps it); anyone else, or
    // a primary that finds the other core holding it, stands by.
    let mut seen = 0u64;
    let mut active = false;
    if cfg.primary {
        loop {
            match lease.holder().await {
                Ok((Some(h), rev)) if h == cfg.core_id => {
                    seen = rev;
                    active = true;
                    break;
                }
                Ok((Some(_), rev)) => {
                    seen = rev;
                    break;
                }
                Ok((None, rev)) => match lease.claim(&cfg.core_id, rev).await {
                    Ok(Claim::Confirmed { revision }) => {
                        seen = revision;
                        active = true;
                        break;
                    }
                    Ok(Claim::HeldBy(_)) => break,
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                },
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }
    let mut fo = Failover::new(active, t());
    sh.lock().unwrap().role = Some(fo.role());
    emit(
        json!({"kind": "core_role", "t_ms": t(), "core": cfg.core_id, "role": fo.role().as_str()}),
    );

    let mut claiming = false;
    let mut releasing = false;
    let mut last_lease_check = 0u64;
    // The lease stream's node count, refreshed with each renewal and kept between them.
    let mut lease_nodes: Option<usize> = None;
    // While claiming from the other core: its last lease revision and since when, and
    // since when its revision has been moving.
    let mut stale: Option<(u64, u64)> = None;
    let mut advancing_since: Option<u64> = None;
    let mut last_grace_check = 0u64;
    let mut tick = tokio::time::interval(Duration::from_millis(TICK_MS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tick.tick().await;
        if sh.lock().unwrap().stop {
            return Ok(());
        }
        let read = std::mem::take(&mut sh.lock().unwrap().read_requested);
        if read {
            let r = store
                .read_all()
                .await
                .map(|recs| recs.into_iter().filter_map(|r| r.id).collect());
            sh.lock().unwrap().stored = Some(r);
        }
        let beats = std::mem::take(&mut sh.lock().unwrap().peer_beats);
        for (at_ms, role) in beats {
            let acts = fo.on(Event::Heartbeat { at_ms, role });
            apply(&acts, &cfg, &emit, &t, &mut claiming, &mut releasing);
        }
        sh.lock().unwrap().role = Some(fo.role());
        let now = t();

        // Start-up grace ends as soon as the other core is seen holding the lease.
        if fo.role() == Role::Standby
            && fo.in_startup_grace(now)
            && now.saturating_sub(last_grace_check) >= 100
        {
            last_grace_check = now;
            if let Ok(Ok((Some(h), _))) =
                tokio::time::timeout(Duration::from_millis(150), lease.holder()).await
            {
                if h != cfg.core_id {
                    fo.end_startup_grace(now);
                }
            }
        }
        {
            let mut g = sh.lock().unwrap();
            g.ready = fo.role() != Role::Standby || !fo.in_startup_grace(now);
        }
        let acts = fo.on(Event::Tick { at_ms: now });
        apply(&acts, &cfg, &emit, &t, &mut claiming, &mut releasing);

        if claiming {
            // Never claim a held lease straight away: a revision read a moment ago may
            // simply predate the holder's next renewal. Watch it first. Unchanged for 300 ms:
            // nobody renews it (holder lost, or handing over): claim it. Still advancing after
            // 1 s: the holder is alive and active: stand down. A free lease is claimed at
            // once; the compare-and-set settles two cores racing for it.
            let now = t();
            let read = tokio::time::timeout(Duration::from_millis(150), lease.holder()).await;
            let claim_from = match read {
                Ok(Ok((Some(h), rev))) if h == cfg.core_id => {
                    seen = rev;
                    Some(Ok(Claim::Confirmed { revision: rev }))
                }
                Ok(Ok((None, rev))) => Some(lease.claim(&cfg.core_id, rev).await),
                Ok(Ok((Some(_), rev))) => match stale {
                    Some((r, since)) if r == rev => {
                        if now.saturating_sub(since) >= 300 {
                            Some(lease.claim(&cfg.core_id, rev).await)
                        } else {
                            None
                        }
                    }
                    Some(_) => {
                        let first = *advancing_since.get_or_insert(now);
                        stale = Some((rev, now));
                        if now.saturating_sub(first) >= 1_000 {
                            Some(Ok(Claim::HeldBy("renewing".into())))
                        } else {
                            None
                        }
                    }
                    None => {
                        stale = Some((rev, now));
                        None
                    }
                },
                _ => None, // no answer (an election): look again next tick
            };
            match claim_from {
                Some(Ok(Claim::Confirmed { revision })) => {
                    seen = revision;
                    claiming = false;
                    stale = None;
                    advancing_since = None;
                    let acts = fo.on(Event::LeaseConfirmed { at_ms: t() });
                    apply(&acts, &cfg, &emit, &t, &mut claiming, &mut releasing);
                }
                Some(Ok(Claim::HeldBy(_))) => {
                    claiming = false;
                    stale = None;
                    advancing_since = None;
                    let acts = fo.on(Event::LeaseHeldByOther { at_ms: t() });
                    apply(&acts, &cfg, &emit, &t, &mut claiming, &mut releasing);
                }
                _ => {}
            }
        }

        if releasing {
            let _ = store.step_down().await;
            if lease.release(&cfg.core_id).await.is_ok() {
                releasing = false;
                let acts = fo.on(Event::LeaseReleased { at_ms: t() });
                apply(&acts, &cfg, &emit, &t, &mut claiming, &mut releasing);
            }
        }

        if fo.role() == Role::Active {
            // Renew every 100 ms: fencing (a failed compare-and-set means the lease was taken:
            // stop writing at once) and a busy lease stream, so a lost store server is seen
            // straight away by the degraded rule.
            if now.saturating_sub(last_lease_check) >= 100 {
                last_lease_check = now;
                match lease
                    .renew(&cfg.core_id, seen, Duration::from_millis(150))
                    .await
                {
                    Ok(Ok(rev)) => seen = rev,
                    Ok(Err(_)) => {
                        let acts = fo.on(Event::LeaseHeldByOther { at_ms: t() });
                        apply(&acts, &cfg, &emit, &t, &mut claiming, &mut releasing);
                    }
                    Err(_) => {}
                }
                lease_nodes = Some(lease.nodes_up(Duration::from_millis(150)).await);
            } else if lease_nodes.is_none() {
                lease_nodes = Some(lease.nodes_up(Duration::from_millis(150)).await);
            }
            // CORE-2: the degraded rule, checked every tick (TC-4.3-05: within 100 ms).
            let check_at = t();
            let c = store
                .check_health_with(check_at, &cfg.core_id, lease_nodes)
                .await;
            if let Some(c) = c {
                if c.to == crate::degraded::Status::Degraded && fo.role() == Role::Active {
                    emit(
                        json!({"kind": "core_failover_started", "t_ms": t(), "core": cfg.core_id,
                                "cause": format!("CORE_DEGRADED {}", c.cause.as_str())}),
                    );
                    let acts = fo.on(Event::SelfDegraded { at_ms: t() });
                    apply(&acts, &cfg, &emit, &t, &mut claiming, &mut releasing);
                }
            }
        }

        // Writes: only the lease holder, in order, each until confirmed.
        while fo.role().writes() {
            let next = sh.lock().unwrap().queue.front().cloned();
            let Some(p) = next else { break };
            match store.write(&p.kind, &p.key, &p.id, p.payload.clone()).await {
                Ok(_) => {
                    let mut s = sh.lock().unwrap();
                    s.queue.pop_front();
                    s.acked.push(p.id);
                }
                Err(crate::WriteError::BadName(why)) => {
                    sh.lock().unwrap().queue.pop_front();
                    emit(json!({"kind": "write_rejected", "t_ms": t(), "id": p.id,
                                "reason": "BAD_NAME", "detail": why}));
                }
                Err(crate::WriteError::NotConfirmed(_)) => {
                    let reason = if store.has_quorum() {
                        "NOT_CONFIRMED"
                    } else {
                        "NO_QUORUM"
                    };
                    emit(json!({"kind": "write_rejected", "t_ms": t(), "id": p.id,
                                "reason": reason, "retrying": true}));
                    break; // kept at the front; retried next tick with the same id
                }
            }
        }
        sh.lock().unwrap().role = Some(fo.role());
    }
}

fn apply(
    acts: &[Action],
    cfg: &NodeConfig,
    emit: &impl Fn(Value),
    t: &impl Fn() -> u64,
    claiming: &mut bool,
    releasing: &mut bool,
) {
    for a in acts {
        match a {
            Action::StartServing { cause } => {
                emit(
                    json!({"kind": "core_failover_complete", "t_ms": t(), "core": cfg.core_id,
                            "cause": cause, "serving": true}),
                );
                emit(
                    json!({"kind": "alert", "t_ms": t(), "level": "CAUTION", "priority": "P3",
                            "code": "CORE_FAILOVER_WRITES_PAUSED", "origin": cfg.core_id,
                            "message": format!("Failover in progress: {} is serving; writes paused until it holds the lease", cfg.core_id)}),
                );
            }
            Action::StopServing => {
                emit(
                    json!({"kind": "core_role", "t_ms": t(), "core": cfg.core_id, "role": "STANDBY"}),
                );
            }
            Action::ClaimLease => *claiming = true,
            Action::AcceptWrites => {
                emit(json!({"kind": "core_writes_resumed", "t_ms": t(), "core": cfg.core_id}));
            }
            Action::ReleaseLease => *releasing = true,
        }
    }
}
