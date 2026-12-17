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
/// CORE-4: the active core's failure prediction is evaluated this often (FR-2.2 cadence).
pub const PREDICTOR_EVAL_MS: u64 = 10_000;
/// CORE-4: a core metric at or above its alarm level corroborates a predicted failure (4.3).
pub const METRIC_ALARMS: [(&str, f64); 2] = [
    ("cpu_utilization_pct", 90.0),
    ("memory_utilization_pct", 90.0),
];

/// CORE-5: a failback is accepted only if the primary said this recently that its copy
/// reached the store sequence this core knew this long ago (writes may still be flowing).
pub const RESYNC_FRESH_MS: u64 = 500;
/// CORE-5: the active core re-reads the store's range (through its own connection) this
/// often, so the sequence it announces covers writes it did not make itself.
pub const STORE_SEQ_EVERY_MS: u64 = 1_000;
/// CORE-5: time a standing-by core spends copying the store per tick, at most.
pub const COPY_BUDGET: Duration = Duration::from_millis(60);
/// CORE-5: once its copy is complete, a standby checks the store for new records this often.
pub const RESYNC_CHECK_MS: u64 = 200;

/// Why a supervisor's "Fail over now" on the active core is refused now, if so (#449).
///
/// - `NO_OTHER_CORE`: the other core was not heard within 500 ms.
/// - `PRIMARY_NOT_RESYNCED`: this core is not the primary, so failing over is failing back,
///   and the primary is not failback ready (its copy complete for the stable period, said
///   within the last 500 ms): the same check, and refusal, as "Approve failback" (CORE-5).
pub fn fail_over_now_refused(
    fo: &Failover,
    primary: bool,
    peer_ready: bool,
    now_ms: u64,
) -> Option<&'static str> {
    if !fo.peer_alive(now_ms) {
        Some("NO_OTHER_CORE")
    } else if !primary && !peer_ready {
        Some("PRIMARY_NOT_RESYNCED")
    } else {
        None
    }
}

/// Why an automatic handover (DEGRADED, or a predicted failure) must not happen now, if so.
///
/// - `NO_OTHER_CORE`: the other core was not heard within 500 ms; handing over would only
///   stop service (both cores share one store).
/// - `FAILBACK_NEEDS_APPROVAL` (#415): this core is not the primary, so the only core to hand
///   over to is the primary, and that is a failback. Failback is never automatic (CORE-5,
///   ADR-017): a shift supervisor approves it, and only once the primary has resynced and
///   stayed complete for the stable period. Found when the primary's site came back just as
///   this core's "store server lost > 5 s" rule fired: the primary, up for 60 ms and never
///   checked, was handed the lease.
pub fn automatic_handover_held(fo: &Failover, primary: bool, now_ms: u64) -> Option<&'static str> {
    if !fo.peer_alive(now_ms) {
        Some("NO_OTHER_CORE")
    } else if !primary {
        Some("FAILBACK_NEEDS_APPROVAL")
    } else {
        None
    }
}

/// One core's settings.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub core_id: String,
    pub peer_id: String,
    /// Starts by claiming the lease (the primary) or standing by.
    pub primary: bool,
    /// Event times are ms since this Unix time (ms), so two cores' events compare.
    pub clock_origin_unix_ms: f64,
    /// CORE-5: how long a standing-by core's copy must stay complete before it reports itself
    /// resynced (ready for failback): [`FAILBACK_STABLE_MS`] in service, shorter in tests.
    pub failback_stable_ms: u64,
}

/// CORE-5: the restored primary's copy must stay complete this long before failback may be
/// accepted (Product Owner decision, 2026-12-03: 60 s, the same rule as a returning edge).
pub const FAILBACK_STABLE_MS: u64 = 60_000;
/// CORE-5: only this role may ask for a failback.
pub const FAILBACK_APPROVER_ROLE: &str = "ATC_SHIFT_SUPERVISOR";
/// C-7: how long a console's "Fail over now" waits for the loop's decision (one tick is 50 ms).
pub const FAIL_OVER_DECIDE_MS: u64 = 1_000;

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
    /// CORE-4: this core's latest predicted failure score (from the health forecast, PM-6),
    /// its metrics, and an operator's "Fail over now" request (principal).
    predicted_score: Option<f64>,
    metrics: std::collections::BTreeMap<String, f64>,
    fail_over_now: Option<String>,
    /// C-7: the loop's decision on the last "Fail over now" (refusal reason on `Err`).
    fail_over_outcome: Option<Result<(), String>>,
    /// CORE-5: who this core is, whether it is the primary, whether its standby copy of the
    /// store is complete, when the other core last said it was resynced, and an accepted
    /// failback (principal) for the loop to carry out.
    core_id: String,
    primary: bool,
    resynced: bool,
    /// The sequence this core's copy is complete up to (when `resynced`).
    resynced_to: u64,
    /// The highest store sequence this core knows of (its confirmed writes, its copy, and,
    /// while active, the store's range read through its own connection), with recent
    /// values (time, sequence) for the failback check.
    store_seq: u64,
    store_seq_history: VecDeque<(u64, u64)>,
    /// The other core's latest "resynced" heartbeat (time, sequence reached), and the
    /// highest store sequence it announced.
    peer_resynced: Option<(u64, u64)>,
    peer_store_seq: u64,
    failback: Option<String>,
    origin: f64,
    /// The pair is ready: this core is active, or it has seen the other core holding the
    /// lease (its start-up grace is over).
    ready: bool,
    stored: Option<Result<Vec<String>, String>>,
    stop: bool,
}

impl Shared {
    /// CORE-5: the other core said within [`RESYNC_FRESH_MS`] that its copy is complete up
    /// to at least the sequence this core knew [`RESYNC_FRESH_MS`] ago.
    fn peer_ready(&self, now: u64) -> bool {
        let Some((at, to)) = self.peer_resynced else {
            return false;
        };
        let needed = self
            .store_seq_history
            .iter()
            .rev()
            .find(|(t, _)| now.saturating_sub(*t) >= RESYNC_FRESH_MS)
            .map(|(_, s)| *s)
            .unwrap_or(self.store_seq);
        now.saturating_sub(at) <= RESYNC_FRESH_MS && to >= needed
    }

    fn note_store_seq(&mut self, now: u64, seq: u64) {
        self.store_seq = self.store_seq.max(seq);
        self.store_seq_history.push_back((now, self.store_seq));
        while self
            .store_seq_history
            .front()
            .is_some_and(|(t, _)| now.saturating_sub(*t) > 2 * RESYNC_FRESH_MS)
        {
            self.store_seq_history.pop_front();
        }
    }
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
        let shared = Arc::new(Mutex::new(Shared {
            core_id: cfg.core_id.clone(),
            primary: cfg.primary,
            origin: cfg.clock_origin_unix_ms,
            ..Shared::default()
        }));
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

    /// CORE-4: this core's latest predicted failure score (0–1). The core evaluates it every
    /// [`PREDICTOR_EVAL_MS`] through the 4.3 gate while it is active.
    pub fn set_predicted_score(&self, score: f64) {
        self.shared.lock().unwrap().predicted_score = Some(score);
    }

    /// CORE-4: one of this core's metrics (a value at or above its alarm level corroborates
    /// a predicted failure).
    pub fn set_metric(&self, metric: &str, value: f64) {
        self.shared
            .lock()
            .unwrap()
            .metrics
            .insert(metric.into(), value);
    }

    /// CORE-4: the single-action "Fail over now" control (FR-4.2), pressed by `principal`.
    /// Audited, then an orderly handover to the other core.
    pub fn fail_over_now(&self, principal: &str) {
        self.shared.lock().unwrap().fail_over_now = Some(principal.into());
    }

    /// C-7: "Fail over now" from the console, pressed by `principal` holding `role` (both from
    /// their card). Refused at once, and audited, unless `role` is the shift supervisor's
    /// ([`FAILBACK_APPROVER_ROLE`]), this core is active and no hand-over is already under way.
    /// Otherwise the loop decides on its next tick and audits it: it refuses `NO_OTHER_CORE`
    /// when the other core is not running and, on the secondary, `PRIMARY_NOT_RESYNCED` until
    /// the primary is failback ready (#449: failing over to the primary is a failback, CORE-5); this waits up to [`FAIL_OVER_DECIDE_MS`] for that
    /// decision. A request the loop has not taken by then is withdrawn and refused. `Err` gives
    /// the refusal reason.
    pub fn request_fail_over_now(&self, principal: &str, role: &str) -> Result<(), String> {
        let refuse = |g: &mut Shared, why: &str| -> Result<(), String> {
            let now = now_ms(g.origin);
            let core = g.core_id.clone();
            let response = format!("FAIL_OVER_REFUSED {why}");
            let deny = nexus_security::access::Decision::Deny;
            g.events
                .push(audit(now, &core, principal, role, deny, &[], &response));
            g.events
                .push(json!({"kind": "core_fail_over_refused", "t_ms": now,
                                 "core": core, "reason": why, "by": principal}));
            Err(why.into())
        };
        {
            let mut g = self.shared.lock().unwrap();
            let refused = if role != FAILBACK_APPROVER_ROLE {
                Some("NOT_SUPERVISOR")
            } else if g.role != Some(Role::Active) {
                Some("NOT_ACTIVE")
            } else if g.fail_over_now.is_some() || g.failback.is_some() {
                Some("HANDOVER_IN_PROGRESS")
            } else {
                None
            };
            if let Some(why) = refused {
                return refuse(&mut g, why);
            }
            g.fail_over_outcome = None;
            g.fail_over_now = Some(principal.into());
        }
        let start = std::time::Instant::now();
        loop {
            std::thread::sleep(Duration::from_millis(5));
            let mut g = self.shared.lock().unwrap();
            if let Some(r) = g.fail_over_outcome.take() {
                return r;
            }
            let waited = start.elapsed();
            if waited >= Duration::from_millis(FAIL_OVER_DECIDE_MS) && g.fail_over_now.is_some() {
                // Not taken: this core stopped being active. Withdrawn, so it never fires later.
                g.fail_over_now = None;
                return refuse(&mut g, "NOT_ACTIVE");
            }
            if waited >= Duration::from_millis(2 * FAIL_OVER_DECIDE_MS) {
                // Taken and decided (and audited by the loop), but the answer was not seen.
                return Err("NO_DECISION".into());
            }
        }
    }

    /// C-7: this core's id and whether it is the primary (for the console's failover panel).
    pub fn core_id(&self) -> String {
        self.shared.lock().unwrap().core_id.clone()
    }

    pub fn is_primary(&self) -> bool {
        self.shared.lock().unwrap().primary
    }

    /// C-7: true while a failback this core accepted is being carried out.
    pub fn failback_in_progress(&self) -> bool {
        self.shared.lock().unwrap().failback.is_some()
    }

    /// CORE-5: controlled failback (TC-4.3-08), asked of the active core by `principal`.
    /// Accepted only when this core is active, is not the primary, and the primary has said
    /// within [`RESYNC_FRESH_MS`] that its copy of the store is complete; then the loop hands
    /// over to it (no outage: this core serves until the primary does). Either way the
    /// decision is audited. `Err` gives the refusal reason.
    pub fn failback(&self, principal: &str, role: &str) -> Result<(), String> {
        let mut g = self.shared.lock().unwrap();
        let now = now_ms(g.origin);
        let refused = if role != FAILBACK_APPROVER_ROLE {
            Some("NOT_SUPERVISOR")
        } else if g.role != Some(Role::Active) {
            Some("NOT_ACTIVE")
        } else if g.primary {
            Some("ALREADY_ON_PRIMARY")
        } else if !g.peer_ready(now) {
            Some("PRIMARY_NOT_RESYNCED")
        } else if g.failback.is_some() {
            Some("FAILBACK_IN_PROGRESS")
        } else {
            None
        };
        let (decision, response) = match refused {
            Some(why) => (
                nexus_security::access::Decision::Deny,
                format!("FAILBACK_REFUSED {why}"),
            ),
            None => (
                nexus_security::access::Decision::Allow,
                "CONTROLLED_FAILBACK".to_string(),
            ),
        };
        let core = g.core_id.clone();
        g.events
            .push(audit(now, &core, principal, role, decision, &[], &response));
        match refused {
            Some(why) => {
                g.events
                    .push(json!({"kind": "core_failback_refused", "t_ms": now,
                                     "core": core, "reason": why, "by": principal}));
                Err(why.into())
            }
            None => {
                g.failback = Some(principal.into());
                Ok(())
            }
        }
    }

    /// CORE-5: true while this standing-by core's copy of the store is complete.
    pub fn resynced(&self) -> bool {
        self.shared.lock().unwrap().resynced
    }

    /// CORE-5: true if the other core's copy has reached what this core knows of the store
    /// (see [`RESYNC_FRESH_MS`]): what the operator's "ready for failback" indication shows.
    pub fn peer_resynced(&self) -> bool {
        let g = self.shared.lock().unwrap();
        g.peer_ready(now_ms(g.origin))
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
                let at = now_ms(origin);
                let mut g = sh.lock().unwrap();
                g.peer_beats.push((at, role));
                if v["resynced"] == true {
                    g.peer_resynced = Some((at, v["resynced_to"].as_u64().unwrap_or(0)));
                }
                if let Some(seq) = v["store_seq"].as_u64() {
                    g.peer_store_seq = g.peer_store_seq.max(seq);
                }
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
                let (role, resynced, to, seq) = {
                    let g = sh.lock().unwrap();
                    (g.role, g.resynced, g.resynced_to, g.store_seq)
                };
                if let Some(r) = role {
                    let body = json!({"core": me, "role": r.as_str(), "resynced": resynced,
                                      "resynced_to": to, "store_seq": seq})
                    .to_string();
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
    // CORE-4: the 4.3 gate on this core's own predicted failure score.
    let mut gate = nexus_model_governance::gate::FailoverGate::new(
        nexus_model_governance::gate::Rule::BLUEPRINT,
    );
    let mut last_prediction = 0u64;
    let mut caution_raised = false;
    // CORE-5: the standby's copy of the store, and when this standby period's resync began.
    let mut picture = crate::resync::Picture::default();
    let mut resync_since: Option<u64> = None;
    // CORE-5: since when the copy has been complete, and whether readiness was announced.
    let mut complete_since: Option<u64> = None;
    let mut announced_ready = false;
    let mut last_range_check = 0u64;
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
        let read_at = t();
        for (at_ms, role) in beats {
            // SP-7: a beat that waited in the queue past the silence limit is stale.
            let acts = fo.on_beat_seen_at(at_ms, role, read_at);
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
            let degraded = c
                .filter(|c| c.to == crate::degraded::Status::Degraded && fo.role() == Role::Active);
            if let Some(c) = degraded {
                let cause = format!("CORE_DEGRADED {}", c.cause.as_str());
                if let Some(reason) = automatic_handover_held(&fo, cfg.primary, t()) {
                    // Nobody to hand over to, or only the primary, which needs an approved
                    // failback (#415). Stay active; the DEGRADED alert stands.
                    emit(
                        json!({"kind": "core_handover_held", "t_ms": t(), "core": cfg.core_id,
                                "cause": cause, "reason": reason}),
                    );
                } else {
                    emit(
                        json!({"kind": "core_failover_started", "t_ms": t(), "core": cfg.core_id,
                                "cause": cause}),
                    );
                    let acts = fo.on(Event::SelfDegraded { at_ms: t() });
                    apply(&acts, &cfg, &emit, &t, &mut claiming, &mut releasing);
                }
            }
        }

        // CORE-4: predictive failover and "Fail over now", while this core is active.
        if fo.role() == Role::Active {
            let (score, metrics, operator) = {
                let mut g = sh.lock().unwrap();
                (g.predicted_score, g.metrics.clone(), g.fail_over_now.take())
            };
            // #449: on the secondary, the only core to fail over to is the primary: that is a
            // failback, so it needs the primary failback ready (CORE-5), as "Approve failback".
            let refused = operator.as_ref().and_then(|_| {
                fail_over_now_refused(&fo, cfg.primary, sh.lock().unwrap().peer_ready(t()), t())
            });
            if let (Some(principal), Some(why)) = (operator.as_ref(), refused) {
                emit(audit(
                    t(),
                    &cfg.core_id,
                    principal,
                    "ATC_SHIFT_SUPERVISOR",
                    nexus_security::access::Decision::Deny,
                    &[],
                    &format!("FAIL_OVER_REFUSED {why}"),
                ));
                emit(json!({"kind": "core_fail_over_refused", "t_ms": t(),
                            "core": cfg.core_id, "reason": why, "by": principal}));
                sh.lock().unwrap().fail_over_outcome = Some(Err(why.into()));
            } else if let Some(principal) = operator {
                sh.lock().unwrap().fail_over_outcome = Some(Ok(()));
                emit(audit(
                    t(),
                    &cfg.core_id,
                    &principal,
                    "ATC_SHIFT_SUPERVISOR",
                    nexus_security::access::Decision::Allow,
                    &[],
                    "OPERATOR_FAIL_OVER_NOW",
                ));
                emit(
                    json!({"kind": "core_failover_started", "t_ms": t(), "core": cfg.core_id,
                            "cause": "OPERATOR_FAIL_OVER_NOW", "by": principal}),
                );
                let acts = if cfg.primary {
                    fo.on(Event::SelfDegraded { at_ms: t() })
                } else {
                    // A failback: carried out as one (it aborts and stays active if the
                    // primary does not take over, instead of releasing the lease to nobody).
                    emit(
                        json!({"kind": "core_failback_started", "t_ms": t(), "core": cfg.core_id,
                                "to": cfg.peer_id, "by": principal}),
                    );
                    fo.on(Event::FailbackApproved { at_ms: t() })
                };
                apply(&acts, &cfg, &emit, &t, &mut claiming, &mut releasing);
            } else if let Some(score) = score {
                if now.saturating_sub(last_prediction) >= PREDICTOR_EVAL_MS {
                    last_prediction = now;
                    let alarms: Vec<String> = metrics
                        .iter()
                        .filter(|(m, v)| METRIC_ALARMS.iter().any(|(a, lvl)| a == m && **v >= *lvl))
                        .map(|(m, _)| m.clone())
                        .collect();
                    let corroborated_by = if store.status() == crate::degraded::Status::Degraded {
                        Some("DEGRADED".to_string())
                    } else if !alarms.is_empty() {
                        Some(format!("METRIC_ALARM:{}", alarms.join(",")))
                    } else {
                        None
                    };
                    let eval = nexus_model_governance::gate::Evaluation {
                        at_ms: now,
                        subject: cfg.core_id.clone(),
                        model: "core-health-forecast".into(),
                        version: "1.0.0".into(),
                        inputs: metrics.clone(),
                        contributions: Default::default(),
                        score,
                        corroborated_by: corroborated_by.clone(),
                    };
                    let (decision, record) = gate.evaluate(&eval);
                    use nexus_model_governance::gate::GateDecision as G;
                    if score > nexus_model_governance::gate::Rule::BLUEPRINT.threshold {
                        let run = record["above_threshold_in_a_row"].clone();
                        emit(
                            json!({"kind": "predictor_eval", "t_ms": now, "core": cfg.core_id,
                                    "score": score, "consecutive": run,
                                    "corroborated": corroborated_by, "decision": decision.as_str(),
                                    "explanation": record["explanation"]}),
                        );
                        let (d, response, mut indicators) = match decision {
                            G::RecommendFailover => (
                                nexus_security::access::Decision::Allow,
                                format!(
                                    "CORE_FAILOVER score={score} corroborated_by={}",
                                    corroborated_by.clone().unwrap_or_default()
                                ),
                                vec!["PREDICTED_FAILURE"],
                            ),
                            G::Caution => (
                                nexus_security::access::Decision::Deny,
                                "HELD_FOR_OPERATOR".to_string(),
                                vec!["PREDICTED_FAILURE"],
                            ),
                            G::NoAction => (
                                nexus_security::access::Decision::Deny,
                                "AWAITING_SUSTAINED_SCORE".to_string(),
                                vec!["PREDICTED_FAILURE"],
                            ),
                        };
                        if corroborated_by.is_none() {
                            indicators.push("UNCORROBORATED");
                        }
                        emit(audit(
                            t(),
                            &cfg.core_id,
                            "svc:predictor",
                            "SYSTEM",
                            d,
                            &indicators,
                            &response,
                        ));
                        let held = automatic_handover_held(&fo, cfg.primary, t());
                        match decision {
                            G::RecommendFailover if held.is_some() => {
                                emit(json!({"kind": "core_handover_held", "t_ms": t(),
                                            "core": cfg.core_id, "cause": "PREDICTED_FAILURE",
                                            "reason": held}));
                            }
                            G::RecommendFailover => {
                                emit(json!({"kind": "core_failover_started", "t_ms": t(),
                                            "core": cfg.core_id,
                                            "cause": format!("PREDICTED_FAILURE score={score} corroborated_by={}",
                                                             corroborated_by.unwrap_or_default())}));
                                let acts = fo.on(Event::SelfDegraded { at_ms: t() });
                                apply(&acts, &cfg, &emit, &t, &mut claiming, &mut releasing);
                            }
                            G::Caution if !caution_raised => {
                                caution_raised = true;
                                emit(json!({"kind": "alert", "t_ms": t(), "level": "CAUTION",
                                            "priority": "CAUTION", "code": "CORE_PREDICTED_FAILURE",
                                            "origin": cfg.core_id, "action": "FAIL_OVER_NOW",
                                            "message": record["explanation"]}));
                            }
                            _ => {}
                        }
                    } else {
                        caution_raised = false;
                    }
                }
            }
        }

        // CORE-5: an accepted failback (checked when it was asked): hand over to the primary,
        // the same orderly handover as "Fail over now", serving until the primary serves.
        if fo.role() == Role::Active {
            let by = sh.lock().unwrap().failback.take();
            if let Some(principal) = by {
                emit(
                    json!({"kind": "core_failover_started", "t_ms": t(), "core": cfg.core_id,
                            "cause": "CONTROLLED_FAILBACK", "to": cfg.peer_id, "by": principal}),
                );
                emit(
                    json!({"kind": "core_failback_started", "t_ms": t(), "core": cfg.core_id,
                            "to": cfg.peer_id, "by": principal}),
                );
                let acts = fo.on(Event::FailbackApproved { at_ms: t() });
                apply(&acts, &cfg, &emit, &t, &mut claiming, &mut releasing);
            }
        } else {
            sh.lock().unwrap().failback = None;
        }

        // CORE-5: the active core keeps announcing the highest store sequence it knows.
        if fo.role() == Role::Active {
            if now.saturating_sub(last_range_check) >= STORE_SEQ_EVERY_MS {
                last_range_check = now;
                if let Ok((_, last)) = store.range(Duration::from_millis(100)).await {
                    sh.lock().unwrap().note_store_seq(now, last);
                }
            } else {
                // Keeps the history moving even without writes.
                let mut g = sh.lock().unwrap();
                let seq = g.store_seq;
                g.note_store_seq(now, seq);
            }
        }

        // CORE-5: standing by (and, after a failback, serving until it has caught up), this
        // core keeps its own copy of the store. It is resynced when the copy has no gap up to
        // the highest sequence it can see: the store's range, and what the active core
        // announced. The range alone is not trusted: a store server that has just come back
        // can answer from its own stale copy.
        let copying = match fo.role() {
            Role::Standby => true,
            Role::Serving | Role::Active => resync_since.is_some() && !picture.reported(),
            Role::HandingOver => false,
        };
        if copying {
            let since = *resync_since.get_or_insert_with(|| {
                picture.start_resync();
                t()
            });
            let catching_up = !picture.reported();
            if catching_up || now.saturating_sub(last_range_check) >= RESYNC_CHECK_MS {
                last_range_check = now;
                if let Ok((first, last)) = store.range(Duration::from_millis(100)).await {
                    let target = last.max(sh.lock().unwrap().peer_store_seq);
                    let from = picture.next_seq(first);
                    if from <= target {
                        store
                            .copy_into(
                                &mut picture,
                                from,
                                target,
                                crate::resync::COPY_PER_TICK,
                                COPY_BUDGET,
                            )
                            .await;
                    }
                    let missing = picture.missing(first, target);
                    // One time for this check: the stable period and both log records use it.
                    let checked_at = t();
                    let complete = missing == 0 && fo.role() == Role::Standby;
                    let stable = complete && {
                        let since = *complete_since.get_or_insert(checked_at);
                        checked_at.saturating_sub(since) >= cfg.failback_stable_ms
                    };
                    if !complete {
                        complete_since = None;
                    }
                    if stable && !announced_ready {
                        announced_ready = true;
                        emit(json!({"kind": "core_failback_ready", "t_ms": checked_at,
                                    "core": cfg.core_id, "resynced_to": target,
                                    "stable_ms": cfg.failback_stable_ms}));
                    } else if !stable && announced_ready {
                        announced_ready = false;
                        emit(
                            json!({"kind": "core_failback_not_ready", "t_ms": checked_at,
                                    "core": cfg.core_id, "missing": missing}),
                        );
                    }
                    {
                        let mut g = sh.lock().unwrap();
                        for token in picture.take_sessions() {
                            g.sessions.insert(token);
                        }
                        // Reported in the heartbeat only once the copy has held complete for
                        // the stable period: what the active core checks before a failback.
                        g.resynced = stable;
                        if missing == 0 {
                            g.resynced_to = target;
                            g.note_store_seq(now, target);
                        }
                    }
                    if picture.resynced_now(first, target) {
                        emit(
                            json!({"kind": "core_resynced", "t_ms": checked_at, "core": cfg.core_id,
                                    "copied_writes": picture.copied(), "missing_after": missing,
                                    "records": picture.len(), "last_seq": target,
                                    "took_ms": t().saturating_sub(since)}),
                        );
                    }
                }
            }
        }
        if fo.role() != Role::Standby {
            sh.lock().unwrap().resynced = false;
            complete_since = None;
            announced_ready = false;
            if fo.role() == Role::Active && (picture.reported() || resync_since.is_none()) {
                resync_since = None;
            }
        }

        // Writes: only the lease holder, in order, each until confirmed.
        while fo.role().writes() {
            let next = sh.lock().unwrap().queue.front().cloned();
            let Some(p) = next else { break };
            match store.write(&p.kind, &p.key, &p.id, p.payload.clone()).await {
                Ok(w) => {
                    let mut s = sh.lock().unwrap();
                    s.queue.pop_front();
                    s.acked.push(p.id);
                    let at = now_ms(origin);
                    s.note_store_seq(at, w.seq);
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
            Action::FailbackAborted => {
                emit(
                    json!({"kind": "core_failback_aborted", "t_ms": t(), "core": cfg.core_id,
                            "reason": "PRIMARY_DID_NOT_TAKE_OVER", "role": "ACTIVE"}),
                );
                emit(
                    json!({"kind": "alert", "t_ms": t(), "level": "WARNING", "priority": "P2",
                            "code": "CORE_FAILBACK_ABORTED", "origin": cfg.core_id,
                            "message": format!("Failback aborted: {} did not take over; {} remains active", cfg.peer_id, cfg.core_id)}),
                );
            }
            Action::FailbackComplete => {
                emit(
                    json!({"kind": "core_failback_complete", "t_ms": t(), "core": cfg.core_id,
                            "to": cfg.peer_id}),
                );
            }
        }
    }
}

/// A security.audit.v1 record for a core failover decision (CORE-4), as an event.
fn audit(
    t_ms: u64,
    core_id: &str,
    principal: &str,
    role: &str,
    decision: nexus_security::access::Decision,
    indicators: &[&str],
    response: &str,
) -> Value {
    let req = nexus_security::access::LoginRequest {
        principal: principal.into(),
        role: role.into(),
        local: true,
        device_fingerprint: core_id.into(),
        source_ip: "core".into(),
    };
    let payload = nexus_security::access::audit_event(
        &req,
        "CORE_FAILOVER_DECISION",
        &format!("core/{core_id}"),
        decision,
        indicators,
        response,
        SystemTime::now(),
    );
    json!({"kind": "audit", "t_ms": t_ms, "payload": payload})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn active_with_history(points: &[(u64, u64)]) -> Shared {
        let mut g = Shared::default();
        for (t, seq) in points {
            g.note_store_seq(*t, *seq);
        }
        g
    }

    #[test]
    fn ready_needs_a_fresh_word_from_the_primary() {
        let mut g = active_with_history(&[(0, 10), (1_000, 10)]);
        assert!(!g.peer_ready(1_000), "never heard");
        g.peer_resynced = Some((500, 10));
        assert!(g.peer_ready(1_000), "said 500 ms ago");
        assert!(!g.peer_ready(1_001), "501 ms ago is stale");
    }

    #[test]
    fn ready_needs_the_copy_to_reach_what_this_core_knew_500_ms_ago() {
        // Writes flowing: 10 at t=0, 20 at t=600, 30 at t=1000.
        let mut g = active_with_history(&[(0, 10), (600, 20), (1_000, 30)]);
        g.peer_resynced = Some((1_000, 19));
        assert!(!g.peer_ready(1_100), "at 600 this core knew 20");
        g.peer_resynced = Some((1_000, 20));
        assert!(g.peer_ready(1_100), "a copy one heartbeat behind is fine");
        // At 1000 the value from 0 ms (10) is the newest one at least 500 ms old.
        g.peer_resynced = Some((1_000, 10));
        assert!(g.peer_ready(1_000));
    }

    #[test]
    fn only_the_primary_is_handed_over_to_automatically_never_failed_back_to() {
        // #415: the other core heard 100 ms ago in both cases.
        let mut fo = Failover::new(true, 0);
        fo.on(Event::Heartbeat {
            at_ms: 900,
            role: Role::Standby,
        });
        assert_eq!(automatic_handover_held(&fo, true, 1_000), None);
        assert_eq!(
            automatic_handover_held(&fo, false, 1_000),
            Some("FAILBACK_NEEDS_APPROVAL"),
            "the secondary would be failing back to the primary"
        );
        // Silent 501 ms: nobody to hand over to, primary or not.
        for primary in [true, false] {
            assert_eq!(
                automatic_handover_held(&fo, primary, 1_401),
                Some("NO_OTHER_CORE")
            );
        }
    }

    #[test]
    fn fail_over_now_on_the_secondary_needs_the_primary_failback_ready() {
        // #449: the other core heard 100 ms ago.
        let mut fo = Failover::new(true, 0);
        fo.on(Event::Heartbeat {
            at_ms: 900,
            role: Role::Standby,
        });
        assert_eq!(
            fail_over_now_refused(&fo, true, false, 1_000),
            None,
            "primary: unchanged"
        );
        assert_eq!(
            fail_over_now_refused(&fo, false, false, 1_000),
            Some("PRIMARY_NOT_RESYNCED")
        );
        assert_eq!(
            fail_over_now_refused(&fo, false, true, 1_000),
            None,
            "failback ready"
        );
        for (primary, ready) in [(true, true), (false, true), (false, false)] {
            assert_eq!(
                fail_over_now_refused(&fo, primary, ready, 1_401),
                Some("NO_OTHER_CORE")
            );
        }
    }

    /// C-7: a node with no loop: its shared state is set by the test.
    fn bare(role: Option<Role>) -> Node {
        let shared = Arc::new(Mutex::new(Shared {
            core_id: "CORE-B".into(),
            role,
            ..Shared::default()
        }));
        Node {
            shared,
            thread: None,
            origin: 0.0,
        }
    }

    fn refusals(n: &Node) -> Vec<(String, String, String)> {
        n.drain_events()
            .into_iter()
            .filter(|e| e["kind"] == "audit")
            .map(|e| {
                let p = &e["payload"];
                (
                    p["actor"]["principal_id"].as_str().unwrap().to_string(),
                    p["decision"].as_str().unwrap().to_string(),
                    p["automated_response_taken"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    }

    #[test]
    fn fail_over_now_from_the_console_needs_a_shift_supervisor_and_is_audited_by_name() {
        let n = bare(Some(Role::Active));
        for role in ["ATC_OPERATOR", "", "supervisor", "atc_shift_supervisor"] {
            assert_eq!(
                n.request_fail_over_now("Test Operator 01", role),
                Err("NOT_SUPERVISOR".into()),
                "{role:?}"
            );
        }
        assert!(
            n.shared.lock().unwrap().fail_over_now.is_none(),
            "nothing queued"
        );
        let audits = refusals(&n);
        assert_eq!(audits.len(), 4);
        for (who, decision, response) in audits {
            assert_eq!(who, "Test Operator 01");
            assert_eq!(decision, "DENY");
            assert_eq!(response, "FAIL_OVER_REFUSED NOT_SUPERVISOR");
        }
    }

    #[test]
    fn fail_over_now_is_refused_on_a_core_that_is_not_active_or_already_handing_over() {
        for role in [None, Some(Role::Standby), Some(Role::Serving)] {
            let n = bare(role);
            assert_eq!(
                n.request_fail_over_now("Test Supervisor 01", FAILBACK_APPROVER_ROLE),
                Err("NOT_ACTIVE".into())
            );
            assert_eq!(refusals(&n)[0].2, "FAIL_OVER_REFUSED NOT_ACTIVE");
        }
        let n = bare(Some(Role::Active));
        n.shared.lock().unwrap().failback = Some("someone".into());
        assert_eq!(
            n.request_fail_over_now("Test Supervisor 01", FAILBACK_APPROVER_ROLE),
            Err("HANDOVER_IN_PROGRESS".into())
        );
        assert_eq!(refusals(&n)[0].2, "FAIL_OVER_REFUSED HANDOVER_IN_PROGRESS");
    }

    #[test]
    fn a_supervisors_fail_over_now_waits_for_the_loops_decision() {
        for outcome in [Ok(()), Err("NO_OTHER_CORE".to_string())] {
            let n = bare(Some(Role::Active));
            let sh = n.shared.clone();
            let expected = outcome.clone();
            // Stands in for the loop: takes the request, then decides.
            let lp = std::thread::spawn(move || loop {
                let mut g = sh.lock().unwrap();
                if let Some(who) = g.fail_over_now.take() {
                    assert_eq!(who, "Test Supervisor 01");
                    g.fail_over_outcome = Some(outcome);
                    return;
                }
                drop(g);
                std::thread::sleep(Duration::from_millis(50));
            });
            assert_eq!(
                n.request_fail_over_now("Test Supervisor 01", FAILBACK_APPROVER_ROLE),
                expected
            );
            lp.join().unwrap();
        }
    }

    #[test]
    fn a_fail_over_now_the_loop_never_takes_is_withdrawn_and_refused() {
        let n = bare(Some(Role::Active));
        let t0 = std::time::Instant::now();
        assert_eq!(
            n.request_fail_over_now("Test Supervisor 01", FAILBACK_APPROVER_ROLE),
            Err("NOT_ACTIVE".into())
        );
        assert!(t0.elapsed() >= Duration::from_millis(FAIL_OVER_DECIDE_MS));
        assert!(
            n.shared.lock().unwrap().fail_over_now.is_none(),
            "withdrawn"
        );
        assert_eq!(
            refusals(&n),
            vec![(
                "Test Supervisor 01".to_string(),
                "DENY".to_string(),
                "FAIL_OVER_REFUSED NOT_ACTIVE".to_string()
            )]
        );
    }

    #[test]
    fn without_history_old_enough_the_current_sequence_is_needed() {
        let mut g = active_with_history(&[(1_000, 30)]);
        g.peer_resynced = Some((1_000, 29));
        assert!(!g.peer_ready(1_200));
        g.peer_resynced = Some((1_000, 30));
        assert!(g.peer_ready(1_200));
    }
}
