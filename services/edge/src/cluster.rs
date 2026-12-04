//! N-7 (#209): this host's part in the site's N+1 pair (blueprint 4.2, ADR-010).
//!
//! ```text
//!  primary: heartbeat thread ── every 50 ms, signed ──────────────► standby: receive thread
//!           ingest + tick ──► replication queue ── TCP, signed ───►          replication thread
//!                                                                             │ applies to its tracker
//!  standby: 3rd missed heartbeat / attestation FAIL ─► catch up ─► claim VIP ─► primary
//! ```
//!
//! The pair, the virtual IP and the faults are simulated in the harness (Sprint 6 DoR); the
//! decision logic is `nexus-standby`, and the tracker the standby keeps warm is the edge's own.
//!
//! N-8 (#210): fencing and controlled return.
//!
//! ```text
//!  standby decides the primary failed ─► BMC: power off the primary ─► "off" ─► claim VIP
//!                                         no answer in 60 ms ─► no takeover, P1 (split brain risk)
//!  fenced host started again ─► sees itself fenced ─► vip_claim_rejected; does nothing
//!  re-admission (a person): host boots as a candidate ─► attestation ok? ─► person unfences
//!      ─► primary accepts it ─► snapshot + live inputs ─► standby (never primary)
//!  standby unhealthy when the primary fails ─► takeover_refused + P1 + health report to the core
//! ```
//!
//! The BMC is simulated by the harness (power off kills the host's process). The fence list it
//! keeps is the only way a host is fenced or unfenced; no host can unfence itself.
//!
//! HZ-5 (#384): a key store that fails (removed, locked, missing at start) makes the host
//! untrusted (`crate::trust`). Every heartbeat and frame tag goes through the key store, so a
//! primary finds out within one heartbeat and stands down; with no signed heartbeat the standby
//! sees 3 misses, fences it and takes over. A standby whose key store fails stands down and never
//! takes over: it checks its own key store before it fences anyone.

use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use nexus_keystore::{KeyStore, KeyStoreError, SecretKey, SecretKind};
use nexus_security::access::{audit_event, Decision, LoginRequest};
use nexus_standby::{
    frame, Cause, Detector, DetectorConfig, FrameReader, Heartbeat, Mac, Op, Verdict, Vip,
};
use serde_json::{json, Value};

use crate::{hb_rx, link, trust};

/// Replication frames the primary may queue for a standby that is slow or not yet connected.
/// Past this the standby is out of step: the primary says so and stops replicating.
pub const QUEUE: usize = 1 << 16;
/// How long a standby taking over waits to apply frames its primary had already sent.
pub const CATCH_UP_MS: u64 = 20;
/// A refused heartbeat raises at most one Warning a minute (every one is still logged).
pub const REFUSED_ALERT_EVERY_MS: u64 = 60_000;

/// #457: the most queued heartbeats read in one pass before the detector decides (far more
/// than can queue at 20 a second; a flood of junk cannot hold the loop).
const DRAIN_MAX: usize = 64;
/// N-8: how long a standby waits for the BMC to confirm the failed primary is off.
pub const FENCE_WAIT_MS: u64 = 60;
/// N-8: who P1 alerts about the site go to.
pub const P1_AUDIENCE: [&str; 2] = ["ATC Shift Supervisors", "Site Engineering"];

/// The heartbeat key's label in the key store (third key of the ADR-008 ceremony).
pub fn key_label() -> String {
    format!("nad-site-{}-hb-hmac", link::EDGE_NODE_ID)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Primary,
    Standby,
    /// This host's own attestation failed: it stood down and takes no sensor input.
    Failed,
    /// Another host claimed the virtual IP: this one stood down.
    Deposed,
    /// N-8: the BMC fenced this host. It does nothing until a person re-admits it.
    Fenced,
    /// N-8: booted for re-admission; still fenced, waiting for a person's step.
    Candidate,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Primary => "primary",
            Role::Standby => "standby",
            Role::Failed => "failed",
            Role::Deposed => "deposed",
            Role::Fenced => "fenced",
            Role::Candidate => "candidate",
        }
    }
}

/// Heartbeat and replication tags, computed inside the key store.
/// RH-1: the beacon to the neighbours uses this same open key store (a second one in the
/// process would log the token out and in again, invalidating this one's key handles).
pub(crate) struct StoreMac {
    pub(crate) store: TrustedStore,
    key: SecretKey,
}

/// HZ-5: the open key store, handed out only while this host is trusted. Once any key store
/// call has failed, nothing more is signed or checked with it, even if the store comes back.
pub(crate) struct TrustedStore(Mutex<KeyStore>);

impl TrustedStore {
    pub(crate) fn lock(&self) -> Result<MutexGuard<'_, KeyStore>, String> {
        trust::node().check()?;
        self.0
            .lock()
            .map_err(|_| "key store lock poisoned".to_string())
    }
}

/// What a probe tags: nothing secret, only proof that the key store still answers.
const PROBE: &[u8] = b"nad-hz5-key-store-probe";

impl StoreMac {
    /// HZ-5: the key store still works (one tag). A failure makes this host untrusted.
    fn probe(&self) -> Result<(), String> {
        self.tag(PROBE).map(|_| ())
    }
}

fn failed(during: &'static str, e: &KeyStoreError) -> String {
    trust::node().failed(during, e)
}

impl Mac for StoreMac {
    fn tag(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let s = self.store.lock()?;
        s.hmac_sha384(&self.key, m)
            .map_err(|e| failed("heartbeat or replication tag", &e))
    }
    fn check(&self, m: &[u8], t: &[u8]) -> Result<bool, String> {
        let s = self.store.lock()?;
        s.hmac_sha384_verify(&self.key, m, t)
            .map_err(|e| failed("heartbeat or replication check", &e))
    }
}

pub struct State {
    pub node: String,
    pub peer: String,
    pub role: Role,
    /// Harness faults on the primary's heartbeat path.
    pub suppressed: bool,
    pub drop_next: u32,
    /// Harness fault: the next heartbeat goes this late (network or scheduling jitter).
    pub delay_next_ms: u64,
    /// This host's hardware attestation (harness fault switch; real check on staging).
    pub attestation_ok: bool,
    hb_seq: u64,
    pub heartbeats_sent: u64,
    last_wire: Vec<u8>,
    detector: Detector,
    pub refused: u64,
    refused_alert_ms: Option<u64>,
    pub vip: Vip,
    pub detected: bool,
    /// N-8: this host has marked itself DEGRADED (harness fault): it will not take the site.
    pub degraded: bool,
    /// HZ-5: this host's key store failed and it has stood down (it stays down).
    pub untrusted: bool,
    /// #457: how heartbeat arrival is timed here ("kernel", or "receive_time" as a fallback).
    pub rx_stamp: &'static str,
    /// N-8: where the heartbeats go (the other host).
    peer_hb: SocketAddr,
    /// N-8: the site's BMC (simulated by the harness).
    bmc: SocketAddr,
    cfg: DetectorConfig,
}

impl State {
    /// Only the primary holding the virtual IP takes sensor input.
    pub fn may_ingest(&self) -> bool {
        self.role == Role::Primary
            && self.vip.owner().ok().flatten().as_deref() == Some(self.node.as_str())
    }
}

/// One host of the pair, once `cluster_start` has run.
#[derive(Clone)]
pub struct Cluster {
    pub state: Arc<Mutex<State>>,
    pub(crate) mac: Arc<StoreMac>,
    started: Instant,
    pub rep_written: Arc<AtomicU64>,
    pub rep_applied: Arc<AtomicU64>,
    pub rep_connected: Arc<AtomicBool>,
    wake: SyncSender<()>,
    stop: Arc<AtomicBool>,
    shared: Arc<Mutex<link::Shared>>,
    hb_sock: Arc<Mutex<Option<Arc<UdpSocket>>>>,
}

fn s_of(req: &Value, k: &str) -> Result<String, String> {
    req.get(k)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("{k} is required"))
}

fn port_of(req: &Value, k: &str) -> Result<u16, String> {
    req.get(k)
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p != 0)
        .ok_or_else(|| format!("{k} must be a port number"))
}

fn ms(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}

fn push(shared: &Arc<Mutex<link::Shared>>, events: Vec<Value>) {
    if !events.is_empty() {
        shared.lock().unwrap().events.extend(events);
    }
}

fn ha_audit(
    s: &mut link::Shared,
    t: u64,
    node: &str,
    action: &str,
    decision: Decision,
    indicators: &[&str],
    response: &str,
) {
    let actor = LoginRequest {
        principal: "svc:edge-ha".into(),
        role: "SERVICE".into(),
        local: true,
        device_fingerprint: node.into(),
        source_ip: "site-local".into(),
    };
    let ev = audit_event(
        &actor,
        action,
        &format!("vip/{}", link::EDGE_NODE_ID),
        decision,
        indicators,
        response,
        SystemTime::now(),
    );
    link::audit(s, t, ev);
}

/// Starts this host's part. Settings come from the request (harness) and the key store
/// settings and PIN from the environment, never the channel.
pub fn start(
    shared: Arc<Mutex<link::Shared>>,
    started: Instant,
    req: &Value,
) -> Result<Cluster, String> {
    use nexus_keystore::{pin_from_env, KeyStoreConfig};
    let node = s_of(req, "node")?;
    let peer = s_of(req, "peer")?;
    let role = match s_of(req, "role")?.as_str() {
        "primary" => Role::Primary,
        "standby" => Role::Standby,
        "candidate" => Role::Candidate,
        r => {
            return Err(format!(
                "role must be primary, standby or candidate, not {r}"
            ))
        }
    };
    let hb_port = port_of(req, "hb_port")?;
    let peer_hb: SocketAddr = ([127, 0, 0, 1], port_of(req, "peer_hb_port")?).into();
    let rep_port = port_of(req, "rep_port")?;
    let vip = Vip::new(s_of(req, "vip_file")?);
    let bmc: SocketAddr = ([127, 0, 0, 1], port_of(req, "bmc_port")?).into();
    let requested = s_of(req, "role")?;
    // N-8: a fenced host never acts on its own; only a re-admission candidate may boot.
    let role = if vip.fenced(&node) && requested != "candidate" {
        Role::Fenced
    } else {
        role
    };
    let generate = req.get("generate").and_then(Value::as_bool) == Some(true);
    let num = |k: &str, d: u64| req.get(k).and_then(Value::as_u64).unwrap_or(d);
    let b = DetectorConfig::BLUEPRINT;
    let cfg = DetectorConfig {
        interval_ms: num("interval_ms", b.interval_ms).max(1),
        misses: num("misses", u64::from(b.misses)).max(1) as u32,
        grace_ms: num("grace_ms", b.grace_ms),
    };

    let kcfg = KeyStoreConfig::from_env().map_err(|e| e.to_string())?;
    let pin = pin_from_env("SOFTHSM_USER_PIN").map_err(|e| e.to_string())?;
    let sh = shared.clone();
    // HZ-5: a host that starts without a working key store (removed, missing, locked) is
    // untrusted: it takes no part in the pair, and says so.
    let untrusted = |e: KeyStoreError| {
        trust::node().record("start", &e);
        trust::node().announce(&shared, &node, "this host takes no part in the site's pair");
        format!("NODE_UNTRUSTED: {e}")
    };
    let store = KeyStore::open(&kcfg, &pin, link::NODE_ID, &mut |event| {
        let mut s = sh.lock().unwrap();
        let t = link::now_ms(&s);
        link::audit(&mut s, t, event);
    })
    .map_err(untrusted)?;
    let label = key_label();
    // `generate` (CI) makes the key only if it is missing: a second key with the same label
    // would make it unusable (AmbiguousKey). In the field it comes from the key ceremony.
    let key = match store.secret_key(&label, SecretKind::Hmac) {
        Err(nexus_keystore::KeyStoreError::KeyNotFound(_)) if generate => {
            store.generate_secret_key(&label, SecretKind::Hmac)
        }
        other => other,
    }
    .map_err(untrusted)?;
    let mac = Arc::new(StoreMac {
        store: TrustedStore(Mutex::new(store)),
        key,
    });
    trust::node().check()?;

    let sock = UdpSocket::bind(("127.0.0.1", hb_port))
        .map_err(|e| format!("heartbeat port {hb_port}: {e}"))?;
    if role == Role::Primary {
        vip.claim(&node).map_err(|e| format!("virtual IP: {e}"))?;
    }
    let attestation_ok = req.get("attestation_fault").and_then(Value::as_bool) != Some(true);
    let (wake, woken) = std::sync::mpsc::sync_channel(4);
    let c = Cluster {
        state: Arc::new(Mutex::new(State {
            node: node.clone(),
            peer: peer.clone(),
            role,
            suppressed: false,
            drop_next: 0,
            delay_next_ms: 0,
            attestation_ok,
            hb_seq: 0,
            heartbeats_sent: 0,
            last_wire: vec![],
            detector: Detector::new(cfg, &peer),
            refused: 0,
            refused_alert_ms: None,
            vip,
            detected: false,
            degraded: false,
            untrusted: false,
            rx_stamp: "none",
            peer_hb,
            bmc,
            cfg,
        })),
        mac,
        started,
        rep_written: Arc::new(AtomicU64::new(0)),
        rep_applied: Arc::new(AtomicU64::new(0)),
        rep_connected: Arc::new(AtomicBool::new(false)),
        wake,
        stop: Arc::new(AtomicBool::new(false)),
        shared: shared.clone(),
        hb_sock: Arc::new(Mutex::new(None)),
    };
    let sock = Arc::new(sock);
    let t = ms(started);
    push(
        &shared,
        vec![
            json!({"kind": "cluster_started", "t_ms": t, "node": node, "peer": peer,
                    "role": role.as_str()}),
        ],
    );
    match role {
        Role::Primary => c.serve_standby(rep_port)?,
        Role::Standby => c.follow(sock.clone(), rep_port),
        Role::Fenced => {
            // Its services came back on their own: it must not take the address back.
            let mut s = shared.lock().unwrap();
            let t = link::now_ms(&s);
            s.events.push(
                json!({"kind": "vip_claim_rejected", "t_ms": t, "node": node,
                                  "reason": "FENCED"}),
            );
            ha_audit(
                &mut s,
                t,
                &node,
                "EDGE_VIP_CLAIM",
                Decision::Deny,
                &["HOST_FENCED"],
                "fenced host started again; it stays fenced until a person re-admits it",
            );
        }
        Role::Candidate => {
            // Waits, fenced, for a person's re-admission step (readmit_check, then join).
            shared.lock().unwrap().replica = true;
        }
        Role::Failed | Role::Deposed => {}
    }
    *c.hb_sock.lock().unwrap() = Some(sock.clone());
    let cc = c.clone();
    std::thread::spawn(move || cc.send_heartbeats(sock, cfg.interval_ms, woken));
    Ok(c)
}

impl Cluster {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.wake.try_send(());
    }

    pub fn status(&self) -> Value {
        let c = self.state.lock().unwrap();
        json!({
            "node": c.node, "peer": c.peer, "role": c.role.as_str(),
            "vip_owner": c.vip.owner().ok().flatten(),
            "last_heartbeat_ms": c.detector.last_heartbeat_ms(),
            "heartbeats_sent": c.heartbeats_sent,
            "refused": c.refused,
            "heartbeat_rx_stamp": c.rx_stamp,
            "attestation_ok": c.attestation_ok,
            "degraded": c.degraded,
            "trusted": !c.untrusted && trust::node().failure().is_none(),
            "fenced": c.vip.fenced(&c.node),
            "rep_written": self.rep_written.load(Ordering::SeqCst),
            "rep_applied": self.rep_applied.load(Ordering::SeqCst),
            "rep_connected": self.rep_connected.load(Ordering::SeqCst),
        })
    }

    /// Harness faults. Each takes the state lock, which the heartbeat thread holds while it
    /// decides and sends, so after the reply no heartbeat from before the fault is in flight.
    pub fn fault(&self, op: &str, req: &Value) -> Result<Value, String> {
        let mut c = self.state.lock().unwrap();
        match op {
            "suppress_heartbeats" => {
                c.suppressed = req.get("on").and_then(Value::as_bool).unwrap_or(true);
            }
            "drop_heartbeats" => {
                c.drop_next = req.get("n").and_then(Value::as_u64).unwrap_or(0) as u32;
            }
            "delay_heartbeat" => {
                c.delay_next_ms = req.get("ms").and_then(Value::as_u64).unwrap_or(0).min(1000);
            }
            "last_heartbeat_wire" => {
                return Ok(json!({"hex": nexus_edge_access::hex(&c.last_wire)}));
            }
            "restore_attestation" => {
                // The fault is cleared; the role does not change (re-admission is a person's step).
                // HZ-5: an untrusted host stays untrusted.
                c.attestation_ok = !c.untrusted;
            }
            "degrade" => {
                c.degraded = true;
                let node = c.node.clone();
                drop(c);
                let mut s = self.shared.lock().unwrap();
                let t = link::now_ms(&s);
                s.events
                    .push(json!({"kind": "degraded", "t_ms": t, "node": node}));
                return Ok(json!({}));
            }
            "fail_attestation" => {
                c.attestation_ok = false;
                let was = c.role;
                if was == Role::Primary {
                    c.role = Role::Failed;
                }
                let node = c.node.clone();
                drop(c);
                let mut s = self.shared.lock().unwrap();
                let t = link::now_ms(&s);
                if was == Role::Primary {
                    // Stand down at once: no more sensor input, nothing more replicated.
                    s.replicate = None;
                }
                let response = if was == Role::Primary {
                    "primary stood down; standby takes over"
                } else {
                    "this host cannot take over until repaired"
                };
                s.events.push(
                    json!({"kind": "attestation_failed", "t_ms": t, "node": node,
                                      "role": was.as_str()}),
                );
                ha_audit(
                    &mut s,
                    t,
                    &node,
                    "HSM_ATTESTATION",
                    Decision::Quarantine,
                    &["HSM_ATTESTATION_FAILED"],
                    response,
                );
                s.events
                    .push(json!({"kind": "alert", "t_ms": t, "level": "WARNING",
                    "message": format!("{node}: hardware attestation failed; {response}")}));
                drop(s);
                // The standby hears it now, not at the next 50 ms tick.
                let _ = self.wake.try_send(());
                return Ok(json!({}));
            }
            _ => return Err(format!("unknown cluster fault {op}")),
        }
        Ok(json!({}))
    }

    /// Primary (and a primary that failed attestation, which says so): one heartbeat every
    /// interval on an absolute schedule, or at once when woken.
    fn send_heartbeats(self, sock: Arc<UdpSocket>, interval_ms: u64, woken: Receiver<()>) {
        let interval = Duration::from_millis(interval_ms);
        let mut next = Instant::now();
        let mut last_sent: Option<Instant> = None;
        loop {
            let wait = next.saturating_duration_since(Instant::now());
            let timer = match woken.recv_timeout(wait) {
                Ok(()) => false,
                Err(RecvTimeoutError::Timeout) => true,
                Err(RecvTimeoutError::Disconnected) => return,
            };
            if self.stop.load(Ordering::SeqCst) {
                return;
            }
            if timer {
                // Fault: this heartbeat goes `late` ms after one interval from the last one
                // sent (measured from that send, so scheduling jitter does not add to it).
                let late = std::mem::take(&mut self.state.lock().unwrap().delay_next_ms);
                if late > 0 {
                    let at = last_sent.unwrap_or_else(Instant::now)
                        + interval
                        + Duration::from_millis(late);
                    std::thread::sleep(at.saturating_duration_since(Instant::now()));
                }
            }
            let mut events = vec![];
            let mut stood_down = None;
            {
                let mut c = self.state.lock().unwrap();
                let now = ms(self.started);
                // HZ-5: the key store failed (here or anywhere in this host): stand down now.
                if !c.untrusted && trust::node().failure().is_some() {
                    c.untrusted = true;
                    c.attestation_ok = false;
                    stood_down = Some(c.role);
                    if matches!(c.role, Role::Primary | Role::Standby) {
                        c.role = Role::Failed;
                    }
                }
                if c.role == Role::Primary {
                    if let Ok(Some(owner)) = c.vip.owner() {
                        if owner != c.node {
                            // Someone else took the address: stand down (fencing is N-8).
                            c.role = Role::Deposed;
                            events.push(json!({"kind": "vip_lost", "t_ms": now, "node": c.node,
                                               "vip_owner": owner}));
                            events.push(json!({"kind": "alert", "t_ms": now, "level": "WARNING",
                                "message": format!("{}: virtual IP taken over by {owner}; stood down", c.node)}));
                        }
                    }
                }
                // An untrusted host sends nothing: it has no key to sign with, and no other.
                let sends =
                    matches!(c.role, Role::Primary | Role::Failed) && !c.suppressed && !c.untrusted;
                if sends && c.drop_next > 0 && timer {
                    c.drop_next -= 1;
                } else if sends {
                    c.hb_seq += 1;
                    let hb = Heartbeat {
                        node: c.node.clone(),
                        seq: c.hb_seq,
                        sent_ms: now,
                        attestation_ok: c.attestation_ok,
                        rep_seq: self.rep_written.load(Ordering::SeqCst),
                    };
                    match hb.encode(&*self.mac) {
                        Ok(wire) => {
                            if sock.send_to(&wire, c.peer_hb).is_ok() {
                                c.heartbeats_sent += 1;
                                last_sent = Some(Instant::now());
                            }
                            c.last_wire = wire;
                        }
                        Err(e) => events.push(json!({"kind": "heartbeat_send_failed", "t_ms": now,
                                                     "reason": e})),
                    }
                }
            }
            if let Some(was) = stood_down {
                self.stand_down_untrusted(was);
            } else if !self.state.lock().unwrap().untrusted && trust::node().failure().is_some() {
                // This heartbeat's own tag failed: stand down now, not at the next tick.
                let _ = self.wake.try_send(());
            }
            if !events.is_empty() {
                let deposed = events.iter().any(|e| e["kind"] == "vip_lost");
                let mut s = self.shared.lock().unwrap();
                if deposed {
                    s.replicate = None;
                }
                s.events.extend(events);
            }
            if timer {
                next += interval;
                let now = Instant::now();
                if next + interval < now {
                    next = now + interval; // fell behind (suspended): do not burst
                }
            }
        }
    }

    /// Standby: every heartbeat checked; misses counted; takeover on failure.
    ///
    /// #457: a heartbeat counts from when it *arrived* (the kernel's timestamp), and every
    /// heartbeat already waiting in the socket is read before the detector is asked anything.
    /// So a standby whose own thread was held up (a paused VM, a loaded host) does not take
    /// the primary's queued heartbeats for silence. A primary that really is silent is still
    /// declared failed at 3 intervals + grace (4.2): nothing arrives to read.
    fn receive(self, sock: Arc<UdpSocket>) {
        let mut buf = [0u8; 512];
        let stamp = hb_rx::enable(&sock);
        {
            self.state.lock().unwrap().rx_stamp = stamp.as_str();
            let t = ms(self.started);
            let note = match stamp {
                hb_rx::Stamp::Kernel => "heartbeat arrival stamped by the kernel",
                hb_rx::Stamp::ReceiveTime => {
                    "no kernel timestamps on this host: heartbeat arrival is the receive time"
                }
            };
            push(
                &self.shared,
                vec![json!({"kind": "heartbeat_rx_stamp", "t_ms": t,
                            "stamp": stamp.as_str(), "detail": note})],
            );
        }
        loop {
            if self.stop.load(Ordering::SeqCst) {
                return;
            }
            let deadline = self.state.lock().unwrap().detector.next_deadline();
            let now = ms(self.started);
            let wait = deadline.map_or(50, |d| d.saturating_sub(now)).clamp(1, 50);
            let _ = sock.set_read_timeout(Some(Duration::from_millis(wait)));
            // Wait for one datagram (up to the next deadline). Then, whatever that wait gave,
            // read every one already queued: a wait that "timed out" while this thread was held
            // up can still leave heartbeats in the socket (found in the 20-run check).
            let mut got = vec![];
            let stamp_read = |d: hb_rx::Datagram, got: &mut Vec<(u64, Vec<u8>)>| {
                let read_at = ms(self.started);
                let age = d.age.as_millis() as u64;
                got.push((read_at.saturating_sub(age), d.bytes));
            };
            if let Ok(Some(d)) = hb_rx::recv(&sock, &mut buf, true) {
                stamp_read(d, &mut got);
            }
            while got.len() < DRAIN_MAX {
                match hb_rx::recv(&sock, &mut buf, false) {
                    Ok(Some(d)) => stamp_read(d, &mut got),
                    Ok(None) | Err(_) => break,
                }
            }
            let decoded: Vec<_> = got
                .into_iter()
                .map(|(rx, w)| (rx, Heartbeat::decode(&w, &*self.mac)))
                .collect();
            let mut rx = ms(self.started);
            if trust::node().failure().is_some() {
                // HZ-5: this standby's key store failed. It cannot tell a live primary from a
                // dead one, so it never takes over; the heartbeat thread stands it down now.
                let _ = self.wake.try_send(());
                return;
            }
            let mut events = vec![];
            let mut failed = None;
            let mut alert_refused = None;
            {
                let mut c = self.state.lock().unwrap();
                if c.role != Role::Standby {
                    return;
                }
                let mut verdicts = vec![];
                for (at, decoded) in decoded {
                    rx = at;
                    let refused = match decoded {
                        Err(e) => Some(format!("KEY_STORE: {e}")),
                        Ok(Err(r)) => Some(r.code().to_string()),
                        Ok(Ok(hb)) => match c.detector.on_heartbeat(&hb, at) {
                            Ok(v) => {
                                verdicts.extend(v);
                                None
                            }
                            Err(r) => Some(r.code().to_string()),
                        },
                    };
                    if let Some(reason) = refused {
                        c.refused += 1;
                        events.push(
                            json!({"kind": "heartbeat_refused", "t_ms": at, "reason": reason}),
                        );
                        let due = c
                            .refused_alert_ms
                            .is_none_or(|t| at.saturating_sub(t) >= REFUSED_ALERT_EVERY_MS);
                        if due {
                            c.refused_alert_ms = Some(at);
                            alert_refused = Some(reason);
                        }
                    }
                }
                verdicts.extend(c.detector.poll(ms(self.started)));
                for v in verdicts {
                    match v {
                        Verdict::Missed { misses, at_ms } => events.push(json!({
                            "kind": "heartbeat_missed", "t_ms": at_ms, "level": "WARNING",
                            "misses": misses, "peer": c.peer})),
                        Verdict::Failed {
                            cause,
                            at_ms,
                            observed_ms,
                            last_heartbeat_ms,
                            rep_seq,
                        } => {
                            c.detected = true;
                            events.push(json!({
                                "kind": "failure_detected", "t_ms": at_ms, "observed_ms": observed_ms,
                                "cause": cause.code(), "peer": c.peer,
                                "last_heartbeat_ms": last_heartbeat_ms}));
                            failed = Some((cause, rep_seq));
                        }
                    }
                }
            }
            if let Some(reason) = alert_refused {
                let mut s = self.shared.lock().unwrap();
                let node = self.state.lock().unwrap().node.clone();
                ha_audit(
                    &mut s,
                    rx,
                    &node,
                    "HEARTBEAT_RECEIVE",
                    Decision::Deny,
                    &[reason.as_str()],
                    "heartbeat ignored; it does not count as the primary being alive",
                );
                s.events
                    .push(json!({"kind": "alert", "t_ms": rx, "level": "WARNING",
                    "message": format!("{node}: heartbeat refused ({reason})")}));
            }
            push(&self.shared, events);
            if let Some((cause, rep_seq)) = failed {
                self.take_over(cause, rep_seq);
                return;
            }
        }
    }

    /// Standby becomes primary: holds every frame its primary had sent, has the BMC power the
    /// failed primary off (N-8), claims the virtual IP, takes sensor input. Logged, alerted
    /// and audited. If it cannot do all of that safely, it does not take over, and says so.
    fn take_over(&self, cause: Cause, rep_seq: u64) {
        let until = ms(self.started) + CATCH_UP_MS;
        while self.rep_applied.load(Ordering::SeqCst) < rep_seq && ms(self.started) < until {
            std::thread::sleep(Duration::from_millis(1));
        }
        let applied = self.rep_applied.load(Ordering::SeqCst);
        // HZ-5: a standby that cannot sign must not take the site: check its key store first.
        let key_store_ok = self.mac.probe().is_ok();
        let (node, peer, attested, degraded, bmc) = {
            let c = self.state.lock().unwrap();
            (
                c.node.clone(),
                c.peer.clone(),
                c.attestation_ok,
                c.degraded,
                c.bmc,
            )
        };
        if !key_store_ok || !attested || degraded {
            // A standby that is not healthy itself must not take the site (fail closed). The
            // site is not hidden: P1 to the operators, and the core hears it in a health report.
            let indicator = if !key_store_ok {
                "KEYSTORE_FAILED"
            } else if attested {
                "STANDBY_DEGRADED"
            } else {
                "HSM_ATTESTATION_FAILED"
            };
            if !key_store_ok {
                let _ = self.wake.try_send(()); // stand down (heartbeat thread)
            }
            self.refuse(
                &node,
                &peer,
                "STANDBY_UNHEALTHY",
                indicator,
                &format!("primary {peer} failed and standby {node} is unhealthy"),
            );
            return;
        }
        // N-8: fence first. Two hosts must never both act as primary.
        if let Err(why) = self.fence(&peer, &node, bmc) {
            self.refuse(
                &node,
                &peer,
                "FENCE_FAILED",
                "FENCE_FAILED",
                &format!("primary {peer} failed and could not be fenced ({why})"),
            );
            return;
        }
        {
            let mut s = self.shared.lock().unwrap();
            let t = link::now_ms(&s);
            s.events.push(
                json!({"kind": "fenced", "t_ms": t, "node": peer, "by": node,
                                  "via": "BMC"}),
            );
            ha_audit(
                &mut s,
                t,
                &node,
                "EDGE_FENCE",
                Decision::Quarantine,
                &[cause.code()],
                &format!("{peer} powered off through its BMC before takeover"),
            );
        }
        // Stop applying the old primary's frames before anything else.
        self.shared.lock().unwrap().replica = false;
        self.state.lock().unwrap().role = Role::Primary;
        let claimed = self.state.lock().unwrap().vip.claim(&node);
        let mut s = self.shared.lock().unwrap();
        let t = link::now_ms(&s);
        if let Err(e) = claimed {
            s.events
                .push(json!({"kind": "takeover_failed", "t_ms": t, "node": node,
                                  "reason": format!("virtual IP: {e}")}));
            s.events.push(
                json!({"kind": "alert", "t_ms": t, "level": "WARNING", "priority": "P1",
                "audience": P1_AUDIENCE,
                "message": format!("{node}: could not claim the virtual IP: {e}")}),
            );
            return;
        }
        if applied < rep_seq {
            s.events.push(
                json!({"kind": "replication_gap", "t_ms": t, "applied": applied,
                                  "expected": rep_seq}),
            );
            s.events.push(json!({"kind": "alert", "t_ms": t, "level": "WARNING",
                "message": format!("{node}: took over missing {} replicated inputs", rep_seq - applied)}));
        }
        s.events.push(
            json!({"kind": "takeover", "t_ms": t, "node": node, "from": peer,
                              "vip": node, "cause": cause.code(), "replicated": applied}),
        );
        let (decision, indicators): (Decision, &[&str]) = match cause {
            Cause::AttestationFailed => (Decision::Quarantine, &["HSM_ATTESTATION_FAILED"]),
            Cause::MissedHeartbeats => (Decision::Allow, &["HEARTBEAT_LOST"]),
        };
        ha_audit(
            &mut s,
            t,
            &node,
            "EDGE_FAILOVER",
            decision,
            indicators,
            &format!("N+1 failover to {node}; {peer} fenced"),
        );
        s.events
            .push(json!({"kind": "alert", "t_ms": t, "level": "WARNING",
            "message": format!("{}: failover, {node} took over from {peer} ({})",
                               link::EDGE_NODE_ID, cause.code())}));
        // The core hears that the site now runs on one host.
        link::report_health(&mut s, t, "FAILOVER_ACTIVE");
    }

    /// HZ-5: this host's key store failed. It has stopped signing and sealing (the trust latch),
    /// takes no sensor input and replicates nothing; logged, audited and a P1 raised.
    fn stand_down_untrusted(&self, was: Role) {
        let node = self.state.lock().unwrap().node.clone();
        let consequence = match was {
            Role::Primary => "primary stood down; the standby takes over",
            Role::Standby => "standby stood down; it will not take over (the site has no standby)",
            _ => "this host cannot serve the site",
        };
        {
            let mut s = self.shared.lock().unwrap();
            let t = link::now_ms(&s);
            if was == Role::Primary {
                s.replicate = None;
            }
            s.events
                .push(json!({"kind": "stood_down", "t_ms": t, "node": node,
                                 "role": was.as_str(), "reason": "KEYSTORE_FAILED"}));
        }
        trust::node().announce(&self.shared, &node, consequence);
    }

    /// No takeover: logged, audited, a P1 to the operators and a health report to the core.
    fn refuse(&self, node: &str, peer: &str, reason: &str, indicator: &str, what: &str) {
        let mut s = self.shared.lock().unwrap();
        let t = link::now_ms(&s);
        s.events.push(
            json!({"kind": "takeover_refused", "t_ms": t, "node": node, "peer": peer,
                              "reason": reason}),
        );
        ha_audit(
            &mut s,
            t,
            node,
            "EDGE_FAILOVER",
            Decision::Deny,
            &[indicator],
            &format!("{what}; site not taken over"),
        );
        s.events.push(
            json!({"kind": "alert", "t_ms": t, "level": "WARNING", "priority": "P1",
            "audience": P1_AUDIENCE,
            "message": format!("P1: {}: {what}; no failover, the site has no healthy host",
                               link::EDGE_NODE_ID)}),
        );
        link::report_health(&mut s, t, "DEGRADED");
    }

    /// N-8: asks the site's BMC to power `peer` off, and waits for it to say so.
    fn fence(&self, peer: &str, node: &str, bmc: SocketAddr) -> Result<(), String> {
        let sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let nonce = link::uuid_v7();
        let req = json!({"op": "power_off", "node": peer, "by": node, "nonce": nonce}).to_string();
        sock.send_to(req.as_bytes(), bmc)
            .map_err(|e| e.to_string())?;
        let deadline = Instant::now() + Duration::from_millis(FENCE_WAIT_MS);
        let mut buf = [0u8; 512];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(format!("no answer from the BMC in {FENCE_WAIT_MS} ms"));
            }
            let _ = sock.set_read_timeout(Some(left));
            let Ok((n, from)) = sock.recv_from(&mut buf) else {
                continue;
            };
            if from != bmc {
                continue;
            }
            let Ok(r) = serde_json::from_slice::<Value>(&buf[..n]) else {
                continue;
            };
            if r["nonce"] != nonce.as_str() || r["node"] != peer {
                continue;
            }
            return if r["power"] == "off" && r["fenced"] == true {
                Ok(())
            } else {
                Err(format!("BMC says {r}"))
            };
        }
    }

    /// Primary: takes a standby on `rep_port`. Its stream opens with a snapshot of this host's
    /// whole state, taken in the same step as the queue starts, so nothing falls between.
    fn serve_standby(&self, rep_port: u16) -> Result<(), String> {
        let listener = TcpListener::bind(("127.0.0.1", rep_port))
            .map_err(|e| format!("replication port {rep_port}: {e}"))?;
        let (tx, rx) = std::sync::mpsc::sync_channel(QUEUE);
        {
            let mut s = self.shared.lock().unwrap();
            let now = link::now_ms(&s);
            tx.try_send(Op::Snapshot {
                now_ms: now,
                bytes: snapshot(&s),
            })
            .map_err(|_| "replication queue")?;
            s.replicate = Some(tx);
        }
        self.rep_written.store(0, Ordering::SeqCst);
        let cc = self.clone();
        std::thread::spawn(move || cc.serve_replication(listener, rx));
        Ok(())
    }

    /// Standby: follows the primary's stream and listens for its heartbeats.
    fn follow(&self, sock: Arc<UdpSocket>, rep_port: u16) {
        // Until it takes over, this host's tracker moves only with the primary's inputs.
        self.shared.lock().unwrap().replica = true;
        let cc = self.clone();
        let addr: SocketAddr = ([127, 0, 0, 1], rep_port).into();
        std::thread::spawn(move || cc.follow_replication(addr));
        let cc = self.clone();
        std::thread::spawn(move || cc.receive(sock));
    }

    /// N-8 re-admission, step 1 (on the returning host): it checks its own attestation. A
    /// host that fails it is refused, and stays fenced.
    pub fn readmit_check(&self, by: &str) -> Value {
        let (node, ok, role) = {
            let c = self.state.lock().unwrap();
            (c.node.clone(), c.attestation_ok && !c.degraded, c.role)
        };
        // HZ-5: the host's key store is checked again (one tag); it must work to come back.
        let key_store_ok = role != Role::Candidate || self.mac.probe().is_ok();
        let mut s = self.shared.lock().unwrap();
        let t = link::now_ms(&s);
        if role != Role::Candidate || !ok || !key_store_ok {
            let reason = if role != Role::Candidate {
                "NOT_A_CANDIDATE"
            } else if !key_store_ok {
                "KEYSTORE_FAILED"
            } else {
                "ATTESTATION_INVALID"
            };
            s.events
                .push(json!({"kind": "readmit_refused", "t_ms": t, "node": node,
                                  "reason": reason, "by": by}));
            ha_audit(
                &mut s,
                t,
                &node,
                "EDGE_READMIT",
                Decision::Deny,
                &[reason],
                &format!("re-admission asked by {by}; host stays fenced"),
            );
            return json!({"ok": false, "reason": reason});
        }
        s.events
            .push(json!({"kind": "readmit_checked", "t_ms": t, "node": node, "by": by}));
        ha_audit(
            &mut s,
            t,
            &node,
            "EDGE_READMIT_CHECK",
            Decision::Allow,
            &[],
            &format!("attestation passed; awaiting {by} to clear the fence"),
        );
        json!({"ok": true})
    }

    /// N-8 re-admission, step 3 (on the returning host, after the person cleared the fence):
    /// joins as standby, never as primary.
    pub fn join_as_standby(&self, req: &Value) -> Result<Value, String> {
        let rep_port = port_of(req, "rep_port")?;
        let peer = s_of(req, "peer")?;
        let by = s_of(req, "by")?;
        {
            let mut c = self.state.lock().unwrap();
            if c.role != Role::Candidate {
                return Err(format!("this host is {}, not a candidate", c.role.as_str()));
            }
            if c.vip.fenced(&c.node) {
                return Err("still fenced: a person must clear the fence first".into());
            }
            if !c.attestation_ok {
                return Err("attestation failed".into());
            }
            trust::node().check()?;
            c.peer = peer.clone();
            c.detector = Detector::new(c.cfg, &peer);
            c.role = Role::Standby;
        }
        let sock = self
            .hb_sock
            .lock()
            .unwrap()
            .clone()
            .ok_or("no heartbeat socket")?;
        self.follow(sock, rep_port);
        let node = self.state.lock().unwrap().node.clone();
        let mut s = self.shared.lock().unwrap();
        let t = link::now_ms(&s);
        s.events.push(
            json!({"kind": "readmitted", "t_ms": t, "node": node, "role": "standby",
                              "by": by}),
        );
        ha_audit(
            &mut s,
            t,
            &node,
            "EDGE_READMIT",
            Decision::Allow,
            &[],
            &format!("re-admitted by {by} as standby to {peer}"),
        );
        Ok(json!({"role": "standby"}))
    }

    /// N-8 re-admission, step 2 (on the primary): takes the returning host as its standby.
    pub fn accept_standby(&self, req: &Value) -> Result<Value, String> {
        let rep_port = port_of(req, "rep_port")?;
        let peer = s_of(req, "peer")?;
        let by = s_of(req, "by")?;
        let node = {
            let mut c = self.state.lock().unwrap();
            if c.role != Role::Primary {
                return Err(format!("this host is {}, not the primary", c.role.as_str()));
            }
            if c.vip.fenced(&peer) {
                return Err(format!("{peer} is still fenced"));
            }
            c.peer = peer.clone();
            c.node.clone()
        };
        self.serve_standby(rep_port)?;
        let mut s = self.shared.lock().unwrap();
        let t = link::now_ms(&s);
        ha_audit(
            &mut s,
            t,
            &node,
            "EDGE_READMIT",
            Decision::Allow,
            &[],
            &format!("{peer} accepted as standby; re-admission by {by}"),
        );
        Ok(json!({"accepted": peer}))
    }

    /// Primary: one standby connection; every queued input, in order, signed.
    fn serve_replication(self, listener: TcpListener, rx: Receiver<Op>) {
        let _ = listener.set_nonblocking(true);
        let mut stream = loop {
            if self.stop.load(Ordering::SeqCst) {
                return;
            }
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        };
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_nodelay(true);
        self.rep_connected.store(true, Ordering::SeqCst);
        let mut seq = 0u64;
        loop {
            if self.stop.load(Ordering::SeqCst) {
                return;
            }
            let op = match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(op) => op,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return, // stood down
            };
            seq += 1;
            let sent = frame(seq, &op, &*self.mac).and_then(|f| {
                std::io::Write::write_all(&mut stream, &f).map_err(|e| e.to_string())
            });
            match sent {
                Ok(()) => self.rep_written.store(seq, Ordering::SeqCst),
                Err(e) => {
                    self.rep_connected.store(false, Ordering::SeqCst);
                    let mut s = self.shared.lock().unwrap();
                    let t = link::now_ms(&s);
                    s.replicate = None;
                    s.events
                        .push(json!({"kind": "replication_lost", "t_ms": t, "reason": e}));
                    s.events.push(json!({"kind": "alert", "t_ms": t, "level": "WARNING",
                        "message": format!("{}: standby no longer in step ({e})", link::EDGE_NODE_ID)}));
                    return;
                }
            }
        }
    }

    /// Standby: applies each frame to its own tracker while it is still the standby.
    fn follow_replication(self, addr: SocketAddr) {
        let until = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            if self.stop.load(Ordering::SeqCst) {
                return;
            }
            match TcpStream::connect(addr) {
                Ok(s) => break s,
                Err(_) if Instant::now() < until => std::thread::sleep(Duration::from_millis(5)),
                Err(e) => {
                    let mut s = self.shared.lock().unwrap();
                    let t = link::now_ms(&s);
                    s.events
                        .push(json!({"kind": "replication_refused", "t_ms": t,
                                          "reason": format!("connect: {e}")}));
                    return;
                }
            }
        };
        self.rep_connected.store(true, Ordering::SeqCst);
        let mut reader = FrameReader::new();
        loop {
            let next = reader.next(&mut stream, &*self.mac);
            let mut s = self.shared.lock().unwrap();
            if !s.replica {
                return; // took over: nothing more from the old primary is applied
            }
            match next {
                Ok(Some(op)) => {
                    apply(&mut s, op);
                    self.rep_applied.store(reader.applied(), Ordering::SeqCst);
                }
                Ok(None) => {
                    self.rep_connected.store(false, Ordering::SeqCst);
                    return;
                }
                Err(e) => {
                    self.rep_connected.store(false, Ordering::SeqCst);
                    let t = link::now_ms(&s);
                    s.events
                        .push(json!({"kind": "replication_refused", "t_ms": t,
                                          "reason": e.code(), "detail": e.to_string()}));
                    if !matches!(e, nexus_standby::FrameError::Io(_)) {
                        let node = self.state.lock().unwrap().node.clone();
                        ha_audit(
                            &mut s,
                            t,
                            &node,
                            "REPLICATION_RECEIVE",
                            Decision::Deny,
                            &[e.code()],
                            "replication stopped; nothing from the frame used",
                        );
                    }
                    s.events.push(json!({"kind": "alert", "t_ms": t, "level": "WARNING",
                        "message": format!("{}: standby replication stopped ({e})", link::EDGE_NODE_ID)}));
                    return;
                }
            }
        }
    }
}

/// The same code the primary ran, on the same input at the same time. Its events were the
/// primary's to raise, so the standby keeps none of them.
pub fn apply(s: &mut link::Shared, op: Op) {
    let n = s.events.len();
    match op {
        Op::Block { now_ms, bytes } => {
            link::ingest_block(s, &bytes, now_ms);
        }
        Op::Tick { now_ms } => {
            link::ingest_tick(s, now_ms);
            link::track_tick(s, now_ms);
        }
        Op::Snapshot { bytes, .. } => {
            if let Err(e) = restore(s, &bytes) {
                s.events.truncate(n);
                let t = link::now_ms(s);
                s.events
                    .push(json!({"kind": "replication_refused", "t_ms": t,
                                      "reason": "SNAPSHOT_INVALID", "detail": e}));
                return;
            }
        }
    }
    s.events.truncate(n);
}

/// N-8: the state a joining standby needs: the tracker, exactly, and each sensor's liveness.
pub fn snapshot(s: &link::Shared) -> Vec<u8> {
    let tracker = s.tracker.snapshot();
    let (started, live) = s.ingest.liveness();
    let mut b = Vec::with_capacity(tracker.len() + 64);
    b.extend_from_slice(&(tracker.len() as u32).to_be_bytes());
    b.extend_from_slice(&tracker);
    b.extend_from_slice(&started.to_be_bytes());
    b.push(live.len() as u8);
    for (id, last, silent) in live {
        b.extend_from_slice(&[id.sac, id.sic, u8::from(silent), u8::from(last.is_some())]);
        b.extend_from_slice(&last.unwrap_or(0).to_be_bytes());
    }
    b
}

/// N-8: puts a [`snapshot`] in place. All or nothing: a bad snapshot changes nothing.
pub fn restore(s: &mut link::Shared, b: &[u8]) -> Result<(), String> {
    let cut = || "snapshot cut short".to_string();
    let n = u32::from_be_bytes(b.get(..4).ok_or_else(cut)?.try_into().unwrap()) as usize;
    let tracker = nexus_tracker::Tracker::restore(b.get(4..4 + n).ok_or_else(cut)?)?;
    let mut r = b.get(4 + n..).ok_or_else(cut)?;
    let started = u64::from_be_bytes(r.get(..8).ok_or_else(cut)?.try_into().unwrap());
    let k = *r.get(8).ok_or_else(cut)? as usize;
    r = &r[9..];
    if r.len() != k * 12 {
        return Err("snapshot: sensor list malformed".into());
    }
    let live: Vec<_> = r
        .chunks(12)
        .map(|c| {
            let last = u64::from_be_bytes(c[4..12].try_into().unwrap());
            (
                nexus_ingest::SensorId {
                    sac: c[0],
                    sic: c[1],
                },
                (c[3] == 1).then_some(last),
                c[2] == 1,
            )
        })
        .collect();
    s.ingest.set_liveness(started, &live)?;
    s.tracker = tracker;
    Ok(())
}

/// Primary: queue one input for the standby. A full queue means the standby is out of step;
/// the primary says so once and stops, rather than send it a stream with a hole in it.
pub fn replicate(s: &mut link::Shared, op: Op, now: u64) {
    let Some(tx) = &s.replicate else { return };
    let reason = match tx.try_send(op) {
        Ok(()) => return,
        Err(std::sync::mpsc::TrySendError::Full(_)) => "standby too far behind (queue full)",
        // The replication thread ended; it has already said why.
        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
            s.replicate = None;
            return;
        }
    };
    s.replicate = None;
    s.events
        .push(json!({"kind": "replication_lost", "t_ms": now, "reason": reason}));
    s.events
        .push(json!({"kind": "alert", "t_ms": now, "level": "WARNING",
        "message": format!("{}: standby no longer in step ({reason})", link::EDGE_NODE_ID)}));
}
