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

use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use nexus_keystore::{KeyStore, SecretKey, SecretKind};
use nexus_security::access::{audit_event, Decision, LoginRequest};
use nexus_standby::{
    frame, Cause, Detector, DetectorConfig, FrameReader, Heartbeat, Mac, Op, Verdict, Vip,
};
use serde_json::{json, Value};

use crate::link;

/// Replication frames the primary may queue for a standby that is slow or not yet connected.
/// Past this the standby is out of step: the primary says so and stops replicating.
pub const QUEUE: usize = 1 << 16;
/// How long a standby taking over waits to apply frames its primary had already sent.
pub const CATCH_UP_MS: u64 = 20;
/// A refused heartbeat raises at most one Warning a minute (every one is still logged).
pub const REFUSED_ALERT_EVERY_MS: u64 = 60_000;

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
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Primary => "primary",
            Role::Standby => "standby",
            Role::Failed => "failed",
            Role::Deposed => "deposed",
        }
    }
}

/// Heartbeat and replication tags, computed inside the key store.
struct StoreMac {
    store: Mutex<KeyStore>,
    key: SecretKey,
}

impl Mac for StoreMac {
    fn tag(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let s = self.store.lock().map_err(|_| "key store lock poisoned")?;
        s.hmac_sha384(&self.key, m).map_err(|e| e.to_string())
    }
    fn check(&self, m: &[u8], t: &[u8]) -> Result<bool, String> {
        let s = self.store.lock().map_err(|_| "key store lock poisoned")?;
        s.hmac_sha384_verify(&self.key, m, t)
            .map_err(|e| e.to_string())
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
    mac: Arc<StoreMac>,
    started: Instant,
    pub rep_written: Arc<AtomicU64>,
    pub rep_applied: Arc<AtomicU64>,
    pub rep_connected: Arc<AtomicBool>,
    wake: SyncSender<()>,
    stop: Arc<AtomicBool>,
    shared: Arc<Mutex<link::Shared>>,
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
        r => return Err(format!("role must be primary or standby, not {r}")),
    };
    let hb_port = port_of(req, "hb_port")?;
    let peer_hb: SocketAddr = ([127, 0, 0, 1], port_of(req, "peer_hb_port")?).into();
    let rep_port = port_of(req, "rep_port")?;
    let vip = Vip::new(s_of(req, "vip_file")?);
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
    let store = KeyStore::open(&kcfg, &pin, link::NODE_ID, &mut |event| {
        let mut s = sh.lock().unwrap();
        let t = link::now_ms(&s);
        link::audit(&mut s, t, event);
    })
    .map_err(|e| e.to_string())?;
    let label = key_label();
    // `generate` (CI) makes the key only if it is missing: a second key with the same label
    // would make it unusable (AmbiguousKey). In the field it comes from the key ceremony.
    let key = match store.secret_key(&label, SecretKind::Hmac) {
        Err(nexus_keystore::KeyStoreError::KeyNotFound(_)) if generate => {
            store.generate_secret_key(&label, SecretKind::Hmac)
        }
        other => other,
    }
    .map_err(|e| e.to_string())?;
    let mac = Arc::new(StoreMac {
        store: Mutex::new(store),
        key,
    });

    let sock = UdpSocket::bind(("127.0.0.1", hb_port))
        .map_err(|e| format!("heartbeat port {hb_port}: {e}"))?;
    if role == Role::Primary {
        vip.claim(&node).map_err(|e| format!("virtual IP: {e}"))?;
    }
    let (wake, woken) = std::sync::mpsc::sync_channel(4);
    let c = Cluster {
        state: Arc::new(Mutex::new(State {
            node: node.clone(),
            peer: peer.clone(),
            role,
            suppressed: false,
            drop_next: 0,
            delay_next_ms: 0,
            attestation_ok: true,
            hb_seq: 0,
            heartbeats_sent: 0,
            last_wire: vec![],
            detector: Detector::new(cfg, &peer),
            refused: 0,
            refused_alert_ms: None,
            vip,
            detected: false,
        })),
        mac,
        started,
        rep_written: Arc::new(AtomicU64::new(0)),
        rep_applied: Arc::new(AtomicU64::new(0)),
        rep_connected: Arc::new(AtomicBool::new(false)),
        wake,
        stop: Arc::new(AtomicBool::new(false)),
        shared: shared.clone(),
    };
    let sock = Arc::new(sock);
    match role {
        Role::Primary => {
            let listener = TcpListener::bind(("127.0.0.1", rep_port))
                .map_err(|e| format!("replication port {rep_port}: {e}"))?;
            let (tx, rx) = std::sync::mpsc::sync_channel(QUEUE);
            shared.lock().unwrap().replicate = Some(tx);
            let cc = c.clone();
            std::thread::spawn(move || cc.serve_replication(listener, rx));
        }
        _ => {
            // Until it takes over, this host's tracker moves only with the primary's inputs.
            shared.lock().unwrap().replica = true;
            let cc = c.clone();
            let addr: SocketAddr = ([127, 0, 0, 1], rep_port).into();
            std::thread::spawn(move || cc.follow_replication(addr));
            let cc = c.clone();
            let s2 = sock.clone();
            std::thread::spawn(move || cc.receive(s2));
        }
    }
    let cc = c.clone();
    std::thread::spawn(move || cc.send_heartbeats(sock, peer_hb, cfg.interval_ms, woken));
    let t = ms(started);
    push(
        &shared,
        vec![
            json!({"kind": "cluster_started", "t_ms": t, "node": node, "peer": peer,
                    "role": role.as_str()}),
        ],
    );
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
            "attestation_ok": c.attestation_ok,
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
                // The fault is cleared; the role does not change (re-admission is N-8).
                c.attestation_ok = true;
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
    fn send_heartbeats(
        self,
        sock: Arc<UdpSocket>,
        peer: SocketAddr,
        interval_ms: u64,
        woken: Receiver<()>,
    ) {
        let interval = Duration::from_millis(interval_ms);
        let mut next = Instant::now();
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
                let late = std::mem::take(&mut self.state.lock().unwrap().delay_next_ms);
                if late > 0 {
                    std::thread::sleep(Duration::from_millis(late));
                }
            }
            let mut events = vec![];
            {
                let mut c = self.state.lock().unwrap();
                let now = ms(self.started);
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
                let sends = matches!(c.role, Role::Primary | Role::Failed) && !c.suppressed;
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
                            if sock.send_to(&wire, peer).is_ok() {
                                c.heartbeats_sent += 1;
                            }
                            c.last_wire = wire;
                        }
                        Err(e) => events.push(json!({"kind": "heartbeat_send_failed", "t_ms": now,
                                                     "reason": e})),
                    }
                }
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
    fn receive(self, sock: Arc<UdpSocket>) {
        let mut buf = [0u8; 512];
        loop {
            if self.stop.load(Ordering::SeqCst) {
                return;
            }
            let deadline = self.state.lock().unwrap().detector.next_deadline();
            let now = ms(self.started);
            let wait = deadline.map_or(50, |d| d.saturating_sub(now)).clamp(1, 50);
            let _ = sock.set_read_timeout(Some(Duration::from_millis(wait)));
            let got = sock
                .recv_from(&mut buf)
                .ok()
                .map(|(n, _)| buf[..n].to_vec());
            let rx = ms(self.started);
            let decoded = got.map(|w| Heartbeat::decode(&w, &*self.mac));
            let mut events = vec![];
            let mut failed = None;
            let mut alert_refused = None;
            {
                let mut c = self.state.lock().unwrap();
                if c.role != Role::Standby {
                    return;
                }
                let mut verdicts = vec![];
                let refused = match decoded {
                    None => None,
                    Some(Err(e)) => Some(format!("KEY_STORE: {e}")),
                    Some(Ok(Err(r))) => Some(r.code().to_string()),
                    Some(Ok(Ok(hb))) => match c.detector.on_heartbeat(&hb, rx) {
                        Ok(v) => {
                            verdicts.extend(v);
                            None
                        }
                        Err(r) => Some(r.code().to_string()),
                    },
                };
                if let Some(reason) = refused {
                    c.refused += 1;
                    events.push(json!({"kind": "heartbeat_refused", "t_ms": rx, "reason": reason}));
                    let due = c
                        .refused_alert_ms
                        .is_none_or(|t| rx.saturating_sub(t) >= REFUSED_ALERT_EVERY_MS);
                    if due {
                        c.refused_alert_ms = Some(rx);
                        alert_refused = Some(reason);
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

    /// Standby becomes primary: holds every frame its primary had sent, claims the virtual
    /// IP, takes sensor input. Logged, alerted and audited.
    fn take_over(&self, cause: Cause, rep_seq: u64) {
        let until = ms(self.started) + CATCH_UP_MS;
        while self.rep_applied.load(Ordering::SeqCst) < rep_seq && ms(self.started) < until {
            std::thread::sleep(Duration::from_millis(1));
        }
        let applied = self.rep_applied.load(Ordering::SeqCst);
        let (node, peer, healthy) = {
            let c = self.state.lock().unwrap();
            (c.node.clone(), c.peer.clone(), c.attestation_ok)
        };
        if !healthy {
            // A standby that fails its own attestation must not take the site (fail closed).
            let mut s = self.shared.lock().unwrap();
            let t = link::now_ms(&s);
            s.events
                .push(json!({"kind": "takeover_refused", "t_ms": t, "node": node,
                                  "reason": "STANDBY_UNHEALTHY"}));
            ha_audit(
                &mut s,
                t,
                &node,
                "EDGE_FAILOVER",
                Decision::Deny,
                &["HSM_ATTESTATION_FAILED"],
                "no healthy standby; site not taken over",
            );
            s.events.push(json!({"kind": "alert", "t_ms": t, "level": "WARNING",
                "message": format!("{}: primary {peer} failed and standby {node} is unhealthy; no failover",
                                   link::EDGE_NODE_ID)}));
            return;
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
            s.events
                .push(json!({"kind": "alert", "t_ms": t, "level": "WARNING",
                "message": format!("{node}: could not claim the virtual IP: {e}")}));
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
            &format!("N+1 failover to {node}; {peer} stood down"),
        );
        s.events
            .push(json!({"kind": "alert", "t_ms": t, "level": "WARNING",
            "message": format!("{}: failover, {node} took over from {peer} ({})",
                               link::EDGE_NODE_ID, cause.code())}));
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
    }
    s.events.truncate(n);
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
