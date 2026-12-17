//! RH-1 (#372; blueprint 4.5, TC-G-10): re-home a lost site's sensors to this edge.
//!
//! ```text
//!  site host (primary or standby) ── beacon, 50 ms, HMAC (key store) ──► neighbour   [`beacon_start`]
//!  neighbour [`watch_start`]: the site's signed configuration verified, this node in its list
//!     both hosts gone (3 missed beacons each, or stood down) ─► site_edges_lost
//!     rank 1 at once, rank 2 after the hold-off ─► claim the site's feed route (first wins)
//!     RH-2, first: own tracks + the site's last-known count (from its beacons) <= 750?
//!          no (or the count is unknown) ─► rehome_decision DECLINE, audit DENY, the decline
//!             written by the feed route; nothing registered or bound, no own track touched;
//!             the next neighbour goes at once; all declined ─► rehome_no_neighbour_room, P1 (once)
//!          yes ─► rehome_decision CLAIM, then:
//!     won: the signed sensors registered and bound to their signed sources (LF-1 listener)
//!          ─► sensors_rehomed (site, neighbor, at_ms, counts) · security.audit.v1 · P1
//!     lost the race: rehome_stood_back, nothing bound
//! ```
//!
//! RH-3 (#374): return home, after the neighbour holds the site's feeds.
//!
//! ```text
//!  holder: keeps reading the site's beacons (SiteHealth) ─► healthy 60 s ─► return_ready
//!  supervisor (by name, ATC_SHIFT_SUPERVISOR) ─► rehome_return ─► return_approved + audit
//!     still healthy? no ─► return_aborted (feeds stay here)
//!     release the route (declines cleared) ─► the sensors go home; bindings kept here
//!     healthy for RETURN_CONFIRM_MS? no ─► route claimed back ─► return_aborted (feeds stay)
//!     yes ─► the site's sensors unbound and removed here ─► sensors_returned + audit + advisory
//!  every other neighbour: waits until nobody holds the feeds and the site is healthy again,
//!     clears RH-2's markers, then watches the site again (as the holder does after a return)
//! ```
//!
//! RH-4 (#420): the neighbour tells the core. With `core` in the watch request (the bus files
//! and this node's link key id), the neighbour that sent `sensors_rehomed`, or the one that sent
//! `rehome_no_neighbour_room`, seals a note (`nexus_rehome::Note`) into a batch of its own with
//! its own N-4 link keys and publishes it on `nad.track.<node>` (`nexus_uplink::Sender`), until
//! the bus confirms it or [`NOTE_SEND_FOR_MS`] has passed: `rehome_note_sent`, or
//! `rehome_note_unsent` and a Caution (the core then relies on CORE-6's deadline).
//!
//! RH-5 (#421): a second witness. When the site's signed configuration needs the core (the
//! default), the neighbour listens on `nad.witness.<node>` for the core's statements, sealed
//! with its own link keys (`nexus_track_link::open_witness`). After its beacons say the site is
//! lost it claims only when the core also holds the site lost ([`nexus_rehome::judge_witness`]);
//! if the core still hears the site (a cut link) or says nothing (unreachable), it takes nothing,
//! audits it and raises an advisory or a Caution. Both witnesses are logged with the decision.
//!
//! The sensors' secondary feed path and the route are simulated in the harness (as N-7's
//! virtual IP); the decision logic is `nexus-rehome`. Settings come in the request; the key
//! store settings and PIN from the environment, never the channel.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use nexus_keystore::{KeyStore, SecretKey, SecretKind};
use nexus_rehome::{
    beacon_seq_start, beacon_tracks, judge_witness, may_claim_now, may_return, FeedRoute, Judged,
    Kind, Note, NoteKind, Room, RouteError, SiteConfig, SiteHealth, SiteLost, SiteWatch, Witness,
    WitnessRule, P1_AUDIENCE, RETURN_CONFIRM_MS, RETURN_STABLE_MS,
};
use nexus_security::access::{audit_event, Decision, LoginRequest};
use nexus_standby::{DetectorConfig, Heartbeat, Mac};
use nexus_track_link::LinkKeys;
use nexus_uplink::{BusConfig, Sender};
use serde_json::{json, Value};

use crate::cluster;
use crate::link;

/// A refused beacon raises at most one event a minute (every one is counted).
const REFUSED_EVENT_EVERY_MS: u64 = 60_000;
/// RH-4: how long the neighbour keeps trying to get its note to the core (a late
/// `sensors_rehomed` still ends a NO COVERAGE gap; the core refuses notes older than 10 s).
pub const NOTE_SEND_FOR_MS: u64 = 5_000;
/// RH-4: the wait between two tries.
const NOTE_RETRY_MS: u64 = 100;

/// RH-4: where this neighbour's notes go: the bus, and its own N-4 link keys.
struct CoreLink {
    bus: BusConfig,
    keys: LinkKeys,
}

/// `core` in the watch request: `{"bus_url", "bus_ca", "bus_cert", "bus_key", "key_id"}`
/// (paths and a key id only). Asked for but unusable refuses the watch (fail closed).
fn core_link(
    req: &Value,
    node: &str,
    mac: &StoreMac,
    mode: nexus_node_mode::Mode,
) -> Result<Option<CoreLink>, String> {
    let Some(c) = req.get("core") else {
        return Ok(None);
    };
    let get = |k: &str| c.get(k).and_then(Value::as_str).map(str::to_string);
    let bus = BusConfig::from_lookup(|k| match k {
        "NAD_BUS_URL" => get("bus_url"),
        "NAD_BUS_CA" => get("bus_ca"),
        "NAD_BUS_CERT" => get("bus_cert"),
        "NAD_BUS_KEY" => get("bus_key"),
        _ => None,
    })
    .map_err(|e| format!("core: {e}"))?;
    let key_id = get("key_id")
        .filter(|k| !k.is_empty())
        .ok_or("core: key_id is required")?;
    let store = mac.store.lock().map_err(|_| "key store lock poisoned")?;
    // Sealed with this node's own link keys: the core reads the sender from them.
    let keys = LinkKeys::load_in(&store, mode, node, &key_id)
        .map_err(|e| format!("LINK_KEYS_MISSING: {node} key {key_id}: {e}"))?;
    Ok(Some(CoreLink { bus, keys }))
}

/// The beacon key's label in the key store: one per site, shared by the site's hosts and its
/// signed neighbours (key ceremony, ADR-008).
pub fn key_label(site: &str) -> String {
    format!("nad-site-{site}-nbr-hmac")
}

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

/// The beacon's tags, in the key store the site host's N+1 pair already holds open.
struct SharedMac {
    store: Arc<cluster::StoreMac>,
    key: SecretKey,
}

impl Mac for SharedMac {
    fn tag(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        let s = self
            .store
            .store
            .lock()
            .map_err(|_| "key store lock poisoned")?;
        s.hmac_sha384(&self.key, m).map_err(|e| e.to_string())
    }
    fn check(&self, m: &[u8], t: &[u8]) -> Result<bool, String> {
        let s = self
            .store
            .store
            .lock()
            .map_err(|_| "key store lock poisoned")?;
        s.hmac_sha384_verify(&self.key, m, t)
            .map_err(|e| e.to_string())
    }
}

fn s_of(req: &Value, k: &str) -> Result<String, String> {
    req.get(k)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("{k} is required"))
}

fn label_of(req: &Value, site: &str) -> String {
    req.get("key_label")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map_or_else(|| key_label(site), str::to_string)
}

/// Opens the key store and the beacon key. `generate` (CI) makes it only if it is missing.
fn open_mac(
    shared: &Arc<Mutex<link::Shared>>,
    label: &str,
    generate: bool,
) -> Result<StoreMac, String> {
    use nexus_keystore::{pin_from_env, KeyStoreConfig};
    let kcfg = KeyStoreConfig::from_env().map_err(|e| e.to_string())?;
    let pin = pin_from_env("SOFTHSM_USER_PIN").map_err(|e| e.to_string())?;
    let sh = shared.clone();
    let store = KeyStore::open(&kcfg, &pin, link::NODE_ID, &mut |event| {
        let mut s = sh.lock().unwrap();
        let t = link::now_ms(&s);
        link::audit(&mut s, t, event);
    })
    .map_err(|e| e.to_string())?;
    let key = match store.secret_key(label, SecretKind::Hmac) {
        Err(nexus_keystore::KeyStoreError::KeyNotFound(_)) if generate => {
            store.generate_secret_key(label, SecretKind::Hmac)
        }
        other => other,
    }
    .map_err(|e| e.to_string())?;
    Ok(StoreMac {
        store: Mutex::new(store),
        key,
    })
}

/// Harness only: makes (`"action": "generate"`) or destroys (`"destroy"`) a beacon key made for
/// one test run. The token is shared, so the key is made before any host opens it and destroyed
/// after; in the field it comes from the key ceremony.
pub fn key_op(shared: &Arc<Mutex<link::Shared>>, req: &Value) -> Result<Value, String> {
    let label = s_of(req, "key_label")?;
    let action = s_of(req, "action")?;
    let m = open_mac(shared, &label, action == "generate")?;
    match action.as_str() {
        "generate" => Ok(json!({"key_label": label})),
        "destroy" => {
            let store = m
                .store
                .into_inner()
                .map_err(|_| "key store lock poisoned")?;
            store.destroy_secret(m.key).map_err(|e| e.to_string())?;
            Ok(json!({"destroyed": label}))
        }
        a => Err(format!("action must be generate or destroy, not {a}")),
    }
}

fn rehome_audit(
    s: &mut link::Shared,
    t: u64,
    node: &str,
    site: &str,
    decision: Decision,
    indicators: &[&str],
    response: &str,
) {
    let actor = LoginRequest {
        principal: "svc:edge-rehome".into(),
        role: "SERVICE".into(),
        local: true,
        device_fingerprint: node.into(),
        source_ip: "site-local".into(),
    };
    let ev = audit_event(
        &actor,
        "EDGE_SENSORS_REHOME",
        &format!("site/{site}/feeds"),
        decision,
        indicators,
        response,
        SystemTime::now(),
    );
    link::audit(s, t, ev);
}

/// RH-3: a return home, audited under the name of the person who asked for it.
#[allow(clippy::too_many_arguments)]
fn return_audit(
    s: &mut link::Shared,
    t: u64,
    node: &str,
    site: &str,
    by: &str,
    role: &str,
    decision: Decision,
    indicators: &[&str],
    response: &str,
) {
    let actor = LoginRequest {
        principal: by.into(),
        role: role.into(),
        local: true,
        device_fingerprint: node.into(),
        source_ip: "site-local".into(),
    };
    let ev = audit_event(
        &actor,
        "EDGE_SENSORS_RETURN",
        &format!("site/{site}/feeds"),
        decision,
        indicators,
        response,
        SystemTime::now(),
    );
    link::audit(s, t, ev);
}

// ---------------------------------------------------------------------------------------------
// Site side: the beacon
// ---------------------------------------------------------------------------------------------

/// The beacon a site host sends its neighbours while it runs.
pub struct Beacon {
    stop: Arc<AtomicBool>,
}

impl Beacon {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// Starts this site host's beacon to its neighbours. It says the host can serve the site only
/// while it is the primary or the standby with a good attestation; a host that stood down, was
/// deposed or fenced says it cannot. RH-2: it also carries the tracks this host holds (SC-1's
/// measure), so a neighbour knows the site's load when the site is lost.
pub fn beacon_start(
    cluster: &cluster::Cluster,
    shared: &Arc<Mutex<link::Shared>>,
    started: Instant,
    req: &Value,
) -> Result<Beacon, String> {
    let site = s_of(req, "site")?;
    let to: Vec<SocketAddr> = req
        .get("ports")
        .and_then(Value::as_array)
        .ok_or("ports is required")?
        .iter()
        .map(|p| {
            p.as_u64()
                .filter(|p| (1..=65_535).contains(p))
                .map(|p| SocketAddr::from(([127, 0, 0, 1], p as u16)))
                .ok_or_else(|| "ports: each must be 1-65535".to_string())
        })
        .collect::<Result<_, _>>()?;
    let interval = req
        .get("interval_ms")
        .and_then(Value::as_u64)
        .unwrap_or(DetectorConfig::BLUEPRINT.interval_ms)
        .max(1);
    // The site host's key store is already open for N-7: the beacon key is looked up there.
    let mac = {
        let label = label_of(req, &site);
        let store = cluster
            .mac
            .store
            .lock()
            .map_err(|_| "key store lock poisoned")?;
        let key = store
            .secret_key(&label, SecretKind::Hmac)
            .map_err(|e| e.to_string())?;
        SharedMac {
            store: cluster.mac.clone(),
            key,
        }
    };
    let sock = UdpSocket::bind(("127.0.0.1", 0)).map_err(|e| e.to_string())?;
    let state = cluster.state.clone();
    let tracking = shared.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    std::thread::spawn(move || {
        // RH-3: from the clock, so a host that starts again continues above every beacon it
        // sent before (a neighbour refuses an old one replayed).
        let mut seq = beacon_seq_start(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_micros() as u64,
        );
        let mut next = Instant::now();
        while !flag.load(Ordering::Relaxed) {
            let (node, serving) = {
                let st = state.lock().unwrap();
                let serving = matches!(st.role, cluster::Role::Primary | cluster::Role::Standby)
                    && st.attestation_ok;
                (st.node.clone(), serving)
            };
            let tracks = tracking.lock().unwrap().tracker.len();
            seq += 1;
            let hb = Heartbeat {
                node,
                seq,
                sent_ms: started.elapsed().as_millis() as u64,
                attestation_ok: serving,
                rep_seq: beacon_tracks(tracks),
            };
            if let Ok(wire) = hb.encode(&mac) {
                for a in &to {
                    let _ = sock.send_to(&wire, a);
                }
            }
            next += Duration::from_millis(interval);
            if let Some(d) = next.checked_duration_since(Instant::now()) {
                std::thread::sleep(d);
            } else {
                next = Instant::now();
            }
        }
    });
    Ok(Beacon { stop })
}

// ---------------------------------------------------------------------------------------------
// Neighbour side: watch the site, and take its feeds
// ---------------------------------------------------------------------------------------------

/// This edge's watch on one site, once `watch_start` has run.
pub struct Watch {
    pub node: String,
    pub cfg: SiteConfig,
    pub rank: usize,
    pub port: u16,
    route: FeedRoute,
    pub status: Arc<Mutex<Value>>,
    stop: Arc<AtomicBool>,
    ret: Arc<Mutex<ReturnSlot>>,
}

/// RH-3: what the harness op (a supervisor's request) and the watch thread share.
#[derive(Debug, Default)]
struct ReturnSlot {
    held: bool,
    busy: bool,
    healthy_ms: u64,
    need_ms: u64,
    approved: Option<(String, String)>,
}

impl Watch {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// RH-3 (Q2): `by`, in `role`, asks for the site's feeds to go home. Only a named ATC
    /// Shift Supervisor, only while this neighbour holds the feeds, and only after the site's
    /// edge has been healthy for the stable period. Every answer is audited by name.
    pub fn request_return(
        &self,
        shared: &Arc<Mutex<link::Shared>>,
        by: &str,
        role: &str,
    ) -> Result<Value, String> {
        let site = &self.cfg.site_id;
        let decided = {
            let mut r = self.ret.lock().unwrap();
            let d = may_return(by, role, r.held, r.busy, r.healthy_ms, r.need_ms);
            if d.is_ok() {
                r.busy = true;
                r.approved = Some((by.to_string(), role.to_string()));
            }
            d.map(|()| r.healthy_ms)
        };
        let mut s = shared.lock().unwrap();
        let t = link::now_ms(&s);
        match decided {
            Ok(healthy_ms) => {
                s.events
                    .push(json!({"kind": "return_approved", "t_ms": t, "site": site,
                    "node": self.node, "by": by, "role": role, "healthy_ms": healthy_ms}));
                return_audit(
                    &mut s,
                    t,
                    &self.node,
                    site,
                    by,
                    role,
                    Decision::Allow,
                    &[],
                    &format!(
                        "return of {site}'s sensors from {} approved by {by} ({role}); the \
                         site's edge healthy for {healthy_ms} ms",
                        self.node
                    ),
                );
                Ok(json!({"approved": true, "by": by, "healthy_ms": healthy_ms}))
            }
            Err(e) => {
                s.events
                    .push(json!({"kind": "return_refused", "t_ms": t, "site": site,
                    "node": self.node, "by": by, "role": role, "reason": e.code(),
                    "detail": e.to_string()}));
                return_audit(
                    &mut s,
                    t,
                    &self.node,
                    site,
                    by,
                    role,
                    Decision::Deny,
                    &[e.code()],
                    &format!("return of {site}'s sensors refused: {e}"),
                );
                Err(format!("{}: {e}", e.code()))
            }
        }
    }

    pub fn status_json(&self) -> Value {
        let mut v = self.status.lock().unwrap().clone();
        v["node"] = json!(self.node);
        v["site"] = json!(self.cfg.site_id);
        v["rank"] = json!(self.rank);
        v["beacon_port"] = json!(self.port);
        v["neighbours"] = json!(self.cfg.neighbours);
        v["route_owner"] = json!(self.route.owner().ok().flatten());
        v
    }
}

fn refuse(
    shared: &Arc<Mutex<link::Shared>>,
    node: &str,
    site: &str,
    code: &str,
    why: &str,
) -> String {
    let mut s = shared.lock().unwrap();
    let t = link::now_ms(&s);
    s.events.push(
        json!({"kind": "rehome_refused", "t_ms": t, "node": node, "site": site,
        "reason": code, "detail": why}),
    );
    rehome_audit(
        &mut s,
        t,
        node,
        site,
        Decision::Deny,
        &[code],
        &format!("{node} will never take {site}'s feeds: {why}"),
    );
    format!("{code}: {why}")
}

/// Starts watching a site as one of its neighbours. The site's configuration must verify with
/// the configuration key (`NAD_MODE_KEY`, as OP-1) and name this node; otherwise this node
/// refuses, audits it, and never takes the site's feeds.
pub fn watch_start(
    shared: Arc<Mutex<link::Shared>>,
    started: Instant,
    req: &Value,
) -> Result<Watch, String> {
    let node = s_of(req, "node")?;
    let site = s_of(req, "site")?;
    let cfg = match nexus_rehome::load(
        req.get("config").and_then(Value::as_str),
        std::env::var("NAD_MODE_KEY").ok().as_deref(),
        &site,
    )
    .and_then(|c| c.listed(&node).map(|r| (c, r)))
    {
        Ok(x) => x,
        Err(e) => return Err(refuse(&shared, &node, &site, e.code(), &e.to_string())),
    };
    let (cfg, rank) = cfg;
    let route = FeedRoute::new(s_of(req, "route_file")?);
    let num = |k: &str, d: u64| req.get(k).and_then(Value::as_u64).unwrap_or(d);
    let b = DetectorConfig::BLUEPRINT;
    let dcfg = DetectorConfig {
        interval_ms: num("interval_ms", b.interval_ms).max(1),
        misses: num("misses", u64::from(b.misses)).max(1) as u32,
        grace_ms: num("grace_ms", b.grace_ms),
    };
    // RH-3: Q2's 60 s and the confirmation window; shorter only in harness tests.
    let stable_ms = num("return_stable_ms", RETURN_STABLE_MS);
    let confirm_ms = num("return_confirm_ms", RETURN_CONFIRM_MS);
    let generate = req.get("generate").and_then(Value::as_bool) == Some(true);
    let mac = open_mac(&shared, &label_of(req, &site), generate)?;
    let mode = shared.lock().unwrap().mode;
    let core = core_link(req, &node, &mac, mode)?;
    let port = num("beacon_port", 0);
    let sock = UdpSocket::bind(("127.0.0.1", port as u16))
        .map_err(|e| format!("beacon port {port}: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(5)))
        .map_err(|e| e.to_string())?;
    let port = sock.local_addr().map_err(|e| e.to_string())?.port();
    let status = Arc::new(Mutex::new(
        json!({"lost": null, "rehomed": null, "stood_back": null, "decision": null,
        "site_tracks": null, "beacons": 0, "refused_beacons": 0, "phase": "watching",
        "return": null, "returned": null}),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let ret = Arc::new(Mutex::new(ReturnSlot::default()));
    let w = Watch {
        node: node.clone(),
        cfg: cfg.clone(),
        rank,
        port,
        route: route.clone(),
        status: status.clone(),
        stop: stop.clone(),
        ret: ret.clone(),
    };
    {
        let mut s = shared.lock().unwrap();
        let t = link::now_ms(&s);
        s.events.push(
            json!({"kind": "rehome_watching", "t_ms": t, "node": node, "site": site,
            "rank": rank, "neighbours": cfg.neighbours, "set_by": cfg.set_by,
            "tells_core": core.is_some(), "witness": cfg.witness.as_str()}),
        );
    }
    // RH-5: the core's statements arrive on their own thread and wait in the inbox; the watch
    // opens them with this node's keys (in its own key store session).
    let inbox: Inbox = Arc::default();
    let listener = match (&core, cfg.witness) {
        (Some(c), WitnessRule::Core) => {
            let q = inbox.clone();
            match nexus_uplink::Listener::start(
                &c.bus,
                &nexus_track_link::witness_subject(&node),
                move |subject, payload| {
                    let rx = started.elapsed().as_millis() as u64;
                    let mut g = q.lock().unwrap();
                    if g.len() < 64 {
                        g.push((subject, payload, rx));
                    }
                },
            ) {
                Ok(l) => Some(l),
                Err(e) => {
                    let mut s = shared.lock().unwrap();
                    let t = link::now_ms(&s);
                    s.events
                        .push(json!({"kind": "rehome_witness_unheard", "t_ms": t,
                        "site": site, "node": node, "error": e.to_string()}));
                    None
                }
            }
        }
        _ => None,
    };
    std::thread::spawn(move || {
        let run = Run {
            shared,
            started,
            node,
            cfg,
            rank,
            route,
            status,
            ret,
            stable_ms,
            confirm_ms,
            core,
            inbox,
            _listener: listener,
            seen: Mutex::new(nexus_track_link::WitnessSeen::default()),
            latest: Mutex::new(None),
            refused_witness_ms: Mutex::new(None),
            evidence: Mutex::new(None),
        };
        run.watch(sock, mac, dcfg, stop);
    });
    Ok(w)
}

/// RH-5: the core's statements as they arrived (subject, envelope, when), not yet opened.
type Inbox = Arc<Mutex<Vec<(String, Vec<u8>, u64)>>>;

struct Run {
    shared: Arc<Mutex<link::Shared>>,
    started: Instant,
    node: String,
    cfg: SiteConfig,
    rank: usize,
    route: FeedRoute,
    status: Arc<Mutex<Value>>,
    ret: Arc<Mutex<ReturnSlot>>,
    stable_ms: u64,
    confirm_ms: u64,
    core: Option<CoreLink>,
    /// RH-5: the core's statements as they arrived (subject, envelope, when), not yet opened.
    inbox: Inbox,
    _listener: Option<nexus_uplink::Listener>,
    seen: Mutex<nexus_track_link::WitnessSeen>,
    /// The latest statement about this site that opened, and when it arrived.
    latest: Mutex<Option<(Witness, u64)>>,
    refused_witness_ms: Mutex<Option<u64>>,
    /// Both witnesses' evidence for this decision, for the decision's log and audit.
    evidence: Mutex<Option<Value>>,
}

/// What `take` did: RH-4's note for the core, and RH-3's sensors it added (when it took the
/// feeds).
#[derive(Default)]
struct Taken {
    note: Option<Note>,
    added: Option<Vec<nexus_ingest::SensorId>>,
}

/// How a phase after the loss ended.
enum After {
    /// Watch the site again.
    Rearm,
    /// The watch was stopped.
    Stop,
}

impl Run {
    fn now(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn watch(&self, sock: UdpSocket, mac: StoreMac, dcfg: DetectorConfig, stop: Arc<AtomicBool>) {
        let mut refused_event_ms: Option<u64> = None;
        loop {
            let mut w = SiteWatch::new(&self.cfg, dcfg);
            let lost = loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                self.beacon(&sock, &mac, &mut refused_event_ms, &mut |hb, rx| {
                    let v = w.on_beacon(hb, rx).map_err(|r| r.code());
                    self.status.lock().unwrap()["site_tracks"] = json!(w.site_tracks());
                    v
                });
                self.drain_witness(&mac);
                if let Some(l) = w.poll(self.now()) {
                    break l;
                }
            };
            self.on_lost(&lost);
            // RH-5: the second witness. Without it, nothing is taken: this neighbour waits for
            // the site to be healthy again (as one that declined, RH-3), then watches it again.
            let Some(base) = self.await_witness(&lost, &mac, &stop) else {
                let mut h = SiteHealth::new(&self.cfg, dcfg, self.stable_ms, &w.last_seqs());
                if matches!(self.wait_back(&sock, &mac, &mut h, &stop), After::Stop) {
                    return;
                }
                self.rearmed();
                continue;
            };
            // Rank 1 at once; a lower rank leaves the ones above it the hold-off first, unless
            // every one of them has already declined (RH-2: no waiting on a neighbour that said
            // no). RH-5: the hold-off counts from when both witnesses agreed.
            while !may_claim_now(&self.cfg, self.rank, base, self.now(), |n| {
                self.route.declined(n)
            }) {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            let taken = self.take(&lost);
            // RH-4: tell the core (outside the tracking lock).
            if let Some(note) = &taken.note {
                self.tell_core(note, &mac, &stop);
            }
            // RH-3: from now on, the site's health (a beacon must be newer than any before).
            let mut h = SiteHealth::new(&self.cfg, dcfg, self.stable_ms, &w.last_seqs());
            let after = match taken.added {
                Some(added) => self.hold(&sock, &mac, &mut h, &stop, &added),
                None => self.wait_back(&sock, &mac, &mut h, &stop),
            };
            if matches!(after, After::Stop) {
                return;
            }
            self.rearmed();
        }
    }

    /// RH-3: the watch starts again (after a return, or after waiting out a loss it did not take).
    fn rearmed(&self) {
        let t = self.now();
        {
            let mut st = self.status.lock().unwrap();
            st["phase"] = json!("watching");
            st["return"] = json!(null);
        }
        let mut s = self.shared.lock().unwrap();
        s.events.push(
            json!({"kind": "rehome_watching", "t_ms": t, "node": self.node,
        "site": self.cfg.site_id, "rank": self.rank, "neighbours": self.cfg.neighbours,
        "set_by": self.cfg.set_by, "again": true}),
        );
    }

    /// Reads one beacon (or times out after 5 ms) and gives it to `accept` once its tag is
    /// checked. Counts accepted and refused beacons; a refusal raises at most one event a
    /// minute.
    fn beacon(
        &self,
        sock: &UdpSocket,
        mac: &StoreMac,
        refused_event_ms: &mut Option<u64>,
        accept: &mut dyn FnMut(&Heartbeat, u64) -> Result<(), &'static str>,
    ) {
        let mut buf = [0u8; 512];
        let Ok((n, _)) = sock.recv_from(&mut buf) else {
            return;
        };
        let rx = self.now();
        let verdict = match Heartbeat::decode(&buf[..n], mac) {
            Ok(Ok(hb)) => accept(&hb, rx),
            Ok(Err(r)) => Err(r.code()),
            Err(_) => Err("BEACON_KEY_STORE"),
        };
        let key = if verdict.is_ok() {
            "beacons"
        } else {
            "refused_beacons"
        };
        {
            let mut st = self.status.lock().unwrap();
            st[key] = json!(st[key].as_u64().unwrap_or(0) + 1);
        }
        if let Err(code) = verdict {
            if refused_event_ms.is_none_or(|t| rx >= t + REFUSED_EVENT_EVERY_MS) {
                *refused_event_ms = Some(rx);
                let mut s = self.shared.lock().unwrap();
                s.events
                    .push(json!({"kind": "rehome_beacon_refused", "t_ms": rx,
                    "site": self.cfg.site_id, "reason": code}));
            }
        }
    }

    /// Reads beacons into `h` and updates the status. Returns whether the site is healthy.
    fn health_step(
        &self,
        sock: &UdpSocket,
        mac: &StoreMac,
        h: &mut SiteHealth,
        refused: &mut Option<u64>,
    ) -> (bool, u64) {
        self.beacon(sock, mac, refused, &mut |hb, rx| {
            h.on_beacon(hb, rx).map_err(|r| r.code())
        });
        let now = self.now();
        let healthy = h.poll(now);
        let (ms, ready) = (h.healthy_ms(now), h.ready(now));
        {
            let mut r = self.ret.lock().unwrap();
            r.healthy_ms = ms;
            r.need_ms = h.stable_ms();
        }
        self.status.lock().unwrap()["return"] = json!({"healthy": healthy, "healthy_ms": ms,
            "ready": ready, "need_ms": h.stable_ms(), "site_tracks": h.tracks(now)});
        (healthy, now)
    }

    /// RH-3: this neighbour holds the site's feeds. It watches the site's health, says when
    /// a return may be approved, and carries out an approved return.
    fn hold(
        &self,
        sock: &UdpSocket,
        mac: &StoreMac,
        h: &mut SiteHealth,
        stop: &AtomicBool,
        added: &[nexus_ingest::SensorId],
    ) -> After {
        {
            let mut r = self.ret.lock().unwrap();
            *r = ReturnSlot {
                held: true,
                need_ms: h.stable_ms(),
                ..ReturnSlot::default()
            };
        }
        self.status.lock().unwrap()["phase"] = json!("holding");
        let site = &self.cfg.site_id;
        let mut refused = None;
        let mut announced = false;
        loop {
            if stop.load(Ordering::Relaxed) {
                return After::Stop;
            }
            // One time for the check, the shared figures and the event.
            let (_, now) = self.health_step(sock, mac, h, &mut refused);
            let ready = h.ready(now);
            if ready != announced {
                announced = ready;
                let kind = if ready {
                    "return_ready"
                } else {
                    "return_not_ready"
                };
                let mut s = self.shared.lock().unwrap();
                s.events
                    .push(json!({"kind": kind, "t_ms": now, "site": site,
                    "node": self.node, "healthy_ms": h.healthy_ms(now),
                    "need_ms": h.stable_ms()}));
            }
            let approved = self.ret.lock().unwrap().approved.take();
            let Some((by, role)) = approved else {
                continue;
            };
            let done = self.give_back(sock, mac, h, stop, added, &by, &role);
            let mut r = self.ret.lock().unwrap();
            r.busy = false;
            if done {
                r.held = false;
                return After::Rearm;
            }
            drop(r);
            announced = false;
            self.status.lock().unwrap()["phase"] = json!("holding");
        }
    }

    /// RH-3: the approved return. Returns true when the site carries its own feeds again;
    /// false when the feeds stayed (or came back) here.
    #[allow(clippy::too_many_arguments)]
    fn give_back(
        &self,
        sock: &UdpSocket,
        mac: &StoreMac,
        h: &mut SiteHealth,
        stop: &AtomicBool,
        added: &[nexus_ingest::SensorId],
        by: &str,
        role: &str,
    ) -> bool {
        let site = &self.cfg.site_id;
        self.status.lock().unwrap()["phase"] = json!("returning");
        let mut refused = None;
        // The edge must still be healthy as the route moves.
        if !self.health_step(sock, mac, h, &mut refused).0 {
            self.aborted(by, role, "before_switch", true);
            return false;
        }
        if let Err(e) = self.route.release(&self.cfg, &self.node) {
            let t = self.now();
            let mut s = self.shared.lock().unwrap();
            s.events
                .push(json!({"kind": "return_aborted", "t_ms": t, "site": site,
                "node": self.node, "by": by, "phase": "switch", "reason": e.code(),
                "detail": e.to_string(), "feeds": "neighbour"}));
            return false;
        }
        let switched = self.now();
        {
            let mut s = self.shared.lock().unwrap();
            // The feeds now go home, so this edge stops watching the sensors it added (they
            // would be reported silent here). Their bindings stay until the return is done.
            for id in added {
                s.ingest.remove_sensor(*id);
            }
            s.events.push(
                json!({"kind": "return_switched", "t_ms": switched, "site": site,
                "node": self.node, "by": by, "path": "primary"}),
            );
        }
        // Make before break: this edge keeps the site's sensors bound until the site has
        // stayed healthy with its feeds for the confirmation window.
        while self.now().saturating_sub(switched) < self.confirm_ms {
            if stop.load(Ordering::Relaxed) {
                return false;
            }
            if !self.health_step(sock, mac, h, &mut refused).0 {
                // Registered again before the route comes back, under the tracking lock, so
                // the first datagram back finds its sensor (as RH-1's take).
                let back = {
                    let mut s = self.shared.lock().unwrap();
                    let t = link::now_ms(&s);
                    for x in self.cfg.sensors.iter() {
                        let sensor = self.sensor_of(x);
                        if added.contains(&sensor.id) {
                            let _ = s.ingest.add_sensor(sensor, t);
                        }
                    }
                    self.route.claim(&self.cfg, &self.node).is_ok()
                };
                self.aborted(by, role, "during_return", back);
                return false;
            }
        }
        let t = self.now();
        let tracks = h.tracks(t);
        let mut s = self.shared.lock().unwrap();
        let mut sensors = Vec::new();
        for x in &self.cfg.sensors {
            let id = nexus_ingest::SensorId {
                sac: x.sac,
                sic: x.sic,
            };
            s.feeds.unbind(id);
            sensors.push(id.to_string());
        }
        let msg = format!(
            "Site {site}'s {} sensors returned home from {}, approved by {by} ({role}); the \
             site's edge was healthy for {} ms and carried its feeds for {} ms with no break",
            sensors.len(),
            self.node,
            h.healthy_ms(t),
            t.saturating_sub(switched)
        );
        s.events
            .push(json!({"kind": "sensors_returned", "t_ms": t, "site": site,
            "neighbor": self.node, "approved_by": by, "role": role, "sensors": sensors,
            "switched_at_ms": switched, "confirm_ms": self.confirm_ms, "site_tracks": tracks}));
        s.events.push(
            json!({"kind": "alert", "t_ms": t, "level": "ADVISORY", "priority": "P3",
            "audience": P1_AUDIENCE, "message": msg}),
        );
        return_audit(
            &mut s,
            t,
            &self.node,
            site,
            by,
            role,
            Decision::Allow,
            &[],
            &msg,
        );
        drop(s);
        {
            let mut st = self.status.lock().unwrap();
            st["rehomed"] = json!(null);
            st["returned"] = json!({"at_ms": t, "by": by, "switched_at_ms": switched});
        }
        true
    }

    /// RH-3: the edge dropped before or during the return. The feeds stay here (`back`: the
    /// route is held here again); otherwise nobody holds them and CORE-6 sees the gap.
    fn aborted(&self, by: &str, role: &str, phase: &str, back: bool) {
        let site = &self.cfg.site_id;
        let t = self.now();
        self.status.lock().unwrap()["return_aborted"] = json!({"t_ms": t, "phase": phase,
            "feeds": if back { "neighbour" } else { "none" }});
        let mut s = self.shared.lock().unwrap();
        s.events
            .push(json!({"kind": "return_aborted", "t_ms": t, "site": site,
            "node": self.node, "by": by, "phase": phase, "reason": "RETURN_EDGE_DROPPED",
            "feeds": if back { "neighbour" } else { "none" }}));
        let (level, priority, msg) = if back {
            (
                "CAUTION",
                "P3",
                format!(
                    "Return of site {site}'s sensors (approved by {by}) \
                stopped: the site's edge dropped {}; the feeds stay on {}",
                    phase.replace('_', " "),
                    self.node
                ),
            )
        } else {
            (
                "WARNING",
                "P1",
                format!(
                    "Return of site {site}'s sensors (approved by {by}) \
                stopped: the site's edge dropped during the return and {} could not take the \
                feeds back",
                    self.node
                ),
            )
        };
        s.events.push(
            json!({"kind": "alert", "t_ms": t, "level": level, "priority": priority,
            "audience": P1_AUDIENCE, "message": msg.clone()}),
        );
        return_audit(
            &mut s,
            t,
            &self.node,
            site,
            by,
            role,
            Decision::Deny,
            &["RETURN_EDGE_DROPPED"],
            &msg,
        );
    }

    /// RH-3: this neighbour does not hold the feeds (it declined, or stood back). Once nobody
    /// holds them and the site has been healthy for the stable period (and the route has been
    /// free for a confirmation window), it clears RH-2's markers and watches the site again.
    fn wait_back(
        &self,
        sock: &UdpSocket,
        mac: &StoreMac,
        h: &mut SiteHealth,
        stop: &AtomicBool,
    ) -> After {
        self.status.lock().unwrap()["phase"] = json!("waiting_back");
        let mut refused = None;
        let mut free_since: Option<u64> = None;
        loop {
            if stop.load(Ordering::Relaxed) {
                return After::Stop;
            }
            self.health_step(sock, mac, h, &mut refused);
            let now = self.now();
            free_since = match self.route.owner() {
                Ok(None) => Some(free_since.unwrap_or(now)),
                _ => None,
            };
            let free = free_since.is_some_and(|f| now.saturating_sub(f) > self.confirm_ms);
            if free && h.ready(now) {
                if let Ok(n) = self.route.clear_marks(&self.cfg) {
                    if n > 0 {
                        let mut s = self.shared.lock().unwrap();
                        s.events
                            .push(json!({"kind": "rehome_declines_cleared", "t_ms": now,
                            "site": self.cfg.site_id, "node": self.node, "cleared": n}));
                    }
                }
                return After::Rearm;
            }
        }
    }

    /// RH-5: opens the core's statements that have arrived. A statement that does not open
    /// (forged, another node's, replayed, too old) says nothing: counted, and an event at most
    /// once a minute.
    fn drain_witness(&self, mac: &StoreMac) {
        let items = std::mem::take(&mut *self.inbox.lock().unwrap());
        let Some(core) = &self.core else {
            return;
        };
        for (subject, payload, rx) in items {
            let epoch = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let opened = {
                let store = mac.store.lock().unwrap();
                nexus_track_link::open_witness(
                    &store,
                    &core.keys,
                    &subject,
                    &payload,
                    epoch,
                    &mut self.seen.lock().unwrap(),
                )
            };
            let read = opened
                .map_err(|r| r.code())
                .and_then(|v| Witness::from_json(&v).ok_or("WITNESS_MALFORMED"));
            match read {
                Ok(w) if w.site == self.cfg.site_id => {
                    self.status.lock().unwrap()["core_says"] =
                        json!({"state": w.says.as_str(), "silent_ms": w.silent_ms, "rx_ms": rx});
                    *self.latest.lock().unwrap() = Some((w, rx));
                }
                Ok(_) => {} // about another site this node watches elsewhere
                Err(code) => {
                    {
                        let mut st = self.status.lock().unwrap();
                        st["refused_witness"] =
                            json!(st["refused_witness"].as_u64().unwrap_or(0) + 1);
                    }
                    let mut last = self.refused_witness_ms.lock().unwrap();
                    if last.is_none_or(|t| rx >= t + REFUSED_EVENT_EVERY_MS) {
                        *last = Some(rx);
                        let mut s = self.shared.lock().unwrap();
                        s.events
                            .push(json!({"kind": "rehome_witness_refused", "t_ms": rx,
                            "site": self.cfg.site_id, "reason": code}));
                    }
                }
            }
        }
    }

    /// RH-5: after the beacons said the site is lost, waits for the core. Returns when both
    /// agreed (the time to count the hold-off from), or `None` when nothing may be taken.
    fn await_witness(&self, lost: &SiteLost, mac: &StoreMac, stop: &AtomicBool) -> Option<u64> {
        let site = &self.cfg.site_id;
        let beacons = json!({"says": "LOST", "at_ms": lost.at_ms, "observed_ms": lost.observed_ms,
            "hosts": lost.hosts.iter().map(|(h, c)| json!({"host": h, "cause": c.code()}))
                .collect::<Vec<_>>()});
        if self.cfg.witness == WitnessRule::None {
            *self.evidence.lock().unwrap() = Some(json!({"witness": "none", "beacons": beacons}));
            let mut s = self.shared.lock().unwrap();
            s.events
                .push(json!({"kind": "rehome_witnesses", "t_ms": lost.observed_ms,
                "site": site, "node": self.node, "witness": "none", "verdict": "BEACONS_ONLY",
                "beacons": beacons, "core": null}));
            return Some(lost.observed_ms);
        }
        let judged = loop {
            if stop.load(Ordering::Relaxed) {
                return None;
            }
            self.drain_witness(mac);
            let now = self.now();
            let latest = self.latest.lock().unwrap().clone();
            let j = judge_witness(
                lost.observed_ms,
                now,
                latest.as_ref().map(|(w, rx)| (w, *rx)),
            );
            if j != Judged::Wait {
                break (j, latest, now);
            }
            std::thread::sleep(Duration::from_millis(2));
        };
        let (j, latest, now) = judged;
        let core = latest.as_ref().map_or(json!(null), |(w, rx)| {
            json!({"says": w.says.as_str(), "silent_ms": w.silent_ms, "rx_ms": rx,
                   "age_ms": now.saturating_sub(*rx)})
        });
        let evidence = json!({"witness": "core", "verdict": j.code(), "beacons": beacons,
            "core": core, "waited_ms": now.saturating_sub(lost.observed_ms)});
        *self.evidence.lock().unwrap() = Some(evidence.clone());
        let mut s = self.shared.lock().unwrap();
        let t = link::now_ms(&s);
        let mut ev = evidence.clone();
        ev["kind"] = json!("rehome_witnesses");
        ev["t_ms"] = json!(t);
        ev["site"] = json!(site);
        ev["node"] = json!(self.node);
        s.events.push(ev);
        let hosts = self.cfg.hosts.join(", ");
        let (level, why) = match &j {
            Judged::Agree { at_ms, .. } => return Some(*at_ms),
            Judged::Wait => unreachable!("the loop above ends only on a decision"),
            Judged::SiteLiveAtCore { silent_ms } => (
                "ADVISORY",
                format!(
                    "the link between site {site} ({hosts}) and neighbour {} appears cut: {} \
                     lost the site's beacons, but the core still hears the site (last {silent_ms} \
                     ms ago); {} does not take its feeds",
                    self.node, self.node, self.node
                ),
            ),
            Judged::Missing => (
                "CAUTION",
                format!(
                    "{} lost site {site}'s beacons but has no current word from the core (the \
                     second witness); it does not take the site's feeds. If the site is gone, \
                     the core declares its sector NO COVERAGE",
                    self.node
                ),
            ),
        };
        self.status.lock().unwrap()["not_taken"] = json!({"reason": j.code(), "t_ms": t});
        s.events
            .push(json!({"kind": "rehome_not_taken", "t_ms": t, "site": site,
            "node": self.node, "rank": self.rank, "reason": j.code()}));
        s.events.push(
            json!({"kind": "alert", "t_ms": t, "level": level, "priority": "P3",
            "code": j.code(), "audience": P1_AUDIENCE, "message": why.clone()}),
        );
        rehome_audit(
            &mut s,
            t,
            &self.node,
            site,
            Decision::Deny,
            &["SITE_EDGES_LOST", j.code()],
            &format!("{why}; witnesses: {evidence}"),
        );
        None
    }

    /// RH-4: the note goes to the core inside a sealed batch of this node's own (N-4), never
    /// while holding the tracking lock. Retried until the bus confirms it or NOTE_SEND_FOR_MS.
    fn tell_core(&self, note: &Note, mac: &StoreMac, stop: &AtomicBool) {
        let site = &self.cfg.site_id;
        let Some(core) = &self.core else {
            let mut s = self.shared.lock().unwrap();
            let t = link::now_ms(&s);
            s.events.push(
                json!({"kind": "rehome_note_not_sent", "t_ms": t, "site": site,
                "note": note.kind.as_str(), "reason": "NO_CORE_LINK"}),
            );
            return;
        };
        let start = self.now();
        let mut attempts = 0u32;
        let mut last_error = String::new();
        let mut sender: Option<Sender> = None;
        while !stop.load(Ordering::Relaxed) {
            attempts += 1;
            if sender.is_none() {
                match Sender::connect(&core.bus, &self.node) {
                    Ok(x) => sender = Some(x),
                    Err(e) => last_error = e.to_string(),
                }
            }
            if let Some(x) = sender.as_mut() {
                let batch_id = link::uuid_v7();
                let sent = match mac.store.lock() {
                    Ok(store) => x.send_notes(
                        &store,
                        &core.keys,
                        &batch_id,
                        Vec::new(),
                        vec![note.to_json()],
                    ),
                    Err(_) => Err(nexus_uplink::UplinkError::Seal(
                        "key store lock poisoned".into(),
                    )),
                };
                match sent {
                    Ok(()) => {
                        let mut s = self.shared.lock().unwrap();
                        let t = link::now_ms(&s);
                        s.events.push(json!({"kind": "rehome_note_sent", "t_ms": t,
                            "site": site, "node": self.node, "note": note.kind.as_str(),
                            "batch_id": batch_id, "attempts": attempts,
                            "ms": t.saturating_sub(start)}));
                        return;
                    }
                    Err(e) => {
                        last_error = e.to_string();
                        sender = None;
                    }
                }
            }
            if self.now().saturating_sub(start) >= NOTE_SEND_FOR_MS {
                break;
            }
            std::thread::sleep(Duration::from_millis(NOTE_RETRY_MS));
        }
        let mut s = self.shared.lock().unwrap();
        let t = link::now_ms(&s);
        s.events.push(
            json!({"kind": "rehome_note_unsent", "t_ms": t, "site": site,
            "node": self.node, "note": note.kind.as_str(), "attempts": attempts,
            "error": last_error}),
        );
        s.events.push(
            json!({"kind": "alert", "t_ms": t, "level": "CAUTION", "priority": "P3",
            "message": format!("{} could not tell the core that {site}: {} ({last_error}); \
                the core relies on its own deadline for that sector", self.node,
                note.kind.as_str())}),
        );
    }

    fn on_lost(&self, l: &SiteLost) {
        let hosts: Vec<Value> = l
            .hosts
            .iter()
            .map(|(h, c)| json!({"host": h, "cause": c.code()}))
            .collect();
        self.status.lock().unwrap()["lost"] = json!({"at_ms": l.at_ms,
            "observed_ms": l.observed_ms, "hosts": hosts, "site_tracks": l.tracks});
        let mut s = self.shared.lock().unwrap();
        s.events
            .push(json!({"kind": "site_edges_lost", "t_ms": l.observed_ms,
            "site": self.cfg.site_id, "at_ms": l.at_ms, "hosts": hosts, "neighbor": self.node,
            "rank": self.rank, "site_tracks": l.tracks}));
    }

    /// Registers the site's signed sensors here, or nothing: a sensor that clashes with one
    /// this edge already has, or a source already bound, stops the whole move (fail closed).
    /// One of the site's signed sensors, as this edge's ingest registers it.
    fn sensor_of(&self, x: &nexus_rehome::SiteSensor) -> nexus_ingest::Sensor {
        nexus_ingest::Sensor {
            id: nexus_ingest::SensorId {
                sac: x.sac,
                sic: x.sic,
            },
            kind: match x.kind {
                Kind::Radar => nexus_ingest::SensorKind::Radar,
                Kind::Adsb => nexus_ingest::SensorKind::Adsb,
            },
            name: format!("{} ({})", x.name, self.cfg.site_id),
            lat: x.lat,
            lon: x.lon,
        }
    }

    fn prepare(&self, s: &mut link::Shared, t: u64) -> Result<Vec<nexus_ingest::SensorId>, String> {
        let bound: std::collections::BTreeSet<SocketAddr> =
            s.feeds.bound().map(|(a, _)| *a).collect();
        if let Some(x) = self.cfg.sensors.iter().find(|x| bound.contains(&x.source)) {
            return Err(format!("source {} is already bound here", x.source));
        }
        let mut added = Vec::new();
        for x in &self.cfg.sensors {
            let sensor = self.sensor_of(x);
            let id = sensor.id;
            if s.ingest.add_sensor(sensor, t)? {
                added.push(id);
            }
        }
        Ok(added)
    }

    /// Takes the feeds, or declines. RH-4: the note for the core, if this node has one to
    /// send; RH-3: the sensors it added when it took the feeds (removed again when they go
    /// home).
    fn take(&self, lost: &SiteLost) -> Taken {
        let site = self.cfg.site_id.clone();
        // All under the tracking lock: the feed route moves while it is held, so the first
        // datagram on the new path waits for it and finds its source already bound.
        let mut s = self.shared.lock().unwrap();
        let t = link::now_ms(&s);
        // RH-2: room for all of the site's tracks, or take none. Own tracks are counted as
        // they are held now (SC-1's measure) and never dropped to make room.
        let room = Room::new(s.tracker.len(), lost.tracks, link::RATED_TRACKS);
        let decision = if room.fits() { "CLAIM" } else { "DECLINE" };
        s.events
            .push(json!({"kind": "rehome_decision", "t_ms": t, "site": site,
            "node": self.node, "rank": self.rank, "decision": decision, "reason": room.code(),
            "own_tracks": room.own, "incoming_tracks": room.incoming, "limit": room.limit,
            "total": room.total(), "sum": room.sum()}));
        self.status.lock().unwrap()["decision"] = json!({"decision": decision,
            "reason": room.code(), "own_tracks": room.own, "incoming_tracks": room.incoming,
            "limit": room.limit, "t_ms": t});
        if !room.fits() {
            let note = self.decline(&mut s, t, &room);
            return Taken { note, added: None };
        }
        let added = match self.prepare(&mut s, t) {
            Ok(a) => a,
            Err(why) => {
                drop(s);
                self.failed(t, "REHOME_SENSOR_CONFLICT", &why);
                return Taken::default();
            }
        };
        match self.route.claim(&self.cfg, &self.node) {
            Ok(()) => {}
            Err(RouteError::Taken(owner)) => {
                // RH-3: a neighbour that did not take the feeds keeps none of the site's
                // sensors (they would only be reported silent here).
                for id in &added {
                    s.ingest.remove_sensor(*id);
                }
                self.status.lock().unwrap()["stood_back"] = json!({"owner": owner, "t_ms": t});
                s.events
                    .push(json!({"kind": "rehome_stood_back", "t_ms": t, "site": site,
                    "node": self.node, "rank": self.rank, "owner": owner}));
                return Taken::default();
            }
            Err(e) => {
                for id in &added {
                    s.ingest.remove_sensor(*id);
                }
                drop(s);
                self.failed(t, e.code(), &e.to_string());
                return Taken::default();
            }
        }
        let mut sensors = Vec::new();
        for x in &self.cfg.sensors {
            let id = nexus_ingest::SensorId {
                sac: x.sac,
                sic: x.sic,
            };
            // Checked free in `prepare`, under the same lock.
            if let Err(e) = s.feeds.bind(id, x.source) {
                drop(s);
                self.failed(t, "REHOME_BIND_FAILED", &e.to_string());
                return Taken::default();
            }
            sensors.push(id.to_string());
        }
        self.status.lock().unwrap()["rehomed"] = json!({"at_ms": t, "sensors": sensors});
        let witnesses = self.evidence.lock().unwrap().clone().unwrap_or(json!(null));
        let msg = format!(
            "Site {site} lost both edge hosts; its {} sensors re-homed to {} (neighbour {} of {}) \
             over the secondary feed path, {} ms after the site was lost; room: {}; witnesses: {}",
            sensors.len(),
            self.node,
            self.rank,
            self.cfg.neighbours.len(),
            t.saturating_sub(lost.at_ms),
            room.sum(),
            witnesses
        );
        s.events.push(
            json!({"kind": "sensors_rehomed", "t_ms": t, "at_ms": t, "site": site,
            "neighbor": self.node, "rank": self.rank, "path": "secondary", "sensors": sensors,
            "lost_at_ms": lost.at_ms, "own_tracks": room.own,
            "incoming_tracks": room.incoming, "limit": room.limit, "witnesses": witnesses}),
        );
        s.events.push(
            json!({"kind": "alert", "t_ms": t, "level": "WARNING", "priority": "P1",
            "audience": P1_AUDIENCE, "message": msg}),
        );
        rehome_audit(
            &mut s,
            t,
            &self.node,
            &site,
            Decision::Allow,
            &["SITE_EDGES_LOST"],
            &msg,
        );
        Taken {
            note: Some(Note::new(NoteKind::SensorsRehomed, &site)),
            added: Some(added),
        }
    }

    /// RH-2: no room (or the site's load unknown): nothing registered, nothing bound, no own
    /// track touched. The decline is written next to the feed route so the next neighbour goes
    /// at once. When every signed neighbour has declined, one of them says nobody will take the
    /// site, and CORE-6 marks the sector NO COVERAGE.
    fn decline(&self, s: &mut link::Shared, t: u64, room: &Room) -> Option<Note> {
        let site = &self.cfg.site_id;
        let why = room.sum();
        let written = self.route.decline(&self.cfg, &self.node, &why);
        rehome_audit(
            s,
            t,
            &self.node,
            site,
            Decision::Deny,
            &["SITE_EDGES_LOST", room.code()],
            &format!(
                "{} (neighbour {} of {}) takes none of {site}'s sensors: {why}; its own tracks \
                 are kept",
                self.node,
                self.rank,
                self.cfg.neighbours.len()
            ),
        );
        if let Err(e) = written {
            // The next neighbour then waits its hold-off as in RH-1: slower, never wrong.
            s.events.push(
                json!({"kind": "rehome_decline_unrecorded", "t_ms": t, "site": site,
                "node": self.node, "reason": e.code(), "detail": e.to_string()}),
            );
            return None;
        }
        if self.route.first_to_see_none(&self.cfg) {
            s.events
                .push(json!({"kind": "rehome_no_neighbour_room", "t_ms": t,
                "site": site, "neighbours": self.cfg.neighbours, "reported_by": self.node}));
            s.events
                .push(json!({"kind": "alert", "t_ms": t, "level": "WARNING",
                "priority": "P1", "audience": P1_AUDIENCE,
                "message": format!("Site {site} lost both edge hosts and no signed neighbour \
                    has room for its tracks (all {} declined; {}: {why}); nobody takes its \
                    sensors, so its sector shows NO COVERAGE", self.cfg.neighbours.len(),
                    self.node)}));
            return Some(Note::new(NoteKind::NoNeighbourRoom, site));
        }
        None
    }

    fn failed(&self, t: u64, code: &str, why: &str) {
        let site = &self.cfg.site_id;
        self.status.lock().unwrap()["failed"] = json!({"reason": code, "t_ms": t});
        let mut s = self.shared.lock().unwrap();
        s.events
            .push(json!({"kind": "rehome_failed", "t_ms": t, "site": site,
            "node": self.node, "reason": code, "detail": why}));
        s.events.push(json!({"kind": "alert", "t_ms": t, "level": "WARNING", "priority": "P1",
            "audience": P1_AUDIENCE,
            "message": format!("Site {site} lost both edge hosts; {} could not take its sensors: {why}", self.node)}));
        rehome_audit(
            &mut s,
            t,
            &self.node,
            site,
            Decision::Deny,
            &["SITE_EDGES_LOST", code],
            &format!("re-home of {site} to {} failed: {why}", self.node),
        );
    }
}
