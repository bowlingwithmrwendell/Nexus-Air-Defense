//! WIRE-1 (#303): the shipped core's track intake over the mTLS bus.
//!
//! `nexus-core run` reads its settings from the environment only, loads its signed mode (OP-1,
//! `NAD_MODE_CONFIG` and `NAD_MODE_KEY`), opens the key store, trusts the edges named in
//! `NAD_TRUSTED_EDGES` with **that mode's** link keys (keys already loaded by the key ceremony,
//! ADR-008; a training core never holds operational keys, so the two never connect),
//! subscribes to `nad.track.*` and opens every envelope with the N-4 checks. It writes one JSON
//! line per event to standard output (the core's own security log comes with Feature 3):
//!
//! ```text
//! {"event":"node_mode","mode":"OPERATIONAL","audit":{…NODE_MODE, set_by…}}
//! {"event":"intake_started","mode":"OPERATIONAL","trusted_edges":2}
//! {"event":"track_accepted","edge_node_id":"EDGE-…","track_id":"…","event_id":"…"}
//! {"event":"track_refused","audit":{…security.audit.v1, decision DENY…}}
//! {"event":"intake_counts","received":…,"accepted":…,"refused":…}   (every 10 s)
//! {"event":"rehome_note_accepted"|"rehome_note_held"|"rehome_note_refused",…}   (RH-4)
//! ```
//!
//! RH-4 (#420): with `NAD_REHOME_SITES` (each sector's signed site configuration, verified with
//! `NAD_MODE_KEY`), a listed neighbour's re-home note, inside its sealed batch, moves a LOST
//! sector to REHOMED or straight to NO COVERAGE (`nexus_core_state::rehome_notes`).
//!
//! Fails closed: a missing or unsigned mode, a missing setting, a key store that will not open or
//! an edge whose keys (for this mode) are not in the store stops the core before it subscribes ("refused to start"). Nothing secret is
//! printed: tracks are reported by id only, refusals by their audit event.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nexus_core_state::coverage::{parse_sites, Change, Coverage, CoverageRule, SiteConfig};
use nexus_core_state::rehome_notes::{self, NoteDesk, SignedNeighbours};

use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
use nexus_node_mode::Mode;
use nexus_track_link::{LinkKeys, Receiver};
use nexus_uplink::{BusConfig, Intake, SharedStore};
use serde_json::{json, Value};

/// The core's node id in its signed mode configuration (OP-1).
pub const CORE_NODE_ID: &str = "CORE-01";

/// How often the running core reports its counts.
const COUNTS_EVERY: Duration = Duration::from_secs(10);
/// CORE-6: how often the coverage rule is ticked (its deadlines keep 100 ms in hand).
const COVERAGE_TICK: Duration = Duration::from_millis(50);

/// `EDGE-ID:key-id[,EDGE-ID:key-id…]` → pairs. Empty or malformed is an error, never "trust all".
pub fn trusted_edges(text: &str) -> Result<Vec<(String, String)>, String> {
    let pairs: Vec<(String, String)> = text
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|p| match p.split_once(':') {
            Some((e, k)) if !e.trim().is_empty() && !k.trim().is_empty() => {
                Ok((e.trim().to_string(), k.trim().to_string()))
            }
            _ => Err(format!(
                "TRUSTED_EDGES_MALFORMED: {p:?} is not EDGE-ID:key-id"
            )),
        })
        .collect::<Result<_, _>>()?;
    if pairs.is_empty() {
        return Err("TRUSTED_EDGES_MISSING: NAD_TRUSTED_EDGES names no edge".into());
    }
    Ok(pairs)
}

/// CORE-6: core-state names its lines by `kind`; the core's log names them by `event`.
fn named(mut v: Value) -> Value {
    if let Some(k) = v.as_object_mut().and_then(|o| o.remove("kind")) {
        v["event"] = k;
    }
    v
}

/// RH-1 (#394): the system picture follows the coverage changes. REHOMED: the neighbour now
/// carries the site's sensors, so its new tracks keep the site's system IDs where the match is
/// certain. LIVE: the site's own edges are back. Returns the picture's track-ID events.
fn picture_follows(p: &mut nexus_system_picture::Picture, changes: &[Change]) -> Vec<Value> {
    for c in changes {
        match (c.to, &c.neighbour) {
            (Coverage::Rehomed, Some(n)) => {
                p.rehomed(&c.edges, n, c.last_seen_ms);
            }
            (Coverage::Live, _) => p.site_back(&c.edges),
            _ => {}
        }
    }
    p.drain_events()
}

/// RH-5 (#421): posts the core's sealed witness statements on their own thread, so a slow or
/// lost bus never holds up the coverage loop. A failure is a Caution at most once a minute; a
/// neighbour that hears nothing does not re-home (it waits for the core), and CORE-6 still
/// declares NO COVERAGE.
fn witness_poster(bus: &BusConfig) -> std::sync::mpsc::SyncSender<Vec<(String, Vec<u8>)>> {
    let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<(String, Vec<u8>)>>(4);
    let bus = bus.clone();
    std::thread::spawn(move || {
        let mut poster: Option<nexus_uplink::Poster> = None;
        let mut warned: Option<Instant> = None;
        while let Ok(items) = rx.recv() {
            if poster.is_none() {
                poster = nexus_uplink::Poster::connect(&bus).ok();
            }
            let ok = match poster.as_mut() {
                Some(p) => p.post(items).is_ok(),
                None => false,
            };
            if !ok {
                poster = None;
                if warned.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                    warned = Some(Instant::now());
                    line(
                        json!({"event": "alert", "level": "CAUTION", "priority": "P3",
                        "code": "REHOME_WITNESS_UNSENT", "origin": "core",
                        "message": "The core could not post its witness statements to the \
                            neighbours; they will not re-home a lost site until it can"}),
                    );
                }
            }
        }
    });
    tx
}

fn line(v: Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{v}");
    let _ = out.flush();
}

/// What the core needs before it subscribes.
struct Ready {
    mode: Mode,
    bus: BusConfig,
    store: SharedStore,
    receiver: Receiver,
    edges: usize,
    /// CORE-6: the sites from `NAD_SITES`, if set.
    sites: Option<Vec<SiteConfig>>,
    /// RH-4: each sector's signed neighbour list, from `NAD_REHOME_SITES`.
    neighbours: SignedNeighbours,
    /// RH-5: each trusted edge's link keys, to seal the core's witness statements to it.
    link_keys: std::collections::BTreeMap<String, LinkKeys>,
}

/// RH-4 (#420): `SECTOR=/path/site.json[;SECTOR=…]` (`NAD_REHOME_SITES`): each sector's signed
/// site configuration, the same file RH-1's neighbours verify. Each must verify with the
/// configuration key (`NAD_MODE_KEY`, as the core's own mode), be for that sector, and name
/// exactly that sector's edges (`NAD_SITES`) as its hosts. Anything else refuses to start: the
/// core never takes a neighbour's word on an unproven list.
pub fn signed_neighbours(
    text: &str,
    key_hex: Option<&str>,
    sites: &[SiteConfig],
) -> Result<SignedNeighbours, String> {
    let mut out = SignedNeighbours::default();
    for part in text.split(';').map(str::trim).filter(|p| !p.is_empty()) {
        let (sector, path) = part
            .split_once('=')
            .map(|(a, b)| (a.trim(), b.trim()))
            .filter(|(a, b)| !a.is_empty() && !b.is_empty())
            .ok_or_else(|| format!("REHOME_SITES_MALFORMED: {part:?} is not SECTOR=path"))?;
        let site = sites
            .iter()
            .find(|s| s.sector == sector)
            .ok_or_else(|| format!("REHOME_SITE_UNKNOWN: {sector} is not in NAD_SITES"))?;
        if out.of(sector).is_some() {
            return Err(format!("REHOME_SITES_MALFORMED: {sector} named twice"));
        }
        let cfg = nexus_rehome::load(Some(path), key_hex, sector)
            .map_err(|e| format!("{}: {sector}: {e}", e.code()))?;
        let mut hosts = cfg.hosts.clone();
        let mut edges = site.edges.clone();
        hosts.sort();
        edges.sort();
        if hosts != edges {
            return Err(format!(
                "REHOME_SITE_HOSTS_MISMATCH: {sector}'s signed hosts {:?} are not its edges {:?} \
                 in NAD_SITES",
                cfg.hosts, site.edges
            ));
        }
        out.insert(sector, cfg.neighbours);
    }
    Ok(out)
}

/// Everything before the first subscription; any error here means the core does not start.
fn prepare() -> Result<Ready, String> {
    let mode = nexus_node_mode::load(
        std::env::var("NAD_MODE_CONFIG").ok().as_deref(),
        std::env::var("NAD_MODE_KEY").ok().as_deref(),
        CORE_NODE_ID,
    )
    .map_err(|e| format!("{e} ({})", e.code()))?;
    line(json!({
        "event": "node_mode",
        "mode": mode.mode.as_str(),
        "audit": nexus_security::access::audit_event(
            &nexus_security::access::LoginRequest {
                principal: mode.set_by.clone(),
                role: "configuration".into(),
                local: true,
                device_fingerprint: CORE_NODE_ID.into(),
                source_ip: "configuration".into(),
            },
            "NODE_MODE",
            &format!("{CORE_NODE_ID}/mode"),
            nexus_security::access::Decision::Allow,
            &[],
            &format!(
                "{CORE_NODE_ID} runs in {} mode, set by {} (signed configuration issued {})",
                mode.mode, mode.set_by, mode.issued_utc
            ),
            std::time::SystemTime::now(),
        ),
    }));
    let bus = BusConfig::from_env().map_err(|e| e.to_string())?;
    // CORE-6: `SECTOR=EDGE-A+EDGE-B;…`. Malformed refuses to start; every edge named must be
    // a trusted edge, so a site can never be watched through messages the core would refuse.
    let sites = match std::env::var("NAD_SITES")
        .ok()
        .filter(|v| !v.trim().is_empty())
    {
        Some(text) => Some(parse_sites(&text)?),
        None => None,
    };
    let edges = trusted_edges(&std::env::var("NAD_TRUSTED_EDGES").unwrap_or_default())?;
    let cfg = KeyStoreConfig::from_env().map_err(|e| e.to_string())?;
    let pin = pin_from_env("SOFTHSM_USER_PIN").map_err(|e| e.to_string())?;
    let store = KeyStore::open(&cfg, &pin, "core", &mut |e| {
        line(json!({"event": "key_store_audit", "audit": e}))
    })
    .map_err(|e| e.to_string())?;
    let mut receiver = Receiver::default();
    let mut link_keys = std::collections::BTreeMap::new();
    for (edge, key_id) in &edges {
        let keys = LinkKeys::load_in(&store, mode.mode, edge, key_id).map_err(|e| {
            format!(
                "EDGE_KEYS_MISSING: {edge} key {key_id} ({} keys): {e}",
                mode.mode.as_str()
            )
        })?;
        link_keys.insert(edge.clone(), keys.clone());
        receiver.trust(keys);
    }
    // RH-4: the signed neighbour lists (checked against NAD_SITES).
    let neighbours = match (
        std::env::var("NAD_REHOME_SITES")
            .ok()
            .filter(|v| !v.trim().is_empty()),
        &sites,
    ) {
        (None, _) => SignedNeighbours::default(),
        (Some(_), None) => {
            return Err("REHOME_SITES_WITHOUT_SITES: NAD_REHOME_SITES needs NAD_SITES".into())
        }
        (Some(text), Some(sites)) => {
            signed_neighbours(&text, std::env::var("NAD_MODE_KEY").ok().as_deref(), sites)?
        }
    };
    if let Some(sites) = &sites {
        CoverageRule::new(sites.clone(), 0)?;
        for e in sites.iter().flat_map(|s| &s.edges) {
            if !edges.iter().any(|(t, _)| t == e) {
                return Err(format!(
                    "SITE_EDGE_NOT_TRUSTED: {e} is in NAD_SITES but not in NAD_TRUSTED_EDGES"
                ));
            }
        }
    }
    Ok(Ready {
        mode: mode.mode,
        bus,
        store: Arc::new(Mutex::new(store)),
        receiver,
        edges: edges.len(),
        sites,
        neighbours,
        link_keys,
    })
}

/// Runs until the process is stopped. Returns only if the core could not start.
pub fn run() -> Result<(), String> {
    let Ready {
        mode,
        bus,
        store,
        receiver,
        edges: n,
        sites,
        neighbours,
        link_keys,
    } = prepare()?;
    // RH-5: the core seals its witness statements with the store the intake uses.
    let witness_store = store.clone();
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get());
    // CORR-1: one system track per aircraft across edges. Its local frame is centred on
    // NAD_CORE_REF_LAT/NAD_CORE_REF_LON, or on the first accepted track.
    let fixed_ref = match (
        std::env::var("NAD_CORE_REF_LAT")
            .ok()
            .and_then(|v| v.parse::<f64>().ok()),
        std::env::var("NAD_CORE_REF_LON")
            .ok()
            .and_then(|v| v.parse::<f64>().ok()),
    ) {
        (Some(a), Some(b)) => Some((a, b)),
        _ => None,
    };
    let picture: Arc<Mutex<Option<nexus_system_picture::Picture>>> = Arc::new(Mutex::new(
        fixed_ref.map(|(a, b)| nexus_system_picture::Picture::new(a, b)),
    ));
    let pic = picture.clone();
    let intake = Intake::start(
        &bus,
        store,
        receiver,
        workers,
        move |t| {
            let system = {
                let mut g = pic.lock().unwrap_or_else(|e| e.into_inner());
                let p = g.get_or_insert_with(|| {
                    let k = &t["kinematics"];
                    nexus_system_picture::Picture::new(
                        k["latitude_deg"].as_f64().unwrap_or(0.0),
                        k["longitude_deg"].as_f64().unwrap_or(0.0),
                    )
                });
                p.update(&t).ok()
            };
            line(json!({
                "event": "track_accepted",
                "edge_node_id": t["edge_node_id"],
                "track_id": t["track_id"],
                "event_id": t["event_id"],
                "system_track": system.map(|id| format!("SYS-{id:06}")),
            }))
        },
        |a| line(json!({"event": "track_refused", "audit": a})),
        // SC-2: falling behind is a Caution, and catching up is logged; never silent.
        line,
    )
    .map_err(|e| e.to_string())?;
    line(json!({"event": "intake_started", "mode": mode.as_str(), "trusted_edges": n}));
    let epoch_ms = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    };
    // CORE-6: the coverage rule over the sites in NAD_SITES (checked in prepare()).
    let mut coverage = sites
        .map(|s| CoverageRule::new(s, epoch_ms()))
        .transpose()?;
    // RH-4: which sectors a neighbour's re-home note can speak for. A sector with no signed
    // list still has CORE-6's deadline; that it cannot be told sooner is a Caution, never silent.
    if let Some(c) = &coverage {
        let all: Vec<String> = c
            .to_json()
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s["sector"].as_str().map(str::to_string))
            .collect();
        let listed: Vec<Value> = all
            .iter()
            .filter_map(|s| {
                neighbours
                    .of(s)
                    .map(|n| json!({"sector": s, "neighbours": n}))
            })
            .collect();
        line(json!({"event": "rehome_notes_watch", "sectors": listed}));
        let off: Vec<&String> = all.iter().filter(|s| neighbours.of(s).is_none()).collect();
        if !off.is_empty() {
            line(
                json!({"event": "alert", "level": "CAUTION", "priority": "P3",
                "code": "REHOME_NOTES_OFF", "origin": "core", "sectors": off,
                "message": format!("No signed neighbour list for {}: re-home notes for them are \
                    refused, and NO COVERAGE waits for the deadline", off.iter()
                    .map(|s| s.as_str()).collect::<Vec<_>>().join(", "))}),
            );
        }
    }
    // RH-5: a signed neighbour the core holds no link keys for can never be told; it will
    // then never claim (it waits for the core). Said once, as a Caution.
    let untold: Vec<String> = {
        let mut v: Vec<String> = coverage
            .iter()
            .flat_map(|c| {
                c.to_json()
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|s| s["sector"].as_str().map(str::to_string))
            })
            .flat_map(|s| {
                neighbours
                    .of(&s)
                    .map(<[String]>::to_vec)
                    .unwrap_or_default()
            })
            .filter(|n| !link_keys.contains_key(n))
            .collect();
        v.sort();
        v.dedup();
        v
    };
    if !untold.is_empty() {
        line(
            json!({"event": "alert", "level": "CAUTION", "priority": "P3",
            "code": "REHOME_WITNESS_NO_KEYS", "origin": "core", "neighbours": untold,
            "message": format!("No link keys for signed neighbour(s) {}: the core cannot be \
                their second witness, so they will not re-home a lost site", untold.join(", "))}),
        );
    }
    let witnesses = witness_poster(&bus);
    let mut post = rehome_notes::WitnessPost::default();
    let mut desk = NoteDesk::new(neighbours);
    match &coverage {
        Some(c) => line(json!({"event": "coverage_watch", "sectors": c.to_json()})),
        None => line(
            json!({"event": "alert", "level": "CAUTION", "priority": "P3",
            "code": "COVERAGE_WATCH_OFF", "origin": "core",
            "message": "NAD_SITES is not set: the core cannot declare NO COVERAGE for any sector"}),
        ),
    }
    let mut last_counts = Instant::now();
    loop {
        std::thread::sleep(COVERAGE_TICK);
        let now = epoch_ms();
        if let Some(cov) = coverage.as_mut() {
            let mut changes = Vec::new();
            for (edge, at) in intake.last_seen() {
                changes.extend(cov.seen(&edge, at));
            }
            // RH-4: the neighbours' notes, then the rule, then the notes held for the rule.
            let mut judged = Vec::new();
            for n in intake.take_notes() {
                let j = desk.receive(cov, &n.edge, &n.note, n.batch_ms, now);
                changes.extend(j.changes);
                judged.extend(j.lines);
            }
            changes.extend(cov.tick(now));
            let j = desk.tick(cov, now);
            changes.extend(j.changes);
            judged.extend(j.lines);
            // RH-5: what the core holds, to each signed neighbour (sealed with its own keys).
            let due = post.due(&desk, cov, now);
            if !due.is_empty() {
                let g = witness_store.lock().unwrap_or_else(|e| e.into_inner());
                let sealed: Vec<(String, Vec<u8>)> = due
                    .into_iter()
                    .filter_map(|o| {
                        let keys = link_keys.get(&o.neighbour)?;
                        let env =
                            nexus_track_link::seal_witness(&g, keys, &o.id, o.statement).ok()?;
                        Some((
                            nexus_track_link::witness_subject(&o.neighbour),
                            env.to_string().into_bytes(),
                        ))
                    })
                    .collect();
                drop(g);
                // Never blocks the loop: a full queue drops this round (the next comes in
                // WITNESS_EVERY_MS).
                let _ = witnesses.try_send(sealed);
            }
            if !changes.is_empty() {
                let (stale, carried) = {
                    let mut g = picture.lock().unwrap_or_else(|e| e.into_inner());
                    match g.as_mut() {
                        Some(p) => {
                            p.set_lost_edges(cov.lost_edges());
                            let carried = picture_follows(p, &changes);
                            (p.live_and_stale().1, carried)
                        }
                        None => (0, Vec::new()),
                    }
                };
                for c in changes {
                    // The core's log names every line by `event` (alerts as `event: alert`).
                    for v in std::iter::once(c.event(stale)).chain(c.alerts()) {
                        line(named(v));
                    }
                }
                line(json!({"event": "coverage", "sectors": cov.to_json()}));
                for v in carried {
                    line(named(v));
                }
            }
            for v in judged {
                line(named(v));
            }
        } else {
            for n in intake.take_notes() {
                for v in rehome_notes::refuse_unwatched(&n.edge, &n.note, now).lines {
                    line(named(v));
                }
            }
        }
        // RH-1 (#394): track IDs kept as the neighbour's new tracks arrive.
        let carried = picture
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
            .map(|p| p.drain_events())
            .unwrap_or_default();
        for v in carried {
            line(named(v));
        }
        if last_counts.elapsed() < COUNTS_EVERY {
            continue;
        }
        last_counts = Instant::now();
        let c = intake.counts();
        let (system_tracks, joined, split, stale) = {
            let mut g = picture.lock().unwrap_or_else(|e| e.into_inner());
            match g.as_mut() {
                Some(p) => {
                    p.tick(now);
                    (
                        p.len(),
                        p.counts.joined,
                        p.counts.split,
                        p.live_and_stale().1,
                    )
                }
                None => (0, 0, 0, 0),
            }
        };
        line(
            json!({"event": "system_picture", "system_tracks": system_tracks,
                    "joined": joined, "split": split, "stale": stale}),
        );
        line(json!({"event": "intake_counts", "received": c.received,
                    "accepted": c.accepted, "refused": c.refused, "tracks": c.tracks,
                    "backlog": c.backlog, "backlog_max": c.backlog_max,
                    "lag_ms_p50": c.lag_ms_p50, "lag_ms_p99": c.lag_ms_p99,
                    "lag_ms_max": c.lag_ms_max, "behind": c.behind}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RH-1 (#394) wired to CORE-6's real coverage rule: the site lost, then REHOMED, keeps
    /// the certain match's system ID; LIVE again ends the re-home.
    #[test]
    fn the_picture_keeps_ids_when_the_coverage_rule_says_rehomed() {
        use nexus_system_picture::{Picture, Report};
        let sites = parse_sites("SW-04=EDGE-SW-04A+EDGE-SW-04B").unwrap();
        let mut cov = CoverageRule::new(sites, 0).unwrap();
        let mut p = Picture::new(32.9, -97.04);
        let rep = |edge: &str, id: &str, t_ms: u64, sq: &str| Report {
            edge: edge.into(),
            track_id: id.into(),
            t_ms,
            e: 300.0 / 3600.0 * t_ms as f64 / 1000.0,
            n: 0.0,
            ve: 300.0 / 3600.0,
            vn: 0.0,
            speed_kt: 300.0,
            heading_deg: 90.0,
            alt_ft: Some(9_000.0),
            squawk: Some(sq.into()),
            cov: [[0.0064, 0.0], [0.0, 0.0064]],
        };
        for t in (0..=500).step_by(250) {
            cov.seen("EDGE-SW-04A", t);
            p.update_report(rep("EDGE-SW-04A", "A-1", t, "4521"));
            p.update_report(rep("EDGE-SW-04A", "A-2", t, "1200"));
        }
        let (old, vfr) = (
            p.system_id("EDGE-SW-04A", "A-1").unwrap(),
            p.system_id("EDGE-SW-04A", "A-2").unwrap(),
        );
        let mut all = Vec::new();
        for t in (550..=1_600).step_by(50) {
            let ch = cov.tick(t);
            p.set_lost_edges(cov.lost_edges());
            all.extend(picture_follows(&mut p, &ch));
        }
        assert_eq!(cov.status("SW-04"), Some(Coverage::Lost));
        let ch: Vec<Change> = cov
            .rehomed("SW-04", "EDGE-SW-07A", 1_700)
            .into_iter()
            .collect();
        p.set_lost_edges(cov.lost_edges());
        all.extend(picture_follows(&mut p, &ch));
        assert!(
            p.is_stale(old) && p.is_stale(vfr),
            "nothing live until matched"
        );
        p.update_report(rep("EDGE-SW-07A", "N-1", 2_000, "4521"));
        p.update_report(rep("EDGE-SW-07A", "N-2", 2_000, "1200"));
        all.extend(p.drain_events());
        assert_eq!(p.system_id("EDGE-SW-07A", "N-1"), Some(old));
        assert_ne!(p.system_id("EDGE-SW-07A", "N-2"), Some(vfr));
        assert_eq!(p.live_and_stale(), (2, 1));
        let kinds: Vec<&str> = all.iter().filter_map(|e| e["kind"].as_str()).collect();
        assert_eq!(kinds, vec!["track_ids_carried", "track_id_kept"]);
        // The site's own edge back: LIVE, nothing stale any more.
        let ch: Vec<Change> = cov.seen("EDGE-SW-04B", 2_100).into_iter().collect();
        p.set_lost_edges(cov.lost_edges());
        picture_follows(&mut p, &ch);
        assert_eq!(p.live_and_stale().1, 0);
    }

    #[test]
    fn trusted_edges_must_be_named_one_by_one() {
        assert_eq!(
            trusted_edges("EDGE-A:k1, EDGE-B:k2").unwrap(),
            vec![
                ("EDGE-A".into(), "k1".into()),
                ("EDGE-B".into(), "k2".into())
            ]
        );
        assert!(trusted_edges("")
            .unwrap_err()
            .starts_with("TRUSTED_EDGES_MISSING"));
        assert!(trusted_edges(" , ")
            .unwrap_err()
            .starts_with("TRUSTED_EDGES_MISSING"));
        for bad in ["*", "EDGE-A", "EDGE-A:", ":k1", "EDGE-A:k1,EDGE-B"] {
            assert!(
                trusted_edges(bad)
                    .unwrap_err()
                    .starts_with("TRUSTED_EDGES_MALFORMED"),
                "{bad}"
            );
        }
    }
}
