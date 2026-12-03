//! WIRE-1 (#303): the **shipped** edge. `nexus-edge run` takes live radar and ADS-B over UDP
//! (LF-1), tracks (N-1, N-2), and sends sealed track messages (N-4) to the core over the mTLS bus.
//! While the bus is down it keeps every message in the encrypted buffer (N-5) and, when the bus
//! is back, replays the buffer in order before anything new (N-6).
//!
//! ```text
//!  sensors ─UDP─► Feeds::check ─► Ingest ─► mode admits? ─► Tracker
//!                                                              │ every NAD_SEND_MS
//!                                       telemetry.track.v2 ◄───┘
//!                                              │ seal (key store, this mode's keys)
//!               bus up ─► replay buffer first, in order ─► send ═══ mTLS NATS ═══► core
//!               bus down ─► append to the encrypted buffer (oldest dropped only when full)
//! ```
//!
//! Settings come from the environment only, and anything missing or wrong stops the edge before
//! it listens ("refused to start"):
//!
//! | Setting | Meaning |
//! |---|---|
//! | `NAD_EDGE_ID` | this edge's node id (the mode file must name it) |
//! | `NAD_MODE_CONFIG`, `NAD_MODE_KEY` | signed mode (OP-1) |
//! | `NAD_LINK_KEY_ID` | the link keys' id from the key ceremony (ADR-008) |
//! | `NAD_FEED_LISTEN` | UDP address to listen on, e.g. `0.0.0.0:30001` |
//! | `NAD_FEEDS` | `radar:SAC/SIC=ip:port,adsb:SAC/SIC=ip:port` — each sensor bound to its source |
//! | `NAD_SITE_LAT`, `NAD_SITE_LON` | the site (radar position, tracking origin) |
//! | `NAD_BUFFER_DIR` (`NAD_BUFFER_BYTES`) | the encrypted buffer (key `nad-buffer-<edge>-aes`) |
//! | `NAD_BUS_URL`, `NAD_BUS_CA`, `NAD_BUS_CERT`, `NAD_BUS_KEY` | the bus (mTLS only) |
//! | `NAD_SEND_MS` | how often tracks go to the core (default 1000) |
//! | `NAD_COUNTS_MS` | how often the counts are reported (default 10000) |
//!
//! It writes one JSON line per event to standard output; nothing secret is ever printed.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use nexus_ingest::feed::Feeds;
use nexus_ingest::{Ingest, Sensor, SensorId, SensorKind};
use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig, SecretKey, SecretKind};
use nexus_node_mode::Mode;
use nexus_ring_buffer::{Ring, Sealer, Sizing};
use nexus_track_link::LinkKeys;
use nexus_tracker::Tracker;
use nexus_uplink::{BusConfig, Sender};
use serde_json::{json, Value};

/// How many buffered records go to the bus in one batch on rejoin.
const REPLAY_BATCH: usize = 1_000;
/// How often the edge reports its counts (`NAD_COUNTS_MS`, default 10 s).
fn counts_every() -> Duration {
    Duration::from_millis(
        std::env::var("NAD_COUNTS_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10_000),
    )
}

fn line(v: Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{v}");
    let _ = out.flush();
}

fn need(k: &'static str) -> Result<String, String> {
    std::env::var(k)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| format!("SETTING_MISSING: {k} is not set"))
}

fn number(k: &'static str) -> Result<f64, String> {
    need(k)?
        .trim()
        .parse()
        .map_err(|_| format!("SETTING_MALFORMED: {k} is not a number"))
}

/// `radar:0/1=10.0.0.5:30001,adsb:0/2=10.0.0.6:30002` → (sensor, kind, source).
pub fn feeds(text: &str) -> Result<Vec<(SensorId, SensorKind, SocketAddr)>, String> {
    let bad = |p: &str| format!("FEEDS_MALFORMED: {p:?} is not kind:SAC/SIC=ip:port");
    let out: Vec<_> = text
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (kind, rest) = p.split_once(':').ok_or_else(|| bad(p))?;
            let kind = match kind {
                "radar" => SensorKind::Radar,
                "adsb" => SensorKind::Adsb,
                _ => return Err(bad(p)),
            };
            let (id, addr) = rest.split_once('=').ok_or_else(|| bad(p))?;
            let (sac, sic) = id.split_once('/').ok_or_else(|| bad(p))?;
            let id = SensorId {
                sac: sac.parse().map_err(|_| bad(p))?,
                sic: sic.parse().map_err(|_| bad(p))?,
            };
            let addr: SocketAddr = addr.parse().map_err(|_| bad(p))?;
            Ok((id, kind, addr))
        })
        .collect::<Result<_, _>>()?;
    if out.is_empty() {
        return Err("FEEDS_MISSING: NAD_FEEDS names no sensor".into());
    }
    Ok(out)
}

/// Random UUID v7 (event ids).
fn uuid_v7() -> String {
    let ms = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("operating system random number generator");
    b[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
    b[6] = 0x70 | (b[6] & 0x0f);
    b[8] = 0x80 | (b[8] & 0x3f);
    let h = nexus_edge_access::hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// UTC now as RFC 3339 with milliseconds.
fn utc_now() -> String {
    let d = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let (secs, ms) = (d.as_secs() as i64, d.subsec_millis());
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

type SharedStore = Arc<Mutex<KeyStore>>;

/// The buffer's sealer: AES-256-GCM in the key store, the store shared with N-4 sealing.
struct StoreSealer {
    store: SharedStore,
    key: SecretKey,
}

impl Sealer for StoreSealer {
    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let g = self.store.lock().unwrap_or_else(|p| p.into_inner());
        g.aes_gcm_seal(&self.key, aad, plaintext)
            .map_err(|e| e.to_string())
    }
    fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let g = self.store.lock().unwrap_or_else(|p| p.into_inner());
        g.aes_gcm_open(&self.key, aad, sealed)
            .map_err(|e| e.to_string())
    }
}

/// What the UDP thread and the send loop share.
struct Picture {
    feeds: Feeds,
    ingest: Ingest,
    tracker: Tracker,
    mode: Mode,
    datagrams: u64,
    refused: BTreeMap<&'static str, u64>,
    measurements: u64,
    sim_refused: u64,
}

struct Edge {
    edge_id: String,
    mode: Mode,
    store: SharedStore,
    keys: LinkKeys,
    ring: Ring<StoreSealer>,
    bus: BusConfig,
    listen: UdpSocket,
    picture: Arc<Mutex<Picture>>,
    send_every: Duration,
}

/// Everything before the edge listens; any error here means it does not start.
fn prepare() -> Result<Edge, String> {
    let edge_id = need("NAD_EDGE_ID")?;
    let mode = nexus_node_mode::load(
        std::env::var("NAD_MODE_CONFIG").ok().as_deref(),
        std::env::var("NAD_MODE_KEY").ok().as_deref(),
        &edge_id,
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
                device_fingerprint: edge_id.clone(),
                source_ip: "configuration".into(),
            },
            "NODE_MODE",
            &format!("{edge_id}/mode"),
            nexus_security::access::Decision::Allow,
            &[],
            &format!(
                "{edge_id} runs in {} mode, set by {} (signed configuration issued {})",
                mode.mode, mode.set_by, mode.issued_utc
            ),
            SystemTime::now(),
        ),
    }));
    let key_id = need("NAD_LINK_KEY_ID")?;
    let bound = feeds(&need("NAD_FEEDS")?)?;
    let site = (number("NAD_SITE_LAT")?, number("NAD_SITE_LON")?);
    let bus = BusConfig::from_env().map_err(|e| e.to_string())?;
    let dir = need("NAD_BUFFER_DIR")?;
    let cfg = KeyStoreConfig::from_env().map_err(|e| e.to_string())?;
    let pin = pin_from_env("SOFTHSM_USER_PIN").map_err(|e| e.to_string())?;
    let store = KeyStore::open(&cfg, &pin, &edge_id, &mut |e| {
        line(json!({"event": "key_store_audit", "audit": e}))
    })
    .map_err(|e| e.to_string())?;
    let keys = LinkKeys::load_in(&store, mode.mode, &edge_id, &key_id).map_err(|e| {
        format!(
            "LINK_KEYS_MISSING: {edge_id} key {key_id} ({} keys): {e}",
            mode.mode.as_str()
        )
    })?;
    let buffer_key = store
        .secret_key(&nexus_ring_buffer::key_label(&edge_id), SecretKind::Aes)
        .map_err(|e| format!("BUFFER_KEY_MISSING: {e}"))?;
    let store = Arc::new(Mutex::new(store));
    let capacity = std::env::var("NAD_BUFFER_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| Sizing::DEFAULT.bytes());
    let (ring, report) = Ring::open(
        std::path::Path::new(&dir),
        capacity,
        StoreSealer {
            store: store.clone(),
            key: buffer_key,
        },
    )
    .map_err(|e| format!("BUFFER_UNAVAILABLE: {e}"))?;
    line(
        json!({"event": "buffer_opened", "found_records": report.records,
                "bad_records": report.bad_records}),
    );

    let mut feeds_bound = Feeds::default();
    let mut sensors = Vec::new();
    for (id, kind, source) in &bound {
        feeds_bound
            .bind(*id, *source)
            .map_err(|e| format!("FEEDS_MALFORMED: {e}"))?;
        sensors.push(Sensor {
            id: *id,
            kind: *kind,
            name: format!("{kind:?}-{id}").to_lowercase(),
            lat: site.0,
            lon: site.1,
        });
    }
    let listen_at = need("NAD_FEED_LISTEN")?;
    let listen =
        UdpSocket::bind(&listen_at).map_err(|e| format!("FEED_LISTEN_FAILED: {listen_at}: {e}"))?;
    listen
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| e.to_string())?;
    let send_ms = std::env::var("NAD_SEND_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(1_000);
    Ok(Edge {
        picture: Arc::new(Mutex::new(Picture {
            feeds: feeds_bound,
            ingest: Ingest::new(sensors, 0),
            tracker: Tracker::new(site.0, site.1, &edge_id),
            mode: mode.mode,
            datagrams: 0,
            refused: BTreeMap::new(),
            measurements: 0,
            sim_refused: 0,
        })),
        edge_id,
        mode: mode.mode,
        store,
        keys,
        ring,
        bus,
        listen,
        send_every: Duration::from_millis(send_ms),
    })
}

/// One datagram, as LF-1: bound source, its own sensor, then ingest; simulated reports are
/// refused in OPERATIONAL mode (OP-1).
fn take(p: &mut Picture, src: SocketAddr, bytes: &[u8], now: u64) {
    p.datagrams += 1;
    if let Err(why) = p.feeds.check(src, bytes) {
        *p.refused.entry(why.code()).or_default() += 1;
        return;
    }
    match p.ingest.block(bytes, now) {
        Ok(m) => {
            for one in m {
                if !p.mode.admits(one.simulated) {
                    p.sim_refused += 1;
                    continue;
                }
                p.measurements += 1;
                p.tracker.update(&one);
            }
        }
        Err(e) => *p.refused.entry(e.code()).or_default() += 1,
    }
}

/// Runs until the process is stopped. Returns only if the edge could not start.
pub fn run() -> Result<(), String> {
    let Edge {
        edge_id,
        mode,
        store,
        keys,
        mut ring,
        bus,
        listen,
        picture,
        send_every,
    } = prepare()?;
    let started = Instant::now();
    let clock = move || started.elapsed().as_millis() as u64;
    let port = listen.local_addr().map_err(|e| e.to_string())?.port();
    {
        let picture = picture.clone();
        std::thread::Builder::new()
            .name("feed-listener".into())
            .spawn(move || {
                let mut buf = vec![0u8; 65_536 + 1];
                loop {
                    let Ok((n, src)) = listen.recv_from(&mut buf) else {
                        continue;
                    };
                    let mut p = picture.lock().unwrap_or_else(|e| e.into_inner());
                    take(&mut p, src, &buf[..n], clock());
                }
            })
            .map_err(|e| e.to_string())?;
    }
    line(
        json!({"event": "edge_started", "edge_node_id": edge_id, "mode": mode.as_str(),
                "feed_port": port}),
    );

    let mut sender: Option<Sender> = None;
    let (mut sent, mut buffered, mut replayed) = (0u64, 0u64, 0u64);
    let (mut sent_tracks, mut buffered_tracks) = (0u64, 0u64);
    let mut last_counts = Instant::now();
    // CORE-6: between track updates the edge sends an empty sealed batch every
    // PRESENCE_EVERY_MS, so the core can tell a quiet sky from a lost site. Presence is sent
    // only while connected and never buffered: it says "alive now", nothing to replay.
    let presence_every = Duration::from_millis(nexus_track_link::PRESENCE_EVERY_MS);
    let wake = send_every.min(presence_every);
    let mut last_update = Instant::now();
    let mut last_sent = Instant::now();
    loop {
        std::thread::sleep(wake);
        if last_update.elapsed() < send_every {
            if let Some(s) = sender.as_mut() {
                if last_sent.elapsed() >= presence_every {
                    if let Some(env) = presence(&store, &keys) {
                        match s.replay(vec![env]) {
                            Ok(_) => last_sent = Instant::now(),
                            Err(e) => {
                                line(json!({"event": "link_down", "error": e.to_string()}));
                                sender = None;
                            }
                        }
                    }
                }
            }
            continue;
        }
        last_update = Instant::now();
        let now = clock();
        let tracks: Vec<Value> = {
            let mut p = picture.lock().unwrap_or_else(|e| e.into_inner());
            p.tracker.tick(now);
            let ids: Vec<u32> = p
                .tracker
                .tracks()
                .filter(|t| !t.stale)
                .map(|t| t.id)
                .collect();
            ids.into_iter()
                .filter_map(|id| p.tracker.telemetry(id, now, &uuid_v7(), &utc_now(), ""))
                .collect()
        };
        // SC-2: all of this update's tracks in one batch envelope (one seal in the key store).
        // Sealed now, whatever happens next: the same envelope is sent or buffered.
        let n_tracks = tracks.len() as u64;
        let envelopes: Vec<Vec<u8>> = if tracks.is_empty() {
            // Nothing to send or buffer; while connected, a presence batch instead (CORE-6).
            if let Some(s) = sender.as_mut() {
                if let Some(env) = presence(&store, &keys) {
                    match s.replay(vec![env]) {
                        Ok(_) => last_sent = Instant::now(),
                        Err(e) => {
                            line(json!({"event": "link_down", "error": e.to_string()}));
                            sender = None;
                        }
                    }
                }
            }
            Vec::new()
        } else {
            let g = store.lock().unwrap_or_else(|e| e.into_inner());
            match nexus_track_link::seal_batch(&g, &keys, &uuid_v7(), tracks) {
                Ok(e) => vec![e.to_string().into_bytes()],
                Err(e) => {
                    line(json!({"event": "seal_failed", "error": e.to_string()}));
                    Vec::new()
                }
            }
        };
        if sender.is_none() {
            match Sender::connect(&bus, &edge_id) {
                Ok(s) => {
                    line(json!({"event": "link_up"}));
                    sender = Some(s);
                }
                Err(e) => {
                    if sent + buffered == 0 || last_counts.elapsed() >= counts_every() {
                        line(json!({"event": "link_down", "error": e.to_string()}));
                    }
                }
            }
        }
        if let Some(s) = sender.as_mut() {
            // N-6: everything buffered goes first, oldest first; deleted only once confirmed.
            let replay = (|| -> Result<u64, String> {
                let mut n = 0;
                loop {
                    let (recs, _) = ring.pending(REPLAY_BATCH).map_err(|e| e.to_string())?;
                    let Some(last) = recs.last().map(|r| r.seq) else {
                        return Ok(n);
                    };
                    let k = s
                        .replay(recs.into_iter().map(|r| r.payload))
                        .map_err(|e| e.to_string())?;
                    ring.ack_through(last).map_err(|e| e.to_string())?;
                    n += k;
                }
            })();
            match replay {
                Ok(n) => {
                    if n > 0 {
                        replayed += n;
                        line(json!({"event": "buffer_replayed", "records": n}));
                    }
                    match s.replay(envelopes.clone()) {
                        Ok(n) => {
                            if n > 0 {
                                last_sent = Instant::now();
                            }
                            sent += n;
                            sent_tracks += n_tracks;
                            continue_counts(
                                &mut last_counts,
                                &picture,
                                [sent, buffered, replayed, sent_tracks, buffered_tracks],
                            );
                            continue;
                        }
                        Err(e) => line(json!({"event": "link_down", "error": e.to_string()})),
                    }
                }
                Err(e) => line(json!({"event": "link_down", "error": e})),
            }
            sender = None;
        }
        // N-5: the bus is down; keep every message, oldest dropped only when the buffer is full.
        for env in &envelopes {
            match ring.append(now, env) {
                Ok(dropped) => {
                    buffered += 1;
                    buffered_tracks += n_tracks;
                    for d in dropped {
                        line(json!({"event": "buffer_dropped", "records": d.records}));
                    }
                }
                Err(e) => line(json!({"event": "buffer_error", "error": e.to_string()})),
            }
        }
        continue_counts(
            &mut last_counts,
            &picture,
            [sent, buffered, replayed, sent_tracks, buffered_tracks],
        );
    }
}

/// CORE-6: an empty sealed batch (no tracks): the same N-4 seal and checks as a track batch, so
/// only this edge's keys can say it is alive. `None` (logged) if sealing fails.
fn presence(store: &Arc<Mutex<KeyStore>>, keys: &LinkKeys) -> Option<Vec<u8>> {
    let g = store.lock().unwrap_or_else(|e| e.into_inner());
    match nexus_track_link::seal_batch(&g, keys, &uuid_v7(), Vec::new()) {
        Ok(e) => Some(e.to_string().into_bytes()),
        Err(e) => {
            line(json!({"event": "seal_failed", "error": e.to_string()}));
            None
        }
    }
}

/// `[sent, buffered, replayed]` count envelopes (one per update since SC-2);
/// `sent_tracks` and `buffered_tracks` count the tracks inside them.
fn continue_counts(last: &mut Instant, picture: &Arc<Mutex<Picture>>, n: [u64; 5]) {
    if last.elapsed() < counts_every() {
        return;
    }
    *last = Instant::now();
    let p = picture.lock().unwrap_or_else(|e| e.into_inner());
    line(
        json!({"event": "edge_counts", "datagrams": p.datagrams, "refused": p.refused,
                "measurements": p.measurements, "simulated_refused": p.sim_refused,
                "tracks": p.tracker.len(), "sent": n[0], "buffered": n[1],
                "replayed": n[2], "sent_tracks": n[3], "buffered_tracks": n[4]}),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_sensor_is_bound_to_one_source_by_name() {
        let f = feeds("radar:0/1=127.0.0.1:5001, adsb:0/2=127.0.0.1:5002").unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].0, SensorId { sac: 0, sic: 1 });
        assert_eq!(f[1].1, SensorKind::Adsb);
        assert!(feeds("").unwrap_err().starts_with("FEEDS_MISSING"));
        for bad in [
            "radar:0/1",
            "sonar:0/1=127.0.0.1:1",
            "radar:0-1=127.0.0.1:1",
            "radar:0/1=localhost",
            "radar:256/1=127.0.0.1:1",
        ] {
            assert!(
                feeds(bad).unwrap_err().starts_with("FEEDS_MALFORMED"),
                "{bad}"
            );
        }
    }

    #[test]
    fn event_ids_and_times_are_well_formed() {
        let id = uuid_v7();
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "7");
        let t = utc_now();
        assert!(t.ends_with('Z') && t.len() == 24, "{t}");
    }
}
