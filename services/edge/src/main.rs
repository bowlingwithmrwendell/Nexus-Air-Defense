//! Edge node service (scaffold). Sensor ingestion, Kalman tracking and islanding
//! are built in Feature 2 (Edge Sensing & Islanding).

use std::process::ExitCode;

/// WIRE-1 (#303): the shipped edge (`nexus-edge run`).
mod run;

fn main() -> ExitCode {
    let harness = std::env::args().skip(1).any(|a| a == "--harness");
    if harness {
        return run_harness();
    }
    if std::env::args().nth(1).as_deref() == Some("run") {
        return match run::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("nexus-edge: refused to start: {e}");
                ExitCode::FAILURE
            }
        };
    }
    println!("nexus-edge scaffold — schemas available:");
    for (id, _) in nexus_schemas::ALL {
        println!("  {id}");
    }
    println!("max grant: {} s", nexus_security::MAX_GRANT_SECONDS);
    ExitCode::SUCCESS
}

/// Test-only control channel (F-5). Present only in builds with `--features harness`.
#[cfg(feature = "harness")]
mod display;

/// R-6: airfields on the console's map layer, and "near KDFW" on track labels.
#[cfg(feature = "harness")]
mod airfields;

/// N-7: this host's part in the site's N+1 pair (ADR-010).
#[cfg(feature = "harness")]
mod cluster;

/// N-9: a full-rate sensor feed for the capacity tests (simulator traffic only).
#[cfg(feature = "harness")]
mod load;

/// C-3: tiered alerts, grouped and counted, acknowledged with one action.
#[cfg(feature = "harness")]
mod alerts;

/// LF-1: ASTERIX over UDP from the sensors on the site network.
#[cfg(feature = "harness")]
mod udp;

/// HZ-1: the edge clock checked against the core's time (2 s drift alarm).
#[cfg(feature = "harness")]
mod clock;

/// RH-1: a lost site's sensors re-home to the first reachable signed neighbour.
#[cfg(feature = "harness")]
mod rehome;

/// HZ-5: a failed key store makes this host untrusted (latched; no fallback key).
#[cfg(feature = "harness")]
mod trust;

/// #457: heartbeat datagrams with the kernel's arrival time (SO_TIMESTAMPNS).
#[cfg(feature = "harness")]
mod hb_rx;

/// N-7: the edge clock. Both hosts of a pair count from one origin (NAD_CLOCK_ORIGIN_UNIX_MS,
/// set by whoever starts the second host) so their events and heartbeat times compare.
#[cfg(feature = "harness")]
fn clock_start() -> std::time::Instant {
    let now = std::time::Instant::now();
    let Some(origin) = std::env::var("NAD_CLOCK_ORIGIN_UNIX_MS")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
    else {
        return now;
    };
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
        * 1000.0;
    let ago = std::time::Duration::from_secs_f64((unix_ms - origin).max(0.0) / 1000.0);
    now.checked_sub(ago).unwrap_or(now)
}

#[cfg(feature = "harness")]
fn run_harness() -> ExitCode {
    let started = clock_start();
    let shared = match link::Shared::new(started) {
        Ok(s) => std::sync::Arc::new(std::sync::Mutex::new(s)),
        Err(e) => {
            // A-9b: a stored security log that does not check out is never continued.
            eprintln!("nexus-edge: {e}");
            return ExitCode::FAILURE;
        }
    };
    // OP-1: one mode, from signed configuration, or the node does not start (fail closed).
    let mode = nexus_node_mode::load(
        std::env::var("NAD_MODE_CONFIG").ok().as_deref(),
        std::env::var("NAD_MODE_KEY").ok().as_deref(),
        link::EDGE_NODE_ID,
    );
    match mode {
        Ok(c) => link::set_mode(&mut shared.lock().unwrap(), &c),
        Err(e) => {
            eprintln!("nexus-edge: refused to start: {e} ({})", e.code());
            return ExitCode::FAILURE;
        }
    }
    // HZ-3: the insider thresholds. Q5 unless the node's signed configuration tunes them
    // (change control); a configuration that is named but does not verify stops the node.
    match link::insider_thresholds(
        std::env::var("NAD_INSIDER_CONFIG").ok().as_deref(),
        std::env::var("NAD_MODE_KEY").ok().as_deref(),
    ) {
        Ok(t) => link::set_insider(&mut shared.lock().unwrap(), t),
        Err(e) => {
            eprintln!("nexus-edge: refused to start: {e}");
            return ExitCode::FAILURE;
        }
    }
    // A-4: the display feed has its own thread and its own lock, separate from access control.
    let feed = std::sync::Arc::new(std::sync::Mutex::new(display::Feed::default()));
    // C-3: the alert service, its own thread; the display thread watches its beat.
    let alert_svc = alerts::Service::spawn(started);
    feed.lock().unwrap().alerts = Some(alert_svc.clone());
    shared.lock().unwrap().alert_svc = Some(alert_svc.clone());
    let probe = link::spawn_monitor(shared.clone(), started, feed.clone());
    let screen = display::spawn(feed.clone(), started);
    // C-2: when the harness names console settings, serve the console from this node (mTLS
    // only). Asked for but not usable: the edge does not start (fail closed).
    let console_port = match console::start(feed.clone(), shared.clone()) {
        Ok(port) => port,
        Err(e) => {
            eprintln!("nexus-edge: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut svc = Svc {
        shared: shared.clone(),
        feed: feed.clone(),
        track_link: None,
        console_port,
        buffer: std::sync::Arc::new(std::sync::Mutex::new(buffer::Status::default())),
        cluster: None,
        started,
        load: None,
        udp: None,
        beacon: None,
        watch: None,
    };
    let stdin = std::io::stdin();
    let result =
        nexus_harness_control::serve_from(&mut svc, stdin.lock(), std::io::stdout(), started);
    if let Some(c) = &svc.cluster {
        c.stop();
    }
    if let Some(b) = &svc.beacon {
        b.stop();
    }
    if let Some(w) = &svc.watch {
        w.stop();
    }
    shared.lock().unwrap().stop = true;
    feed.lock().unwrap().stop = true;
    alert_svc
        .stop
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = probe.join();
    let _ = screen.join();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nexus-edge: harness channel failed: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(feature = "harness")]
struct Svc {
    shared: std::sync::Arc<std::sync::Mutex<link::Shared>>,
    feed: std::sync::Arc<std::sync::Mutex<display::Feed>>,
    /// N-4: the key store and this edge's track-message keys, once `link_keys` has run.
    /// Shared with the N-5 buffer thread, which seals what it stores the same way.
    track_link: Option<buffer::LinkStore>,
    /// C-2: the port the console is served on, if the harness asked for it.
    console_port: Option<u16>,
    /// N-5: the encrypted ring buffer's state, once `buffer_start` has run.
    buffer: std::sync::Arc<std::sync::Mutex<buffer::Status>>,
    /// N-7: this host's part in the N+1 pair, once `cluster_start` has run.
    cluster: Option<cluster::Cluster>,
    /// The edge clock's zero (shared by both hosts of a pair).
    started: std::time::Instant,
    /// N-9: the full-rate sensor feed, while one runs.
    load: Option<load::Feed>,
    /// LF-1: the UDP listener for live feeds, once `feed_listen` has run.
    udp: Option<udp::Listener>,
    /// RH-1: this site host's beacon to its neighbours, once `rehome_beacon_start` has run.
    beacon: Option<rehome::Beacon>,
    /// RH-1: this edge's watch on a neighbouring site, once `rehome_watch` has run.
    watch: Option<rehome::Watch>,
}

/// N-5 (#207): while the edge is ISOLATED, every live track is sealed as it would go to the
/// core (N-4) and kept in an encrypted ring buffer on disk (nexus-ring-buffer), so N-6 can
/// replay it on rejoin. Its own thread: tracking and the display never wait on it.
#[cfg(feature = "harness")]
mod buffer {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use nexus_keystore::{SecretKey, SecretKind};
    use nexus_ring_buffer::{Ring, Sealer, Sizing, Stats};
    use serde_json::{json, Value};

    use crate::link;

    pub type LinkStore = Arc<Mutex<(nexus_keystore::KeyStore, nexus_track_link::LinkKeys)>>;

    /// A write failure raises at most one Warning a minute (every failure is still logged).
    pub const FAIL_ALERT_EVERY_MS: u64 = 60_000;

    /// The buffer, shared by the buffer thread (appends) and N-6 replay (reads and confirms).
    /// Its own lock: neither ever holds the tracking lock while touching the disk.
    pub type BufRing = Arc<Mutex<Ring<StoreSealer>>>;

    #[derive(Default)]
    pub struct Status {
        pub ring: Option<BufRing>,
        /// N-6: a replay is under way (announced) and how many records it has delivered.
        pub replaying: bool,
        pub replayed: u64,
        pub running: bool,
        pub sizing: Option<Sizing>,
        pub capacity: u64,
        pub stats: Option<Stats>,
        pub stored: u64,
        pub last_error: Option<String>,
    }

    /// The buffer key never leaves the key store; the store is shared with N-4 sealing.
    pub struct StoreSealer {
        store: LinkStore,
        key: SecretKey,
    }

    impl Sealer for StoreSealer {
        fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
            crate::trust::node().check()?; // HZ-5: nothing sealed once untrusted
            let g = self
                .store
                .lock()
                .map_err(|_| "key store lock poisoned".to_string())?;
            g.0.aes_gcm_seal(&self.key, aad, plaintext)
                .map_err(|e| crate::trust::node().failed("buffer sealing", &e))
        }
        fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Option<Vec<u8>>, String> {
            crate::trust::node().check()?;
            let g = self
                .store
                .lock()
                .map_err(|_| "key store lock poisoned".to_string())?;
            g.0.aes_gcm_open(&self.key, aad, sealed)
                .map_err(|e| crate::trust::node().failed("buffer opening", &e))
        }
    }

    fn env_u64(name: &str) -> Option<u64> {
        std::env::var(name).ok()?.parse().ok()
    }

    /// The default ([`Sizing::DEFAULT`]: 750 tracks, every 5 s, 72 h), with any setting
    /// overridden by NAD_BUFFER_TRACKS, NAD_BUFFER_INTERVAL_S and NAD_BUFFER_HOURS.
    pub fn sizing() -> Sizing {
        let d = Sizing::DEFAULT;
        Sizing {
            tracks: env_u64("NAD_BUFFER_TRACKS").unwrap_or(d.tracks),
            interval_s: env_u64("NAD_BUFFER_INTERVAL_S")
                .unwrap_or(d.interval_s)
                .max(1),
            hours: env_u64("NAD_BUFFER_HOURS").unwrap_or(d.hours),
            payload_bytes: d.payload_bytes,
        }
    }

    fn sizing_json(z: &Sizing, capacity: u64) -> Value {
        json!({"tracks": z.tracks, "interval_s": z.interval_s, "hours": z.hours,
               "record_bytes": z.record_bytes(), "capacity_bytes": capacity})
    }

    /// N-6: the next records the core has not confirmed, oldest first, as the envelopes the
    /// core would have received. Only after rejoin **and** once the core's revocation list has
    /// been applied (A-7a order); otherwise nothing, with the reason.
    pub fn replay_batch(
        shared: &Arc<Mutex<link::Shared>>,
        status: &Arc<Mutex<Status>>,
        max: usize,
    ) -> Result<Value, String> {
        let (ready, reason, now) = {
            let s = shared.lock().unwrap();
            let isolated = s.monitor.status().as_str() == "ISOLATED";
            // A-7a's rule, kept in one place: connected, and revocations applied since rejoining.
            let reason = if isolated {
                Some("ISOLATED")
            } else if !s.sessions.may_replay() {
                Some("REVOCATIONS_PENDING")
            } else {
                None
            };
            (reason.is_none(), reason, link::now_ms(&s))
        };
        if !ready {
            return Ok(json!({"ready": false, "reason": reason, "envelopes": []}));
        }
        let ring = status
            .lock()
            .unwrap()
            .ring
            .clone()
            .ok_or("buffer not started")?;
        let (records, bad, pending) = {
            let r = ring.lock().unwrap();
            let (records, bad) = r.pending(max).map_err(|e| e.to_string())?;
            (records, bad, r.stats().pending)
        };
        let mut events = Vec::new();
        if bad > 0 {
            events.push(json!({"kind": "replay_record_unreadable", "t_ms": now, "records": bad}));
            events.push(json!({"kind": "alert", "t_ms": now, "level": "WARNING",
                "message": format!("{} buffered record unreadable during replay; later records in \
                    that segment are held back", link::EDGE_NODE_ID)}));
        }
        let mut envelopes = Vec::new();
        for rec in &records {
            match serde_json::from_slice::<Value>(&rec.payload) {
                Ok(env) => envelopes.push(json!({"seq": rec.seq, "ts_ms": rec.ts_ms,
                    "subject": nexus_track_link::subject(link::EDGE_NODE_ID), "envelope": env})),
                // Stored by this edge, opened with its key: should never happen. Sent as it is
                // so the core refuses and audits it; never skipped silently.
                Err(_) => envelopes.push(json!({"seq": rec.seq, "ts_ms": rec.ts_ms,
                    "subject": nexus_track_link::subject(link::EDGE_NODE_ID),
                    "envelope": String::from_utf8_lossy(&rec.payload)})),
            }
        }
        {
            let mut st = status.lock().unwrap();
            if !st.replaying && !records.is_empty() {
                st.replaying = true;
                st.replayed = 0;
                events.push(
                    json!({"kind": "replay_started", "t_ms": now, "pending": pending,
                    "from_seq": records[0].seq}),
                );
            }
        }
        if !events.is_empty() {
            shared.lock().unwrap().events.extend(events);
        }
        Ok(json!({"ready": true, "envelopes": envelopes, "pending": pending}))
    }

    /// N-6: the core has answered for every record up to `through` (accepted, or refused and
    /// audited at the core). Those records are released; when none are left, replay is done.
    pub fn replay_ack(
        shared: &Arc<Mutex<link::Shared>>,
        status: &Arc<Mutex<Status>>,
        through: u64,
    ) -> Result<Value, String> {
        let ring = status
            .lock()
            .unwrap()
            .ring
            .clone()
            .ok_or("buffer not started")?;
        let (released, pending) = {
            let mut r = ring.lock().unwrap();
            let released = r.ack_through(through).map_err(|e| e.to_string())?;
            (released, r.stats().pending)
        };
        let mut st = status.lock().unwrap();
        st.replayed += released;
        st.stats = Some(ring.lock().unwrap().stats());
        if st.replaying && pending == 0 {
            st.replaying = false;
            let mut s = shared.lock().unwrap();
            let now = link::now_ms(&s);
            s.events.push(json!({"kind": "replay_complete", "t_ms": now,
                "records": st.replayed, "through_seq": through}));
        }
        Ok(json!({"released": released, "pending": pending}))
    }

    pub fn status_json(st: &Status) -> Value {
        let s = st.stats;
        json!({
            "running": st.running,
            "sizing": st.sizing.map(|z| sizing_json(&z, st.capacity)),
            "records": s.map(|s| s.records), "bytes": s.map(|s| s.bytes),
            "oldest_ms": s.and_then(|s| s.oldest_ms), "newest_ms": s.and_then(|s| s.newest_ms),
            "dropped_records": s.map(|s| s.dropped_records),
            "pending": s.map(|s| s.pending), "acked": s.and_then(|s| s.acked),
            "replaying": st.replaying,
            "stored": st.stored,
            "last_error": st.last_error,
        })
    }

    fn push(shared: &Arc<Mutex<link::Shared>>, events: Vec<Value>) {
        if !events.is_empty() {
            shared.lock().unwrap().events.extend(events);
        }
    }

    /// Opens the buffer (NAD_BUFFER_DIR, required) with its key from the key store (made when
    /// `generate`, in CI) and starts the thread. Settings come from the environment only.
    pub fn start(
        shared: Arc<Mutex<link::Shared>>,
        store: LinkStore,
        generate: bool,
        status: Arc<Mutex<Status>>,
    ) -> Result<Value, String> {
        if status.lock().unwrap().running {
            return Err("buffer already running".into());
        }
        let dir = std::env::var("NAD_BUFFER_DIR").map_err(|_| "NAD_BUFFER_DIR is not set")?;
        let size = sizing();
        let capacity = env_u64("NAD_BUFFER_BYTES").unwrap_or_else(|| size.bytes());
        let tick =
            Duration::from_millis(env_u64("NAD_BUFFER_TICK_MS").unwrap_or(size.interval_s * 1_000));
        let label = nexus_ring_buffer::key_label(link::EDGE_NODE_ID);
        let key = {
            let g = store.lock().unwrap();
            // `generate` (CI) makes the key only if it is not there yet: a second key with the
            // same label would make the label unusable (AmbiguousKey), and so the buffer.
            match g.0.secret_key(&label, SecretKind::Aes) {
                Err(nexus_keystore::KeyStoreError::KeyNotFound(_)) if generate => {
                    g.0.generate_secret_key(&label, SecretKind::Aes)
                }
                other => other,
            }
            .map_err(|e| e.to_string())?
        };
        let sealer = StoreSealer {
            store: store.clone(),
            key,
        };
        let (ring, report) =
            Ring::open(std::path::Path::new(&dir), capacity, sealer).map_err(|e| e.to_string())?;
        let ring: BufRing = Arc::new(Mutex::new(ring));
        {
            let mut st = status.lock().unwrap();
            st.ring = Some(ring.clone());
            st.running = true;
            st.sizing = Some(size);
            st.capacity = capacity;
            st.stats = Some(ring.lock().unwrap().stats());
        }
        {
            let mut s = shared.lock().unwrap();
            let t = link::now_ms(&s);
            s.events.push(json!({"kind": "buffer_started", "t_ms": t,
                "sizing": sizing_json(&size, capacity), "found_records": report.records,
                "bad_records": report.bad_records, "damaged_segments": report.damaged_segments}));
        }
        let out = json!({"sizing": sizing_json(&size, capacity), "found_records": report.records,
                         "bad_records": report.bad_records});
        std::thread::spawn(move || {
            let mut last_fail_alert: Option<u64> = None;
            loop {
                std::thread::sleep(tick);
                // Copy the tracker and let go of the lock at once. N-9: building 5,000 track
                // messages under the lock held sensor input up for 60 ms; a copy takes ~1 ms.
                let (stop, now, copy) = {
                    let s = shared.lock().unwrap();
                    let now = link::now_ms(&s);
                    let isolated = s.monitor.status().as_str() == "ISOLATED";
                    (s.stop, now, isolated.then(|| s.tracker.clone()))
                };
                let tracks: Vec<Value> = match &copy {
                    Some(tr) => tr
                        .tracks()
                        .filter(|t| !t.stale)
                        .filter_map(|t| {
                            tr.telemetry(t.id, now, &link::uuid_v7(), &link::utc_now(), "")
                        })
                        .collect(),
                    None => Vec::new(),
                };
                if stop {
                    break;
                }
                let mut events = Vec::new();
                let (mut stored, mut failed, mut error) = (0u64, 0u64, None);
                for tel in tracks {
                    let sealed = crate::trust::node().check().and_then(|()| {
                        let g = store.lock().unwrap();
                        nexus_track_link::seal(&g.0, &g.1, tel).map_err(|e| match e {
                            nexus_track_link::SealError::KeyStore(k) => {
                                crate::trust::node().failed("track sealing", &k)
                            }
                            e => e.to_string(),
                        })
                    });
                    let result = match sealed {
                        Ok(env) => ring
                            .lock()
                            .unwrap()
                            .append(now, &serde_json::to_vec(&env).unwrap_or_default())
                            .map_err(|e| e.to_string()),
                        Err(e) => Err(format!("track message could not be sealed: {e}")),
                    };
                    match result {
                        Ok(dropped) => {
                            stored += 1;
                            for d in dropped {
                                events.push(json!({"kind": "buffer_dropped", "t_ms": now,
                                    "records": d.records, "from_ms": d.from_ms, "to_ms": d.to_ms}));
                                events.push(json!({"kind": "alert", "t_ms": now, "level": "WARNING",
                                    "message": format!("{} track buffer full: {} oldest records dropped \
                                        (edge time {} to {} ms); keeping the newest",
                                        link::EDGE_NODE_ID, d.records, d.from_ms, d.to_ms)}));
                            }
                        }
                        Err(e) => {
                            failed += 1;
                            error = Some(e);
                        }
                    }
                }
                if let Some(e) = &error {
                    events.push(json!({"kind": "buffer_write_failed", "t_ms": now,
                        "records": failed, "error": e}));
                    if last_fail_alert.is_none_or(|t| now.saturating_sub(t) >= FAIL_ALERT_EVERY_MS)
                    {
                        last_fail_alert = Some(now);
                        events.push(json!({"kind": "alert", "t_ms": now, "level": "WARNING",
                            "message": format!("{} track buffer write failed ({failed} records): {e}; \
                                tracking and display continue", link::EDGE_NODE_ID)}));
                    }
                }
                {
                    let mut st = status.lock().unwrap();
                    st.stats = Some(ring.lock().unwrap().stats());
                    st.stored += stored;
                    if error.is_some() {
                        st.last_error = error;
                    }
                }
                push(&shared, events);
                // HZ-5: a key store failure while sealing makes this host untrusted; say so once.
                crate::trust::node().announce(
                    &shared,
                    link::NODE_ID,
                    "no track message is sealed or buffered",
                );
            }
            status.lock().unwrap().running = false;
        });
        Ok(out)
    }
}

/// C-2: the operator console, served from this node over mutual TLS (nexus-console-server).
#[cfg(feature = "harness")]
mod console {
    use std::sync::{Arc, Mutex};

    /// The console's `/tracks`: the display feed's newest frame. Takes only the display
    /// feed's lock, never access control (A-4).
    struct DisplayFeed(Arc<Mutex<crate::display::Feed>>);

    impl nexus_console_server::TrackFeed for DisplayFeed {
        fn latest(&self) -> Option<Arc<str>> {
            self.0.lock().ok()?.latest()
        }
    }

    /// C-3: an acknowledgment from the console. The edge checks the session, records it on the
    /// alert and audits it (crate::link::ack_alert). Not on the display path (A-4).
    struct EdgeAcks(Arc<Mutex<crate::link::Shared>>);

    impl nexus_console_server::AlertAck for EdgeAcks {
        fn ack(&self, id: u64, principal: &str) -> (bool, String) {
            let mut s = self.0.lock().unwrap();
            let r = crate::link::ack_alert(&mut s, id, principal);
            (r["decision"] == "ALLOW", r.to_string())
        }
    }

    /// C-5: card sign-in and session state for the console. The session lives here, on the
    /// edge (A-3), never in the browser. Not on the display path (A-4).
    struct EdgeSignIn(Arc<Mutex<crate::link::Shared>>);

    impl nexus_console_server::SignIn for EdgeSignIn {
        fn view(&self, principal: &str) -> nexus_console_server::SessionView {
            crate::link::console_session(&self.0.lock().unwrap(), principal)
        }
        fn sign_in(&self, principal: &str) -> (bool, String) {
            crate::link::console_sign_in(&mut self.0.lock().unwrap(), principal)
        }
    }

    /// C-6: the isolated co-sign from the console. The edge checks both cards, has them sign
    /// through the console's card reader, decides with A-5a and audits every step. Not on the
    /// display path (A-4).
    struct EdgeCoSign(Arc<Mutex<crate::link::Shared>>);

    impl nexus_console_server::CoSignDesk for EdgeCoSign {
        fn state(&self, principal: &str, cert: &[u8]) -> Option<nexus_console_server::CoSignState> {
            crate::link::console_cosign_state(&self.0.lock().unwrap(), principal, cert)
        }
        fn step(
            &self,
            step: nexus_console_server::CoSignStep,
            principal: &str,
            cert: &[u8],
        ) -> (bool, String) {
            crate::link::console_cosign_step(&mut self.0.lock().unwrap(), step, principal, cert)
        }
    }

    fn read(name: &str) -> Result<Vec<u8>, String> {
        let path = std::env::var(name).map_err(|_| format!("{name} is not set"))?;
        std::fs::read(&path).map_err(|e| format!("{name} ({path}): {e}"))
    }

    /// Starts the console server if `NAD_CONSOLE_LISTEN` is set; returns its port.
    pub fn start(
        feed: Arc<Mutex<crate::display::Feed>>,
        shared: Arc<Mutex<crate::link::Shared>>,
    ) -> Result<Option<u16>, String> {
        let Ok(addr) = std::env::var("NAD_CONSOLE_LISTEN") else {
            return Ok(None);
        };
        let config = nexus_console_server::tls_config(
            &read("NAD_CONSOLE_CA")?,
            &read("NAD_CONSOLE_CRL")?,
            &read("NAD_CONSOLE_CERT")?,
            &read("NAD_CONSOLE_KEY")?,
        )
        .map_err(|e| e.to_string())?;
        let dir = std::env::var("NAD_CONSOLE_DIR").map_err(|_| "NAD_CONSOLE_DIR is not set")?;
        let site = nexus_console_server::Site::load(std::path::Path::new(&dir))
            .map_err(|e| e.to_string())?
            .with_feed(Arc::new(DisplayFeed(feed)))
            .with_signin(Arc::new(EdgeSignIn(shared.clone())))
            .with_cosign(Arc::new(EdgeCoSign(shared.clone())))
            .with_acks(Arc::new(EdgeAcks(shared.clone())));
        // C-6: the console's card reader. Harness builds: a stand-in holding the run's throwaway
        // test cards (E-1). Without it every card step is refused (CARD_DID_NOT_SIGN).
        if let Ok(dir) = std::env::var("NAD_CONSOLE_CARD_READER") {
            let reader = crate::link::TestCardReader::load(std::path::Path::new(&dir))?;
            shared.lock().unwrap().card_reader = Some(reader);
        }
        let listener =
            std::net::TcpListener::bind(&addr).map_err(|e| format!("console on {addr}: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        std::thread::spawn(move || {
            nexus_console_server::serve(listener, config, Arc::new(site), stop)
        });
        Ok(Some(port))
    }
}

#[cfg(feature = "harness")]
impl Svc {
    /// N-4: opens the key store (settings and PIN from the environment, never the channel) and
    /// finds or makes this edge's track-message keys. A refused PIN is audited (A-9).
    fn open_link(&mut self, key_id: &str, generate: bool) -> Result<serde_json::Value, String> {
        use nexus_keystore::{pin_from_env, KeyStore, KeyStoreConfig};
        let cfg = KeyStoreConfig::from_env().map_err(|e| e.to_string())?;
        let pin = pin_from_env("SOFTHSM_USER_PIN").map_err(|e| e.to_string())?;
        let shared = self.shared.clone();
        let store = KeyStore::open(&cfg, &pin, link::NODE_ID, &mut |event| {
            let mut s = shared.lock().unwrap();
            let t = link::now_ms(&s);
            link::audit(&mut s, t, event);
        })
        .map_err(|e| e.to_string())?;
        // OP-1: only this node's mode's keys (training and operational never share keys).
        let mode = self.shared.lock().unwrap().mode;
        let keys = if generate {
            nexus_track_link::LinkKeys::generate_in(&store, mode, link::EDGE_NODE_ID, key_id)
        } else {
            nexus_track_link::LinkKeys::load_in(&store, mode, link::EDGE_NODE_ID, key_id)
        }
        .map_err(|e| e.to_string())?;
        let out = serde_json::json!({"edge_id": keys.edge_id, "key_id": keys.key_id});
        self.track_link = Some(std::sync::Arc::new(std::sync::Mutex::new((store, keys))));
        Ok(out)
    }
}

#[cfg(feature = "harness")]
impl nexus_harness_control::Service for Svc {
    fn name(&self) -> &'static str {
        "nexus-edge"
    }
    fn schema_ids(&self) -> Vec<&'static str> {
        nexus_schemas::ALL.iter().map(|(id, _)| *id).collect()
    }
    fn capabilities(&self) -> Vec<&'static str> {
        vec![
            "login_gate",
            "edge_status",
            "backhaul_faults",
            "events",
            "edge_sessions",
            "security_log",
            "display_feed",
            "cosign",
            "core_revocations",
            "containment",
            "sensor_ingest",
            "tracking",
            "track_link",
            "console",
            "console_cosign",
            "aero_reference",
            "health_report",
            "track_buffer",
            "cluster_roles",
            "capacity_feed",
            "alerts",
            "live_feed",
            "feed_health",
            "node_mode",
            "clock_watch",
            "rehome",
            "keystore_trust",
            "insider_watch",
            "rehome_return",
        ]
    }
    fn handle(
        &mut self,
        op: &str,
        req: &serde_json::Value,
    ) -> Option<Result<serde_json::Value, String>> {
        use serde_json::json;
        let num = |k: &str| req.get(k).and_then(serde_json::Value::as_f64);
        // N-4: signed, encrypted track messages. The keys live in the key store (E-2); this
        // channel only names them. `generate` makes them (CI, one shared token for edge and
        // core); otherwise they must already be there (ADR-008 key ceremony).
        if op == "link_keys" {
            let key_id = req
                .get("key_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("v1");
            let generate = req.get("generate").and_then(serde_json::Value::as_bool) == Some(true);
            return Some(self.open_link(key_id, generate));
        }
        // N-5: start the encrypted ring buffer (needs `link_keys` first: what is stored is the
        // sealed track message N-4 would send). `generate` makes the buffer key (CI only).
        if op == "buffer_start" {
            let Some(link_store) = &self.track_link else {
                return Some(Err("no track-message keys: run link_keys first".into()));
            };
            let generate = req.get("generate").and_then(serde_json::Value::as_bool) == Some(true);
            return Some(buffer::start(
                self.shared.clone(),
                link_store.clone(),
                generate,
                self.buffer.clone(),
            ));
        }
        // N-6: replay through the harness, standing in for the bus (WIRE-1): the harness hands
        // each envelope to the core and reports how far the core has answered.
        if op == "replay_batch" {
            let max = req
                .get("max")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(100) as usize;
            return Some(buffer::replay_batch(&self.shared, &self.buffer, max));
        }
        if op == "replay_ack" {
            let Some(through) = req.get("through").and_then(serde_json::Value::as_u64) else {
                return Some(Err("through is required".into()));
            };
            return Some(buffer::replay_ack(&self.shared, &self.buffer, through));
        }
        // HZ-5: whether this host still trusts its key store, and why not.
        if op == "trust_status" {
            return Some(Ok(trust::node().status_json()));
        }
        if op == "buffer_status" {
            return Some(Ok(buffer::status_json(&self.buffer.lock().unwrap())));
        }
        // N-7: the N+1 pair. Settings in the request; the heartbeat key from the key store.
        if op == "cluster_start" {
            if self.cluster.is_some() {
                return Some(Err("cluster already started".into()));
            }
            return Some(
                cluster::start(self.shared.clone(), self.started, req).map(|c| {
                    let st = c.status();
                    self.cluster = Some(c);
                    st
                }),
            );
        }
        if matches!(
            op,
            "cluster_status"
                | "suppress_heartbeats"
                | "drop_heartbeats"
                | "delay_heartbeat"
                | "fail_attestation"
                | "restore_attestation"
                | "last_heartbeat_wire"
                | "degrade"
        ) {
            let Some(c) = &self.cluster else {
                return Some(Err("cluster not started: run cluster_start first".into()));
            };
            return Some(if op == "cluster_status" {
                Ok(c.status())
            } else {
                c.fault(op, req)
            });
        }
        // RH-1: a site host beacons its neighbours; a neighbour watches the site and takes its
        // sensors when both hosts are lost (the site's signed configuration names it).
        if op == "rehome_beacon_start" {
            let Some(c) = &self.cluster else {
                return Some(Err("cluster not started: run cluster_start first".into()));
            };
            if self.beacon.is_some() {
                return Some(Err("beacon already started".into()));
            }
            return Some(
                rehome::beacon_start(c, &self.shared, self.started, req).map(|b| {
                    self.beacon = Some(b);
                    json!({"started": true})
                }),
            );
        }
        if op == "rehome_watch" {
            if self.watch.is_some() {
                return Some(Err("already watching a site".into()));
            }
            return Some(
                rehome::watch_start(self.shared.clone(), self.started, req).map(|w| {
                    let st = w.status_json();
                    self.watch = Some(w);
                    st
                }),
            );
        }
        if op == "rehome_status" {
            return Some(Ok(self
                .watch
                .as_ref()
                .map_or(json!(null), rehome::Watch::status_json)));
        }
        // RH-3: a supervisor asks for the site's feeds to go home (in the field, from the
        // console; here the harness stands in). Refused unless the rules hold; audited by name.
        if op == "rehome_return" {
            let Some(w) = &self.watch else {
                return Some(Err("not watching a site".into()));
            };
            let s = |k: &str| {
                req.get(k)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string()
            };
            return Some(w.request_return(&self.shared, &s("by"), &s("role")));
        }
        if op == "rehome_key" {
            return Some(rehome::key_op(&self.shared, req));
        }
        // N-8: re-admission of a fenced host, a person's step in three parts.
        if matches!(op, "readmit_check" | "join_as_standby" | "accept_standby") {
            let Some(c) = &self.cluster else {
                return Some(Err("cluster not started: run cluster_start first".into()));
            };
            let by = req
                .get("by")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if by.is_empty() {
                return Some(Err(
                    "by (the person re-admitting the host) is required".into()
                ));
            }
            return Some(match op {
                "readmit_check" => Ok(c.readmit_check(by)),
                "join_as_standby" => c.join_as_standby(req),
                _ => c.accept_standby(req),
            });
        }
        // N-7: only the primary holding the virtual IP takes sensor input. The others refuse,
        // and say so (sensors send to the virtual IP; anything else reaching a host is stray).
        if matches!(op, "ingest_hex" | "ingest_scenario" | "ingest_spoof") {
            if let Some(c) = &self.cluster {
                let st = c.state.lock().unwrap();
                if !st.may_ingest() {
                    let role = st.role.as_str();
                    drop(st);
                    let mut s = self.shared.lock().unwrap();
                    let t = link::now_ms(&s);
                    s.events.push(json!({"kind": "ingest_refused", "t_ms": t,
                        "reason": "NOT_VIP_OWNER", "detail": format!("this host is {role}")}));
                    return Some(Ok(json!({"refused": "NOT_VIP_OWNER", "accepted": 0})));
                }
            }
        }
        // LF-1: listen for the sensors' UDP datagrams. In the field the sensors send to the
        // site's virtual IP, which only the primary holds (N-7).
        if op == "feed_listen" {
            if self.udp.is_some() {
                return Some(Err("already listening: feed_stop first".into()));
            }
            let bind = req
                .get("bind")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("127.0.0.1:0");
            return Some(udp::start(self.shared.clone(), bind).map(|l| {
                let port = l.port;
                self.udp = Some(l);
                json!({"port": port})
            }));
        }
        if op == "feed_stop" {
            if let Some(l) = self.udp.take() {
                udp::stop(l);
            }
            return Some(Ok(json!({"stopped": true})));
        }
        // N-9: a full-rate sensor feed (TC-S-01, -04, -05). Like any sensor input, it goes to
        // the host holding the virtual IP only.
        if op == "load_start" {
            if self.load.is_some() {
                return Some(Err("a feed is already running: load_stop first".into()));
            }
            if let Some(c) = &self.cluster {
                if !c.state.lock().unwrap().may_ingest() {
                    return Some(Err("NOT_VIP_OWNER: this host takes no sensor input".into()));
                }
            }
            return Some(load::start(self.shared.clone(), req).map(|f| {
                self.load = Some(f);
                json!({"started": true})
            }));
        }
        if op == "load_stop" {
            return Some(match self.load.take() {
                Some(f) => Ok(load::stop(f, &self.shared)),
                None => Err("no feed running".into()),
            });
        }
        // C-2: where the console is served, if it is (the page and /tracks need a card).
        if op == "console" {
            return Some(Ok(json!({"port": self.console_port})));
        }
        // C-6: a shorter console co-sign grant (1..15 min), so a test can watch it expire.
        if op == "console_cosign_minutes" {
            let m = req
                .get("minutes")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(15);
            let mut s = self.shared.lock().unwrap();
            s.console_cosign = nexus_edge_access::ConsoleCoSign::new().with_minutes(m);
            return Some(Ok(json!({})));
        }
        if op == "seal_track" {
            let id = num("id").unwrap_or(0.0) as u32;
            let Some(link_store) = &self.track_link else {
                return Some(Err("no track-message keys: run link_keys first".into()));
            };
            let guard = link_store.lock().unwrap();
            let (store, keys) = (&guard.0, &guard.1);
            let telemetry = {
                let s = self.shared.lock().unwrap();
                let t = link::now_ms(&s);
                s.tracker
                    .telemetry(id, t, &link::uuid_v7(), &link::utc_now(), "")
            };
            let Some(telemetry) = telemetry else {
                return Some(Err(format!("no track {id}")));
            };
            // HZ-5: refused once untrusted; a key store failure here makes the host untrusted.
            let sealed = crate::trust::node().check().and_then(|()| {
                nexus_track_link::seal(store, keys, telemetry)
                    .map(|envelope| {
                        json!({"subject": nexus_track_link::subject(&keys.edge_id),
                               "envelope": envelope})
                    })
                    .map_err(|e| match e {
                        nexus_track_link::SealError::KeyStore(k) => {
                            crate::trust::node().failed("track sealing", &k)
                        }
                        e => e.to_string(),
                    })
            });
            drop(guard);
            crate::trust::node().announce(
                &self.shared,
                link::NODE_ID,
                "no track message is sealed or buffered",
            );
            return Some(sealed);
        }
        // A-4: answered from the display feed alone, without the access-control lock.
        if op == "display_frames" {
            let from = req
                .get("from_ms")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let to = req
                .get("to_ms")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(u64::MAX);
            let n = self.feed.lock().unwrap().frames_between(from, to);
            return Some(Ok(json!({"frames": n})));
        }
        // LF-2 tests: the newest console frame, exactly as the console reads it.
        if op == "display_frame" {
            let latest = self.feed.lock().unwrap().latest();
            return Some(
                latest
                    .ok_or_else(|| "no frame yet".to_string())
                    .and_then(|f| serde_json::from_str(&f).map_err(|e| e.to_string())),
            );
        }
        let mut s = self.shared.lock().unwrap();
        // HZ-1: the clock check, and the harness's clock step (stands in for `date -s`).
        if let Some(r) = clock::handle(&mut s, op, req) {
            return Some(r);
        }
        Some(match op {
            // Every sign-in decision is logged, this one included (A-9).
            "login_gate" => login_gate(req).map(|r| {
                let t = link::now_ms(&s);
                link::audit(&mut s, t, r["audit"].clone());
                r
            }),
            "edge_status" => Ok(json!({"status": s.monitor.status().as_str()})),
            "cut_backhaul" => {
                s.link.connected = false;
                Ok(json!({}))
            }
            "restore_backhaul" => {
                s.link.connected = true;
                Ok(json!({}))
            }
            "set_loss" => match num("pct") {
                Some(p) if (0.0..=100.0).contains(&p) => {
                    s.link.loss_pct = p;
                    Ok(json!({}))
                }
                other => Err(format!("pct must be 0-100, got {other:?}")),
            },
            "set_latency" => match num("ms") {
                Some(ms) if ms >= 0.0 => {
                    s.link.latency_ms = ms;
                    Ok(json!({}))
                }
                other => Err(format!("ms must be >= 0, got {other:?}")),
            },
            // Failure case 1: the probe itself stops reporting.
            "pause_link_probe" => {
                s.probe_paused = req
                    .get("paused")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true);
                Ok(json!({}))
            }
            // A-3: sign in, ask a session's mode, try a control action.
            "edge_login" => {
                let principal = req
                    .get("principal")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let local = req
                    .get("local")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true);
                if principal.is_empty() {
                    return Some(Err("principal is required".into()));
                }
                // A-11: the role and site the test core signs in (default: an operator at
                // this edge's site; `"site": null` for a card that names none).
                let role = req
                    .get("role")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("operator");
                let site = match req.get("site") {
                    None => Some(link::SITE_ID),
                    Some(v) => v.as_str(),
                };
                let token = s.test_core.mint_as(principal, link::DEVICE, 0, role, site);
                let origin = if local {
                    nexus_edge_access::Origin::Console
                } else {
                    nexus_edge_access::Origin::Remote
                };
                let now = std::time::SystemTime::now();
                let (d, audit) =
                    s.sessions
                        .open(principal, &token, link::DEVICE, origin, "10.20.4.17", now);
                let t = link::now_ms(&s);
                link::audit(&mut s, t, audit);
                Ok(json!({"decision": d.as_str()}))
            }
            "edge_session_mode" => {
                let principal = req
                    .get("principal")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                Ok(json!({"mode": s.sessions.mode(principal).map(|m| m.as_str())}))
            }
            "edge_control" => {
                let principal = req
                    .get("principal")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let action = req
                    .get("action")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("TRACK_OVERRIDE");
                let now = std::time::SystemTime::now();
                let (d, audit) = s.sessions.control(principal, action, now);
                let t = link::now_ms(&s);
                let indicators = audit["threat_indicators"].clone();
                link::audit(&mut s, t, audit);
                link::raise_insider_alerts(&mut s, t);
                Ok(json!({"decision": d.as_str(), "indicators": indicators}))
            }
            // A-9: walk the whole security log and check every link, hash and checkpoint.
            // With a stream (A-9b) the walk reads the stream itself, from its first entry.
            "security_log" => Ok(s.log.check()),
            // A-5c: what the core sends the edge for the co-sign (its CA root and revocation
            // list), the card exchange itself, and the core's revocation lists (A-6/A-7a).
            "core_trust_update" => link::trust_update(&mut s, req),
            "cosign_challenge" => {
                let now = std::time::SystemTime::now();
                match s.sessions.cosign_challenge(now) {
                    Some(c) => Ok(json!({"challenge": nexus_edge_access::hex(&c)})),
                    None => Err("no co-sign desk: send core_trust_update first".into()),
                }
            }
            "cosign_message" => link::cosign_message(req),
            "grant_control" => link::grant_control(&mut s, req),
            // HZ-3: a configuration push with both cards, and the thresholds in force.
            "config_cosign_message" => link::config_cosign_message(req),
            "config_push" => link::config_push(&mut s, req),
            "insider_thresholds" => {
                let th = s.sessions.insider_thresholds();
                Ok(
                    json!({"track_overrides": th.track_overrides, "window_s": th.window_s,
                          "source": th.source}),
                )
            }
            "core_revoke" => link::core_revoke(&mut s, req),
            "core_hold_revocations" => {
                s.core_lists.hold = req
                    .get("hold")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true);
                Ok(json!({}))
            }
            "core_push_revocations" => {
                let stale = req
                    .get("signed_before_cut")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let t = link::now_ms(&s);
                Ok(link::push_revocations(&mut s, t, stale))
            }
            "may_replay" => Ok(json!({"may_replay": s.sessions.may_replay()})),
            // A-10: the three breach triggers, and what containment leaves behind.
            "run_binary" => breach::run_binary(&mut s, req),
            "present_cert" => breach::present_cert(&mut s, req),
            "verify_request" => breach::verify_request(&mut s, req),
            "probe" => Ok(breach::probe(&s, req)),
            "snapshot" => Ok(breach::snapshot_info(&s, req)),
            // N-1: sensor input. `ingest_hex` takes one raw ASTERIX block; `ingest_scenario`
            // feeds the simulator's seeded radar and ADS-B traffic at time `t_s` of the scenario.
            "ingest_hex" => {
                let hex = req
                    .get("hex")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let bytes: Result<Vec<u8>, _> = (0..hex.len() / 2)
                    .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16))
                    .collect();
                match bytes {
                    Ok(b) if hex.len().is_multiple_of(2) => {
                        let t = link::now_ms(&s);
                        Ok(link::ingest_block(&mut s, &b, t))
                    }
                    _ => Err("hex must be pairs of hex digits".into()),
                }
            }
            "ingest_scenario" => {
                let seed = req
                    .get("seed")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(1);
                let count = req
                    .get("count")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(20) as usize;
                let t_s = num("t_s").unwrap_or(0.0);
                let mut sc = nexus_asterix::scenario::Scenario::new(
                    seed,
                    count.min(5000),
                    link::SITE.0,
                    link::SITE.1,
                );
                // OP-1 tests: `live` clears the SIM flag to stand in for a live feed. The traffic
                // is still the seeded synthetic scenario (G-2 R-3).
                sc.simulated = !req
                    .get("live")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                match (sc.radar_blocks(0.0, t_s), sc.adsb_blocks(0.0, t_s)) {
                    (Ok(r), Ok(a)) => {
                        let t = link::now_ms(&s);
                        let (mut accepted, mut refused) = (0u64, 0u64);
                        for b in r.iter().chain(a.iter()) {
                            let v = link::ingest_block(&mut s, b, t);
                            accepted += v["accepted"].as_u64().unwrap_or(0);
                            refused += u64::from(v.get("refused").is_some());
                        }
                        Ok(json!({"accepted": accepted, "refused_blocks": refused}))
                    }
                    _ => Err("scenario could not be encoded".into()),
                }
            }
            // N-3: one aircraft's ADS-B, shifted by (d_east, d_north) NM from where the
            // scenario puts it: a spoofer, for tests. Synthetic data only (G-2 R-3).
            "ingest_spoof" => {
                let seed = req
                    .get("seed")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(1);
                let count = req
                    .get("count")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(20) as usize;
                let index = req
                    .get("index")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize;
                let t_s = num("t_s").unwrap_or(0.0);
                let mut sc = nexus_asterix::scenario::Scenario::new(
                    seed,
                    count.min(5000),
                    link::SITE.0,
                    link::SITE.1,
                );
                match sc.aircraft.get(index).cloned() {
                    None => Err("no such aircraft in the scenario".into()),
                    Some(mut a) => {
                        a.east_nm += num("d_east").unwrap_or(0.0);
                        a.north_nm += num("d_north").unwrap_or(0.0);
                        sc.aircraft = vec![a];
                        match sc.adsb_blocks(0.0, t_s) {
                            Ok(blocks) => {
                                let t = link::now_ms(&s);
                                let mut accepted = 0u64;
                                for b in &blocks {
                                    accepted += link::ingest_block(&mut s, b, t)["accepted"]
                                        .as_u64()
                                        .unwrap_or(0);
                                }
                                Ok(json!({"accepted": accepted}))
                            }
                            Err(_) => Err("spoofed report could not be encoded".into()),
                        }
                    }
                }
            }
            "ingest_counts" => {
                let id = nexus_ingest::SensorId {
                    sac: num("sac").unwrap_or(0.0) as u8,
                    sic: num("sic").unwrap_or(0.0) as u8,
                };
                let c = s.ingest.counts(id).cloned();
                let u = s.ingest.unattributed().clone();
                Ok(json!({
                    "sensor": c.map(|c| json!({"blocks": c.blocks_accepted, "reports": c.reports_accepted, "refused": c.refused})),
                    "silent": s.ingest.is_silent(id),
                    "unattributed_refused": u.refused,
                    "measurements": s.measurements,
                }))
            }
            // N-2: the edge's tracks. `track_telemetry` gives one track as telemetry.track.v3
            // with no signature, for inspection only; what goes to the core is `seal_track`
            // (N-4: signed and encrypted in the key store).
            // N-7: each track's filter state, exactly, to check a standby holds what its
            // primary holds (same IDs, same estimates).
            "track_state" => Ok(json!({"tracks": s.tracker.tracks().map(|t| json!({
                "id": t.id, "x": t.x, "p": t.p, "mode": t.mode, "hits": t.hits,
                "created_ms": t.created_ms, "last_ms": t.last_ms, "stale": t.stale,
                "flags": t.flags, "withheld": t.withheld})).collect::<Vec<_>>()})),
            "tracks" => {
                let now_ms = link::now_ms(&s);
                let ids: Vec<u32> = s.tracker.tracks().map(|t| t.id).collect();
                Ok(json!({
                    "count": ids.len(),
                    "ids": ids,
                    "stale": s.tracker.tracks().filter(|t| t.stale).count(),
                    // Total updates across live tracks: rises only while tracking runs.
                    "updates": s.tracker.tracks().map(|t| u64::from(t.hits)).sum::<u64>(),
                    "update_max_us": s.track_update_max_us,
                    // N-3: tracks with a flagged report in the last 30 s, and ADS-B reports
                    // held back for disagreeing with radar by less than 0.5 NM.
                    "flagged": s.tracker.tracks()
                        .filter(|t| nexus_tracker::flagged(t, now_ms))
                        .count(),
                    "withheld": s.tracker.withheld(),
                }))
            }
            // R-3: aerodrome data from the core. `aero_key` sets the import public key (in the
            // field it comes with the edge's configuration); `aero_push` is a bundle as it
            // arrives on the security link (subject security.aero.bundle).
            "aero_key" => link::unhex(req.get("public_key"), "public_key")
                .and_then(|key| nexus_aero_import::edge::AeroGuard::new(link::EDGE_NODE_ID, &key))
                .map(|g| {
                    s.aero = Some(g);
                    json!({"ok": true})
                }),
            "aero_push" => {
                let Some(wire) = req.get("wire").and_then(serde_json::Value::as_str) else {
                    return Some(Err("no wire".into()));
                };
                let Some(guard) = s.aero.as_mut() else {
                    return Some(Err("no import key: run aero_key first".into()));
                };
                let applied = guard.apply(wire.as_bytes(), std::time::SystemTime::now());
                let t = link::now_ms(&s);
                for e in applied.audit.clone() {
                    link::audit(&mut s, t, e);
                }
                Ok(match applied.result {
                    Ok(cycle) => json!({"applied": true, "cycle": cycle}),
                    Err(r) => json!({"applied": false, "refusal": r.indicator()}),
                })
            }
            // N-10: health messages that reached the core (taken), and the outbox counts.
            "health_sent" => Ok(json!({"messages": std::mem::take(&mut s.health.sent)})),
            "health_outbox" => {
                let (recorded, sent, waiting, dropped) = s.health.outbox.counts();
                Ok(
                    json!({"recorded": recorded, "sent": sent, "waiting": waiting,
                    "dropped_oldest": dropped, "interval_ms": s.health.interval_ms}),
                )
            }
            "incursions" => Ok(json!({"incursions": s.incursions,
                "airspace_watched": s.incursion_zones.1.len()})),
            "aero_status" => Ok(s.aero.as_ref().map_or(serde_json::Value::Null, |g| {
                g.status(std::time::SystemTime::now()).to_json()
            })),
            "track_telemetry" => {
                let id = num("id").unwrap_or(0.0) as u32;
                let t = link::now_ms(&s);
                match s
                    .tracker
                    .telemetry(id, t, &link::uuid_v7(), &link::utc_now(), "")
                {
                    Some(mut v) => {
                        v["signature_hmac"] = serde_json::Value::Null;
                        Ok(json!({"unsigned": true, "telemetry": v}))
                    }
                    None => Err(format!("no track {id}")),
                }
            }
            // Hands over every event raised since the last call, oldest first.
            "events" => {
                // C-3: every alert reaches the alert service before the events are handed over.
                link::forward_alerts(&mut s);
                s.alert_cursor = 0;
                Ok(json!({"events": std::mem::take(&mut s.events)}))
            }
            // C-3: one action acknowledges an alert line (TC-G-15 / FR-4.2). Product Owner
            // 2026-11-28, option A: any card holder with an edge session, VIEW ONLY included.
            "alert_ack" => {
                let id = num("id").unwrap_or(0.0) as u64;
                let principal = req
                    .get("principal")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                Ok(link::ack_alert(&mut s, id, principal))
            }
            "alerts" => Ok(s.alert_svc.as_ref().map_or(json!(null), |a| {
                let t = link::now_ms(&s);
                json!({"alerting": a.status(t), "panel": a.board.lock().unwrap().to_json()})
            })),
            // LF-1: bind a sensor to its source, and the feed's figures.
            "feed_bind" => {
                let id = nexus_ingest::SensorId {
                    sac: num("sac").unwrap_or(0.0) as u8,
                    sic: num("sic").unwrap_or(0.0) as u8,
                };
                match req
                    .get("source")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .parse::<std::net::SocketAddr>()
                {
                    Ok(a) => s
                        .feeds
                        .bind(id, a)
                        .map(|()| json!({"sensor": id.to_string(), "source": a.to_string()}))
                        .map_err(|e| e.to_string()),
                    Err(e) => Err(format!("source: {e}")),
                }
            }
            // LF-2: starts feed health (thresholds optional; defaults in nexus_ingest::health).
            "feed_health_start" => {
                let d = nexus_ingest::health::Thresholds::DEFAULT;
                let t = nexus_ingest::health::Thresholds {
                    late_ms: num("late_ms").unwrap_or(d.late_ms),
                    thin_fraction: num("thin_fraction").unwrap_or(d.thin_fraction),
                    baseline_ms: num("baseline_ms").map_or(d.baseline_ms, |v| v as u64),
                    warmup_ms: num("warmup_ms").map_or(d.warmup_ms, |v| v as u64),
                };
                s.feed_health = Some(nexus_ingest::health::FeedHealth::new(t));
                Ok(
                    json!({"late_ms": t.late_ms, "thin_fraction": t.thin_fraction,
                          "baseline_ms": t.baseline_ms, "warmup_ms": t.warmup_ms}),
                )
            }
            "feed_health" => Ok(serde_json::from_str(&link::feeds_json(&s)).unwrap_or_default()),
            "feed_stats" => {
                let (n, p50, p99, max) = crate::udp::figures(&s.feed_us);
                Ok(json!({
                    "datagrams": s.feeds.datagrams,
                    "refused": s.feeds.refused,
                    "unknown_sources": s.feeds.unknown_sources,
                    "bound": s.feeds.bound().map(|(a, id)| (a.to_string(), id.to_string()))
                        .collect::<std::collections::BTreeMap<_, _>>(),
                    "admitted": n,
                    "arrival_to_track_us": {"p50": p50, "p99": p99, "max": max},
                    "measurements": s.measurements,
                    "ingest_refused": s.ingest.unattributed().refused,
                }))
            }
            // LF-1 tests: the scenario's blocks as bytes, to send over UDP like a sensor would.
            "scenario_blocks" => {
                let sc = nexus_asterix::scenario::Scenario::new(
                    req.get("seed")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(1),
                    (num("count").unwrap_or(20.0) as usize).min(5000),
                    link::SITE.0,
                    link::SITE.1,
                );
                let t_s = num("t_s").unwrap_or(0.0);
                let hex = |bs: Vec<Vec<u8>>| {
                    bs.iter()
                        .map(|b| b.iter().map(|x| format!("{x:02x}")).collect::<String>())
                        .collect::<Vec<_>>()
                };
                match (sc.radar_blocks(0.0, t_s), sc.adsb_blocks(0.0, t_s)) {
                    (Ok(r), Ok(a)) => Ok(json!({"radar": hex(r), "adsb": hex(a)})),
                    _ => Err("scenario could not be encoded".into()),
                }
            }
            // OP-1: this node's mode and what it has refused.
            "edge_mode" => Ok(
                json!({"mode": s.mode.as_str(), "simulated_refused": s.sim_refused,
                "measurements": s.measurements}),
            ),
            // C-3 (TC-G-15): `count` alerts raised the way every edge alert is, as events.
            // `{n}` in the message becomes 0, 1, 2, … so a storm has distinct wording.
            "alert_raise" => {
                let count = num("count").unwrap_or(1.0).clamp(0.0, 10_000.0) as u64;
                let level = req
                    .get("level")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("WARNING");
                let message = req
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("test alert");
                let priority = req
                    .get("priority")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null);
                let t = link::now_ms(&s);
                for i in 0..count {
                    let mut e = json!({"kind": "alert", "t_ms": t, "level": level,
                        "message": message.replace("{n}", &i.to_string())});
                    if !priority.is_null() {
                        e["priority"] = priority.clone();
                    }
                    s.events.push(e);
                }
                Ok(json!({"raised": count}))
            }
            // C-3 harness fault (TC-G-14): the alert service stops taking alerts and beating.
            "alert_service" => {
                let up = req
                    .get("running")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true);
                if let Some(a) = &s.alert_svc {
                    a.running.store(up, std::sync::atomic::Ordering::Relaxed);
                }
                Ok(json!({"running": up}))
            }
            _ => return None,
        })
    }
}

/// E-4 (#61): the edge link monitor, driven by a test link in harness builds.
///
/// The probe that measures the real backhaul (production) is a follow-up; the decision
/// logic it will feed is the same `nexus_link_monitor::LinkMonitor` used here.
#[cfg(feature = "harness")]
mod link {
    use nexus_edge_access::{CoSign, CoSignRequest, CoreTokenCheck, EdgeSessions, GrantSigner};
    use nexus_link_monitor::{
        health_event, Change, LinkMonitor, NodeFigures, Sample, Status, Thresholds,
    };
    use nexus_revocation::{ListSigner, RevocationAuthority, RevocationGuard};
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant, SystemTime};

    pub const NODE_ID: &str = "edge-a";
    pub const REGION: &str = "TEST";
    /// Probe period. 5 ms keeps a full cut well inside the 100 ms islanding limit.
    pub const TICK: Duration = Duration::from_millis(5);

    /// Device id the harness signs in from.
    pub const DEVICE: &str = "edge-a-console";
    /// A-11: the site this harness edge serves (the test PKI's `TEST_SITE`).
    pub const SITE_ID: &str = "EDGE-US-SW-04";

    pub struct Shared {
        pub link: Sample,
        pub probe_paused: bool,
        pub monitor: LinkMonitor,
        pub events: Vec<Value>,
        pub stop: bool,
        pub started: Instant,
        /// A-3: the edge's sessions, checked against the core's public key.
        pub sessions: EdgeSessions,
        /// C-6: the console's co-sign desk (one open request at a time) and its card reader.
        pub console_cosign: nexus_edge_access::ConsoleCoSign,
        pub card_reader: Option<TestCardReader>,
        /// Harness stand-in for the core's token key (see Cargo.toml).
        pub test_core: TestCore,
        /// A-9: every security.audit.v1 event, hash-chained with signed checkpoints.
        pub log: SecurityLog,
        /// A-5c: harness stand-in for the core's revocation authority (A-6).
        pub core_lists: CoreLists,
        /// A-10: the CA root the core last sent (peer certificates are checked against it).
        pub ca_der: Option<Vec<u8>>,
        /// A-10: hosts (or host:port) cut off by containment. Harness stand-in for the
        /// network enforcement point.
        pub quarantined: std::collections::BTreeSet<String>,
        /// A-10: binaries hosts may run, by SHA-256.
        pub allowlist: nexus_containment::BinaryAllowlist,
        /// A-10: memory snapshots taken, by host: (SHA-256, size).
        pub snapshots: std::collections::BTreeMap<String, (String, usize)>,
        /// N-1: radar and ADS-B input. Pure logic, no link dependency: islanding never stops it.
        pub ingest: nexus_ingest::Ingest,
        /// N-1: measurements taken in so far.
        pub measurements: u64,
        /// N-2: one track per aircraft. Pure logic: islanding never stops it.
        pub tracker: nexus_tracker::Tracker,
        /// N-2: slowest single track update so far (microseconds), for the 50 ms budget.
        pub track_update_max_us: u64,
        /// N-3: when each track last raised a flag alert (one Caution per track per 30 s).
        pub flag_alert_ms: std::collections::BTreeMap<u32, u64>,
        /// PM-2: incursion vectors. The watch, the airspace of the held bundle (by its digest),
        /// the vectors found at the last check, and when that was.
        pub incursion: nexus_incursion::Watch,
        pub incursion_zones: (Option<String>, Vec<nexus_incursion::Zone>),
        pub incursions: Vec<serde_json::Value>,
        pub incursion_ms: Option<u64>,
        /// C-2: when the last air picture went to the display feed.
        pub picture_ms: Option<u64>,
        /// LF-1: which source each sensor is bound to, and what was refused.
        pub feeds: nexus_ingest::feed::Feeds,
        /// LF-1: arrival-to-track times of admitted datagrams (microseconds).
        pub feed_us: Vec<u64>,
        /// OP-1: this node's mode, from its signed configuration (TRAINING until set).
        pub mode: nexus_node_mode::Mode,
        /// OP-1: simulated reports refused in OPERATIONAL mode, by sensor ("sac/sic").
        pub sim_refused: std::collections::BTreeMap<String, u64>,
        /// OP-1: when each sensor last raised its Caution (one per sensor per minute).
        pub sim_alert_ms: std::collections::BTreeMap<String, u64>,
        /// LF-2: per-sensor rate, gaps and delay; late or thin raises one Caution. Off until
        /// `feed_health_start` (harness builds time reports on the edge clock, not UTC).
        pub feed_health: Option<nexus_ingest::health::FeedHealth>,
        pub feed_health_checked_s: u64,
        /// C-3: the alert service, and how far through `events` its alerts have been sent.
        pub alert_svc: Option<Arc<crate::alerts::Service>>,
        pub alert_cursor: usize,
        /// N-10: health messages (system.health.v2), recorded locally; sent while connected.
        pub health: Health,
        /// R-3: the edge's copy of the aerodrome register, once the import key is set.
        pub aero: Option<nexus_aero_import::edge::AeroGuard>,
        /// R-6: the airfields the console draws, from the held register.
        pub airfields: crate::airfields::Layer,
        /// N-7 standby: the tracker moves only with the primary's replicated inputs.
        pub replica: bool,
        /// N-7 primary: every input, queued for the standby.
        pub replicate: Option<std::sync::mpsc::SyncSender<nexus_standby::Op>>,
        /// N-9: the overload rule's state (see [`overload_check`]).
        pub overload: Overload,
        /// HZ-1: the clock check against the core's time.
        pub clock: crate::clock::State,
    }

    /// N-9 (TC-S-05): the edge's stated overload rule.
    ///
    /// The edge is **over capacity** while it holds more than [`RATED_TRACKS`] tracks, or a
    /// sensor block takes longer than [`BLOCK_BUDGET_MS`] from arrival to tracks updated.
    /// It then:
    ///  - keeps processing **every report, in arrival order**: nothing is shed, no track is
    ///    dropped for load (seeing never stops);
    ///  - raises one WARNING to the operator and logs `edge_overload`, with the track count
    ///    and the slowest block;
    ///  - clears only after [`OVERLOAD_CLEAR_MS`] with no breach, and logs that too.
    ///
    /// So an overload is never silent, and it never hides an aircraft.
    #[derive(Debug, Default)]
    pub struct Overload {
        pub since_ms: Option<u64>,
        pub last_breach_ms: u64,
        /// Slowest block (µs) and most tracks while over capacity, for the record.
        pub worst_block_us: u64,
        pub worst_tracks: usize,
        /// Slowest block since start (µs): the 50 ms budget, measured.
        pub block_max_us: u64,
    }

    /// SC-1 (#309): the tracks one edge is rated for. Blueprint 3.4 as revised for Sprint 7:
    /// up to 750 per edge, so ten edges carry the 7,500 maximum (N-9 rated 5,000 on one edge).
    /// The islanding buffer is sized for the same figure (N-5, `Sizing::DEFAULT`).
    pub const RATED_TRACKS: usize = 750;
    /// N-9: the edge-processing budget per sensor block (FR-1.2).
    pub const BLOCK_BUDGET_MS: u64 = 50;
    /// N-9: how long without a breach before the overload clears.
    pub const OVERLOAD_CLEAR_MS: u64 = 10_000;

    /// N-9: applies the overload rule after a block took `block_us` (see [`Overload`]).
    pub fn overload_check(s: &mut Shared, now: u64, block_us: u64) {
        let tracks = s.tracker.len();
        s.overload.block_max_us = s.overload.block_max_us.max(block_us);
        if tracks <= RATED_TRACKS && block_us <= BLOCK_BUDGET_MS * 1_000 {
            return;
        }
        s.overload.last_breach_ms = now;
        s.overload.worst_block_us = s.overload.worst_block_us.max(block_us);
        s.overload.worst_tracks = s.overload.worst_tracks.max(tracks);
        if s.overload.since_ms.is_none() {
            s.overload.since_ms = Some(now);
            let block_ms = block_us as f64 / 1000.0;
            s.events.push(
                json!({"kind": "edge_overload", "t_ms": now, "tracks": tracks,
                "rated_tracks": RATED_TRACKS, "block_ms": block_ms,
                "budget_ms": BLOCK_BUDGET_MS}),
            );
            s.events
                .push(json!({"kind": "alert", "t_ms": now, "level": "WARNING",
                "message": format!("Edge over capacity: {tracks} tracks (rated {RATED_TRACKS}), \
                    slowest sensor block {block_ms:.1} ms (budget {BLOCK_BUDGET_MS} ms). Every \
                    report is still processed in order; no track is dropped")}));
        }
    }

    /// N-9: clears the overload after [`OVERLOAD_CLEAR_MS`] without a breach (monitor tick).
    pub fn overload_tick(s: &mut Shared, now: u64) {
        if let Some(since) = s.overload.since_ms {
            if now.saturating_sub(s.overload.last_breach_ms) >= OVERLOAD_CLEAR_MS {
                s.events
                    .push(json!({"kind": "edge_overload_cleared", "t_ms": now,
                    "since_ms": since, "worst_tracks": s.overload.worst_tracks,
                    "worst_block_ms": s.overload.worst_block_us as f64 / 1000.0}));
                s.overload.since_ms = None;
                s.overload.worst_block_us = 0;
                s.overload.worst_tracks = 0;
            }
        }
    }

    /// The core's side of the revocation lists, as the edge would receive them. Harness only:
    /// the real authority signs in the core's key store and sends over the bus.
    pub struct CoreLists {
        pub auth: RevocationAuthority<SoftKey>,
        /// Core withholds lists (a slow or busy core): the edge must keep waiting.
        pub hold: bool,
        /// The last list sent, and the one the edge held when the link was cut.
        pub last: Vec<u8>,
        pub before_cut: Vec<u8>,
    }

    /// A throwaway P-256 key: the core's list key, or the edge key store's grant key.
    pub struct SoftKey(p256::ecdsa::SigningKey);

    impl SoftKey {
        pub fn random() -> Self {
            let mut b = [0u8; 32];
            getrandom::fill(&mut b).expect("operating system random number generator");
            Self(p256::ecdsa::SigningKey::from_slice(&b).expect("random P-256 key"))
        }
        fn public(&self) -> Vec<u8> {
            self.0.verifying_key().to_sec1_bytes().to_vec()
        }
        fn raw_sign(&self, m: &[u8]) -> Vec<u8> {
            use p256::ecdsa::signature::Signer;
            let sig: p256::ecdsa::Signature = self.0.sign(m);
            sig.to_bytes().to_vec()
        }
    }

    impl ListSigner for SoftKey {
        fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
            Ok(self.raw_sign(m))
        }
    }

    impl GrantSigner for SoftKey {
        fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
            Ok(self.raw_sign(m))
        }
        fn public_key(&self) -> Result<Vec<u8>, String> {
            Ok(self.public())
        }
    }

    impl Shared {
        pub fn new(started: Instant) -> Result<Self, String> {
            let test_core = TestCore::new();
            let check = CoreTokenCheck::new(&test_core.public_key()).expect("test core key");
            let list_key = SoftKey::random();
            let guard = RevocationGuard::new(&list_key.public(), NODE_ID).expect("test list key");
            let auth = RevocationAuthority::new(list_key, nexus_revocation::MAX_LIST_VALIDITY)
                .expect("list validity");
            let mut s = Self {
                link: Sample::GOOD,
                probe_paused: false,
                monitor: LinkMonitor::new(Thresholds::default(), 0),
                events: Vec::new(),
                stop: false,
                started,
                sessions: EdgeSessions::new(NODE_ID, check)
                    .with_site(SITE_ID)
                    .with_revocations(guard),
                console_cosign: nexus_edge_access::ConsoleCoSign::new(),
                card_reader: None,
                test_core,
                log: SecurityLog::new()?,
                core_lists: CoreLists {
                    auth,
                    hold: false,
                    last: vec![],
                    before_cut: vec![],
                },
                ca_der: None,
                quarantined: Default::default(),
                // Binaries an edge host may run, by SHA-256: the ones the harness names for a
                // test (comma-separated). In the field the list comes with the signed release.
                allowlist: nexus_containment::BinaryAllowlist::new(
                    std::env::var("NEXUS_EDGE_ALLOWED_SHA256")
                        .unwrap_or_default()
                        .split(',')
                        .filter(|h| !h.is_empty()),
                ),
                snapshots: Default::default(),
                ingest: nexus_ingest::Ingest::new(sensors(), 0),
                measurements: 0,
                tracker: nexus_tracker::Tracker::new(SITE.0, SITE.1, EDGE_NODE_ID),
                track_update_max_us: 0,
                flag_alert_ms: std::collections::BTreeMap::new(),
                incursion: nexus_incursion::Watch::default(),
                incursion_zones: (None, Vec::new()),
                incursions: Vec::new(),
                incursion_ms: None,
                picture_ms: None,
                feeds: nexus_ingest::feed::Feeds::default(),
                feed_us: Vec::new(),
                mode: nexus_node_mode::Mode::Training,
                sim_refused: std::collections::BTreeMap::new(),
                sim_alert_ms: std::collections::BTreeMap::new(),
                feed_health: None,
                feed_health_checked_s: u64::MAX,
                alert_svc: None,
                alert_cursor: 0,
                health: Health::new(),
                aero: None,
                airfields: Default::default(),
                replica: false,
                replicate: None,
                overload: Overload::default(),
                clock: Default::default(),
            };
            // The edge starts holding the core's current list, as it would in the field.
            push_revocations(&mut s, 0, false);
            Ok(s)
        }
    }

    /// N-1: the sensors this (harness) edge accepts: one radar and one ADS-B station at the
    /// site. In the field the list comes from the site's signed configuration.
    pub const SITE: (f64, f64) = (32.9, -97.04);

    pub fn sensors() -> Vec<nexus_ingest::Sensor> {
        use nexus_ingest::{Sensor, SensorId, SensorKind};
        vec![
            Sensor {
                id: SensorId { sac: 0, sic: 1 },
                kind: SensorKind::Radar,
                name: "radar-a".into(),
                lat: SITE.0,
                lon: SITE.1,
            },
            Sensor {
                id: SensorId { sac: 0, sic: 2 },
                kind: SensorKind::Adsb,
                name: "adsb-a".into(),
                lat: SITE.0,
                lon: SITE.1,
            },
        ]
    }

    /// N-2: this edge's identity in track messages (telemetry.track.v3 `edge_node_id`).
    pub const EDGE_NODE_ID: &str = "EDGE-US-SW-04";

    /// LF-1: one datagram from the site network. Its source must be bound to the sensor the
    /// block names; otherwise it is refused and counted here, before anything is applied or
    /// copied to the standby. Admitted blocks take the same path as every other (N-1, N-7).
    pub fn ingest_datagram(
        s: &mut Shared,
        source: std::net::SocketAddr,
        bytes: &[u8],
        now: u64,
    ) -> Value {
        match s.feeds.check(source, bytes) {
            Ok(_) => ingest_block(s, bytes, now),
            Err(r) => {
                s.events
                    .push(json!({"kind": "datagram_refused", "t_ms": now,
                    "reason": r.code(), "source": source.to_string(), "detail": r.to_string()}));
                json!({"refused": r.code()})
            }
        }
    }

    /// N-1: take one ASTERIX block. A refusal is counted (inside `Ingest`) and logged as an event.
    /// N-2: every accepted measurement goes straight to the tracker.
    pub fn ingest_block(s: &mut Shared, block: &[u8], now: u64) -> Value {
        let arrived = Instant::now();
        let v = ingest_block_inner(s, block, now);
        // N-9: the overload rule sees every block's time from arrival to tracks updated.
        overload_check(s, now, arrived.elapsed().as_micros() as u64);
        v
    }

    fn ingest_block_inner(s: &mut Shared, block: &[u8], now: u64) -> Value {
        // N-7: the standby gets the same input, in the same order, before it is applied.
        crate::cluster::replicate(
            s,
            nexus_standby::Op::Block {
                now_ms: now,
                bytes: block.to_vec(),
            },
            now,
        );
        match s.ingest.block(block, now) {
            Ok(m) => {
                // LF-2: the feed's own health, before anything is admitted or refused.
                if let (Some(fh), Some(first)) = (s.feed_health.as_mut(), m.first()) {
                    let newest = m.iter().map(|x| x.time_of_day_s).fold(f64::MIN, f64::max);
                    fh.record(
                        first.sensor,
                        now,
                        m.len() as u64,
                        newest,
                        now as f64 / 1000.0,
                    );
                }
                // OP-1: in OPERATIONAL mode a report marked simulated never reaches a track.
                let m = admit(s, m, now);
                s.measurements += m.len() as u64;
                for one in &m {
                    let t0 = Instant::now();
                    s.tracker.update(one);
                    s.track_update_max_us =
                        s.track_update_max_us.max(t0.elapsed().as_micros() as u64);
                }
                track_flags(s, now);
                json!({"accepted": m.len()})
            }
            Err(e) => {
                s.events.push(json!({"kind": "ingest_refused", "t_ms": now,
                    "reason": e.code(), "detail": e.to_string()}));
                json!({"refused": e.code()})
            }
        }
    }

    /// OP-1: the reports this node's mode admits. A simulated report at an OPERATIONAL node is
    /// refused, counted and logged; its sensor raises one Caution a minute at most.
    pub fn admit(
        s: &mut Shared,
        m: Vec<nexus_ingest::Measurement>,
        now: u64,
    ) -> Vec<nexus_ingest::Measurement> {
        if m.iter().all(|x| s.mode.admits(x.simulated)) {
            return m;
        }
        let mut kept = Vec::with_capacity(m.len());
        for x in m {
            if s.mode.admits(x.simulated) {
                kept.push(x);
                continue;
            }
            let sensor = format!("{}/{}", x.sensor.sac, x.sensor.sic);
            *s.sim_refused.entry(sensor.clone()).or_default() += 1;
            s.events.push(
                json!({"kind": "simulated_refused", "t_ms": now, "sensor": sensor,
                "mode": s.mode.as_str()}),
            );
            let due = s
                .sim_alert_ms
                .get(&sensor)
                .is_none_or(|&t| now.saturating_sub(t) >= 60_000);
            if due {
                s.sim_alert_ms.insert(sensor.clone(), now);
                s.events
                    .push(json!({"kind": "alert", "t_ms": now, "level": "CAUTION",
                    "message": format!("{EDGE_NODE_ID}: simulated reports from sensor {sensor} \
                        refused in OPERATIONAL mode; none reach a track")}));
            }
        }
        kept
    }

    /// OP-1: records this node's mode, and who set it, in the security log.
    /// HZ-3: the insider thresholds: Q5 when no configuration is named, otherwise the named
    /// file's, once it verifies with the node's configuration key (the mode key, OP-1) and is
    /// for this node and within bounds. Anything else is an error (the node does not start).
    pub fn insider_thresholds(
        path: Option<&str>,
        key_hex: Option<&str>,
    ) -> Result<nexus_edge_access::Thresholds, String> {
        let Some(path) = path else {
            return Ok(nexus_edge_access::Thresholds::default());
        };
        let key = nexus_node_mode::mode_key(key_hex.unwrap_or(""))
            .map_err(|e| format!("INSIDER_CONFIG_KEY: {e}"))?;
        let file =
            std::fs::read(path).map_err(|e| format!("INSIDER_CONFIG_MISSING: {path}: {e}"))?;
        let text = nexus_node_mode::signed_text(&file, &key)
            .map_err(|e| format!("INSIDER_CONFIG_BAD_SIGNATURE: {e}"))?;
        nexus_edge_access::Thresholds::from_signed_text(&text, EDGE_NODE_ID)
    }

    /// HZ-3: puts the thresholds in force and records them, with who set them, in the log.
    pub fn set_insider(s: &mut Shared, t: nexus_edge_access::Thresholds) {
        let now = SystemTime::now();
        let tm = now_ms(s);
        let event = json!({
            "schema_version": "1.0.0",
            "audit_id": uuid_v7(),
            "timestamp_utc": nexus_security::access::rfc3339_utc(now),
            "actor": {"principal_id": t.source, "role": "configuration",
                      "device_fingerprint": DEVICE, "source_ip": "configuration"},
            "action": "INSIDER_THRESHOLDS",
            "resource": format!("{EDGE_NODE_ID}/insider"),
            "decision": "ALLOW",
            "threat_indicators": [],
            "automated_response_taken": format!(
                "P1 at {} track overrides by one person within {} s; every configuration push \
                 needs a co-sign ({})", t.track_overrides, t.window_s, t.source),
        });
        audit(s, tm, event);
        s.events
            .push(json!({"kind": "insider_thresholds", "t_ms": tm,
            "track_overrides": t.track_overrides, "window_s": t.window_s, "set_from": t.source}));
        let check = CoreTokenCheck::new(&s.test_core.public_key()).expect("test core key");
        let sessions = std::mem::replace(&mut s.sessions, EdgeSessions::new(NODE_ID, check));
        s.sessions = sessions.with_insider(t);
    }

    /// HZ-3: every P1 the sessions raised goes on the alert panel (C-3, Warning tier), for
    /// Security Operations and ATC Shift Supervisors. Each is in its action's audit record too.
    pub fn raise_insider_alerts(s: &mut Shared, t_ms: u64) {
        for a in s.sessions.take_alerts() {
            let who = a["principal"].as_str().unwrap_or("?").to_string();
            let message = match a["reason"].as_str() {
                Some("BULK_TRACK_OVERRIDE") => format!(
                    "P1: {who} made {} track overrides within {} s at {NODE_ID}",
                    a["count"], a["window_s"]
                ),
                _ => format!("P1: configuration push by {who} at {NODE_ID} without a co-sign"),
            };
            s.events
                .push(json!({"kind": "alert", "t_ms": t_ms, "level": "WARNING",
                "priority": "P1", "code": a["reason"].clone(),
                "audience": ["Security Operations", "ATC Shift Supervisors"],
                "message": message, "payload": a}));
        }
    }

    pub fn set_mode(s: &mut Shared, c: &nexus_node_mode::ModeConfig) {
        s.mode = c.mode;
        let t = now_ms(s);
        let now = SystemTime::now();
        let event = json!({
            "schema_version": "1.0.0",
            "audit_id": uuid_v7(),
            "timestamp_utc": nexus_security::access::rfc3339_utc(now),
            "actor": {"principal_id": c.set_by, "role": "configuration",
                      "device_fingerprint": DEVICE, "source_ip": "configuration"},
            "action": "NODE_MODE",
            "resource": format!("{EDGE_NODE_ID}/mode"),
            "decision": "ALLOW",
            "threat_indicators": [],
            "automated_response_taken": format!("{EDGE_NODE_ID} runs in {} mode, set by {} \
                (signed configuration issued {})", c.mode, c.set_by, c.issued_utc),
        });
        audit(s, t, event);
        s.events
            .push(json!({"kind": "mode", "t_ms": t, "mode": c.mode.as_str(),
            "set_by": c.set_by}));
    }

    /// N-3: every flagged report is logged with its sensor and reason. The operator gets a
    /// Caution, at most one per track per 30 s so a spoofer cannot flood the console (every
    /// flag is still logged). Nothing else happens automatically.
    pub fn track_flags(s: &mut Shared, now: u64) {
        for f in s.tracker.drain_flags() {
            let track_id = format!("{EDGE_NODE_ID}-T{:05}", f.track);
            let kind = match f.kind {
                nexus_ingest::SensorKind::Radar => "RADAR",
                nexus_ingest::SensorKind::Adsb => "ADS_B",
            };
            s.events.push(
                json!({"kind": "track_flagged", "t_ms": f.at_ms, "track": f.track,
                "track_id": track_id, "sensor": format!("{}/{}", f.sensor.sac, f.sensor.sic),
                "sensor_kind": kind, "reason": f.reason.code(),
                "distance_nm": (f.distance_nm * 100.0).round() / 100.0}),
            );
            let due = s
                .flag_alert_ms
                .get(&f.track)
                .is_none_or(|&last| now.saturating_sub(last) > nexus_tracker::FLAG_HOLD_MS);
            if due {
                s.flag_alert_ms.insert(f.track, now);
                let what = match f.reason {
                    nexus_tracker::FlagReason::DisagreesWithRadar => "disagrees with radar",
                    nexus_tracker::FlagReason::OutsidePrediction => "is far outside the track",
                };
                let sensor = if kind == "RADAR" { "Radar" } else { "ADS-B" };
                s.events.push(json!({"kind": "alert", "t_ms": now, "level": "CAUTION",
                    "message": format!("{track_id}: {sensor} report {what} by {:.1} NM (sensor {}/{}); not used,                         no automatic action", f.distance_nm, f.sensor.sac, f.sensor.sic)}));
            }
        }
    }

    /// N-2: tracks that went stale or were dropped, as events (never silent).
    /// PM-2: once a second, every track's predicted ellipse against the held bundle's class
    /// B/C/D airspace; a new incursion vector is a Caution on the C-3 board.
    pub fn incursion_tick(s: &mut Shared, now: u64) {
        if s.incursion_ms.is_some_and(|t| now.saturating_sub(t) < 1000) {
            return;
        }
        s.incursion_ms = Some(now);
        let held = s
            .aero
            .as_ref()
            .and_then(|g| g.held().map(|h| h.bundle_sha256.clone()));
        if held != s.incursion_zones.0 {
            let zs = s
                .aero
                .as_ref()
                .map(|g| nexus_incursion::zones(g.airspace(), &s.tracker))
                .unwrap_or_default();
            s.incursion_zones = (held, zs);
        }
        let (current, new) = s.incursion.check(&s.tracker, &s.incursion_zones.1, now);
        s.incursions = current
            .iter()
            .map(|i| {
                json!({"track_id": i.track_id, "airspace": i.airspace,
                            "within_s": i.within_s, "probability": i.probability})
            })
            .collect();
        for i in new {
            s.events
                .push(nexus_incursion::alert_event(&i, EDGE_NODE_ID, now));
        }
    }

    pub fn track_tick(s: &mut Shared, now: u64) {
        for e in s.tracker.tick(now) {
            let ev = match e {
                nexus_tracker::TrackEvent::Stale { id, at_ms, last_ms } => {
                    json!({"kind": "track_stale", "t_ms": at_ms, "track": id, "last_ms": last_ms})
                }
                nexus_tracker::TrackEvent::Dropped { id, at_ms, last_ms } => {
                    json!({"kind": "track_dropped", "t_ms": at_ms, "track": id, "last_ms": last_ms})
                }
            };
            s.events.push(ev);
        }
    }

    /// A UUID version 7 (time-ordered) for a message's event_id.
    pub fn uuid_v7() -> String {
        // HZ-1: the edge's wall clock (it can be wrong; order never comes from it).
        let ms = crate::clock::wall_now()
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

    /// The current UTC time as RFC 3339 with milliseconds, e.g. 2026-11-26T00:00:07.123Z.
    pub fn utc_now() -> String {
        let d = crate::clock::wall_now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        let (secs, ms) = (d.as_secs() as i64, d.subsec_millis());
        let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
        // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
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
            rem % 3600 / 60,
            rem % 60
        )
    }

    /// LF-2: each feed's health for the console: sensor, open problems, median delay.
    pub fn feeds_json(s: &Shared) -> String {
        let Some(fh) = s.feed_health.as_ref() else {
            return "[]".into();
        };
        Value::Array(
            fh.snapshot()
                .into_iter()
                .map(|(id, open, delay, _)| {
                    json!({"sensor": id.to_string(),
                           "status": open.first().map_or("OK", |p| p.code()),
                           "problems": open.iter().map(|p| p.code()).collect::<Vec<_>>(),
                           "delay_ms": delay.map(|d| d.round())})
                })
                .collect(),
        )
        .to_string()
    }

    /// LF-2: a feed late or thin raises one Caution through the C-3 alert path; its return is
    /// logged. Judged at most once a second.
    fn feed_health_tick(s: &mut Shared, now: u64) {
        let Some(fh) = s.feed_health.as_mut() else {
            return;
        };
        let limits = fh.thresholds();
        for e in fh.check(now) {
            use nexus_ingest::health::{HealthEvent, Problem};
            match e {
                HealthEvent::Degraded {
                    sensor,
                    problem,
                    figures: f,
                } => {
                    let what = match problem {
                        Problem::Late => format!(
                            "late: reports {:.1} s behind (limit {:.1} s)",
                            f.delay_ms.unwrap_or(0.0) / 1000.0,
                            limits.late_ms / 1000.0
                        ),
                        Problem::Thin => format!(
                            "thin: {:.0} reports/s, under {:.0}% of its usual {:.0}",
                            f.reports_per_s,
                            limits.thin_fraction * 100.0,
                            f.baseline_per_s
                        ),
                    };
                    s.events.push(json!({"kind": "feed_degraded", "t_ms": now,
                        "sensor": sensor.to_string(), "problem": problem.code(),
                        "reports_per_s": f.reports_per_s, "baseline_per_s": f.baseline_per_s,
                        "longest_gap_ms": f.longest_gap_ms, "delay_ms": f.delay_ms}));
                    s.events
                        .push(json!({"kind": "alert", "t_ms": now, "level": "CAUTION",
                        "message": format!("{EDGE_NODE_ID}: sensor feed {sensor} {what}. \
                            The picture from this sensor may be stale")}));
                }
                HealthEvent::Restored {
                    sensor,
                    problem,
                    figures: f,
                } => s.events.push(json!({"kind": "feed_restored", "t_ms": now,
                    "sensor": sensor.to_string(), "problem": problem.code(),
                    "reports_per_s": f.reports_per_s, "delay_ms": f.delay_ms})),
            }
        }
    }

    /// N-1: sensors that went quiet or came back, as events.
    pub fn ingest_tick(s: &mut Shared, now: u64) {
        if s.feed_health.is_some() && now / 1000 != s.feed_health_checked_s {
            s.feed_health_checked_s = now / 1000;
            feed_health_tick(s, now);
        }
        for e in s.ingest.tick(now) {
            let ev = match e {
                nexus_ingest::SensorEvent::Silent {
                    sensor,
                    name,
                    at_ms,
                    last_good_ms,
                } => json!({
                    "kind": "sensor_silent", "t_ms": at_ms, "sensor": sensor.to_string(),
                    "name": name, "last_good_ms": last_good_ms}),
                nexus_ingest::SensorEvent::Resumed {
                    sensor,
                    name,
                    at_ms,
                } => json!({
                    "kind": "sensor_resumed", "t_ms": at_ms, "sensor": sensor.to_string(), "name": name}),
            };
            s.events.push(ev);
        }
    }

    pub fn now_ms(s: &Shared) -> u64 {
        s.started.elapsed().as_millis() as u64
    }

    /// The one way an audit event leaves the edge (A-9): into the hash-chained security log,
    /// and out to the harness. A log that cannot take it is reported, never skipped silently.
    pub fn audit(s: &mut Shared, t_ms: u64, event: Value) {
        s.log.append(t_ms, &event, &mut s.events);
        s.events.push(json!({"kind": "audit", "t_ms": t_ms,
            "decision": event["decision"].clone(), "payload": event}));
        log_health(s, t_ms);
    }

    /// C-3: sends every alert event not yet sent to the alert service. Never drops one.
    pub fn forward_alerts(s: &mut Shared) {
        let Some(svc) = s.alert_svc.clone() else {
            return;
        };
        if s.alert_cursor > s.events.len() {
            s.alert_cursor = 0;
        }
        for e in &s.events[s.alert_cursor..] {
            if let Some(r) = crate::alerts::Raised::from_event(e) {
                svc.raise(r);
            }
        }
        s.alert_cursor = s.events.len();
    }

    /// C-3: one acknowledgment by `principal`, allowed for any open edge session (VIEW ONLY
    /// too: it means "seen", not control). Allowed or refused, it is audited with the name.
    pub fn ack_alert(s: &mut Shared, id: u64, principal: &str) -> Value {
        let t = now_ms(s);
        let now = SystemTime::now();
        let Some(svc) = s.alert_svc.clone() else {
            return json!({"decision": "DENY", "reason": "NO_ALERT_SERVICE"});
        };
        let has_session = !principal.is_empty() && s.sessions.can_view(principal);
        let outcome = if has_session {
            svc.board
                .lock()
                .unwrap()
                .ack(id, principal, t)
                .map(|l| (l.count, l.message.clone()))
                .map_err(|e| e.code())
        } else {
            Err("NO_EDGE_SESSION")
        };
        let (decision, indicators, note): (&str, Vec<&str>, String) = match &outcome {
            Ok((count, message)) => (
                "ALLOW",
                vec![],
                format!("alert {id} acknowledged by {principal} ({count} alerts): {message}"),
            ),
            Err(code) => (
                "DENY",
                vec![*code],
                format!("acknowledgment of alert {id} by {principal:?} refused: {code}"),
            ),
        };
        let event = json!({
            "schema_version": "1.0.0",
            "audit_id": uuid_v7(),
            "timestamp_utc": nexus_security::access::rfc3339_utc(now),
            "actor": {"principal_id": principal, "role": "operator",
                      "device_fingerprint": DEVICE, "source_ip": "console"},
            "action": "ALERT_ACK",
            "resource": format!("{NODE_ID}/alerts/{id}"),
            "decision": decision,
            "threat_indicators": indicators,
            "automated_response_taken": note,
        });
        audit(s, t, event);
        match outcome {
            Ok((count, _)) => {
                json!({"decision": "ALLOW", "id": id, "by": principal, "count": count})
            }
            Err(code) => json!({"decision": "DENY", "reason": code}),
        }
    }

    /// C-5 (#376): the console's CONTROL or VIEW ONLY for card holder `principal`, decided by
    /// the same rule as a control action. No token is read out; nothing is audited.
    pub fn console_session(s: &Shared, principal: &str) -> nexus_console_server::SessionView {
        let now = SystemTime::now();
        let v = s.sessions.console_view(principal, now);
        let now_s = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        nexus_console_server::SessionView {
            control: v.control,
            reason: v.reason.into(),
            can_sign_in: v.can_sign_in,
            expires_in_s: v.expires_at.map(|t| t.saturating_sub(now_s)),
        }
    }

    /// C-5: a card sign-in from the console. The card holder (verified in the console's mTLS
    /// handshake) signs in at the core; here the harness's test core issues the core-format
    /// token (A-1a), as for every A-3/A-8 harness sign-in. The token goes straight into the edge
    /// session check and is dropped: the console gets only the decision and a reason. Refused
    /// while isolated (no cached logins), and for a revoked card. Every attempt is audited.
    pub fn console_sign_in(s: &mut Shared, principal: &str) -> (bool, String) {
        let now = SystemTime::now();
        let token = s.test_core.mint(principal, DEVICE);
        let (d, audit_ev) = s.sessions.open(
            principal,
            &token,
            DEVICE,
            nexus_edge_access::Origin::Console,
            "console",
            now,
        );
        drop(token);
        let reason = match audit_ev["threat_indicators"][0].as_str() {
            Some(r) => r.to_string(),
            None => audit_ev["action"]
                .as_str()
                .unwrap_or("SESSION_OPEN")
                .to_string(),
        };
        let t = now_ms(s);
        audit(s, t, audit_ev);
        (d == nexus_security::access::Decision::Allow, reason)
    }

    /// C-6 (#377): the console's co-sign for card holder `principal` (certificate `cert`, both
    /// from the console's mTLS handshake). Reads only; audits nothing.
    pub fn console_cosign_state(
        s: &Shared,
        principal: &str,
        cert: &[u8],
    ) -> Option<nexus_console_server::CoSignState> {
        let v = s
            .console_cosign
            .view(&s.sessions, principal, cert, SystemTime::now())?;
        Some(nexus_console_server::CoSignState {
            step: v.step.into(),
            operator: v.operator,
            supervisor: v.supervisor,
            step_expires_in_s: v.step_expires_in_s,
            may: v.may.into(),
            last: v.last.map(str::to_string),
            last_reason: v.last_reason.map(str::to_string),
            last_operator: v.last_operator,
            last_supervisor: v.last_supervisor,
        })
    }

    /// C-6: one co-sign step from the console. Every outcome is audited (A-9).
    pub fn console_cosign_step(
        s: &mut Shared,
        step: nexus_console_server::CoSignStep,
        principal: &str,
        cert: &[u8],
    ) -> (bool, String) {
        use nexus_console_server::CoSignStep as C;
        use nexus_edge_access::{CardReader, ConsoleStep};
        let step = match step {
            C::Request => ConsoleStep::Request,
            C::Approve => ConsoleStep::Approve,
            C::Confirm => ConsoleStep::Confirm,
        };
        let r = {
            let reader = s.card_reader.as_ref().map(|r| r as &dyn CardReader);
            s.console_cosign.step(
                &mut s.sessions,
                step,
                principal,
                cert,
                reader,
                SystemTime::now(),
            )
        };
        let t = now_ms(s);
        for ev in r.audit {
            audit(s, t, ev);
        }
        (
            r.decision == nexus_security::access::Decision::Allow,
            r.code.to_string(),
        )
    }

    /// C-6, harness builds only: stands in for the card reader on the site's console. It holds
    /// this run's throwaway test cards (E-1) and signs with a card's key only for that card's
    /// certificate, as the reader signs only with the card in it. The real reader (the kiosk's
    /// card middleware, with the PIN on the reader) is a follow-up; see the PR.
    pub struct TestCardReader(Vec<p256::ecdsa::SigningKey>);

    impl TestCardReader {
        /// Every `*.key.pem` in `dir` (the test PKI's output directory).
        pub fn load(dir: &std::path::Path) -> Result<Self, String> {
            use p256::pkcs8::DecodePrivateKey;
            let mut keys = vec![];
            let entries =
                std::fs::read_dir(dir).map_err(|e| format!("card reader {dir:?}: {e}"))?;
            for e in entries.flatten() {
                let path = e.path();
                if !path.to_string_lossy().ends_with(".key.pem") {
                    continue;
                }
                let pem = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                if let Ok(k) = p256::ecdsa::SigningKey::from_pkcs8_pem(&pem) {
                    keys.push(k);
                }
            }
            if keys.is_empty() {
                return Err(format!("card reader {dir:?}: no test cards"));
            }
            Ok(Self(keys))
        }
    }

    impl nexus_edge_access::CardReader for TestCardReader {
        fn sign(&self, cert_der: &[u8], message: &[u8]) -> Option<Vec<u8>> {
            use p256::ecdsa::signature::Signer;
            // Only the key that belongs to this certificate: its signature must verify with
            // the certificate's own public key.
            self.0.iter().find_map(|k| {
                let sig: p256::ecdsa::Signature = k.sign(message);
                let der = sig.to_der().as_bytes().to_vec();
                nexus_signin::verify_card_proof(cert_der, message, &der)
                    .is_ok()
                    .then_some(der)
            })
        }
    }

    /// A-9b: while the security log cannot be written, no new control (fail closed).
    pub fn log_health(s: &mut Shared, t_ms: u64) {
        let ok = s.log.writable();
        if ok != s.sessions.audit_available() {
            s.sessions.set_audit_available(ok);
            let (level, message) = if ok {
                (
                    "CAUTION",
                    format!("{NODE_ID} security log writable again; control may resume"),
                )
            } else {
                (
                    "WARNING",
                    format!(
                        "{NODE_ID} security log unavailable; control refused until it is written"
                    ),
                )
            };
            s.events
                .push(json!({"kind": "alert", "t_ms": t_ms, "level": level, "message": message}));
            s.events.push(
                json!({"kind": if ok { "security_log_restored" } else { "security_log_down" },
                "t_ms": t_ms}),
            );
        }
    }

    fn checkpoint(s: &mut Shared, t_ms: u64) {
        let s = &mut *s;
        s.log.checkpoint(t_ms, &mut s.events);
    }

    fn audit_locked(s: &mut std::sync::MutexGuard<'_, Shared>, t_ms: u64, event: Value) {
        audit(s, t_ms, event);
    }

    /// Harness stand-in for the edge key store's checkpoint key, made fresh per run.
    pub struct NodeKey(p256::ecdsa::SigningKey);

    impl nexus_worm_log::CheckpointSigner for NodeKey {
        fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
            use p256::ecdsa::signature::Signer;
            let sig: p256::ecdsa::Signature = self.0.sign(m);
            Ok(sig.to_bytes().to_vec())
        }
    }

    /// The edge's security log: the A-9 chain and where its entries go.
    ///
    /// A-9b: when the harness names a JetStream server (`NEXUS_EDGE_LOG_NATS`), every entry is
    /// written to the edge's append-only stream before the call returns, in order, and the
    /// chain continues from the stream after a restart. Without one, entries stay in memory.
    pub struct SecurityLog {
        chain: nexus_worm_log::Chain<NodeKey>,
        key: p256::ecdsa::VerifyingKey,
        entries: Vec<Value>,
        failures: u64,
        sink: Option<Sink>,
        /// Entries made but not yet confirmed in the stream, oldest first.
        pending: Vec<nexus_worm_log::Entry>,
        last_try: Option<Instant>,
    }

    /// The stream and the small runtime its client needs (harness builds).
    struct Sink {
        rt: tokio::runtime::Runtime,
        js: nexus_bus::async_nats::jetstream::Context,
        log: nexus_worm_log::JetStreamLog,
        /// Set after a failed write: the next try first checks what the stream really holds.
        resync: bool,
    }

    /// How long one write may take before the log counts as unavailable.
    const WRITE_TIMEOUT: Duration = Duration::from_millis(100);
    /// How often the monitor retries while entries are waiting.
    const RETRY_EVERY: Duration = Duration::from_millis(500);

    fn env(k: &str) -> Option<String> {
        std::env::var(k).ok().filter(|v| !v.is_empty())
    }

    impl SecurityLog {
        fn new() -> Result<Self, String> {
            // Harness only: a throwaway checkpoint key, given by the harness so a restarted
            // edge signs with the same key (in the field this is the key store's key).
            let k = match env("NEXUS_EDGE_NODE_KEY") {
                Some(h) => {
                    let b = unhex(Some(&Value::String(h)), "NEXUS_EDGE_NODE_KEY")?;
                    p256::ecdsa::SigningKey::from_slice(&b).map_err(|_| "bad node key")?
                }
                None => {
                    let mut b = [0u8; 32];
                    getrandom::fill(&mut b).expect("operating system random number generator");
                    p256::ecdsa::SigningKey::from_slice(&b).expect("random P-256 key")
                }
            };
            let key = *k.verifying_key();
            let (chain, sink) = match env("NEXUS_EDGE_LOG_NATS") {
                None => (nexus_worm_log::Chain::new(NODE_ID, NodeKey(k)), None),
                Some(addr) => {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|e| format!("security log runtime: {e}"))?;
                    let user = env("NEXUS_EDGE_LOG_USER").unwrap_or_default();
                    let pass = env("NEXUS_EDGE_LOG_PASS").unwrap_or_default();
                    let (js, log, stored) = rt.block_on(async {
                        let c = tokio::time::timeout(
                            Duration::from_secs(5),
                            nexus_bus::async_nats::ConnectOptions::with_user_and_password(
                                user, pass,
                            )
                            .connect(addr),
                        )
                        .await
                        .map_err(|_| "security log stream: connect timed out".to_string())?
                        .map_err(|e| format!("security log stream: {e}"))?;
                        let js = nexus_bus::async_nats::jetstream::new(c);
                        let log = nexus_worm_log::JetStreamLog::open(js.clone(), NODE_ID).await?;
                        let stored =
                            nexus_worm_log::read_all(&js, nexus_worm_log::EDGE_STREAM).await?;
                        Ok::<_, String>((js, log, stored))
                    })?;
                    let (seq, hash) = nexus_worm_log::resume_point(&stored, NODE_ID, &key)
                        .map_err(|b| {
                            format!(
                                "stored security log does not check out at entry {} ({}); refusing to continue it",
                                b.at,
                                b.reason.indicator()
                            )
                        })?;
                    let chain = nexus_worm_log::Chain::resume(NODE_ID, NodeKey(k), seq, &hash);
                    let sink = Sink {
                        rt,
                        js,
                        log,
                        resync: false,
                    };
                    (chain, Some(sink))
                }
            };
            Ok(Self {
                chain,
                key,
                entries: Vec::new(),
                failures: 0,
                sink,
                pending: Vec::new(),
                last_try: None,
            })
        }

        /// Whether everything made so far is in storage.
        pub fn writable(&self) -> bool {
            self.pending.is_empty()
        }

        fn append(&mut self, t_ms: u64, event: &Value, events: &mut Vec<Value>) {
            match self.chain.append(event.clone()) {
                Ok(es) => self.store(es, t_ms, events),
                Err(e) => {
                    self.failures += 1;
                    events.push(json!({"kind": "alert", "t_ms": t_ms, "level": "WARNING",
                        "message": format!("security log write failed: {e}")}));
                }
            }
        }

        fn store(&mut self, es: Vec<nexus_worm_log::Entry>, t_ms: u64, events: &mut Vec<Value>) {
            self.entries
                .extend(es.iter().map(nexus_worm_log::Entry::to_json));
            if self.sink.is_some() {
                self.pending.extend(es);
                self.flush(t_ms, events);
            }
        }

        /// Writes waiting entries in order. Stops at the first failure; the rest wait.
        fn flush(&mut self, t_ms: u64, events: &mut Vec<Value>) {
            let Some(sink) = self.sink.as_mut() else {
                return;
            };
            self.last_try = Some(Instant::now());
            if sink.resync {
                // A write that timed out may still have landed. Reopen at the stream's real
                // end and drop whatever of ours is already there, so nothing is written twice.
                let js = sink.js.clone();
                let done = sink.rt.block_on(async {
                    let log = tokio::time::timeout(
                        WRITE_TIMEOUT,
                        nexus_worm_log::JetStreamLog::open(js.clone(), NODE_ID),
                    )
                    .await
                    .map_err(|_| "timed out".to_string())??;
                    let stored = tokio::time::timeout(
                        WRITE_TIMEOUT,
                        nexus_worm_log::read_all(&js, nexus_worm_log::EDGE_STREAM),
                    )
                    .await
                    .map_err(|_| "timed out".to_string())??;
                    Ok::<_, String>((log, stored))
                });
                match done {
                    Ok((log, stored)) => {
                        sink.log = log;
                        let last = stored.last().cloned();
                        if let Some(i) = last
                            .as_ref()
                            .and_then(|l| self.pending.iter().position(|e| &e.to_json() == l))
                        {
                            self.pending.drain(..=i);
                        }
                        sink.resync = false;
                    }
                    Err(_) => return,
                }
            }
            while let Some(e) = self.pending.first().cloned() {
                let r = sink.rt.block_on(async {
                    tokio::time::timeout(WRITE_TIMEOUT, sink.log.write(std::slice::from_ref(&e)))
                        .await
                        .map_err(|_| "timed out".to_string())?
                });
                match r {
                    Ok(()) => {
                        self.pending.remove(0);
                    }
                    Err(err) => {
                        self.failures += 1;
                        sink.resync = true;
                        events.push(json!({"kind": "alert", "t_ms": t_ms, "level": "WARNING",
                            "message": format!("security log write failed: {err}")}));
                        return;
                    }
                }
            }
        }

        /// Called by the monitor: retries waiting entries now and then.
        pub fn retry(&mut self, t_ms: u64, events: &mut Vec<Value>) {
            if !self.pending.is_empty() && self.last_try.is_none_or(|t| t.elapsed() >= RETRY_EVERY)
            {
                self.flush(t_ms, events);
            }
        }

        pub fn checkpoint(&mut self, t_ms: u64, events: &mut Vec<Value>) {
            if self.chain.seq() == 0 {
                return;
            }
            match self.chain.checkpoint() {
                Ok(c) => self.store(vec![c], t_ms, events),
                Err(_) => self.failures += 1,
            }
        }

        /// Walks the whole log (TC-4.4-08 style) and reports what it found. With a stream,
        /// the walk reads the stream itself, from its first entry.
        pub fn check(&self) -> Value {
            let (entries, source) = match &self.sink {
                None => (Ok(self.entries.clone()), "memory"),
                Some(sink) => (
                    sink.rt.block_on(async {
                        tokio::time::timeout(
                            Duration::from_secs(5),
                            nexus_worm_log::read_all(&sink.js, nexus_worm_log::EDGE_STREAM),
                        )
                        .await
                        .map_err(|_| "timed out".to_string())?
                    }),
                    "stream",
                ),
            };
            let entries = match entries {
                Ok(e) => e,
                Err(e) => {
                    return json!({"verified": false, "reason": "STREAM_UNREADABLE",
                        "detail": e, "source": source, "write_failures": self.failures,
                        "pending": self.pending.len()})
                }
            };
            match nexus_worm_log::verify(&entries, NODE_ID, &self.key) {
                Ok(r) => json!({"verified": true, "records": r.records,
                    "checkpoints": r.checkpoints, "unsigned_tail": r.unsigned_tail,
                    "write_failures": self.failures, "pending": self.pending.len(),
                    "source": source}),
                Err(b) => json!({"verified": false, "break_at": b.at,
                    "reason": b.reason.indicator(), "write_failures": self.failures,
                    "pending": self.pending.len(), "source": source}),
            }
        }
    }

    /// Throwaway core token key, made fresh per run. Never a production component.
    pub struct TestCore(p256::ecdsa::SigningKey);

    impl TestCore {
        fn new() -> Self {
            let mut b = [0u8; 32];
            getrandom::fill(&mut b).expect("operating system random number generator");
            Self(p256::ecdsa::SigningKey::from_slice(&b).expect("random P-256 key"))
        }
        fn public_key(&self) -> Vec<u8> {
            self.0.verifying_key().to_sec1_bytes().to_vec()
        }
        /// A token in the core's format (A-1a): claims signed raw r||s, 15 minutes.
        pub fn mint(&self, principal: &str, device: &str) -> String {
            self.mint_at(principal, device, 0)
        }

        /// The same token, issued `ago_s` seconds ago (A-10: a token past its life).
        pub fn mint_at(&self, principal: &str, device: &str, ago_s: u64) -> String {
            self.mint_as(principal, device, ago_s, "operator", Some(SITE_ID))
        }

        /// A-11: a token for `role` at `site` (`None`: no site claim), as the core issues one
        /// from the holder's card.
        pub fn mint_as(
            &self,
            principal: &str,
            device: &str,
            ago_s: u64,
            role: &str,
            site: Option<&str>,
        ) -> String {
            use p256::ecdsa::signature::Signer;
            let iat = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                - ago_s;
            let mut jti = [0u8; 16];
            getrandom::fill(&mut jti).expect("operating system random number generator");
            // Keys in sorted order, as the core writes them.
            let mut claims = json!({
                "aud": "nexus-core", "device": device, "exp": iat + 900, "iat": iat,
                "jti": nexus_edge_access::hex(&jti), "role": role, "sub": principal,
            });
            if let Some(site) = site {
                claims["site"] = json!(site);
            }
            let raw = serde_json::to_vec(&claims).expect("claims serialise");
            let sig: p256::ecdsa::Signature = self.0.sign(&raw);
            format!(
                "nad1.{}.{}",
                nexus_edge_access::hex(&raw),
                nexus_edge_access::hex(&sig.to_bytes())
            )
        }
    }

    /// N-10: the edge's health reporting. Harness builds send to an in-memory list standing in
    /// for the bus (the core has no bus loop yet); the real publish is on `nad.health.<node>`.
    pub struct Health {
        pub interval_ms: u64,
        pub last_ms: Option<u64>,
        pub sampler: nexus_node_health::Sampler,
        pub outbox: nexus_node_health::Outbox,
        /// Messages that reached "the core" (the bus stand-in), oldest first.
        pub sent: Vec<Value>,
    }

    impl Health {
        fn new() -> Self {
            // The field interval is 10 s (HEALTH_INTERVAL); a harness may shorten it.
            let interval = std::env::var("NEXUS_HEALTH_INTERVAL_MS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|&ms| ms >= 50)
                .map(Duration::from_millis)
                .unwrap_or(nexus_node_health::HEALTH_INTERVAL);
            let mut sampler = nexus_node_health::Sampler::default();
            sampler.cpu_pct(); // first reading only sets the baseline
            Self {
                interval_ms: interval.as_millis() as u64,
                last_ms: None,
                sampler,
                outbox: nexus_node_health::Outbox::new(
                    interval,
                    nexus_node_health::ISOLATION_WINDOW,
                ),
                sent: vec![],
            }
        }
    }

    /// N-10: one health message every interval, whatever the link is doing. While the backhaul
    /// is cut they wait in the outbox; on rejoin they go out, oldest first.
    pub fn health_tick(s: &mut Shared, now_ms: u64) {
        let due = s
            .health
            .last_ms
            .is_none_or(|t| now_ms.saturating_sub(t) >= s.health.interval_ms);
        if due {
            s.health.last_ms = Some(now_ms);
            let connected = s.link.connected && !s.probe_paused;
            // CPU and memory come from the kernel; if they cannot be read there is no honest
            // message to send, so the edge says so instead of sending made-up figures.
            match (s.health.sampler.cpu_pct(), s.health.sampler.memory_pct()) {
                (Some(cpu), Some(mem)) => {
                    let reading = nexus_node_health::Reading {
                        cpu_utilization_pct: cpu,
                        memory_utilization_pct: mem,
                        thermal_c: s.health.sampler.thermal_c(),
                        packet_loss_pct: if connected { s.link.loss_pct } else { 100.0 },
                        backhaul_latency_ms: connected.then_some(s.link.latency_ms),
                        // Fail closed until device posture (E-6) is wired into the edge.
                        hsm_attestation_valid: false,
                    };
                    let msg = nexus_node_health::health_v2(
                        EDGE_NODE_ID,
                        REGION,
                        &utc_now(),
                        s.monitor.status().as_str(),
                        &reading,
                    );
                    s.health.outbox.record(msg);
                }
                _ => s
                    .events
                    .push(json!({"kind": "health_sample_failed", "t_ms": now_ms})),
            }
        }
        let up = s.monitor.status() != Status::Isolated;
        let Health { outbox, sent, .. } = &mut s.health;
        outbox.flush(&mut |m| {
            if up {
                sent.push(m.clone());
            }
            up
        });
    }

    /// N-8: a health report now, outside the regular interval, with `status` (the site lost a
    /// host, or has none healthy): the core hears it as soon as the link allows.
    pub fn report_health(s: &mut Shared, now_ms: u64, status: &str) {
        let connected = s.link.connected && !s.probe_paused;
        match (s.health.sampler.cpu_pct(), s.health.sampler.memory_pct()) {
            (Some(cpu), Some(mem)) => {
                let reading = nexus_node_health::Reading {
                    cpu_utilization_pct: cpu,
                    memory_utilization_pct: mem,
                    thermal_c: s.health.sampler.thermal_c(),
                    packet_loss_pct: if connected { s.link.loss_pct } else { 100.0 },
                    backhaul_latency_ms: connected.then_some(s.link.latency_ms),
                    hsm_attestation_valid: false,
                };
                let msg = nexus_node_health::health_v2(
                    EDGE_NODE_ID,
                    REGION,
                    &utc_now(),
                    status,
                    &reading,
                );
                s.health.outbox.record(msg);
                s.events
                    .push(json!({"kind": "health_reported", "t_ms": now_ms, "status": status}));
            }
            _ => s
                .events
                .push(json!({"kind": "health_sample_failed", "t_ms": now_ms})),
        }
    }

    /// C-2: how often the tracker's thread hands the display a new air picture (20 Hz).
    pub const PICTURE_EVERY_MS: u64 = 50;

    /// C-2: the air picture for the console. Positions are east/north of the site in NM as last
    /// estimated, velocities in knots, and `age_ms` says how old each estimate is, so the console
    /// can move live tracks smoothly between updates. Stale tracks are marked, never hidden.
    ///
    /// C-4: this only copies what the picture needs while the shared lock is held; the tracks'
    /// JSON is written by [`PendingPicture::finish`] after the lock is released (TC-S-01).
    pub fn picture(s: &Shared, now_ms: u64) -> PendingPicture {
        let rows = s
            .tracker
            .tracks()
            .map(|t| crate::display::TrackRow {
                id: t.id,
                e: t.x[0],
                n: t.x[1],
                ve_kt: t.x[2] * 3600.0,
                vn_kt: t.x[3] * 3600.0,
                age_ms: now_ms.saturating_sub(t.last_ms),
                alt_ft: t.altitude_baro_ft.or(t.altitude_geo_ft),
                squawk: t.squawk.clone(),
                callsign: t.callsign.clone(),
                stale: t.stale,
                // R-6: the nearest airfield, from the track's position (display only).
                near: crate::airfields::nearest(&s.airfields, t.x[0], t.x[1]).map(|f| f.id.clone()),
                // C-4: what the console's declutter filters work on. The classification is
                // the track message's own; the sources are every sensor that has updated the
                // track ("sac/sic", as the feed-health header names them).
                class: t.classification(),
                sources: t.sources.keys().map(|k| (k.sac, k.sic)).collect(),
                // FD-3: IFF as evidence on the console label; never sets the class above.
                iff: t.iff.clone(),
            })
            .collect();
        PendingPicture {
            at_ms: now_ms,
            link: s.monitor.status().as_str(),
            rows,
            // R-3: every console sees whether the aerodrome data is out of date.
            airfields_json: crate::airfields::layer_json(s),
            feeds_json: feeds_json(s),
            mode: s.mode.as_str(),
            aero_json: s
                .aero
                .as_ref()
                .map_or(Value::Null, |g| g.status(SystemTime::now()).to_json())
                .to_string(),
        }
    }

    /// C-4: a picture whose tracks are not yet written as JSON (see [`picture`]).
    pub struct PendingPicture {
        at_ms: u64,
        link: &'static str,
        rows: Vec<crate::display::TrackRow>,
        airfields_json: String,
        feeds_json: String,
        mode: &'static str,
        aero_json: String,
    }

    impl PendingPicture {
        /// Writes the tracks' JSON. Called with no lock held.
        pub fn finish(self) -> crate::display::Picture {
            crate::display::Picture {
                at_ms: self.at_ms,
                link: self.link,
                tracks_json: crate::display::tracks_json(EDGE_NODE_ID, &self.rows),
                airfields_json: self.airfields_json,
                feeds_json: self.feeds_json,
                mode: self.mode,
                aero_json: self.aero_json,
            }
        }
    }

    pub fn spawn_monitor(
        shared: Arc<Mutex<Shared>>,
        started: Instant,
        feed: Arc<Mutex<crate::display::Feed>>,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || loop {
            std::thread::sleep(TICK);
            let mut pending: Option<PendingPicture> = None;
            let mut s = shared.lock().unwrap();
            // Read the clock only once the lock is held (bug #216): read before, a tick that
            // waited for the lock stamped islanding earlier than the cut that caused it.
            let now_ms = started.elapsed().as_millis() as u64;
            if s.stop {
                return;
            }
            // N-1: sensor silence is checked on every tick, whatever the link is doing.
            // N-7: a standby's tracker moves only with its primary's ticks (replicated).
            if !s.replica {
                crate::cluster::replicate(&mut s, nexus_standby::Op::Tick { now_ms }, now_ms);
                ingest_tick(&mut s, now_ms);
                track_tick(&mut s, now_ms);
                incursion_tick(&mut s, now_ms);
            }
            health_tick(&mut s, now_ms);
            overload_tick(&mut s, now_ms);
            crate::clock::tick(&mut s, now_ms);
            forward_alerts(&mut s);
            let sample = (!s.probe_paused).then_some(s.link);
            let changed = s.monitor.tick(now_ms, sample);
            // C-2: a new air picture for the display, at most every 50 ms. The display thread
            // takes only the feed, so it never waits on us. C-4: the rows are copied here and
            // the JSON is written after the shared lock is released (end of the tick).
            if changed.is_some()
                || s.picture_ms
                    .is_none_or(|p| now_ms.saturating_sub(p) >= PICTURE_EVERY_MS)
            {
                crate::airfields::refresh(&mut s);
                pending = Some(picture(&s, now_ms));
                s.picture_ms = Some(now_ms);
            }
            if let Some(c) = changed {
                record(&mut s.events, &c);
                // A-3: islanding makes every session safe in the same tick (≤ 100 ms).
                if c.to == Status::Isolated {
                    let report = s.sessions.islanded(SystemTime::now());
                    s.events
                        .push(json!({"kind": "sessions_read_only", "t_ms": c.at_ms,
                        "read_only": report.read_only, "ended": report.ended}));
                    for audit in report.audit {
                        audit_locked(&mut s, c.at_ms, audit);
                    }
                    // ADR-004: a signed checkpoint on islanding.
                    checkpoint(&mut s, c.at_ms);
                    // The list the edge held when it was cut off (A-5c: "signed before the cut").
                    s.core_lists.before_cut = s.core_lists.last.clone();
                } else if c.from == Status::Isolated {
                    // Rejoining restores no control (A-8): sessions stay read-only. Every grant
                    // made while isolated is flagged for review (A-5b).
                    for audit in s.sessions.rejoined(SystemTime::now()) {
                        audit_locked(&mut s, c.at_ms, audit);
                    }
                    // ADR-004: and on reconnect.
                    checkpoint(&mut s, c.at_ms);
                    // The core sends a fresh list as soon as it hears the edge again (A-7a),
                    // unless the harness is holding the core back.
                    if !s.core_lists.hold {
                        push_revocations(&mut s, c.at_ms, false);
                    }
                }
            }
            // A-9b: entries waiting for the stream are retried; control follows the log.
            {
                let s = &mut *s;
                s.log.retry(now_ms, &mut s.events);
            }
            log_health(&mut s, now_ms);
            // A-5b: a grant that runs out ends on the tick it expires.
            for audit in s.sessions.expire_grants(SystemTime::now()) {
                audit_locked(&mut s, now_ms, audit);
            }
            // C-6: a console co-sign request left unfinished for 60 s lapses (audited).
            let lapsed = {
                let s = &mut *s;
                s.console_cosign.tick(&s.sessions, SystemTime::now())
            };
            for audit in lapsed {
                audit_locked(&mut s, now_ms, audit);
            }
            // C-4: the picture's JSON is written with the shared lock released, so ingest
            // never waits on the display. Only the feed's own lock is taken to hand it over.
            drop(s);
            if let Some(p) = pending {
                let p = p.finish();
                feed.lock().unwrap().picture = Some(p);
            }
        })
    }

    /// Sends the edge a revocation list: a freshly signed one, or (`signed_before_cut`) the one
    /// it already held at the cut. Everything the edge does with it is audited and reported.
    pub fn push_revocations(s: &mut Shared, t_ms: u64, signed_before_cut: bool) -> Value {
        let now = SystemTime::now();
        let wire = if signed_before_cut {
            s.core_lists.before_cut.clone()
        } else {
            match s.core_lists.auth.sign_next(now) {
                Ok(w) => {
                    s.core_lists.last = w.clone();
                    w
                }
                Err(e) => return json!({"result": format!("CORE_SIGNING_FAILED: {e}")}),
            }
        };
        let r = s.sessions.apply_revocations(&wire, now);
        for a in r.audit {
            audit(s, t_ms, a);
        }
        let (kind, result) = match &r.result {
            Ok(seq) => ("revocation_list_applied", json!(seq)),
            Err(ind) => ("revocation_list_refused", json!(ind)),
        };
        s.events
            .push(json!({"kind": kind, "t_ms": t_ms, "result": result, "synced": r.synced}));
        for id in &r.ended {
            s.events
                .push(json!({"kind": "edge_revocation_applied", "t_ms": t_ms, "principal": id}));
        }
        for a in &r.alerts {
            s.events
                .push(json!({"kind": "alert", "t_ms": t_ms, "level": "WARNING",
                "priority": a["priority"], "audience": "Security Operations",
                "message": format!("P1: {} acted while isolated and is now revoked ({} actions)",
                    a["principal"].as_str().unwrap_or("?"), a["actions"]),
                "payload": a}));
        }
        json!({"result": result, "accepted": r.result.is_ok(), "synced": r.synced,
            "ended": r.ended, "flagged": r.flagged.len(), "alerts": r.alerts})
    }

    /// Revokes a person (and optionally one card) at the core. A connected edge gets the new
    /// list at once (A-6); a cut-off edge cannot hear it until it rejoins.
    pub fn core_revoke(s: &mut Shared, req: &Value) -> Result<Value, String> {
        let principal = req.get("principal").and_then(Value::as_str).unwrap_or("");
        if principal.is_empty() {
            return Err("principal is required".into());
        }
        let serial = req.get("serial").and_then(Value::as_str).unwrap_or("");
        let wire = s
            .core_lists
            .auth
            .revoke(principal, serial, SystemTime::now())?;
        s.core_lists.last = wire;
        let reachable = s.monitor.status() != Status::Isolated && !s.core_lists.hold;
        if reachable {
            let t = now_ms(s);
            Ok(json!({"sent": true, "edge": push_revocations(s, t, false)}))
        } else {
            Ok(json!({"sent": false}))
        }
    }

    pub fn unhex(v: Option<&Value>, what: &str) -> Result<Vec<u8>, String> {
        let s = v
            .and_then(Value::as_str)
            .ok_or(format!("{what} is required"))?;
        if s.len() % 2 != 0 {
            return Err(format!("{what} is not hex"));
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| format!("{what} is not hex")))
            .collect()
    }

    fn opt_unhex(req: &Value, k: &str) -> Result<Option<Vec<u8>>, String> {
        match req.get(k) {
            None | Some(Value::Null) => Ok(None),
            v => unhex(v, k).map(Some),
        }
    }

    /// The core sends its CA root and revocation list (DER, hex). The edge builds its co-sign
    /// desk from them with a fresh grant key standing in for its key store (harness only).
    pub fn trust_update(s: &mut Shared, req: &Value) -> Result<Value, String> {
        let ca = unhex(req.get("ca_der"), "ca_der")?;
        let crl = unhex(req.get("crl_der"), "crl_der")?;
        let trust = nexus_signin::TrustStore::new(&ca, &crl).map_err(|r| r.indicator())?;
        s.ca_der = Some(ca.clone());
        let desk = CoSign::new(trust, Box::new(SoftKey::random()))?;
        let check = CoreTokenCheck::new(&s.test_core.public_key()).expect("test core key");
        let sessions = std::mem::replace(&mut s.sessions, EdgeSessions::new(NODE_ID, check));
        s.sessions = sessions.with_cosign(desk);
        Ok(json!({}))
    }

    /// The exact bytes both cards must sign for one co-sign request.
    pub fn cosign_message(req: &Value) -> Result<Value, String> {
        let c = unhex(req.get("challenge"), "challenge")?;
        let challenge: [u8; 32] = c.try_into().map_err(|_| "challenge must be 32 bytes")?;
        let op = unhex(req.get("operator_cert"), "operator_cert")?;
        let sup = unhex(req.get("supervisor_cert"), "supervisor_cert")?;
        let minutes = req.get("minutes").and_then(Value::as_u64).unwrap_or(15);
        let m = nexus_edge_access::request_bytes(NODE_ID, &challenge, &op, &sup, minutes);
        Ok(json!({"message": nexus_edge_access::hex(&m)}))
    }

    /// HZ-3: the exact bytes both cards sign for one configuration push.
    pub fn config_cosign_message(req: &Value) -> Result<Value, String> {
        let c = unhex(req.get("challenge"), "challenge")?;
        let challenge: [u8; 32] = c.try_into().map_err(|_| "challenge must be 32 bytes")?;
        let rq = unhex(req.get("requester_cert"), "requester_cert")?;
        let co = unhex(req.get("cosigner_cert"), "cosigner_cert")?;
        let digest = req
            .get("config_digest")
            .and_then(Value::as_str)
            .unwrap_or("");
        let m = nexus_edge_access::config_request_bytes(NODE_ID, &challenge, &rq, &co, digest);
        Ok(json!({"message": nexus_edge_access::hex(&m)}))
    }

    /// HZ-3: one configuration push, as the console's card readers deliver it.
    pub fn config_push(s: &mut Shared, req: &Value) -> Result<Value, String> {
        let principal = req.get("principal").and_then(Value::as_str).unwrap_or("");
        let c = unhex(req.get("challenge"), "challenge")?;
        let challenge: [u8; 32] = c.try_into().map_err(|_| "challenge must be 32 bytes")?;
        let digest = req
            .get("config_digest")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let rq_cert = unhex(req.get("requester_cert"), "requester_cert")?;
        let rq_sig = opt_unhex(req, "requester_sig")?;
        let co_cert = opt_unhex(req, "cosigner_cert")?;
        let co_sig = opt_unhex(req, "cosigner_sig")?;
        let r = nexus_edge_access::ConfigCoSign {
            challenge,
            config_digest: &digest,
            requester_cert: &rq_cert,
            requester_sig: rq_sig.as_deref(),
            cosigner_cert: co_cert.as_deref(),
            cosigner_sig: co_sig.as_deref(),
        };
        let (d, ev) = s.sessions.config_push(principal, &r, SystemTime::now());
        let indicators = ev["threat_indicators"].clone();
        let t = now_ms(s);
        audit(s, t, ev);
        raise_insider_alerts(s, t);
        Ok(json!({"decision": d.as_str(), "indicators": indicators}))
    }

    /// One co-sign attempt, as the console's card readers deliver it (A-5a).
    pub fn grant_control(s: &mut Shared, req: &Value) -> Result<Value, String> {
        let principal = req.get("principal").and_then(Value::as_str).unwrap_or("");
        let c = unhex(req.get("challenge"), "challenge")?;
        let challenge: [u8; 32] = c.try_into().map_err(|_| "challenge must be 32 bytes")?;
        let op_cert = unhex(req.get("operator_cert"), "operator_cert")?;
        let op_sig = opt_unhex(req, "operator_sig")?;
        let sup_cert = opt_unhex(req, "supervisor_cert")?;
        let sup_sig = opt_unhex(req, "supervisor_sig")?;
        let flag = |k: &str| req.get(k).and_then(Value::as_bool).unwrap_or(true);
        let r = CoSignRequest {
            challenge,
            minutes: req.get("minutes").and_then(Value::as_u64).unwrap_or(15),
            operator_cert: &op_cert,
            operator_sig: op_sig.as_deref(),
            operator_on_site: flag("operator_on_site"),
            supervisor_cert: sup_cert.as_deref(),
            supervisor_sig: sup_sig.as_deref(),
            supervisor_on_site: flag("supervisor_on_site"),
        };
        let (d, ev) = s.sessions.grant_control(principal, &r, SystemTime::now());
        let indicators = ev["threat_indicators"].clone();
        let t = now_ms(s);
        audit(s, t, ev);
        Ok(json!({"decision": d.as_str(), "indicators": indicators}))
    }

    fn record(events: &mut Vec<Value>, c: &Change) {
        let t = c.at_ms;
        if c.to == Status::Isolated {
            events
                .push(json!({"kind": "islanding_triggered", "t_ms": t, "cause": c.cause.as_str()}));
        }
        let figures = NodeFigures {
            // Not measured in harness builds yet; real figures come with the production probe.
            cpu_utilization_pct: 0.0,
            memory_utilization_pct: 0.0,
            // Fail closed until device posture (E-6) is wired into the edge.
            hsm_attestation_valid: false,
            predicted_failure_probability_1h: 0.0,
        };
        let stamp = nexus_security::access::rfc3339_utc(SystemTime::now());
        let payload = health_event(NODE_ID, REGION, &stamp, c.to, c.sample, figures);
        events.push(
            json!({"kind": "health", "t_ms": t, "status": c.to.as_str(), "payload": payload}),
        );
        events.push(json!({"kind": "status", "t_ms": t, "status": c.to.as_str(),
                           "from": c.from.as_str(), "cause": c.cause.as_str()}));
        if let Some(a) = c.alert {
            let level = match a {
                nexus_link_monitor::Alert::Caution => "CAUTION",
                nexus_link_monitor::Alert::Warning => "WARNING",
            };
            events.push(json!({"kind": "alert", "t_ms": t, "level": level,
                               "message": format!("{NODE_ID} {} ({})", c.to.as_str(), c.cause.as_str())}));
        }
    }

    /// Bug #216: islanding must never be stamped earlier than the cut that caused it.
    #[cfg(test)]
    mod overload_rule {
        use super::*;

        fn kinds(s: &Shared, kind: &str) -> Vec<Value> {
            s.events
                .iter()
                .filter(|e| e["kind"] == kind)
                .cloned()
                .collect()
        }

        #[test]
        fn a_slow_block_raises_one_warning_and_clears_after_ten_quiet_seconds() {
            let mut s = Shared::new(Instant::now()).expect("edge state");
            overload_check(&mut s, 1_000, BLOCK_BUDGET_MS * 1_000); // at the budget: fine
            assert!(s.overload.since_ms.is_none());
            overload_check(&mut s, 2_000, BLOCK_BUDGET_MS * 1_000 + 1);
            overload_check(&mut s, 2_100, 80_000);
            assert_eq!(s.overload.since_ms, Some(2_000));
            assert_eq!(kinds(&s, "edge_overload").len(), 1, "once, not per block");
            let warn = kinds(&s, "alert");
            assert_eq!(warn.len(), 1);
            assert_eq!(warn[0]["level"], "WARNING");
            assert!(warn[0]["message"]
                .as_str()
                .unwrap()
                .contains("no track is dropped"));
            overload_tick(&mut s, 2_100 + OVERLOAD_CLEAR_MS - 1);
            assert!(
                s.overload.since_ms.is_some(),
                "not before ten quiet seconds"
            );
            overload_tick(&mut s, 2_100 + OVERLOAD_CLEAR_MS);
            assert!(s.overload.since_ms.is_none());
            let cleared = kinds(&s, "edge_overload_cleared");
            assert_eq!(cleared.len(), 1);
            assert_eq!(cleared[0]["worst_block_ms"], 80.0);
        }

        #[test]
        fn the_rated_figure_is_750_and_the_islanding_buffer_is_sized_for_it() {
            assert_eq!(RATED_TRACKS, 750);
            assert_eq!(
                nexus_ring_buffer::Sizing::DEFAULT.tracks as usize,
                RATED_TRACKS,
                "72 hours of buffer holds the rated tracks, no fewer"
            );
        }

        #[test]
        fn more_tracks_than_rated_is_an_overload_and_none_are_dropped() {
            let mut s = Shared::new(Instant::now()).expect("edge state");
            let sc = nexus_asterix::scenario::Scenario::new(3, RATED_TRACKS + 1, SITE.0, SITE.1);
            for b in sc.adsb_blocks(0.0, 0.0).unwrap() {
                ingest_block(&mut s, &b, 500);
            }
            assert_eq!(
                s.tracker.len(),
                RATED_TRACKS + 1,
                "every aircraft is tracked"
            );
            let over = kinds(&s, "edge_overload");
            assert_eq!(over.len(), 1);
            assert_eq!(over[0]["tracks"].as_u64(), Some(RATED_TRACKS as u64 + 1));
        }
    }

    #[cfg(test)]
    mod tick_time {
        use super::*;

        #[test]
        fn islanding_is_stamped_after_the_cut_even_when_the_lock_is_busy() {
            let started = Instant::now();
            let shared = Arc::new(Mutex::new(Shared::new(started).expect("edge state")));
            let monitor = spawn_monitor(
                shared.clone(),
                started,
                Arc::new(Mutex::new(crate::display::Feed::default())),
            );
            std::thread::sleep(Duration::from_millis(30)); // healthy, monitor ticking

            // Hold the lock long enough that the monitor thread is waiting for it, then cut.
            let t_cut = {
                let mut s = shared.lock().unwrap();
                std::thread::sleep(Duration::from_millis(40));
                s.link.connected = false;
                now_ms(&s)
            };
            std::thread::sleep(Duration::from_millis(60));

            let mut s = shared.lock().unwrap();
            s.stop = true;
            let isolated = s
                .events
                .iter()
                .find(|e| e["kind"] == "sessions_read_only")
                .and_then(|e| e["t_ms"].as_u64())
                .expect("the edge islanded");
            drop(s);
            monitor.join().unwrap();
            assert!(
                isolated >= t_cut,
                "islanding stamped {isolated} ms, before the cut at {t_cut} ms"
            );
        }
    }
}

/// A-10 (#31): breach containment in harness builds. The triggers and the containment
/// sequence are the library's (`nexus-containment`); this module supplies the actions with
/// harness stand-ins and reports what happened.
#[cfg(feature = "harness")]
mod breach {
    use super::link::{self, Shared};
    use nexus_containment::{contain, Actions, Incident, Trigger};
    use serde_json::{json, Value};
    use std::time::SystemTime;

    struct EdgeActions<'a>(&'a mut Shared);

    impl Actions for EdgeActions<'_> {
        fn revoke_tokens(&mut self, principal: Option<&str>, _host: &str) -> Result<usize, String> {
            let Some(p) = principal else {
                return Ok(0);
            };
            // The core revokes; a connected edge applies the new list at once (A-6).
            let r = link::core_revoke(self.0, &json!({"principal": p}))?;
            Ok(r["edge"]["ended"].as_array().map_or(0, Vec::len))
        }
        fn segment(&mut self, host: &str, port: Option<u16>) -> Result<(), String> {
            let key = port.map_or_else(|| host.to_string(), |p| format!("{host}:{p}"));
            self.0.quarantined.insert(key);
            Ok(())
        }
        fn snapshot(&mut self, host: &str) -> Result<Vec<u8>, String> {
            // Harness stand-in for the memory-capture tool: this process's own memory map and
            // status, as they are at the moment of containment.
            let mut b = format!("host={host}\n").into_bytes();
            for f in ["/proc/self/status", "/proc/self/maps"] {
                b.extend(std::fs::read(f).map_err(|e| format!("{f}: {e}"))?);
            }
            Ok(b)
        }
    }

    fn run(s: &mut Shared, incident: Incident) -> Value {
        let now = SystemTime::now();
        let o = contain(&mut EdgeActions(s), &incident, now);
        let t = link::now_ms(s);
        for a in o.audit {
            link::audit(s, t, a);
        }
        if let (Some(h), Some(b)) = (&o.snapshot_sha256, &o.snapshot) {
            s.snapshots
                .insert(incident.host.clone(), (h.clone(), b.len()));
        }
        s.events.push(
            json!({"kind": "contained", "t_ms": t, "host": incident.host,
            "complete": o.complete, "trigger": incident.trigger.indicator()}),
        );
        let mut alert = o.alert.clone();
        alert["kind"] = json!("alert");
        alert["t_ms"] = json!(t);
        alert["level"] = json!("CRITICAL");
        alert["message"] = json!(format!(
            "P1 breach on {}: {} ({}){}",
            incident.host,
            incident.trigger.indicator(),
            incident.trigger.detail(),
            if o.complete {
                ""
            } else {
                "; CONTAINMENT INCOMPLETE"
            }
        ));
        s.events.push(alert);
        json!({"contained": true, "complete": o.complete, "alert": o.alert})
    }

    fn text<'a>(req: &'a Value, k: &str) -> &'a str {
        req.get(k).and_then(Value::as_str).unwrap_or("")
    }

    fn principal(req: &Value) -> Option<String> {
        req.get("principal")
            .and_then(Value::as_str)
            .filter(|p| !p.is_empty())
            .map(str::to_string)
    }

    fn host(req: &Value) -> Result<String, String> {
        match text(req, "host") {
            "" => Err("host is required".into()),
            h => Ok(h.to_string()),
        }
    }

    /// TC-4.4-03: a host is about to run a binary.
    pub fn run_binary(s: &mut Shared, req: &Value) -> Result<Value, String> {
        let host = host(req)?;
        let contents = link::unhex(req.get("contents"), "contents")?;
        Ok(match s.allowlist.check(&contents) {
            Ok(()) => json!({"ran": true, "contained": false}),
            Err(trigger) => {
                let mut r = run(
                    s,
                    Incident {
                        trigger,
                        host,
                        port: None,
                        principal: principal(req),
                    },
                );
                r["ran"] = json!(false);
                r
            }
        })
    }

    /// TC-4.4-01: a peer presents its certificate (mTLS), checked against the core's CA root.
    pub fn present_cert(s: &mut Shared, req: &Value) -> Result<Value, String> {
        let host = host(req)?;
        let cert = link::unhex(req.get("cert_der"), "cert_der")?;
        let ca = s
            .ca_der
            .clone()
            .ok_or("no CA root: send core_trust_update first")?;
        let port = req.get("port").and_then(Value::as_u64).map(|p| p as u16);
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        Ok(
            match nexus_containment::check_peer_certificate(&cert, &ca, now) {
                Ok(()) => json!({"connected": true, "contained": false}),
                Err(trigger) => {
                    let mut r = run(
                        s,
                        Incident {
                            trigger,
                            host,
                            port,
                            principal: principal(req),
                        },
                    );
                    r["connected"] = json!(false);
                    r
                }
            },
        )
    }

    /// TC-4.4-02: a request reaches the edge with a token; the edge's own token check decides.
    /// `expired: true` sends a token past its 15-minute life.
    pub fn verify_request(s: &mut Shared, req: &Value) -> Result<Value, String> {
        let host = host(req)?;
        let who = principal(req).ok_or("principal is required")?;
        let expired = req.get("expired").and_then(Value::as_bool).unwrap_or(false);
        let token = s
            .test_core
            .mint_at(&who, link::DEVICE, if expired { 1000 } else { 0 });
        let now = SystemTime::now();
        let (d, audit) = s.sessions.open(
            &format!("{who}@{host}"),
            &token,
            link::DEVICE,
            nexus_edge_access::Origin::Api,
            "10.20.4.30",
            now,
        );
        let t = link::now_ms(s);
        let reason = audit["threat_indicators"][0].as_str().map(str::to_string);
        link::audit(s, t, audit);
        if d == nexus_security::access::Decision::Allow {
            return Ok(json!({"decision": "ALLOW", "contained": false}));
        }
        let reason: &'static str = match reason.as_deref() {
            Some("TOKEN_EXPIRED") => "TOKEN_EXPIRED",
            Some("TOKEN_SIGNATURE_INVALID") => "TOKEN_SIGNATURE_INVALID",
            _ => "VERIFICATION_FAILED",
        };
        let mut r = run(
            s,
            Incident {
                trigger: Trigger::FailedVerification(reason),
                host,
                port: None,
                principal: Some(who),
            },
        );
        r["decision"] = json!("DENY");
        Ok(r)
    }

    /// TC-4.4-05: can `from` reach `to`? Only a quarantined host (or port) is cut off.
    pub fn probe(s: &Shared, req: &Value) -> Value {
        let (from, to) = (text(req, "from"), text(req, "to"));
        // A whole host cut off blocks everything to and from it; a cut port blocks only that
        // port on that host.
        let cut = |h: &str| s.quarantined.contains(h);
        let port_cut = req
            .get("port")
            .and_then(Value::as_u64)
            .is_some_and(|p| s.quarantined.contains(&format!("{to}:{p}")));
        json!({"reachable": !(cut(from) || cut(to) || port_cut)})
    }

    /// TC-4.4-06: what the analyst checks: the snapshot's hash and size.
    pub fn snapshot_info(s: &Shared, req: &Value) -> Value {
        match s.snapshots.get(text(req, "host")) {
            Some((h, n)) => json!({"complete": *n > 0, "sha256": h, "bytes": n}),
            None => json!({"complete": false}),
        }
    }
}

/// A-2: ask the real sign-in gate to decide one attempt for a given link state.
#[cfg(feature = "harness")]
fn login_gate(req: &serde_json::Value) -> Result<serde_json::Value, String> {
    use nexus_security::access::{EdgeLoginGate, LinkState, LoginRequest};
    let text = |k: &str, default: &str| {
        req.get(k)
            .and_then(serde_json::Value::as_str)
            .unwrap_or(default)
            .to_string()
    };
    let link = match req.get("link").and_then(serde_json::Value::as_str) {
        Some("isolated") => LinkState::Isolated,
        Some("connected") => LinkState::Connected,
        other => return Err(format!("link must be isolated or connected, got {other:?}")),
    };
    let login = LoginRequest {
        principal: text("principal", ""),
        role: text("role", "operator"),
        local: req
            .get("local")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true),
        device_fingerprint: text("device_fingerprint", "harness"),
        source_ip: text("source_ip", "127.0.0.1"),
    };
    let (decision, audit) =
        EdgeLoginGate.login(&login, link, "edge-a", std::time::SystemTime::now());
    Ok(serde_json::json!({"decision": decision.as_str(), "audit": audit}))
}

/// Production build: the harness channel does not exist, so refuse and exit (fail closed).
#[cfg(not(feature = "harness"))]
fn run_harness() -> ExitCode {
    eprintln!("nexus-edge: --harness is not available in this build (test builds only)");
    ExitCode::from(2)
}
