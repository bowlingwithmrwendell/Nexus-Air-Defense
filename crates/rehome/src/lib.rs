//! RH-1 (#372; blueprint 4.5, TC-G-10): when a site loses both edge hosts, its sensors re-home
//! to a neighbour over the secondary feed path within 2 s.
//!
//! ```text
//!  site's signed configuration ─► verify (P-256, the configuration key, as OP-1's mode)
//!     site_id · hosts (the pair) · neighbours, ranked, up to two · sensors and their
//!     secondary-path sources · set_by · issued_utc          unsigned, altered, foreign: refused
//!
//!  site hosts ── beacon every 50 ms (N-7 heartbeat, HMAC, "can serve") ──► each listed neighbour
//!  neighbour: SiteWatch, one N-7 detector per host
//!     every host it has heard has missed 3 beacons (or stood down) ─► site lost
//!     rank 1 claims the site's feed route at once; rank 2 only after HOLD_OFF_MS
//!     the claim is atomic: exactly one neighbour gets the feeds; a neighbour that is not in
//!     the signed list can never claim (and never takes anything)
//!     winner: binds exactly the signed sensors and sources ─► sensors_rehomed, audit, P1
//!
//!  track IDs: the core keeps an old ID where it can match it ([`carry_ids`]); otherwise new ID,
//!  and the old one is shown stale (CORE-6).
//! ```
//!
//! RH-2 (#373; blueprint 3.4): the neighbour's capacity rule.
//!
//! ```text
//!  site host beacon also carries its track count (the N-7 heartbeat's last field, [`beacon_tracks`])
//!  site lost ─► incoming = the site's last-known track count (largest a serving host reported)
//!  neighbour, under its tracking lock: own = the tracks it holds (SC-1's measure)
//!     own + incoming <= rated 750 ─► claim (all the site's sensors) ......... [`Room::fits`]
//!     otherwise, or incoming unknown ─► decline: nothing registered, nothing bound, none of its
//!        own tracks touched; the decline is written next to the feed route ([`FeedRoute::decline`])
//!  the next neighbour goes at once when every one above it has declined ([`may_claim_now`]);
//!  every signed neighbour declined ─► nobody claims, CORE-6 marks the sector NO COVERAGE
//! ```
//!
//! RH-5 (#421): a second witness before re-homing.
//!
//! ```text
//!  the core posts, every WITNESS_EVERY_MS and at once on a change, to each signed neighbour
//!     of each sector, sealed with that neighbour's own N-4 link keys ([`Witness`]):
//!     {site, state LIVE | LOST | NO_COVERAGE | REHOMED, silent_ms (since it last heard the site)}
//!  neighbour sees the site lost from its beacons ─► waits for the core ([`judge_witness`]):
//!     the core says LOST / NO_COVERAGE (fresh) ─► AGREE: claim (the hold-off counts from here)
//!     the core still hears the site at the deadline ─► SITE_LIVE_AT_CORE: no claim, audited,
//!        advisory naming the cut link (site ↔ neighbour)
//!     nothing fresh from the core by the deadline ─► MISSING: no claim (stay safe); CORE-6
//!        declares NO COVERAGE
//!  the site's signed configuration says whether the core is needed ("witness": "core", the
//!  default) or not ("none": beacons only, as RH-1), so only the configuration key can drop it
//! ```
//!
//! Pure logic and std only (plus OP-1's signature check); the edge service runs the threads.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use nexus_node_mode::{signed_text, ModeError};
use nexus_standby::{Cause, Detector, DetectorConfig, Heartbeat, Refused, Verdict};
use p256::ecdsa::VerifyingKey;
use serde_json::Value;

/// Q1 (Product Owner, 2026-12-02): a ranked list of up to two neighbours.
pub const MAX_NEIGHBOURS: usize = 2;
/// Blueprint 4.5: the sensors are live at the neighbour within 2 s of the site being lost.
pub const REHOME_MS_MAX: u64 = 2_000;
/// How long a lower-ranked neighbour leaves for each one above it to take the feeds first.
/// Detection (170 ms) + one hold-off is well inside the 2 s budget.
pub const HOLD_OFF_MS: u64 = 500;
/// Blueprint 4.5: who the Priority-1 alert goes to.
pub const P1_AUDIENCE: [&str; 2] = ["Security Operations", "ATC Shift Supervisors"];

// ---------------------------------------------------------------------------------------------
// The site's signed configuration (Q1)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Radar,
    Adsb,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Radar => "radar",
            Kind::Adsb => "adsb",
        }
    }
}

/// One of the site's sensors, as the neighbour must take it: its identity, where it is (a
/// radar's reports are placed from its position) and the source its datagrams arrive from on
/// the secondary feed path. Only these sources are ever bound at the neighbour.
#[derive(Debug, Clone, PartialEq)]
pub struct SiteSensor {
    pub sac: u8,
    pub sic: u8,
    pub kind: Kind,
    pub name: String,
    pub lat: f64,
    pub lon: f64,
    pub source: SocketAddr,
}

/// A verified site configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct SiteConfig {
    pub site_id: String,
    /// The site's own edge hosts (the N+1 pair).
    pub hosts: Vec<String>,
    /// Ranked: the first is asked first.
    pub neighbours: Vec<String>,
    pub sensors: Vec<SiteSensor>,
    /// Who signed it off (recorded in the audit log).
    pub set_by: String,
    pub issued_utc: String,
    /// RH-5: who must agree before a neighbour claims (signed; the core by default).
    pub witness: WitnessRule,
}

/// RH-5 (#421): the second witness a neighbour needs before it claims the site's feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessRule {
    /// The core must also hold the site LOST (the default when the configuration says nothing).
    Core,
    /// Beacons only (RH-1): only where the signed configuration says so.
    None,
}

impl WitnessRule {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::None => "none",
        }
    }
}

impl SiteConfig {
    /// 1 for the first neighbour, 2 for the second; `None` if `node` is not listed.
    pub fn rank_of(&self, node: &str) -> Option<usize> {
        self.neighbours
            .iter()
            .position(|n| n == node)
            .map(|i| i + 1)
    }

    /// `node`'s rank, or refused: a neighbour not in the signed list is never used.
    pub fn listed(&self, node: &str) -> Result<usize, ConfigError> {
        self.rank_of(node).ok_or_else(|| ConfigError::NotListed {
            site: self.site_id.clone(),
            node: node.to_string(),
        })
    }
}

/// Why a site configuration was refused. Nothing is re-homed on a refused configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Missing(String),
    Malformed(String),
    /// No signature, or one that does not verify: unsigned or altered.
    BadSignature,
    /// Signed for another site.
    OtherSite {
        configured: String,
        expected: String,
    },
    /// The neighbour list breaks Q1 (none, more than two, repeated, the site itself or one of
    /// its own hosts).
    Neighbours(String),
    /// This node is not one of the site's signed neighbours.
    NotListed {
        site: String,
        node: String,
    },
    BadKey,
}

impl ConfigError {
    /// The `security.audit.v1` threat indicator.
    pub fn code(&self) -> &'static str {
        match self {
            ConfigError::Missing(_) => "REHOME_CONFIG_MISSING",
            ConfigError::Malformed(_) => "REHOME_CONFIG_MALFORMED",
            ConfigError::BadSignature => "REHOME_CONFIG_BAD_SIGNATURE",
            ConfigError::OtherSite { .. } => "REHOME_CONFIG_OTHER_SITE",
            ConfigError::Neighbours(_) => "REHOME_NEIGHBOURS_INVALID",
            ConfigError::NotListed { .. } => "REHOME_NEIGHBOUR_NOT_LISTED",
            ConfigError::BadKey => "REHOME_KEY_INVALID",
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Missing(w) => write!(f, "no site configuration: {w}"),
            ConfigError::Malformed(w) => write!(f, "site configuration malformed: {w}"),
            ConfigError::BadSignature => write!(f, "site configuration signature does not verify"),
            ConfigError::OtherSite {
                configured,
                expected,
            } => write!(f, "site configuration is for {configured}, not {expected}"),
            ConfigError::Neighbours(w) => write!(f, "neighbour list refused: {w}"),
            ConfigError::NotListed { site, node } => {
                write!(f, "{node} is not a signed neighbour of {site}")
            }
            ConfigError::BadKey => write!(f, "the configuration key is not a P-256 public key"),
        }
    }
}

impl std::error::Error for ConfigError {}

fn from_mode(e: ModeError) -> ConfigError {
    match e {
        ModeError::BadSignature => ConfigError::BadSignature,
        ModeError::BadKey => ConfigError::BadKey,
        ModeError::Missing(w) => ConfigError::Missing(w),
        other => ConfigError::Malformed(other.to_string()),
    }
}

fn text_list(c: &Value, k: &str) -> Result<Vec<String>, ConfigError> {
    let arr = c
        .get(k)
        .and_then(Value::as_array)
        .ok_or_else(|| ConfigError::Malformed(format!("no {k} list")))?;
    arr.iter()
        .map(|v| {
            v.as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .ok_or_else(|| ConfigError::Malformed(format!("{k}: every entry must be a name")))
        })
        .collect()
}

fn sensor(v: &Value) -> Result<SiteSensor, ConfigError> {
    let bad = |w: &str| ConfigError::Malformed(format!("sensor: {w}"));
    let byte = |k: &str| {
        v.get(k)
            .and_then(Value::as_u64)
            .filter(|n| *n <= 255)
            .map(|n| n as u8)
            .ok_or_else(|| bad(&format!("{k} must be 0-255")))
    };
    let deg = |k: &str, lim: f64| {
        v.get(k)
            .and_then(Value::as_f64)
            .filter(|d| d.is_finite() && d.abs() <= lim)
            .ok_or_else(|| bad(&format!("{k} out of range")))
    };
    let kind = match v.get("kind").and_then(Value::as_str) {
        Some("radar") => Kind::Radar,
        Some("adsb") => Kind::Adsb,
        _ => return Err(bad("kind must be radar or adsb")),
    };
    let source = v
        .get("source")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<SocketAddr>().ok())
        .ok_or_else(|| bad("source must be ip:port"))?;
    Ok(SiteSensor {
        sac: byte("sac")?,
        sic: byte("sic")?,
        kind,
        name: v
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        lat: deg("lat", 90.0)?,
        lon: deg("lon", 180.0)?,
        source,
    })
}

/// Verifies a site configuration file for `site_id` with the configuration key.
/// The file is OP-1's form: `{"config": "<signed JSON text>", "signature": "<hex>"}`.
pub fn verify(file: &[u8], key: &VerifyingKey, site_id: &str) -> Result<SiteConfig, ConfigError> {
    let text = signed_text(file, key).map_err(from_mode)?;
    // Only verified text is read.
    let c: Value = serde_json::from_str(&text)
        .map_err(|e| ConfigError::Malformed(format!("signed text is not JSON: {e}")))?;
    let field = |k: &str| {
        c.get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| ConfigError::Malformed(format!("no {k}")))
    };
    let configured = field("site_id")?;
    if configured != site_id {
        return Err(ConfigError::OtherSite {
            configured,
            expected: site_id.to_string(),
        });
    }
    let hosts = text_list(&c, "hosts")?;
    if hosts.is_empty()
        || hosts.len() > 2
        || hosts.iter().collect::<BTreeSet<_>>().len() != hosts.len()
    {
        return Err(ConfigError::Malformed(
            "hosts: one or two distinct names".into(),
        ));
    }
    let neighbours = text_list(&c, "neighbours")?;
    if neighbours.is_empty() {
        return Err(ConfigError::Neighbours("no neighbour named".into()));
    }
    if neighbours.len() > MAX_NEIGHBOURS {
        return Err(ConfigError::Neighbours(format!(
            "{} neighbours; at most {MAX_NEIGHBOURS}",
            neighbours.len()
        )));
    }
    if neighbours.iter().collect::<BTreeSet<_>>().len() != neighbours.len() {
        return Err(ConfigError::Neighbours("a neighbour is named twice".into()));
    }
    if let Some(n) = neighbours
        .iter()
        .find(|n| **n == configured || hosts.contains(n))
    {
        return Err(ConfigError::Neighbours(format!(
            "{n} is the site itself, not a neighbour"
        )));
    }
    let sensors = c
        .get("sensors")
        .and_then(Value::as_array)
        .ok_or_else(|| ConfigError::Malformed("no sensors list".into()))?
        .iter()
        .map(sensor)
        .collect::<Result<Vec<_>, _>>()?;
    if sensors.is_empty() {
        return Err(ConfigError::Malformed("no sensors".into()));
    }
    let ids: BTreeSet<_> = sensors.iter().map(|s| (s.sac, s.sic)).collect();
    let sources: BTreeSet<_> = sensors.iter().map(|s| s.source).collect();
    if ids.len() != sensors.len() || sources.len() != sensors.len() {
        return Err(ConfigError::Malformed(
            "one source per sensor and one sensor per source".into(),
        ));
    }
    let set_by = field("set_by")?;
    // RH-5: absent means the core must agree (fail closed); anything but the two words is
    // refused, never read as "none".
    let witness = match c.get("witness") {
        None => WitnessRule::Core,
        Some(Value::String(w)) if w == "core" => WitnessRule::Core,
        Some(Value::String(w)) if w == "none" => WitnessRule::None,
        Some(w) => {
            return Err(ConfigError::Malformed(format!(
                "witness must be \"core\" or \"none\", not {w}"
            )))
        }
    };
    Ok(SiteConfig {
        site_id: configured,
        hosts,
        neighbours,
        sensors,
        set_by,
        issued_utc: field("issued_utc")?,
        witness,
    })
}

/// Reads the site configuration at `path` with the key in `key_hex` (SEC1 hex), for `site_id`.
pub fn load(
    path: Option<&str>,
    key_hex: Option<&str>,
    site_id: &str,
) -> Result<SiteConfig, ConfigError> {
    let path = path.ok_or_else(|| ConfigError::Missing("no configuration file named".into()))?;
    let key = nexus_node_mode::mode_key(
        key_hex.ok_or_else(|| ConfigError::Missing("no configuration key".into()))?,
    )
    .map_err(from_mode)?;
    let file = std::fs::read(path).map_err(|e| ConfigError::Missing(format!("{path}: {e}")))?;
    verify(&file, &key, site_id)
}

// ---------------------------------------------------------------------------------------------
// The decision: the first reachable neighbour, in rank order
// ---------------------------------------------------------------------------------------------

/// Q1 as a rule: the first neighbour in rank order that is reachable, with its rank. `None`:
/// no neighbour can take the feeds, so nothing is re-homed and CORE-6 marks NO COVERAGE.
///
/// In service each neighbour applies this rule for itself through [`take_at_ms`] and the
/// atomic [`FeedRoute::claim`]: a reachable neighbour claims at its time, and the first claim
/// wins, so the result is the same as this function's.
pub fn choose(cfg: &SiteConfig, reachable: impl Fn(&str) -> bool) -> Option<(usize, &str)> {
    cfg.neighbours
        .iter()
        .enumerate()
        .find(|(_, n)| reachable(n))
        .map(|(i, n)| (i + 1, n.as_str()))
}

/// When a neighbour of `rank` claims the feeds, the site having been seen lost at
/// `lost_observed_ms`. Rank 1 at once; each rank below leaves the ones above `HOLD_OFF_MS`.
pub fn take_at_ms(lost_observed_ms: u64, rank: usize) -> u64 {
    lost_observed_ms + (rank.saturating_sub(1) as u64) * HOLD_OFF_MS
}

// ---------------------------------------------------------------------------------------------
// Seeing the site lost: both hosts' beacons gone (N-7 detectors, one per host)
// ---------------------------------------------------------------------------------------------

/// The site is lost: every host the neighbour had heard has stopped (missed beacons) or stood
/// down (its beacon said it can no longer serve).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteLost {
    /// When the last host was decided lost (its deciding beacon was due).
    pub at_ms: u64,
    /// When the neighbour saw it.
    pub observed_ms: u64,
    /// Each host and why it was lost.
    pub hosts: Vec<(String, Cause)>,
    /// RH-2: the site's last-known track count (see [`SiteWatch::site_tracks`]); `None` when it
    /// is not known, and then no neighbour takes the feeds.
    pub tracks: Option<usize>,
}

/// One site host as a neighbour sees it.
#[derive(Debug, Clone)]
struct Host {
    name: String,
    detector: Detector,
    /// When and why it was lost.
    failed: Option<(u64, Cause)>,
    /// Its beacon has said "can serve" at least once.
    served: bool,
    /// RH-2: the track count in its last "can serve" beacon (`None`: that beacon had none).
    tracks: Option<usize>,
}

/// A neighbour's watch on one site.
#[derive(Debug, Clone)]
pub struct SiteWatch {
    hosts: Vec<Host>,
    reported: bool,
}

impl SiteWatch {
    pub fn new(cfg: &SiteConfig, d: DetectorConfig) -> Self {
        SiteWatch {
            hosts: cfg
                .hosts
                .iter()
                .map(|h| Host {
                    name: h.clone(),
                    detector: Detector::new(d, h),
                    failed: None,
                    served: false,
                    tracks: None,
                })
                .collect(),
            reported: false,
        }
    }

    /// Hosts heard from at least once.
    pub fn armed(&self) -> usize {
        self.hosts
            .iter()
            .filter(|h| h.detector.last_heartbeat_ms().is_some())
            .count()
    }

    /// A decoded beacon arrived at `rx_ms`. From a host that is not the site's: refused.
    pub fn on_beacon(&mut self, hb: &Heartbeat, rx_ms: u64) -> Result<(), Refused> {
        let Some(h) = self.hosts.iter_mut().find(|h| h.name == hb.node) else {
            return Err(Refused::WrongNode);
        };
        if let Some(Verdict::Failed { cause, at_ms, .. }) = h.detector.on_heartbeat(hb, rx_ms)? {
            h.failed.get_or_insert((at_ms, cause));
        }
        // Only an accepted beacon (tag, host and sequence checked) says anything about load.
        // A host that stands down keeps the count it last served with.
        if hb.attestation_ok {
            h.served = true;
            h.tracks = tracks_in(hb);
        }
        Ok(())
    }

    /// RH-2: the site's last-known track count: the largest count any of its serving hosts
    /// last reported (the primary and its standby hold the same tracks; the larger is the safe
    /// side). `None` when no host has served yet, or a host that served sent no count (an
    /// RH-1 beacon): the neighbour cannot know it has room, so it takes nothing.
    pub fn site_tracks(&self) -> Option<usize> {
        let served: Vec<&Host> = self.hosts.iter().filter(|h| h.served).collect();
        if served.is_empty() {
            return None;
        }
        served
            .iter()
            .map(|h| h.tracks)
            .collect::<Option<Vec<usize>>>()
            .and_then(|v| v.into_iter().max())
    }

    /// Reports the site lost once, when it is. A host never heard from is not serving either,
    /// but a site none of whose hosts was ever heard is not reported (nothing to take over).
    pub fn poll(&mut self, now_ms: u64) -> Option<SiteLost> {
        for h in &mut self.hosts {
            for v in h.detector.poll(now_ms) {
                if let Verdict::Failed { cause, at_ms, .. } = v {
                    h.failed.get_or_insert((at_ms, cause));
                }
            }
        }
        if self.reported || self.armed() == 0 {
            return None;
        }
        let all_lost = self
            .hosts
            .iter()
            .all(|h| h.failed.is_some() || h.detector.last_heartbeat_ms().is_none());
        if !all_lost {
            return None;
        }
        self.reported = true;
        let hosts: Vec<(String, Cause)> = self
            .hosts
            .iter()
            .filter_map(|h| h.failed.map(|(_, c)| (h.name.clone(), c)))
            .collect();
        let at_ms = self
            .hosts
            .iter()
            .filter_map(|h| h.failed.map(|(t, _)| t))
            .max()
            .unwrap_or(now_ms);
        Some(SiteLost {
            at_ms,
            observed_ms: now_ms,
            hosts,
            tracks: self.site_tracks(),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// RH-2: the neighbour's capacity rule (blueprint 3.4: rated 750 tracks per edge)
// ---------------------------------------------------------------------------------------------

/// In a neighbour beacon the N-7 heartbeat's last field (`rep_seq`, a replication count the
/// beacon never used and always sent as 0) carries the site host's track count, with this bit
/// set to say a count is there. The field is inside the beacon's HMAC, so only a holder of the
/// site's beacon key can state it. An RH-1 beacon (0) carries no count.
pub const TRACKS_PRESENT: u64 = 1 << 63;

/// The beacon field for a host holding `tracks` tracks.
pub fn beacon_tracks(tracks: usize) -> u64 {
    TRACKS_PRESENT | (tracks as u64 & !TRACKS_PRESENT)
}

/// The track count a beacon carries, if it carries one.
pub fn tracks_in(hb: &Heartbeat) -> Option<usize> {
    (hb.rep_seq & TRACKS_PRESENT != 0)
        .then(|| usize::try_from(hb.rep_seq & !TRACKS_PRESENT).ok())
        .flatten()
}

/// One neighbour's room check: all of the lost site's tracks or none of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    /// Tracks the neighbour holds now (its own; never dropped to make room).
    pub own: usize,
    /// The lost site's last-known track count; `None` when unknown.
    pub incoming: Option<usize>,
    /// The neighbour's rated capacity (blueprint 3.4: 750).
    pub limit: usize,
}

impl Room {
    pub fn new(own: usize, incoming: Option<usize>, limit: usize) -> Self {
        Room {
            own,
            incoming,
            limit,
        }
    }

    /// Own plus incoming, if the incoming count is known.
    pub fn total(&self) -> Option<usize> {
        self.incoming.map(|n| self.own.saturating_add(n))
    }

    /// The neighbour may take the site: own + incoming <= limit. Unknown incoming never fits.
    pub fn fits(&self) -> bool {
        self.total().is_some_and(|t| t <= self.limit)
    }

    /// The decision's code, for the log and the audit's threat indicators.
    pub fn code(&self) -> &'static str {
        match (self.incoming, self.fits()) {
            (_, true) => "REHOME_ROOM",
            (None, false) => "REHOME_LOAD_UNKNOWN",
            (Some(_), false) => "REHOME_NO_ROOM",
        }
    }

    /// The arithmetic in words, e.g. "own 600 + incoming 200 = 800 > 750".
    pub fn sum(&self) -> String {
        match self.total() {
            Some(t) => format!(
                "own {} + incoming {} = {t} {} {}",
                self.own,
                self.incoming.unwrap_or(0),
                if self.fits() { "<=" } else { ">" },
                self.limit
            ),
            None => format!(
                "own {} + incoming unknown (the site sent no track count); limit {}",
                self.own, self.limit
            ),
        }
    }
}

/// Whether the neighbour of `rank` may claim now: at its time ([`take_at_ms`]), or at once
/// when every neighbour ranked above it has declined (it never waits for one that has said
/// no). `declined` says whether a neighbour has declined this site.
pub fn may_claim_now(
    cfg: &SiteConfig,
    rank: usize,
    lost_observed_ms: u64,
    now_ms: u64,
    declined: impl Fn(&str) -> bool,
) -> bool {
    now_ms >= take_at_ms(lost_observed_ms, rank)
        || cfg
            .neighbours
            .iter()
            .take(rank.saturating_sub(1))
            .all(|n| declined(n))
}

// ---------------------------------------------------------------------------------------------
// The site's secondary feed path (simulated, like N-7's virtual IP)
// ---------------------------------------------------------------------------------------------

/// Where the site's secondary feed path sends the sensors. In the harness it is a file that
/// only the first claim creates (atomic: exactly one neighbour ever gets the feeds); on staging
/// it is the site's feed switch, holding the same signed configuration.
#[derive(Debug, Clone)]
pub struct FeedRoute {
    path: PathBuf,
}

/// Why a claim was refused.
#[derive(Debug)]
pub enum RouteError {
    /// Not one of the site's signed neighbours: never used.
    NotListed,
    /// Another neighbour already holds the feeds.
    Taken(String),
    Io(io::Error),
}

impl RouteError {
    pub fn code(&self) -> &'static str {
        match self {
            RouteError::NotListed => "REHOME_NEIGHBOUR_NOT_LISTED",
            RouteError::Taken(_) => "REHOME_ALREADY_TAKEN",
            RouteError::Io(_) => "REHOME_ROUTE_IO",
        }
    }
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RouteError::NotListed => write!(f, "not a signed neighbour of this site"),
            RouteError::Taken(o) => write!(f, "the feeds are already re-homed to {o}"),
            RouteError::Io(e) => write!(f, "feed route: {e}"),
        }
    }
}

impl FeedRoute {
    pub fn new(path: impl AsRef<Path>) -> Self {
        FeedRoute {
            path: path.as_ref().to_path_buf(),
        }
    }

    /// Moves the site's feeds to `node`. Only a node in the verified list may; only the first
    /// claim succeeds.
    pub fn claim(&self, cfg: &SiteConfig, node: &str) -> Result<(), RouteError> {
        if cfg.rank_of(node).is_none() {
            return Err(RouteError::NotListed);
        }
        use std::io::Write;
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.path)
        {
            Ok(mut f) => f
                .write_all(node.as_bytes())
                .and_then(|()| f.sync_all())
                .map_err(RouteError::Io),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(RouteError::Taken(
                self.owner().ok().flatten().unwrap_or_default(),
            )),
            Err(e) => Err(RouteError::Io(e)),
        }
    }

    /// Which neighbour holds the feeds, if any.
    pub fn owner(&self) -> io::Result<Option<String>> {
        match std::fs::read_to_string(&self.path) {
            Ok(s) => Ok(Some(s.trim().to_string()).filter(|s| !s.is_empty())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// RH-2: where `node`'s decline is written, next to the route (on staging: held by the
    /// site's feed switch with the route).
    fn decline_path(&self, node: &str) -> PathBuf {
        let safe: String = node
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let mut p = self.path.clone().into_os_string();
        p.push(format!(".declined.{safe}"));
        PathBuf::from(p)
    }

    /// RH-2: `node` has no room for the site's tracks and takes none of its feeds. Only a
    /// signed neighbour may say so. A decline lets the next neighbour go at once; it never
    /// moves the feeds and never stops another neighbour's claim.
    pub fn decline(&self, cfg: &SiteConfig, node: &str, why: &str) -> Result<(), RouteError> {
        if cfg.rank_of(node).is_none() {
            return Err(RouteError::NotListed);
        }
        std::fs::write(self.decline_path(node), why.as_bytes()).map_err(RouteError::Io)
    }

    /// Whether `node` has declined this site.
    pub fn declined(&self, node: &str) -> bool {
        self.decline_path(node).exists()
    }

    /// Every signed neighbour has declined: nobody will take the feeds.
    pub fn all_declined(&self, cfg: &SiteConfig) -> bool {
        cfg.neighbours.iter().all(|n| self.declined(n))
    }

    /// Every signed neighbour has declined, and the caller is the first to see it (an atomic
    /// create, as the claim): exactly one neighbour says "nobody has room", even when two
    /// decline at the same moment.
    pub fn first_to_see_none(&self, cfg: &SiteConfig) -> bool {
        if !self.all_declined(cfg) {
            return false;
        }
        let mut p = self.path.clone().into_os_string();
        p.push(".no-room");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(PathBuf::from(p))
            .is_ok()
    }
}

// ---------------------------------------------------------------------------------------------
// RH-4 (#420): the neighbour tells the core
// ---------------------------------------------------------------------------------------------

/// The note's schema: one entry in a sealed batch's `notes` (N-4, `nexus_track_link`).
pub const NOTE_SCHEMA: &str = "nad.rehome-note.v1";

/// What the neighbour tells the core about a lost site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteKind {
    /// This neighbour now carries the site's sensors (RH-1's `sensors_rehomed`).
    SensorsRehomed,
    /// Every signed neighbour declined: nobody will carry them (RH-2's
    /// `rehome_no_neighbour_room`).
    NoNeighbourRoom,
}

impl NoteKind {
    pub fn as_str(self) -> &'static str {
        match self {
            NoteKind::SensorsRehomed => "sensors_rehomed",
            NoteKind::NoNeighbourRoom => "rehome_no_neighbour_room",
        }
    }
}

/// A re-home note. It names the site only: **who** sent it is never read from the note but
/// from the sealed batch it came in (the N-4 keys of the sending edge), so a note cannot speak
/// for another neighbour.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub kind: NoteKind,
    pub site: String,
}

impl Note {
    pub fn new(kind: NoteKind, site: &str) -> Self {
        Note {
            kind,
            site: site.to_string(),
        }
    }

    pub fn to_json(&self) -> Value {
        serde_json::json!({"note_schema": NOTE_SCHEMA, "kind": self.kind.as_str(),
                           "site": self.site})
    }

    /// Reads a note. Anything else (another schema, an unknown kind, a missing, empty, long or
    /// unprintable site) is refused with `REHOME_NOTE_MALFORMED`.
    pub fn parse(v: &Value) -> Result<Note, &'static str> {
        const BAD: &str = "REHOME_NOTE_MALFORMED";
        if v.get("note_schema").and_then(Value::as_str) != Some(NOTE_SCHEMA) {
            return Err(BAD);
        }
        let kind = match v.get("kind").and_then(Value::as_str) {
            Some("sensors_rehomed") => NoteKind::SensorsRehomed,
            Some("rehome_no_neighbour_room") => NoteKind::NoNeighbourRoom,
            _ => return Err(BAD),
        };
        let site = v
            .get("site")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_graphic()))
            .ok_or(BAD)?;
        Ok(Note::new(kind, site))
    }
}

// ---------------------------------------------------------------------------------------------
// RH-5 (#421): the core as a second witness
// ---------------------------------------------------------------------------------------------

/// The witness statement's schema (inside an envelope sealed with the neighbour's own link
/// keys, `nexus_track_link::seal_witness`).
pub const WITNESS_SCHEMA: &str = "nad.rehome-witness.v1";
/// The core posts each sector's state to its signed neighbours this often (and at once when it
/// changes).
pub const WITNESS_EVERY_MS: u64 = 250;
/// A statement older than this (by when the neighbour received it) says nothing.
pub const WITNESS_FRESH_MS: u64 = 750;
/// How long after it sees the site lost a neighbour waits for the core to agree. The core
/// declares a site LOST after 1 s without a sealed message (CORE-6, `SITE_SILENT_MS`), so a
/// real loss is agreed by about 1.1 s; past this the 2 s re-home budget could not be met.
pub const WITNESS_WAIT_MS: u64 = 1_500;
/// The core still "hears" the site if its last sealed message is this recent (CORE-6's
/// `SITE_SILENT_MS`).
pub const CORE_SILENT_MS: u64 = 1_000;

/// What the core says about a site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreSays {
    Live,
    Lost,
    NoCoverage,
    Rehomed,
}

impl CoreSays {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Live => "LIVE",
            Self::Lost => "LOST",
            Self::NoCoverage => "NO_COVERAGE",
            Self::Rehomed => "REHOMED",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "LIVE" => Self::Live,
            "LOST" => Self::Lost,
            "NO_COVERAGE" => Self::NoCoverage,
            "REHOMED" => Self::Rehomed,
            _ => return None,
        })
    }
}

/// One statement from the core to one neighbour about one site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness {
    pub site: String,
    pub says: CoreSays,
    /// How long the core had gone without a sealed message from the site.
    pub silent_ms: u64,
}

impl Witness {
    pub fn to_json(&self) -> Value {
        serde_json::json!({"schema": WITNESS_SCHEMA, "site": self.site,
            "state": self.says.as_str(), "silent_ms": self.silent_ms})
    }

    /// Reads a statement; anything not exactly this form is refused (and says nothing).
    pub fn from_json(v: &Value) -> Option<Self> {
        if v.get("schema").and_then(Value::as_str) != Some(WITNESS_SCHEMA) {
            return None;
        }
        Some(Witness {
            site: v
                .get("site")?
                .as_str()
                .filter(|s| !s.is_empty())?
                .to_string(),
            says: CoreSays::parse(v.get("state")?.as_str()?)?,
            silent_ms: v.get("silent_ms")?.as_u64()?,
        })
    }
}

/// The neighbour's judgement of the two witnesses after its beacons said the site is lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judged {
    /// Both agree: claim. `at_ms` is when the core's agreement arrived.
    Agree { at_ms: u64, says: CoreSays },
    /// Not yet: keep waiting.
    Wait,
    /// The core still hears the site: only the link to this neighbour is cut. No claim.
    SiteLiveAtCore { silent_ms: u64 },
    /// Nothing fresh from the core by the deadline: no claim (stay safe).
    Missing,
}

impl Judged {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Agree { .. } => "WITNESSES_AGREE",
            Self::Wait => "WITNESS_WAIT",
            Self::SiteLiveAtCore { .. } => "REHOME_WITNESS_SITE_LIVE",
            Self::Missing => "REHOME_WITNESS_MISSING",
        }
    }
}

/// RH-5: the decision, at `now_ms`, for a site the beacons said was lost at `observed_ms`, from
/// the latest statement about it (`latest`: the statement and when it was received; already
/// opened and checked). Only a statement received after the loss was seen can agree.
pub fn judge_witness(observed_ms: u64, now_ms: u64, latest: Option<(&Witness, u64)>) -> Judged {
    let fresh = latest.filter(|(_, rx)| now_ms.saturating_sub(*rx) <= WITNESS_FRESH_MS);
    if let Some((w, rx)) = fresh {
        // REHOMED: the core held the site LOST and another neighbour already carries it; the
        // site is gone all the same (the atomic claim then stands this neighbour back).
        if rx >= observed_ms
            && matches!(
                w.says,
                CoreSays::Lost | CoreSays::NoCoverage | CoreSays::Rehomed
            )
        {
            return Judged::Agree {
                at_ms: rx,
                says: w.says,
            };
        }
    }
    if now_ms.saturating_sub(observed_ms) < WITNESS_WAIT_MS {
        return Judged::Wait;
    }
    match fresh {
        Some((w, _)) if w.says == CoreSays::Live && w.silent_ms < CORE_SILENT_MS => {
            Judged::SiteLiveAtCore {
                silent_ms: w.silent_ms,
            }
        }
        // LIVE but already silent for a second (about to be declared LOST), or a statement
        // from before the loss was seen: nothing that agrees, so no claim.
        _ => Judged::Missing,
    }
}

// ---------------------------------------------------------------------------------------------
// Track IDs across the move (#394)
// ---------------------------------------------------------------------------------------------

/// A track as the core last knew it (from the lost site) or as it now arrives (from the
/// neighbour): its ID and what can identify the aircraft.
#[derive(Debug, Clone, PartialEq)]
pub struct Known {
    pub id: String,
    /// 24-bit aircraft address (Mode S / ADS-B).
    pub address: Option<u32>,
    /// Mode 3/A code (octal value, e.g. `0o4521`).
    pub mode3a: Option<u16>,
    pub lat: f64,
    pub lon: f64,
}

/// What happened to one new track.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Carried {
    /// The same aircraft: it keeps the ID the site had given it.
    Kept { new_id: String, old_id: String },
    /// No sure match: a new ID.
    New { new_id: String },
}

/// The result of [`carry_ids`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Carry {
    pub carried: Vec<Carried>,
    /// The site's tracks nobody matched: shown stale, never as live.
    pub stale: Vec<String>,
}

/// Mode 3/A codes many aircraft share (VFR, conspicuity): never used to match.
const NON_DISCRETE: [u16; 3] = [0o1200, 0o2000, 0o7000];

fn metres(a: &Known, b: &Known) -> f64 {
    let (p1, p2) = (a.lat.to_radians(), b.lat.to_radians());
    let dp = p2 - p1;
    let dl = (b.lon - a.lon).to_radians();
    let h = (dp / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    2.0 * 6_371_000.0 * h.sqrt().asin()
}

/// Keeps a site's track ID where the core can match the aircraft for sure: the same 24-bit
/// address, or else the same discrete Mode 3/A code within `gate_m`, each found exactly once on
/// both sides. Anything ambiguous gets a new ID (never a guess), and the site's unmatched
/// tracks are listed to be shown stale.
pub fn carry_ids(last: &[Known], fresh: &[Known], gate_m: f64) -> Carry {
    let mut used_old: BTreeSet<usize> = BTreeSet::new();
    let mut kept: BTreeMap<usize, usize> = BTreeMap::new(); // fresh index -> last index

    fn once<K: Ord + Copy>(
        items: &[Known],
        key: impl Fn(&Known) -> Option<K>,
    ) -> BTreeMap<K, Option<usize>> {
        let mut m: BTreeMap<K, Option<usize>> = BTreeMap::new();
        for (i, t) in items.iter().enumerate() {
            if let Some(k) = key(t) {
                m.entry(k).and_modify(|v| *v = None).or_insert(Some(i));
            }
        }
        m
    }

    let by_addr_old = once(last, |t| t.address);
    let by_addr_new = once(fresh, |t| t.address);
    for (a, ni) in &by_addr_new {
        if let (Some(ni), Some(Some(oi))) = (ni, by_addr_old.get(a)) {
            kept.insert(*ni, *oi);
            used_old.insert(*oi);
        }
    }
    let discrete = |t: &Known| t.mode3a.filter(|c| !NON_DISCRETE.contains(c));
    let by_code_old = once(last, discrete);
    let by_code_new = once(fresh, discrete);
    for (c, ni) in &by_code_new {
        let (Some(ni), Some(Some(oi))) = (ni, by_code_old.get(c)) else {
            continue;
        };
        if kept.contains_key(ni) || used_old.contains(oi) {
            continue;
        }
        // An address on both sides that differs is a different aircraft.
        if let (Some(a), Some(b)) = (fresh[*ni].address, last[*oi].address) {
            if a != b {
                continue;
            }
        }
        if metres(&fresh[*ni], &last[*oi]) <= gate_m {
            kept.insert(*ni, *oi);
            used_old.insert(*oi);
        }
    }
    let carried = fresh
        .iter()
        .enumerate()
        .map(|(i, t)| match kept.get(&i) {
            Some(oi) => Carried::Kept {
                new_id: t.id.clone(),
                old_id: last[*oi].id.clone(),
            },
            None => Carried::New {
                new_id: t.id.clone(),
            },
        })
        .collect();
    let stale = last
        .iter()
        .enumerate()
        .filter(|(i, _)| !used_old.contains(i))
        .map(|(_, t)| t.id.clone())
        .collect();
    Carry { carried, stale }
}

#[cfg(test)]
mod tests;
