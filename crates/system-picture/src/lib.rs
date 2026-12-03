//! CORR-1 (blueprint 2.2, FR-1.2): one system track per aircraft at the core.
//!
//! Where two edges' radar coverage overlaps, both send a track for the same aircraft. The core
//! joins them into one system track, and keeps different aircraft apart.
//!
//! ```text
//!  accepted telemetry.track.v2 from any edge
//!    └─► known (edge, track_id)? ─► update that member of its system track
//!    └─► new: brought to the same time as each candidate, then joined only if
//!          ▸ from a different edge (one edge never reports one aircraft twice)
//!          ▸ position inside the 99.9% gate of both tracks' covariances (+ timing)
//!          ▸ speed within 60 kt, heading within 30° (above 50 kt), altitude within 1,000 ft
//!            when both are known, squawk equal when both are known
//!        nearest such system track, or a new one
//!  every update: members that disagree beyond the gate 3 times in a row are split apart
//!  a member silent for 20 s leaves; a system track with no members is dropped
//! ```
//!
//! The track message carries no aircraft address, so joining is by kinematics, altitude and
//! squawk. Fused position: each member flown to the newest report time, weighted by its
//! inverse covariance (members treated as independent; their radars are). Pure logic, time
//! passed in.

use std::collections::{BTreeMap, HashMap};

use serde_json::{json, Value};

/// 99.9% gate for a 2-D position difference (chi-square, 2 degrees of freedom).
pub const GATE_CHI2: f64 = 13.82;
pub const MAX_SPEED_DIFF_KT: f64 = 60.0;
pub const MAX_HEADING_DIFF_DEG: f64 = 30.0;
/// Heading is compared only above this speed (slow tracks have noisy headings).
pub const HEADING_MIN_KT: f64 = 50.0;
pub const MAX_ALT_DIFF_FT: f64 = 1_000.0;
/// A member that disagrees with its system track beyond the gate this many updates in a row
/// is split off.
pub const SPLIT_AFTER: u32 = 3;
/// A member not heard from for this long leaves its system track.
pub const MEMBER_TIMEOUT_MS: u64 = 20_000;
/// Extra position variance per second of time difference between two reports (NM²/s²·s²),
/// for the timing of two edges' reports not being exact.
const TIMING_VAR_NM2: f64 = 0.0004;
const M_PER_NM: f64 = 1852.0;
const NM_PER_DEG_LAT: f64 = 60.0;
const CELL_NM: f64 = 5.0;

/// One edge's report of a track, in the core's local frame.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub edge: String,
    pub track_id: String,
    pub t_ms: u64,
    pub e: f64,
    pub n: f64,
    pub ve: f64,
    pub vn: f64,
    pub speed_kt: f64,
    pub heading_deg: f64,
    pub alt_ft: Option<f64>,
    pub squawk: Option<String>,
    /// Position covariance, NM².
    pub cov: [[f64; 2]; 2],
}

/// Why a message could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unusable {
    Field(&'static str),
}

/// `YYYY-MM-DDTHH:MM:SS[.f]Z` to milliseconds since 1970 (UTC). Days from the civil-date
/// algorithm (H. Hinnant).
pub fn utc_ms(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 20 || !s.ends_with('Z') {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hh, mm, ss) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let frac = if b[19] == b'.' {
        let digits = &s[20..s.len() - 1];
        let ms: String = digits.chars().chain("000".chars()).take(3).collect();
        ms.parse::<i64>().ok()?
    } else {
        0
    };
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let ms = ((days * 86_400 + hh * 3600 + mm * 60 + ss) * 1000) + frac;
    u64::try_from(ms).ok()
}

impl Report {
    /// From an accepted track message, in a local frame around (`ref_lat`, `ref_lon`).
    pub fn from_message(v: &Value, ref_lat: f64, ref_lon: f64) -> Result<Report, Unusable> {
        let s = |k: &'static str| v[k].as_str().ok_or(Unusable::Field(k));
        let k = &v["kinematics"];
        let f = |k2: &'static str| k[k2].as_f64().ok_or(Unusable::Field(k2));
        let (lat, lon) = (f("latitude_deg")?, f("longitude_deg")?);
        let (speed_kt, heading_deg) = (f("ground_speed_kts")?, f("heading_deg")?);
        let c = v["sensor_fusion"]["covariance_matrix_3x3"]
            .as_array()
            .filter(|a| a.len() == 9)
            .ok_or(Unusable::Field("covariance_matrix_3x3"))?;
        let cv = |i: usize| c[i].as_f64().unwrap_or(0.0) / (M_PER_NM * M_PER_NM);
        let t_ms = utc_ms(s("timestamp_utc")?).ok_or(Unusable::Field("timestamp_utc"))?;
        let e = (lon - ref_lon) * NM_PER_DEG_LAT * ref_lat.to_radians().cos();
        let n = (lat - ref_lat) * NM_PER_DEG_LAT;
        let v_nm_s = speed_kt / 3600.0;
        let h = heading_deg.to_radians();
        Ok(Report {
            edge: s("edge_node_id")?.to_string(),
            track_id: s("track_id")?.to_string(),
            t_ms,
            e,
            n,
            ve: v_nm_s * h.sin(),
            vn: v_nm_s * h.cos(),
            speed_kt,
            heading_deg,
            alt_ft: k["altitude_baro_ft"].as_f64(),
            squawk: v["iff_squawk"].as_str().map(str::to_string),
            cov: [[cv(0), cv(1)], [cv(3), cv(4)]],
        })
    }

    /// Position flown to `t_ms` on its own velocity.
    fn at(&self, t_ms: u64) -> (f64, f64) {
        let dt = (t_ms as f64 - self.t_ms as f64) / 1000.0;
        (self.e + self.ve * dt, self.n + self.vn * dt)
    }
}

fn heading_diff(a: f64, b: f64) -> f64 {
    let d = (a - b).rem_euclid(360.0);
    d.min(360.0 - d)
}

/// Squared Mahalanobis distance between two reports, brought to the later one's time.
pub fn distance2(a: &Report, b: &Report) -> f64 {
    let t = a.t_ms.max(b.t_ms);
    let (pa, pb) = (a.at(t), b.at(t));
    let dt = (a.t_ms as f64 - b.t_ms as f64).abs() / 1000.0;
    let extra = TIMING_VAR_NM2 * dt * dt + 1e-6;
    let s = [
        [a.cov[0][0] + b.cov[0][0] + extra, a.cov[0][1] + b.cov[0][1]],
        [a.cov[1][0] + b.cov[1][0], a.cov[1][1] + b.cov[1][1] + extra],
    ];
    let det = s[0][0] * s[1][1] - s[0][1] * s[1][0];
    let (dx, dy) = (pa.0 - pb.0, pa.1 - pb.1);
    (s[1][1] * dx * dx - 2.0 * s[0][1] * dx * dy + s[0][0] * dy * dy) / det
}

/// Could `a` and `b` be the same aircraft?
pub fn compatible(a: &Report, b: &Report) -> bool {
    if a.edge == b.edge {
        return false;
    }
    if let (Some(x), Some(y)) = (&a.squawk, &b.squawk) {
        if x != y {
            return false;
        }
    }
    if let (Some(x), Some(y)) = (a.alt_ft, b.alt_ft) {
        if (x - y).abs() > MAX_ALT_DIFF_FT {
            return false;
        }
    }
    if (a.speed_kt - b.speed_kt).abs() > MAX_SPEED_DIFF_KT {
        return false;
    }
    if a.speed_kt.min(b.speed_kt) >= HEADING_MIN_KT
        && heading_diff(a.heading_deg, b.heading_deg) > MAX_HEADING_DIFF_DEG
    {
        return false;
    }
    distance2(a, b) <= GATE_CHI2
}

#[derive(Debug, Clone)]
struct Member {
    last: Report,
    disagree: u32,
}

/// One aircraft as the core sees it.
#[derive(Debug, Clone)]
pub struct SystemTrack {
    pub id: u64,
    /// edge id → its member.
    members: BTreeMap<String, Member>,
}

impl SystemTrack {
    fn newest(&self) -> &Report {
        self.members
            .values()
            .map(|m| &m.last)
            .max_by_key(|r| r.t_ms)
            .expect("a system track has members")
    }

    /// Fused (east, north) at the newest report's time, weighted by inverse covariance.
    pub fn fused(&self) -> (f64, f64) {
        let t = self.newest().t_ms;
        let (mut wsum, mut ex, mut ny) = ([[0.0; 2]; 2], 0.0, 0.0);
        let mut acc = [0.0; 2];
        for m in self.members.values() {
            let (x, y) = m.last.at(t);
            let c = m.last.cov;
            let det = (c[0][0] * c[1][1] - c[0][1] * c[1][0]).max(1e-18);
            let inv = [
                [c[1][1] / det, -c[0][1] / det],
                [-c[1][0] / det, c[0][0] / det],
            ];
            for i in 0..2 {
                for j in 0..2 {
                    wsum[i][j] += inv[i][j];
                }
            }
            acc[0] += inv[0][0] * x + inv[0][1] * y;
            acc[1] += inv[1][0] * x + inv[1][1] * y;
            ex += x;
            ny += y;
        }
        let det = wsum[0][0] * wsum[1][1] - wsum[0][1] * wsum[1][0];
        if det.abs() < 1e-18 {
            let k = self.members.len() as f64;
            return (ex / k, ny / k);
        }
        (
            (wsum[1][1] * acc[0] - wsum[0][1] * acc[1]) / det,
            (-wsum[1][0] * acc[0] + wsum[0][0] * acc[1]) / det,
        )
    }

    /// (edge, edge track id) of every member, by edge.
    pub fn members(&self) -> Vec<(String, String)> {
        self.members
            .iter()
            .map(|(e, m)| (e.clone(), m.last.track_id.clone()))
            .collect()
    }
}

/// Counts for the core's log and for tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub reports: u64,
    /// New edge tracks joined to an existing system track (a duplicate the operator never sees).
    pub joined: u64,
    pub created: u64,
    pub split: u64,
    pub left: u64,
    pub dropped: u64,
}

/// The core's system picture.
#[derive(Debug, Clone)]
pub struct Picture {
    ref_lat: f64,
    ref_lon: f64,
    next: u64,
    tracks: HashMap<u64, SystemTrack>,
    /// (edge, edge track id) → system track id.
    index: HashMap<(String, String), u64>,
    /// CORE-6: edges of sites with no coverage. A system track held only by these edges is
    /// shown stale, never live.
    lost_edges: std::collections::HashSet<String>,
    pub counts: Counts,
}

fn cell(e: f64, n: f64) -> (i64, i64) {
    ((e / CELL_NM).floor() as i64, (n / CELL_NM).floor() as i64)
}

impl Picture {
    /// A picture whose local frame is centred on (`ref_lat`, `ref_lon`) (the core's region).
    pub fn new(ref_lat: f64, ref_lon: f64) -> Self {
        Self {
            ref_lat,
            ref_lon,
            next: 1,
            tracks: HashMap::new(),
            index: HashMap::new(),
            lost_edges: Default::default(),
            counts: Counts::default(),
        }
    }

    /// CORE-6: the edges whose site is lost (from the core's coverage rule). Replaces the set.
    pub fn set_lost_edges<I: IntoIterator<Item = String>>(&mut self, edges: I) {
        self.lost_edges = edges.into_iter().collect();
    }

    /// True when every member of the track comes from a lost site: its last-known position is
    /// shown stale, never as live.
    pub fn is_stale(&self, id: u64) -> bool {
        self.tracks
            .get(&id)
            .is_some_and(|st| st.members.keys().all(|e| self.lost_edges.contains(e)))
    }

    /// (live, stale) system tracks.
    pub fn live_and_stale(&self) -> (usize, usize) {
        let stale = self.tracks.keys().filter(|id| self.is_stale(**id)).count();
        (self.tracks.len() - stale, stale)
    }

    pub fn len(&self) -> usize {
        self.tracks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tracks.is_empty()
    }

    /// The system track an edge track belongs to.
    pub fn system_id(&self, edge: &str, track_id: &str) -> Option<u64> {
        self.index
            .get(&(edge.to_string(), track_id.to_string()))
            .copied()
    }

    pub fn track(&self, id: u64) -> Option<&SystemTrack> {
        self.tracks.get(&id)
    }

    /// One accepted message.
    pub fn update(&mut self, msg: &Value) -> Result<u64, Unusable> {
        let r = Report::from_message(msg, self.ref_lat, self.ref_lon)?;
        Ok(self.update_report(r))
    }

    /// One report, already in the local frame.
    pub fn update_report(&mut self, r: Report) -> u64 {
        self.counts.reports += 1;
        let key = (r.edge.clone(), r.track_id.clone());
        if let Some(&sid) = self.index.get(&key) {
            self.refresh(sid, r);
            return sid;
        }
        // A new edge track: nearest compatible system track that has no member from this edge.
        let best = self
            .candidates(&r)
            .into_iter()
            .filter_map(|sid| {
                let st = &self.tracks[&sid];
                if st.members.contains_key(&r.edge) {
                    return None;
                }
                st.members
                    .values()
                    .all(|m| compatible(&m.last, &r))
                    .then(|| (sid, distance2(st.newest(), &r)))
            })
            .min_by(|a, b| a.1.total_cmp(&b.1).then(a.0.cmp(&b.0)));
        let sid = match best {
            Some((sid, _)) => {
                self.counts.joined += 1;
                sid
            }
            None => self.create(),
        };
        self.tracks.get_mut(&sid).expect("exists").members.insert(
            r.edge.clone(),
            Member {
                last: r,
                disagree: 0,
            },
        );
        self.index.insert(key, sid);
        sid
    }

    fn create(&mut self) -> u64 {
        let sid = self.next;
        self.next += 1;
        self.counts.created += 1;
        self.tracks.insert(
            sid,
            SystemTrack {
                id: sid,
                members: BTreeMap::new(),
            },
        );
        sid
    }

    /// System tracks with a member near `r` (same or neighbouring 5 NM cell after flying them to
    /// its time). A linear scan: thousands of system tracks, only for new edge tracks.
    fn candidates(&self, r: &Report) -> Vec<u64> {
        let c = cell(r.e, r.n);
        let mut out: Vec<u64> = self
            .tracks
            .values()
            .filter(|st| {
                st.members.values().any(|m| {
                    let (x, y) = m.last.at(r.t_ms);
                    let k = cell(x, y);
                    (k.0 - c.0).abs() <= 1 && (k.1 - c.1).abs() <= 1
                })
            })
            .map(|st| st.id)
            .collect();
        out.sort_unstable();
        out
    }

    fn refresh(&mut self, sid: u64, r: Report) {
        let st = self.tracks.get_mut(&sid).expect("indexed");
        let edge = r.edge.clone();
        // Does the updated member still agree with the others?
        let agrees = st
            .members
            .iter()
            .filter(|(e, _)| **e != edge)
            .all(|(_, m)| compatible(&m.last, &r));
        let m = st.members.get_mut(&edge).expect("indexed member");
        m.last = r;
        m.disagree = if agrees { 0 } else { m.disagree + 1 };
        if m.disagree >= SPLIT_AFTER && st.members.len() > 1 {
            let member = st.members.remove(&edge).expect("present");
            let key = (edge, member.last.track_id.clone());
            let new = self.create();
            self.tracks.get_mut(&new).expect("created").members.insert(
                key.0.clone(),
                Member {
                    last: member.last,
                    disagree: 0,
                },
            );
            self.index.insert(key, new);
            self.counts.split += 1;
        }
    }

    /// Members silent for `MEMBER_TIMEOUT_MS` leave; empty system tracks are dropped.
    pub fn tick(&mut self, now_ms: u64) {
        let mut gone = Vec::new();
        for st in self.tracks.values_mut() {
            let before = st.members.len();
            let mut left_keys = Vec::new();
            st.members.retain(|e, m| {
                let keep = now_ms.saturating_sub(m.last.t_ms) < MEMBER_TIMEOUT_MS;
                if !keep {
                    left_keys.push((e.clone(), m.last.track_id.clone()));
                }
                keep
            });
            self.counts.left += (before - st.members.len()) as u64;
            for k in left_keys {
                self.index.remove(&k);
            }
            if st.members.is_empty() {
                gone.push(st.id);
            }
        }
        for id in gone {
            self.tracks.remove(&id);
            self.counts.dropped += 1;
        }
    }

    /// The picture for the core's log or a console: one entry per aircraft.
    pub fn to_json(&self) -> Value {
        let mut ids: Vec<&u64> = self.tracks.keys().collect();
        ids.sort();
        Value::Array(
            ids.into_iter()
                .map(|id| {
                    let st = &self.tracks[id];
                    let (e, n) = st.fused();
                    let r = st.newest();
                    json!({"id": format!("SYS-{id:06}"), "east_nm": e, "north_nm": n,
                           "speed_kt": r.speed_kt, "heading_deg": r.heading_deg,
                           "altitude_baro_ft": r.alt_ft, "squawk": r.squawk,
                           "members": st.members(), "stale": self.is_stale(*id)})
                })
                .collect(),
        )
    }
}
