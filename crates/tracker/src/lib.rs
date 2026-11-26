//! N-2 (#204): one track per aircraft at the edge (FR-1.2, blueprint 3.1, 4.1).
//!
//! ```text
//!  Measurement (N-1) ──► associate ──► Kalman update ──► Track ──► telemetry.track.v2 body
//!                         │                                         (signed and encrypted in N-4)
//!                         ├─ same 24-bit address ............ that track (radar + ADS-B → one track)
//!                         ├─ no address: nearest track that either motion model expects
//!                         │   inside the 99.9 % gate
//!                         └─ nothing close .................. new track
//!  tick(now) ──► no report for 6 s: STALE · for 20 s: DROPPED (an event, never silent)
//! ```
//!
//! **Filter.** An IMM (interacting multiple model) filter with two constant-velocity models in a
//! flat east/north plane centred on the site, state `[east, north, v_east, v_north]` in NM and
//! NM/s: straight flight ([`ACCEL_SIGMA`]) and manoeuvre ([`MANEUVER_ACCEL_SIGMA`]). Each
//! report updates both; their weights follow how well each explains it. Measurements are
//! positions: radar noise is modelled in range and azimuth and turned into east/north; ADS-B noise follows its position integrity (NIC).
//!
//! **Never invented (telemetry.track.v2).** A track's squawk and altitudes come only from
//! sensor reports; until one arrives they are `None` and go out as `null`.
//!
//! Pure logic with the time passed in: islanding never stops tracking (Design Principle 3).

use std::collections::{BTreeMap, BTreeSet};

use nexus_asterix::geo;
use nexus_ingest::{Measurement, SensorId, SensorKind};
use serde_json::{json, Value};

/// The two motion models of the IMM filter (white-acceleration process noise, NM/s²):
/// straight flight (about 0.93 m/s²) and manoeuvre (about 7.4 m/s², a firm turn).
///
/// Chosen by measurement over 20 noise seeds (N-2): a single model at 3.7 m/s² chased radar
/// noise (speed up to 24 kt off); a single model at 0.93 m/s² was smooth but broke tracks in a
/// standard-rate turn on primary radar; hand-tuned "switch to manoeuvre" rules made both worse.
/// The IMM filter weights both models by how well each explains every report. Of five IMM
/// settings tried, this one (with the either-model gate below) had the smallest worst-case
/// straight-line speed error (22 kt, mean under 8 kt) and the fewest turn breaks (1 in 20).
pub const ACCEL_SIGMA: f64 = 0.0005;
pub const MANEUVER_ACCEL_SIGMA: f64 = 0.004;
/// Model switching probabilities per update: [from straight, from manoeuvre] → [straight, manoeuvre].
pub const SWITCH: [[f64; 2]; 2] = [[0.98, 0.02], [0.05, 0.95]];
const SIGMAS: [f64; 2] = [ACCEL_SIGMA, MANEUVER_ACCEL_SIGMA];
/// 99.9 % gate for a 2-D position innovation (chi-square, 2 degrees of freedom).
pub const GATE_CHI2: f64 = 13.82;
/// No report for this long: the track is STALE (shown differently on the console).
pub const STALE_MS: u64 = 6_000;
/// No report for this long: the track is DROPPED, with an event.
pub const DROP_MS: u64 = 20_000;
/// Radar measurement noise: range (NM) and azimuth (degrees), one sigma.
pub const RADAR_RANGE_SIGMA_NM: f64 = 0.03;
pub const RADAR_AZIMUTH_SIGMA_DEG: f64 = 0.08;
/// Variance reported for an unknown altitude in the 3×3 covariance (m²): "unknown", not an estimate.
pub const UNKNOWN_ALTITUDE_VARIANCE_M2: f64 = 1.0e12;

const M_PER_NM: f64 = 1852.0;
const M_PER_FT: f64 = 0.3048;

type M4 = [[f64; 4]; 4];

fn mul(a: &M4, b: &M4) -> M4 {
    let mut c = [[0.0; 4]; 4];
    for i in 0..4 {
        for j in 0..4 {
            c[i][j] = (0..4).map(|k| a[i][k] * b[k][j]).sum();
        }
    }
    c
}

fn transpose(a: &M4) -> M4 {
    let mut t = [[0.0; 4]; 4];
    for (i, row) in a.iter().enumerate() {
        for (j, v) in row.iter().enumerate() {
            t[j][i] = *v;
        }
    }
    t
}

/// One motion model's estimate inside the IMM filter.
#[derive(Debug, Clone, Copy)]
struct Model {
    x: [f64; 4],
    p: M4,
}

/// One aircraft's track.
#[derive(Debug, Clone)]
pub struct Track {
    pub id: u32,
    pub address: Option<u32>,
    pub callsign: Option<String>,
    pub squawk: Option<String>,
    /// Combined estimate [east NM, north NM, v_east NM/s, v_north NM/s] relative to the site.
    pub x: [f64; 4],
    pub p: M4,
    /// Weight of [straight flight, manoeuvre] (sums to 1).
    pub mode: [f64; 2],
    models: [Model; 2],
    pub created_ms: u64,
    pub last_ms: u64,
    pub hits: u32,
    pub altitude_baro_ft: Option<f64>,
    pub altitude_geo_ft: Option<f64>,
    pub vertical_rate_fpm: f64,
    alt_at: Option<(f64, u64)>,
    /// Sensors that updated this track, with when.
    pub sources: BTreeMap<SensorId, u64>,
    pub stale: bool,
}

impl Track {
    /// The manoeuvre model currently carries more weight than straight flight.
    pub fn maneuvering(&self) -> bool {
        self.mode[1] > self.mode[0]
    }
}

/// What happened to a measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Created(u32),
    Updated(u32),
}

impl Outcome {
    pub fn track_id(&self) -> u32 {
        match *self {
            Outcome::Created(id) | Outcome::Updated(id) => id,
        }
    }
}

/// Track life-cycle events, for the edge's log.
#[derive(Debug, Clone, PartialEq)]
pub enum TrackEvent {
    Stale { id: u32, at_ms: u64, last_ms: u64 },
    Dropped { id: u32, at_ms: u64, last_ms: u64 },
}

/// Constant-velocity prediction by `dt` seconds with white-acceleration noise `sigma`.
fn predict(m: &Model, dt: f64, sigma: f64) -> Model {
    let f: M4 = [
        [1.0, 0.0, dt, 0.0],
        [0.0, 1.0, 0.0, dt],
        [0.0, 0.0, 1.0, 0.0],
        [0.0, 0.0, 0.0, 1.0],
    ];
    let x = [m.x[0] + dt * m.x[2], m.x[1] + dt * m.x[3], m.x[2], m.x[3]];
    let q = sigma * sigma;
    let (d2, d3, d4) = (dt * dt * q, dt.powi(3) / 2.0 * q, dt.powi(4) / 4.0 * q);
    let qm: M4 = [
        [d4, 0.0, d3, 0.0],
        [0.0, d4, 0.0, d3],
        [d3, 0.0, d2, 0.0],
        [0.0, d3, 0.0, d2],
    ];
    let mut p = mul(&mul(&f, &m.p), &transpose(&f));
    for i in 0..4 {
        for j in 0..4 {
            p[i][j] += qm[i][j];
        }
    }
    Model { x, p }
}

/// Moment-matched mixture of model estimates with the given weights.
fn combine(models: &[Model; 2], w: [f64; 2]) -> Model {
    let mut x = [0.0; 4];
    for (k, m) in models.iter().enumerate() {
        for (xi, mi) in x.iter_mut().zip(m.x.iter()) {
            *xi += w[k] * mi;
        }
    }
    let mut p = [[0.0; 4]; 4];
    for (k, m) in models.iter().enumerate() {
        let d: Vec<f64> = (0..4).map(|i| m.x[i] - x[i]).collect();
        for i in 0..4 {
            for j in 0..4 {
                p[i][j] += w[k] * (m.p[i][j] + d[i] * d[j]);
            }
        }
    }
    Model { x, p }
}

/// Innovation of a position report against a model: (squared Mahalanobis distance, S⁻¹, ν, det S).
fn innovation(m: &Model, r: &[[f64; 2]; 2], e: f64, n: f64) -> (f64, [[f64; 2]; 2], [f64; 2], f64) {
    let s = [
        [m.p[0][0] + r[0][0], m.p[0][1] + r[0][1]],
        [m.p[1][0] + r[1][0], m.p[1][1] + r[1][1]],
    ];
    let det = s[0][0] * s[1][1] - s[0][1] * s[1][0];
    let si = [
        [s[1][1] / det, -s[0][1] / det],
        [-s[1][0] / det, s[0][0] / det],
    ];
    let v = [e - m.x[0], n - m.x[1]];
    let d2 =
        v[0] * (si[0][0] * v[0] + si[0][1] * v[1]) + v[1] * (si[1][0] * v[0] + si[1][1] * v[1]);
    (d2, si, v, det)
}

/// Kalman position update of one model.
fn correct(m: &Model, si: &[[f64; 2]; 2], v: &[f64; 2]) -> Model {
    let p = m.p;
    let mut k = [[0.0; 2]; 4];
    for (i, row) in k.iter_mut().enumerate() {
        for (j, cell) in row.iter_mut().enumerate() {
            *cell = p[i][0] * si[0][j] + p[i][1] * si[1][j];
        }
    }
    let mut x = m.x;
    for i in 0..4 {
        x[i] += k[i][0] * v[0] + k[i][1] * v[1];
    }
    let mut pn = p;
    for i in 0..4 {
        for j in 0..4 {
            pn[i][j] = p[i][j] - (k[i][0] * p[0][j] + k[i][1] * p[1][j]);
        }
    }
    Model { x, p: pn }
}

/// The IMM prediction of a track to `now_ms` (never backwards): each model mixed by the
/// switching probabilities, then predicted with its own noise. Returns the predicted models,
/// the predicted mode weights, and their combination (used for the gate).
fn imm_predict(t: &Track, now_ms: u64) -> ([Model; 2], [f64; 2], Model) {
    let dt = now_ms.saturating_sub(t.last_ms) as f64 / 1000.0;
    let c = [
        SWITCH[0][0] * t.mode[0] + SWITCH[1][0] * t.mode[1],
        SWITCH[0][1] * t.mode[0] + SWITCH[1][1] * t.mode[1],
    ];
    let mut predicted = t.models;
    for j in 0..2 {
        let w = [
            SWITCH[0][j] * t.mode[0] / c[j],
            SWITCH[1][j] * t.mode[1] / c[j],
        ];
        let mixed = combine(&t.models, w);
        predicted[j] = predict(&mixed, dt, SIGMAS[j]);
    }
    let combined = combine(&predicted, c);
    (predicted, c, combined)
}

/// The edge's tracker.
pub struct Tracker {
    pub site_lat: f64,
    pub site_lon: f64,
    pub edge_node_id: String,
    tracks: BTreeMap<u32, Track>,
    next_id: u32,
}

impl Tracker {
    pub fn new(site_lat: f64, site_lon: f64, edge_node_id: &str) -> Self {
        Tracker {
            site_lat,
            site_lon,
            edge_node_id: edge_node_id.to_string(),
            tracks: BTreeMap::new(),
            next_id: 1,
        }
    }

    pub fn tracks(&self) -> impl Iterator<Item = &Track> {
        self.tracks.values()
    }

    pub fn track(&self, id: u32) -> Option<&Track> {
        self.tracks.get(&id)
    }

    /// East/north (NM) of a point relative to the site.
    fn local(&self, lat: f64, lon: f64) -> (f64, f64) {
        let (r, b) = geo::range_bearing(self.site_lat, self.site_lon, lat, lon);
        let b = b.to_radians();
        (r * b.sin(), r * b.cos())
    }

    /// Latitude/longitude of an east/north (NM) offset from the site.
    pub fn lat_lon(&self, east: f64, north: f64) -> (f64, f64) {
        let r = (east * east + north * north).sqrt();
        geo::destination(
            self.site_lat,
            self.site_lon,
            east.atan2(north).to_degrees().rem_euclid(360.0),
            r,
        )
    }

    /// Measurement noise (2×2, NM²) for this report at (east, north).
    fn noise(&self, m: &Measurement, e: f64, n: f64) -> [[f64; 2]; 2] {
        match m.kind {
            SensorKind::Radar => {
                let r = (e * e + n * n).sqrt().max(0.1);
                let (u_e, u_n) = (e / r, n / r); // radial
                let (t_e, t_n) = (u_n, -u_e); // cross-range
                let sr2 = RADAR_RANGE_SIGMA_NM.powi(2);
                let sc2 = (r * RADAR_AZIMUTH_SIGMA_DEG.to_radians()).powi(2);
                [
                    [
                        sr2 * u_e * u_e + sc2 * t_e * t_e,
                        sr2 * u_e * u_n + sc2 * t_e * t_n,
                    ],
                    [
                        sr2 * u_n * u_e + sc2 * t_n * t_e,
                        sr2 * u_n * u_n + sc2 * t_n * t_n,
                    ],
                ]
            }
            SensorKind::Adsb => {
                // NIC 7+ is within 0.1 NM containment; lower or unknown integrity counts as noisier.
                let s: f64 = match m.position_integrity {
                    Some(nic) if nic >= 7 => 0.03,
                    Some(_) => 0.15,
                    None => 0.08,
                };
                [[s * s, 0.0], [0.0, s * s]]
            }
        }
    }

    /// Which track a measurement belongs to, if any.
    fn associate(&self, m: &Measurement, e: f64, n: f64, r: &[[f64; 2]; 2]) -> Option<u32> {
        // 1. The 24-bit address identifies the aircraft: radar (Mode S) and ADS-B join here.
        if let Some(a) = m.address {
            if let Some(t) = self.tracks.values().find(|t| t.address == Some(a)) {
                return Some(t.id);
            }
        }
        // 2. Otherwise the nearest track inside the gate, never one that belongs to another address.
        self.tracks
            .values()
            .filter(|t| match (m.address, t.address) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            })
            .filter_map(|t| {
                let (predicted, _, combined) = imm_predict(t, m.received_ms);
                let (d2, _, _, _) = innovation(&combined, r, e, n);
                // In the gate if either motion model expects it (a turn the straight model
                // would miss); ranked by the combined distance.
                let fits = predicted
                    .iter()
                    .any(|pm| innovation(pm, r, e, n).0 <= GATE_CHI2);
                fits.then_some((d2, t.id))
            })
            .min_by(|a, b| a.0.total_cmp(&b.0))
            .map(|(_, id)| id)
    }

    /// Take one measurement: update its track, or start a new one.
    pub fn update(&mut self, m: &Measurement) -> Outcome {
        let (e, n) = self.local(m.latitude_deg, m.longitude_deg);
        let r = self.noise(m, e, n);
        match self.associate(m, e, n, &r) {
            Some(id) => {
                let t = self.tracks.get_mut(&id).expect("associated track exists");
                let (predicted, c, _) = imm_predict(t, m.received_ms);
                let mut models = predicted;
                let mut like = [0.0; 2];
                for j in 0..2 {
                    let (d2, si, v, det) = innovation(&predicted[j], &r, e, n);
                    models[j] = correct(&predicted[j], &si, &v);
                    like[j] = (-0.5 * d2).exp()
                        / (2.0 * std::f64::consts::PI * det.max(f64::MIN_POSITIVE).sqrt());
                }
                let total = c[0] * like[0] + c[1] * like[1];
                // If both models find the report wildly unlikely, keep the predicted weights.
                t.mode = if total > f64::MIN_POSITIVE && total.is_finite() {
                    [c[0] * like[0] / total, c[1] * like[1] / total]
                } else {
                    c
                };
                t.models = models;
                let comb = combine(&t.models, t.mode);
                t.x = comb.x;
                t.p = comb.p;
                t.last_ms = t.last_ms.max(m.received_ms);
                t.hits += 1;
                t.stale = false;
                absorb(t, m);
                Outcome::Updated(id)
            }
            None => {
                let id = self.next_id;
                self.next_id += 1;
                // Velocity from the report when it has one, otherwise unknown (large variance).
                let (ve, vn, vvar) = match m.velocity {
                    Some((kt, trk)) => {
                        let s = kt / 3600.0;
                        let a = trk.to_radians();
                        (s * a.sin(), s * a.cos(), (10.0f64 / 3600.0).powi(2))
                    }
                    None => (0.0, 0.0, (600.0f64 / 3600.0).powi(2)),
                };
                let mut p = [[0.0; 4]; 4];
                p[0][0] = r[0][0];
                p[0][1] = r[0][1];
                p[1][0] = r[1][0];
                p[1][1] = r[1][1];
                p[2][2] = vvar;
                p[3][3] = vvar;
                let start = Model {
                    x: [e, n, ve, vn],
                    p,
                };
                let mut t = Track {
                    id,
                    address: None,
                    callsign: None,
                    squawk: None,
                    x: start.x,
                    p,
                    mode: [0.9, 0.1],
                    models: [start, start],
                    created_ms: m.received_ms,
                    last_ms: m.received_ms,
                    hits: 1,
                    altitude_baro_ft: None,
                    altitude_geo_ft: None,
                    vertical_rate_fpm: 0.0,
                    alt_at: None,
                    sources: BTreeMap::new(),
                    stale: false,
                };
                absorb(&mut t, m);
                self.tracks.insert(id, t);
                Outcome::Created(id)
            }
        }
    }

    /// Mark stale tracks and drop dead ones. Every change is an event.
    pub fn tick(&mut self, now_ms: u64) -> Vec<TrackEvent> {
        let mut events = Vec::new();
        let mut dropped = Vec::new();
        for t in self.tracks.values_mut() {
            let quiet = now_ms.saturating_sub(t.last_ms);
            if quiet > DROP_MS {
                dropped.push(t.id);
                events.push(TrackEvent::Dropped {
                    id: t.id,
                    at_ms: now_ms,
                    last_ms: t.last_ms,
                });
            } else if quiet > STALE_MS && !t.stale {
                t.stale = true;
                events.push(TrackEvent::Stale {
                    id: t.id,
                    at_ms: now_ms,
                    last_ms: t.last_ms,
                });
            }
        }
        for id in dropped {
            self.tracks.remove(&id);
        }
        events
    }

    /// The track as `telemetry.track.v2`, predicted to `now_ms`. `event_id`, `timestamp_utc`
    /// and `signature_hmac` come from the caller (the edge's clock and, in N-4, its key store).
    pub fn telemetry(
        &self,
        id: u32,
        now_ms: u64,
        event_id: &str,
        timestamp_utc: &str,
        signature_hmac: &str,
    ) -> Option<Value> {
        let t = self.tracks.get(&id)?;
        let est = if t.stale {
            Model { x: t.x, p: t.p }
        } else {
            imm_predict(t, now_ms).2
        };
        let (x, p) = (est.x, est.p);
        let (lat, lon) = self.lat_lon(x[0], x[1]);
        let speed_kt = (x[2] * x[2] + x[3] * x[3]).sqrt() * 3600.0;
        let heading = x[2].atan2(x[3]).to_degrees().rem_euclid(360.0);
        let heading = if heading >= 360.0 { 0.0 } else { heading };
        let m2 = M_PER_NM * M_PER_NM;
        let alt_var = if t.altitude_baro_ft.is_some() || t.altitude_geo_ft.is_some() {
            (100.0 * M_PER_FT).powi(2) // flight level resolution and transponder error
        } else {
            UNKNOWN_ALTITUDE_VARIANCE_M2
        };
        let cov = [
            p[0][0] * m2,
            p[0][1] * m2,
            0.0,
            p[1][0] * m2,
            p[1][1] * m2,
            0.0,
            0.0,
            0.0,
            alt_var,
        ];
        let recent = t
            .sources
            .values()
            .filter(|&&at| now_ms.saturating_sub(at) <= STALE_MS)
            .count();
        Some(json!({
            "schema_version": "2.0.0",
            "event_id": event_id,
            "timestamp_utc": timestamp_utc,
            "edge_node_id": self.edge_node_id,
            "track_id": format!("{}-T{:05}", self.edge_node_id, t.id),
            "classification": "UNKNOWN",
            "iff_squawk": t.squawk,
            "kinematics": {
                "latitude_deg": lat,
                "longitude_deg": lon,
                "altitude_baro_ft": t.altitude_baro_ft,
                "altitude_geo_ft": t.altitude_geo_ft,
                "ground_speed_kts": speed_kt,
                "heading_deg": heading,
                "vertical_rate_fpm": t.vertical_rate_fpm,
            },
            "sensor_fusion": {
                "source_count": recent.min(255),
                "confidence_score": confidence(t, now_ms),
                "covariance_matrix_3x3": cov,
            },
            "signature_hmac": signature_hmac,
        }))
    }

    /// Distinct sensors that have ever updated each track, for checks and the console.
    pub fn sources_of(&self, id: u32) -> BTreeSet<SensorId> {
        self.tracks
            .get(&id)
            .map(|t| t.sources.keys().copied().collect())
            .unwrap_or_default()
    }
}

/// Copy identity and altitude from a report into its track. Only reported values are kept.
fn absorb(t: &mut Track, m: &Measurement) {
    if t.address.is_none() {
        t.address = m.address;
    }
    if m.callsign.is_some() {
        t.callsign = m.callsign.clone();
    }
    if m.squawk.is_some() {
        t.squawk = m.squawk.clone();
    }
    if let Some(ft) = m.altitude_ft {
        if let Some((prev, at)) = t.alt_at {
            let dt_min = m.received_ms.saturating_sub(at) as f64 / 60_000.0;
            if dt_min > 0.0 {
                let rate = (ft - prev) / dt_min;
                t.vertical_rate_fpm = 0.7 * t.vertical_rate_fpm + 0.3 * rate;
            }
        }
        t.alt_at = Some((ft, m.received_ms));
        t.altitude_baro_ft = Some(ft);
    }
    t.sources.insert(m.sensor, m.received_ms);
}

/// 0–1: grows with confirmed updates (five reach full confidence), halves when stale.
pub fn confidence(t: &Track, now_ms: u64) -> f64 {
    let hits = (t.hits.min(5) as f64) / 5.0;
    if now_ms.saturating_sub(t.last_ms) > STALE_MS {
        hits * 0.5
    } else {
        hits
    }
}
