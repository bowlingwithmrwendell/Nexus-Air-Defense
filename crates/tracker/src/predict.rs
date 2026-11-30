//! PM-1 (FR-2.1, SP-3 method A): where a track will be 30–300 s from now, with a 95% ellipse.
//!
//! ```text
//!  track (IMM: straight + manoeuvre models, each with state and covariance)
//!    └─► each model flown ahead on its current velocity, no new reports:
//!          position  = x + v·t
//!          covariance grows with continuous white-acceleration noise (q·t³/3, q·t²/2, q·t)
//!    └─► combined by the models' current weights (moment-matched)
//!    └─► predicted point + 95% ellipse (chi-square 2 dof = 5.991) at each horizon
//! ```
//!
//! No learning and no training data (Product Owner, 2026-11-29: "start without a learned
//! model"). The constants below are the model: they are written out by [`parameters_json`], and
//! the SHA-256 of that text is the model card's digest (G-5). Changing a constant is a new
//! model version, approved like any other.
//!
//! Not predicted: a track with fewer than [`MIN_HITS`] reports (no reliable velocity yet) or a
//! stale track (its last report is older than `STALE_MS`). The prediction never invents intent:
//! a turn that has not started yet is outside what this method can see (model card limits).

use serde_json::json;

use crate::{Model, Track, Tracker, M4, STALE_MS};

/// Horizons the edge predicts at, seconds (FR-2.1: 30–300 s).
pub const HORIZONS_S: [u32; 5] = [30, 60, 120, 180, 300];
/// Shortest and longest horizon accepted.
pub const MIN_HORIZON_S: u32 = 30;
pub const MAX_HORIZON_S: u32 = 300;
/// 95% of a 2-D Gaussian lies inside this squared Mahalanobis distance (chi-square, 2 dof).
pub const ELLIPSE_CHI2_95: f64 = 5.991;
/// Reports a track needs before it is predicted.
pub const MIN_HITS: u32 = 3;
/// Continuous white-acceleration spectral density per model, NM²/s³: [straight, manoeuvre].
/// The tracker's per-update noise ([`crate::ACCEL_SIGMA`], [`crate::MANEUVER_ACCEL_SIGMA`])
/// over a nominal 1 s between reports. PM-3 measures how well these cover real paths.
pub const PREDICT_Q: [f64; 2] = [
    crate::ACCEL_SIGMA * crate::ACCEL_SIGMA,
    crate::MANEUVER_ACCEL_SIGMA * crate::MANEUVER_ACCEL_SIGMA,
];
/// PM-7 (version 1.1.0): a track turning at least this fast (degrees per second) is predicted
/// along its arc, not a straight line.
pub const TURN_PREDICT_MIN_DPS: f64 = 0.5;
/// PM-7: the turn is assumed to go on for at most this long, then the flight is straight
/// (tuned on PM-3 development seeds: 30, 60, 90, 120, 180, 300 s tried).
pub const TURN_MAX_S: f64 = 120.0;
/// PM-7: both motion models follow the arc (true) or only the manoeuvre model (false). Only
/// the manoeuvre model, measured: it keeps straight flight as it was (PM-3 development seeds).
pub const ARC_BOTH: bool = false;
/// Model name and version for the G-5 registry.
pub const MODEL: &str = "edge-trajectory-extrapolation";
pub const VERSION: &str = "1.1.0";

/// The model's constants as canonical text. Its SHA-256 is the model card's `artifact_sha256`.
pub fn parameters_json() -> String {
    json!({
        "model": MODEL,
        "version": VERSION,
        "method": "IMM constant-velocity extrapolation, continuous white-acceleration noise",
        "horizons_s": HORIZONS_S,
        "ellipse_chi2_95": ELLIPSE_CHI2_95,
        "min_hits": MIN_HITS,
        "stale_ms": STALE_MS,
        "predict_q_nm2_s3": PREDICT_Q,
        "turn_predict_min_dps": TURN_PREDICT_MIN_DPS,
        "turn_max_s": TURN_MAX_S,
        "arc_both": ARC_BOTH,
        "turn_sample_ms": crate::TURN_SAMPLE_MS,
        "turn_smoothing": crate::TURN_SMOOTHING,
        "turn_min_kt": crate::TURN_MIN_KT,
    })
    .to_string()
}

/// One predicted position.
#[derive(Debug, Clone, PartialEq)]
pub struct Predicted {
    pub track_id: u32,
    pub horizon_s: u32,
    /// Seconds from the track's last report to the predicted time (horizon plus the report's age).
    pub ahead_s: f64,
    pub east_nm: f64,
    pub north_nm: f64,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    /// 95% ellipse: semi-axes in NM, and the bearing of the major axis (degrees true, 0–180).
    pub semi_major_nm: f64,
    pub semi_minor_nm: f64,
    pub major_bearing_deg: f64,
    /// Position covariance [[ee, en], [ne, nn]] in NM², for checks against zones (PM-2).
    pub cov: [[f64; 2]; 2],
}

/// Why a track was not predicted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoPrediction {
    UnknownTrack,
    TooFewReports,
    Stale,
    HorizonOutOfRange,
}

impl NoPrediction {
    pub fn code(self) -> &'static str {
        match self {
            NoPrediction::UnknownTrack => "UNKNOWN_TRACK",
            NoPrediction::TooFewReports => "TOO_FEW_REPORTS",
            NoPrediction::Stale => "STALE",
            NoPrediction::HorizonOutOfRange => "HORIZON_OUT_OF_RANGE",
        }
    }
}

/// One model flown ahead `t` seconds with continuous white-acceleration noise `q`, turning at
/// `omega_dps` (positive right) for the first `turn_s` seconds, then straight.
fn fly(m: &Model, t: f64, q: f64, omega_dps: f64, turn_s: f64) -> Model {
    let (ve, vn) = (m.x[2], m.x[3]);
    let x = if omega_dps.abs() < 1e-9 || turn_s <= 0.0 {
        [m.x[0] + t * ve, m.x[1] + t * vn, ve, vn]
    } else {
        let w = omega_dps.to_radians();
        let tau = t.min(turn_s);
        let (s, c) = ((w * tau).sin(), (w * tau).cos());
        // Velocity turned clockwise by w·tau (heading grows when turning right).
        let (ve2, vn2) = (ve * c + vn * s, -ve * s + vn * c);
        let de = ve * s / w + vn * (1.0 - c) / w;
        let dn = -ve * (1.0 - c) / w + vn * s / w;
        let rest = t - tau;
        [m.x[0] + de + rest * ve2, m.x[1] + dn + rest * vn2, ve2, vn2]
    };
    let f: M4 = [
        [1.0, 0.0, t, 0.0],
        [0.0, 1.0, 0.0, t],
        [0.0, 0.0, 1.0, 0.0],
        [0.0, 0.0, 0.0, 1.0],
    ];
    let mut p = crate::mul(&crate::mul(&f, &m.p), &crate::transpose(&f));
    let (a, b, c) = (q * t.powi(3) / 3.0, q * t * t / 2.0, q * t);
    for axis in 0..2 {
        let (i, v) = (axis, axis + 2);
        p[i][i] += a;
        p[i][v] += b;
        p[v][i] += b;
        p[v][v] += c;
    }
    Model { x, p }
}

/// 95% ellipse of a 2×2 covariance: (semi-major, semi-minor, bearing of the major axis).
pub fn ellipse(cov: [[f64; 2]; 2]) -> (f64, f64, f64) {
    let (a, b, d) = (cov[0][0], cov[0][1], cov[1][1]);
    let mean = (a + d) / 2.0;
    let r = (((a - d) / 2.0).powi(2) + b * b).sqrt();
    let (l1, l2) = (mean + r, (mean - r).max(0.0));
    // Eigenvector of l1 in (east, north); bearing is measured clockwise from north.
    let (ve, vn) = if b.abs() > 1e-15 {
        (l1 - d, b)
    } else if a >= d {
        (1.0, 0.0)
    } else {
        (0.0, 1.0)
    };
    let bearing = ve.atan2(vn).to_degrees().rem_euclid(180.0);
    (
        (ELLIPSE_CHI2_95 * l1).sqrt(),
        (ELLIPSE_CHI2_95 * l2).sqrt(),
        bearing,
    )
}

fn predict_track(tr: &Tracker, t: &Track, now_ms: u64, horizon_s: u32) -> Predicted {
    let ahead_s = now_ms.saturating_sub(t.last_ms) as f64 / 1000.0 + horizon_s as f64;
    let omega = if t.turn_rate_dps.abs() >= TURN_PREDICT_MIN_DPS {
        t.turn_rate_dps
    } else {
        0.0
    };
    let flown = [
        fly(
            &t.models[0],
            ahead_s,
            PREDICT_Q[0],
            if ARC_BOTH { omega } else { 0.0 },
            TURN_MAX_S,
        ),
        fly(&t.models[1], ahead_s, PREDICT_Q[1], omega, TURN_MAX_S),
    ];
    let c = crate::combine(&flown, t.mode);
    let cov = [[c.p[0][0], c.p[0][1]], [c.p[1][0], c.p[1][1]]];
    let (semi_major_nm, semi_minor_nm, major_bearing_deg) = ellipse(cov);
    let (latitude_deg, longitude_deg) = tr.lat_lon(c.x[0], c.x[1]);
    Predicted {
        track_id: t.id,
        horizon_s,
        ahead_s,
        east_nm: c.x[0],
        north_nm: c.x[1],
        latitude_deg,
        longitude_deg,
        semi_major_nm,
        semi_minor_nm,
        major_bearing_deg,
        cov,
    }
}

impl Tracker {
    /// PM-1: where track `id` will be `horizon_s` seconds after `now_ms`, with its 95% ellipse.
    pub fn predict(&self, id: u32, now_ms: u64, horizon_s: u32) -> Result<Predicted, NoPrediction> {
        if !(MIN_HORIZON_S..=MAX_HORIZON_S).contains(&horizon_s) {
            return Err(NoPrediction::HorizonOutOfRange);
        }
        let t = self.track(id).ok_or(NoPrediction::UnknownTrack)?;
        if t.hits < MIN_HITS {
            return Err(NoPrediction::TooFewReports);
        }
        if t.stale || now_ms.saturating_sub(t.last_ms) >= STALE_MS {
            return Err(NoPrediction::Stale);
        }
        Ok(predict_track(self, t, now_ms, horizon_s))
    }

    /// PM-1: every horizon in [`HORIZONS_S`] for track `id`.
    pub fn predictions(&self, id: u32, now_ms: u64) -> Result<Vec<Predicted>, NoPrediction> {
        HORIZONS_S
            .iter()
            .map(|h| self.predict(id, now_ms, *h))
            .collect()
    }
}
