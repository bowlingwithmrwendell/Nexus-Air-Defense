//! PM-3 (FR-2.1, SP-3 section 3): how good the edge's trajectory prediction (PM-1) is, measured.
//!
//! ```text
//!  seed ─► flight profile ─► true path every second for 10 min
//!       ─► radar reports every 4 s with the radar's own noise ─► edge tracker (N-2)
//!       ─► at every scan after 60 s: predict 30, 60, 120, 180, 300 s ahead
//!       ─► compare with the true path: error (NM) and "inside the 95% ellipse?"
//!
//!  profiles   straight 30% · turn 30% · speed change 15% · S-turns 15% · approach 10%
//! ```
//!
//! Seeds 1–800 are for development and tuning, 801–1000 are held out and give the evidence.
//! Synthetic only (G-2 R-3, G-4): no real tracks, no real airfields.

use nexus_ingest::{Measurement, SensorId, SensorKind};
use nexus_tracker::{Tracker, HORIZONS_S};
use serde_json::{json, Value};

pub const SITE: (f64, f64) = (32.9, -97.04);
pub const EDGE: &str = "EDGE-SIM-01";
pub const SCAN_S: u64 = 4;
pub const RUN_S: u64 = 600;
/// Predictions start once the track has a minute of reports.
pub const WARMUP_S: u64 = 60;
pub const DEVELOPMENT: std::ops::RangeInclusive<u64> = 1..=800;
pub const HELD_OUT: std::ops::RangeInclusive<u64> = 801..=1000;
const CHI2_95: f64 = nexus_tracker::ELLIPSE_CHI2_95;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Profile {
    Straight,
    Turn,
    SpeedChange,
    STurns,
    Approach,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Straight => "straight",
            Profile::Turn => "turn",
            Profile::SpeedChange => "speed_change",
            Profile::STurns => "s_turns",
            Profile::Approach => "approach",
        }
    }
    pub const ALL: [Profile; 5] = [
        Profile::Straight,
        Profile::Turn,
        Profile::SpeedChange,
        Profile::STurns,
        Profile::Approach,
    ];
}

/// xorshift64*: the same sequence on every machine.
struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E6C_63D0_676A_9A99) ^ 0x7F4A_7C15_D1B5_4A32 | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn range(&mut self, lo: f64, hi: f64) -> f64 {
        lo + (hi - lo) * self.unit()
    }
    fn gauss(&mut self) -> f64 {
        (0..12).map(|_| self.unit()).sum::<f64>() - 6.0
    }
}

/// A true path, one point per second: (east NM, north NM) relative to the site.
#[derive(Debug, Clone, PartialEq)]
pub struct Flight {
    pub seed: u64,
    pub profile: Profile,
    pub path: Vec<(f64, f64)>,
}

/// The flight for `seed`. Turn rates up to standard rate (3°/s), speeds 140–480 kt.
pub fn flight(seed: u64) -> Flight {
    let mut r = Rng::new(seed);
    let profile = match r.unit() {
        u if u < 0.30 => Profile::Straight,
        u if u < 0.60 => Profile::Turn,
        u if u < 0.75 => Profile::SpeedChange,
        u if u < 0.90 => Profile::STurns,
        _ => Profile::Approach,
    };
    let range = r.range(20.0, 50.0);
    let bearing = r.range(0.0, 360.0f64).to_radians();
    let (mut e, mut n) = (range * bearing.sin(), range * bearing.cos());
    let mut hdg = r.range(0.0, 360.0f64);
    let mut kt = r.range(220.0, 480.0);
    // Per-second turn rate (deg/s) and acceleration (kt/s) as functions of time.
    let turn_at = r.range(90.0, 400.0);
    let turn_deg = r.range(30.0, 270.0) * if r.unit() < 0.5 { -1.0 } else { 1.0 };
    let rate = r.range(1.5, 3.0);
    let speed_at = r.range(90.0, 450.0);
    let dv = r.range(-120.0, 80.0);
    let s_period = r.range(60.0, 150.0);
    if profile == Profile::Approach {
        kt = r.range(180.0, 260.0);
    }
    let mut path = Vec::with_capacity(RUN_S as usize + 1);
    for t in 0..=RUN_S {
        path.push((e, n));
        let tf = t as f64;
        let (turn, accel) = match profile {
            Profile::Straight => (0.0, 0.0),
            Profile::Turn => {
                let dur = turn_deg.abs() / rate;
                if tf >= turn_at && tf < turn_at + dur {
                    (rate * turn_deg.signum(), 0.0)
                } else {
                    (0.0, 0.0)
                }
            }
            Profile::SpeedChange => {
                if tf >= speed_at && tf < speed_at + 60.0 {
                    (0.0, dv / 60.0)
                } else {
                    (0.0, 0.0)
                }
            }
            Profile::STurns => {
                if tf >= 90.0 {
                    let phase = ((tf - 90.0) / s_period).floor() as i64;
                    (if phase % 2 == 0 { rate } else { -rate }, 0.0)
                } else {
                    (0.0, 0.0)
                }
            }
            Profile::Approach => {
                // A 90° turn onto final, then slowing to approach speed.
                let dur = 90.0 / rate;
                if tf >= turn_at && tf < turn_at + dur {
                    (rate * turn_deg.signum(), 0.0)
                } else if tf >= turn_at + dur && kt > 150.0 {
                    (0.0, -0.6)
                } else {
                    (0.0, 0.0)
                }
            }
        };
        hdg += turn;
        kt = (kt + accel).clamp(140.0, 480.0);
        let v = kt / 3600.0;
        e += v * hdg.to_radians().sin();
        n += v * hdg.to_radians().cos();
    }
    Flight {
        seed,
        profile,
        path,
    }
}

fn radar(tr: &Tracker, east: f64, north: f64, t_ms: u64) -> Measurement {
    let (lat, lon) = tr.lat_lon(east, north);
    Measurement {
        sensor: SensorId { sac: 0, sic: 1 },
        kind: SensorKind::Radar,
        received_ms: t_ms,
        time_of_day_s: t_ms as f64 / 1000.0,
        latitude_deg: lat,
        longitude_deg: lon,
        height_corrected: false,
        altitude_ft: None,
        address: Some(0x5EED00),
        callsign: None,
        squawk: None,
        velocity: None,
        position_integrity: None,
        simulated: true,
        iff: Default::default(),
    }
}

/// One prediction compared with the truth.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Check {
    pub horizon_s: u32,
    pub error_nm: f64,
    /// Squared Mahalanobis distance of the truth from the prediction.
    pub m2: f64,
    pub semi_major_nm: f64,
}

impl Check {
    pub fn inside(&self) -> bool {
        self.m2 <= CHI2_95
    }
}

/// Flies `seed` through a fresh tracker, calling `each(tracker, track id, t_s)` after every
/// radar report. PM-2 uses it to score incursion alerts on the same flights.
pub fn fly(seed: u64, mut each: impl FnMut(&Tracker, u32, u64)) -> Flight {
    let f = flight(seed);
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    let mut noise = Rng::new(seed ^ 0xA5A5_5A5A);
    let mut id = None;
    for t in (0..=RUN_S).step_by(SCAN_S as usize) {
        let (e, n) = f.path[t as usize];
        let r = (e * e + n * n).sqrt();
        let (gr, gc) = (
            noise.gauss() * nexus_tracker::RADAR_RANGE_SIGMA_NM,
            noise.gauss() * r * nexus_tracker::RADAR_AZIMUTH_SIGMA_DEG.to_radians(),
        );
        let (me, mn) = (e + gr * e / r + gc * n / r, n + gr * n / r - gc * e / r);
        let out = tr.update(&radar(&tr, me, mn, t * 1000));
        let tid = *id.get_or_insert(out.track_id());
        each(&tr, tid, t);
    }
    f
}

/// Flies `seed` through a fresh tracker and checks every prediction.
pub fn evaluate(seed: u64) -> (Profile, Vec<Check>) {
    let path = flight(seed).path;
    let mut checks = Vec::new();
    let f = fly(seed, |tr, tid, t| {
        if t < WARMUP_S {
            return;
        }
        for h in HORIZONS_S {
            let at = t + h as u64;
            if at > RUN_S {
                continue;
            }
            let Ok(p) = tr.predict(tid, t * 1000, h) else {
                continue;
            };
            let (te, tn) = path[at as usize];
            let d = [te - p.east_nm, tn - p.north_nm];
            let c = p.cov;
            let det = c[0][0] * c[1][1] - c[0][1] * c[1][0];
            let m2 =
                (c[1][1] * d[0] * d[0] - 2.0 * c[0][1] * d[0] * d[1] + c[0][0] * d[1] * d[1]) / det;
            checks.push(Check {
                horizon_s: h,
                error_nm: (d[0] * d[0] + d[1] * d[1]).sqrt(),
                m2,
                semi_major_nm: p.semi_major_nm,
            });
        }
    });
    (f.profile, checks)
}

fn pct(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    sorted[((sorted.len() - 1) as f64 * q).round() as usize]
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

/// Error and coverage per horizon, overall and per profile, for `seeds`.
pub fn report(seeds: impl IntoIterator<Item = u64>) -> Value {
    let mut all: Vec<(Profile, Check)> = Vec::new();
    for s in seeds {
        let (p, cs) = evaluate(s);
        all.extend(cs.into_iter().map(|c| (p, c)));
    }
    let summarise = |sel: &dyn Fn(&Profile) -> bool| -> Value {
        let mut rows = serde_json::Map::new();
        for h in HORIZONS_S {
            let cs: Vec<&Check> = all
                .iter()
                .filter(|(p, c)| sel(p) && c.horizon_s == h)
                .map(|(_, c)| c)
                .collect();
            let mut err: Vec<f64> = cs.iter().map(|c| c.error_nm).collect();
            err.sort_by(f64::total_cmp);
            let mut axis: Vec<f64> = cs.iter().map(|c| c.semi_major_nm).collect();
            axis.sort_by(f64::total_cmp);
            let inside = cs.iter().filter(|c| c.inside()).count();
            rows.insert(
                format!("{h}s"),
                json!({
                    "checks": cs.len(),
                    "median_error_nm": round3(pct(&err, 0.5)),
                    "p95_error_nm": round3(pct(&err, 0.95)),
                    "inside_95_ellipse": round3(inside as f64 / cs.len().max(1) as f64),
                    "median_semi_major_nm": round3(pct(&axis, 0.5)),
                }),
            );
        }
        Value::Object(rows)
    };
    let mut by_profile = serde_json::Map::new();
    for p in Profile::ALL {
        by_profile.insert(p.as_str().into(), summarise(&|q| *q == p));
    }
    json!({
        "model": nexus_tracker::parameters_json().parse::<Value>().unwrap_or(Value::Null),
        "all": summarise(&|_| true),
        "by_profile": by_profile,
    })
}
