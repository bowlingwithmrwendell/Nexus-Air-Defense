//! PM-2 (FR-2.1 "flag airspace incursion vectors"): a track whose predicted 95% ellipse (PM-1)
//! reaches class B, C or D airspace (R-4) it is not already in raises a Caution through C-3.
//!
//! ```text
//!  held aerodrome bundle (R-3, R-4) ─► airspace volumes near the site, in east/north NM
//!  every second, each track ─► predicted ellipse at 30, 60, 120 s (Product Owner option 1:
//!                              short horizons, where PM-3 measured the method reliable)
//!     └─► touches a volume of a class airspace the track is not in now, at its altitude?
//!            yes ─► Caution  "T12 may enter Class B DFW within 60 s"   (once per track and
//!                             airspace, until it has been clear for 30 s)
//! ```
//!
//! "Touches": the ellipse's centre or any of 64 points on its edge lies inside the volume, or a
//! corner of the volume lies inside the ellipse. A volume with a hole (or an exclusion volume
//! cut out of the class airspace) counts only where the point is outside the hole. Altitude:
//! with a known pressure altitude the track must be between the volume's floor and ceiling;
//! without one, every altitude counts (never assumed clear). A floor or ceiling given above the
//! surface (SFC) is compared as if the ground were at sea level: conservative over high terrain
//! for floors, a known limit for ceilings (model card).

use std::collections::{BTreeMap, BTreeSet};

use nexus_tracker::{Tracker, ELLIPSE_CHI2_95};
use serde_json::{json, Value};

/// Horizons that raise alerts (Product Owner option 1 in PM-3): 30, 60 and 120 s.
pub const ALERT_HORIZONS_S: [u32; 3] = [30, 60, 120];
/// Volumes this far from the site or nearer are watched (console range plus the longest reach).
pub const WATCH_NM: f64 = 100.0;
/// An alert for a track and airspace is not raised again until it has been clear this long.
pub const CLEAR_MS: u64 = 30_000;
const EDGE_POINTS: usize = 64;
/// Alert when the chance that the aircraft is inside the airspace at some alert horizon is at
/// least this. Tuned on PM-3's development seeds only; held-out results in the PM-2 evidence.
pub const ENTRY_PROBABILITY: f64 = 0.5;
/// Fixed sample points of a standard 2-D normal (Halton bases 2 and 3, Box–Muller): the same
/// points on every call, so a decision can be replayed exactly.
pub const SAMPLES: usize = 400;

/// One airspace volume in east/north NM of the site.
#[derive(Debug, Clone, PartialEq)]
pub struct Zone {
    pub id: String,
    /// The airspace it belongs to, e.g. `DFW-B`: ident (or name) and class.
    pub airspace: String,
    pub ident: String,
    pub class: String,
    pub floor_ft: f64,
    pub ceiling_ft: f64,
    /// A cut-out of the class airspace, not part of it.
    pub exclusion: bool,
    pub outer: Vec<Vec<(f64, f64)>>,
    pub holes: Vec<Vec<(f64, f64)>>,
}

/// The bundle's volumes within `WATCH_NM` of the tracker's site.
pub fn zones(airspace: &[Value], tr: &Tracker) -> Vec<Zone> {
    let mut out = Vec::new();
    for a in airspace {
        let s = |k: &str| {
            a.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        let ft = |k: &str| a[k]["ft"].as_f64().unwrap_or(0.0);
        let (mut outer, mut holes) = (Vec::new(), Vec::new());
        let mut near = false;
        for ring in a["rings"].as_array().into_iter().flatten() {
            let pts: Vec<(f64, f64)> = ring["points"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|p| Some(tr.local(p[1].as_f64()?, p[0].as_f64()?)))
                .collect();
            near |= pts.iter().any(|(e, n)| (e * e + n * n).sqrt() <= WATCH_NM);
            if ring["hole"].as_bool().unwrap_or(false) {
                holes.push(pts);
            } else {
                outer.push(pts);
            }
        }
        if !near || outer.is_empty() {
            continue;
        }
        let ident = a["ident"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| s("name"));
        let class = s("class");
        out.push(Zone {
            id: s("id"),
            airspace: format!("{ident}-{class}"),
            ident,
            class,
            floor_ft: ft("floor"),
            ceiling_ft: ft("ceiling"),
            exclusion: a["exclusion"].as_bool().unwrap_or(false),
            outer,
            holes,
        });
    }
    out
}

/// Even-odd point in polygon.
pub fn in_ring(ring: &[(f64, f64)], e: f64, n: f64) -> bool {
    let mut inside = false;
    let mut j = ring.len().wrapping_sub(1);
    for i in 0..ring.len() {
        let ((xi, yi), (xj, yj)) = (ring[i], ring[j]);
        if (yi > n) != (yj > n) && e < (xj - xi) * (n - yi) / (yj - yi) + xi {
            inside = !inside;
        }
        j = i;
    }
    inside
}

impl Zone {
    /// The point is inside the volume's area (an outer ring, not a hole).
    pub fn contains(&self, e: f64, n: f64) -> bool {
        self.outer.iter().any(|r| in_ring(r, e, n)) && !self.holes.iter().any(|r| in_ring(r, e, n))
    }

    /// The altitude is between floor and ceiling; unknown altitude counts as inside.
    pub fn at_altitude(&self, alt_ft: Option<f64>) -> bool {
        alt_ft.is_none_or(|a| a >= self.floor_ft && a <= self.ceiling_ft)
    }
}

/// Is (e, n, alt) inside class airspace `key`: inside one of its volumes and not in a cut-out.
fn in_airspace(zs: &[&Zone], e: f64, n: f64, alt: Option<f64>) -> bool {
    let hit = |x: bool| {
        zs.iter()
            .any(|z| z.exclusion == x && z.at_altitude(alt) && z.contains(e, n))
    };
    hit(false) && !hit(true)
}

/// Points of a 95% ellipse to test: the centre and 64 points on its edge.
fn ellipse_points(c: (f64, f64), cov: [[f64; 2]; 2]) -> Vec<(f64, f64)> {
    // Cholesky of the covariance scaled to the 95% contour.
    let (a, b, d) = (cov[0][0], cov[0][1], cov[1][1]);
    let l11 = a.max(0.0).sqrt();
    let l21 = if l11 > 0.0 { b / l11 } else { 0.0 };
    let l22 = (d - l21 * l21).max(0.0).sqrt();
    let k = ELLIPSE_CHI2_95.sqrt();
    let mut pts = vec![c];
    for i in 0..EDGE_POINTS {
        let t = i as f64 / EDGE_POINTS as f64 * std::f64::consts::TAU;
        let (u, v) = (k * t.cos(), k * t.sin());
        pts.push((c.0 + l11 * u, c.1 + l21 * u + l22 * v));
    }
    pts
}

fn inside_ellipse(c: (f64, f64), cov: [[f64; 2]; 2], p: (f64, f64)) -> bool {
    let det = cov[0][0] * cov[1][1] - cov[0][1] * cov[1][0];
    if det <= 0.0 {
        return false;
    }
    let (dx, dy) = (p.0 - c.0, p.1 - c.1);
    (cov[1][1] * dx * dx - 2.0 * cov[0][1] * dx * dy + cov[0][0] * dy * dy) / det <= ELLIPSE_CHI2_95
}

fn halton(mut i: usize, base: usize) -> f64 {
    let (mut f, mut r) = (1.0, 0.0);
    while i > 0 {
        f /= base as f64;
        r += f * (i % base) as f64;
        i /= base;
    }
    r
}

/// The fixed standard-normal sample points (Box–Muller on a Halton sequence).
fn standard_points() -> &'static [(f64, f64)] {
    static P: std::sync::OnceLock<Vec<(f64, f64)>> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        (1..=SAMPLES)
            .map(|i| {
                let (u, v) = (halton(i, 2), halton(i, 3));
                let rr = (-2.0 * (1.0 - u).ln()).sqrt();
                let a = std::f64::consts::TAU * v;
                (rr * a.cos(), rr * a.sin())
            })
            .collect()
    })
}

/// Estimated chance that a position drawn from N(c, cov) is inside the airspace.
pub fn entry_probability(zs: &[&Zone], c: (f64, f64), cov: [[f64; 2]; 2], alt: Option<f64>) -> f64 {
    let (a, b, d) = (cov[0][0], cov[0][1], cov[1][1]);
    let l11 = a.max(0.0).sqrt();
    let l21 = if l11 > 0.0 { b / l11 } else { 0.0 };
    let l22 = (d - l21 * l21).max(0.0).sqrt();
    let pts = standard_points();
    let inside = pts
        .iter()
        .filter(|(u, v)| in_airspace(zs, c.0 + l11 * u, c.1 + l21 * u + l22 * v, alt))
        .count();
    inside as f64 / pts.len() as f64
}

/// One incursion vector.
#[derive(Debug, Clone, PartialEq)]
pub struct Incursion {
    pub track_id: u32,
    pub airspace: String,
    pub class: String,
    pub ident: String,
    /// The shortest alert horizon at which the ellipse reaches it.
    pub within_s: u32,
    /// Estimated chance of being inside at that horizon.
    pub probability: f64,
}

impl Incursion {
    pub fn message(&self, edge_id: &str) -> String {
        format!(
            "{edge_id}-T{} may enter Class {} {} within {} s",
            self.track_id, self.class, self.ident, self.within_s
        )
    }
}

/// Watches every track against every nearby airspace and decides when to alert.
#[derive(Debug, Clone)]
pub struct Watch {
    /// (track, airspace) → when it was last seen heading in.
    active: BTreeMap<(u32, String), u64>,
    /// See [`ENTRY_PROBABILITY`].
    pub min_probability: f64,
}

impl Default for Watch {
    fn default() -> Self {
        Self::new(ENTRY_PROBABILITY)
    }
}

impl Watch {
    pub fn new(min_probability: f64) -> Self {
        Self {
            active: BTreeMap::new(),
            min_probability,
        }
    }

    /// The incursion vectors now (all of them), and the ones that are new alerts.
    pub fn check(
        &mut self,
        tr: &Tracker,
        zones: &[Zone],
        now_ms: u64,
    ) -> (Vec<Incursion>, Vec<Incursion>) {
        let mut by_airspace: BTreeMap<&str, Vec<&Zone>> = BTreeMap::new();
        for z in zones {
            by_airspace.entry(z.airspace.as_str()).or_default().push(z);
        }
        let mut now = Vec::new();
        for t in tr.tracks() {
            let alt = t.altitude_baro_ft;
            for (key, zs) in &by_airspace {
                if in_airspace(zs, t.x[0], t.x[1], alt) {
                    continue; // already inside: not an incursion vector
                }
                let hit = ALERT_HORIZONS_S.iter().find_map(|h| {
                    let p = tr.predict(t.id, now_ms, *h).ok()?;
                    let c = (p.east_nm, p.north_nm);
                    // Cheap test first: the 95% ellipse must at least reach the airspace.
                    let reaches = ellipse_points(c, p.cov)
                        .into_iter()
                        .any(|q| in_airspace(zs, q.0, q.1, alt))
                        || zs
                            .iter()
                            .filter(|z| !z.exclusion && z.at_altitude(alt))
                            .any(|z| {
                                z.outer.iter().flatten().any(|v| {
                                    inside_ellipse(c, p.cov, *v) && in_airspace(zs, v.0, v.1, alt)
                                })
                            });
                    if !reaches {
                        return None;
                    }
                    let prob = entry_probability(zs, c, p.cov, alt);
                    (prob >= self.min_probability).then_some((*h, prob))
                });
                if let Some((h, prob)) = hit {
                    now.push(Incursion {
                        track_id: t.id,
                        airspace: key.to_string(),
                        class: zs[0].class.clone(),
                        ident: zs[0].ident.clone(),
                        within_s: h,
                        probability: prob,
                    });
                }
            }
        }
        let current: BTreeSet<(u32, String)> = now
            .iter()
            .map(|i| (i.track_id, i.airspace.clone()))
            .collect();
        let mut new = Vec::new();
        for i in &now {
            let k = (i.track_id, i.airspace.clone());
            if !self.active.contains_key(&k) {
                new.push(i.clone());
            }
            self.active.insert(k, now_ms);
        }
        self.active
            .retain(|k, last| current.contains(k) || now_ms.saturating_sub(*last) < CLEAR_MS);
        (now, new)
    }
}

/// The C-3 alert event for a new incursion vector.
pub fn alert_event(i: &Incursion, edge_id: &str, now_ms: u64) -> Value {
    json!({"kind": "alert", "t_ms": now_ms, "level": "CAUTION",
           "message": i.message(edge_id), "source": "incursion",
           "track_id": i.track_id, "airspace": i.airspace, "within_s": i.within_s,
           "probability": (i.probability * 100.0).round() / 100.0})
}
