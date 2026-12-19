//! FD-4 (#471; FR-1.1, FR-4.2; SP-5 Q4): one `sensor.health.v1` message per sensor, from the
//! radar's own service messages (CAT034) and LF-2's feed figures.
//!
//! ```text
//!  CAT034 ─► Ingest::service_block ─► ServiceHealth::apply ─┐   north marker: rotation period, turning
//!                                                          │   I034/050: NOGO, overloads
//!                                                          │   strobes: PSR / SSR / Mode S jamming
//!  LF-2 FeedHealth (late, thin, rate, delay) ──────────────┤
//!  N-1 silence ────────────────────────────────────────────┴─► message() ─► sensor.health.v1
//!                                                                          ─► nad.sensor.<edge> (N-4 sealed)
//!  changes ─► alerts for C-3:  NOGO, antenna stopped ─► WARNING
//!                              overload, jamming strobe ─► CAUTION (one per channel a minute)
//! ```
//!
//! `system.health` stays per **node** and unchanged: the FR-2.2 predictor and the failover rule
//! never see this message (SP-5 Q4). Pure logic, time passed in, so islanding cannot stop it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use nexus_asterix::cat034::{Channel, MessageType, PolarWindow, ServiceMessage};
use serde_json::{json, Value};

use crate::health::{Figures, Problem};
use crate::{Sensor, SensorId, SensorKind};

/// `status` words, mildest first.
const STATUS: [&str; 3] = ["OK", "CAUTION", "WARNING"];

/// The message schema id and version.
pub const SCHEMA_ID: &str = "sensor.health.v1";
pub const SCHEMA_VERSION: &str = "1.0.0";
/// No north marker for this many antenna turns: the antenna is reported not turning.
pub const MISSED_TURNS: f64 = 3.0;
/// How long a jamming strobe stays in the message.
pub const STROBE_KEEP_MS: u64 = 60_000;
/// At most one jamming alert per channel per sensor in this time (the strobe is still listed).
pub const STROBE_ALERT_EVERY_MS: u64 = 60_000;

/// One jamming strobe as the radar reported it.
#[derive(Debug, Clone, PartialEq)]
pub struct Strobe {
    pub channel: Channel,
    pub seen_ms: u64,
    pub time_of_day_s: Option<f64>,
    pub window: Option<PolarWindow>,
}

#[derive(Debug, Default)]
struct RadarState {
    rotation_period_s: Option<f64>,
    last_north_ms: Option<u64>,
    /// `Some(true)` NOGO, `Some(false)` released, `None` not yet reported.
    nogo: Option<bool>,
    overloads: Vec<&'static str>,
    monitoring_disconnected: Option<bool>,
    strobes: VecDeque<Strobe>,
    last_strobe_alert: BTreeMap<Channel, u64>,
    counts: Vec<(u8, u16)>,
    stopped: bool,
}

/// The radar status of every sensor at this edge.
#[derive(Debug, Default)]
pub struct ServiceHealth {
    radars: BTreeMap<SensorId, RadarState>,
}

fn alert(now: u64, level: &str, code: &str, sensor: SensorId, message: String) -> Value {
    json!({"kind": "alert", "t_ms": now, "level": level, "code": code,
           "sensor": sensor.to_string(), "message": message})
}

fn restored(now: u64, code: &str, sensor: SensorId) -> Value {
    json!({"kind": "sensor_restored", "t_ms": now, "code": code, "sensor": sensor.to_string()})
}

impl ServiceHealth {
    /// Takes one accepted service message (already checked to come from a registered radar).
    /// Returns events: alerts for C-3 (`{"kind":"alert",…}`) and returns to normal.
    pub fn apply(&mut self, m: &ServiceMessage, name: &str, now_ms: u64) -> Vec<Value> {
        let id = SensorId {
            sac: m.sac,
            sic: m.sic,
        };
        let r = self.radars.entry(id).or_default();
        let mut out = Vec::new();
        if let Some(p) = m.rotation_period_s {
            r.rotation_period_s = Some(p);
        }
        if m.message_type == MessageType::NorthMarker {
            r.last_north_ms = Some(now_ms);
            if r.stopped {
                r.stopped = false;
                out.push(restored(now_ms, "ANTENNA_STOPPED", id));
            }
        }
        if let Some(s) = m.status {
            if let Some(c) = s.common {
                let was = r.nogo.replace(c.nogo);
                if c.nogo && was != Some(true) {
                    out.push(alert(
                        now_ms,
                        "WARNING",
                        "SENSOR_NOGO",
                        id,
                        format!(
                            "Radar {name} ({id}) reports NOGO: not released for operational use. \
                         Treat its tracks with caution"
                        ),
                    ));
                } else if !c.nogo && was == Some(true) {
                    out.push(restored(now_ms, "SENSOR_NOGO", id));
                }
                r.monitoring_disconnected = Some(c.monitoring_disconnected);
            }
            let now_over = s.overloads();
            if !now_over.is_empty() && now_over != r.overloads {
                out.push(alert(
                    now_ms,
                    "CAUTION",
                    "SENSOR_OVERLOAD",
                    id,
                    format!(
                        "Radar {name} ({id}) overloaded: {}. Reports may be dropped",
                        now_over.join(", ")
                    ),
                ));
            } else if now_over.is_empty() && !r.overloads.is_empty() {
                out.push(restored(now_ms, "SENSOR_OVERLOAD", id));
            }
            r.overloads = now_over;
        }
        if !m.counts.is_empty() {
            r.counts = m.counts.clone();
        }
        if let Some(channel) = m.message_type.jamming() {
            r.strobes.push_back(Strobe {
                channel,
                seen_ms: now_ms,
                time_of_day_s: m.time_of_day_s,
                window: m.window,
            });
            let due = r
                .last_strobe_alert
                .get(&channel)
                .is_none_or(|t| now_ms.saturating_sub(*t) >= STROBE_ALERT_EVERY_MS);
            if due {
                r.last_strobe_alert.insert(channel, now_ms);
                let at = m.window.map_or(String::new(), |w| {
                    format!(
                        " at azimuth {:.1}–{:.1}°, {:.0}–{:.0} NM",
                        w.azimuth_start_deg, w.azimuth_end_deg, w.range_start_nm, w.range_end_nm
                    )
                });
                out.push(alert(
                    now_ms,
                    "CAUTION",
                    "RF_INTERFERENCE",
                    id,
                    format!(
                        "RF interference: radar {name} ({id}) reports a {} jamming strobe{at}",
                        channel.as_str()
                    ),
                ));
            }
        }
        out
    }

    /// Checks every radar for a stopped antenna (no north marker for [`MISSED_TURNS`] turns)
    /// and drops old strobes. Call about once a second.
    pub fn tick(&mut self, names: &BTreeMap<SensorId, String>, now_ms: u64) -> Vec<Value> {
        let mut out = Vec::new();
        for (id, r) in &mut self.radars {
            while r
                .strobes
                .front()
                .is_some_and(|s| now_ms.saturating_sub(s.seen_ms) > STROBE_KEEP_MS)
            {
                r.strobes.pop_front();
            }
            let (Some(p), Some(last)) = (r.rotation_period_s, r.last_north_ms) else {
                continue;
            };
            let late = now_ms.saturating_sub(last) as f64 > p * MISSED_TURNS * 1000.0;
            if late && !r.stopped {
                r.stopped = true;
                let name = names.get(id).map_or("?", String::as_str);
                out.push(alert(
                    now_ms,
                    "WARNING",
                    "ANTENNA_STOPPED",
                    *id,
                    format!(
                    "Radar {name} ({id}): no north marker for {MISSED_TURNS:.0} turns ({:.0} s). \
                     The antenna may have stopped", p * MISSED_TURNS),
                ));
            }
        }
        out
    }

    /// The `sensor.health.v1` message for one sensor. `feed` is LF-2's figures and open
    /// problems for it (`None` before its first block); `silent` is N-1's verdict.
    #[allow(clippy::too_many_arguments)]
    pub fn message(
        &mut self,
        edge_id: &str,
        sensor: &Sensor,
        feed: Option<(Figures, Vec<Problem>)>,
        silent: bool,
        message_id: &str,
        timestamp_utc: &str,
        now_ms: u64,
    ) -> Value {
        let mut worst = 0u8; // 0 OK, 1 CAUTION, 2 WARNING
        let radar = match sensor.kind {
            SensorKind::Adsb => Value::Null,
            SensorKind::Radar => {
                let r = self.radars.entry(sensor.id).or_default();
                r.strobes
                    .retain(|s| now_ms.saturating_sub(s.seen_ms) <= STROBE_KEEP_MS);
                let turning = r.last_north_ms.map(|_| !r.stopped);
                if r.nogo == Some(true) || r.stopped {
                    worst = 2;
                }
                if !r.overloads.is_empty() || !r.strobes.is_empty() {
                    worst = worst.max(1);
                }
                json!({
                    "release": r.nogo.map(|n| if n { "NOGO" } else { "RELEASED" }),
                    "turning": turning,
                    "rotation_period_s": r.rotation_period_s,
                    "last_north_marker_age_ms": r.last_north_ms.map(|t| now_ms.saturating_sub(t)),
                    "overloads": r.overloads,
                    "monitoring_disconnected": r.monitoring_disconnected,
                    "jamming_strobes": r.strobes.iter().map(|s| json!({
                        "channel": s.channel.as_str(),
                        "age_ms": now_ms.saturating_sub(s.seen_ms),
                        "time_of_day_s": s.time_of_day_s,
                        "azimuth_start_deg": s.window.map(|w| w.azimuth_start_deg),
                        "azimuth_end_deg": s.window.map(|w| w.azimuth_end_deg),
                        "range_start_nm": s.window.map(|w| w.range_start_nm),
                        "range_end_nm": s.window.map(|w| w.range_end_nm),
                    })).collect::<Vec<_>>(),
                    "message_counts": r.counts.iter().map(|(t, c)| json!({"type": t, "count": c}))
                        .collect::<Vec<_>>(),
                })
            }
        };
        let open: BTreeSet<Problem> = feed
            .as_ref()
            .map(|f| f.1.iter().copied().collect())
            .unwrap_or_default();
        if !open.is_empty() || silent {
            worst = worst.max(1);
        }
        let f = feed.map(|f| f.0);
        json!({
            "schema_version": SCHEMA_VERSION,
            "message_id": message_id,
            "timestamp_utc": timestamp_utc,
            "edge_id": edge_id,
            "sensor": {
                "sac": sensor.id.sac,
                "sic": sensor.id.sic,
                "name": sensor.name,
                "kind": match sensor.kind { SensorKind::Radar => "RADAR", SensorKind::Adsb => "ADSB" },
            },
            "status": STATUS[worst as usize],
            "radar": radar,
            "feed": {
                "reports_per_s": f.map_or(0.0, |f| f.reports_per_s),
                "baseline_per_s": f.map_or(0.0, |f| f.baseline_per_s),
                "longest_gap_ms": f.map_or(0, |f| f.longest_gap_ms),
                "delay_ms": f.and_then(|f| f.delay_ms),
                "late": open.contains(&Problem::Late),
                "thin": open.contains(&Problem::Thin),
                "silent": silent,
            },
        })
    }
}
