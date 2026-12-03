//! Edge link monitor (E-4, #61): when does an edge island, degrade or rejoin?
//!
//! Blueprint 4.1 and DD-03, with the two failure cases the Product Owner confirmed on
//! 2026-11-24:
//!
//! | Condition | Result |
//! |---|---|
//! | Link down (full cut) | **ISOLATED** at the next tick (≤ 100 ms budget) |
//! | **The probe itself stops reporting** for more than [`Thresholds::silence_ms`] | **ISOLATED** (fail closed) |
//! | Loss > 5 % held for 500 ms | ISOLATED |
//! | Latency > 250 ms held for 1 s | ISOLATED (+ Warning) |
//! | Latency 100–250 ms held for 1 s | DEGRADED (+ Caution), not ISOLATED |
//! | Isolated, then good link (connected, loss ≤ 5 %, latency ≤ 100 ms) | HEALTHY only after 200 ms of **unbroken** good link (10 s if it islanded on latency) |
//!
//! **No bouncing:** one bad sample during the rejoin wait restarts the clock, so a flapping
//! link stays ISOLATED.
//!
//! The monitor is pure logic: the caller feeds it samples and the time, so every rule is tested
//! exactly with no real clocks. Leaving ISOLATED is where A-7 will apply the revocation list
//! first (DD-01 §6); until A-7 the monitor reports HEALTHY when the link is good.

/// HZ-1 (#382): the edge clock check (2 s drift alarm; an unreadable clock is an alarm).
pub mod clock;

use serde_json::{json, Value};

/// Node link status, as in `system.health.v1` (`FAILOVER_ACTIVE` belongs to N+1, not here).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Healthy,
    Degraded,
    Isolated,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "HEALTHY",
            Self::Degraded => "DEGRADED",
            Self::Isolated => "ISOLATED",
        }
    }
}

/// Why the status changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    WanSevered,
    MonitorSilent,
    PacketLoss,
    HighLatency,
    LinkRestored,
    LatencyRecovered,
}

impl Cause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WanSevered => "WAN_SEVERED",
            Self::MonitorSilent => "MONITOR_SILENT",
            Self::PacketLoss => "PACKET_LOSS",
            Self::HighLatency => "HIGH_LATENCY",
            Self::LinkRestored => "LINK_RESTORED",
            Self::LatencyRecovered => "LATENCY_RECOVERED",
        }
    }
}

/// Operator alert level raised with a change (FR-4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alert {
    Caution,
    Warning,
}

/// One backhaul measurement.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sample {
    pub connected: bool,
    pub loss_pct: f64,
    pub latency_ms: f64,
}

impl Sample {
    pub const GOOD: Sample = Sample {
        connected: true,
        loss_pct: 0.0,
        latency_ms: 1.0,
    };
}

/// Thresholds from blueprint 4.1 / DD-03 (`test-harness/config/targets.yaml` holds the same
/// numbers for the tests; change both together).
#[derive(Debug, Clone, Copy)]
pub struct Thresholds {
    pub loss_pct: f64,
    pub loss_window_ms: u64,
    pub latency_isolate_ms: f64,
    pub latency_degraded_ms: f64,
    pub latency_window_ms: u64,
    pub rejoin_latency_ms: f64,
    pub rejoin_stable_ms: u64,
    pub rejoin_stable_latency_ms: u64,
    /// No sample for longer than this counts as the link lost (fail closed). Half the 100 ms
    /// islanding budget, so a silent probe still islands within budget.
    pub silence_ms: u64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            loss_pct: 5.0,
            loss_window_ms: 500,
            latency_isolate_ms: 250.0,
            latency_degraded_ms: 100.0,
            latency_window_ms: 1_000,
            rejoin_latency_ms: 100.0,
            rejoin_stable_ms: 200,
            rejoin_stable_latency_ms: 10_000,
            silence_ms: 50,
        }
    }
}

/// A status change, with what caused it.
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub at_ms: u64,
    pub from: Status,
    pub to: Status,
    pub cause: Cause,
    pub alert: Option<Alert>,
    /// The last sample seen (for the health event's metrics).
    pub sample: Sample,
}

/// The monitor's state. Starts HEALTHY with a good sample at `start_ms`.
#[derive(Debug, Clone)]
pub struct LinkMonitor {
    t: Thresholds,
    status: Status,
    isolated_on: Option<Cause>,
    last: Sample,
    last_sample_ms: u64,
    loss_since: Option<u64>,
    lat_iso_since: Option<u64>,
    lat_deg_since: Option<u64>,
    good_since: Option<u64>,
}

fn held(since: Option<u64>, now: u64, window: u64) -> bool {
    since.is_some_and(|s| now.saturating_sub(s) >= window)
}

impl LinkMonitor {
    pub fn new(t: Thresholds, start_ms: u64) -> Self {
        Self {
            t,
            status: Status::Healthy,
            isolated_on: None,
            last: Sample::GOOD,
            last_sample_ms: start_ms,
            loss_since: None,
            lat_iso_since: None,
            lat_deg_since: None,
            good_since: None,
        }
    }

    pub fn status(&self) -> Status {
        self.status
    }

    pub fn last_sample(&self) -> Sample {
        self.last
    }

    /// Advances to `now_ms` with the probe's sample, or `None` if the probe gave nothing.
    /// Returns the change, if the status changed.
    pub fn tick(&mut self, now_ms: u64, sample: Option<Sample>) -> Option<Change> {
        if let Some(s) = sample {
            self.last = s;
            self.last_sample_ms = now_ms;
        }
        let s = self.last;
        let silent = now_ms.saturating_sub(self.last_sample_ms) > self.t.silence_ms;
        let down = silent || !s.connected;
        let loss_bad = !down && s.loss_pct > self.t.loss_pct;
        let lat = if down { 0.0 } else { s.latency_ms };
        let set = |on: bool, since: Option<u64>| if on { since.or(Some(now_ms)) } else { None };
        self.loss_since = set(loss_bad, self.loss_since);
        self.lat_iso_since = set(lat > self.t.latency_isolate_ms, self.lat_iso_since);
        self.lat_deg_since = set(
            lat > self.t.latency_degraded_ms && lat <= self.t.latency_isolate_ms,
            self.lat_deg_since,
        );
        let good = !down && !loss_bad && lat <= self.t.rejoin_latency_ms;
        self.good_since = set(good, self.good_since);

        // Islanding, most specific cause first.
        let cause = if silent {
            Some(Cause::MonitorSilent)
        } else if !s.connected {
            Some(Cause::WanSevered)
        } else if held(self.lat_iso_since, now_ms, self.t.latency_window_ms) {
            Some(Cause::HighLatency)
        } else if held(self.loss_since, now_ms, self.t.loss_window_ms) {
            Some(Cause::PacketLoss)
        } else {
            None
        };
        if let Some(cause) = cause {
            if self.status != Status::Isolated {
                self.isolated_on = Some(cause);
                let alert = (cause == Cause::HighLatency).then_some(Alert::Warning);
                return Some(self.change(now_ms, Status::Isolated, cause, alert));
            }
            return None;
        }

        match self.status {
            Status::Isolated => {
                let need = if self.isolated_on == Some(Cause::HighLatency) {
                    self.t.rejoin_stable_latency_ms
                } else {
                    self.t.rejoin_stable_ms
                };
                if held(self.good_since, now_ms, need) {
                    self.isolated_on = None;
                    return Some(self.change(now_ms, Status::Healthy, Cause::LinkRestored, None));
                }
            }
            Status::Healthy => {
                if held(self.lat_deg_since, now_ms, self.t.latency_window_ms) {
                    return Some(self.change(
                        now_ms,
                        Status::Degraded,
                        Cause::HighLatency,
                        Some(Alert::Caution),
                    ));
                }
            }
            Status::Degraded => {
                if lat <= self.t.latency_degraded_ms {
                    return Some(self.change(
                        now_ms,
                        Status::Healthy,
                        Cause::LatencyRecovered,
                        None,
                    ));
                }
            }
        }
        None
    }

    fn change(&mut self, at_ms: u64, to: Status, cause: Cause, alert: Option<Alert>) -> Change {
        let from = self.status;
        self.status = to;
        Change {
            at_ms,
            from,
            to,
            cause,
            alert,
            sample: self.last,
        }
    }
}

/// Node figures for the health event that the link monitor does not measure itself.
#[derive(Debug, Clone, Copy)]
pub struct NodeFigures {
    pub cpu_utilization_pct: f64,
    pub memory_utilization_pct: f64,
    /// From device posture (E-6). `false` until the edge service checks it (fail closed).
    pub hsm_attestation_valid: bool,
    /// From FR-2.2 health forecasting, not built yet: 0.0.
    pub predicted_failure_probability_1h: f64,
}

/// Builds a `system.health.v1` event for a status change (blueprint 3.2).
pub fn health_event(
    node_id: &str,
    region: &str,
    timestamp_utc: &str,
    status: Status,
    sample: Sample,
    figures: NodeFigures,
) -> Value {
    let (loss, latency) = if sample.connected {
        (
            sample.loss_pct.clamp(0.0, 100.0),
            sample.latency_ms.max(0.0),
        )
    } else {
        (100.0, 0.0)
    };
    json!({
        "schema_version": "1.0.0",
        "timestamp_utc": timestamp_utc,
        "node_id": node_id,
        "region": region,
        "status": status.as_str(),
        "metrics": {
            "cpu_utilization_pct": figures.cpu_utilization_pct.clamp(0.0, 100.0),
            "memory_utilization_pct": figures.memory_utilization_pct.clamp(0.0, 100.0),
            "packet_loss_pct": loss,
            "backhaul_latency_ms": latency,
            "hsm_attestation_valid": figures.hsm_attestation_valid,
        },
        "predicted_failure_probability_1h": figures.predicted_failure_probability_1h.clamp(0.0, 1.0),
    })
}
