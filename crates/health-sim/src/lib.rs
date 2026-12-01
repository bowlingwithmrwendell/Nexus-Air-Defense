//! PM-4: seeded node-degradation runs for FR-2.2 (system health forecasting).
//!
//! Each seed gives one synthetic node over four hours, one `system.health.v2` message every 10 s,
//! and the label the model learns: **does this node fail within the next 60 minutes?**
//!
//! ```text
//!  seed ─► kind (40% healthy, 10% load spike that recovers, 50% one of four failures)
//!       ─► baseline metrics + noise ─► failure signature from onset to failure ─► run ends
//!
//!  thermal runaway   hottest sensor climbs to ~100 °C, CPU rises
//!  memory leak       memory climbs to 99%, CPU rises (collection work)
//!  link degradation  backhaul latency and loss climb
//!  HSM loss          attestation starts failing now and then, then for good
//! ```
//!
//! Synthetic only (G-2 R-3, G-4): node ids are `SIM-NODE-<seed>`, the region is `SIM-REGION`,
//! and no value comes from a real node. Seeds 1–800 are for development, 801–1000 are held out
//! for evaluation (SP-3 section 3), and the same seed always gives the same run, byte for byte.

use serde_json::{json, Value};

/// One message every 10 s, as the edge sends (N-10).
pub const SAMPLE_EVERY_S: u64 = 10;
/// Four hours per run.
pub const RUN_S: u64 = 4 * 3600;
/// The label's horizon: fails within the next hour (`predicted_failure_probability_1h`).
pub const HORIZON_S: u64 = 3600;
/// Development seeds; 801–1000 are held out.
pub const DEVELOPMENT: std::ops::RangeInclusive<u64> = 1..=800;
/// Held-out seeds, never used for training.
pub const HELD_OUT: std::ops::RangeInclusive<u64> = 801..=1000;

/// What happens to the node in a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Healthy,
    /// A false alarm: CPU and heat jump for 5–20 minutes, then recover. Never labelled a failure.
    LoadSpike,
    ThermalRunaway,
    MemoryLeak,
    LinkDegradation,
    HsmLoss,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Healthy => "healthy",
            Kind::LoadSpike => "load_spike",
            Kind::ThermalRunaway => "thermal_runaway",
            Kind::MemoryLeak => "memory_leak",
            Kind::LinkDegradation => "link_degradation",
            Kind::HsmLoss => "hsm_loss",
        }
    }
    pub fn fails(self) -> bool {
        !matches!(self, Kind::Healthy | Kind::LoadSpike)
    }
}

/// Which use a seed is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Split {
    Development,
    HeldOut,
}

/// The split a seed belongs to; `None` outside 1–1000.
pub fn split(seed: u64) -> Option<Split> {
    if DEVELOPMENT.contains(&seed) {
        Some(Split::Development)
    } else if HELD_OUT.contains(&seed) {
        Some(Split::HeldOut)
    } else {
        None
    }
}

/// One message and its label.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    /// Seconds from the start of the run.
    pub t_s: u64,
    /// A valid `system.health.v2` message; `predicted_failure_probability_1h` is always null.
    pub message: Value,
    /// True when the node fails within the next `HORIZON_S` seconds.
    pub fails_within_1h: bool,
}

/// One node's run.
#[derive(Debug, Clone, PartialEq)]
pub struct Run {
    pub seed: u64,
    pub kind: Kind,
    pub node_id: String,
    /// When the failure signature starts (failures and load spikes).
    pub onset_s: Option<u64>,
    /// When the node fails (failures only). The run ends there: a failed node sends nothing.
    pub failure_s: Option<u64>,
    pub samples: Vec<Sample>,
}

/// xorshift64*: no dependency, the same sequence on every machine and every release.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        // A different mixing constant from the ASTERIX scenario, so the two never line up.
        Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) ^ 0x5DEE_CE66_D1CE_4E5B | 1)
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
    /// Roughly normal noise (sum of four uniforms), mean 0.
    fn noise(&mut self, sd: f64) -> f64 {
        let s: f64 = (0..4).map(|_| self.unit()).sum::<f64>() - 2.0;
        s * sd * 1.732
    }
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

/// `2026-01-DDTHH:MM:SSZ`: a synthetic day per seed, never a real date of a real node.
fn timestamp(seed: u64, t_s: u64) -> String {
    let day = 1 + seed % 28;
    format!(
        "2026-01-{day:02}T{:02}:{:02}:{:02}Z",
        t_s / 3600,
        (t_s / 60) % 60,
        t_s % 60
    )
}

/// The run for `seed`. The same seed always gives the same run.
pub fn run(seed: u64) -> Run {
    let mut r = Rng::new(seed);
    let kind = match r.unit() {
        u if u < 0.40 => Kind::Healthy,
        u if u < 0.50 => Kind::LoadSpike,
        u if u < 0.625 => Kind::ThermalRunaway,
        u if u < 0.75 => Kind::MemoryLeak,
        u if u < 0.875 => Kind::LinkDegradation,
        _ => Kind::HsmLoss,
    };
    // One node in ten has no thermal sensor (thermal_c null), except those that overheat.
    let has_thermal = kind == Kind::ThermalRunaway || r.unit() >= 0.1;
    let base_cpu = r.range(20.0, 45.0);
    let base_mem = r.range(35.0, 60.0);
    let base_heat = r.range(40.0, 55.0);
    let base_lat = r.range(8.0, 25.0);
    let base_loss = r.range(0.0, 0.3);
    let cycle_s = r.range(1800.0, 5400.0); // slow load cycle, so healthy nodes are not flat

    let (onset_s, failure_s, spike_len_s) = match kind {
        Kind::Healthy => (None, None, 0),
        Kind::LoadSpike => {
            let len = r.range(300.0, 1200.0) as u64 / SAMPLE_EVERY_S * SAMPLE_EVERY_S;
            // Ends at least 30 min before the run does, so every run shows the recovery.
            let at = r.range(1800.0, (RUN_S - len - 1800) as f64) as u64 / SAMPLE_EVERY_S
                * SAMPLE_EVERY_S;
            (Some(at), None, len)
        }
        _ => {
            let fail = r.range(7200.0, RUN_S as f64) as u64 / SAMPLE_EVERY_S * SAMPLE_EVERY_S;
            let lead = r.range(20.0 * 60.0, 90.0 * 60.0) as u64 / SAMPLE_EVERY_S * SAMPLE_EVERY_S;
            (Some(fail - lead), Some(fail), 0)
        }
    };

    let node_id = format!("SIM-NODE-{seed:04}");
    let end = failure_s.unwrap_or(RUN_S);
    let mut samples = Vec::with_capacity((end / SAMPLE_EVERY_S) as usize);
    let mut t = 0;
    while t < end {
        let tf = t as f64;
        let wave = (tf / cycle_s * std::f64::consts::TAU).sin();
        let mut cpu = base_cpu + 8.0 * wave + r.noise(4.0);
        let mut mem = base_mem + r.noise(1.5);
        let mut heat = base_heat + 3.0 * wave + r.noise(0.8);
        let mut lat = base_lat + r.noise(2.5);
        let mut loss = base_loss + r.noise(0.05).abs();
        let mut hsm = true;

        // How far into the signature: 0 at onset, 1 at failure.
        let p = match (onset_s, failure_s) {
            (Some(o), Some(f)) if t >= o => (t - o) as f64 / (f - o) as f64,
            _ => 0.0,
        };
        match kind {
            Kind::Healthy => {}
            Kind::LoadSpike => {
                let o = onset_s.expect("spike has an onset");
                if t >= o && t < o + spike_len_s {
                    cpu = r.range(88.0, 98.0);
                    heat += 12.0;
                }
            }
            Kind::ThermalRunaway => {
                heat += p * p * 52.0;
                cpu += p * 15.0;
            }
            Kind::MemoryLeak => {
                mem += p * (99.0 - base_mem);
                cpu += p * 20.0;
            }
            Kind::LinkDegradation => {
                lat += p * p * 320.0;
                loss += p * p * 8.0;
            }
            Kind::HsmLoss => {
                hsm = r.unit() >= p * p * 0.6;
            }
        }
        let cpu = round1(cpu.clamp(0.0, 100.0));
        let mem = round1(mem.clamp(0.0, 100.0));
        let heat = round1(heat.clamp(-60.0, 150.0));
        let lat = round1(lat.max(0.0));
        let loss = round1(loss.clamp(0.0, 100.0));
        // DEGRADED is the corroborating signal blueprint 4.3 asks for: it comes late, when a
        // metric is past its alarm threshold, not at onset.
        let degraded = heat > 85.0 || mem > 95.0 || lat > 100.0 || loss > 5.0 || !hsm;
        let message = json!({
            "schema_version": "2.0.0",
            "timestamp_utc": timestamp(seed, t),
            "node_id": node_id,
            "region": "SIM-REGION",
            "status": if degraded { "DEGRADED" } else { "HEALTHY" },
            "metrics": {
                "cpu_utilization_pct": cpu,
                "memory_utilization_pct": mem,
                "thermal_c": if has_thermal { json!(heat) } else { Value::Null },
                "packet_loss_pct": loss,
                "backhaul_latency_ms": lat,
                "hsm_attestation_valid": hsm,
            },
            "predicted_failure_probability_1h": null,
        });
        let fails_within_1h = failure_s.is_some_and(|f| t < f && f - t <= HORIZON_S);
        samples.push(Sample {
            t_s: t,
            message,
            fails_within_1h,
        });
        t += SAMPLE_EVERY_S;
    }
    Run {
        seed,
        kind,
        node_id,
        onset_s,
        failure_s,
        samples,
    }
}
