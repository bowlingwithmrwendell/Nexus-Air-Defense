//! Edge health messages (N-10, #212; blueprint 3.2; the input to the FR-2.2 predictor).
//!
//! ```text
//!  EDGE  every HEALTH_INTERVAL ──► Sampler: CPU (/proc/stat), memory (/proc/meminfo),
//!                                  thermal (/sys/class/thermal, hottest zone or null),
//!                                  link loss and latency (link monitor), HSM attestation
//!        ──► system.health.v2 ──► Outbox (recorded locally, always)
//!                                   connected: sent now, oldest first
//!                                   isolated:  kept (72 h), sent on rejoin in order
//!  CORE  HealthReceiver::accept ── schema-valid? from a known node? newer than the last?
//!        refused → security.audit.v1 DENY; accepted → the predictor's input (Feature 3)
//! ```
//!
//! **Nothing is invented.** A value the node cannot measure is `null` (no thermal sensor, no
//! latency while the backhaul is down, no prediction before Feature 3), never a default.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use nexus_security::access::{audit_event, Decision, LoginRequest};
use serde_json::{json, Value};

/// How often each edge reports its health.
pub const HEALTH_INTERVAL: Duration = Duration::from_secs(10);
/// Longest an edge is expected to run cut off (Architecture 4.1). The outbox keeps this much.
pub const ISOLATION_WINDOW: Duration = Duration::from_secs(72 * 3600);
/// Bus subject for a node's health: `nad.health.<node id>`.
pub fn subject(node_id: &str) -> String {
    format!("nad.health.{node_id}")
}

/// One reading of the node, as measured. `None` = not measured (sent as null).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Reading {
    pub cpu_utilization_pct: f64,
    pub memory_utilization_pct: f64,
    pub thermal_c: Option<f64>,
    pub packet_loss_pct: f64,
    /// None while the backhaul is down: there is no round trip to measure.
    pub backhaul_latency_ms: Option<f64>,
    pub hsm_attestation_valid: bool,
}

/// Builds a `system.health.v2` message. The prediction is null until the core's FR-2.2
/// predictor exists (Feature 3); the edge never predicts its own failure.
pub fn health_v2(
    node_id: &str,
    region: &str,
    timestamp_utc: &str,
    status: &str,
    r: &Reading,
) -> Value {
    json!({
        "schema_version": "2.0.0",
        "timestamp_utc": timestamp_utc,
        "node_id": node_id,
        "region": region,
        "status": status,
        "metrics": {
            "cpu_utilization_pct": r.cpu_utilization_pct.clamp(0.0, 100.0),
            "memory_utilization_pct": r.memory_utilization_pct.clamp(0.0, 100.0),
            "thermal_c": r.thermal_c,
            "packet_loss_pct": r.packet_loss_pct.clamp(0.0, 100.0),
            "backhaul_latency_ms": r.backhaul_latency_ms.map(|l| l.max(0.0)),
            "hsm_attestation_valid": r.hsm_attestation_valid,
        },
        "predicted_failure_probability_1h": Value::Null,
    })
}

// ---- measuring the node (Linux) ------------------------------------------------------------

/// Reads CPU, memory and temperature from the Linux kernel's own files. CPU is the busy share
/// since the previous call, so the first call has nothing to compare and reports `None`.
#[derive(Debug)]
pub struct Sampler {
    proc_root: PathBuf,
    thermal_root: PathBuf,
    last_cpu: Option<(u64, u64)>,
}

impl Default for Sampler {
    fn default() -> Self {
        Self::at("/proc", "/sys/class/thermal")
    }
}

impl Sampler {
    /// A sampler reading from other directories (tests use fixture files).
    pub fn at(proc_root: impl Into<PathBuf>, thermal_root: impl Into<PathBuf>) -> Self {
        Self {
            proc_root: proc_root.into(),
            thermal_root: thermal_root.into(),
            last_cpu: None,
        }
    }

    /// Busy CPU % since the last call, or None on the first call or if /proc/stat is unreadable.
    pub fn cpu_pct(&mut self) -> Option<f64> {
        let text = std::fs::read_to_string(self.proc_root.join("stat")).ok()?;
        let (busy, total) = cpu_counters(&text)?;
        let pct = self.last_cpu.and_then(|(b0, t0)| {
            let (db, dt) = (busy.checked_sub(b0)?, total.checked_sub(t0)?);
            (dt > 0).then(|| 100.0 * db as f64 / dt as f64)
        });
        self.last_cpu = Some((busy, total));
        pct
    }

    /// Memory in use %, from MemTotal and MemAvailable.
    pub fn memory_pct(&self) -> Option<f64> {
        memory_pct(&std::fs::read_to_string(self.proc_root.join("meminfo")).ok()?)
    }

    /// The hottest thermal zone in °C, or None when the node has no readable sensor.
    pub fn thermal_c(&self) -> Option<f64> {
        let zones = std::fs::read_dir(&self.thermal_root).ok()?;
        zones
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("thermal_zone"))
            .filter_map(|e| read_millidegrees(&e.path().join("temp")))
            .filter(|c| (-60.0..=150.0).contains(c))
            .reduce(f64::max)
    }
}

fn read_millidegrees(path: &Path) -> Option<f64> {
    let v: i64 = std::fs::read_to_string(path).ok()?.trim().parse().ok()?;
    Some(v as f64 / 1000.0)
}

/// (busy, total) jiffies from the first `cpu ` line of /proc/stat. Idle and iowait are idle.
pub fn cpu_counters(stat: &str) -> Option<(u64, u64)> {
    let line = stat.lines().find(|l| l.starts_with("cpu "))?;
    let v: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .map(|x| x.parse().ok())
        .collect::<Option<_>>()?;
    if v.len() < 4 {
        return None;
    }
    // user nice system idle iowait irq softirq steal (guest is already counted in user).
    let total: u64 = v.iter().take(8).sum();
    let idle = v[3] + v.get(4).copied().unwrap_or(0);
    Some((total - idle, total))
}

/// Memory in use % from /proc/meminfo.
pub fn memory_pct(meminfo: &str) -> Option<f64> {
    let field = |name: &str| -> Option<f64> {
        meminfo
            .lines()
            .find(|l| l.starts_with(name))?
            .split_whitespace()
            .nth(1)?
            .parse()
            .ok()
    };
    let (total, avail) = (field("MemTotal:")?, field("MemAvailable:")?);
    (total > 0.0).then(|| (100.0 * (total - avail) / total).clamp(0.0, 100.0))
}

// ---- the edge's outbox -----------------------------------------------------------------------

/// Every health message the edge makes, kept locally. While connected they go out at once;
/// while isolated they wait and go out on rejoin, oldest first, none lost or doubled.
#[derive(Debug)]
pub struct Outbox {
    unsent: VecDeque<Value>,
    capacity: usize,
    recorded: u64,
    sent: u64,
    dropped_oldest: u64,
}

impl Outbox {
    /// Keeps up to `window / interval` unsent messages (72 h at 10 s = 25,920).
    pub fn new(interval: Duration, window: Duration) -> Self {
        let capacity = (window.as_millis() / interval.as_millis().max(1)).max(1) as usize;
        Self {
            unsent: VecDeque::new(),
            capacity,
            recorded: 0,
            sent: 0,
            dropped_oldest: 0,
        }
    }

    /// Records a message. If the edge has been cut off for longer than the window, the oldest
    /// unsent one gives way (counted, never silent).
    pub fn record(&mut self, msg: Value) {
        if self.unsent.len() == self.capacity {
            self.unsent.pop_front();
            self.dropped_oldest += 1;
        }
        self.unsent.push_back(msg);
        self.recorded += 1;
    }

    /// Sends what is waiting, oldest first, while `send` succeeds. Stops at the first failure
    /// and keeps that message and everything after it. Returns how many went out.
    pub fn flush(&mut self, send: &mut dyn FnMut(&Value) -> bool) -> usize {
        let mut n = 0;
        while let Some(m) = self.unsent.front() {
            if !send(m) {
                break;
            }
            self.unsent.pop_front();
            self.sent += 1;
            n += 1;
        }
        n
    }

    pub fn waiting(&self) -> usize {
        self.unsent.len()
    }

    /// (recorded, sent, waiting, dropped because older than the window)
    pub fn counts(&self) -> (u64, u64, usize, u64) {
        (
            self.recorded,
            self.sent,
            self.unsent.len(),
            self.dropped_oldest,
        )
    }
}

// ---- the core's check ------------------------------------------------------------------------

/// Why the core refused a health message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthRefusal {
    NotJson,
    /// Not a valid `system.health.v2` message (`field` names what is wrong).
    Invalid(&'static str),
    UnknownNode,
    /// Not newer than the last accepted message from that node (replay or reordering).
    NotNewer,
}

impl HealthRefusal {
    pub fn indicator(&self) -> &'static str {
        match self {
            Self::NotJson | Self::Invalid(_) => "HEALTH_MESSAGE_INVALID",
            Self::UnknownNode => "HEALTH_UNKNOWN_NODE",
            Self::NotNewer => "HEALTH_NOT_NEWER",
        }
    }
}

/// Checks a message against `system.health.v2`: every field, type, range and enum, and no
/// extra fields. Returns the name of the first thing that is wrong.
pub fn validate_v2(v: &Value) -> Result<(), &'static str> {
    let o = v.as_object().ok_or("message")?;
    const TOP: [&str; 7] = [
        "schema_version",
        "timestamp_utc",
        "node_id",
        "region",
        "status",
        "metrics",
        "predicted_failure_probability_1h",
    ];
    if o.len() != TOP.len() || TOP.iter().any(|k| !o.contains_key(*k)) {
        return Err("fields");
    }
    if o["schema_version"] != "2.0.0" {
        return Err("schema_version");
    }
    if !o["timestamp_utc"].as_str().is_some_and(is_rfc3339_utc) {
        return Err("timestamp_utc");
    }
    for k in ["node_id", "region"] {
        if !o[k].as_str().is_some_and(|s| !s.is_empty()) {
            return Err(if k == "node_id" { "node_id" } else { "region" });
        }
    }
    if !matches!(
        o["status"].as_str(),
        Some("HEALTHY" | "DEGRADED" | "ISOLATED" | "FAILOVER_ACTIVE")
    ) {
        return Err("status");
    }
    let m = o["metrics"].as_object().ok_or("metrics")?;
    const METRICS: [&str; 6] = [
        "cpu_utilization_pct",
        "memory_utilization_pct",
        "thermal_c",
        "packet_loss_pct",
        "backhaul_latency_ms",
        "hsm_attestation_valid",
    ];
    if m.len() != METRICS.len() || METRICS.iter().any(|k| !m.contains_key(*k)) {
        return Err("metrics");
    }
    let range = |v: &Value, lo: f64, hi: f64| v.as_f64().is_some_and(|x| (lo..=hi).contains(&x));
    if !range(&m["cpu_utilization_pct"], 0.0, 100.0) {
        return Err("cpu_utilization_pct");
    }
    if !range(&m["memory_utilization_pct"], 0.0, 100.0) {
        return Err("memory_utilization_pct");
    }
    if !(m["thermal_c"].is_null() || range(&m["thermal_c"], -60.0, 150.0)) {
        return Err("thermal_c");
    }
    if !range(&m["packet_loss_pct"], 0.0, 100.0) {
        return Err("packet_loss_pct");
    }
    if !(m["backhaul_latency_ms"].is_null() || range(&m["backhaul_latency_ms"], 0.0, f64::MAX)) {
        return Err("backhaul_latency_ms");
    }
    if !m["hsm_attestation_valid"].is_boolean() {
        return Err("hsm_attestation_valid");
    }
    let p = &o["predicted_failure_probability_1h"];
    if !(p.is_null() || range(p, 0.0, 1.0)) {
        return Err("predicted_failure_probability_1h");
    }
    Ok(())
}

/// `YYYY-MM-DDTHH:MM:SS[.fff…]Z`, the form every node sends.
fn is_rfc3339_utc(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 || !s.ends_with('Z') {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    let ok = digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && b[10] == b'T'
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19);
    let frac = &b[19..b.len() - 1];
    ok && (frac.is_empty()
        || (frac[0] == b'.' && frac.len() > 1 && frac[1..].iter().all(u8::is_ascii_digit)))
}

/// The core's side: accepts valid messages from known nodes, in order; refuses and audits
/// everything else.
#[derive(Debug, Default)]
pub struct HealthReceiver {
    last: HashMap<String, String>,
    accepted: u64,
}

impl HealthReceiver {
    /// Knows `node_id` (in the field: from the node register; here, from configuration).
    pub fn know(&mut self, node_id: &str) {
        self.last.entry(node_id.to_string()).or_default();
    }

    pub fn accepted(&self) -> u64 {
        self.accepted
    }

    /// Checks one message as it came off the bus.
    pub fn accept(
        &mut self,
        bytes: &[u8],
        now: SystemTime,
        audit: &mut dyn FnMut(Value),
    ) -> Result<Value, HealthRefusal> {
        let r = self.check(bytes);
        match &r {
            Ok(_) => self.accepted += 1,
            Err(why) => {
                let claimed = serde_json::from_slice::<Value>(bytes)
                    .ok()
                    .and_then(|v| v["node_id"].as_str().map(str::to_string))
                    .filter(|n| n.len() <= 64 && n.chars().all(|c| c.is_ascii_graphic()))
                    .unwrap_or_else(|| "unknown".into());
                let detail = match why {
                    HealthRefusal::Invalid(f) => format!("MESSAGE_DROPPED field={f}"),
                    _ => "MESSAGE_DROPPED".into(),
                };
                audit(audit_event(
                    &LoginRequest {
                        principal: format!("node:{claimed}"),
                        role: "EDGE_NODE".into(),
                        local: false,
                        device_fingerprint: claimed.clone(),
                        source_ip: "bus".into(),
                    },
                    "HEALTH_MESSAGE_RECEIVE",
                    "system.health.v2",
                    Decision::Deny,
                    &[why.indicator()],
                    &detail,
                    now,
                ));
            }
        }
        r
    }

    fn check(&mut self, bytes: &[u8]) -> Result<Value, HealthRefusal> {
        let v: Value = serde_json::from_slice(bytes).map_err(|_| HealthRefusal::NotJson)?;
        validate_v2(&v).map_err(HealthRefusal::Invalid)?;
        let node = v["node_id"].as_str().expect("validated");
        let ts = v["timestamp_utc"].as_str().expect("validated");
        let last = self.last.get_mut(node).ok_or(HealthRefusal::UnknownNode)?;
        // Same format from every node, so text order is time order.
        if !last.is_empty() && ts <= last.as_str() {
            return Err(HealthRefusal::NotNewer);
        }
        *last = ts.to_string();
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_counts_idle_and_iowait_as_idle() {
        let a = "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 1 2 3 4\n";
        assert_eq!(cpu_counters(a), Some((200, 1000)));
        assert_eq!(cpu_counters("intr 1 2"), None);
        assert_eq!(cpu_counters("cpu  1 2"), None);
        assert_eq!(cpu_counters("cpu  a b c d"), None);
    }

    #[test]
    fn memory_in_use_from_meminfo() {
        let m = "MemTotal:       1000 kB\nMemFree:  100 kB\nMemAvailable:    250 kB\n";
        assert_eq!(memory_pct(m), Some(75.0));
        assert_eq!(memory_pct("MemTotal: 1000 kB\n"), None);
        assert_eq!(memory_pct("MemTotal: 0 kB\nMemAvailable: 0 kB\n"), None);
    }

    #[test]
    fn timestamps_must_be_utc_rfc3339() {
        assert!(is_rfc3339_utc("2026-11-26T12:00:00.123Z"));
        assert!(is_rfc3339_utc("2026-11-26T12:00:00Z"));
        for bad in [
            "2026-11-26T12:00:00",
            "2026-11-26 12:00:00Z",
            "2026-11-26T12:00:00+01:00",
            "2026-11-26T12:00:00.Z",
            "yesterday",
        ] {
            assert!(!is_rfc3339_utc(bad), "{bad}");
        }
    }

    #[test]
    fn the_hand_check_lists_match_the_schema_file() {
        let s = nexus_schemas::schema("system.health.v2").unwrap();
        let req = |v: &Value| {
            let mut r: Vec<String> = v["required"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_string())
                .collect();
            r.sort();
            r
        };
        let mut top = vec![
            "schema_version",
            "timestamp_utc",
            "node_id",
            "region",
            "status",
            "metrics",
            "predicted_failure_probability_1h",
        ];
        top.sort();
        assert_eq!(req(&s), top);
        let mut m = vec![
            "cpu_utilization_pct",
            "memory_utilization_pct",
            "thermal_c",
            "packet_loss_pct",
            "backhaul_latency_ms",
            "hsm_attestation_valid",
        ];
        m.sort();
        assert_eq!(req(&s["properties"]["metrics"]), m);
    }
}
