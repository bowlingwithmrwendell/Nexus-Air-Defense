//! PM-6 (FR-2.2, blueprint 4.3): health inference at the core.
//!
//! ```text
//!  system.health.v2 from a node ──► Forecaster (last 15 min of that node) ──► 23 features
//!     ──► p = sigmoid(w · (x − mean) / scale + b)            (core-health-forecast weights)
//!     ──► message gets predicted_failure_probability_1h = p
//!     ──► FailoverGate (G-5): > 0.85 for 3 evaluations over ≥ 30 s
//!            corroborated (DEGRADED or a metric past its alarm level) ─► RECOMMEND_FAILOVER
//!            not corroborated ─────────────────────────────────────────► CAUTION "Fail over now"
//!     every evaluation logged with inputs, contributions and a plain-language explanation
//! ```
//!
//! The features are the ones specified in `tools/health-model/features.py` (PM-5); a test runs
//! PM-5's fixtures through this code and requires the same features and score. The weight file
//! is used only if its SHA-256 is the approved digest (G-5 registry): a different file is
//! refused, never used "for now".

use std::collections::{BTreeMap, HashMap, VecDeque};

use nexus_model_governance::{Evaluation, FailoverGate, GateDecision, Rule};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Messages of history the model needs: 15 min at one every 10 s.
pub const HISTORY: usize = 90;
const RECENT: usize = 30;
const METRICS: [(&str, &str); 5] = [
    ("cpu", "cpu_utilization_pct"),
    ("memory", "memory_utilization_pct"),
    ("thermal", "thermal_c"),
    ("latency", "backhaul_latency_ms"),
    ("loss", "packet_loss_pct"),
];
/// Alarm levels that count as an independent health signal (blueprint 4.3 "a metric past its
/// alarm threshold"). The same levels at which the edge reports DEGRADED.
pub const ALARMS: [(&str, &str, f64); 4] = [
    ("thermal_c", "above", 85.0),
    ("memory_utilization_pct", "above", 95.0),
    ("backhaul_latency_ms", "above", 100.0),
    ("packet_loss_pct", "above", 5.0),
];

/// Why a weight file was not used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// Its SHA-256 is not the approved one.
    DigestMismatch { found: String },
    /// Not the expected model, or the arrays do not line up with the features.
    Malformed(String),
}

impl LoadError {
    pub fn code(&self) -> &'static str {
        match self {
            LoadError::DigestMismatch { .. } => "MODEL_DIGEST_MISMATCH",
            LoadError::Malformed(_) => "MODEL_MALFORMED",
        }
    }
}

/// The loaded model.
#[derive(Debug, Clone, PartialEq)]
pub struct Model {
    pub name: String,
    pub version: String,
    pub features: Vec<String>,
    mean: Vec<f64>,
    scale: Vec<f64>,
    weights: Vec<f64>,
    bias: f64,
    pub threshold: f64,
    pub sha256: String,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The feature names, in order (PM-5 `features.py`).
pub fn feature_names() -> Vec<String> {
    let mut n: Vec<String> = METRICS
        .iter()
        .flat_map(|(m, _)| {
            ["mean_5m", "max_5m", "mean_15m", "slope_15m"]
                .iter()
                .map(move |k| format!("{m}_{k}"))
        })
        .collect();
    n.extend(["has_thermal", "hsm_fail_frac_15m", "degraded_frac_5m"].map(String::from));
    n
}

impl Model {
    /// Loads `bytes` only if their SHA-256 is `approved_sha256` (lower-case hex).
    pub fn load(bytes: &[u8], approved_sha256: &str) -> Result<Model, LoadError> {
        let found = hex(&Sha256::digest(bytes));
        if found != approved_sha256.to_ascii_lowercase() {
            return Err(LoadError::DigestMismatch { found });
        }
        let v: Value =
            serde_json::from_slice(bytes).map_err(|e| LoadError::Malformed(e.to_string()))?;
        let arr = |k: &str| -> Result<Vec<f64>, LoadError> {
            v[k].as_array()
                .ok_or_else(|| LoadError::Malformed(format!("{k} missing")))?
                .iter()
                .map(|x| {
                    x.as_f64()
                        .ok_or_else(|| LoadError::Malformed(format!("{k} not numbers")))
                })
                .collect()
        };
        let features: Vec<String> = v["features"]
            .as_array()
            .ok_or_else(|| LoadError::Malformed("features missing".into()))?
            .iter()
            .filter_map(|f| f.as_str().map(String::from))
            .collect();
        if features != feature_names() {
            return Err(LoadError::Malformed(
                "features differ from this code's features".into(),
            ));
        }
        if v["history_messages"].as_u64() != Some(HISTORY as u64) {
            return Err(LoadError::Malformed("history differs".into()));
        }
        let (mean, scale, weights) = (arr("mean")?, arr("scale")?, arr("weights")?);
        let n = features.len();
        if mean.len() != n || scale.len() != n || weights.len() != n {
            return Err(LoadError::Malformed("array lengths".into()));
        }
        if scale.iter().any(|s| *s == 0.0 || !s.is_finite()) {
            return Err(LoadError::Malformed("scale".into()));
        }
        Ok(Model {
            name: v["model"].as_str().unwrap_or_default().into(),
            version: v["version"].as_str().unwrap_or_default().into(),
            features,
            mean,
            scale,
            weights,
            bias: v["bias"]
                .as_f64()
                .ok_or_else(|| LoadError::Malformed("bias".into()))?,
            threshold: v["threshold"].as_f64().unwrap_or(Rule::BLUEPRINT.threshold),
            sha256: found,
        })
    }

    /// Score and per-feature contributions (weight × standardised value).
    pub fn score(&self, x: &[f64]) -> (f64, Vec<f64>) {
        let contrib: Vec<f64> = (0..x.len())
            .map(|i| self.weights[i] * (x[i] - self.mean[i]) / self.scale[i])
            .collect();
        let z = self.bias + contrib.iter().sum::<f64>();
        (1.0 / (1.0 + (-z).exp()), contrib)
    }
}

/// One node's recent messages, as numbers.
#[derive(Debug, Clone, Default)]
struct Window {
    metrics: [VecDeque<f64>; 5],
    has_thermal: VecDeque<f64>,
    hsm_fail: VecDeque<f64>,
    degraded: VecDeque<f64>,
}

fn push(q: &mut VecDeque<f64>, v: f64) {
    q.push_back(v);
    if q.len() > HISTORY {
        q.pop_front();
    }
}

impl Window {
    fn observe(&mut self, msg: &Value) {
        let m = &msg["metrics"];
        for (i, (_, key)) in METRICS.iter().enumerate() {
            push(&mut self.metrics[i], m[*key].as_f64().unwrap_or(0.0));
        }
        push(
            &mut self.has_thermal,
            !m["thermal_c"].is_null() as u8 as f64,
        );
        push(
            &mut self.hsm_fail,
            (m["hsm_attestation_valid"] != Value::Bool(true)) as u8 as f64,
        );
        push(
            &mut self.degraded,
            (msg["status"] == "DEGRADED") as u8 as f64,
        );
    }

    fn full(&self) -> bool {
        self.degraded.len() == HISTORY
    }

    /// The 23 features of PM-5, or `None` without 15 min of history.
    fn features(&self) -> Option<Vec<f64>> {
        if !self.full() {
            return None;
        }
        let mean = |it: &mut dyn Iterator<Item = f64>, n: usize| it.sum::<f64>() / n as f64;
        let mut out = Vec::with_capacity(23);
        for q in &self.metrics {
            let recent = q.range(HISTORY - RECENT..);
            let m5 = mean(&mut recent.clone().copied(), RECENT);
            let max5 = recent.copied().fold(f64::NEG_INFINITY, f64::max);
            let m15 = mean(&mut q.iter().copied(), HISTORY);
            // Least squares over the 90 points, x in minutes, centred (as features.py).
            let (mut sxy, mut sxx) = (0.0, 0.0);
            for (k, v) in q.iter().enumerate() {
                let x = (k as f64 - (HISTORY as f64 - 1.0) / 2.0) * (10.0 / 60.0);
                sxy += x * (v - m15);
                sxx += x * x;
            }
            out.extend([m5, max5, m15, sxy / sxx]);
        }
        out.push(*self.has_thermal.back().expect("full"));
        out.push(mean(&mut self.hsm_fail.iter().copied(), HISTORY));
        out.push(mean(
            &mut self.degraded.range(HISTORY - RECENT..).copied(),
            RECENT,
        ));
        Some(out)
    }
}

/// An independent health signal in this message, named for the log; `None` if there is none.
pub fn corroboration(msg: &Value) -> Option<String> {
    if msg["status"] == "DEGRADED" {
        return Some("status DEGRADED".into());
    }
    let m = &msg["metrics"];
    if m["hsm_attestation_valid"] == Value::Bool(false) {
        return Some("hsm_attestation_valid false".into());
    }
    ALARMS.iter().find_map(|(k, _, level)| {
        m[*k]
            .as_f64()
            .filter(|v| v > level)
            .map(|v| format!("{k} {v} above {level}"))
    })
}

/// What one health message led to.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    /// The message with `predicted_failure_probability_1h` filled in (null without a score).
    pub message: Value,
    pub score: Option<f64>,
    pub decision: GateDecision,
    /// The gate's log record (model, version, inputs, contributions, score, decision,
    /// explanation); `None` while there is not enough history to score.
    pub record: Option<Value>,
}

/// Every node's window and gate.
#[derive(Debug, Clone)]
pub struct CoreHealth {
    model: Model,
    nodes: HashMap<String, (Window, FailoverGate)>,
}

impl CoreHealth {
    pub fn new(model: Model) -> Self {
        Self {
            model,
            nodes: HashMap::new(),
        }
    }

    pub fn model(&self) -> &Model {
        &self.model
    }

    /// One accepted (already validated) `system.health.v2` message, at core time `now_ms`.
    pub fn observe(&mut self, msg: &Value, now_ms: u64) -> Outcome {
        let node = msg["node_id"].as_str().unwrap_or_default().to_string();
        let rule = Rule {
            threshold: self.model.threshold,
            ..Rule::BLUEPRINT
        };
        let (w, gate) = self
            .nodes
            .entry(node.clone())
            .or_insert_with(|| (Window::default(), FailoverGate::new(rule)));
        w.observe(msg);
        let mut message = msg.clone();
        let Some(x) = w.features() else {
            return Outcome {
                message,
                score: None,
                decision: GateDecision::NoAction,
                record: None,
            };
        };
        let (p, contrib) = self.model.score(&x);
        message["predicted_failure_probability_1h"] = serde_json::json!(p);
        let names = &self.model.features;
        let inputs: BTreeMap<String, f64> = names.iter().cloned().zip(x.iter().copied()).collect();
        let contributions: BTreeMap<String, f64> =
            names.iter().cloned().zip(contrib.iter().copied()).collect();
        let (decision, record) = gate.evaluate(&Evaluation {
            at_ms: now_ms,
            subject: node,
            model: self.model.name.clone(),
            version: self.model.version.clone(),
            inputs,
            contributions,
            score: p,
            corroborated_by: corroboration(msg),
        });
        Outcome {
            message,
            score: Some(p),
            decision,
            record: Some(record),
        }
    }
}
