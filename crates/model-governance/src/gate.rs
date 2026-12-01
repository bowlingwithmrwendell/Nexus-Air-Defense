//! Failover-relevant predictions: logged, explained, and gated by the sustained-evaluation rule
//! of blueprint 4.3 (G-5 task #319).
//!
//! > predicted critical failure score > 0.85 from predictive analytics, sustained for 3
//! > consecutive evaluations spanning at least 30 s and corroborated by an independent health
//! > signal … A failure score alone never triggers failover: an uncorroborated score raises a
//! > Caution alert with a single-action "Fail over now" control for the operator.

use std::collections::BTreeMap;

use serde_json::{json, Value};

/// The rule's numbers (blueprint 4.3).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rule {
    pub threshold: f64,
    pub evaluations: usize,
    pub span_ms: u64,
}

impl Rule {
    pub const BLUEPRINT: Rule = Rule {
        threshold: 0.85,
        evaluations: 3,
        span_ms: 30_000,
    };
}

/// One evaluation, as it is logged: which model and version, its inputs, its score.
#[derive(Debug, Clone, PartialEq)]
pub struct Evaluation {
    pub at_ms: u64,
    /// The node the score is about, e.g. `CORE-01`.
    pub subject: String,
    pub model: String,
    pub version: String,
    /// The inputs the model saw, by name (CPU %, link latency ms…).
    pub inputs: BTreeMap<String, f64>,
    /// How much each input pushed the score up, by name (from the model). Used to explain.
    pub contributions: BTreeMap<String, f64>,
    pub score: f64,
    /// An independent health signal agrees: DEGRADED status or a metric past its alarm level.
    /// `Some(what)` names it; `None` means nothing corroborates the score.
    pub corroborated_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum GateDecision {
    /// Below the threshold, or not yet sustained.
    NoAction,
    /// Sustained but not corroborated: a Caution with "Fail over now" for the operator.
    Caution,
    /// Sustained and corroborated: failover recommended.
    RecommendFailover,
}

impl GateDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            GateDecision::NoAction => "NO_ACTION",
            GateDecision::Caution => "CAUTION_FAIL_OVER_NOW",
            GateDecision::RecommendFailover => "RECOMMEND_FAILOVER",
        }
    }
}

/// Applies the rule to one subject's scores and logs every evaluation.
#[derive(Debug, Clone)]
pub struct FailoverGate {
    rule: Rule,
    /// Scores above the threshold in a row (time, score); cleared by any score at or below it.
    run: Vec<(u64, f64)>,
}

impl FailoverGate {
    pub fn new(rule: Rule) -> Self {
        Self {
            rule,
            run: Vec::new(),
        }
    }

    /// Decides, and returns the log record for this evaluation: model, version, inputs, score,
    /// the decision and its plain-language explanation. Every evaluation is logged, including
    /// the ones that do nothing, so a later failover can be traced back step by step.
    pub fn evaluate(&mut self, e: &Evaluation) -> (GateDecision, Value) {
        let r = self.rule;
        if e.score.is_nan() || e.score <= r.threshold {
            self.run.clear();
        } else {
            self.run.push((e.at_ms, e.score));
        }
        // Blueprint 4.3: at least 3 consecutive evaluations above the threshold, and the run of
        // them spans at least 30 s. The span is measured over the whole unbroken run (PM-6 fix:
        // measuring only the last 3 never held at the 10 s health cadence, where 3 scores span
        // 20 s).
        let sustained =
            self.run.len() >= r.evaluations && e.at_ms.saturating_sub(self.run[0].0) >= r.span_ms;
        let decision = match (sustained, &e.corroborated_by) {
            (false, _) => GateDecision::NoAction,
            (true, None) => GateDecision::Caution,
            (true, Some(_)) => GateDecision::RecommendFailover,
        };
        let text = explain(e, &decision, &self.run, r);
        let record = json!({
            "kind": "failover_prediction",
            "at_ms": e.at_ms,
            "subject": e.subject,
            "model": e.model,
            "model_version": e.version,
            "inputs": e.inputs,
            "contributions": e.contributions,
            "score": e.score,
            "threshold": r.threshold,
            "above_threshold_in_a_row": self.run.len(),
            "corroborated_by": e.corroborated_by,
            "decision": decision.as_str(),
            "explanation": text,
        });
        (decision, record)
    }
}

fn pct(x: f64) -> String {
    format!("{:.0}%", x * 100.0)
}

/// Plain language for an operator: what the model says, why, and what happens next.
pub fn explain(e: &Evaluation, d: &GateDecision, run: &[(u64, f64)], r: Rule) -> String {
    let mut top: Vec<(&String, &f64)> = e.contributions.iter().filter(|(_, v)| **v > 0.0).collect();
    top.sort_by(|a, b| b.1.total_cmp(a.1).then_with(|| a.0.cmp(b.0)));
    let because = if top.is_empty() {
        String::new()
    } else {
        let names: Vec<String> = top
            .iter()
            .take(3)
            .map(|(k, _)| match e.inputs.get(*k) {
                Some(v) => format!("{k} {v}"),
                None => (*k).clone(),
            })
            .collect();
        format!(", mainly because of {}", names.join(", "))
    };
    let head = format!(
        "{} failure risk {} in the next hour{because} (model {} {})",
        e.subject,
        pct(e.score),
        e.model,
        e.version
    );
    match d {
        GateDecision::NoAction if e.score.is_nan() || e.score <= r.threshold => {
            format!("{head}. Below the {} threshold: no action.", pct(r.threshold))
        }
        GateDecision::NoAction => format!(
            "{head}. Above {} for {} of {} checks needed over at least {} s: watching, no action yet.",
            pct(r.threshold),
            run.len(),
            r.evaluations,
            r.span_ms / 1000
        ),
        GateDecision::Caution => format!(
            "{head}. Above {} for {} checks, but no other health signal agrees. Failover is \
             not automatic: use \"Fail over now\" if you judge it necessary.",
            pct(r.threshold),
            run.len()
        ),
        GateDecision::RecommendFailover => format!(
            "{head}. Above {} for {} checks and confirmed by {}: failover recommended.",
            pct(r.threshold),
            run.len(),
            e.corroborated_by.as_deref().unwrap_or_default()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval(at_ms: u64, score: f64, corroborated: Option<&str>) -> Evaluation {
        Evaluation {
            at_ms,
            subject: "CORE-01".into(),
            model: "core-health-forecast".into(),
            version: "1.0.0".into(),
            inputs: BTreeMap::from([
                ("cpu_pct".into(), 97.0),
                ("link_latency_ms".into(), 240.0),
                ("memory_pct".into(), 61.0),
                ("thermal_c".into(), 88.0),
            ]),
            contributions: BTreeMap::from([
                ("cpu_pct".into(), 0.31),
                ("link_latency_ms".into(), 0.22),
                ("memory_pct".into(), -0.02),
                ("thermal_c".into(), 0.18),
            ]),
            score,
            corroborated_by: corroborated.map(str::to_string),
        }
    }

    fn run(gate: &mut FailoverGate, evals: &[Evaluation]) -> Vec<GateDecision> {
        evals.iter().map(|e| gate.evaluate(e).0).collect()
    }

    #[test]
    fn three_sustained_corroborated_scores_over_30_s_recommend_failover() {
        let mut g = FailoverGate::new(Rule::BLUEPRINT);
        let d = run(
            &mut g,
            &[
                eval(0, 0.91, Some("DEGRADED")),
                eval(15_000, 0.92, Some("DEGRADED")),
                eval(30_000, 0.93, Some("DEGRADED")),
            ],
        );
        use GateDecision::*;
        assert_eq!(d, vec![NoAction, NoAction, RecommendFailover]);
    }

    #[test]
    fn a_score_alone_never_triggers_failover_it_raises_a_caution() {
        let mut g = FailoverGate::new(Rule::BLUEPRINT);
        let d = run(
            &mut g,
            &[
                eval(0, 0.99, None),
                eval(15_000, 0.99, None),
                eval(30_000, 0.99, None),
            ],
        );
        assert_eq!(d[2], GateDecision::Caution);
        let (_, rec) = g.evaluate(&eval(45_000, 0.99, None));
        assert_eq!(rec["decision"], "CAUTION_FAIL_OVER_NOW");
        assert!(rec["explanation"]
            .as_str()
            .unwrap()
            .contains("Fail over now"));
    }

    #[test]
    fn not_sustained_means_no_action() {
        use GateDecision::*;
        let c = Some("DEGRADED");
        // Three in a row, but within 20 s: not long enough.
        let mut g = FailoverGate::new(Rule::BLUEPRINT);
        assert_eq!(
            run(
                &mut g,
                &[eval(0, 0.9, c), eval(10_000, 0.9, c), eval(20_000, 0.9, c)]
            )[2],
            NoAction
        );
        // At the 10 s health cadence: the 4th score in a row is 30 s after the first (PM-6).
        let mut g = FailoverGate::new(Rule::BLUEPRINT);
        let ten: Vec<Evaluation> = (0..4).map(|k| eval(k * 10_000, 0.9, c)).collect();
        assert_eq!(
            run(&mut g, &ten),
            vec![NoAction, NoAction, NoAction, RecommendFailover]
        );
        // One dip at the threshold resets the count (> 0.85, not ≥).
        let mut g = FailoverGate::new(Rule::BLUEPRINT);
        let d = run(
            &mut g,
            &[
                eval(0, 0.9, c),
                eval(15_000, 0.85, c),
                eval(30_000, 0.9, c),
                eval(45_000, 0.9, c),
            ],
        );
        assert_eq!(d, vec![NoAction, NoAction, NoAction, NoAction]);
        // A missing score (NaN) also resets it.
        let mut g = FailoverGate::new(Rule::BLUEPRINT);
        let d = run(
            &mut g,
            &[
                eval(0, 0.9, c),
                eval(15_000, f64::NAN, c),
                eval(30_000, 0.9, c),
            ],
        );
        assert_eq!(d[2], NoAction);
    }

    #[test]
    fn every_evaluation_is_logged_with_its_model_inputs_and_score() {
        let mut g = FailoverGate::new(Rule::BLUEPRINT);
        let (_, rec) = g.evaluate(&eval(0, 0.40, None));
        assert_eq!(rec["kind"], "failover_prediction");
        assert_eq!(rec["model"], "core-health-forecast");
        assert_eq!(rec["model_version"], "1.0.0");
        assert_eq!(rec["inputs"]["cpu_pct"], 97.0);
        assert_eq!(rec["score"], 0.40);
        assert_eq!(rec["threshold"], 0.85);
        assert_eq!(rec["decision"], "NO_ACTION");
    }

    #[test]
    fn the_explanation_is_plain_language_with_the_main_reasons() {
        let mut g = FailoverGate::new(Rule::BLUEPRINT);
        for t in [0, 15_000] {
            g.evaluate(&eval(t, 0.91, Some("DEGRADED status")));
        }
        let (_, rec) = g.evaluate(&eval(30_000, 0.91, Some("DEGRADED status")));
        assert_eq!(
            rec["explanation"],
            "CORE-01 failure risk 91% in the next hour, mainly because of cpu_pct 97, \
             link_latency_ms 240, thermal_c 88 (model core-health-forecast 1.0.0). Above 85% for \
             3 checks and confirmed by DEGRADED status: failover recommended."
        );
        let mut g = FailoverGate::new(Rule::BLUEPRINT);
        let (_, low) = g.evaluate(&eval(0, 0.20, None));
        assert!(low["explanation"]
            .as_str()
            .unwrap()
            .ends_with("Below the 85% threshold: no action."));
        let (_, one) = g.evaluate(&eval(1_000, 0.95, None));
        assert!(
            one["explanation"]
                .as_str()
                .unwrap()
                .contains("1 of 3 checks"),
            "{one}"
        );
    }
}
