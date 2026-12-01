//! PM-6: the core's health inference matches PM-5, uses only the approved weight file, and
//! drives the blueprint 4.3 gate. Synthetic data only (G-4).

use nexus_health_forecast::{corroboration, feature_names, CoreHealth, LoadError, Model, HISTORY};
use nexus_health_sim::{run, Kind, HELD_OUT};
use nexus_model_governance::GateDecision;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../models/core-health-forecast/1.0.0"
);
/// The digest on the model card (docs/ai-governance/model-cards.md).
const APPROVED: &str = "d78e1cd4fe2491cde39f1e6707195b8f1d5ded4b7efc54a5f5116cd87d1b81f8";

fn weights() -> Vec<u8> {
    std::fs::read(format!("{DIR}/weights.json")).unwrap()
}

fn model() -> Model {
    Model::load(&weights(), APPROVED).unwrap()
}

fn sha(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

#[test]
fn the_rust_features_and_score_are_pm5s_to_the_last_digit() {
    let fixtures: Vec<Value> =
        serde_json::from_str(&std::fs::read_to_string(format!("{DIR}/fixtures.json")).unwrap())
            .unwrap();
    assert!(fixtures.len() >= 20);
    for f in &fixtures {
        let mut core = CoreHealth::new(model());
        let msgs = f["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), HISTORY);
        let mut last = None;
        for (k, m) in msgs.iter().enumerate() {
            last = Some(core.observe(m, k as u64 * 10_000));
        }
        let out = last.unwrap();
        let rec = out.record.expect("scored with 15 min of history");
        for (i, name) in feature_names().iter().enumerate() {
            let want = f["features"][i].as_f64().unwrap();
            let got = rec["inputs"][name].as_f64().unwrap();
            assert!(
                (got - want).abs() <= 1e-9 * want.abs().max(1.0),
                "{name}: {got} vs {want}"
            );
        }
        let want = f["score"].as_f64().unwrap();
        let got = out.score.unwrap();
        assert!(
            (got - want).abs() < 1e-12,
            "seed {}: {got} vs {want}",
            f["seed"]
        );
    }
}

#[test]
fn only_the_approved_weight_file_is_used() {
    assert_eq!(sha(&weights()), APPROVED);
    let mut tampered = weights();
    let at = tampered.iter().position(|b| b.is_ascii_digit()).unwrap();
    tampered[at] = if tampered[at] == b'9' {
        b'8'
    } else {
        tampered[at] + 1
    };
    match Model::load(&tampered, APPROVED) {
        Err(e @ LoadError::DigestMismatch { .. }) => assert_eq!(e.code(), "MODEL_DIGEST_MISMATCH"),
        other => panic!("tampered file was not refused: {other:?}"),
    }
    // A well-formed file with the wrong features is refused even when its digest is approved.
    let mut v: Value = serde_json::from_slice(&weights()).unwrap();
    v["features"][0] = json!("something_else");
    let other = v.to_string().into_bytes();
    assert!(matches!(
        Model::load(&other, &sha(&other)),
        Err(LoadError::Malformed(_))
    ));
}

#[test]
fn no_score_and_a_null_prediction_until_15_minutes_of_history() {
    let r = run(*HELD_OUT.start());
    let mut core = CoreHealth::new(model());
    for (k, s) in r.samples.iter().take(HISTORY).enumerate() {
        let out = core.observe(&s.message, s.t_s * 1000);
        if k + 1 < HISTORY {
            assert!(out.score.is_none() && out.record.is_none());
            assert!(out.message["predicted_failure_probability_1h"].is_null());
        } else {
            let p = out.message["predicted_failure_probability_1h"]
                .as_f64()
                .unwrap();
            assert!((0.0..=1.0).contains(&p));
            nexus_health_sim_check(&out.message);
        }
    }
}

fn nexus_health_sim_check(msg: &Value) {
    // The filled message is still valid system.health.v2.
    assert_eq!(msg["schema_version"], "2.0.0");
    let p = msg["predicted_failure_probability_1h"].as_f64().unwrap();
    assert!((0.0..=1.0).contains(&p));
}

/// (time s, decision, gate record) per message.
type Trace = Vec<(u64, GateDecision, Option<Value>)>;

fn drive(seed: u64) -> (Kind, Option<u64>, Trace) {
    let r = run(seed);
    let mut core = CoreHealth::new(model());
    let out = r
        .samples
        .iter()
        .map(|s| {
            let o = core.observe(&s.message, s.t_s * 1000);
            (s.t_s, o.decision, o.record)
        })
        .collect();
    (r.kind, r.failure_s, out)
}

#[test]
fn failing_held_out_nodes_are_recommended_for_failover_before_they_fail() {
    let mut checked = 0;
    for seed in HELD_OUT {
        let (kind, fail, out) = drive(seed);
        if !kind.fails() {
            continue;
        }
        let first = out
            .iter()
            .find(|(_, d, _)| *d == GateDecision::RecommendFailover)
            .unwrap_or_else(|| panic!("seed {seed} ({kind:?}): never recommended"));
        let lead_min = (fail.unwrap() - first.0) as f64 / 60.0;
        assert!(
            lead_min >= 1.0,
            "seed {seed}: only {lead_min:.1} min of warning"
        );
        let rec = first.2.as_ref().unwrap();
        assert_eq!(rec["model"], "core-health-forecast");
        assert_eq!(rec["model_version"], "1.0.0");
        assert!(rec["corroborated_by"].is_string());
        assert!(rec["explanation"]
            .as_str()
            .unwrap()
            .contains("failover recommended"));
        checked += 1;
        if checked == 25 {
            break;
        }
    }
    assert_eq!(checked, 25);
}

#[test]
fn nodes_that_do_not_fail_are_never_failed_over() {
    let mut checked = 0;
    for seed in HELD_OUT {
        let (kind, _, out) = drive(seed);
        if kind.fails() {
            continue;
        }
        assert!(
            out.iter()
                .all(|(_, d, _)| *d != GateDecision::RecommendFailover),
            "seed {seed} ({kind:?})"
        );
        checked += 1;
        if checked == 25 {
            break;
        }
    }
    assert_eq!(checked, 25);
}

/// A model that always scores high, approved by its own digest: shows the gate's rule.
fn always_high() -> Model {
    let mut v: Value = serde_json::from_slice(&weights()).unwrap();
    v["bias"] = json!(20.0);
    v["weights"] = json!(vec![0.0; feature_names().len()]);
    let b = v.to_string().into_bytes();
    Model::load(&b, &sha(&b)).unwrap()
}

#[test]
fn a_high_score_alone_is_a_caution_never_a_failover() {
    let healthy = run((1..).find(|s| run(*s).kind == Kind::Healthy).unwrap());
    let mut core = CoreHealth::new(always_high());
    let decisions: Vec<GateDecision> = healthy
        .samples
        .iter()
        .take(HISTORY + 6)
        .map(|s| core.observe(&s.message, s.t_s * 1000).decision)
        .collect();
    // Scores start with the 90th message (index 89, t = 890 s); 3 or more above-threshold
    // evaluations spanning ≥ 30 s first hold at the 4th score (index 92, 30 s later).
    assert!(decisions[..HISTORY + 2]
        .iter()
        .all(|d| *d == GateDecision::NoAction));
    assert_eq!(
        decisions[HISTORY + 2],
        GateDecision::Caution,
        "not corroborated"
    );
    assert!(!decisions.contains(&GateDecision::RecommendFailover));
}

#[test]
fn corroboration_names_the_independent_signal() {
    let base = |status: &str, heat: Value, hsm: bool| {
        json!({"status": status, "metrics": {"cpu_utilization_pct": 30.0,
            "memory_utilization_pct": 40.0, "thermal_c": heat, "packet_loss_pct": 0.1,
            "backhaul_latency_ms": 12.0, "hsm_attestation_valid": hsm}})
    };
    assert_eq!(corroboration(&base("HEALTHY", json!(50.0), true)), None);
    assert_eq!(
        corroboration(&base("HEALTHY", json!(85.0), true)),
        None,
        "at the level is not past it"
    );
    assert_eq!(
        corroboration(&base("HEALTHY", json!(85.5), true)).as_deref(),
        Some("thermal_c 85.5 above 85")
    );
    assert_eq!(
        corroboration(&base("DEGRADED", Value::Null, true)).as_deref(),
        Some("status DEGRADED")
    );
    assert_eq!(
        corroboration(&base("HEALTHY", Value::Null, false)).as_deref(),
        Some("hsm_attestation_valid false")
    );
}
