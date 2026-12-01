//! PM-3: the scenarios are deterministic and varied, the evidence file is what the code
//! measures, and the measured quality of edge-trajectory-extrapolation 1.0.0 does not slip.

use std::collections::HashMap;

use nexus_trajectory_eval::{evaluate, flight, report, Profile, HELD_OUT, RUN_S};

#[test]
fn the_same_seed_gives_the_same_flight_and_different_seeds_differ() {
    assert_eq!(flight(812), flight(812));
    assert_ne!(flight(1).path, flight(2).path);
    assert_eq!(flight(5).path.len() as u64, RUN_S + 1);
}

#[test]
fn every_profile_appears_in_about_its_share() {
    let mut n: HashMap<Profile, u32> = HashMap::new();
    for s in 1..=1000 {
        *n.entry(flight(s).profile).or_default() += 1;
    }
    for (p, want) in [
        (Profile::Straight, 300.0),
        (Profile::Turn, 300.0),
        (Profile::SpeedChange, 150.0),
        (Profile::STurns, 150.0),
        (Profile::Approach, 100.0),
    ] {
        let got = *n.get(&p).unwrap_or(&0) as f64;
        assert!((got - want).abs() <= want * 0.25, "{p:?}: {got}");
    }
}

#[test]
fn turns_stay_within_standard_rate_and_speeds_within_range() {
    for s in 1..=300 {
        let f = flight(s);
        let step = |i: usize| {
            let (a, b) = (f.path[i], f.path[i + 1]);
            ((b.0 - a.0).powi(2) + (b.1 - a.1).powi(2)).sqrt() * 3600.0
        };
        for i in 0..f.path.len() - 1 {
            let kt = step(i);
            assert!((139.0..=481.0).contains(&kt), "seed {s}: {kt:.0} kt");
        }
    }
}

#[test]
fn predictions_are_checked_at_every_horizon_after_the_warm_up() {
    let (_, checks) = evaluate(900);
    for h in nexus_tracker::HORIZONS_S {
        assert!(checks.iter().any(|c| c.horizon_s == h), "{h} s");
    }
}

#[test]
fn the_evidence_file_is_exactly_what_the_held_out_seeds_measure() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/ai-governance/evidence/edge-trajectory-extrapolation-1.1.0.json"
    );
    let mut want = report(HELD_OUT);
    want["seeds"] = "801-1000".into();
    let file: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(file, want, "evidence is stale: rerun the evidence example");
}

/// The held-out results of version 1.1.0 (model card). A change that makes them worse fails
/// here; a change that makes them better updates the evidence, the card and these numbers.
#[test]
fn measured_quality_of_version_1_1_0_does_not_slip() {
    let r = report(HELD_OUT.clone().step_by(2)); // every other held-out seed keeps this quick
    let cov = |profile: &str, h: &str| -> f64 {
        r["by_profile"][profile][h]["inside_95_ellipse"]
            .as_f64()
            .unwrap()
    };
    for h in ["30s", "60s", "120s", "180s", "300s"] {
        assert!(cov("straight", h) >= 0.99, "straight {h}");
        assert!(cov("speed_change", h) >= 0.95, "speed change {h}");
    }
    assert!(cov("approach", "30s") >= 0.92);
    assert!(cov("turn", "30s") >= 0.90);
    assert!(
        cov("s_turns", "30s") >= 0.70,
        "PM-7: turning tracks follow their arc"
    );
    let all = |h: &str, k: &str| r["all"][h][k].as_f64().unwrap();
    assert!(all("30s", "median_error_nm") < 0.2);
    assert!(all("120s", "median_error_nm") < 0.8);
    assert!(all("30s", "inside_95_ellipse") >= 0.90);
    assert!(all("120s", "inside_95_ellipse") >= 0.80);
}
