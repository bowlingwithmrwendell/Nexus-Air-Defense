//! PM-4: the generator is deterministic, valid, correctly labelled, and each failure shows its
//! signature before it happens. Synthetic only.

use std::collections::HashMap;

use nexus_health_sim::{run, split, Kind, Split, HELD_OUT, HORIZON_S, RUN_S, SAMPLE_EVERY_S};

fn metric(s: &nexus_health_sim::Sample, k: &str) -> f64 {
    s.message["metrics"][k].as_f64().unwrap_or(f64::NAN)
}

#[test]
fn the_same_seed_gives_the_same_run_and_different_seeds_differ() {
    for seed in [1, 2, 417, 999] {
        assert_eq!(run(seed), run(seed), "seed {seed}");
    }
    assert_ne!(run(5).samples[0].message, run(6).samples[0].message);
}

#[test]
fn every_message_of_every_seed_is_valid_system_health_v2_with_no_prediction() {
    for seed in 1..=1000 {
        let r = run(seed);
        assert!(!r.samples.is_empty());
        for s in &r.samples {
            nexus_node_health::validate_v2(&s.message)
                .unwrap_or_else(|e| panic!("seed {seed} t {}: {e}", s.t_s));
            assert!(s.message["predicted_failure_probability_1h"].is_null());
            assert_eq!(s.message["node_id"], r.node_id);
        }
    }
}

#[test]
fn nothing_names_a_real_node_or_site() {
    let r = run(42);
    assert!(r.node_id.starts_with("SIM-NODE-"));
    assert!(r
        .samples
        .iter()
        .all(|s| s.message["region"] == "SIM-REGION"));
}

#[test]
fn samples_are_every_10_s_and_a_failed_node_stops_sending() {
    for seed in 1..=200 {
        let r = run(seed);
        for (i, s) in r.samples.iter().enumerate() {
            assert_eq!(s.t_s, i as u64 * SAMPLE_EVERY_S);
        }
        let last = r.samples.last().unwrap().t_s;
        match r.failure_s {
            Some(f) => assert_eq!(last + SAMPLE_EVERY_S, f, "seed {seed}: ends at the failure"),
            None => assert_eq!(
                last + SAMPLE_EVERY_S,
                RUN_S,
                "seed {seed}: runs the full 4 h"
            ),
        }
    }
}

#[test]
fn the_label_is_true_exactly_in_the_hour_before_the_failure() {
    for seed in 1..=1000 {
        let r = run(seed);
        for s in &r.samples {
            let want = r
                .failure_s
                .is_some_and(|f| s.t_s < f && f - s.t_s <= HORIZON_S);
            assert_eq!(s.fails_within_1h, want, "seed {seed} t {}", s.t_s);
        }
        if !r.kind.fails() {
            assert!(r.failure_s.is_none() && r.samples.iter().all(|s| !s.fails_within_1h));
        }
    }
}

#[test]
fn failures_come_20_to_90_minutes_after_onset_and_after_the_first_two_hours() {
    for seed in 1..=1000 {
        let r = run(seed);
        if let (Some(o), Some(f)) = (r.onset_s, r.failure_s) {
            assert!(
                (20 * 60..=90 * 60).contains(&(f - o)),
                "seed {seed}: lead {}",
                f - o
            );
            assert!(f >= 7200, "seed {seed}");
        }
    }
}

#[test]
fn the_mix_of_kinds_over_1000_seeds_is_as_designed() {
    let mut n: HashMap<Kind, u32> = HashMap::new();
    for seed in 1..=1000 {
        *n.entry(run(seed).kind).or_default() += 1;
    }
    let near = |k: Kind, want: f64| {
        let got = *n.get(&k).unwrap_or(&0) as f64;
        assert!(
            (got - want).abs() <= want * 0.25 + 10.0,
            "{k:?}: {got} (want about {want})"
        );
    };
    near(Kind::Healthy, 400.0);
    near(Kind::LoadSpike, 100.0);
    for k in [
        Kind::ThermalRunaway,
        Kind::MemoryLeak,
        Kind::LinkDegradation,
        Kind::HsmLoss,
    ] {
        near(k, 125.0);
    }
}

#[test]
fn each_failure_shows_its_signature_before_it_happens() {
    let mut checked: HashMap<Kind, u32> = HashMap::new();
    for seed in 1..=1000 {
        let r = run(seed);
        let Some(o) = r.onset_s else { continue };
        let before: Vec<_> = r.samples.iter().filter(|s| s.t_s + 600 <= o).collect();
        let last: Vec<_> = r.samples.iter().rev().take(6).collect(); // the final minute
        let avg = |v: &[&nexus_health_sim::Sample], k: &str| {
            v.iter().map(|s| metric(s, k)).sum::<f64>() / v.len() as f64
        };
        match r.kind {
            Kind::ThermalRunaway => {
                assert!(
                    avg(&last, "thermal_c") > avg(&before, "thermal_c") + 35.0,
                    "seed {seed}"
                );
            }
            Kind::MemoryLeak => assert!(avg(&last, "memory_utilization_pct") > 93.0, "seed {seed}"),
            Kind::LinkDegradation => {
                assert!(avg(&last, "backhaul_latency_ms") > 250.0, "seed {seed}");
                assert!(avg(&last, "packet_loss_pct") > 5.0, "seed {seed}");
            }
            Kind::HsmLoss => {
                assert!(before
                    .iter()
                    .all(|s| s.message["metrics"]["hsm_attestation_valid"] == true));
                let fails = last
                    .iter()
                    .filter(|s| s.message["metrics"]["hsm_attestation_valid"] == false);
                assert!(fails.count() >= 1, "seed {seed}");
            }
            Kind::LoadSpike | Kind::Healthy => continue,
        }
        // DEGRADED is late corroboration: never long before the failure, always before it.
        let f = r.failure_s.unwrap();
        let first_degraded = r.samples.iter().find(|s| s.message["status"] == "DEGRADED");
        if let Some(d) = first_degraded {
            assert!(d.t_s >= o, "seed {seed}: DEGRADED before onset");
        }
        assert!(
            first_degraded.is_some_and(|d| d.t_s < f),
            "seed {seed}: never DEGRADED"
        );
        *checked.entry(r.kind).or_default() += 1;
    }
    assert_eq!(checked.len(), 4, "every failure kind was seen");
}

#[test]
fn load_spikes_are_false_alarms_that_recover() {
    let mut seen = 0;
    for seed in 1..=1000 {
        let r = run(seed);
        if r.kind != Kind::LoadSpike {
            continue;
        }
        seen += 1;
        let peak = r
            .samples
            .iter()
            .map(|s| metric(s, "cpu_utilization_pct"))
            .fold(0.0, f64::max);
        assert!(peak >= 88.0, "seed {seed}");
        let tail = &r.samples[r.samples.len() - 30..];
        assert!(
            tail.iter().all(|s| metric(s, "cpu_utilization_pct") < 80.0),
            "seed {seed}: recovered"
        );
        assert!(r.samples.iter().all(|s| !s.fails_within_1h));
    }
    assert!(seen > 50);
}

#[test]
fn development_and_held_out_seeds_never_overlap() {
    let dev = (1..=1000)
        .filter(|s| split(*s) == Some(Split::Development))
        .count();
    let held = (1..=1000)
        .filter(|s| split(*s) == Some(Split::HeldOut))
        .count();
    assert_eq!((dev, held), (800, 200));
    assert_eq!(split(0), None);
    assert_eq!(split(1001), None);
    assert!(HELD_OUT.clone().all(|s| split(s) == Some(Split::HeldOut)));
}

#[test]
fn some_nodes_have_no_thermal_sensor_but_every_overheating_node_does() {
    let mut nulls = 0;
    for seed in 1..=1000 {
        let r = run(seed);
        let null = r.samples[0].message["metrics"]["thermal_c"].is_null();
        if r.kind == Kind::ThermalRunaway {
            assert!(!null, "seed {seed}");
        }
        nulls += null as u32;
    }
    assert!(
        (50..=150).contains(&nulls),
        "{nulls} of 1000 without a sensor"
    );
}

#[test]
fn only_the_four_failure_kinds_fail_and_only_they_have_a_failure_time() {
    let fails: Vec<_> = [
        Kind::Healthy,
        Kind::LoadSpike,
        Kind::ThermalRunaway,
        Kind::MemoryLeak,
        Kind::LinkDegradation,
        Kind::HsmLoss,
    ]
    .into_iter()
    .filter(|k| k.fails())
    .collect();
    assert_eq!(
        fails,
        [
            Kind::ThermalRunaway,
            Kind::MemoryLeak,
            Kind::LinkDegradation,
            Kind::HsmLoss
        ]
    );
    for seed in 1..=300 {
        let r = run(seed);
        assert_eq!(r.failure_s.is_some(), r.kind.fails(), "seed {seed}");
    }
}
