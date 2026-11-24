//! E-4 (#61) task #105: every islanding, degrading and rejoin rule, on exact simulated time.
//!
//! The probe ticks every 5 ms, as in the edge service. Each test drives a timeline and checks
//! when (and whether) the status changes.

use nexus_link_monitor::*;

const TICK: u64 = 5;

fn link(connected: bool, loss_pct: f64, latency_ms: f64) -> Option<Sample> {
    Some(Sample {
        connected,
        loss_pct,
        latency_ms,
    })
}

struct Run {
    m: LinkMonitor,
    now: u64,
    changes: Vec<Change>,
}

impl Run {
    fn new() -> Self {
        Self {
            m: LinkMonitor::new(Thresholds::default(), 0),
            now: 0,
            changes: vec![],
        }
    }
    /// Feeds `sample` every tick for `ms`.
    fn hold(&mut self, ms: u64, sample: Option<Sample>) -> &mut Self {
        let end = self.now + ms;
        while self.now < end {
            self.now += TICK;
            if let Some(c) = self.m.tick(self.now, sample) {
                self.changes.push(c);
            }
        }
        self
    }
    fn first_to(&self, s: Status, after: u64) -> Option<&Change> {
        self.changes.iter().find(|c| c.to == s && c.at_ms > after)
    }
}

const GOOD: Option<Sample> = Some(Sample::GOOD);

#[test]
fn full_cut_islands_on_the_next_tick_well_inside_100_ms() {
    let mut r = Run::new();
    r.hold(1000, GOOD);
    let t0 = r.now;
    r.hold(200, link(false, 0.0, 0.0));
    let c = r.first_to(Status::Isolated, t0).expect("never islanded");
    assert!(c.at_ms - t0 <= 100, "islanded after {} ms", c.at_ms - t0);
    assert_eq!(c.cause, Cause::WanSevered);
    assert_eq!(c.at_ms - t0, TICK, "should island on the very next tick");
}

#[test]
fn probe_silence_islands_within_100_ms_fail_closed() {
    // Product Owner case 1: the monitor itself stops reporting -> treat the link as lost.
    let mut r = Run::new();
    r.hold(1000, GOOD);
    let t0 = r.now;
    r.hold(300, None);
    let c = r
        .first_to(Status::Isolated, t0)
        .expect("a silent probe did not island");
    assert_eq!(c.cause, Cause::MonitorSilent);
    assert!(c.at_ms - t0 <= 100, "islanded after {} ms", c.at_ms - t0);
    assert!(c.at_ms - t0 > Thresholds::default().silence_ms);
}

#[test]
fn loss_over_5_pct_islands_at_the_end_of_the_500_ms_window_not_before() {
    let mut r = Run::new();
    r.hold(1000, GOOD);
    let t0 = r.now;
    r.hold(1500, link(true, 6.0, 5.0));
    let c = r
        .first_to(Status::Isolated, t0)
        .expect("6 % loss did not island");
    assert_eq!(c.cause, Cause::PacketLoss);
    let after_window = c.at_ms as i64 - (t0 + 500) as i64;
    assert!(
        (0..=100).contains(&after_window),
        "{after_window} ms after the window"
    );
}

#[test]
fn no_false_trigger_below_the_thresholds() {
    // TC-4.1-03: 4 % for 2 s, then 6 % for only 400 ms -> stays HEALTHY.
    let mut r = Run::new();
    r.hold(500, GOOD)
        .hold(2000, link(true, 4.0, 5.0))
        .hold(1000, GOOD)
        .hold(400, link(true, 6.0, 5.0))
        .hold(1000, GOOD);
    assert!(r.changes.is_empty(), "{:?}", r.changes);
    // Exactly 5 % is not "over 5 %".
    r.hold(2000, link(true, 5.0, 5.0));
    assert!(r.changes.is_empty(), "{:?}", r.changes);
}

#[test]
fn rejoin_after_200_ms_of_good_link() {
    let mut r = Run::new();
    r.hold(100, GOOD).hold(100, link(false, 0.0, 0.0));
    let t_ok = r.now;
    r.hold(1000, GOOD);
    let c = r.first_to(Status::Healthy, t_ok).expect("never rejoined");
    assert_eq!(c.cause, Cause::LinkRestored);
    assert!(
        (200..=210).contains(&(c.at_ms - t_ok)),
        "rejoined after {} ms",
        c.at_ms - t_ok
    );
}

#[test]
fn flapping_link_never_bounces_it_stays_isolated() {
    // Product Owner case 2: rejoin only after 200 ms of *unbroken* good link.
    let mut r = Run::new();
    r.hold(100, GOOD).hold(50, link(false, 0.0, 0.0));
    for _ in 0..20 {
        r.hold(150, GOOD).hold(10, link(false, 0.0, 0.0)); // 150 ms good, then a blip
    }
    let isolated = r
        .changes
        .iter()
        .filter(|c| c.to == Status::Isolated)
        .count();
    let healthy = r.changes.iter().filter(|c| c.to == Status::Healthy).count();
    assert_eq!((isolated, healthy), (1, 0), "bounced: {:?}", r.changes);
    assert_eq!(r.m.status(), Status::Isolated);
    // A single lossy sample in the window also restarts the clock.
    let t = r.now;
    r.hold(150, GOOD)
        .hold(5, link(true, 9.0, 5.0))
        .hold(150, GOOD);
    assert!(r.first_to(Status::Healthy, t).is_none());
    r.hold(100, GOOD);
    assert!(r.first_to(Status::Healthy, t).is_some());
}

#[test]
fn latency_over_250_ms_for_1_s_islands_with_a_warning_and_needs_10_s_to_rejoin() {
    // DD-03 / TC-G-09.
    let mut r = Run::new();
    r.hold(100, GOOD);
    let t0 = r.now;
    r.hold(2000, link(true, 0.0, 2000.0));
    let c = r
        .first_to(Status::Isolated, t0)
        .expect("2 s latency did not island");
    assert_eq!(
        (c.cause, c.alert),
        (Cause::HighLatency, Some(Alert::Warning))
    );
    assert!(c.at_ms - t0 <= 1000 + 100);
    // Good for 9 s, then high again: stays isolated.
    r.hold(9000, link(true, 0.0, 4.0))
        .hold(500, link(true, 0.0, 2000.0));
    assert_eq!(r.m.status(), Status::Isolated);
    let t_ok = r.now;
    r.hold(11_000, link(true, 0.0, 4.0));
    let back = r.first_to(Status::Healthy, t_ok).expect("never rejoined");
    assert!((10_000..=10_010).contains(&(back.at_ms - t_ok)));
}

#[test]
fn latency_between_100_and_250_ms_degrades_with_a_caution_not_isolation() {
    let mut r = Run::new();
    r.hold(100, GOOD);
    let t0 = r.now;
    r.hold(5000, link(true, 0.0, 180.0));
    assert!(r.first_to(Status::Isolated, t0).is_none());
    let d = r
        .first_to(Status::Degraded, t0)
        .expect("180 ms did not degrade");
    assert_eq!(d.alert, Some(Alert::Caution));
    assert!((1000..=1010).contains(&(d.at_ms - t0)));
    // Back under 100 ms -> HEALTHY.
    let t1 = r.now;
    r.hold(50, link(true, 0.0, 20.0));
    assert_eq!(
        r.first_to(Status::Healthy, t1).unwrap().cause,
        Cause::LatencyRecovered
    );
    // Exactly 250 ms degrades but never islands.
    let t2 = r.now;
    r.hold(5000, link(true, 0.0, 250.0));
    assert!(r.first_to(Status::Isolated, t2).is_none());
}

#[test]
fn degraded_link_that_worsens_islands() {
    let mut r = Run::new();
    r.hold(1500, link(true, 0.0, 180.0));
    assert_eq!(r.m.status(), Status::Degraded);
    r.hold(1500, link(true, 0.0, 400.0));
    assert_eq!(r.m.status(), Status::Isolated);
}

#[test]
fn health_events_match_system_health_v1() {
    let schema = nexus_schemas::schema("system.health.v1").unwrap();
    let figures = NodeFigures {
        cpu_utilization_pct: 140.0, // clamped
        memory_utilization_pct: 40.0,
        hsm_attestation_valid: false,
        predicted_failure_probability_1h: 0.0,
    };
    for (status, sample) in [
        (
            Status::Isolated,
            Sample {
                connected: false,
                loss_pct: 0.0,
                latency_ms: 0.0,
            },
        ),
        (
            Status::Degraded,
            Sample {
                connected: true,
                loss_pct: 0.0,
                latency_ms: 180.0,
            },
        ),
        (Status::Healthy, Sample::GOOD),
    ] {
        let ev = health_event(
            "EDGE-01",
            "US-SOUTH",
            "2026-11-24T12:00:00.000Z",
            status,
            sample,
            figures,
        );
        for f in schema["required"].as_array().unwrap() {
            assert!(ev.get(f.as_str().unwrap()).is_some(), "missing {f}");
        }
        for k in ev.as_object().unwrap().keys() {
            assert!(schema["properties"].get(k).is_some(), "{k} not in schema");
        }
        let allowed = &schema["properties"]["status"]["enum"];
        assert!(allowed.as_array().unwrap().contains(&ev["status"]));
        let m = &ev["metrics"];
        for k in m.as_object().unwrap().keys() {
            assert!(
                schema["properties"]["metrics"]["properties"]
                    .get(k)
                    .is_some(),
                "metric {k}"
            );
        }
        assert!(m["cpu_utilization_pct"].as_f64().unwrap() <= 100.0);
        if status == Status::Isolated {
            assert_eq!(m["packet_loss_pct"], 100.0);
        }
    }
}
