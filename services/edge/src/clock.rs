//! HZ-1 (#382; blueprint 4.1, TC-G-03): the edge checks its own clock against the core's time
//! every second, and holds over on the monotonic clock while isolated
//! (`nexus_link_monitor::clock`). A drift of 2 s, or a clock that cannot be checked, raises a
//! Warning through the C-3 alert path.
//!
//! ```text
//!  every 1 s, monitor thread:
//!    connected ─► the core's time (harness: the host's true clock, sent one link latency ago)
//!    wall clock (harness: true clock + the step the harness applied) ─► ClockWatch::check
//!    Raised ─► "clock_alarm" event + Warning alert       Cleared ─► "clock_alarm_cleared"
//! ```
//!
//! Harness stand-ins (as the test link stands in for the backhaul, E-4):
//! * `clock_step {ms}` steps the clock the edge stamps its messages with (event ids, times),
//!   as `date -s` does on staging (`nexus_harness.faults.drift_clock`). The monotonic clock is
//!   untouched, as on a real host. Session and certificate checks keep the true clock here.
//! * `core_time_hold {held}` stops the core's time messages (the source goes silent).
//!
//! Order is never taken from this clock: the buffer replays by sequence number (N-5, N-6).

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexus_link_monitor::clock::{Alarm, Change, ClockThresholds, ClockWatch, Estimate};
use nexus_link_monitor::Status;
use serde_json::{json, Value};

use crate::link::{Shared, EDGE_NODE_ID};

/// How often the clock is checked.
pub const CHECK_EVERY_MS: u64 = 1_000;

/// Harness only: how far the edge's wall clock has been stepped (ms, + is ahead).
static STEP_MS: AtomicI64 = AtomicI64::new(0);

/// The edge's wall clock, as it stamps its messages (stepped by `clock_step` in tests).
pub fn wall_now() -> SystemTime {
    stepped(SystemTime::now())
}

/// `now` with the harness's step applied.
fn stepped(now: SystemTime) -> SystemTime {
    let step = STEP_MS.load(Ordering::Relaxed);
    if step >= 0 {
        now + Duration::from_millis(step.unsigned_abs())
    } else {
        now.checked_sub(Duration::from_millis(step.unsigned_abs()))
            .unwrap_or(UNIX_EPOCH)
    }
}

fn unix_ms(t: SystemTime) -> Option<i64> {
    i64::try_from(t.duration_since(UNIX_EPOCH).ok()?.as_millis()).ok()
}

/// The check's state on the edge.
pub struct State {
    pub watch: ClockWatch,
    /// Harness: the core's time messages are held back.
    pub core_held: bool,
    next_ms: u64,
}

impl Default for State {
    fn default() -> Self {
        Self {
            watch: ClockWatch::new(ClockThresholds::default(), 0),
            core_held: false,
            next_ms: 0,
        }
    }
}

/// One check, at most every [`CHECK_EVERY_MS`] (monitor thread, lock held).
pub fn tick(s: &mut Shared, now_ms: u64) {
    if now_ms < s.clock.next_ms {
        return;
    }
    s.clock.next_ms = now_ms + CHECK_EVERY_MS;
    let connected = s.monitor.status() != Status::Isolated;
    // One reading of the host clock for both: the edge's (stepped) wall clock and the stand-in
    // core's, so the harness adds no error of its own at the 2 s boundary.
    let host_now = SystemTime::now();
    let wall = unix_ms(stepped(host_now));
    if connected && !s.clock.core_held {
        // Harness stand-in for the core's time message: the core keeps the host's true time
        // and its message is one link latency old when it arrives.
        let latency = s.link.latency_ms.max(0.0).round() as u64;
        if let Some(true_ms) = unix_ms(host_now) {
            let core_ms = true_ms - latency as i64;
            s.clock.watch.core_time(now_ms, wall, core_ms, 2 * latency);
        }
    }
    if let Some(c) = s.clock.watch.check(now_ms, wall, connected) {
        let est = s.clock.watch.estimate();
        s.events.extend(events(&c, est));
    }
}

fn events(c: &Change, est: Option<Estimate>) -> Vec<Value> {
    match *c {
        Change::Raised { at_ms, alarm } => {
            let (detail, message) = match alarm {
                Alarm::Drift { offset_ms, source } => (
                    json!({"offset_ms": offset_ms, "reference": source.as_str()}),
                    format!(
                        "{EDGE_NODE_ID} clock is {:+.1} s off the core's time ({}); alarm at \
                         2 s. Islanding and replay stay ordered by sequence number",
                        offset_ms as f64 / 1000.0,
                        match source {
                            nexus_link_monitor::clock::Source::Core => "checked against the core",
                            nexus_link_monitor::clock::Source::Holdover =>
                                "held over on the monotonic clock while isolated",
                        }
                    ),
                ),
                Alarm::Unverified { why } => (
                    json!({"why": why.as_str()}),
                    format!(
                        "{EDGE_NODE_ID} clock cannot be checked against the core ({}); \
                         treated as an alarm until it is",
                        why.as_str()
                    ),
                ),
            };
            let mut ev = json!({"kind": "clock_alarm", "t_ms": at_ms, "alarm": alarm.code()});
            if let (Some(m), Some(d)) = (ev.as_object_mut(), detail.as_object()) {
                m.extend(d.clone());
            }
            vec![
                ev,
                json!({"kind": "alert", "t_ms": at_ms, "level": "WARNING", "message": message}),
            ]
        }
        Change::Cleared { at_ms, was } => vec![json!({"kind": "clock_alarm_cleared",
            "t_ms": at_ms, "was": was.code(),
            "offset_ms": est.map(|e| e.offset_ms)})],
    }
}

/// `clock_status`: the standing alarm and the last estimate.
pub fn status(s: &Shared) -> Value {
    let w = &s.clock.watch;
    let alarm = w.alarm().map(|a| match a {
        Alarm::Drift { offset_ms, source } => {
            json!({"alarm": a.code(), "offset_ms": offset_ms, "reference": source.as_str()})
        }
        Alarm::Unverified { why } => json!({"alarm": a.code(), "why": why.as_str()}),
    });
    let est = w.estimate().map(
        |e| json!({"offset_ms": e.offset_ms, "source": e.source.as_str(), "age_ms": e.age_ms}),
    );
    json!({"alarm": alarm, "estimate": est, "step_ms": STEP_MS.load(Ordering::Relaxed),
           "core_time_held": s.clock.core_held,
           "drift_alarm_ms": w.thresholds().drift_alarm_ms})
}

/// Harness ops: `clock_step`, `core_time_hold`, `clock_status`.
pub fn handle(s: &mut Shared, op: &str, req: &Value) -> Option<Result<Value, String>> {
    Some(match op {
        "clock_step" => match req.get("ms").and_then(Value::as_i64) {
            Some(ms) if ms.unsigned_abs() <= 7 * 86_400_000 => {
                let total = STEP_MS.fetch_add(ms, Ordering::Relaxed) + ms;
                let t = crate::link::now_ms(s);
                s.events
                    .push(json!({"kind": "clock_stepped", "t_ms": t, "ms": ms, "step_ms": total}));
                Ok(json!({"step_ms": total}))
            }
            other => Err(format!(
                "ms must be an integer within a week, got {other:?}"
            )),
        },
        "core_time_hold" => {
            s.clock.core_held = req.get("held").and_then(Value::as_bool).unwrap_or(true);
            Ok(json!({"core_time_held": s.clock.core_held}))
        }
        "clock_status" => Ok(status(s)),
        _ => return None,
    })
}
