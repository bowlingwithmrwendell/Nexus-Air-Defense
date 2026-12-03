//! HZ-1 (#382; blueprint 4.1, TC-G-03): is the edge's clock still right? A drift of 2 s raises
//! an alarm, and a clock that cannot be checked is an alarm too (fail safe, never silently OK).
//!
//! ```text
//!  connected: the core's time arrives ─► offset = edge wall clock − (core time + round trip / 2)
//!             (each reading anchors:  wall clock, monotonic clock, offset)
//!  isolated:  no core ─► HOLD-OVER: offset = anchor offset + (wall moved − monotonic moved)
//!             the monotonic clock never jumps, so a step of the wall clock (date -s, a bad
//!             NTP step, a VM resume) shows at once, even with the link cut
//!
//!  |offset| ≥ 2 s ───────────────────────────────► ALARM  CLOCK_DRIFT
//!  wall clock unreadable / never checked against
//!  the core / core time silent or unusable while
//!  connected ───────────────────────────────────► ALARM  CLOCK_UNVERIFIED
//!  no problem for 10 s without a break ─────────► cleared
//! ```
//!
//! **Why the core's time and not NTP or PTP.** TC-G-03 stops PTP/NTP on the edge first, so a
//! reading from the edge's own time daemon would be gone exactly when it is needed. The core is
//! the one clock every edge's messages are judged by (the core refuses a message more than
//! 5 s in the future, N-4), so the edge measures itself against it.
//!
//! **What this does not decide: order.** Islanding and replay are ordered by the buffer's
//! sequence numbers (N-5, N-6), never by any clock; an alarm here changes nothing about which
//! record goes first. The alarm tells people the time stamps are not to be trusted.
//!
//! Pure logic, as [`crate::LinkMonitor`]: the caller passes both clocks and the core's time.

/// The 2 s of TC-G-03: an offset this large or larger raises the alarm.
pub const DRIFT_ALARM_MS: i64 = 2_000;
/// An alarm clears only after this long without a problem (one bad check restarts it).
pub const CLEAR_AFTER_MS: u64 = 10_000;
/// Connected, but no usable core time for this long: the clock is unverified (an alarm). Also
/// the grace after start before a clock that was never checked becomes an alarm.
pub const CORE_STALE_MS: u64 = 10_000;
/// A core time reading whose round trip took longer than this is not used: its uncertainty
/// (half the round trip) would be a quarter of the alarm threshold or more.
pub const MAX_RTT_MS: u64 = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockThresholds {
    pub drift_alarm_ms: i64,
    pub clear_after_ms: u64,
    pub core_stale_ms: u64,
    pub max_rtt_ms: u64,
}

impl Default for ClockThresholds {
    fn default() -> Self {
        Self {
            drift_alarm_ms: DRIFT_ALARM_MS,
            clear_after_ms: CLEAR_AFTER_MS,
            core_stale_ms: CORE_STALE_MS,
            max_rtt_ms: MAX_RTT_MS,
        }
    }
}

/// What the offset was measured against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Connected, with a core time reading in the last [`CORE_STALE_MS`].
    Core,
    /// Carried forward from the last core reading on the monotonic clock (isolated, or the
    /// core's time is stale).
    Holdover,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Core => "CORE",
            Self::Holdover => "HOLDOVER",
        }
    }
}

/// Why the clock cannot be checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The edge's own wall clock cannot be read (before 1970, or not available).
    WallClockUnreadable,
    /// Never checked against the core since the edge started.
    NeverVerified,
    /// Connected, but no core time has arrived for [`CORE_STALE_MS`].
    CoreSilent,
    /// Connected, core times arrive, but none is usable (round trip over [`MAX_RTT_MS`]).
    CoreTimeUnusable,
}

impl Why {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WallClockUnreadable => "WALL_CLOCK_UNREADABLE",
            Self::NeverVerified => "NEVER_VERIFIED",
            Self::CoreSilent => "CORE_TIME_SILENT",
            Self::CoreTimeUnusable => "CORE_TIME_UNUSABLE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alarm {
    Drift { offset_ms: i64, source: Source },
    Unverified { why: Why },
}

impl Alarm {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Drift { .. } => "CLOCK_DRIFT",
            Self::Unverified { .. } => "CLOCK_UNVERIFIED",
        }
    }

    /// Same alarm for the purpose of raising it again: a drift that grows is the same alarm.
    fn same_kind(&self, other: &Alarm) -> bool {
        match (self, other) {
            (Self::Drift { .. }, Self::Drift { .. }) => true,
            (Self::Unverified { why: a }, Self::Unverified { why: b }) => a == b,
            _ => false,
        }
    }
}

/// The current estimate of the offset (edge wall clock minus the core's time).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Estimate {
    pub offset_ms: i64,
    pub source: Source,
    /// How long since the core's time was last read.
    pub age_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Raised { at_ms: u64, alarm: Alarm },
    Cleared { at_ms: u64, was: Alarm },
}

#[derive(Debug, Clone, Copy)]
struct Anchor {
    mono_ms: u64,
    wall_ms: i64,
    offset_ms: i64,
}

/// The clock check for one edge.
#[derive(Debug, Clone)]
pub struct ClockWatch {
    th: ClockThresholds,
    started_ms: u64,
    anchor: Option<Anchor>,
    /// Monotonic time of the last usable core reading.
    last_core_ms: Option<u64>,
    /// The last core reading was not usable (and why), until a usable one arrives.
    unusable: Option<Why>,
    alarm: Option<Alarm>,
    ok_since: Option<u64>,
    estimate: Option<Estimate>,
}

impl ClockWatch {
    pub fn new(th: ClockThresholds, now_mono_ms: u64) -> Self {
        Self {
            th,
            started_ms: now_mono_ms,
            anchor: None,
            last_core_ms: None,
            unusable: None,
            alarm: None,
            ok_since: None,
            estimate: None,
        }
    }

    pub fn thresholds(&self) -> ClockThresholds {
        self.th
    }

    /// The core's time arrived: `core_ms` (Unix ms, the core's clock), read with a round trip of
    /// `rtt_ms`, received when the edge's clocks read `mono_ms` and `wall_ms` (Unix ms, `None`
    /// when the wall clock cannot be read). Only a usable reading moves the anchor.
    pub fn core_time(&mut self, mono_ms: u64, wall_ms: Option<i64>, core_ms: i64, rtt_ms: u64) {
        let Some(wall_ms) = wall_ms else {
            return; // the next check reports the wall clock as unreadable
        };
        if rtt_ms > self.th.max_rtt_ms {
            self.unusable = Some(Why::CoreTimeUnusable);
            return;
        }
        let half = i64::try_from(rtt_ms / 2).unwrap_or(i64::MAX);
        self.anchor = Some(Anchor {
            mono_ms,
            wall_ms,
            offset_ms: wall_ms.saturating_sub(core_ms.saturating_add(half)),
        });
        self.last_core_ms = Some(mono_ms);
        self.unusable = None;
    }

    /// One check. `connected`: the core should be reachable, so its time should be arriving.
    pub fn check(&mut self, mono_ms: u64, wall_ms: Option<i64>, connected: bool) -> Option<Change> {
        let problem = self.problem(mono_ms, wall_ms, connected);
        match problem {
            Some(alarm) => {
                self.ok_since = None;
                let new = self.alarm.is_none_or(|a| !a.same_kind(&alarm));
                self.alarm = Some(alarm);
                new.then_some(Change::Raised {
                    at_ms: mono_ms,
                    alarm,
                })
            }
            None => {
                let was = self.alarm?;
                let since = *self.ok_since.get_or_insert(mono_ms);
                if mono_ms.saturating_sub(since) >= self.th.clear_after_ms {
                    self.alarm = None;
                    self.ok_since = None;
                    return Some(Change::Cleared {
                        at_ms: mono_ms,
                        was,
                    });
                }
                None
            }
        }
    }

    fn problem(&mut self, mono_ms: u64, wall_ms: Option<i64>, connected: bool) -> Option<Alarm> {
        let Some(wall_ms) = wall_ms else {
            self.estimate = None;
            return Some(Alarm::Unverified {
                why: Why::WallClockUnreadable,
            });
        };
        let Some(a) = self.anchor else {
            self.estimate = None;
            // A short grace after start for the first core reading; then never-checked is an alarm.
            let waited = mono_ms.saturating_sub(self.started_ms);
            return (waited >= self.th.core_stale_ms).then_some(Alarm::Unverified {
                why: self.unusable.unwrap_or(Why::NeverVerified),
            });
        };
        let age_ms = mono_ms.saturating_sub(self.last_core_ms.unwrap_or(a.mono_ms));
        let fresh = age_ms < self.th.core_stale_ms;
        let mono_moved = i64::try_from(mono_ms.saturating_sub(a.mono_ms)).unwrap_or(i64::MAX);
        let offset_ms = a
            .offset_ms
            .saturating_add(wall_ms.saturating_sub(a.wall_ms))
            .saturating_sub(mono_moved);
        // Isolated, nothing new arrives from the core: the offset is carried on the monotonic clock.
        let source = if connected && fresh {
            Source::Core
        } else {
            Source::Holdover
        };
        self.estimate = Some(Estimate {
            offset_ms,
            source,
            age_ms,
        });
        // A drift is reported even while the core is silent: the bigger problem shows first.
        if offset_ms.unsigned_abs() >= self.th.drift_alarm_ms.unsigned_abs() {
            return Some(Alarm::Drift { offset_ms, source });
        }
        if connected && !fresh {
            return Some(Alarm::Unverified {
                why: self.unusable.unwrap_or(Why::CoreSilent),
            });
        }
        None
    }

    /// The alarm standing now, if any.
    pub fn alarm(&self) -> Option<Alarm> {
        self.alarm
    }

    /// The last estimate (`None` before the first core reading or when the wall clock cannot be
    /// read).
    pub fn estimate(&self) -> Option<Estimate> {
        self.estimate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_796_000_000_000; // a Unix time in ms (synthetic)

    /// A watch that has read the core once at mono 0 with the edge exactly right.
    fn checked() -> ClockWatch {
        let mut w = ClockWatch::new(ClockThresholds::default(), 0);
        w.core_time(0, Some(T0), T0, 0);
        assert_eq!(w.check(0, Some(T0), true), None);
        w
    }

    #[test]
    fn a_step_of_two_seconds_raises_the_alarm_at_once_either_way() {
        for step in [2_000i64, -2_000] {
            let mut w = checked();
            // The core's time says the edge is `step` off.
            w.core_time(1_000, Some(T0 + 1_000 + step), T0 + 1_000, 0);
            match w.check(1_000, Some(T0 + 1_000 + step), true) {
                Some(Change::Raised {
                    alarm: Alarm::Drift { offset_ms, source },
                    ..
                }) => {
                    assert_eq!(offset_ms, step);
                    assert_eq!(source, Source::Core);
                }
                other => panic!("{step}: {other:?}"),
            }
        }
    }

    #[test]
    fn just_under_two_seconds_is_no_alarm() {
        let mut w = checked();
        w.core_time(1_000, Some(T0 + 1_000 + 1_999), T0 + 1_000, 0);
        assert_eq!(w.check(1_000, Some(T0 + 2_999), true), None);
        assert_eq!(w.estimate().unwrap().offset_ms, 1_999);
    }

    #[test]
    fn half_the_round_trip_is_allowed_for() {
        let mut w = checked();
        // The core stamped its time 200 ms before the reply arrived (400 ms round trip).
        w.core_time(5_000, Some(T0 + 5_000), T0 + 4_800, 400);
        assert_eq!(w.check(5_000, Some(T0 + 5_000), true), None);
        assert_eq!(w.estimate().unwrap().offset_ms, 0);
    }

    #[test]
    fn isolated_a_step_shows_through_the_monotonic_clock() {
        let mut w = checked();
        // No core readings from here on (isolated). The wall clock follows the monotonic one...
        assert_eq!(w.check(30_000, Some(T0 + 30_000), false), None);
        assert_eq!(w.estimate().unwrap().source, Source::Holdover);
        // ...until someone steps it back 2.5 s.
        match w.check(31_000, Some(T0 + 31_000 - 2_500), false) {
            Some(Change::Raised {
                alarm: Alarm::Drift { offset_ms, source },
                ..
            }) => assert_eq!((offset_ms, source), (-2_500, Source::Holdover)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_unreadable_wall_clock_is_an_alarm() {
        let mut w = checked();
        assert_eq!(
            w.check(1_000, None, true),
            Some(Change::Raised {
                at_ms: 1_000,
                alarm: Alarm::Unverified {
                    why: Why::WallClockUnreadable
                }
            })
        );
    }

    #[test]
    fn never_checked_is_an_alarm_after_the_grace() {
        let mut w = ClockWatch::new(ClockThresholds::default(), 0);
        assert_eq!(
            w.check(9_999, Some(T0), true),
            None,
            "grace for the first reading"
        );
        assert!(matches!(
            w.check(10_000, Some(T0), true),
            Some(Change::Raised {
                alarm: Alarm::Unverified {
                    why: Why::NeverVerified
                },
                ..
            })
        ));
        // Isolated from the start is no better: still never checked.
        let mut w = ClockWatch::new(ClockThresholds::default(), 0);
        assert!(w.check(10_000, Some(T0), false).is_some());
    }

    #[test]
    fn connected_but_the_core_time_stops_is_an_alarm() {
        let mut w = checked();
        assert_eq!(w.check(9_999, Some(T0 + 9_999), true), None);
        assert!(matches!(
            w.check(10_000, Some(T0 + 10_000), true),
            Some(Change::Raised {
                alarm: Alarm::Unverified {
                    why: Why::CoreSilent
                },
                ..
            })
        ));
    }

    #[test]
    fn a_slow_round_trip_is_not_used_and_says_so() {
        let mut w = checked();
        for t in (1_000..=10_000).step_by(1_000) {
            w.core_time(t, Some(T0 + t as i64), T0 + t as i64, 1_500);
        }
        assert!(matches!(
            w.check(10_000, Some(T0 + 10_000), true),
            Some(Change::Raised {
                alarm: Alarm::Unverified {
                    why: Why::CoreTimeUnusable
                },
                ..
            })
        ));
    }

    #[test]
    fn clears_only_after_ten_seconds_unbroken_and_a_growing_drift_is_one_alarm() {
        let mut w = checked();
        w.core_time(1_000, Some(T0 + 3_000), T0 + 1_000, 0);
        assert!(w.check(1_000, Some(T0 + 3_000), true).is_some());
        w.core_time(2_000, Some(T0 + 5_000), T0 + 2_000, 0);
        assert_eq!(w.check(2_000, Some(T0 + 5_000), true), None, "same alarm");
        assert_eq!(
            w.alarm(),
            Some(Alarm::Drift {
                offset_ms: 3_000,
                source: Source::Core
            })
        );
        // Put right at 3 s; a bad reading at 8 s restarts the 10 s (clears at 9 s + 10 s).
        let mut t = 3_000u64;
        while t <= 30_000 {
            let off = if t == 8_000 { 2_500 } else { 0 };
            let wall = T0 + t as i64 + off;
            w.core_time(t, Some(wall), T0 + t as i64, 0);
            let c = w.check(t, Some(wall), true);
            if t < 19_000 {
                assert_eq!(c, None, "at {t}");
            } else if t == 19_000 {
                assert!(matches!(c, Some(Change::Cleared { .. })), "at {t}: {c:?}");
            }
            t += 1_000;
        }
        assert_eq!(w.alarm(), None);
    }
}
