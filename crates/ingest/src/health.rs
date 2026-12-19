//! LF-2 (#301; FR-1.1, FR-4.2): is each sensor feed on time and full?
//!
//! ```text
//!  every admitted block ─► FeedHealth::record(sensor, arrived ms, reports, report time of day)
//!                               per sensor, over the last WINDOW_MS:
//!                                 rate   reports per second
//!                                 gap    longest wait between blocks
//!                                 delay  arrival (UTC time of day) − report time stamped by the sensor
//!  FeedHealth::check(now) ─► LATE  delay over its threshold         ─► one Caution, until it recovers
//!                            THIN  rate under its share of baseline ─► one Caution, until it recovers
//!                            back within limits ──────────────────────► "feed restored", logged
//! ```
//!
//! Silence (nothing at all for 1 s) is N-1's `Ingest::tick`; this adds the quieter failures: a
//! feed that still arrives but late, or with fewer reports than it had. Pure logic, time passed
//! in, so islanding can never stop it.

use std::collections::{BTreeMap, VecDeque};

use crate::SensorId;

/// How far back rate, gap and delay are measured.
pub const WINDOW_MS: u64 = 10_000;

/// When a feed counts as late or thin (Product Owner to confirm; see the PR).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    /// Late: the median delay over the window is more than this.
    pub late_ms: f64,
    /// Thin: the rate is below this share of the feed's baseline.
    pub thin_fraction: f64,
    /// The baseline is the highest rate seen over this long (so a slow decline is still seen).
    pub baseline_ms: u64,
    /// A feed is not judged thin before this much of it has been seen.
    pub warmup_ms: u64,
}

impl Thresholds {
    pub const DEFAULT: Thresholds = Thresholds {
        late_ms: 2_000.0,
        thin_fraction: 0.5,
        baseline_ms: 300_000,
        warmup_ms: WINDOW_MS,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Problem {
    Late,
    Thin,
}

impl Problem {
    pub fn code(&self) -> &'static str {
        match self {
            Problem::Late => "FEED_LATE",
            Problem::Thin => "FEED_THIN",
        }
    }
}

/// A change to report: a problem starts (one Caution) or a feed is back within limits (logged).
#[derive(Debug, Clone, PartialEq)]
pub enum HealthEvent {
    Degraded {
        sensor: SensorId,
        problem: Problem,
        figures: Figures,
    },
    Restored {
        sensor: SensorId,
        problem: Problem,
        figures: Figures,
    },
}

/// One sensor's figures over the window.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Figures {
    pub reports_per_s: f64,
    pub baseline_per_s: f64,
    pub longest_gap_ms: u64,
    /// Median arrival delay; `None` before the first report.
    pub delay_ms: Option<f64>,
}

#[derive(Debug, Default)]
struct Feed {
    /// (arrived ms, reports, delay ms) per block, newest last.
    blocks: VecDeque<(u64, u64, f64)>,
    /// (at ms, rate) samples for the baseline.
    rates: VecDeque<(u64, f64)>,
    first_ms: Option<u64>,
    open: Vec<Problem>,
}

/// Feed health for every sensor the edge takes.
#[derive(Debug)]
pub struct FeedHealth {
    t: Thresholds,
    feeds: BTreeMap<SensorId, Feed>,
}

/// Seconds-of-day difference, wrapped across midnight, in ms.
fn delay_ms(arrival_tod_s: f64, report_tod_s: f64) -> f64 {
    let mut d = arrival_tod_s - report_tod_s;
    if d < -43_200.0 {
        d += 86_400.0;
    } else if d > 43_200.0 {
        d -= 86_400.0;
    }
    d * 1000.0
}

impl Default for FeedHealth {
    fn default() -> Self {
        Self::new(Thresholds::DEFAULT)
    }
}

impl FeedHealth {
    pub fn new(t: Thresholds) -> Self {
        Self {
            t,
            feeds: BTreeMap::new(),
        }
    }

    pub fn thresholds(&self) -> Thresholds {
        self.t
    }

    /// One admitted block: when it arrived (edge clock), how many reports, the newest report's
    /// time of day as the sensor stamped it, and the UTC time of day at arrival.
    pub fn record(
        &mut self,
        sensor: SensorId,
        arrived_ms: u64,
        reports: u64,
        report_tod_s: f64,
        arrival_tod_s: f64,
    ) {
        let f = self.feeds.entry(sensor).or_default();
        f.first_ms.get_or_insert(arrived_ms);
        f.blocks
            .push_back((arrived_ms, reports, delay_ms(arrival_tod_s, report_tod_s)));
    }

    fn figures(f: &mut Feed, now: u64, t: &Thresholds) -> Figures {
        while f
            .blocks
            .front()
            .is_some_and(|b| now.saturating_sub(b.0) > WINDOW_MS)
        {
            f.blocks.pop_front();
        }
        let reports: u64 = f.blocks.iter().map(|b| b.1).sum();
        let span = now
            .saturating_sub(f.first_ms.unwrap_or(now))
            .clamp(1, WINDOW_MS);
        let rate = reports as f64 * 1000.0 / span as f64;
        // The baseline only learns from full windows: a feed's first seconds say nothing yet.
        let warm = now.saturating_sub(f.first_ms.unwrap_or(now)) >= t.warmup_ms;
        if warm {
            f.rates.push_back((now, rate));
        }
        while f
            .rates
            .front()
            .is_some_and(|r| now.saturating_sub(r.0) > t.baseline_ms)
        {
            f.rates.pop_front();
        }
        let baseline = f.rates.iter().map(|r| r.1).fold(0.0, f64::max);
        // Gaps inside the window, and the wait since the newest block.
        let mut last = f.blocks.front().map_or(now, |b| b.0);
        let mut gap = 0;
        for b in &f.blocks {
            gap = gap.max(b.0.saturating_sub(last));
            last = b.0;
        }
        gap = gap.max(now.saturating_sub(last));
        let mut d: Vec<f64> = f.blocks.iter().map(|b| b.2).collect();
        d.sort_by(f64::total_cmp);
        Figures {
            reports_per_s: rate,
            baseline_per_s: baseline,
            longest_gap_ms: gap,
            delay_ms: (!d.is_empty()).then(|| d[d.len() / 2]),
        }
    }

    /// Judges every feed now (call about once a second). Returns only changes: a problem that
    /// starts (raise one Caution) or ends (log the return).
    pub fn check(&mut self, now_ms: u64) -> Vec<HealthEvent> {
        let t = self.t;
        let mut out = Vec::new();
        for (id, f) in self.feeds.iter_mut() {
            let fig = Self::figures(f, now_ms, &t);
            let warm = now_ms.saturating_sub(f.first_ms.unwrap_or(now_ms)) >= t.warmup_ms;
            let mut now_open = Vec::new();
            if fig.delay_ms.is_some_and(|d| d > t.late_ms) {
                now_open.push(Problem::Late);
            }
            if warm && fig.reports_per_s < fig.baseline_per_s * t.thin_fraction {
                now_open.push(Problem::Thin);
            }
            for p in &now_open {
                if !f.open.contains(p) {
                    out.push(HealthEvent::Degraded {
                        sensor: *id,
                        problem: *p,
                        figures: fig,
                    });
                }
            }
            for p in &f.open {
                if !now_open.contains(p) {
                    out.push(HealthEvent::Restored {
                        sensor: *id,
                        problem: *p,
                        figures: fig,
                    });
                }
            }
            f.open = now_open;
        }
        out
    }

    /// FD-4: one sensor's figures now and its open problems, for `sensor.health.v1`. `None`
    /// before its first block.
    pub fn current(&mut self, sensor: SensorId, now_ms: u64) -> Option<(Figures, Vec<Problem>)> {
        let t = self.t;
        let f = self.feeds.get_mut(&sensor)?;
        let fig = Self::figures(f, now_ms, &t);
        Some((fig, f.open.clone()))
    }

    /// Every sensor's figures and open problems, for the console (no side effects on the
    /// baseline beyond what `check` does).
    pub fn snapshot(&self) -> Vec<(SensorId, Vec<Problem>, Option<f64>, usize)> {
        self.feeds
            .iter()
            .map(|(id, f)| {
                let mut d: Vec<f64> = f.blocks.iter().map(|b| b.2).collect();
                d.sort_by(f64::total_cmp);
                (
                    *id,
                    f.open.clone(),
                    (!d.is_empty()).then(|| d[d.len() / 2]),
                    f.blocks.len(),
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RADAR: SensorId = SensorId { sac: 0, sic: 1 };
    const ADSB: SensorId = SensorId { sac: 0, sic: 2 };

    /// `seconds` of a feed at `per_block` reports every 100 ms, `lag_s` late, from `t0` ms.
    fn feed(
        h: &mut FeedHealth,
        id: SensorId,
        t0: u64,
        seconds: u64,
        per_block: u64,
        lag_s: f64,
    ) -> Vec<HealthEvent> {
        let mut ev = vec![];
        for i in 0..seconds * 10 {
            let ms = t0 + i * 100;
            let tod = 36_000.0 + ms as f64 / 1000.0;
            h.record(id, ms, per_block, tod - lag_s, tod);
            if ms.is_multiple_of(1000) {
                ev.extend(h.check(ms));
            }
        }
        ev
    }

    #[test]
    fn a_healthy_feed_raises_nothing() {
        let mut h = FeedHealth::new(Thresholds::DEFAULT);
        let ev = feed(&mut h, RADAR, 0, 60, 12, 0.2);
        assert!(ev.is_empty(), "{ev:?}");
        let fig = FeedHealth::figures(
            h.feeds.get_mut(&RADAR).unwrap(),
            60_000,
            &Thresholds::DEFAULT,
        );
        assert!((fig.reports_per_s - 120.0).abs() < 2.0, "{fig:?}");
        assert!((fig.delay_ms.unwrap() - 200.0).abs() < 1.0);
        assert!(fig.longest_gap_ms <= 100);
    }

    #[test]
    fn a_late_feed_raises_one_caution_and_its_return_is_logged() {
        let mut h = FeedHealth::new(Thresholds::DEFAULT);
        let mut ev = feed(&mut h, RADAR, 0, 20, 12, 0.2);
        ev.extend(feed(&mut h, RADAR, 20_000, 30, 12, 3.5)); // 3.5 s behind
        let degraded: Vec<_> = ev
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    HealthEvent::Degraded {
                        problem: Problem::Late,
                        ..
                    }
                )
            })
            .collect();
        assert_eq!(degraded.len(), 1, "one Caution, not one per check: {ev:?}");
        ev.extend(feed(&mut h, RADAR, 50_000, 20, 12, 0.2));
        assert!(ev.iter().any(|e| matches!(
            e,
            HealthEvent::Restored {
                sensor: RADAR,
                problem: Problem::Late,
                ..
            }
        )));
    }

    #[test]
    fn a_thin_feed_raises_one_caution_and_its_return_is_logged() {
        let mut h = FeedHealth::new(Thresholds::DEFAULT);
        let mut ev = feed(&mut h, ADSB, 0, 30, 20, 0.1);
        assert!(ev.is_empty());
        ev.extend(feed(&mut h, ADSB, 30_000, 30, 6, 0.1)); // 30% of what it had
        let thin: Vec<_> = ev
            .iter()
            .filter_map(|e| match e {
                HealthEvent::Degraded {
                    sensor,
                    problem: Problem::Thin,
                    figures,
                } => Some((sensor, figures)),
                _ => None,
            })
            .collect();
        assert_eq!(thin.len(), 1, "{ev:?}");
        assert!(thin[0].1.reports_per_s < thin[0].1.baseline_per_s * 0.5);
        ev.extend(feed(&mut h, ADSB, 60_000, 20, 20, 0.1));
        assert!(ev.iter().any(|e| matches!(
            e,
            HealthEvent::Restored {
                problem: Problem::Thin,
                ..
            }
        )));
    }

    #[test]
    fn a_small_dip_is_not_thin_and_a_new_feed_is_not_judged_before_warmup() {
        let mut h = FeedHealth::new(Thresholds::DEFAULT);
        let mut ev = feed(&mut h, ADSB, 0, 30, 20, 0.1);
        ev.extend(feed(&mut h, ADSB, 30_000, 30, 14, 0.1)); // 70%: within limits
        assert!(ev.is_empty(), "{ev:?}");
        let mut h = FeedHealth::new(Thresholds::DEFAULT);
        let ev = feed(&mut h, RADAR, 0, 5, 1, 0.1);
        assert!(ev.is_empty(), "too early to call it thin");
    }

    #[test]
    fn delay_wraps_across_midnight() {
        assert!((delay_ms(0.5, 86_399.5) - 1000.0).abs() < 1e-6);
        assert!((delay_ms(86_399.5, 0.5) + 1000.0).abs() < 1e-6);
        assert!((delay_ms(100.0, 98.0) - 2000.0).abs() < 1e-6);
    }
}
