//! CORE-6 (#367; blueprint 4.5, TC-G-10): NO COVERAGE on dual edge loss.
//!
//! Every site is a primary and a standby edge (N-7). The core hears from a site through the
//! sealed envelopes its edges send: track batches, and an empty sealed *presence* batch every
//! [`PRESENCE_EVERY_MS`] when a site has no tracks to send, so a quiet sky is never mistaken
//! for a lost site, and a forged message cannot keep a dead site "alive" (it would have to pass
//! the N-4 checks with the site's own keys).
//!
//! ```text
//!   LIVE ──no sealed message from any of the site's edges for SITE_SILENT_MS──► LOST  (site_lost)
//!   LOST ──neighbour carries the sensors (RH-1: sensors_rehomed)──────────────► REHOMED
//!   LOST ──no neighbour available──────────────────────────► NO_COVERAGE at once  (coverage_gap)
//!   LOST ──neighbour available but no re-home by REHOME_DEADLINE_MS after the
//!          last message───────────────────────────────────► NO_COVERAGE          (coverage_gap)
//!   any ──a sealed message from one of the site's own edges──────────────────► LIVE (coverage_restored)
//! ```
//!
//! - **Within 1 s:** NO COVERAGE is declared at most [`DECLARE_WITHIN_MS`] after the site is
//!   declared lost (TC-G-10: `coverage_gap` − `site_lost` ≤ 1 s), for every console (`consoles:
//!   "ALL"`), with a WARNING (C-3: Warning/Critical tier) and a P1.
//! - **Never a stale track shown live:** while a site is LOST or NO_COVERAGE its edges are
//!   reported by [`CoverageRule::lost_edges`]; the system picture shows every system track held
//!   only by those edges as stale (`Picture::set_lost_edges`).
//! - **One edge is not a site:** losing only the primary or only the standby is N+1 (N-7), not a
//!   coverage event; any message from either edge keeps the site LIVE.
//! - **Fail closed on configuration:** a site with no edges, a sector named twice or an edge in
//!   two sites refuses the whole configuration.
//!
//! The rule is pure logic: the caller feeds it messages and the time, so every timing rule is
//! tested exactly with no real clocks.

use std::collections::BTreeSet;

use serde_json::{json, Value};

/// Edges send an empty sealed batch this often when they have no tracks to send.
pub const PRESENCE_EVERY_MS: u64 = 250;
/// A site is lost when none of its edges has sent a sealed message for this long (four presence
/// intervals: one late or dropped message never loses a site).
pub const SITE_SILENT_MS: u64 = 1_000;
/// When a neighbour could take the sensors (RH-1), the core waits for it until this long after
/// the site's last message, then declares NO COVERAGE.
pub const REHOME_DEADLINE_MS: u64 = 1_900;
/// NO COVERAGE is declared at most this long after the site is declared lost (TC-G-10).
pub const DECLARE_WITHIN_MS: u64 = 1_000;

/// A sector's coverage, as shown on every console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    Live,
    Lost,
    Rehomed,
    NoCoverage,
}

impl Coverage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Live => "LIVE",
            Self::Lost => "LOST",
            Self::Rehomed => "REHOMED",
            Self::NoCoverage => "NO_COVERAGE",
        }
    }
}

/// One site from the core's configuration: its sector and its edges (primary and standby).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteConfig {
    pub sector: String,
    pub edges: Vec<String>,
}

/// `SECTOR=EDGE-A+EDGE-B[;SECTOR=…]` (the core's `NAD_SITES` setting) → sites.
pub fn parse_sites(text: &str) -> Result<Vec<SiteConfig>, String> {
    let sites: Vec<SiteConfig> = text
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let (sector, edges) = s
                .split_once('=')
                .ok_or_else(|| format!("SITES_MALFORMED: {s:?} is not SECTOR=EDGE+EDGE"))?;
            Ok(SiteConfig {
                sector: sector.trim().to_string(),
                edges: edges
                    .split('+')
                    .map(str::trim)
                    .filter(|e| !e.is_empty())
                    .map(str::to_string)
                    .collect(),
            })
        })
        .collect::<Result<_, String>>()?;
    if sites.is_empty() {
        return Err("SITES_MISSING: no site configured".into());
    }
    Ok(sites)
}

/// One change of a sector's coverage.
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub at_ms: u64,
    pub sector: String,
    pub from: Coverage,
    pub to: Coverage,
    pub edges: Vec<String>,
    /// When the site's last sealed message arrived.
    pub last_seen_ms: u64,
    /// For REHOMED: the neighbour carrying the sensors.
    pub neighbour: Option<String>,
}

impl Change {
    /// The event for the core's log (`site_lost`, `coverage_gap`, `sensors_rehomed` or
    /// `coverage_restored`). `stale_tracks` is how many system tracks are now shown stale.
    pub fn event(&self, stale_tracks: usize) -> Value {
        let kind = match self.to {
            Coverage::Lost => "site_lost",
            Coverage::NoCoverage => "coverage_gap",
            Coverage::Rehomed => "sensors_rehomed",
            Coverage::Live => "coverage_restored",
        };
        let mut e = json!({"kind": kind, "t_ms": self.at_ms, "sector": self.sector,
                           "from": self.from.as_str(), "to": self.to.as_str(),
                           "edges": self.edges, "last_seen_ms": self.last_seen_ms});
        if self.to == Coverage::NoCoverage {
            e["consoles"] = json!("ALL");
            e["stale_tracks"] = json!(stale_tracks);
        }
        if self.to == Coverage::Rehomed {
            // RH-4: the neighbour carries the site's tracks; none of them is shown stale now.
            e["stale_tracks"] = json!(stale_tracks);
        }
        if let Some(n) = &self.neighbour {
            e["neighbour"] = json!(n);
        }
        e
    }

    /// The alerts raised: NO COVERAGE is a WARNING (C-3's Warning/Critical tier) and a P1 to
    /// Security Operations and ATC Shift Supervisors. Coverage restored is an ADVISORY.
    pub fn alerts(&self) -> Vec<Value> {
        match self.to {
            Coverage::NoCoverage => vec![
                json!({"kind": "alert", "t_ms": self.at_ms, "level": "WARNING", "priority": "WARNING",
                       "code": "SECTOR_NO_COVERAGE", "origin": "core", "sector": self.sector,
                       "message": format!("NO COVERAGE: sector {}; both edges ({}) lost and no neighbour carries its sensors; last-known tracks shown stale", self.sector, self.edges.join(", "))}),
                json!({"kind": "alert", "t_ms": self.at_ms, "level": "WARNING", "priority": "P1",
                       "code": "SECTOR_NO_COVERAGE", "origin": "core", "sector": self.sector,
                       "to": ["SECURITY_OPERATIONS", "ATC_SHIFT_SUPERVISOR"],
                       "message": format!("P1: sector {} has NO COVERAGE", self.sector)}),
            ],
            Coverage::Live if self.from == Coverage::NoCoverage => vec![
                json!({"kind": "alert", "t_ms": self.at_ms, "level": "ADVISORY", "priority": "P3",
                       "code": "SECTOR_COVERAGE_RESTORED", "origin": "core", "sector": self.sector,
                       "message": format!("Coverage restored: sector {} is live again", self.sector)}),
            ],
            _ => Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct Site {
    cfg: SiteConfig,
    state: Coverage,
    last_seen_ms: u64,
    lost_at_ms: Option<u64>,
    neighbour_available: bool,
    neighbour: Option<String>,
}

/// The core's coverage rule over every configured site. Starts LIVE, with every site counted
/// as heard from at the start time (a site that never speaks is lost [`SITE_SILENT_MS`] later).
#[derive(Debug, Clone)]
pub struct CoverageRule {
    sites: Vec<Site>,
}

impl CoverageRule {
    pub fn new(sites: Vec<SiteConfig>, now_ms: u64) -> Result<Self, String> {
        let (mut sectors, mut edges) = (BTreeSet::new(), BTreeSet::new());
        for s in &sites {
            if s.sector.is_empty() || s.edges.is_empty() {
                return Err(format!(
                    "SITE_INCOMPLETE: {:?} needs a sector and its edges",
                    s
                ));
            }
            if !sectors.insert(s.sector.clone()) {
                return Err(format!("SITE_DUPLICATE: sector {} named twice", s.sector));
            }
            for e in &s.edges {
                if !edges.insert(e.clone()) {
                    return Err(format!("EDGE_IN_TWO_SITES: {e}"));
                }
            }
        }
        if sites.is_empty() {
            return Err("SITES_MISSING: no site configured".into());
        }
        Ok(Self {
            sites: sites
                .into_iter()
                .map(|cfg| Site {
                    cfg,
                    state: Coverage::Live,
                    last_seen_ms: now_ms,
                    lost_at_ms: None,
                    // Until RH-1 says otherwise, a neighbour may take the sensors.
                    neighbour_available: true,
                    neighbour: None,
                })
                .collect(),
        })
    }

    fn change(s: &mut Site, at_ms: u64, to: Coverage) -> Change {
        let c = Change {
            at_ms,
            sector: s.cfg.sector.clone(),
            from: s.state,
            to,
            edges: s.cfg.edges.clone(),
            last_seen_ms: s.last_seen_ms,
            neighbour: if to == Coverage::Rehomed {
                s.neighbour.clone()
            } else {
                None
            },
        };
        s.state = to;
        c
    }

    /// A sealed message (track batch or presence) accepted from `edge` at `at_ms`. A message
    /// from an edge the core does not know changes nothing.
    pub fn seen(&mut self, edge: &str, at_ms: u64) -> Option<Change> {
        let s = self
            .sites
            .iter_mut()
            .find(|s| s.cfg.edges.iter().any(|e| e == edge))?;
        // Only a message newer than the last one counts: the same message read again (the
        // intake reports each edge's latest time on every tick) is not a sign of life.
        if at_ms <= s.last_seen_ms {
            return None;
        }
        s.last_seen_ms = at_ms;
        if s.state == Coverage::Live {
            return None;
        }
        s.lost_at_ms = None;
        s.neighbour = None;
        // RH-4: "no neighbour has room" was said about that loss; a later loss asks again.
        s.neighbour_available = true;
        Some(Self::change(s, at_ms, Coverage::Live))
    }

    /// RH-1: whether the site's designated neighbour can take its sensors (reachable and
    /// listed in the site's signed configuration). Unknown sectors are ignored.
    pub fn set_neighbour_available(&mut self, sector: &str, available: bool) {
        if let Some(s) = self.sites.iter_mut().find(|s| s.cfg.sector == sector) {
            s.neighbour_available = available;
        }
    }

    /// RH-1: the neighbour now carries the lost site's sensors. Only a LOST site can be
    /// re-homed (a re-home after NO COVERAGE was declared also ends the gap).
    pub fn rehomed(&mut self, sector: &str, neighbour: &str, at_ms: u64) -> Option<Change> {
        let s = self.sites.iter_mut().find(|s| s.cfg.sector == sector)?;
        if !matches!(s.state, Coverage::Lost | Coverage::NoCoverage) {
            return None;
        }
        s.neighbour = Some(neighbour.to_string());
        Some(Self::change(s, at_ms, Coverage::Rehomed))
    }

    /// Advances the rule to `now_ms` (call at least every 100 ms). Returns every change.
    pub fn tick(&mut self, now_ms: u64) -> Vec<Change> {
        let mut out = Vec::new();
        for s in &mut self.sites {
            if s.state == Coverage::Live && now_ms.saturating_sub(s.last_seen_ms) >= SITE_SILENT_MS
            {
                s.lost_at_ms = Some(now_ms);
                out.push(Self::change(s, now_ms, Coverage::Lost));
            }
            if s.state == Coverage::Lost {
                let lost_at = s.lost_at_ms.unwrap_or(now_ms);
                // Waiting for a neighbour never takes longer than DECLARE_WITHIN_MS.
                let deadline = (s.last_seen_ms + REHOME_DEADLINE_MS)
                    .min(lost_at + DECLARE_WITHIN_MS - TICK_MARGIN_MS);
                if !s.neighbour_available || now_ms >= deadline {
                    out.push(Self::change(s, now_ms, Coverage::NoCoverage));
                }
            }
        }
        out
    }

    /// RH-5 (#421): when the core last accepted a sealed message from the sector's site.
    pub fn last_seen(&self, sector: &str) -> Option<u64> {
        self.sites
            .iter()
            .find(|s| s.cfg.sector == sector)
            .map(|s| s.last_seen_ms)
    }

    /// A sector's coverage now.
    pub fn status(&self, sector: &str) -> Option<Coverage> {
        self.sites
            .iter()
            .find(|s| s.cfg.sector == sector)
            .map(|s| s.state)
    }

    /// RH-4: the neighbour a REHOMED sector's sensors went to.
    pub fn neighbour(&self, sector: &str) -> Option<String> {
        self.sites
            .iter()
            .find(|s| s.cfg.sector == sector)
            .and_then(|s| s.neighbour.clone())
    }

    /// Edges whose tracks must be shown stale: those of every LOST or NO_COVERAGE site.
    pub fn lost_edges(&self) -> Vec<String> {
        self.sites
            .iter()
            .filter(|s| matches!(s.state, Coverage::Lost | Coverage::NoCoverage))
            .flat_map(|s| s.cfg.edges.iter().cloned())
            .collect()
    }

    /// Every sector and its coverage, for the console picture.
    pub fn to_json(&self) -> Value {
        Value::Array(
            self.sites
                .iter()
                .map(|s| {
                    json!({"sector": s.cfg.sector, "coverage": s.state.as_str(),
                                "edges": s.cfg.edges, "neighbour": s.neighbour})
                })
                .collect(),
        )
    }
}

/// The caller ticks at most every 100 ms; the deadline keeps that much in hand so the gap is
/// declared within [`DECLARE_WITHIN_MS`] of the loss, never just after it.
const TICK_MARGIN_MS: u64 = 100;

#[cfg(test)]
mod tests {
    use super::*;

    fn rule() -> CoverageRule {
        CoverageRule::new(
            parse_sites("SW-04=EDGE-SW-04A+EDGE-SW-04B; SW-07=EDGE-SW-07A+EDGE-SW-07B").unwrap(),
            0,
        )
        .unwrap()
    }

    /// Ticks every `step` ms from `from` to `to`, sending presence from SW-07 only.
    fn run(r: &mut CoverageRule, from: u64, to: u64, step: u64) -> Vec<Change> {
        let mut out = Vec::new();
        let mut t = from;
        while t <= to {
            if t.is_multiple_of(PRESENCE_EVERY_MS) {
                r.seen("EDGE-SW-07A", t);
            }
            out.extend(r.tick(t));
            t += step;
        }
        out
    }

    #[test]
    fn presence_from_either_edge_keeps_a_site_live() {
        let mut r = rule();
        for t in (0u64..20_000).step_by(50) {
            if t.is_multiple_of(250) {
                // The primary is gone at 5 s (N+1); only the standby speaks after that.
                r.seen(
                    if t < 5_000 {
                        "EDGE-SW-04A"
                    } else {
                        "EDGE-SW-04B"
                    },
                    t,
                );
                r.seen("EDGE-SW-07A", t);
            }
            assert!(r.tick(t).is_empty(), "change at {t}");
        }
        assert_eq!(r.status("SW-04"), Some(Coverage::Live));
    }

    #[test]
    fn one_late_message_never_loses_a_site() {
        let mut r = rule();
        // Messages at 0, 250, then nothing until 1,200 (three missed), then back.
        r.seen("EDGE-SW-04A", 250);
        let mut changes = Vec::new();
        for t in (0..=1_200).step_by(50) {
            changes.extend(r.tick(t).into_iter().filter(|c| c.sector == "SW-04"));
        }
        r.seen("EDGE-SW-04B", 1_200);
        assert!(changes.is_empty(), "{changes:?}");
    }

    #[test]
    fn no_neighbour_means_no_coverage_at_once() {
        let mut r = rule();
        r.set_neighbour_available("SW-04", false);
        r.seen("EDGE-SW-04A", 1_000);
        let ch: Vec<Change> = run(&mut r, 1_000, 5_000, 50)
            .into_iter()
            .filter(|c| c.sector == "SW-04")
            .collect();
        assert_eq!(ch.len(), 2, "{ch:?}");
        assert_eq!((ch[0].to, ch[0].at_ms), (Coverage::Lost, 2_000));
        assert_eq!((ch[1].to, ch[1].at_ms), (Coverage::NoCoverage, 2_000));
        assert_eq!(r.lost_edges(), vec!["EDGE-SW-04A", "EDGE-SW-04B"]);
        let e = ch[1].event(3);
        assert_eq!(e["kind"], "coverage_gap");
        assert_eq!(e["consoles"], "ALL");
        assert_eq!(e["stale_tracks"], 3);
        let alerts = ch[1].alerts();
        assert!(alerts.iter().any(|a| a["priority"] == "P1"));
        assert!(alerts
            .iter()
            .any(|a| a["level"] == "WARNING" && a["code"] == "SECTOR_NO_COVERAGE"));
    }

    #[test]
    fn a_neighbour_that_never_takes_over_still_gives_no_coverage_within_1_s() {
        for step in [10, 50, 100] {
            let mut r = rule();
            r.seen("EDGE-SW-04A", 1_000);
            let ch: Vec<Change> = run(&mut r, 1_000, 6_000, step)
                .into_iter()
                .filter(|c| c.sector == "SW-04")
                .collect();
            let lost = ch.iter().find(|c| c.to == Coverage::Lost).unwrap();
            let gap = ch.iter().find(|c| c.to == Coverage::NoCoverage).unwrap();
            assert!(
                gap.at_ms - lost.at_ms <= DECLARE_WITHIN_MS,
                "step {step}: {ch:?}"
            );
            // The neighbour had until 1.9 s after the last message (RH-1's 2 s budget).
            assert!(gap.at_ms >= 1_000 + REHOME_DEADLINE_MS - TICK_MARGIN_MS);
        }
    }

    #[test]
    fn a_rehome_in_time_means_no_gap() {
        let mut r = rule();
        r.seen("EDGE-SW-04A", 1_000);
        let mut ch = run(&mut r, 1_000, 2_500, 50);
        ch.extend(r.rehomed("SW-04", "EDGE-SW-07A", 2_500));
        ch.extend(run(&mut r, 2_550, 10_000, 50));
        let ch: Vec<Coverage> = ch
            .into_iter()
            .filter(|c| c.sector == "SW-04")
            .map(|c| c.to)
            .collect();
        assert_eq!(ch, vec![Coverage::Lost, Coverage::Rehomed]);
        assert!(r.lost_edges().is_empty(), "re-homed tracks are live");
    }

    #[test]
    fn the_sites_own_edge_coming_back_restores_coverage() {
        let mut r = rule();
        r.set_neighbour_available("SW-04", false);
        run(&mut r, 0, 3_000, 50);
        assert_eq!(r.status("SW-04"), Some(Coverage::NoCoverage));
        let c = r.seen("EDGE-SW-04B", 3_100).unwrap();
        assert_eq!((c.from, c.to), (Coverage::NoCoverage, Coverage::Live));
        assert_eq!(c.event(0)["kind"], "coverage_restored");
        assert_eq!(c.alerts()[0]["code"], "SECTOR_COVERAGE_RESTORED");
        assert!(r.lost_edges().is_empty());
        // An unknown edge changes nothing.
        assert!(r.seen("EDGE-ROGUE", 3_200).is_none());
    }

    #[test]
    fn an_old_message_read_again_never_ends_a_gap() {
        let mut r = rule();
        r.set_neighbour_available("SW-04", false);
        r.seen("EDGE-SW-04A", 500);
        let mut ch = Vec::new();
        for t in (500u64..=6_000).step_by(50) {
            // Every tick re-reads the edge's last time, as the shipped core does.
            ch.extend(r.seen("EDGE-SW-04A", 500));
            ch.extend(r.tick(t));
        }
        let to: Vec<Coverage> = ch
            .iter()
            .filter(|c| c.sector == "SW-04")
            .map(|c| c.to)
            .collect();
        assert_eq!(to, vec![Coverage::Lost, Coverage::NoCoverage], "{ch:?}");
        // A newer message does end it.
        assert_eq!(
            r.seen("EDGE-SW-04A", 6_001).map(|c| c.to),
            Some(Coverage::Live)
        );
    }

    #[test]
    fn a_bad_configuration_is_refused_whole() {
        for bad in [
            "",
            "SW-04",
            "SW-04=",
            "SW-04=A+B;SW-04=C",
            "SW-04=A+B;SW-07=B+C",
        ] {
            let r = parse_sites(bad).and_then(|s| CoverageRule::new(s, 0));
            assert!(r.is_err(), "{bad:?} accepted");
        }
    }
}
