//! RH-4 (#420; blueprint 4.5, TC-G-10): neighbours tell the core about re-homing.
//!
//! A neighbour edge that re-homes a lost site's sensors (RH-1, `sensors_rehomed`), or that is
//! the one to see that no signed neighbour has room (RH-2, `rehome_no_neighbour_room`), puts a
//! note (`nexus_rehome::Note`) inside its own sealed batch to the core (N-4). The core acts on it
//! only when all of these hold:
//!
//! ```text
//!  sealed batch opened (N-4: the edge's own keys, subject, HMAC, age, replay)  else: refused at N-4
//!   └─ note well formed (nad.rehome-note.v1) ....................... else REHOME_NOTE_MALFORMED
//!   └─ batch no older than NOTE_MAX_AGE_MS ........................... else REHOME_NOTE_STALE
//!   └─ the site is a sector the core watches (NAD_SITES) ........ else REHOME_NOTE_UNKNOWN_SITE
//!   └─ the core holds that site's signed neighbour list ..... else REHOME_NOTE_NO_SIGNED_LIST
//!   └─ the sender (from the batch's keys, never the note) is in it  else REHOME_NOTE_NOT_LISTED
//!   └─ the core itself holds the sector LOST (or NO_COVERAGE) ...... else REHOME_NOTE_NOT_LOST
//!         sensors_rehomed          ─► CoverageRule::rehomed: REHOMED, tracks no longer stale
//!         rehome_no_neighbour_room ─► set_neighbour_available(false): NO COVERAGE at once
//!  every refusal: security.audit.v1 DENY, and nothing changes
//! ```
//!
//! **Held, not acted on, while the core still hears the site.** The neighbour sees the loss from
//! the site's 50 ms beacons (~170 ms) and re-homes within ~150–700 ms; the core declares a site
//! LOST only after [`SITE_SILENT_MS`] without a sealed message from it. So a true note usually
//! arrives while the core still holds the sector LIVE. Such a note is **held** for at most
//! [`NOTE_HOLD_MS`] and changes nothing: it is applied the moment the core's own silence rule
//! declares the sector LOST, and refused (audited) if that does not happen in time. A note is
//! therefore only ever applied with two witnesses: the neighbour's, and the core's own silence.
//!
//! **No note, no change.** CORE-6's deadline stays the backstop: NO COVERAGE within
//! [`crate::coverage::DECLARE_WITHIN_MS`] of the loss whether or not a note comes.
//!
//! **Where the signed lists come from.** The same signed site configuration RH-1 uses
//! (`nexus_rehome::verify`, P-256, the configuration key `NAD_MODE_KEY`); the shipped core loads
//! them from `NAD_REHOME_SITES` and refuses to start if one does not verify or does not match
//! `NAD_SITES` (services/core `intake.rs`). This module only takes the verified lists.
//!
//! RH-5 (#421): the core is the neighbours' second witness. [`WitnessPost`] says, for every
//! sector with a signed list, what the core holds (LIVE, LOST, NO_COVERAGE, REHOMED) and how long
//! it has gone without hearing the site, to each signed neighbour only, every
//! `WITNESS_EVERY_MS` and at once on a change. The caller seals each statement with that
//! neighbour's own link keys (`nexus_track_link::seal_witness`) and posts it on
//! `nad.witness.<neighbour>`. A neighbour claims only when the core also holds the site lost.

use std::collections::BTreeMap;
use std::time::SystemTime;

use nexus_rehome::{Note, NoteKind};
use nexus_security::access::{audit_event, Decision, LoginRequest};
use serde_json::{json, Value};

use crate::coverage::{Change, Coverage, CoverageRule, SITE_SILENT_MS};

/// A note in a batch older than this (by the batch's own time) is refused as stale: it was
/// about an earlier loss (e.g. replayed from an edge's buffer long after).
pub const NOTE_MAX_AGE_MS: u64 = 10_000;
/// How long a note for a sector the core still holds LIVE waits for the core's own verdict.
/// The core declares the loss at most [`SITE_SILENT_MS`] after the site's last message (which
/// came before the note), plus one 50 ms tick; the rest is margin.
pub const NOTE_HOLD_MS: u64 = SITE_SILENT_MS + 200;

/// Each watched sector's signed neighbour list (from the verified site configurations).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignedNeighbours {
    by_sector: BTreeMap<String, Vec<String>>,
}

impl SignedNeighbours {
    /// `neighbours` must come from a verified site configuration for `sector`.
    pub fn insert(&mut self, sector: &str, neighbours: Vec<String>) {
        self.by_sector.insert(sector.to_string(), neighbours);
    }

    /// The signed list for `sector`, if the core holds one.
    pub fn of(&self, sector: &str) -> Option<&[String]> {
        self.by_sector.get(sector).map(Vec::as_slice)
    }

    /// `edge` is a signed neighbour of `sector`.
    pub fn listed(&self, sector: &str, edge: &str) -> bool {
        self.of(sector).is_some_and(|l| l.iter().any(|n| n == edge))
    }
}

/// What came of one or more notes: lines for the core's log (named by `kind`, as the coverage
/// rule's) and the coverage changes they made.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Judged {
    pub lines: Vec<Value>,
    pub changes: Vec<Change>,
}

impl Judged {
    fn extend(&mut self, o: Judged) {
        self.lines.extend(o.lines);
        self.changes.extend(o.changes);
    }
}

#[derive(Debug, Clone)]
struct Held {
    from: String,
    note: Note,
    at_ms: u64,
    /// `rehome_note_held` has been logged for it.
    announced: bool,
}

/// The core's desk for re-home notes: the signed lists and the notes being held.
#[derive(Debug, Clone, Default)]
pub struct NoteDesk {
    neighbours: SignedNeighbours,
    held: Vec<Held>,
}

fn audit(from: &str, sector: &str, decision: Decision, codes: &[&str], response: &str) -> Value {
    audit_event(
        &LoginRequest {
            principal: format!("edge:{from}"),
            role: "EDGE_NODE".into(),
            local: false,
            device_fingerprint: from.into(),
            source_ip: "bus".into(),
        },
        "SECTOR_REHOME_NOTE",
        &format!("sector/{sector}/coverage"),
        decision,
        codes,
        response,
        SystemTime::now(),
    )
}

fn refused(t: u64, from: &str, sector: &str, note: &str, code: &str, why: &str) -> Judged {
    Judged {
        lines: vec![
            json!({"kind": "rehome_note_refused", "t_ms": t, "from": from,
            "sector": sector, "note": note, "reason": code, "detail": why,
            "audit": audit(from, sector, Decision::Deny, &[code],
                &format!("note from {from} refused, coverage unchanged: {why}"))}),
        ],
        changes: Vec::new(),
    }
}

/// A note that reached a core with no coverage rule (no `NAD_SITES`): refused and audited.
pub fn refuse_unwatched(from: &str, note: &Value, now_ms: u64) -> Judged {
    let n = Note::parse(note).ok();
    refused(
        now_ms,
        from,
        n.as_ref().map_or("unknown", |n| n.site.as_str()),
        n.as_ref().map_or("unknown", |n| n.kind.as_str()),
        "REHOME_NOTE_UNKNOWN_SITE",
        "the core watches no sector (NAD_SITES is not set)",
    )
}

impl NoteDesk {
    pub fn new(neighbours: SignedNeighbours) -> Self {
        NoteDesk {
            neighbours,
            held: Vec::new(),
        }
    }

    pub fn neighbours(&self) -> &SignedNeighbours {
        &self.neighbours
    }

    /// Notes waiting for the core's own verdict on their sector.
    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// RH-5 (#421) follow-on: whether the core holds `sector` LOST (or NO_COVERAGE), answered
    /// only to an edge in that sector's signed neighbour list.
    pub fn lost_for(
        &self,
        rule: &CoverageRule,
        sector: &str,
        asker: &str,
    ) -> Result<bool, &'static str> {
        if !self.neighbours.listed(sector, asker) {
            return Err("REHOME_NOTE_NOT_LISTED");
        }
        rule.status(sector)
            .map(|c| matches!(c, Coverage::Lost | Coverage::NoCoverage))
            .ok_or("REHOME_NOTE_UNKNOWN_SITE")
    }

    /// One note, from the edge whose keys sealed the batch (`from`), in a batch made at
    /// `batch_ms`, accepted by the intake; `now_ms` is the core's time.
    pub fn receive(
        &mut self,
        rule: &mut CoverageRule,
        from: &str,
        note: &Value,
        batch_ms: u64,
        now_ms: u64,
    ) -> Judged {
        let t = now_ms;
        let note = match Note::parse(note) {
            Ok(n) => n,
            Err(code) => return refused(t, from, "unknown", "unknown", code, "not a re-home note"),
        };
        let (site, kind) = (note.site.as_str(), note.kind.as_str());
        if now_ms.saturating_sub(batch_ms) > NOTE_MAX_AGE_MS {
            return refused(
                t,
                from,
                site,
                kind,
                "REHOME_NOTE_STALE",
                &format!(
                    "the batch is {} ms old (at most {NOTE_MAX_AGE_MS})",
                    now_ms - batch_ms
                ),
            );
        }
        if rule.status(site).is_none() {
            return refused(
                t,
                from,
                site,
                kind,
                "REHOME_NOTE_UNKNOWN_SITE",
                "the core does not watch this sector",
            );
        }
        if self.neighbours.of(site).is_none() {
            return refused(
                t,
                from,
                site,
                kind,
                "REHOME_NOTE_NO_SIGNED_LIST",
                "the core holds no signed neighbour list for this sector",
            );
        }
        if !self.neighbours.listed(site, from) {
            return refused(
                t,
                from,
                site,
                kind,
                "REHOME_NOTE_NOT_LISTED",
                &format!("{from} is not a signed neighbour of {site}"),
            );
        }
        let h = Held {
            from: from.to_string(),
            note,
            at_ms: now_ms,
            announced: false,
        };
        self.decide(rule, h, now_ms)
    }

    /// Advances the held notes to `now_ms` (call after `CoverageRule::tick` on every tick): a
    /// note whose sector the core now holds LOST is applied; one whose hold ran out is refused.
    pub fn tick(&mut self, rule: &mut CoverageRule, now_ms: u64) -> Judged {
        let mut out = Judged::default();
        for h in std::mem::take(&mut self.held) {
            out.extend(self.decide(rule, h, now_ms));
        }
        out
    }

    fn decide(&mut self, rule: &mut CoverageRule, mut h: Held, now_ms: u64) -> Judged {
        let (site, kind, from) = (h.note.site.clone(), h.note.kind, h.from.clone());
        let k = kind.as_str();
        let Some(status) = rule.status(&site) else {
            return refused(
                now_ms,
                &from,
                &site,
                k,
                "REHOME_NOTE_UNKNOWN_SITE",
                "sector gone",
            );
        };
        let held_ms = now_ms - h.at_ms;
        let accepted = |changes: Vec<Change>, what: &str| {
            let changed = !changes.is_empty();
            Judged {
                lines: vec![
                    json!({"kind": "rehome_note_accepted", "t_ms": now_ms, "from": from,
                    "sector": site, "note": k, "held_ms": held_ms, "changed": changed,
                    "detail": what,
                    "audit": audit(&from, &site, Decision::Allow, &[k],
                        &format!("note from signed neighbour {from}: {what}"))}),
                ],
                changes,
            }
        };
        match (kind, status) {
            (_, Coverage::Live) => {
                if held_ms >= NOTE_HOLD_MS {
                    return refused(
                        now_ms,
                        &from,
                        &site,
                        k,
                        "REHOME_NOTE_NOT_LOST",
                        &format!(
                            "the core still hears {site}'s own edges ({held_ms} ms after the note)"
                        ),
                    );
                }
                let mut j = Judged::default();
                if !h.announced {
                    h.announced = true;
                    j.lines
                        .push(json!({"kind": "rehome_note_held", "t_ms": now_ms,
                        "from": from, "sector": site, "note": k,
                        "until_ms": now_ms + NOTE_HOLD_MS,
                        "detail": "the core still hears the site; held until the core's own \
                                   silence rule declares it lost"}));
                }
                self.held.push(h);
                j
            }
            (NoteKind::SensorsRehomed, Coverage::Lost | Coverage::NoCoverage) => {
                let c = rule.rehomed(&site, &from, now_ms);
                accepted(
                    c.into_iter().collect(),
                    &format!("{from} carries {site}'s sensors; REHOMED, its tracks live again"),
                )
            }
            (NoteKind::NoNeighbourRoom, Coverage::Lost) => {
                rule.set_neighbour_available(&site, false);
                accepted(
                    rule.tick(now_ms),
                    &format!("no signed neighbour has room for {site}; NO COVERAGE at once"),
                )
            }
            (NoteKind::NoNeighbourRoom, Coverage::NoCoverage) => {
                accepted(Vec::new(), &format!("{site} already shows NO COVERAGE"))
            }
            (NoteKind::SensorsRehomed, Coverage::Rehomed)
                if rule.neighbour(&site).as_deref() == Some(from.as_str()) =>
            {
                accepted(Vec::new(), &format!("{site} already re-homed to {from}"))
            }
            (_, Coverage::Rehomed) => refused(
                now_ms,
                &from,
                &site,
                k,
                "REHOME_NOTE_NOT_LOST",
                &format!(
                    "{site} is already re-homed to {}",
                    rule.neighbour(&site).unwrap_or_default()
                ),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coverage::{parse_sites, DECLARE_WITHIN_MS, PRESENCE_EVERY_MS};
    use nexus_rehome::NOTE_SCHEMA;

    const N1: &str = "EDGE-SW-07A";
    const N2: &str = "EDGE-SW-09A";
    const ROGUE: &str = "EDGE-SW-66A";

    fn setup() -> (CoverageRule, NoteDesk) {
        let rule = CoverageRule::new(
            parse_sites(
                "SW-04=EDGE-SW-04A+EDGE-SW-04B; SW-07=EDGE-SW-07A+EDGE-SW-07B; \
                 SW-09=EDGE-SW-09A+EDGE-SW-09B; SW-66=EDGE-SW-66A",
            )
            .unwrap(),
            0,
        )
        .unwrap();
        let mut nb = SignedNeighbours::default();
        nb.insert("SW-04", vec![N1.into(), N2.into()]);
        (rule, NoteDesk::new(nb))
    }

    fn note(kind: NoteKind) -> Value {
        Note::new(kind, "SW-04").to_json()
    }

    /// The core's loop for one tick, as the shipped core runs it: the site's own edges (if
    /// `site_alive`) and the neighbours' presence, the notes that arrived, the rule, the desk.
    fn step(
        r: &mut CoverageRule,
        d: &mut NoteDesk,
        t: u64,
        site_alive: bool,
        notes: &[(&str, Value)],
    ) -> Judged {
        if t.is_multiple_of(PRESENCE_EVERY_MS) {
            if site_alive {
                r.seen("EDGE-SW-04A", t);
            }
            for e in ["EDGE-SW-07A", "EDGE-SW-09A", "EDGE-SW-66A"] {
                r.seen(e, t);
            }
        }
        let mut j = Judged::default();
        for (from, n) in notes {
            j.extend(d.receive(r, from, n, t, t));
        }
        let ch = r.tick(t);
        j.changes.extend(ch);
        j.extend(d.tick(r, t));
        j
    }

    fn sector(j: &Judged) -> Vec<(Coverage, u64)> {
        j.changes
            .iter()
            .filter(|c| c.sector == "SW-04")
            .map(|c| (c.to, c.at_ms))
            .collect()
    }

    fn kinds(j: &Judged) -> Vec<String> {
        j.lines
            .iter()
            .map(|l| l["kind"].as_str().unwrap().to_string())
            .collect()
    }

    /// Runs from `from` to `to` every 50 ms; the site's own edges stop at `site_until`.
    fn run(
        r: &mut CoverageRule,
        d: &mut NoteDesk,
        from: u64,
        to: u64,
        site_until: u64,
        notes_at: &[(u64, &str, Value)],
    ) -> Judged {
        let mut out = Judged::default();
        let mut t = from;
        while t <= to {
            let ns: Vec<(&str, Value)> = notes_at
                .iter()
                .filter(|(at, _, _)| *at == t)
                .map(|(_, f, n)| (*f, n.clone()))
                .collect();
            out.extend(step(r, d, t, t < site_until, &ns));
            t += 50;
        }
        out
    }

    #[test]
    fn a_rehome_note_sent_before_the_core_sees_the_loss_is_held_then_applied_at_the_loss() {
        let (mut r, mut d) = setup();
        // The site's last message at 1,000; the neighbour re-homes and tells the core at 1,400
        // (it saw the loss from the beacons long before the core's 1 s of silence).
        let j = run(
            &mut r,
            &mut d,
            0,
            4_000,
            1_001,
            &[(1_400, N1, note(NoteKind::SensorsRehomed))],
        );
        assert_eq!(
            sector(&j),
            vec![(Coverage::Lost, 2_000), (Coverage::Rehomed, 2_000)],
            "{j:?}"
        );
        assert_eq!(
            kinds(&j),
            vec!["rehome_note_held", "rehome_note_accepted"],
            "{j:?}"
        );
        let acc = &j.lines[1];
        assert_eq!(acc["from"], N1);
        assert_eq!(acc["held_ms"], 600);
        assert_eq!(acc["audit"]["decision"], "ALLOW");
        // The neighbour carries the tracks: none of the site's edges is shown stale.
        assert!(r.lost_edges().is_empty(), "{:?}", r.lost_edges());
        assert_eq!(r.neighbour("SW-04").as_deref(), Some(N1));
        // Never a NO COVERAGE.
        assert!(!sector(&j).iter().any(|(c, _)| *c == Coverage::NoCoverage));
        assert_eq!(d.held(), 0);
    }

    #[test]
    fn no_room_means_no_coverage_at_the_loss_not_at_the_deadline() {
        let (mut r, mut d) = setup();
        let j = run(
            &mut r,
            &mut d,
            0,
            4_000,
            1_001,
            &[(1_300, N2, note(NoteKind::NoNeighbourRoom))],
        );
        assert_eq!(
            sector(&j),
            vec![(Coverage::Lost, 2_000), (Coverage::NoCoverage, 2_000)],
            "{j:?}"
        );
        // Without the note the deadline gives NO COVERAGE at 2,900 (CORE-6): 900 ms later.
        let (mut r0, mut d0) = setup();
        let j0 = run(&mut r0, &mut d0, 0, 4_000, 1_001, &[]);
        assert_eq!(
            sector(&j0),
            vec![(Coverage::Lost, 2_000), (Coverage::NoCoverage, 2_900)]
        );
        // The gap's event and alerts are CORE-6's own (every console, WARNING, P1).
        let gap = j
            .changes
            .iter()
            .find(|c| c.to == Coverage::NoCoverage)
            .unwrap();
        assert_eq!(gap.event(0)["consoles"], "ALL");
        assert!(gap.alerts().iter().any(|a| a["priority"] == "P1"));
        assert_eq!(r.lost_edges(), vec!["EDGE-SW-04A", "EDGE-SW-04B"]);
    }

    #[test]
    fn no_room_is_about_one_loss_and_forgotten_when_the_site_returns() {
        let (mut r, mut d) = setup();
        let j = run(
            &mut r,
            &mut d,
            0,
            3_000,
            1_001,
            &[(1_300, N1, note(NoteKind::NoNeighbourRoom))],
        );
        assert_eq!(
            sector(&j),
            vec![(Coverage::Lost, 2_000), (Coverage::NoCoverage, 2_000)]
        );
        // The site's own edge is back, then lost again, with no note this time: the neighbour
        // gets CORE-6's full wait again (NO COVERAGE at the deadline, not at once).
        assert!(r.seen("EDGE-SW-04B", 3_100).is_some());
        let j = run(&mut r, &mut d, 3_150, 6_000, 0, &[]);
        assert_eq!(
            sector(&j),
            vec![(Coverage::Lost, 4_100), (Coverage::NoCoverage, 5_000)]
        );
    }

    #[test]
    fn a_note_for_a_sector_already_lost_acts_at_once() {
        let (mut r, mut d) = setup();
        run(&mut r, &mut d, 0, 2_100, 1_001, &[]);
        assert_eq!(r.status("SW-04"), Some(Coverage::Lost));
        let j = d.receive(&mut r, N1, &note(NoteKind::SensorsRehomed), 2_120, 2_120);
        assert_eq!(sector(&j), vec![(Coverage::Rehomed, 2_120)]);
        assert_eq!(j.lines[0]["held_ms"], 0);
    }

    #[test]
    fn a_rehome_after_no_coverage_ends_the_gap() {
        let (mut r, mut d) = setup();
        run(&mut r, &mut d, 0, 3_500, 1_001, &[]);
        assert_eq!(r.status("SW-04"), Some(Coverage::NoCoverage));
        let j = d.receive(&mut r, N2, &note(NoteKind::SensorsRehomed), 3_520, 3_520);
        assert_eq!(sector(&j), vec![(Coverage::Rehomed, 3_520)]);
        assert!(r.lost_edges().is_empty());
    }

    #[test]
    fn a_note_for_a_live_sector_changes_nothing_and_is_refused_when_the_hold_runs_out() {
        let (mut r, mut d) = setup();
        // The site never goes quiet (e.g. only the neighbour's link to it was cut).
        let j = run(
            &mut r,
            &mut d,
            0,
            5_000,
            u64::MAX,
            &[
                (1_000, N1, note(NoteKind::SensorsRehomed)),
                (1_000, N2, note(NoteKind::NoNeighbourRoom)),
            ],
        );
        assert!(sector(&j).is_empty(), "{j:?}");
        assert_eq!(r.status("SW-04"), Some(Coverage::Live));
        let refused: Vec<&Value> = j
            .lines
            .iter()
            .filter(|l| l["kind"] == "rehome_note_refused")
            .collect();
        assert_eq!(refused.len(), 2, "{j:?}");
        for l in refused {
            assert_eq!(l["reason"], "REHOME_NOTE_NOT_LOST");
            assert_eq!(l["t_ms"], 1_000 + NOTE_HOLD_MS);
            assert_eq!(l["audit"]["decision"], "DENY");
            assert_eq!(l["audit"]["threat_indicators"][0], "REHOME_NOTE_NOT_LOST");
        }
        assert_eq!(d.held(), 0);
        // And a later real loss is judged afresh: no "no room" carried over.
        let j = run(&mut r, &mut d, 5_050, 9_000, 6_001, &[]);
        assert_eq!(
            sector(&j),
            vec![(Coverage::Lost, 7_000), (Coverage::NoCoverage, 7_900)]
        );
    }

    #[test]
    fn unlisted_unknown_unsigned_malformed_and_stale_notes_are_refused_and_change_nothing() {
        let (mut r, mut d) = setup();
        run(&mut r, &mut d, 0, 2_100, 1_001, &[]);
        assert_eq!(r.status("SW-04"), Some(Coverage::Lost));
        let other_site = Note::new(NoteKind::SensorsRehomed, "SW-07").to_json();
        let unknown = Note::new(NoteKind::SensorsRehomed, "NE-01").to_json();
        let mut wrong_schema = note(NoteKind::SensorsRehomed);
        wrong_schema["note_schema"] = json!("nad.rehome-note.v9");
        let rehomed = note(NoteKind::SensorsRehomed);
        // (from, note, batch time, core time, refusal)
        let cases: [(&str, &Value, u64, u64, &str); 6] = [
            // A trusted edge, but not in SW-04's signed list.
            (ROGUE, &rehomed, 2_150, 2_150, "REHOME_NOTE_NOT_LISTED"),
            // One of the site's own edges cannot re-home its own site.
            (
                "EDGE-SW-04B",
                &rehomed,
                2_150,
                2_150,
                "REHOME_NOTE_NOT_LISTED",
            ),
            // SW-07 is watched, but the core holds no signed list for it.
            (N1, &other_site, 2_150, 2_150, "REHOME_NOTE_NO_SIGNED_LIST"),
            (N1, &unknown, 2_150, 2_150, "REHOME_NOTE_UNKNOWN_SITE"),
            (N1, &wrong_schema, 2_150, 2_150, "REHOME_NOTE_MALFORMED"),
            // A listed neighbour's note from a batch made 10.001 s before it was read.
            (
                N1,
                &rehomed,
                2_150,
                2_151 + NOTE_MAX_AGE_MS,
                "REHOME_NOTE_STALE",
            ),
        ];
        for (from, n, batch_ms, now, code) in cases {
            let j = d.receive(&mut r, from, n, batch_ms, now);
            assert!(j.changes.is_empty(), "{code}: {j:?}");
            assert_eq!(j.lines.len(), 1);
            assert_eq!(j.lines[0]["kind"], "rehome_note_refused");
            assert_eq!(j.lines[0]["reason"], code, "{j:?}");
            assert_eq!(j.lines[0]["audit"]["decision"], "DENY");
            assert_eq!(j.lines[0]["audit"]["threat_indicators"][0], code);
            assert_eq!(
                j.lines[0]["audit"]["actor"]["principal_id"],
                format!("edge:{from}")
            );
            assert_eq!(r.status("SW-04"), Some(Coverage::Lost));
        }
        assert_eq!(d.held(), 0);
        // CORE-6's deadline still applies after all of that.
        let j = run(&mut r, &mut d, 2_200, 3_500, 1_001, &[]);
        assert_eq!(sector(&j), vec![(Coverage::NoCoverage, 2_900)]);
    }

    #[test]
    fn a_repeated_note_is_quiet_and_a_conflicting_one_is_refused() {
        let (mut r, mut d) = setup();
        run(&mut r, &mut d, 0, 2_100, 1_001, &[]);
        let n = note(NoteKind::SensorsRehomed);
        assert_eq!(d.receive(&mut r, N1, &n, 2_150, 2_150).changes.len(), 1);
        // The same neighbour again (e.g. its retry): accepted, nothing changes, nothing denied.
        let j = d.receive(&mut r, N1, &n, 2_200, 2_200);
        assert!(j.changes.is_empty());
        assert_eq!(j.lines[0]["kind"], "rehome_note_accepted");
        assert_eq!(j.lines[0]["changed"], false);
        // Another neighbour says it has the sensors too, or that nobody has room: refused.
        for (from, k) in [
            (N2, NoteKind::SensorsRehomed),
            (N2, NoteKind::NoNeighbourRoom),
        ] {
            let j = d.receive(&mut r, from, &note(k), 2_250, 2_250);
            assert!(j.changes.is_empty());
            assert_eq!(j.lines[0]["reason"], "REHOME_NOTE_NOT_LOST", "{j:?}");
        }
        assert_eq!(r.neighbour("SW-04").as_deref(), Some(N1));
        // "No room" when NO COVERAGE is already shown: accepted, no change.
        let (mut r, mut d) = setup();
        run(&mut r, &mut d, 0, 3_500, 1_001, &[]);
        let j = d.receive(&mut r, N1, &note(NoteKind::NoNeighbourRoom), 3_520, 3_520);
        assert!(j.changes.is_empty());
        assert_eq!(j.lines[0]["changed"], false);
    }

    #[test]
    fn without_a_note_no_coverage_still_comes_within_1_s_of_the_loss() {
        for step_ms in [10u64, 50, 100] {
            let (mut r, mut d) = setup();
            let mut lost = None;
            let mut gap = None;
            let mut t = 0u64;
            while t <= 6_000 {
                if t.is_multiple_of(PRESENCE_EVERY_MS) && t < 1_001 {
                    r.seen("EDGE-SW-04A", t);
                }
                for c in r.tick(t).into_iter().chain(d.tick(&mut r, t).changes) {
                    if c.sector == "SW-04" {
                        match c.to {
                            Coverage::Lost => lost = Some(c.at_ms),
                            Coverage::NoCoverage => gap = Some(c.at_ms),
                            _ => {}
                        }
                    }
                }
                t += step_ms;
            }
            let (lost, gap) = (lost.unwrap(), gap.unwrap());
            assert!(
                gap - lost <= DECLARE_WITHIN_MS,
                "step {step_ms}: {lost} {gap}"
            );
        }
    }

    /// RH-5 (#421): the core tells each signed neighbour, and only them, what it holds.
    #[test]
    fn the_core_tells_only_the_signed_neighbours_what_it_holds() {
        let (mut r, mut d) = setup();
        let mut post = WitnessPost::default();
        let said = |out: &[WitnessOut]| -> Vec<(String, String, u64)> {
            out.iter()
                .map(|o| {
                    let w = nexus_rehome::Witness::from_json(&o.statement).unwrap();
                    (
                        o.neighbour.clone(),
                        w.says.as_str().to_string(),
                        w.silent_ms,
                    )
                })
                .collect()
        };
        // At once: SW-04 LIVE to its two neighbours; SW-07/09/66 have no signed list.
        run(&mut r, &mut d, 0, 0, 1_001, &[]);
        let out = post.due(&d, &r, 0);
        assert_eq!(
            said(&out),
            vec![(N1.into(), "LIVE".into(), 0), (N2.into(), "LIVE".into(), 0)]
        );
        assert_ne!(out[0].id, out[1].id);
        assert!(nexus_track_link_free_uuid_ms(&out[0].id) == Some(0));
        // Nothing new within the period.
        assert!(post.due(&d, &r, 100).is_empty());
        // Then every period: the site last heard at 1,000.
        run(&mut r, &mut d, 50, 1_000, 1_001, &[]);
        assert_eq!(said(&post.due(&d, &r, 1_000))[0].1, "LIVE");
        // The site goes quiet; the core declares LOST at 2,000: said at once, with how long.
        let mut lost_at = None;
        for t in (1_050..=2_100).step_by(50) {
            run(&mut r, &mut d, t, t, 1_001, &[]);
            let out = post.due(&d, &r, t);
            if let Some(o) = out.iter().find(|o| o.statement["state"] == "LOST") {
                lost_at.get_or_insert((t, o.statement["silent_ms"].as_u64().unwrap()));
            }
        }
        let (t, silent) = lost_at.expect("LOST said");
        assert_eq!(r.status("SW-04"), Some(Coverage::Lost));
        assert_eq!((t, silent), (2_000, 1_000));
    }

    fn nexus_track_link_free_uuid_ms(id: &str) -> Option<u64> {
        let h: String = id.chars().filter(|c| *c != '-').take(12).collect();
        u64::from_str_radix(&h, 16).ok()
    }

    #[test]
    fn only_a_listed_neighbour_may_ask_whether_a_site_is_lost() {
        let (mut r, mut d) = setup();
        assert_eq!(d.lost_for(&r, "SW-04", N1), Ok(false));
        run(&mut r, &mut d, 0, 2_100, 1_001, &[]);
        assert_eq!(d.lost_for(&r, "SW-04", N2), Ok(true));
        assert_eq!(
            d.lost_for(&r, "SW-04", ROGUE),
            Err("REHOME_NOTE_NOT_LISTED")
        );
        assert_eq!(d.lost_for(&r, "SW-07", N1), Err("REHOME_NOTE_NOT_LISTED"));
    }

    #[test]
    fn the_note_schema_is_the_one_the_edge_writes() {
        assert_eq!(note(NoteKind::SensorsRehomed)["note_schema"], NOTE_SCHEMA);
    }
}

/// RH-5 (#421): one statement for one neighbour, ready to seal.
#[derive(Debug, Clone, PartialEq)]
pub struct WitnessOut {
    pub neighbour: String,
    /// A UUIDv7 for the statement (age and replay are checked on it).
    pub id: String,
    pub statement: Value,
}

/// RH-5 (#421): what the core tells each signed neighbour, and when.
#[derive(Debug, Clone, Default)]
pub struct WitnessPost {
    last_ms: Option<u64>,
    said: std::collections::BTreeMap<String, Coverage>,
    n: u64,
}

/// A UUIDv7 from the time and a counter (unique within this core; not secret).
pub fn witness_id(ms: u64, n: u64) -> String {
    let mut b = [0u8; 16];
    b[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
    b[6..8].copy_from_slice(&(std::process::id() as u16).to_be_bytes());
    b[8..16].copy_from_slice(&n.to_be_bytes());
    b[6] = 0x70 | (b[6] & 0x0f);
    b[8] = 0x80 | (b[8] & 0x3f);
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

impl WitnessPost {
    /// The statements due at `now_ms`: every sector with a signed list, to each of its signed
    /// neighbours, when `WITNESS_EVERY_MS` has passed or a sector's state changed. Nothing for
    /// a sector without a signed list (no neighbour may act on it).
    pub fn due(&mut self, desk: &NoteDesk, rule: &CoverageRule, now_ms: u64) -> Vec<WitnessOut> {
        let sectors: Vec<(String, Coverage, u64, Vec<String>)> = desk
            .neighbours
            .by_sector
            .iter()
            .filter_map(|(sector, nb)| {
                Some((
                    sector.clone(),
                    rule.status(sector)?,
                    rule.last_seen(sector)?,
                    nb.clone(),
                ))
            })
            .collect();
        let changed = sectors
            .iter()
            .any(|(s, c, _, _)| self.said.get(s) != Some(c));
        let periodic = self
            .last_ms
            .is_none_or(|t| now_ms.saturating_sub(t) >= nexus_rehome::WITNESS_EVERY_MS);
        if !changed && !periodic {
            return Vec::new();
        }
        self.last_ms = Some(now_ms);
        let mut out = Vec::new();
        for (sector, cov, seen, nb) in sectors {
            self.said.insert(sector.clone(), cov);
            let says = match cov {
                Coverage::Live => nexus_rehome::CoreSays::Live,
                Coverage::Lost => nexus_rehome::CoreSays::Lost,
                Coverage::NoCoverage => nexus_rehome::CoreSays::NoCoverage,
                Coverage::Rehomed => nexus_rehome::CoreSays::Rehomed,
            };
            let statement = nexus_rehome::Witness {
                site: sector.clone(),
                says,
                silent_ms: now_ms.saturating_sub(seen),
            }
            .to_json();
            for neighbour in nb {
                self.n += 1;
                out.push(WitnessOut {
                    neighbour,
                    id: witness_id(now_ms, self.n),
                    statement: statement.clone(),
                });
            }
        }
        out
    }
}
