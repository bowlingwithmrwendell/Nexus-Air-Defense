//! RH-1 (#394): track IDs across a re-home. When a neighbour carries a lost site's sensors, a
//! track keeps the site's system ID only on a certain match (RH-1's `carry_ids`: the same
//! discrete Mode 3/A code, found once on each side, within the gate). Everything else is a new
//! track, and the site's old one stays stale. Never two live tracks for one aircraft.
//! Synthetic tracks only (G-4).

use nexus_system_picture::{Picture, Report, CARRY_GATE_M};

const SITE: [&str; 2] = ["SW04-A", "SW04-B"];
const NEIGHBOUR: &str = "SW07-A";
const SD_NM: f64 = 0.08;

fn site() -> Vec<String> {
    SITE.iter().map(|s| s.to_string()).collect()
}

/// One synthetic aircraft: start (east, north) in NM, speed, heading, squawk.
#[derive(Clone, Copy)]
struct Aircraft {
    e0: f64,
    n0: f64,
    kt: f64,
    hdg: f64,
    squawk: Option<&'static str>,
    /// When it was at (e0, n0).
    t0: u64,
}

impl Aircraft {
    fn at(&self, t_ms: u64) -> (f64, f64) {
        let v = self.kt / 3600.0 * (t_ms as f64 - self.t0 as f64) / 1000.0;
        let h = self.hdg.to_radians();
        (self.e0 + v * h.sin(), self.n0 + v * h.cos())
    }

    fn report(&self, edge: &str, id: &str, t_ms: u64) -> Report {
        let (e, n) = self.at(t_ms);
        let v = self.kt / 3600.0;
        let h = self.hdg.to_radians();
        Report {
            edge: edge.into(),
            track_id: format!("{edge}-T{id}"),
            t_ms,
            e,
            n,
            ve: v * h.sin(),
            vn: v * h.cos(),
            speed_kt: self.kt,
            heading_deg: self.hdg,
            alt_ft: Some(9_000.0),
            squawk: self.squawk.map(str::to_string),
            cov: [[SD_NM * SD_NM, 0.0], [0.0, SD_NM * SD_NM]],
        }
    }
}

fn ac(e0: f64, n0: f64, squawk: Option<&'static str>) -> Aircraft {
    Aircraft {
        e0,
        n0,
        kt: 300.0,
        hdg: 90.0,
        squawk,
        t0: 0,
    }
}

/// The site's edges report `fleet` every second from `from` to `to` (inclusive, ms).
fn site_reports(p: &mut Picture, fleet: &[Aircraft], from: u64, to: u64) {
    for t in (from..=to).step_by(1_000) {
        for (i, a) in fleet.iter().enumerate() {
            p.update_report(a.report(SITE[(t / 1_000) as usize % 2], &format!("{i:05}"), t));
        }
    }
}

/// The neighbour reports `fleet` (its own new track IDs, from 100) every second.
fn neighbour_reports(p: &mut Picture, fleet: &[Aircraft], from: u64, to: u64) {
    for t in (from..=to).step_by(1_000) {
        for (i, a) in fleet.iter().enumerate() {
            p.update_report(a.report(NEIGHBOUR, &format!("{:05}", 100 + i), t));
        }
    }
}

fn sys(p: &Picture, edge: &str, id: usize) -> u64 {
    p.system_id(edge, &format!("{edge}-T{id:05}"))
        .unwrap_or_else(|| panic!("{edge} track {id} not in the picture"))
}

/// The worked example: six aircraft at the lost site, one certain match.
fn fleet() -> Vec<Aircraft> {
    vec![
        ac(0.0, 0.0, Some("4521")), // 0: discrete, once on each side: keeps its ID
        ac(20.0, 0.0, Some("1200")), // 1: VFR code many aircraft share: new ID
        ac(0.0, 20.0, None),        // 2: nothing to match on: new ID
        ac(-20.0, 0.0, Some("3305")), // 3: two aircraft squawk 3305: neither keeps it
        ac(-20.0, 10.0, Some("3305")),
        ac(40.0, 40.0, Some("6123")), // 5: same code, but the neighbour's is far away: new ID
    ]
}

/// What the neighbour reports for the same six after the re-home: aircraft 5 is 30 NM away
/// from where the site last had it (a different aircraft squawking the same code).
fn fleet_after() -> Vec<Aircraft> {
    let mut f = fleet();
    f[5].n0 += 30.0;
    f
}

#[test]
fn a_certain_match_keeps_the_id_and_the_rest_are_new_tracks() {
    let mut p = Picture::new(32.9, -97.04);
    site_reports(&mut p, &fleet(), 0, 10_000);
    let old: Vec<u64> = (0..6).map(|i| sys(&p, SITE[0], i)).collect();
    assert_eq!(p.live_and_stale(), (6, 0));

    // CORE-6: the site is lost; its tracks are shown stale.
    p.set_lost_edges(site());
    assert_eq!(p.live_and_stale(), (0, 6));

    // CORE-6 goes REHOMED: its lost edges are no longer "lost", the neighbour carries them.
    p.set_lost_edges(Vec::<String>::new());
    assert_eq!(p.rehomed(&site(), NEIGHBOUR, 10_000), 0);
    assert_eq!(p.live_and_stale(), (0, 6), "frozen tracks are never live");

    neighbour_reports(&mut p, &fleet_after(), 12_000, 20_000);
    let now: Vec<u64> = (0..6).map(|i| sys(&p, NEIGHBOUR, 100 + i)).collect();

    // Aircraft 0 keeps its system ID, and is live through the neighbour.
    assert_eq!(now[0], old[0]);
    assert!(!p.is_stale(now[0]));
    assert_eq!(
        p.track(now[0]).unwrap().members(),
        vec![(NEIGHBOUR.to_string(), format!("{NEIGHBOUR}-T00100"))],
        "the site's frozen member left it"
    );
    // Every other aircraft is a new track; its old one is stale.
    for i in 1..6 {
        assert!(!old.contains(&now[i]), "aircraft {i} guessed an old ID");
        assert!(!p.is_stale(now[i]));
        assert!(p.is_stale(old[i]), "aircraft {i}'s old track shown live");
    }
    // Six aircraft, six live tracks: never two live tracks for one aircraft.
    assert_eq!(p.live_and_stale(), (6, 5));
    assert_eq!(p.counts.kept, 1);

    let ev = p.drain_events();
    assert_eq!(ev[0]["kind"], "track_ids_carried");
    assert_eq!(ev[0]["site_tracks"], 6);
    assert_eq!(
        ev[1],
        serde_json::json!({"kind": "track_id_kept", "system_track": format!("SYS-{:06}", old[0]),
                           "edge_node_id": NEIGHBOUR, "track_id": "SW07-A-T00100",
                           "by": "MODE_3A"})
    );
    assert_eq!(ev.len(), 2);

    // The stale old tracks time out as before (CORE-6, 20 s); the live ones stay.
    p.tick(31_000);
    assert_eq!(p.live_and_stale(), (6, 0));
    assert_eq!(p.len(), 6);
}

/// The neighbour's tracks often reach the core before the core hears of the re-home. They are
/// new tracks until then (a stale track is never joined by kinematics), and the certain match
/// takes the old ID when the re-home is known.
#[test]
fn tracks_that_arrive_before_the_core_hears_of_the_re_home_are_matched_then() {
    let mut p = Picture::new(32.9, -97.04);
    site_reports(&mut p, &fleet(), 0, 10_000);
    let old0 = sys(&p, SITE[0], 0);
    let old3 = sys(&p, SITE[0], 3);
    p.set_lost_edges(site());

    neighbour_reports(&mut p, &fleet_after(), 11_000, 12_000);
    let early = sys(&p, NEIGHBOUR, 100);
    assert_ne!(
        early, old0,
        "joined a stale track by kinematics before any re-home"
    );
    assert!(p.is_stale(old0));
    assert_eq!(p.live_and_stale(), (6, 6));

    p.set_lost_edges(Vec::<String>::new());
    assert_eq!(p.rehomed(&site(), NEIGHBOUR, 10_000), 1);
    assert_eq!(sys(&p, NEIGHBOUR, 100), old0);
    assert!(p.track(early).is_none(), "the temporary ID is gone");
    assert!(p.is_stale(old3), "ambiguous code: old one stays stale");
    assert_ne!(sys(&p, NEIGHBOUR, 103), old3);
    assert_eq!(p.live_and_stale(), (6, 5));
    let kept = p
        .drain_events()
        .into_iter()
        .find(|e| e["kind"] == "track_id_kept")
        .unwrap();
    assert_eq!(kept["replaces"], format!("SYS-{early:06}"));

    // Later reports stay on the kept ID.
    neighbour_reports(&mut p, &fleet_after(), 13_000, 20_000);
    assert_eq!(sys(&p, NEIGHBOUR, 100), old0);
    assert_eq!(p.live_and_stale(), (6, 5));
}

/// A track the neighbour's tracker started before the site was lost (it already had the
/// aircraft) never gives up its own live ID, and a code seen twice on the neighbour's side is
/// not unique.
#[test]
fn a_neighbour_track_from_before_the_loss_keeps_its_own_id() {
    let mut p = Picture::new(32.9, -97.04);
    let a = ac(0.0, 0.0, Some("4521"));
    // The neighbour already has a track squawking 4521, far from the site's (not joined).
    let far = ac(60.0, 60.0, Some("4521"));
    site_reports(&mut p, &[a], 0, 10_000);
    neighbour_reports(&mut p, &[far], 0, 10_000);
    let old = sys(&p, SITE[0], 0);
    let theirs = sys(&p, NEIGHBOUR, 100);
    p.set_lost_edges(site());
    p.set_lost_edges(Vec::<String>::new());
    p.rehomed(&site(), NEIGHBOUR, 10_000);
    // The re-homed aircraft arrives with the same code: 4521 is now twice on the neighbour.
    p.update_report(a.report(NEIGHBOUR, "00200", 12_000));
    let new = p.system_id(NEIGHBOUR, "SW07-A-T00200").unwrap();
    assert_ne!(new, old, "a code seen twice is not a certain match");
    assert_eq!(sys(&p, NEIGHBOUR, 100), theirs);
    assert!(p.is_stale(old));
    assert_eq!(p.live_and_stale(), (2, 1));
}

/// CORE-6 already marks a lost site's tracks stale; another edge picking up a nearby aircraft
/// (no squawk, so no certain match) must not take over that frozen track's ID by kinematics.
#[test]
fn a_stale_track_is_never_joined_by_kinematics() {
    let mut p = Picture::new(32.9, -97.04);
    let a = ac(0.0, 0.0, None);
    site_reports(&mut p, &[a], 0, 10_000);
    let old = sys(&p, SITE[0], 0);
    p.set_lost_edges(site());
    // Exactly where the site's track says it is.
    p.update_report(a.report("SW09-A", "00001", 11_000));
    let other = p.system_id("SW09-A", "SW09-A-T00001").unwrap();
    assert_ne!(other, old);
    assert!(p.is_stale(old));
    assert_eq!(p.live_and_stale(), (1, 1));
}

/// An aircraft the neighbour already saw with its own radar keeps its ID through the loss and
/// the re-home, even when it turns away from the site's frozen last report (never split off
/// under a new ID).
#[test]
fn a_track_shared_with_the_neighbour_keeps_its_id_and_never_splits() {
    let mut p = Picture::new(32.9, -97.04);
    let a = ac(0.0, 0.0, Some("2741"));
    for t in (0..=20_000).step_by(1_000) {
        p.update_report(a.report(SITE[0], "00001", t));
        p.update_report(a.report(NEIGHBOUR, "00100", t + 500));
    }
    let id = sys(&p, NEIGHBOUR, 100);
    assert_eq!(sys(&p, SITE[0], 1), id);
    p.set_lost_edges(site());
    // It turns hard left at 21 s: 90° away from the site's frozen track.
    let (e, n) = a.at(20_500);
    let turned = Aircraft {
        e0: e,
        n0: n,
        hdg: 0.0,
        t0: 20_500,
        ..a
    };
    for t in (21_000..=35_000).step_by(1_000) {
        p.update_report(turned.report(NEIGHBOUR, "00100", t));
        assert_eq!(sys(&p, NEIGHBOUR, 100), id, "split at {t}");
    }
    assert_eq!(p.counts.split, 0);
    assert!(!p.is_stale(id));
    p.set_lost_edges(Vec::<String>::new());
    p.rehomed(&site(), NEIGHBOUR, 20_000);
    assert_eq!(
        p.track(id).unwrap().members(),
        vec![(NEIGHBOUR.to_string(), format!("{NEIGHBOUR}-T00100"))]
    );
    assert_eq!(p.live_and_stale(), (1, 0));
}

/// Mode 5 squawks are not Mode 3/A codes; conspicuity codes are shared: neither keeps an ID.
#[test]
fn mode_5_and_shared_codes_never_keep_an_id() {
    for code in ["MODE5-0417", "7000", "2000", "1200"] {
        let mut p = Picture::new(32.9, -97.04);
        let a = ac(0.0, 0.0, Some(code));
        site_reports(&mut p, &[a], 0, 10_000);
        let old = sys(&p, SITE[0], 0);
        p.rehomed(&site(), NEIGHBOUR, 10_000);
        neighbour_reports(&mut p, &[a], 11_000, 12_000);
        assert_ne!(sys(&p, NEIGHBOUR, 100), old, "{code}");
        assert_eq!(p.live_and_stale(), (1, 1), "{code}");
    }
}

/// The gate is what stops two aircraft that happen to share a discrete code.
#[test]
fn the_same_code_beyond_the_gate_is_another_aircraft() {
    let nm = CARRY_GATE_M / 1852.0;
    for (off, keeps) in [(nm * 0.8, true), (nm * 1.2, false)] {
        let mut p = Picture::new(32.9, -97.04);
        let a = ac(0.0, 0.0, Some("5671"));
        site_reports(&mut p, &[a], 0, 10_000);
        let old = sys(&p, SITE[0], 0);
        p.rehomed(&site(), NEIGHBOUR, 10_000);
        let moved = Aircraft {
            n0: a.n0 + off,
            ..a
        };
        neighbour_reports(&mut p, &[moved], 11_000, 11_000);
        assert_eq!(sys(&p, NEIGHBOUR, 100) == old, keeps, "offset {off:.2} NM");
    }
}

/// The site's own edge back (CORE-6 LIVE) ends the re-home: nothing is stale or carried.
#[test]
fn the_site_coming_back_ends_the_re_home() {
    let mut p = Picture::new(32.9, -97.04);
    let a = ac(0.0, 0.0, Some("4521"));
    site_reports(&mut p, &[a], 0, 10_000);
    let old = sys(&p, SITE[0], 0);
    p.rehomed(&site(), NEIGHBOUR, 10_000);
    assert!(p.is_stale(old));
    p.site_back(&site());
    assert!(!p.is_stale(old));
    // No re-home any more: the neighbour's tracks join by CORR-1's rules only.
    neighbour_reports(&mut p, &[ac(50.0, 50.0, Some("4521"))], 11_000, 11_000);
    assert_ne!(sys(&p, NEIGHBOUR, 100), old);
    assert_eq!(p.counts.kept, 0);
}
