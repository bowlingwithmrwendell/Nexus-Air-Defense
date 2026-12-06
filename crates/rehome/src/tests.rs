//! RH-1 unit tests. Synthetic sites, sensors and aircraft only (G-2 R-3).

use super::*;
use nexus_standby::Mac;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::json;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn file(k: &SigningKey, text: &str) -> Vec<u8> {
    let s: Signature = k.sign(text.as_bytes());
    json!({"config": text, "signature": hex(s.to_der().as_bytes())})
        .to_string()
        .into_bytes()
}

const SITE: &str = "EDGE-US-SW-04";
const N1: &str = "EDGE-US-SW-07";
const N2: &str = "EDGE-US-SW-09";

fn text_with(neighbours: Value) -> String {
    json!({
        "site_id": SITE,
        "hosts": ["edge-us-sw-04a", "edge-us-sw-04b"],
        "neighbours": neighbours,
        "sensors": [
            {"sac": 0, "sic": 1, "kind": "radar", "name": "radar-a", "lat": 32.9, "lon": -97.04,
             "source": "127.0.0.1:41001"},
            {"sac": 0, "sic": 2, "kind": "adsb", "name": "adsb-a", "lat": 32.9, "lon": -97.04,
             "source": "127.0.0.1:41002"}
        ],
        "set_by": "ops.lee",
        "issued_utc": "2026-12-03T01:00:00Z"
    })
    .to_string()
}

fn good() -> SiteConfig {
    let k = key(7);
    verify(
        &file(&k, &text_with(json!([N1, N2]))),
        k.verifying_key(),
        SITE,
    )
    .unwrap()
}

#[test]
fn a_signed_configuration_gives_the_ranked_neighbours() {
    let c = good();
    assert_eq!(c.neighbours, vec![N1.to_string(), N2.to_string()]);
    assert_eq!((c.rank_of(N1), c.rank_of(N2)), (Some(1), Some(2)));
    assert_eq!(c.sensors.len(), 2);
    assert_eq!(c.sensors[0].kind, Kind::Radar);
    assert_eq!(c.set_by, "ops.lee");
    assert_eq!(c.listed(N2), Ok(2));
}

#[test]
fn unsigned_altered_foreign_or_bad_lists_are_refused() {
    let k = key(7);
    let vk = k.verifying_key();
    let t = text_with(json!([N1]));
    // Altered after signing: a third neighbour slipped in.
    let mut v: Value = serde_json::from_slice(&file(&k, &t)).unwrap();
    v["config"] = json!(t.replace(N1, "EDGE-ROGUE-99"));
    assert_eq!(
        verify(v.to_string().as_bytes(), vk, SITE).unwrap_err(),
        ConfigError::BadSignature
    );
    // Unsigned.
    let unsigned = json!({ "config": t }).to_string();
    assert_eq!(
        verify(unsigned.as_bytes(), vk, SITE).unwrap_err().code(),
        "REHOME_CONFIG_BAD_SIGNATURE"
    );
    // Signed by someone else.
    assert_eq!(
        verify(&file(&key(9), &t), vk, SITE).unwrap_err(),
        ConfigError::BadSignature
    );
    // Another site's configuration.
    assert!(matches!(
        verify(&file(&k, &t), vk, "EDGE-US-SW-05").unwrap_err(),
        ConfigError::OtherSite { .. }
    ));
    // Q1: up to two, distinct, never the site itself or its own hosts, at least one.
    for bad in [
        json!([N1, N2, "EDGE-US-SW-11"]),
        json!([N1, N1]),
        json!([SITE]),
        json!(["edge-us-sw-04b"]),
        json!([]),
    ] {
        let e = verify(&file(&k, &text_with(bad.clone())), vk, SITE).unwrap_err();
        assert_eq!(e.code(), "REHOME_NEIGHBOURS_INVALID", "{bad}");
    }
    // Missing pieces.
    assert_eq!(
        load(None, Some("00"), SITE).unwrap_err().code(),
        "REHOME_CONFIG_MISSING"
    );
    assert_eq!(
        load(Some("/x"), Some("zz"), SITE).unwrap_err().code(),
        "REHOME_KEY_INVALID"
    );
}

#[test]
fn a_sensor_list_with_a_shared_source_is_refused() {
    let k = key(7);
    let t = text_with(json!([N1])).replace("41002", "41001");
    assert_eq!(
        verify(&file(&k, &t), k.verifying_key(), SITE)
            .unwrap_err()
            .code(),
        "REHOME_CONFIG_MALFORMED"
    );
}

#[test]
fn a_node_not_in_the_signed_list_is_never_used() {
    let c = good();
    assert_eq!(
        c.listed("EDGE-ROGUE-99").unwrap_err().code(),
        "REHOME_NEIGHBOUR_NOT_LISTED"
    );
    let dir = tempdir("notlisted");
    let route = FeedRoute::new(dir.join("route"));
    assert!(matches!(
        route.claim(&c, "EDGE-ROGUE-99"),
        Err(RouteError::NotListed)
    ));
    assert_eq!(
        route.owner().unwrap(),
        None,
        "a refused claim moves nothing"
    );
    // The choice never lands on a node outside the list, whatever is reachable.
    assert_eq!(choose(&c, |n| n == "EDGE-ROGUE-99"), None);
}

#[test]
fn the_first_reachable_neighbour_in_rank_order_is_chosen() {
    let c = good();
    assert_eq!(choose(&c, |_| true), Some((1, N1)));
    assert_eq!(choose(&c, |n| n == N2), Some((2, N2)));
    assert_eq!(choose(&c, |_| false), None, "none reachable: no re-home");
}

fn tempdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nad-rh1-{tag}-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn only_the_first_claim_gets_the_feeds() {
    let c = good();
    let dir = tempdir("claim");
    let route = FeedRoute::new(dir.join("route"));
    route.claim(&c, N1).unwrap();
    match route.claim(&c, N2) {
        Err(RouteError::Taken(o)) => assert_eq!(o, N1),
        other => panic!("second claim: {other:?}"),
    }
    assert_eq!(route.owner().unwrap().as_deref(), Some(N1));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn rank_two_takes_only_when_rank_one_does_not() {
    // The rule each neighbour runs, played on one timeline.
    let c = good();
    let lost = 1_000;
    for rank1_up in [true, false] {
        let dir = tempdir("ranks");
        let route = FeedRoute::new(dir.join("route"));
        let mut events: Vec<(u64, &str)> = c
            .neighbours
            .iter()
            .filter(|n| rank1_up || n.as_str() != N1)
            .map(|n| (take_at_ms(lost, c.rank_of(n).unwrap()), n.as_str()))
            .collect();
        events.sort();
        let mut winner = None;
        for (t, n) in events {
            if route.claim(&c, n).is_ok() {
                winner = Some((t, n));
            }
        }
        let expect = if rank1_up {
            (lost, N1)
        } else {
            (lost + HOLD_OFF_MS, N2)
        };
        assert_eq!(winner, Some(expect));
        assert_eq!(
            choose(&c, |n| rank1_up || n != N1),
            Some((if rank1_up { 1 } else { 2 }, expect.1))
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn the_worst_case_fits_the_two_second_budget() {
    // Detection: the second host's 3rd missed beacon (+ grace); then rank 2's hold-off.
    let d = DetectorConfig::BLUEPRINT;
    let detect = u64::from(d.misses) * d.interval_ms + d.grace_ms;
    let worst = take_at_ms(detect, MAX_NEIGHBOURS);
    assert!(
        worst < REHOME_MS_MAX / 2,
        "{worst} ms leaves under half the budget spare"
    );
}

// ---- the watch ------------------------------------------------------------------------------

struct Soft(ring::hmac::Key);

impl Mac for Soft {
    fn tag(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        Ok(ring::hmac::sign(&self.0, m).as_ref().to_vec())
    }
    fn check(&self, m: &[u8], t: &[u8]) -> Result<bool, String> {
        Ok(ring::hmac::verify(&self.0, m, t).is_ok())
    }
}

fn mac(seed: u8) -> Soft {
    Soft(ring::hmac::Key::new(ring::hmac::HMAC_SHA384, &[seed; 48]))
}

fn beacon(node: &str, seq: u64, t: u64, ok: bool) -> Heartbeat {
    Heartbeat {
        node: node.into(),
        seq,
        sent_ms: t,
        attestation_ok: ok,
        rep_seq: 0,
    }
}

const A: &str = "edge-us-sw-04a";
const B: &str = "edge-us-sw-04b";

/// Both hosts beacon every 50 ms up to `until`.
fn both_until(w: &mut SiteWatch, until: u64) {
    let mut t = 0;
    let mut seq = 0;
    while t <= until {
        seq += 1;
        w.on_beacon(&beacon(A, seq, t, true), t).unwrap();
        w.on_beacon(&beacon(B, seq, t, true), t).unwrap();
        assert_eq!(w.poll(t), None);
        t += 50;
    }
}

#[test]
fn the_site_is_lost_only_when_both_hosts_are() {
    let c = good();
    let mut w = SiteWatch::new(&c, DetectorConfig::BLUEPRINT);
    both_until(&mut w, 1_000);
    // Host B goes at 1000; host A keeps going: not lost.
    let mut seq = 100;
    let mut t = 1_050;
    while t <= 2_000 {
        seq += 1;
        w.on_beacon(&beacon(A, seq, t, true), t).unwrap();
        assert_eq!(w.poll(t), None, "one host is still serving at {t}");
        t += 50;
    }
    // Host A goes at 2000 (last beacon). Its 3rd miss is due at 2150, seen at 2170.
    let mut lost = None;
    for now in (2_001..=2_400).step_by(10) {
        if let Some(l) = w.poll(now) {
            lost = Some(l);
            break;
        }
    }
    let l = lost.expect("site lost");
    assert_eq!(l.at_ms, 2_150);
    assert!(l.observed_ms >= 2_170 && l.observed_ms <= 2_180, "{l:?}");
    assert_eq!(l.hosts.len(), 2);
    assert_eq!(w.poll(3_000), None, "reported once");
}

#[test]
fn a_host_standing_down_counts_as_lost_at_once() {
    let c = good();
    let mut w = SiteWatch::new(&c, DetectorConfig::BLUEPRINT);
    both_until(&mut w, 500);
    // B stands down (its beacon says it can no longer serve), A goes silent after 500.
    w.on_beacon(&beacon(B, 99, 520, false), 520).unwrap();
    assert_eq!(w.poll(600), None);
    let l = w.poll(700).expect("lost at A's 3rd miss");
    assert!(l.hosts.contains(&(B.to_string(), Cause::AttestationFailed)));
    assert!(l.hosts.contains(&(A.to_string(), Cause::MissedHeartbeats)));
}

#[test]
fn beacons_from_strangers_forgeries_and_replays_change_nothing() {
    let c = good();
    let mut w = SiteWatch::new(&c, DetectorConfig::BLUEPRINT);
    assert_eq!(
        w.on_beacon(&beacon("edge-other", 1, 0, true), 0),
        Err(Refused::WrongNode)
    );
    // Forged: tagged with another key, refused before it is read.
    let m = mac(1);
    let wire = beacon(A, 1, 0, true).encode(&mac(2)).unwrap();
    assert_eq!(Heartbeat::decode(&wire, &m).unwrap(), Err(Refused::BadTag));
    w.on_beacon(&beacon(A, 5, 0, true), 0).unwrap();
    assert_eq!(
        w.on_beacon(&beacon(A, 5, 10, true), 10),
        Err(Refused::Replay)
    );
}

#[test]
fn a_site_never_heard_is_never_reported_lost() {
    let c = good();
    let mut w = SiteWatch::new(&c, DetectorConfig::BLUEPRINT);
    assert_eq!(w.poll(60_000), None);
    assert_eq!(w.armed(), 0);
}

// ---- track IDs --------------------------------------------------------------------------------

fn k(id: &str, address: Option<u32>, mode3a: Option<u16>, lat: f64, lon: f64) -> Known {
    Known {
        id: id.into(),
        address,
        mode3a,
        lat,
        lon,
    }
}

#[test]
fn ids_are_kept_where_the_aircraft_is_sure_and_new_otherwise() {
    let last = vec![
        k("S-1", Some(0xA1B2C3), Some(0o4521), 32.9, -97.0),
        k("S-2", None, Some(0o3305), 33.0, -97.1),
        k("S-3", None, Some(0o1200), 33.1, -97.2), // VFR: never matched by code
        k("S-4", None, None, 33.2, -97.3),         // nothing to match on
        k("S-5", Some(0x00BEEF), None, 33.3, -97.4),
    ];
    let fresh = vec![
        k("N-10", Some(0xA1B2C3), Some(0o4521), 32.91, -97.0),
        k("N-11", None, Some(0o3305), 33.001, -97.1),
        k("N-12", None, Some(0o1200), 33.1, -97.2),
        k("N-13", None, None, 33.2, -97.3),
        k("N-14", None, None, 40.0, -90.0),
    ];
    let c = carry_ids(&last, &fresh, 2_000.0);
    assert_eq!(
        c.carried,
        vec![
            Carried::Kept {
                new_id: "N-10".into(),
                old_id: "S-1".into()
            },
            Carried::Kept {
                new_id: "N-11".into(),
                old_id: "S-2".into()
            },
            Carried::New {
                new_id: "N-12".into()
            },
            Carried::New {
                new_id: "N-13".into()
            },
            Carried::New {
                new_id: "N-14".into()
            },
        ]
    );
    assert_eq!(c.stale, vec!["S-3", "S-4", "S-5"]);
}

#[test]
fn an_ambiguous_or_distant_match_is_never_guessed() {
    // Two aircraft squawking the same code: neither keeps an ID.
    let last = vec![
        k("S-1", None, Some(0o4000), 32.9, -97.0),
        k("S-2", None, Some(0o4000), 32.95, -97.0),
    ];
    let fresh = vec![k("N-1", None, Some(0o4000), 32.9, -97.0)];
    let c = carry_ids(&last, &fresh, 5_000.0);
    assert_eq!(
        c.carried,
        vec![Carried::New {
            new_id: "N-1".into()
        }]
    );
    assert_eq!(c.stale.len(), 2);
    // The same code, but 50 km away: not the same aircraft.
    let last = vec![k("S-1", None, Some(0o4000), 32.9, -97.0)];
    let fresh = vec![k("N-1", None, Some(0o4000), 33.35, -97.0)];
    assert_eq!(
        carry_ids(&last, &fresh, 5_000.0).carried,
        vec![Carried::New {
            new_id: "N-1".into()
        }]
    );
    // The same code, but different addresses: different aircraft.
    let last = vec![k("S-1", Some(1), Some(0o4000), 32.9, -97.0)];
    let fresh = vec![k("N-1", Some(2), Some(0o4000), 32.9, -97.0)];
    let c = carry_ids(&last, &fresh, 5_000.0);
    assert_eq!(
        c.carried,
        vec![Carried::New {
            new_id: "N-1".into()
        }]
    );
    assert_eq!(c.stale, vec!["S-1"]);
}

// ---- RH-2: the neighbour's capacity rule ----------------------------------------------------

const RATED: usize = 750; // blueprint 3.4 (the edge passes link::RATED_TRACKS)

#[test]
fn a_neighbour_takes_the_site_only_if_all_of_it_fits_in_750() {
    // The worked example: 600 + 200 = 800 > 750, so it declines.
    let r = Room::new(600, Some(200), RATED);
    assert!(!r.fits());
    assert_eq!(r.total(), Some(800));
    assert_eq!(r.code(), "REHOME_NO_ROOM");
    assert_eq!(r.sum(), "own 600 + incoming 200 = 800 > 750");
    // Exactly the rating fits; one more does not.
    for (own, incoming, fits) in [
        (550, 200, true),
        (742, 8, true),
        (0, 750, true),
        (743, 8, false),
        (0, 751, false),
        (750, 1, false),
        (751, 0, false), // already over its rating: takes nothing more
        (usize::MAX, 1, false),
    ] {
        let r = Room::new(own, Some(incoming), RATED);
        assert_eq!(r.fits(), fits, "{own} + {incoming}");
        assert_eq!(
            r.code(),
            if fits {
                "REHOME_ROOM"
            } else {
                "REHOME_NO_ROOM"
            }
        );
    }
    assert_eq!(
        Room::new(550, Some(200), RATED).sum(),
        "own 550 + incoming 200 = 750 <= 750"
    );
}

#[test]
fn an_unknown_site_load_never_fits() {
    // Missing information: nothing is taken (CORE-6 then waits for its deadline).
    let r = Room::new(0, None, RATED);
    assert!(!r.fits());
    assert_eq!(r.code(), "REHOME_LOAD_UNKNOWN");
    assert!(r.sum().contains("unknown"), "{}", r.sum());
}

#[test]
fn the_beacon_carries_the_track_count_inside_its_tag() {
    let m = mac(3);
    let mut hb = beacon(A, 1, 0, true);
    hb.rep_seq = beacon_tracks(612);
    let wire = hb.encode(&m).unwrap();
    let back = Heartbeat::decode(&wire, &m).unwrap().unwrap();
    assert_eq!(tracks_in(&back), Some(612));
    assert_eq!(tracks_in(&beacon(A, 1, 0, true)), None, "an RH-1 beacon");
    assert_eq!(
        tracks_in(&Heartbeat {
            rep_seq: beacon_tracks(0),
            ..beacon(A, 1, 0, true)
        }),
        Some(0),
        "an empty sky is a count, not unknown"
    );
    // Changing the count after tagging breaks the tag: a forged count is refused.
    let mut forged = wire.clone();
    forged[27] ^= 0x01; // the count's lowest byte (magic 4 + seq 8 + sent 8 + field 8)
    assert_eq!(
        Heartbeat::decode(&forged, &m).unwrap(),
        Err(Refused::BadTag)
    );
}

fn counted(node: &str, seq: u64, t: u64, ok: bool, tracks: Option<usize>) -> Heartbeat {
    Heartbeat {
        rep_seq: tracks.map_or(0, beacon_tracks),
        ..beacon(node, seq, t, ok)
    }
}

#[test]
fn the_lost_sites_count_is_the_last_its_serving_hosts_reported() {
    let c = good();
    let mut w = SiteWatch::new(&c, DetectorConfig::BLUEPRINT);
    assert_eq!(w.site_tracks(), None, "nothing heard yet");
    let mut seq = 0;
    for (t, a, b) in [(0, 100, 98), (50, 120, 119), (100, 130, 131)] {
        seq += 1;
        w.on_beacon(&counted(A, seq, t, true, Some(a)), t).unwrap();
        w.on_beacon(&counted(B, seq, t, true, Some(b)), t).unwrap();
    }
    // The last report from each, the larger of the two (the safe side).
    assert_eq!(w.site_tracks(), Some(131));
    // B stands down: its count is the one it last served with; A carries on and reports less.
    w.on_beacon(&counted(B, 9, 150, false, Some(0)), 150)
        .unwrap();
    w.on_beacon(&counted(A, 9, 150, true, Some(90)), 150)
        .unwrap();
    assert_eq!(w.site_tracks(), Some(131));
    let l = (151..=600).find_map(|t| w.poll(t)).expect("lost");
    assert_eq!(l.tracks, Some(131));
}

#[test]
fn a_host_that_served_without_a_count_makes_the_load_unknown() {
    let c = good();
    let mut w = SiteWatch::new(&c, DetectorConfig::BLUEPRINT);
    w.on_beacon(&counted(A, 1, 0, true, Some(40)), 0).unwrap();
    w.on_beacon(&counted(B, 1, 0, true, None), 0).unwrap();
    assert_eq!(
        w.site_tracks(),
        None,
        "fail safe: one host's count is missing"
    );
    let l = (1..=400).find_map(|t| w.poll(t)).expect("lost");
    assert_eq!(l.tracks, None);
    assert!(!Room::new(0, l.tracks, RATED).fits());
}

#[test]
fn a_decline_lets_the_next_neighbour_go_at_once_and_only_then() {
    let c = good();
    let dir = tempdir("decline");
    let route = FeedRoute::new(dir.join("route"));
    let lost = 1_000;
    // Rank 1 never waits; rank 2 waits the hold-off while rank 1 has not said no.
    assert!(may_claim_now(&c, 1, lost, lost, |n| route.declined(n)));
    assert!(!may_claim_now(&c, 2, lost, lost + 10, |n| route.declined(n)));
    assert!(may_claim_now(&c, 2, lost, lost + HOLD_OFF_MS, |n| route.declined(n)));
    // Rank 1 has no room: rank 2 may go at once, not 500 ms later.
    route
        .decline(&c, N1, "own 745 + incoming 8 = 753 > 750")
        .unwrap();
    assert!(route.declined(N1) && !route.declined(N2));
    assert!(may_claim_now(&c, 2, lost, lost + 1, |n| route.declined(n)));
    assert!(!route.all_declined(&c));
    assert!(!route.first_to_see_none(&c), "rank 2 has not declined");
    // A decline moves nothing; the feeds are still free for rank 2.
    assert_eq!(route.owner().unwrap(), None);
    route.claim(&c, N2).unwrap();
    assert_eq!(route.owner().unwrap().as_deref(), Some(N2));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn when_every_neighbour_declines_nobody_claims() {
    let c = good();
    let dir = tempdir("none");
    let route = FeedRoute::new(dir.join("route"));
    // The rule each neighbour runs, with no room anywhere.
    let lost = 2_000;
    let loads = [(N1, 700usize), (N2, 745usize)];
    let incoming = Some(60);
    let mut claimed = Vec::new();
    for (n, own) in loads {
        let rank = c.rank_of(n).unwrap();
        assert!(may_claim_now(&c, rank, lost, lost, |x| route.declined(x)));
        let r = Room::new(own, incoming, RATED);
        if r.fits() {
            route.claim(&c, n).unwrap();
            claimed.push(n);
        } else {
            route.decline(&c, n, &r.sum()).unwrap();
        }
    }
    assert!(claimed.is_empty());
    assert!(route.all_declined(&c));
    // Exactly one neighbour says nobody has room, however many look.
    assert!(route.first_to_see_none(&c));
    assert!(!route.first_to_see_none(&c));
    assert_eq!(route.owner().unwrap(), None, "the feeds stay unclaimed");
    // A stranger can neither decline for the site nor claim it.
    assert!(matches!(
        route.decline(&c, "EDGE-ROGUE-99", "x"),
        Err(RouteError::NotListed)
    ));
    let _ = std::fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------------------------
// RH-3 (#374): return home
// ---------------------------------------------------------------------------------------------

/// A site watched until both hosts were lost at 1000 ms (A's last beacon seq 20).
fn lost_site() -> (SiteConfig, SiteWatch) {
    let c = good();
    let mut w = SiteWatch::new(&c, DetectorConfig::BLUEPRINT);
    both_until(&mut w, 1_000);
    let mut t = 1_001;
    while w.poll(t).is_none() {
        t += 5;
        assert!(t < 2_000);
    }
    (c, w)
}

/// Host A, started again, beacons every 50 ms from `from` to `to` with sequences from `seq0`.
fn back(h: &mut SiteHealth, seq0: u64, from: u64, to: u64) -> u64 {
    let mut seq = seq0;
    let mut t = from;
    while t <= to {
        h.on_beacon(&counted(A, seq, t, true, Some(8)), t).unwrap();
        h.poll(t);
        seq += 1;
        t += 50;
    }
    seq
}

#[test]
fn the_site_is_ready_only_after_60_s_healthy_without_a_break() {
    let (c, w) = lost_site();
    let mut h = SiteHealth::new(
        &c,
        DetectorConfig::BLUEPRINT,
        RETURN_STABLE_MS,
        &w.last_seqs(),
    );
    assert!(!h.poll(5_000) && !h.ready(5_000));
    // Back at 10 s (the beacon sequence starts from the clock: above every old one).
    let seq = back(&mut h, 1_000_000, 10_000, 69_950);
    assert_eq!(h.healthy_ms(69_950), 59_950);
    assert!(!h.ready(69_950), "59.95 s is not 60 s");
    let seq = back(&mut h, seq, 70_000, 70_000);
    assert!(h.ready(70_000));
    assert_eq!(h.tracks(70_000), Some(8));
    // 3 missed beacons: a break. The 60 s start again from the next beacon.
    let d = DetectorConfig::BLUEPRINT;
    let window = d.interval_ms * u64::from(d.misses) + d.grace_ms;
    assert!(h.poll(70_000 + window));
    assert!(!h.poll(70_000 + window + 1));
    assert!(!h.ready(70_000 + window + 1));
    let seq = back(&mut h, seq, 70_200, 130_150);
    assert!(!h.ready(130_150));
    back(&mut h, seq, 130_200, 130_200);
    assert!(h.ready(130_200));
}

#[test]
fn a_host_that_cannot_serve_or_a_replayed_beacon_is_not_health() {
    let (c, w) = lost_site();
    let mut h = SiteHealth::new(&c, DetectorConfig::BLUEPRINT, 1_000, &w.last_seqs());
    // Old beacons replayed (sequences the neighbour already saw): refused, nothing changes.
    for seq in 1..=21 {
        assert_eq!(
            h.on_beacon(&beacon(A, seq, 5_000, true), 5_000),
            Err(Refused::Replay)
        );
    }
    assert!(!h.poll(5_000));
    // Not the site's host: refused.
    assert_eq!(
        h.on_beacon(&beacon("edge-rogue", 99, 5_000, true), 5_000),
        Err(Refused::WrongNode)
    );
    // Back but not serving (attestation failed, or stood down): not healthy.
    for (i, t) in (6_000..=9_000).step_by(50).enumerate() {
        h.on_beacon(&beacon(A, 100 + i as u64, t, false), t)
            .unwrap();
        assert!(!h.poll(t));
    }
    assert_eq!(h.healthy_ms(9_000), 0);
}

#[test]
fn only_a_named_supervisor_approves_and_only_when_ready() {
    let need = RETURN_STABLE_MS;
    assert_eq!(
        may_return(
            "sup.okafor",
            "ATC_SHIFT_SUPERVISOR",
            true,
            false,
            need,
            need
        ),
        Ok(())
    );
    for (who, role, held, busy, ms, code) in [
        (
            "",
            "ATC_SHIFT_SUPERVISOR",
            true,
            false,
            need,
            "RETURN_NO_NAME",
        ),
        ("op.lee", "ATC_OPERATOR", true, false, need, "RETURN_ROLE"),
        ("eng.kim", "SITE_ENGINEER", true, false, need, "RETURN_ROLE"),
        (
            "sup.okafor",
            "ATC_SHIFT_SUPERVISOR",
            false,
            false,
            need,
            "RETURN_NOT_HELD",
        ),
        (
            "sup.okafor",
            "ATC_SHIFT_SUPERVISOR",
            true,
            true,
            need,
            "RETURN_IN_PROGRESS",
        ),
        (
            "sup.okafor",
            "ATC_SHIFT_SUPERVISOR",
            true,
            false,
            need - 1,
            "RETURN_NOT_READY",
        ),
    ] {
        assert_eq!(
            may_return(who, role, held, busy, ms, need)
                .unwrap_err()
                .code(),
            code,
            "{who} {role}"
        );
    }
}

#[test]
fn only_the_holder_releases_the_route_and_the_declines_go_with_it() {
    let c = good();
    let dir = tempdir("return");
    let route = FeedRoute::new(dir.join("route"));
    // RH-2: rank 1 declined, rank 2 took the feeds.
    route
        .decline(&c, N1, "own 743 + incoming 8 = 751 > 750")
        .unwrap();
    route.claim(&c, N2).unwrap();
    assert!(matches!(route.release(&c, N1), Err(RouteError::Taken(o)) if o == N2));
    assert!(matches!(
        route.release(&c, "EDGE-ROGUE-99"),
        Err(RouteError::NotListed)
    ));
    assert_eq!(route.owner().unwrap().as_deref(), Some(N2));
    route.release(&c, N2).unwrap();
    assert_eq!(route.owner().unwrap(), None, "the feeds are home");
    assert!(!route.declined(N1), "RH-2's decline cleared");
    // A new loss starts clean: rank 1 goes first again, and can claim.
    assert!(may_claim_now(&c, 1, 0, 0, |n| route.declined(n)));
    assert!(!may_claim_now(&c, 2, 0, 0, |n| route.declined(n)));
    // Nobody holds them now: a second release is refused.
    assert!(route.release(&c, N2).is_err());
    // The holder may claim them back (the edge dropped during the return).
    route.claim(&c, N2).unwrap();
    assert_eq!(route.owner().unwrap().as_deref(), Some(N2));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn declines_and_no_room_are_cleared_when_nobody_took_the_feeds() {
    let c = good();
    let dir = tempdir("clear");
    let route = FeedRoute::new(dir.join("route"));
    route.decline(&c, N1, "x").unwrap();
    route.decline(&c, N2, "y").unwrap();
    assert!(route.first_to_see_none(&c));
    assert_eq!(route.clear_marks(&c).unwrap(), 3);
    assert_eq!(route.clear_marks(&c).unwrap(), 0, "nothing left");
    // The next loss: nobody has declined, and "nobody has room" can be said again.
    assert!(!route.all_declined(&c));
    route.decline(&c, N1, "x").unwrap();
    route.decline(&c, N2, "y").unwrap();
    assert!(route.first_to_see_none(&c));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_replayed_beacon_is_refused_by_the_watch_even_after_the_loss() {
    let (_, mut w) = lost_site();
    assert_eq!(
        w.on_beacon(&beacon(A, 5, 3_000, true), 3_000),
        Err(Refused::Replay)
    );
    assert_eq!(
        beacon_seq_start(1_764_800_000_000_000),
        1_764_800_000_000_000
    );
}

// ---- RH-4 (#420): the note the neighbour puts in its sealed batch ----------------------------

#[test]
fn a_note_names_the_site_and_reads_back_unchanged() {
    for kind in [NoteKind::SensorsRehomed, NoteKind::NoNeighbourRoom] {
        let n = Note::new(kind, "SW-04");
        let v = n.to_json();
        assert_eq!(v["note_schema"], NOTE_SCHEMA);
        assert_eq!(v["kind"], kind.as_str());
        // The sender is never in the note: the core takes it from the sealed batch.
        assert!(
            v.get("neighbour").is_none() && v.get("from").is_none(),
            "{v}"
        );
        assert_eq!(Note::parse(&v), Ok(n));
    }
}

#[test]
fn a_note_that_is_not_exactly_a_re_home_note_is_refused() {
    let good = Note::new(NoteKind::SensorsRehomed, "SW-04").to_json();
    let mut bad = vec![json!(null), json!("sensors_rehomed"), json!({})];
    for (k, changed) in [
        ("note_schema", json!("nad.rehome-note.v0")),
        ("kind", json!("sensors_unhomed")),
        ("kind", json!(null)),
        ("site", json!("")),
        ("site", json!("SW 04")),
        ("site", json!("S".repeat(65))),
        ("site", json!(4)),
    ] {
        let mut v = good.clone();
        v[k] = changed;
        bad.push(v);
    }
    for v in bad {
        assert_eq!(Note::parse(&v), Err("REHOME_NOTE_MALFORMED"), "{v}");
    }
}

// ---- RH-5 (#421): the core as a second witness -------------------------------------------------

#[test]
fn the_core_must_agree_unless_the_signed_configuration_says_none() {
    let k = key(7);
    let with = |w: Option<Value>| {
        let mut v: Value = serde_json::from_str(&text_with(json!([N1]))).unwrap();
        if let Some(w) = w {
            v["witness"] = w;
        }
        verify(&file(&k, &v.to_string()), k.verifying_key(), SITE)
    };
    assert_eq!(
        with(None).unwrap().witness,
        WitnessRule::Core,
        "absent: the core"
    );
    assert_eq!(
        with(Some(json!("core"))).unwrap().witness,
        WitnessRule::Core
    );
    assert_eq!(
        with(Some(json!("none"))).unwrap().witness,
        WitnessRule::None
    );
    for bad in [
        json!("None"),
        json!(""),
        json!(false),
        json!(null),
        json!("beacons"),
    ] {
        assert!(
            matches!(with(Some(bad.clone())), Err(ConfigError::Malformed(_))),
            "{bad}"
        );
    }
    // Dropping the witness after signing breaks the signature (only the key can drop it).
    let t = {
        let mut v: Value = serde_json::from_str(&text_with(json!([N1]))).unwrap();
        v["witness"] = json!("core");
        v.to_string()
    };
    let mut f: Value = serde_json::from_slice(&file(&k, &t)).unwrap();
    f["config"] = json!(t.replace("\"core\"", "\"none\""));
    assert_eq!(
        verify(f.to_string().as_bytes(), k.verifying_key(), SITE).unwrap_err(),
        ConfigError::BadSignature
    );
}

fn w(says: CoreSays, silent_ms: u64) -> Witness {
    Witness {
        site: SITE.into(),
        says,
        silent_ms,
    }
}

#[test]
fn a_witness_statement_reads_back_and_anything_else_says_nothing() {
    for says in [
        CoreSays::Live,
        CoreSays::Lost,
        CoreSays::NoCoverage,
        CoreSays::Rehomed,
    ] {
        let x = w(says, 1_234);
        assert_eq!(Witness::from_json(&x.to_json()), Some(x));
    }
    let good = w(CoreSays::Lost, 1_100).to_json();
    for (k, v) in [
        ("schema", json!("nad.rehome-note.v1")),
        ("state", json!("lost")),
        ("state", json!("GONE")),
        ("site", json!("")),
        ("silent_ms", json!(-1)),
        ("silent_ms", json!("1100")),
    ] {
        let mut bad = good.clone();
        bad[k] = v;
        assert_eq!(Witness::from_json(&bad), None, "{k}");
    }
}

#[test]
fn both_witnesses_must_agree_before_a_claim() {
    let seen = 1_170; // the beacons said lost
                      // The core agrees at 2,050 (it declared LOST after 1 s of silence): claim from then.
    let lost = w(CoreSays::Lost, 1_050);
    assert_eq!(judge_witness(seen, 1_500, None), Judged::Wait);
    assert_eq!(
        judge_witness(seen, 2_060, Some((&lost, 2_050))),
        Judged::Agree {
            at_ms: 2_050,
            says: CoreSays::Lost
        }
    );
    // NO COVERAGE or REHOMED: the site is gone at the core too.
    for says in [CoreSays::NoCoverage, CoreSays::Rehomed] {
        assert!(matches!(
            judge_witness(seen, 2_060, Some((&w(says, 1_900), 2_050))),
            Judged::Agree { .. }
        ));
    }
    // A LOST statement from before the beacons said so is not agreement with this loss.
    assert_eq!(
        judge_witness(seen, 1_200, Some((&lost, 1_100))),
        Judged::Wait
    );
    // A stale statement says nothing.
    assert_eq!(
        judge_witness(seen, 2_060 + WITNESS_FRESH_MS + 1, Some((&lost, 2_050))),
        Judged::Missing
    );
}

#[test]
fn the_core_still_hearing_the_site_means_a_cut_link_and_no_claim() {
    let seen = 1_170;
    let live = w(CoreSays::Live, 120);
    // Before the deadline: wait (the core takes 1 s to declare a real loss).
    assert_eq!(
        judge_witness(seen, 2_000, Some((&live, 1_990))),
        Judged::Wait
    );
    let at = seen + WITNESS_WAIT_MS;
    assert_eq!(
        judge_witness(seen, at, Some((&live, at - 10))),
        Judged::SiteLiveAtCore { silent_ms: 120 }
    );
    assert_eq!(
        judge_witness(seen, at, Some((&live, at - 10))).code(),
        "REHOME_WITNESS_SITE_LIVE"
    );
    // LIVE but already silent for a second: not a cut link, not agreement either.
    assert_eq!(
        judge_witness(seen, at, Some((&w(CoreSays::Live, 1_000), at - 10))),
        Judged::Missing
    );
}

#[test]
fn no_word_from_the_core_means_no_claim() {
    let seen = 1_170;
    assert_eq!(
        judge_witness(seen, seen + WITNESS_WAIT_MS - 1, None),
        Judged::Wait
    );
    let j = judge_witness(seen, seen + WITNESS_WAIT_MS, None);
    assert_eq!(j, Judged::Missing);
    assert_eq!(j.code(), "REHOME_WITNESS_MISSING");
}

#[test]
fn agreement_comes_in_time_for_the_two_second_budget() {
    // Worst case: the site's last sealed message just as it died; the core declares LOST 1 s
    // after that message plus one 50 ms tick and posts at once; rank 2 waits its hold-off from
    // the agreement.
    let died = 0u64;
    let core_lost = died + CORE_SILENT_MS + 50;
    let rank2 = core_lost + HOLD_OFF_MS;
    assert!(rank2 + 200 < REHOME_MS_MAX, "{rank2}");
    const { assert!(170 + WITNESS_WAIT_MS < REHOME_MS_MAX) };
}
