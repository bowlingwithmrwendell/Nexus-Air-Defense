//! N-9 (#211): the tracker finds an aircraft by its address in one lookup. The index behind
//! that lookup must always agree with the tracks themselves: through creation, address-less
//! reports that later gain an address, drops, and a standby's restore. Synthetic data only
//! (G-2 R-3).

use nexus_ingest::{Measurement, SensorId, SensorKind};
use nexus_tracker::Tracker;

const SITE: (f64, f64) = (32.9, -97.04);
const EDGE: &str = "EDGE-US-SW-04";

fn report(kind: SensorKind, addr: Option<u32>, east: f64, north: f64, t_ms: u64) -> Measurement {
    let (lat, lon) = Tracker::new(SITE.0, SITE.1, EDGE).lat_lon(east, north);
    Measurement {
        sensor: SensorId {
            sac: 0,
            sic: if kind == SensorKind::Radar { 1 } else { 2 },
        },
        kind,
        received_ms: t_ms,
        time_of_day_s: t_ms as f64 / 1000.0,
        latitude_deg: lat,
        longitude_deg: lon,
        height_corrected: false,
        altitude_ft: Some(25_000.0),
        address: addr,
        callsign: None,
        squawk: None,
        velocity: None,
        position_integrity: (kind == SensorKind::Adsb).then_some(8),
        simulated: true,
    }
}

fn pos(a: u32, t_s: u64) -> (f64, f64) {
    (
        -40.0 + a as f64 * 2.5 + t_s as f64 * 0.07,
        -20.0 + a as f64 * 1.5,
    )
}

#[test]
fn the_index_agrees_with_the_tracks_through_every_change() {
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    for t in 0..40u64 {
        for a in 1..=30u32 {
            // Aircraft 21–30 stop at 10 s: their tracks drop, and the index must forget them.
            if a > 20 && t > 10 {
                continue;
            }
            let (e, n) = pos(a, t);
            // Radar without Mode S for the first 3 s, so the track starts with no address and
            // gains it from a later report.
            let radar_addr = (t >= 3).then_some(a);
            tr.update(&report(SensorKind::Radar, radar_addr, e, n, t * 1000));
            assert!(tr.index_ok(), "index out of step after radar, a={a} t={t}");
            if t >= 3 {
                tr.update(&report(SensorKind::Adsb, Some(a), e, n, t * 1000 + 200));
                assert!(tr.index_ok(), "index out of step after ADS-B, a={a} t={t}");
            }
        }
        tr.tick(t * 1000 + 500);
        assert!(tr.index_ok(), "index out of step after tick, t={t}");
    }
    assert_eq!(
        tr.tracks().count(),
        20,
        "one track per aircraft still flying; the others dropped"
    );
    // A dropped aircraft that comes back gets a new track, found by its address again.
    let (e, n) = pos(25, 40);
    tr.update(&report(SensorKind::Adsb, Some(25), e, n, 40_000));
    tr.update(&report(SensorKind::Adsb, Some(25), e, n, 40_500));
    assert!(tr.index_ok());
    assert_eq!(tr.tracks().count(), 21);

    // A standby restored from a snapshot has the same index.
    let back = Tracker::restore(&tr.snapshot()).expect("restores");
    assert!(back.index_ok());
}

#[test]
fn a_report_with_an_address_joins_its_own_track_among_many() {
    let mut tr = Tracker::new(SITE.0, SITE.1, EDGE);
    for a in 1..=2_000u32 {
        let (e, n) = (
            ((a % 50) as f64) * 3.0 - 75.0,
            ((a / 50) as f64) * 3.0 - 60.0,
        );
        tr.update(&report(SensorKind::Adsb, Some(a), e, n, 0));
    }
    assert_eq!(tr.tracks().count(), 2_000);
    let ids: Vec<u32> = tr.tracks().map(|t| t.id).collect();
    for a in [1u32, 777, 2_000] {
        let (e, n) = (
            ((a % 50) as f64) * 3.0 - 75.0,
            ((a / 50) as f64) * 3.0 - 60.0,
        );
        tr.update(&report(SensorKind::Radar, Some(a), e, n, 1_000));
        let t = tr
            .tracks()
            .find(|t| t.address == Some(a))
            .expect("its track");
        assert_eq!(
            t.hits, 2,
            "aircraft {a}'s radar report joined its ADS-B track"
        );
    }
    assert_eq!(
        tr.tracks().map(|t| t.id).collect::<Vec<_>>(),
        ids,
        "no track was added"
    );
    assert!(tr.index_ok());
}
