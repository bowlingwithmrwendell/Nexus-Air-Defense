//! RH-3 (#374): return home with no track break at the core. While the neighbour still carries
//! the site's sensors (the confirmation window, make before break), the site's own edge starts
//! reporting the same aircraft under its own new track IDs. CORR-1 joins them into the system
//! track the neighbour's report holds, so the aircraft keeps its system ID; when the neighbour
//! lets go, its member leaves and the ID stays. Synthetic tracks only (G-4).

use nexus_system_picture::{Picture, Report, MEMBER_TIMEOUT_MS};

const SD_NM: f64 = 0.08;

fn report(edge: &str, id: &str, t_ms: u64, e0: f64, n0: f64, sq: &str) -> Report {
    let v = 300.0 / 3600.0;
    Report {
        edge: edge.into(),
        track_id: format!("{edge}-T{id}"),
        t_ms,
        e: e0 + v * t_ms as f64 / 1000.0,
        n: n0,
        ve: v,
        vn: 0.0,
        speed_kt: 300.0,
        heading_deg: 90.0,
        alt_ft: Some(9_000.0),
        squawk: Some(sq.into()),
        cov: [[SD_NM * SD_NM, 0.0], [0.0, SD_NM * SD_NM]],
    }
}

#[test]
fn the_aircraft_keeps_its_system_id_through_the_return() {
    let mut p = Picture::new(32.9, -97.04);
    // Eight aircraft carried by the neighbour (re-homed), every second.
    let fleet: Vec<(f64, f64, String)> = (0..8)
        .map(|i| {
            (
                i as f64 * 6.0,
                (i % 3) as f64 * 5.0,
                format!("{:04o}", 0o4100 + i),
            )
        })
        .collect();
    let mut ids = Vec::new();
    for t in (0..=10_000).step_by(1_000) {
        for (i, (e, n, sq)) in fleet.iter().enumerate() {
            p.update_report(report("SW07-A", &format!("{:05}", 100 + i), t, *e, *n, sq));
        }
    }
    for i in 0..8 {
        ids.push(
            p.system_id("SW07-A", &format!("SW07-A-T{:05}", 100 + i))
                .unwrap(),
        );
    }
    // 10 s: the route moves home. The site's edge reports them under its own new IDs; the
    // neighbour keeps reporting for the 2 s confirmation window, then lets go.
    for t in (10_500..=40_500).step_by(1_000) {
        for (i, (e, n, sq)) in fleet.iter().enumerate() {
            let sid = p.update_report(report("SW04-A", &format!("{i:05}"), t, *e, *n, sq));
            assert_eq!(sid, ids[i], "aircraft {i} changed ID at {t} ms");
            if t <= 12_000 {
                p.update_report(report(
                    "SW07-A",
                    &format!("{:05}", 100 + i),
                    t + 200,
                    *e,
                    *n,
                    sq,
                ));
            }
        }
        p.tick(t);
        assert_eq!(p.len(), 8, "never two tracks for one aircraft ({t} ms)");
    }
    // The neighbour's members left after the member timeout; the IDs stayed.
    const { assert!(40_500 > 12_200 + MEMBER_TIMEOUT_MS) };
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(
            p.track(*id).unwrap().members(),
            vec![("SW04-A".to_string(), format!("SW04-A-T{i:05}"))]
        );
    }
    assert_eq!(p.counts.split, 0);
    assert_eq!(p.live_and_stale(), (8, 0));
}
