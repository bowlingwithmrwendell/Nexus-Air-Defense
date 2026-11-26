//! Radar-site geometry shared by the edge (N-1) and the simulator, so both use one earth model.
//!
//! Spherical earth (mean radius 3,440.065 NM). Over a radar's range (≤ 256 NM) the error
//! against the WGS-84 ellipsoid is well under the radar's own range resolution budget for
//! tracking; a geodesic library can replace this if a later story needs survey accuracy.

/// Mean earth radius in nautical miles.
pub const EARTH_RADIUS_NM: f64 = 3440.065;
/// Feet per nautical mile.
pub const FT_PER_NM: f64 = 6076.115;

/// Ground range from slant range and the aircraft's height above the radar (both NM).
/// A slant range shorter than the height (the aircraft overhead, or bad data) gives 0.
pub fn ground_range_nm(slant_nm: f64, height_nm: f64) -> f64 {
    (slant_nm * slant_nm - height_nm * height_nm)
        .max(0.0)
        .sqrt()
}

/// Slant range from ground range and height (both NM).
pub fn slant_range_nm(ground_nm: f64, height_nm: f64) -> f64 {
    (ground_nm * ground_nm + height_nm * height_nm).sqrt()
}

/// The point `range_nm` away from (`lat`, `lon`) on bearing `bearing_deg` (true).
pub fn destination(lat: f64, lon: f64, bearing_deg: f64, range_nm: f64) -> (f64, f64) {
    let (p1, l1, b) = (lat.to_radians(), lon.to_radians(), bearing_deg.to_radians());
    let d = range_nm / EARTH_RADIUS_NM;
    let p2 = (p1.sin() * d.cos() + p1.cos() * d.sin() * b.cos()).asin();
    let l2 = l1 + (b.sin() * d.sin() * p1.cos()).atan2(d.cos() - p1.sin() * p2.sin());
    let lon2 = (l2.to_degrees() + 540.0).rem_euclid(360.0) - 180.0;
    (p2.to_degrees(), lon2)
}

/// Range (NM) and true bearing (degrees, 0 ≤ b < 360) from point 1 to point 2.
pub fn range_bearing(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> (f64, f64) {
    let (p1, p2) = (lat1.to_radians(), lat2.to_radians());
    let dl = (lon2 - lon1).to_radians();
    let a = ((p2 - p1) / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    let range = 2.0 * EARTH_RADIUS_NM * a.sqrt().asin();
    let y = dl.sin() * p2.cos();
    let x = p1.cos() * p2.sin() - p1.sin() * p2.cos() * dl.cos();
    let bearing = y.atan2(x).to_degrees().rem_euclid(360.0);
    (range, if bearing >= 360.0 { 0.0 } else { bearing })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_degree_of_latitude_is_sixty_nm_and_round_trips() {
        let (lat, lon) = destination(32.9, -97.04, 0.0, 60.0);
        assert!((lat - 33.9).abs() < 0.002 && (lon + 97.04).abs() < 1e-9);
        for (b, r) in [(0.0, 10.0), (90.0, 120.0), (225.0, 249.0), (359.0, 0.5)] {
            let (la, lo) = destination(32.9, -97.04, b, r);
            let (r2, b2) = range_bearing(32.9, -97.04, la, lo);
            assert!((r2 - r).abs() < 1e-6, "range {r} → {r2}");
            assert!(
                ((b2 - b + 540.0) % 360.0 - 180.0).abs() < 1e-6,
                "bearing {b} → {b2}"
            );
        }
    }

    #[test]
    fn slant_and_ground_range_are_inverse() {
        assert!((ground_range_nm(slant_range_nm(40.0, 5.76), 5.76) - 40.0).abs() < 1e-9);
        assert_eq!(
            ground_range_nm(1.0, 2.0),
            0.0,
            "overhead or bad data never goes negative"
        );
    }
}
