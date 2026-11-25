//! Seeded synthetic traffic for the simulator and tests (SP-2). **No real sensor data**:
//! every aircraft, callsign and address here is generated from the seed (G-2 R-3).
//!
//! One radar site at a chosen origin and one ADS-B ground station see the same aircraft, each
//! flying a straight line at constant speed. The same seed always gives the same bytes.

use crate::cat021::AdsbReport;
use crate::cat048::{Mode3A, RadarReport};
use crate::{pack_blocks, Refused};

/// Largest block the scenario sends: one network packet.
pub const MAX_BLOCK: usize = 1400;

const NM_PER_DEG_LAT: f64 = 60.0;

/// A small deterministic generator (xorshift64*): no dependency, same sequence everywhere.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn range(&mut self, lo: f64, hi: f64) -> f64 {
        lo + (hi - lo) * self.unit()
    }
}

/// One synthetic aircraft.
#[derive(Debug, Clone, PartialEq)]
pub struct Aircraft {
    pub address: u32,
    pub callsign: String,
    pub squawk: u16,
    /// Start position relative to the radar, nautical miles east and north.
    pub east_nm: f64,
    pub north_nm: f64,
    pub speed_kt: f64,
    pub heading_deg: f64,
    pub flight_level: f64,
}

/// A seeded scenario around one radar site.
#[derive(Debug, Clone)]
pub struct Scenario {
    pub origin_lat: f64,
    pub origin_lon: f64,
    pub aircraft: Vec<Aircraft>,
}

impl Scenario {
    /// `count` aircraft within 80 NM of the site at (`origin_lat`, `origin_lon`).
    pub fn new(seed: u64, count: usize, origin_lat: f64, origin_lon: f64) -> Self {
        let mut rng = Rng::new(seed);
        let aircraft = (0..count)
            .map(|i| {
                let letters: String = (0..3)
                    .map(|_| (b'A' + (rng.next() % 26) as u8) as char)
                    .collect();
                Aircraft {
                    // 0xF0xxxx: a block no real ICAO allocation uses here; test traffic only.
                    address: 0xF0_0000 | (i as u32 & 0xffff),
                    callsign: format!("{letters}{:03}", rng.next() % 1000),
                    squawk: (rng.next() % 0o7777) as u16,
                    east_nm: rng.range(-80.0, 80.0),
                    north_nm: rng.range(-80.0, 80.0),
                    speed_kt: rng.range(120.0, 480.0),
                    heading_deg: rng.range(0.0, 360.0),
                    flight_level: (rng.range(20.0, 400.0) * 4.0).round() / 4.0,
                }
            })
            .collect();
        Scenario {
            origin_lat,
            origin_lon,
            aircraft,
        }
    }

    /// Where an aircraft is `t` seconds after the start: (east NM, north NM).
    pub fn position(&self, a: &Aircraft, t: f64) -> (f64, f64) {
        let d = a.speed_kt * t / 3600.0;
        let h = a.heading_deg.to_radians();
        (a.east_nm + d * h.sin(), a.north_nm + d * h.cos())
    }

    fn to_lat_lon(&self, east: f64, north: f64) -> (f64, f64) {
        let lat = self.origin_lat + north / NM_PER_DEG_LAT;
        let lon = self.origin_lon + east / (NM_PER_DEG_LAT * self.origin_lat.to_radians().cos());
        (lat, lon)
    }

    /// One radar scan at `t` seconds: CAT048 blocks (SAC/SIC 0/1), every aircraft in range.
    pub fn radar_blocks(&self, start_tod_s: f64, t: f64) -> Result<Vec<Vec<u8>>, Refused> {
        let mut records = Vec::new();
        for (i, a) in self.aircraft.iter().enumerate() {
            let (e, n) = self.position(a, t);
            let range = (e * e + n * n).sqrt();
            if range >= 250.0 {
                continue;
            }
            let az = e.atan2(n).to_degrees().rem_euclid(360.0);
            records.push(
                RadarReport {
                    sac: 0,
                    sic: 1,
                    time_of_day_s: (start_tod_s + t).rem_euclid(86_400.0),
                    detection_type: 3,
                    simulated: true,
                    range_nm: range,
                    azimuth_deg: if az >= 360.0 { 0.0 } else { az },
                    mode3a: Some(Mode3A {
                        code: a.squawk,
                        validated: true,
                        garbled: false,
                    }),
                    flight_level: Some((a.flight_level, true, false)),
                    aircraft_address: Some(a.address),
                    callsign: Some(a.callsign.clone()),
                    track_number: Some(i as u16 & 0x0fff),
                    velocity: Some((a.speed_kt, a.heading_deg.rem_euclid(360.0))),
                }
                .encode()?,
            );
        }
        pack_blocks(48, &records, MAX_BLOCK)
    }

    /// ADS-B reports at `t` seconds: CAT021 blocks (SAC/SIC 0/2), every aircraft.
    pub fn adsb_blocks(&self, start_tod_s: f64, t: f64) -> Result<Vec<Vec<u8>>, Refused> {
        let mut records = Vec::new();
        for (i, a) in self.aircraft.iter().enumerate() {
            let (e, n) = self.position(a, t);
            let (lat, lon) = self.to_lat_lon(e, n);
            records.push(
                AdsbReport {
                    sac: 0,
                    sic: 2,
                    address_type: 0,
                    simulated: true,
                    target_address: a.address,
                    track_number: Some(i as u16 & 0x0fff),
                    time_of_day_s: (start_tod_s + t).rem_euclid(86_400.0),
                    latitude_deg: lat,
                    longitude_deg: lon,
                    high_resolution: true,
                    position_integrity: Some(8),
                    flight_level: Some(a.flight_level),
                    status: Some((false, 0)),
                    velocity: Some((a.speed_kt, a.heading_deg.rem_euclid(360.0))),
                    callsign: Some(a.callsign.clone()),
                }
                .encode()?,
            );
        }
        pack_blocks(21, &records, MAX_BLOCK)
    }
}
