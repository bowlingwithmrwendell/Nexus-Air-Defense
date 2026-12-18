//! Seeded synthetic traffic for the simulator and tests (SP-2). **No real sensor data**:
//! every aircraft, callsign and address here is generated from the seed (G-2 R-3).
//!
//! One radar site at a chosen origin and one ADS-B ground station see the same aircraft, each
//! flying a straight line at constant speed. The same seed always gives the same bytes.

use crate::cat021::AdsbReport;
use crate::cat048::{
    gillham, Capability, Mode1, Mode2, Mode3A, Mode4, Mode4Extended, Mode5Summary, ModeC, RadarIff,
    RadarReport,
};
use crate::geo;
use crate::{pack_blocks, Refused};

/// Largest block the scenario sends: one network packet.
pub const MAX_BLOCK: usize = 1400;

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
    /// FD-2: synthetic military IFF, seeded (`None` for a civil aircraft). Mode 1 is 5 bits.
    pub mode1: Option<u8>,
    /// FD-2: synthetic Mode 2 code (12 bits), military aircraft only.
    pub mode2: Option<u16>,
    /// FD-2: the Mode 4 interrogator's synthetic result, military aircraft only.
    pub mode4: Option<Mode4>,
    /// FD-3: synthetic Mode 5 summary, military aircraft only: `Some(true)` for an
    /// authenticated reply, `Some(false)` for none. Summary flags only: no PIN, national origin
    /// or mission code is ever generated (SP-5 Q3).
    pub mode5_authenticated: Option<bool>,
}

/// FD-2: a second stream from the same seed, so adding IFF changes none of the positions,
/// callsigns or squawks earlier seeds already produce.
const IFF_STREAM: u64 = 0x1FF0_1FF0_1FF0_1FF0;

/// A seeded scenario around one radar site.
#[derive(Debug, Clone)]
pub struct Scenario {
    pub origin_lat: f64,
    pub origin_lon: f64,
    pub aircraft: Vec<Aircraft>,
    /// The SIM flag on every report (I048/020, I021/040). Always true except in tests that
    /// stand in for a live feed (OP-1): the traffic is still synthetic, only the flag changes.
    pub simulated: bool,
}

impl Scenario {
    /// `count` aircraft within 80 NM of the site at (`origin_lat`, `origin_lon`).
    pub fn new(seed: u64, count: usize, origin_lat: f64, origin_lon: f64) -> Self {
        let mut rng = Rng::new(seed);
        let mut iff = Rng::new(seed ^ IFF_STREAM);
        let aircraft = (0..count)
            .map(|i| {
                // About one aircraft in three is military and answers Modes 1, 2 and 4.
                let military = iff.next().is_multiple_of(3);
                let (mode1, mode2, mode4) = if military {
                    let m4 = match iff.next() % 3 {
                        0 => Mode4::Friendly,
                        1 => Mode4::Unknown,
                        _ => Mode4::NoReply,
                    };
                    (
                        Some((iff.next() % 32) as u8),
                        Some((iff.next() % 0o10000) as u16),
                        Some(m4),
                    )
                } else {
                    (None, None, None)
                };
                // FD-3: drawn after FD-2's values, so those stay as they were for every seed.
                let mode5_authenticated = mode1.map(|_| !iff.next().is_multiple_of(3));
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
                    mode1,
                    mode2,
                    mode4,
                    mode5_authenticated,
                }
            })
            .collect();
        Scenario {
            origin_lat,
            origin_lon,
            aircraft,
            simulated: true,
        }
    }

    /// Where an aircraft is `t` seconds after the start: (east NM, north NM).
    pub fn position(&self, a: &Aircraft, t: f64) -> (f64, f64) {
        let d = a.speed_kt * t / 3600.0;
        let h = a.heading_deg.to_radians();
        (a.east_nm + d * h.sin(), a.north_nm + d * h.cos())
    }

    /// Where an aircraft is, as (latitude, longitude): its east/north offset taken as a ground
    /// range and true bearing from the radar, on the same earth model the edge uses (`geo`).
    pub fn lat_lon(&self, east: f64, north: f64) -> (f64, f64) {
        let ground = (east * east + north * north).sqrt();
        let bearing = east.atan2(north).to_degrees().rem_euclid(360.0);
        geo::destination(self.origin_lat, self.origin_lon, bearing, ground)
    }

    /// One radar scan at `t` seconds: CAT048 blocks (SAC/SIC 0/1), every aircraft in range.
    pub fn radar_blocks(&self, start_tod_s: f64, t: f64) -> Result<Vec<Vec<u8>>, Refused> {
        let mut records = Vec::new();
        for (i, a) in self.aircraft.iter().enumerate() {
            let (e, n) = self.position(a, t);
            // The radar measures slant range: ground range plus the aircraft's height.
            let height_nm = a.flight_level * 100.0 / geo::FT_PER_NM;
            let range = geo::slant_range_nm((e * e + n * n).sqrt(), height_nm);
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
                    simulated: self.simulated,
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
                    iff: Self::radar_iff(a),
                }
                .encode()?,
            );
        }
        pack_blocks(48, &records, MAX_BLOCK)
    }

    /// FD-2: the IFF items the radar sends for one aircraft. All pulses high quality; the Mode
    /// C reply is the aircraft's flight level to the nearest 100 ft, in Gillham code.
    fn radar_iff(a: &Aircraft) -> RadarIff {
        let military = a.mode1.is_some();
        RadarIff {
            military_emergency: false,
            military_identification: military,
            mode4: a.mode4,
            mode1: a.mode1.map(|code| Mode1 {
                code,
                validated: true,
                garbled: false,
                smoothed: false,
            }),
            mode1_confidence: a.mode1.map(|_| 0),
            mode2: a.mode2.map(|code| Mode2 {
                code,
                validated: true,
                garbled: false,
                smoothed: false,
            }),
            mode2_confidence: a.mode2.map(|_| 0),
            mode3a_confidence: Some(0),
            mode_c: gillham::encode(a.flight_level.round() as i32).map(|gray| ModeC {
                gray,
                validated: true,
                garbled: false,
                low_quality: 0,
            }),
            // FD-3: the RE's Mode 4 detail agrees with I048/020 for a friendly reply.
            mode4_extended: (a.mode4 == Some(Mode4::Friendly)).then_some(Mode4Extended::Friendly),
            mode5: a.mode5_authenticated.map(|auth| Mode5Summary {
                interrogated: true,
                id_authenticated: auth,
                data_authenticated: false,
                mode1_from_m5: false,
                mode2_from_m5: false,
                mode3_from_m5: false,
                mode_c_from_m5: false,
                new_format: true,
            }),
            capability: Some(Capability {
                com: 1,
                stat: 0,
                ii_capable: false,
                mode_s_specific_services: true,
                altitude_25_ft: true,
                identification_capable: true,
                b1a: false,
                b1b: 0,
            }),
        }
    }

    /// ADS-B reports at `t` seconds: CAT021 blocks (SAC/SIC 0/2), every aircraft.
    pub fn adsb_blocks(&self, start_tod_s: f64, t: f64) -> Result<Vec<Vec<u8>>, Refused> {
        let mut records = Vec::new();
        for (i, a) in self.aircraft.iter().enumerate() {
            let (e, n) = self.position(a, t);
            let (lat, lon) = self.lat_lon(e, n);
            records.push(
                AdsbReport {
                    sac: 0,
                    sic: 2,
                    address_type: 0,
                    simulated: self.simulated,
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
