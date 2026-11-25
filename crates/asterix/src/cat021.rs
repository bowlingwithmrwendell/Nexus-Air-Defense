//! CAT021 ADS-B Target Reports, edition 2.7 (EUROCONTROL-SPEC-0149-12). ADS-B input.

use crate::{callsign, read_fspec, take, take_extended, tod, write_fspec, Refused};

/// The FRNs this decoder reads, with each item's layout (UAP, edition 2.7).
///
/// | FRN | Item | Length | Content |
/// |---|---|---|---|
/// | 1 | I021/010 | 2 | SAC, SIC |
/// | 2 | I021/040 | extended | ATP, ARC, RC, RAB, FX · DCR, GBS, SIM, TST, SAA, CL, FX … |
/// | 3 | I021/161 | 2 | spare (4), track number (12) |
/// | 5 | I021/071 | 3 | time of applicability for position, LSB 1/128 s |
/// | 6 | I021/130 | 6 | latitude, longitude: 24-bit two's complement, LSB 180/2²³ ° |
/// | 7 | I021/131 | 8 | latitude, longitude: 32-bit two's complement, LSB 180/2³⁰ ° |
/// | 11 | I021/080 | 3 | 24-bit target address |
/// | 12 | I021/073 | 3 | time of message reception for position, LSB 1/128 s |
/// | 17 | I021/090 | extended | NUCr/NACv (3), NUCp/NIC (4), FX … |
/// | 21 | I021/145 | 2 | flight level, 16-bit two's complement, LSB 1/4 FL |
/// | 23 | I021/200 | 1 | ICF, LNAV, ME, PS (3), SS (2) |
/// | 26 | I021/160 | 4 | RE, GS (15 bits, LSB 2⁻¹⁴ NM/s) · TA (16 bits, LSB 360/2¹⁶ °) |
/// | 29 | I021/170 | 6 | 8 ICAO 6-bit characters |
pub const SUPPORTED: [u8; 13] = [1, 2, 3, 5, 6, 7, 11, 12, 17, 21, 23, 26, 29];

const DEG_PER_24: f64 = 180.0 / 8_388_608.0; // 2^23
const DEG_PER_32: f64 = 180.0 / 1_073_741_824.0; // 2^30
const DEG_PER_16: f64 = 360.0 / 65536.0;
const NMPS_PER_GS: f64 = 1.0 / 16384.0;
const KT_PER_NMPS: f64 = 3600.0;

/// One ADS-B target report.
#[derive(Debug, Clone, PartialEq)]
pub struct AdsbReport {
    pub sac: u8,
    pub sic: u8,
    /// I021/040 ATP: 0 24-bit ICAO address, 1 duplicate, 2 surface vehicle, 3 anonymous, …
    pub address_type: u8,
    /// I021/040 SIM (first extension): set on every report the simulator makes.
    pub simulated: bool,
    pub target_address: u32,
    pub track_number: Option<u16>,
    /// Seconds since UTC midnight: time of applicability (I021/071) or, if absent, reception (I021/073).
    pub time_of_day_s: f64,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    /// True when the position came from the high-resolution item I021/131.
    pub high_resolution: bool,
    /// I021/090 NUCp / NIC: position integrity, 0 (unknown) to 15.
    pub position_integrity: Option<u8>,
    pub flight_level: Option<f64>,
    /// I021/200 ME (military emergency) and SS (surveillance status: 0 none, 1 permanent alert, 2 temporary alert, 3 SPI).
    pub status: Option<(bool, u8)>,
    /// Ground speed (knots) and track angle (degrees true).
    pub velocity: Option<(f64, f64)>,
    pub callsign: Option<String>,
}

fn signed(raw: u32, bits: u32) -> i64 {
    let v = raw as i64;
    if v & (1 << (bits - 1)) != 0 {
        v - (1 << bits)
    } else {
        v
    }
}

fn lat_lon(lat: f64, lon: f64) -> Result<(f64, f64), Refused> {
    if !(-90.0..=90.0).contains(&lat) || !(-180.0..180.0).contains(&lon) {
        return Err(Refused::InvalidValue(
            "I021 position outside -90..90, -180..180",
        ));
    }
    Ok((lat, lon))
}

pub(crate) fn decode_record(data: &[u8]) -> Result<(AdsbReport, usize), Refused> {
    let (frns, mut used) = read_fspec(data)?;
    if let Some(&frn) = frns.iter().find(|f| !SUPPORTED.contains(f)) {
        return Err(Refused::UnsupportedItem { category: 21, frn });
    }
    let mut rest = &data[used..];
    let start = rest.len();
    let has = |f: u8| frns.contains(&f);

    if !has(1) {
        return Err(Refused::Missing("I021/010 data source"));
    }
    let b = take(&mut rest, 2)?;
    let (sac, sic) = (b[0], b[1]);
    if !has(2) {
        return Err(Refused::Missing("I021/040 target report descriptor"));
    }
    let d = take_extended(&mut rest)?;
    let address_type = d[0] >> 5;
    let simulated = d.len() > 1 && d[1] & 0x20 != 0;
    let track_number = if has(3) {
        let b = take(&mut rest, 2)?;
        if b[0] & 0xf0 != 0 {
            return Err(Refused::InvalidValue("I021/161 spare bits set"));
        }
        Some(u16::from_be_bytes([b[0], b[1]]))
    } else {
        None
    };
    let applicability = if has(5) {
        Some(tod::decode(take(&mut rest, 3)?)?)
    } else {
        None
    };
    let low = if has(6) {
        let b = take(&mut rest, 6)?;
        let lat = signed(u32::from_be_bytes([0, b[0], b[1], b[2]]), 24) as f64 * DEG_PER_24;
        let lon = signed(u32::from_be_bytes([0, b[3], b[4], b[5]]), 24) as f64 * DEG_PER_24;
        Some(lat_lon(lat, lon)?)
    } else {
        None
    };
    let high = if has(7) {
        let b = take(&mut rest, 8)?;
        let lat = signed(u32::from_be_bytes([b[0], b[1], b[2], b[3]]), 32) as f64 * DEG_PER_32;
        let lon = signed(u32::from_be_bytes([b[4], b[5], b[6], b[7]]), 32) as f64 * DEG_PER_32;
        Some(lat_lon(lat, lon)?)
    } else {
        None
    };
    if !has(11) {
        return Err(Refused::Missing("I021/080 target address"));
    }
    let b = take(&mut rest, 3)?;
    let target_address = u32::from_be_bytes([0, b[0], b[1], b[2]]);
    let reception = if has(12) {
        Some(tod::decode(take(&mut rest, 3)?)?)
    } else {
        None
    };
    let position_integrity = if has(17) {
        let b = take_extended(&mut rest)?;
        Some((b[0] >> 1) & 0x0f)
    } else {
        None
    };
    let flight_level = if has(21) {
        let b = take(&mut rest, 2)?;
        let fl = i16::from_be_bytes([b[0], b[1]]) as f64 / 4.0;
        if !(-15.0..=1500.0).contains(&fl) {
            return Err(Refused::InvalidValue(
                "I021/145 flight level outside -15..1500",
            ));
        }
        Some(fl)
    } else {
        None
    };
    let status = if has(23) {
        let b = take(&mut rest, 1)?[0];
        Some((b & 0x20 != 0, b & 0x03))
    } else {
        None
    };
    let velocity = if has(26) {
        let b = take(&mut rest, 4)?;
        if b[0] & 0x80 != 0 {
            return Err(Refused::InvalidValue(
                "I021/160 ground speed range exceeded",
            ));
        }
        let gs = u16::from_be_bytes([b[0] & 0x7f, b[1]]) as f64 * NMPS_PER_GS * KT_PER_NMPS;
        let ta = u16::from_be_bytes([b[2], b[3]]) as f64 * DEG_PER_16;
        Some((gs, ta))
    } else {
        None
    };
    let callsign = if has(29) {
        Some(callsign::decode(take(&mut rest, 6)?)?)
    } else {
        None
    };

    // The high-resolution position is preferred when both are sent.
    let ((latitude_deg, longitude_deg), high_resolution) = match (high, low) {
        (Some(p), _) => (p, true),
        (None, Some(p)) => (p, false),
        (None, None) => return Err(Refused::Missing("I021/130 or I021/131 position")),
    };
    let time_of_day_s = applicability
        .or(reception)
        .ok_or(Refused::Missing("I021/071 or I021/073 time"))?;
    used += start - rest.len();
    Ok((
        AdsbReport {
            sac,
            sic,
            address_type,
            simulated,
            target_address,
            track_number,
            time_of_day_s,
            latitude_deg,
            longitude_deg,
            high_resolution,
            position_integrity,
            flight_level,
            status,
            velocity,
            callsign,
        },
        used,
    ))
}

impl AdsbReport {
    /// Encode as one CAT021 record (synthetic data for the simulator and tests). The position
    /// goes in I021/131 when `high_resolution` is set, otherwise I021/130; the time in I021/071.
    pub fn encode(&self) -> Result<Vec<u8>, Refused> {
        if self.address_type > 7 {
            return Err(Refused::InvalidValue("I021/040 ATP is 3 bits"));
        }
        let mut frns = vec![1, 2];
        let mut body = vec![self.sac, self.sic];
        // First octet with FX set, then the first extension carrying SIM.
        body.push((self.address_type << 5) | 1);
        body.push(if self.simulated { 0x20 } else { 0 });
        if let Some(t) = self.track_number {
            if t > 0x0fff {
                return Err(Refused::InvalidValue("I021/161 track number is 12 bits"));
            }
            frns.push(3);
            body.extend_from_slice(&t.to_be_bytes());
        }
        frns.push(5);
        body.extend_from_slice(&tod::encode(self.time_of_day_s)?);
        lat_lon(self.latitude_deg, self.longitude_deg)?;
        if self.high_resolution {
            frns.push(7);
            body.extend_from_slice(
                &((self.latitude_deg / DEG_PER_32).round() as i32).to_be_bytes(),
            );
            body.extend_from_slice(
                &((self.longitude_deg / DEG_PER_32).round() as i32).to_be_bytes(),
            );
        } else {
            frns.push(6);
            for v in [self.latitude_deg, self.longitude_deg] {
                let raw = ((v / DEG_PER_24).round() as i32) & 0x00ff_ffff;
                body.extend_from_slice(&raw.to_be_bytes()[1..]);
            }
        }
        if self.target_address > 0xff_ffff {
            return Err(Refused::InvalidValue("I021/080 address is 24 bits"));
        }
        frns.push(11);
        body.extend_from_slice(&self.target_address.to_be_bytes()[1..]);
        if let Some(nic) = self.position_integrity {
            if nic > 15 {
                return Err(Refused::InvalidValue("I021/090 NUCp/NIC is 4 bits"));
            }
            frns.push(17);
            body.push(nic << 1);
        }
        if let Some(fl) = self.flight_level {
            if !(-15.0..=1500.0).contains(&fl) {
                return Err(Refused::InvalidValue(
                    "I021/145 flight level outside -15..1500",
                ));
            }
            frns.push(21);
            body.extend_from_slice(&((fl * 4.0).round() as i16).to_be_bytes());
        }
        if let Some((me, ss)) = self.status {
            if ss > 3 {
                return Err(Refused::InvalidValue("I021/200 SS is 2 bits"));
            }
            frns.push(23);
            body.push((if me { 0x20 } else { 0 }) | ss);
        }
        if let Some((kt, ta)) = self.velocity {
            let gs = (kt / KT_PER_NMPS / NMPS_PER_GS).round();
            if !(0.0..32768.0).contains(&gs) || !(0.0..360.0).contains(&ta) {
                return Err(Refused::InvalidValue(
                    "I021/160 speed or track angle out of range",
                ));
            }
            frns.push(26);
            body.extend_from_slice(&(gs as u16).to_be_bytes());
            body.extend_from_slice(
                &(((ta / DEG_PER_16).round() as u32 % 65536) as u16).to_be_bytes(),
            );
        }
        if let Some(cs) = &self.callsign {
            frns.push(29);
            body.extend_from_slice(&callsign::encode(cs)?);
        }
        let mut out = write_fspec(&frns);
        out.extend_from_slice(&body);
        Ok(out)
    }
}
