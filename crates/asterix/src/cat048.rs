//! CAT048 Monoradar Target Reports, edition 1.31 (EUROCONTROL-SPEC-0149-4). Radar input.

use crate::{callsign, read_fspec, take, take_extended, tod, write_fspec, Refused};

/// The FRNs this decoder reads, with each item's layout (UAP, edition 1.31).
///
/// | FRN | Item | Length | Content |
/// |---|---|---|---|
/// | 1 | I048/010 | 2 | SAC, SIC |
/// | 2 | I048/140 | 3 | time of day, LSB 1/128 s |
/// | 3 | I048/020 | extended | TYP (3 bits), SIM, RDP, SPI, RAB, FX … |
/// | 4 | I048/040 | 4 | RHO LSB 1/256 NM · THETA LSB 360/2¹⁶ ° |
/// | 5 | I048/070 | 2 | V, G, L, spare, Mode-3/A (12 bits, 4 octal digits) |
/// | 6 | I048/090 | 2 | V, G, FL (14 bits, two's complement, LSB 1/4 FL) |
/// | 8 | I048/220 | 3 | 24-bit aircraft address |
/// | 9 | I048/240 | 6 | 8 ICAO 6-bit characters |
/// | 11 | I048/161 | 2 | spare (4), track number (12) |
/// | 13 | I048/200 | 4 | GSP LSB 2⁻¹⁴ NM/s · HDG LSB 360/2¹⁶ ° |
pub const SUPPORTED: [u8; 10] = [1, 2, 3, 4, 5, 6, 8, 9, 11, 13];

const NM_PER_RHO: f64 = 1.0 / 256.0;
const DEG_PER_16: f64 = 360.0 / 65536.0;
const NMPS_PER_GSP: f64 = 1.0 / 16384.0;
const KT_PER_NMPS: f64 = 3600.0;

/// Mode-3/A code with its validity flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mode3A {
    /// 12-bit code, four octal digits A B C D.
    pub code: u16,
    pub validated: bool,
    pub garbled: bool,
}

impl Mode3A {
    /// The code as the four octal digits a controller reads, e.g. "7000".
    pub fn octal(&self) -> String {
        format!("{:04o}", self.code)
    }
}

/// One radar target report.
#[derive(Debug, Clone, PartialEq)]
pub struct RadarReport {
    pub sac: u8,
    pub sic: u8,
    pub time_of_day_s: f64,
    /// I048/020 TYP: 0 no detection, 1 PSR, 2 SSR, 3 SSR+PSR, 4–7 Mode S variants.
    pub detection_type: u8,
    /// I048/020 SIM: set on every report the simulator makes.
    pub simulated: bool,
    pub range_nm: f64,
    pub azimuth_deg: f64,
    pub mode3a: Option<Mode3A>,
    /// Flight level (hundreds of feet) with its flags: (FL, validated, garbled).
    pub flight_level: Option<(f64, bool, bool)>,
    pub aircraft_address: Option<u32>,
    pub callsign: Option<String>,
    pub track_number: Option<u16>,
    /// Ground speed (knots) and heading (degrees true).
    pub velocity: Option<(f64, f64)>,
}

pub(crate) fn decode_record(data: &[u8]) -> Result<(RadarReport, usize), Refused> {
    let (frns, mut used) = read_fspec(data)?;
    if let Some(&frn) = frns.iter().find(|f| !SUPPORTED.contains(f)) {
        return Err(Refused::UnsupportedItem { category: 48, frn });
    }
    let mut rest = &data[used..];
    let start = rest.len();
    let has = |f: u8| frns.contains(&f);
    let mut r = RadarReport {
        sac: 0,
        sic: 0,
        time_of_day_s: 0.0,
        detection_type: 0,
        simulated: false,
        range_nm: 0.0,
        azimuth_deg: 0.0,
        mode3a: None,
        flight_level: None,
        aircraft_address: None,
        callsign: None,
        track_number: None,
        velocity: None,
    };
    // Items appear in FRN order.
    if !has(1) {
        return Err(Refused::Missing("I048/010 data source"));
    }
    let b = take(&mut rest, 2)?;
    (r.sac, r.sic) = (b[0], b[1]);
    if !has(2) {
        return Err(Refused::Missing("I048/140 time of day"));
    }
    r.time_of_day_s = tod::decode(take(&mut rest, 3)?)?;
    if has(3) {
        let b = take_extended(&mut rest)?;
        r.detection_type = b[0] >> 5;
        r.simulated = b[0] & 0x10 != 0;
    }
    if !has(4) {
        return Err(Refused::Missing("I048/040 measured position"));
    }
    let b = take(&mut rest, 4)?;
    r.range_nm = u16::from_be_bytes([b[0], b[1]]) as f64 * NM_PER_RHO;
    r.azimuth_deg = u16::from_be_bytes([b[2], b[3]]) as f64 * DEG_PER_16;
    if has(5) {
        let b = take(&mut rest, 2)?;
        if b[0] & 0x10 != 0 {
            return Err(Refused::InvalidValue("I048/070 spare bit set"));
        }
        r.mode3a = Some(Mode3A {
            code: u16::from_be_bytes([b[0] & 0x0f, b[1]]),
            validated: b[0] & 0x80 == 0,
            garbled: b[0] & 0x40 != 0,
        });
    }
    if has(6) {
        let b = take(&mut rest, 2)?;
        let raw = u16::from_be_bytes([b[0] & 0x3f, b[1]]);
        // 14-bit two's complement.
        let v = if raw & 0x2000 != 0 {
            raw as i32 - 0x4000
        } else {
            raw as i32
        };
        let fl = v as f64 / 4.0;
        if !(-15.0..=1500.0).contains(&fl) {
            return Err(Refused::InvalidValue(
                "I048/090 flight level outside -15..1500",
            ));
        }
        r.flight_level = Some((fl, b[0] & 0x80 == 0, b[0] & 0x40 != 0));
    }
    if has(8) {
        let b = take(&mut rest, 3)?;
        r.aircraft_address = Some(u32::from_be_bytes([0, b[0], b[1], b[2]]));
    }
    if has(9) {
        r.callsign = Some(callsign::decode(take(&mut rest, 6)?)?);
    }
    if has(11) {
        let b = take(&mut rest, 2)?;
        if b[0] & 0xf0 != 0 {
            return Err(Refused::InvalidValue("I048/161 spare bits set"));
        }
        r.track_number = Some(u16::from_be_bytes([b[0], b[1]]));
    }
    if has(13) {
        let b = take(&mut rest, 4)?;
        let gs = u16::from_be_bytes([b[0], b[1]]) as f64 * NMPS_PER_GSP * KT_PER_NMPS;
        let hdg = u16::from_be_bytes([b[2], b[3]]) as f64 * DEG_PER_16;
        r.velocity = Some((gs, hdg));
    }
    used += start - rest.len();
    Ok((r, used))
}

impl RadarReport {
    /// Encode as one CAT048 record (synthetic data for the simulator and tests).
    pub fn encode(&self) -> Result<Vec<u8>, Refused> {
        let mut frns = vec![1, 2, 3, 4];
        let mut body = vec![self.sac, self.sic];
        body.extend_from_slice(&tod::encode(self.time_of_day_s)?);
        if self.detection_type > 7 {
            return Err(Refused::InvalidValue("I048/020 TYP is 3 bits"));
        }
        body.push((self.detection_type << 5) | if self.simulated { 0x10 } else { 0 });
        if !(0.0..256.0).contains(&self.range_nm) || !(0.0..360.0).contains(&self.azimuth_deg) {
            return Err(Refused::InvalidValue(
                "I048/040 range or azimuth out of range",
            ));
        }
        body.extend_from_slice(&((self.range_nm / NM_PER_RHO).round() as u16).to_be_bytes());
        body.extend_from_slice(
            &(((self.azimuth_deg / DEG_PER_16).round() as u32 % 65536) as u16).to_be_bytes(),
        );
        if let Some(m) = self.mode3a {
            if m.code > 0o7777 {
                return Err(Refused::InvalidValue("I048/070 code is 12 bits"));
            }
            frns.push(5);
            let hi = (if m.validated { 0 } else { 0x80 })
                | (if m.garbled { 0x40 } else { 0 })
                | (m.code >> 8) as u8;
            body.extend_from_slice(&[hi, (m.code & 0xff) as u8]);
        }
        if let Some((fl, valid, garbled)) = self.flight_level {
            if !(-15.0..=1500.0).contains(&fl) {
                return Err(Refused::InvalidValue(
                    "I048/090 flight level outside -15..1500",
                ));
            }
            frns.push(6);
            let v = ((fl * 4.0).round() as i32 & 0x3fff) as u16;
            let hi =
                (if valid { 0 } else { 0x80 }) | (if garbled { 0x40 } else { 0 }) | (v >> 8) as u8;
            body.extend_from_slice(&[hi, (v & 0xff) as u8]);
        }
        if let Some(a) = self.aircraft_address {
            if a > 0xff_ffff {
                return Err(Refused::InvalidValue("I048/220 address is 24 bits"));
            }
            frns.push(8);
            body.extend_from_slice(&a.to_be_bytes()[1..]);
        }
        if let Some(cs) = &self.callsign {
            frns.push(9);
            body.extend_from_slice(&callsign::encode(cs)?);
        }
        if let Some(t) = self.track_number {
            if t > 0x0fff {
                return Err(Refused::InvalidValue("I048/161 track number is 12 bits"));
            }
            frns.push(11);
            body.extend_from_slice(&t.to_be_bytes());
        }
        if let Some((kt, hdg)) = self.velocity {
            let gsp = (kt / KT_PER_NMPS / NMPS_PER_GSP).round();
            if !(0.0..65536.0).contains(&gsp) || !(0.0..360.0).contains(&hdg) {
                return Err(Refused::InvalidValue(
                    "I048/200 speed or heading out of range",
                ));
            }
            frns.push(13);
            body.extend_from_slice(&(gsp as u16).to_be_bytes());
            body.extend_from_slice(
                &(((hdg / DEG_PER_16).round() as u32 % 65536) as u16).to_be_bytes(),
            );
        }
        let mut out = write_fspec(&frns);
        out.extend_from_slice(&body);
        Ok(out)
    }
}
