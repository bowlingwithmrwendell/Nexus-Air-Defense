//! CAT034 Monoradar Service Messages, edition 1.29 (FD-4, #471; SP-5 §1.2). Radar status
//! for the per-sensor `sensor.health.v1`: north marker and antenna rotation period, the
//! radar's NOGO and overload flags, and jamming strobes.
//!
//! | FRN | Item | Length | Content |
//! |---|---|---|---|
//! | 1 | I034/010 | 2 | SAC, SIC |
//! | 2 | I034/000 | 1 | message type: 1 north marker, 2 sector crossing, 3 geographical filtering, 4 jamming strobe, 5 solar storm, 6 SSR jamming strobe, 7 Mode S jamming strobe |
//! | 3 | I034/030 | 3 | time of day, LSB 1/128 s |
//! | 4 | I034/020 | 1 | sector number, LSB 360/2⁸ ° |
//! | 5 | I034/041 | 2 | antenna rotation period, LSB 1/128 s |
//! | 6 | I034/050 | compound | system configuration and status: COM (NOGO, RDPC, RDPR, OVL-RDP, OVL-XMT, MSC, TSV), PSR, SSR (ANT, CH-A/B, OVL, MSC), MDS (ANT, CH-A/B, OVL-SUR, MSC, SCF, DLF, OVL-SCF, OVL-DLF) |
//! | 8 | I034/070 | 1 + 2·REP | message counts: TYP (5) and counter (11) per entry |
//! | 9 | I034/100 | 8 | generic polar window: RHO start, end (1/256 NM); THETA start, end (360/2¹⁶ °) |
//!
//! FRN 7 (I034/060 processing mode), 10–12 (data filter, 3D position, collimation error) and the
//! RE / SP fields are **not read**: a record carrying them is refused, never skipped by guess
//! (the crate's fail-closed rule). Message types and spare bits are checked as the
//! specification defines them.

use crate::{read_fspec, take, tod, write_fspec, Refused};

/// The FRNs this decoder reads.
pub const SUPPORTED: [u8; 8] = [1, 2, 3, 4, 5, 6, 8, 9];

const DEG_PER_8: f64 = 360.0 / 256.0;
const DEG_PER_16: f64 = 360.0 / 65536.0;
const NM_PER_RHO: f64 = 1.0 / 256.0;
const S_PER_041: f64 = 1.0 / 128.0;

/// I034/000: what the service message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    NorthMarker,
    SectorCrossing,
    GeographicalFiltering,
    /// A primary radar jamming strobe (I034/100 gives where).
    JammingStrobe,
    SolarStorm,
    SsrJammingStrobe,
    ModeSJammingStrobe,
}

impl MessageType {
    fn from_code(c: u8) -> Result<Self, Refused> {
        Ok(match c {
            1 => Self::NorthMarker,
            2 => Self::SectorCrossing,
            3 => Self::GeographicalFiltering,
            4 => Self::JammingStrobe,
            5 => Self::SolarStorm,
            6 => Self::SsrJammingStrobe,
            7 => Self::ModeSJammingStrobe,
            _ => return Err(Refused::InvalidValue("I034/000 message type not 1..7")),
        })
    }

    fn code(self) -> u8 {
        match self {
            Self::NorthMarker => 1,
            Self::SectorCrossing => 2,
            Self::GeographicalFiltering => 3,
            Self::JammingStrobe => 4,
            Self::SolarStorm => 5,
            Self::SsrJammingStrobe => 6,
            Self::ModeSJammingStrobe => 7,
        }
    }

    /// Which channel a jamming strobe is on; `None` for every other message.
    pub fn jamming(self) -> Option<Channel> {
        match self {
            Self::JammingStrobe => Some(Channel::Psr),
            Self::SsrJammingStrobe => Some(Channel::Ssr),
            Self::ModeSJammingStrobe => Some(Channel::ModeS),
            _ => None,
        }
    }
}

/// A radar channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Channel {
    Psr,
    Ssr,
    ModeS,
}

impl Channel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Psr => "PSR",
            Self::Ssr => "SSR",
            Self::ModeS => "MODE_S",
        }
    }
}

/// I034/050 COM subfield: the radar data processor as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Common {
    /// NOGO: the system is **not released** for operational use.
    pub nogo: bool,
    /// RDPC: radar data processor chain 2 selected (false = chain 1).
    pub rdp_chain_2: bool,
    /// RDPR: the radar data processor chain was reset.
    pub rdp_reset: bool,
    /// OVL-RDP: the radar data processor is overloaded.
    pub rdp_overload: bool,
    /// OVL-XMT: the transmission subsystem is overloaded.
    pub transmission_overload: bool,
    /// MSC: monitoring system disconnected (true = disconnected).
    pub monitoring_disconnected: bool,
    /// TSV: time source not valid (true = invalid).
    pub time_source_invalid: bool,
}

/// I034/050 PSR or SSR subfield.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChannelStatus {
    /// ANT: antenna 2 selected (false = antenna 1).
    pub antenna_2: bool,
    /// CH-A/B: 0 none, 1 A only, 2 B only, 3 both (invalid combination).
    pub channels: u8,
    /// OVL: overload.
    pub overload: bool,
    /// MSC: monitoring system disconnected.
    pub monitoring_disconnected: bool,
}

/// I034/050 MDS subfield (two octets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ModeSStatus {
    pub antenna_2: bool,
    pub channels: u8,
    /// OVL-SUR: overload in surveillance.
    pub surveillance_overload: bool,
    pub monitoring_disconnected: bool,
    /// SCF: channel A/B surveillance co-ordination function not available.
    pub scf_unavailable: bool,
    /// DLF: data link function not available.
    pub dlf_unavailable: bool,
    /// OVL-SCF: overload in the surveillance co-ordination function.
    pub scf_overload: bool,
    /// OVL-DLF: overload in the data link function.
    pub dlf_overload: bool,
}

/// I034/050: whichever subfields the radar sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SystemStatus {
    pub common: Option<Common>,
    pub psr: Option<ChannelStatus>,
    pub ssr: Option<ChannelStatus>,
    pub mode_s: Option<ModeSStatus>,
}

impl SystemStatus {
    /// The channels that report an overload, in a fixed order (RDP, transmission, PSR, SSR,
    /// Mode S surveillance / co-ordination / data link).
    pub fn overloads(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if let Some(c) = self.common {
            if c.rdp_overload {
                out.push("RDP");
            }
            if c.transmission_overload {
                out.push("TRANSMISSION");
            }
        }
        if self.psr.is_some_and(|p| p.overload) {
            out.push("PSR");
        }
        if self.ssr.is_some_and(|s| s.overload) {
            out.push("SSR");
        }
        if let Some(m) = self.mode_s {
            if m.surveillance_overload || m.scf_overload || m.dlf_overload {
                out.push("MODE_S");
            }
        }
        out
    }
}

/// I034/100: a polar window (where a jamming strobe was seen).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PolarWindow {
    pub range_start_nm: f64,
    pub range_end_nm: f64,
    pub azimuth_start_deg: f64,
    pub azimuth_end_deg: f64,
}

/// One CAT034 service message.
#[derive(Debug, Clone, PartialEq)]
pub struct ServiceMessage {
    pub sac: u8,
    pub sic: u8,
    pub message_type: MessageType,
    pub time_of_day_s: Option<f64>,
    pub sector_deg: Option<f64>,
    /// I034/041: seconds per antenna turn.
    pub rotation_period_s: Option<f64>,
    pub status: Option<SystemStatus>,
    /// I034/070: (TYP, counter) per entry.
    pub counts: Vec<(u8, u16)>,
    pub window: Option<PolarWindow>,
}

impl ServiceMessage {
    /// A message of `message_type` from SAC/SIC with nothing else set.
    pub fn new(sac: u8, sic: u8, message_type: MessageType) -> Self {
        Self {
            sac,
            sic,
            message_type,
            time_of_day_s: None,
            sector_deg: None,
            rotation_period_s: None,
            status: None,
            counts: Vec::new(),
            window: None,
        }
    }
}

fn channel_status(b: u8) -> Result<ChannelStatus, Refused> {
    if b & 0x07 != 0 {
        return Err(Refused::InvalidValue("I034/050 PSR/SSR spare bits set"));
    }
    Ok(ChannelStatus {
        antenna_2: b & 0x80 != 0,
        channels: (b >> 5) & 0x03,
        overload: b & 0x10 != 0,
        monitoring_disconnected: b & 0x08 != 0,
    })
}

fn channel_byte(c: &ChannelStatus) -> Result<u8, Refused> {
    if c.channels > 3 {
        return Err(Refused::InvalidValue("I034/050 CH-A/B is 2 bits"));
    }
    Ok((if c.antenna_2 { 0x80 } else { 0 })
        | (c.channels << 5)
        | (if c.overload { 0x10 } else { 0 })
        | (if c.monitoring_disconnected { 0x08 } else { 0 }))
}

fn decode_050(data: &mut &[u8]) -> Result<SystemStatus, Refused> {
    let primary = take(data, 1)?[0];
    if primary & 0x01 != 0 {
        return Err(Refused::InvalidValue(
            "I034/050 primary subfield extends past one octet",
        ));
    }
    if primary & 0x62 != 0 {
        return Err(Refused::InvalidValue(
            "I034/050 primary subfield spare bits set",
        ));
    }
    let mut s = SystemStatus::default();
    if primary & 0x80 != 0 {
        let b = take(data, 1)?[0];
        if b & 0x01 != 0 {
            return Err(Refused::InvalidValue("I034/050 COM spare bit set"));
        }
        s.common = Some(Common {
            nogo: b & 0x80 != 0,
            rdp_chain_2: b & 0x40 != 0,
            rdp_reset: b & 0x20 != 0,
            rdp_overload: b & 0x10 != 0,
            transmission_overload: b & 0x08 != 0,
            monitoring_disconnected: b & 0x04 != 0,
            time_source_invalid: b & 0x02 != 0,
        });
    }
    if primary & 0x10 != 0 {
        s.psr = Some(channel_status(take(data, 1)?[0])?);
    }
    if primary & 0x08 != 0 {
        s.ssr = Some(channel_status(take(data, 1)?[0])?);
    }
    if primary & 0x04 != 0 {
        let b = take(data, 2)?;
        if b[1] & 0x7f != 0 {
            return Err(Refused::InvalidValue("I034/050 MDS spare bits set"));
        }
        s.mode_s = Some(ModeSStatus {
            antenna_2: b[0] & 0x80 != 0,
            channels: (b[0] >> 5) & 0x03,
            surveillance_overload: b[0] & 0x10 != 0,
            monitoring_disconnected: b[0] & 0x08 != 0,
            scf_unavailable: b[0] & 0x04 != 0,
            dlf_unavailable: b[0] & 0x02 != 0,
            scf_overload: b[0] & 0x01 != 0,
            dlf_overload: b[1] & 0x80 != 0,
        });
    }
    if primary & 0x9c == 0 {
        return Err(Refused::InvalidValue("I034/050 carries no subfield"));
    }
    Ok(s)
}

fn encode_050(s: &SystemStatus) -> Result<Vec<u8>, Refused> {
    let mut primary = 0u8;
    let mut body = Vec::new();
    if let Some(c) = s.common {
        primary |= 0x80;
        body.push(
            (if c.nogo { 0x80 } else { 0 })
                | (if c.rdp_chain_2 { 0x40 } else { 0 })
                | (if c.rdp_reset { 0x20 } else { 0 })
                | (if c.rdp_overload { 0x10 } else { 0 })
                | (if c.transmission_overload { 0x08 } else { 0 })
                | (if c.monitoring_disconnected { 0x04 } else { 0 })
                | (if c.time_source_invalid { 0x02 } else { 0 }),
        );
    }
    if let Some(p) = &s.psr {
        primary |= 0x10;
        body.push(channel_byte(p)?);
    }
    if let Some(p) = &s.ssr {
        primary |= 0x08;
        body.push(channel_byte(p)?);
    }
    if let Some(m) = s.mode_s {
        if m.channels > 3 {
            return Err(Refused::InvalidValue("I034/050 CH-A/B is 2 bits"));
        }
        primary |= 0x04;
        body.push(
            (if m.antenna_2 { 0x80 } else { 0 })
                | (m.channels << 5)
                | (if m.surveillance_overload { 0x10 } else { 0 })
                | (if m.monitoring_disconnected { 0x08 } else { 0 })
                | (if m.scf_unavailable { 0x04 } else { 0 })
                | (if m.dlf_unavailable { 0x02 } else { 0 })
                | (if m.scf_overload { 0x01 } else { 0 }),
        );
        body.push(if m.dlf_overload { 0x80 } else { 0 });
    }
    if primary == 0 {
        return Err(Refused::InvalidValue("I034/050 carries no subfield"));
    }
    let mut out = vec![primary];
    out.extend(body);
    Ok(out)
}

/// Decode one CAT034 record. Returns the message and the bytes used.
pub fn decode_record(record: &[u8]) -> Result<(ServiceMessage, usize), Refused> {
    let start = record.len();
    let (frns, used) = read_fspec(record)?;
    if let Some(&frn) = frns.iter().find(|f| !SUPPORTED.contains(f)) {
        return Err(Refused::UnsupportedItem { category: 34, frn });
    }
    for needed in [(1u8, "I034/010"), (2, "I034/000")] {
        if !frns.contains(&needed.0) {
            return Err(Refused::Missing(needed.1));
        }
    }
    let mut data = &record[used..];
    let mut m = ServiceMessage::new(0, 0, MessageType::NorthMarker);
    for frn in frns {
        match frn {
            1 => {
                let b = take(&mut data, 2)?;
                (m.sac, m.sic) = (b[0], b[1]);
            }
            2 => m.message_type = MessageType::from_code(take(&mut data, 1)?[0])?,
            3 => m.time_of_day_s = Some(tod::decode(take(&mut data, 3)?)?),
            4 => m.sector_deg = Some(f64::from(take(&mut data, 1)?[0]) * DEG_PER_8),
            5 => {
                let b = take(&mut data, 2)?;
                let raw = u16::from_be_bytes([b[0], b[1]]);
                if raw == 0 {
                    return Err(Refused::InvalidValue("I034/041 rotation period of zero"));
                }
                m.rotation_period_s = Some(f64::from(raw) * S_PER_041);
            }
            6 => m.status = Some(decode_050(&mut data)?),
            8 => {
                let rep = take(&mut data, 1)?[0] as usize;
                if rep == 0 {
                    return Err(Refused::InvalidValue("I034/070 with no counters"));
                }
                let b = take(&mut data, rep * 2)?;
                m.counts = b
                    .chunks(2)
                    .map(|c| {
                        let v = u16::from_be_bytes([c[0], c[1]]);
                        ((v >> 11) as u8, v & 0x07ff)
                    })
                    .collect();
            }
            9 => {
                let b = take(&mut data, 8)?;
                let u = |i: usize| f64::from(u16::from_be_bytes([b[i], b[i + 1]]));
                m.window = Some(PolarWindow {
                    range_start_nm: u(0) * NM_PER_RHO,
                    range_end_nm: u(2) * NM_PER_RHO,
                    azimuth_start_deg: u(4) * DEG_PER_16,
                    azimuth_end_deg: u(6) * DEG_PER_16,
                });
            }
            _ => unreachable!("checked against SUPPORTED"),
        }
    }
    Ok((m, start - data.len()))
}

/// Decode a CAT034 data block into its service messages. As for target reports, the whole
/// block is refused if any record in it is.
pub fn decode_block(block: &[u8]) -> Result<Vec<ServiceMessage>, Refused> {
    if block.len() < 3 {
        return Err(Refused::Truncated {
            needed: 3,
            had: block.len(),
        });
    }
    if block[0] != 34 {
        return Err(Refused::UnknownCategory(block[0]));
    }
    let declared = u16::from_be_bytes([block[1], block[2]]) as usize;
    if declared != block.len() {
        return Err(Refused::BadLength {
            declared,
            actual: block.len(),
        });
    }
    let mut rest = &block[3..];
    if rest.is_empty() {
        return Err(Refused::Missing("record"));
    }
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (m, used) = decode_record(rest)?;
        rest = &rest[used..];
        out.push(m);
    }
    Ok(out)
}

impl ServiceMessage {
    /// Encode as one CAT034 record (synthetic data for the simulator and tests).
    pub fn encode(&self) -> Result<Vec<u8>, Refused> {
        let mut frns = vec![1, 2];
        let mut body = vec![self.sac, self.sic, self.message_type.code()];
        if let Some(t) = self.time_of_day_s {
            frns.push(3);
            body.extend_from_slice(&tod::encode(t)?);
        }
        if let Some(s) = self.sector_deg {
            if !(0.0..360.0).contains(&s) {
                return Err(Refused::InvalidValue("I034/020 sector outside 0..360"));
            }
            frns.push(4);
            body.push(((s / DEG_PER_8).round() as u32 % 256) as u8);
        }
        if let Some(p) = self.rotation_period_s {
            let raw = (p / S_PER_041).round();
            if !(1.0..=65535.0).contains(&raw) {
                return Err(Refused::InvalidValue(
                    "I034/041 rotation period out of range",
                ));
            }
            frns.push(5);
            body.extend_from_slice(&(raw as u16).to_be_bytes());
        }
        if let Some(s) = &self.status {
            frns.push(6);
            body.extend(encode_050(s)?);
        }
        if !self.counts.is_empty() {
            if self.counts.len() > 255 {
                return Err(Refused::InvalidValue("I034/070 holds at most 255 counters"));
            }
            frns.push(8);
            body.push(self.counts.len() as u8);
            for (typ, count) in &self.counts {
                if *typ > 31 || *count > 0x07ff {
                    return Err(Refused::InvalidValue("I034/070 TYP is 5 bits, counter 11"));
                }
                body.extend_from_slice(&((u16::from(*typ) << 11) | count).to_be_bytes());
            }
        }
        if let Some(w) = &self.window {
            let rho = |nm: f64| -> Result<[u8; 2], Refused> {
                if !(0.0..256.0).contains(&nm) {
                    return Err(Refused::InvalidValue("I034/100 range outside 0..256 NM"));
                }
                Ok(((nm / NM_PER_RHO).round() as u16).to_be_bytes())
            };
            let theta = |deg: f64| -> Result<[u8; 2], Refused> {
                if !(0.0..360.0).contains(&deg) {
                    return Err(Refused::InvalidValue("I034/100 azimuth outside 0..360"));
                }
                Ok((((deg / DEG_PER_16).round() as u32 % 65536) as u16).to_be_bytes())
            };
            frns.push(9);
            body.extend_from_slice(&rho(w.range_start_nm)?);
            body.extend_from_slice(&rho(w.range_end_nm)?);
            body.extend_from_slice(&theta(w.azimuth_start_deg)?);
            body.extend_from_slice(&theta(w.azimuth_end_deg)?);
        }
        let mut out = write_fspec(&frns);
        out.extend(body);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode_block;

    fn full() -> ServiceMessage {
        ServiceMessage {
            sac: 0,
            sic: 1,
            message_type: MessageType::NorthMarker,
            time_of_day_s: Some(43_200.5),
            sector_deg: Some(0.0),
            rotation_period_s: Some(4.0),
            status: Some(SystemStatus {
                common: Some(Common {
                    nogo: true,
                    rdp_overload: true,
                    ..Common::default()
                }),
                psr: Some(ChannelStatus {
                    channels: 1,
                    overload: true,
                    ..ChannelStatus::default()
                }),
                ssr: Some(ChannelStatus {
                    channels: 2,
                    ..ChannelStatus::default()
                }),
                mode_s: Some(ModeSStatus {
                    channels: 1,
                    dlf_overload: true,
                    ..ModeSStatus::default()
                }),
            }),
            counts: vec![(1, 120), (2, 85)],
            window: None,
        }
    }

    #[test]
    fn every_item_round_trips() {
        let m = full();
        let rec = m.encode().unwrap();
        let (back, used) = decode_record(&rec).unwrap();
        assert_eq!(used, rec.len());
        assert_eq!(back, m);
        assert_eq!(back.status.unwrap().overloads(), ["RDP", "PSR", "MODE_S"]);

        let mut strobe = ServiceMessage::new(0, 1, MessageType::SsrJammingStrobe);
        strobe.time_of_day_s = Some(100.0);
        strobe.window = Some(PolarWindow {
            range_start_nm: 10.0,
            range_end_nm: 60.0,
            azimuth_start_deg: 45.0,
            azimuth_end_deg: 47.8125,
        });
        let block = encode_block(34, &[m.encode().unwrap(), strobe.encode().unwrap()]);
        let got = decode_block(&block).unwrap();
        assert_eq!(got[1], strobe);
        assert_eq!(got[1].message_type.jamming(), Some(Channel::Ssr));
    }

    #[test]
    fn the_exact_bytes_match_the_specification() {
        // North marker from SAC 0 / SIC 1, ToD 12:00:00, 4.0 s per turn, COM with NOGO only.
        let mut m = ServiceMessage::new(0, 1, MessageType::NorthMarker);
        m.time_of_day_s = Some(43_200.0);
        m.rotation_period_s = Some(4.0);
        m.status = Some(SystemStatus {
            common: Some(Common {
                nogo: true,
                ..Common::default()
            }),
            ..SystemStatus::default()
        });
        // FSPEC: FRN 1,2,3,5,6 → 1110 1100 = 0xEC (no FX).
        let want = [
            0xEC, 0x00, 0x01, 0x01, 0x54, 0x60, 0x00, 0x02, 0x00, 0x80, 0x80,
        ];
        assert_eq!(m.encode().unwrap(), want);
    }

    #[test]
    fn what_is_not_read_is_refused_not_skipped() {
        // FRN 7 (I034/060) is not read.
        let rec = [0xC2, 0x00, 0x01, 0x01, 0x00];
        assert_eq!(
            decode_record(&rec).unwrap_err(),
            Refused::UnsupportedItem {
                category: 34,
                frn: 7
            }
        );
        // Message type 8 does not exist.
        assert_eq!(
            decode_record(&[0xC0, 0x00, 0x01, 0x08]).unwrap_err(),
            Refused::InvalidValue("I034/000 message type not 1..7")
        );
        // No message type.
        assert_eq!(
            decode_record(&[0x80, 0x00, 0x01]).unwrap_err(),
            Refused::Missing("I034/000")
        );
        // I034/050 with a spare bit, and with no subfield.
        assert!(decode_record(&[0xC4, 0x00, 0x01, 0x01, 0x80, 0x01]).is_err());
        assert!(decode_record(&[0xC4, 0x00, 0x01, 0x01, 0x00]).is_err());
        // A rotation period of zero says nothing true.
        assert!(decode_record(&[0xC8, 0x00, 0x01, 0x01, 0x00, 0x00]).is_err());
        // Truncated block, wrong category in a CAT034 block.
        let ok = encode_block(34, &[full().encode().unwrap()]);
        assert!(decode_block(&ok[..ok.len() - 1]).is_err());
        let mut wrong = ok.clone();
        wrong[0] = 48;
        assert_eq!(
            decode_block(&wrong).unwrap_err(),
            Refused::UnknownCategory(48)
        );
    }
}
