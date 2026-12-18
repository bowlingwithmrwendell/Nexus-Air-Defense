//! CAT048 Monoradar Target Reports, edition 1.32 (EUROCONTROL-SPEC-0149-4, 2024-07-01). Radar
//! input. Every item read was re-checked against edition 1.32 in FD-2 (#469, ADR-007). FD-3
//! (#470) reads the Reserved Expansion Field (Appendix A, edition 1.13): the Mode 4 and Mode 5
//! **summary only**.

use crate::{callsign, read_fspec, take, take_extended, tod, write_fspec, Refused};

/// The FRNs this decoder reads, with each item's layout (UAP, edition 1.32).
///
/// | FRN | Item | Length | Content |
/// |---|---|---|---|
/// | 1 | I048/010 | 2 | SAC, SIC |
/// | 2 | I048/140 | 3 | time of day, LSB 1/128 s |
/// | 3 | I048/020 | 1–6 (extended) | TYP (3), SIM, RDP, SPI, RAB, FX · TST, ERR, XPP, **ME, MI, FOE/FRI (2)**, FX · four more extensions (ADS-B / SCN / PAI; ACAS X version, PO capability; PO active, Dataflash; IRM), spare bits checked, contents not used |
/// | 4 | I048/040 | 4 | RHO LSB 1/256 NM · THETA LSB 360/2¹⁶ ° |
/// | 5 | I048/070 | 2 | V, G, L, spare, Mode-3/A (12 bits, 4 octal digits) |
/// | 6 | I048/090 | 2 | V, G, FL (14 bits, **signed**, two's complement, LSB 1/4 FL) |
/// | 8 | I048/220 | 3 | 24-bit aircraft address |
/// | 9 | I048/240 | 6 | 8 ICAO 6-bit characters |
/// | 11 | I048/161 | 2 | spare (4), track number (12) |
/// | 13 | I048/200 | 4 | GSP LSB 2⁻¹⁴ NM/s · HDG LSB 360/2¹⁶ ° |
/// | 17 | I048/080 | 2 | spare (4), Mode-3/A confidence: one low-quality bit per pulse (12) |
/// | 18 | I048/100 | 4 | V, G, spare (2), Mode-C reply in Gray code (12) · spare (4), confidence (12) |
/// | 21 | I048/230 | 2 | COM (3), STAT (3), SI, spare · MSSC, ARC, AIC, B1A, B1B (4) |
/// | 23 | I048/055 | 1 | V, G, L, Mode-1 (5 bits: A4 A2 A1 B2 B1) |
/// | 24 | I048/050 | 2 | V, G, L, spare, Mode-2 (12 bits, 4 octal digits) |
/// | 25 | I048/065 | 1 | spare (3), Mode-1 confidence (5) |
/// | 26 | I048/060 | 2 | spare (4), Mode-2 confidence (12) |
/// | 28 | RE | LEN (1, counts itself) | Reserved Expansion Field, Appendix A ed. 1.13: only MD5, M5N and M4E (see [`re`]) |
pub const SUPPORTED: [u8; 18] = [
    1, 2, 3, 4, 5, 6, 8, 9, 11, 13, 17, 18, 21, 23, 24, 25, 26, 28,
];

/// I048/020 is at most 6 octets in edition 1.32; a longer one carries bits nobody has defined.
const MAX_020_OCTETS: usize = 6;
/// Spare bits of each I048/020 octet (edition 1.32): octets 3 and 5 have one, octet 6 three.
const SPARE_020: [u8; MAX_020_OCTETS] = [0x00, 0x00, 0x02, 0x00, 0x02, 0x0e];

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

/// I048/020 FOE/FRI: the Mode 4 interrogator's result, as the radar reports it. "No Mode 4
/// interrogation" (0) is not a result, so it decodes to `None`. NAD never interrogates and
/// never holds a key (SP-5 Q3); this is the interrogator's own summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode4 {
    /// 1: friendly target (a valid Mode 4 reply).
    Friendly,
    /// 2: unknown target (a reply that did not validate).
    Unknown,
    /// 3: no reply.
    NoReply,
}

impl Mode4 {
    fn bits(self) -> u8 {
        match self {
            Mode4::Friendly => 1,
            Mode4::Unknown => 2,
            Mode4::NoReply => 3,
        }
    }

    /// The track message's `iff.mode4_result` (telemetry.track.v3).
    pub fn result(self) -> &'static str {
        match self {
            Mode4::Friendly => "VALID",
            Mode4::Unknown => "INVALID",
            Mode4::NoReply => "NO_REPLY",
        }
    }
}

/// FD-3: the Reserved Expansion Field's M4E, the extended Mode 4 result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode4Extended {
    /// 0: no Mode 4 identification.
    NoIdentification,
    /// 1: possibly friendly target.
    PossiblyFriendly,
    /// 2: probably friendly target.
    ProbablyFriendly,
    /// 3: friendly target.
    Friendly,
}

impl Mode4Extended {
    fn from_bits(b: u8) -> Self {
        match b & 0x03 {
            0 => Mode4Extended::NoIdentification,
            1 => Mode4Extended::PossiblyFriendly,
            2 => Mode4Extended::ProbablyFriendly,
            _ => Mode4Extended::Friendly,
        }
    }
    fn bits(self) -> u8 {
        match self {
            Mode4Extended::NoIdentification => 0,
            Mode4Extended::PossiblyFriendly => 1,
            Mode4Extended::ProbablyFriendly => 2,
            Mode4Extended::Friendly => 3,
        }
    }
}

/// FD-3: the Mode 5 summary (subfield SUM of MD5 or M5N): what the interrogator says it got.
/// Nothing else of a Mode 5 report is kept: the PIN, national origin, mission code, position,
/// GNSS altitude, extended Mode 1 code, time offset, X pulses and figure of merit are stepped
/// over by their length and never decoded (SP-5 Q3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mode5Summary {
    /// M5: there was a Mode 5 interrogation.
    pub interrogated: bool,
    /// ID: an authenticated Mode 5 ID reply.
    pub id_authenticated: bool,
    /// DA: an authenticated Mode 5 data reply.
    pub data_authenticated: bool,
    /// M1, M2, M3, MC: that code (or altitude) in this report came from a Mode 5 reply.
    pub mode1_from_m5: bool,
    pub mode2_from_m5: bool,
    pub mode3_from_m5: bool,
    pub mode_c_from_m5: bool,
    /// Sent in M5N (the NATO format since 2011) rather than MD5.
    pub new_format: bool,
}

impl Mode5Summary {
    fn from_octet(b: u8, new_format: bool) -> Result<Self, Refused> {
        if b & 0x01 != 0 {
            return Err(Refused::InvalidValue("RE Mode 5 summary spare bit set"));
        }
        if b & 0x80 == 0 && b != 0 {
            return Err(Refused::InvalidValue(
                "RE Mode 5 summary has a reply flag but no Mode 5 interrogation",
            ));
        }
        Ok(Mode5Summary {
            interrogated: b & 0x80 != 0,
            id_authenticated: b & 0x40 != 0,
            data_authenticated: b & 0x20 != 0,
            mode1_from_m5: b & 0x10 != 0,
            mode2_from_m5: b & 0x08 != 0,
            mode3_from_m5: b & 0x04 != 0,
            mode_c_from_m5: b & 0x02 != 0,
            new_format,
        })
    }

    fn octet(&self) -> u8 {
        let f = |b: bool, m: u8| if b { m } else { 0 };
        f(self.interrogated, 0x80)
            | f(self.id_authenticated, 0x40)
            | f(self.data_authenticated, 0x20)
            | f(self.mode1_from_m5, 0x10)
            | f(self.mode2_from_m5, 0x08)
            | f(self.mode3_from_m5, 0x04)
            | f(self.mode_c_from_m5, 0x02)
    }

    /// The track message's `iff.mode5_summary` (telemetry.track.v3): `None` when there was no
    /// Mode 5 interrogation; AUTHENTICATED for an authenticated ID or data reply; otherwise
    /// NOT_AUTHENTICATED. ASTERIX does not say whether an interrogation that got no
    /// authenticated reply got no reply at all, so NO_REPLY is never claimed from it.
    pub fn result(&self) -> Option<&'static str> {
        if !self.interrogated {
            None
        } else if self.id_authenticated || self.data_authenticated {
            Some("AUTHENTICATED")
        } else {
            Some("NOT_AUTHENTICATED")
        }
    }
}

/// FD-3: the CAT048 Reserved Expansion Field (FRN 28), Appendix A edition 1.13.
///
/// ```text
///  LEN (1, counts itself) │ items indicator (1, no FX): MD5 M5N M4E RPC ERR RTC CPC GEN48
///  MD5  primary (1, FX must be 0): SUM PMN POS GA EM1 TOS XP          lengths 1 4 6 2 2 1 1
///  M5N  primary (2): SUM PMN POS GA EM1 TOS XP FX │ FOM, spare (6), FX  lengths as MD5, FOM 1
///  M4E  (1): spare (5), FOE/FRI (2), FX (must be 0)
/// ```
///
/// Only the summary (SUM) and M4E are read. Every other Mode 5 subfield, the PIN / national
/// origin / mission code (PMN) above all, is **stepped over by its specified length and never
/// decoded**: its bytes are not looked at, kept, logged or passed on. RPC, ERR, RTC, CPC and
/// GEN48 are not read, so a field naming any of them refuses the record (fail closed), as does
/// a length that does not match the items, a spare bit set or an undefined extension.
pub mod re {
    use super::{Mode4Extended, Mode5Summary};
    use crate::{take, Refused};

    const MD5: u8 = 0x80;
    const M5N: u8 = 0x40;
    const M4E: u8 = 0x20;
    /// Mode 5 subfields after SUM, with their lengths: PMN, POS, GA, EM1, TOS, XP.
    const SKIPPED: [(u8, usize); 6] = [
        (0x40, 4),
        (0x20, 6),
        (0x10, 2),
        (0x08, 2),
        (0x04, 1),
        (0x02, 1),
    ];

    /// What the field gives: the Mode 5 summary and the extended Mode 4 result.
    #[derive(Debug, Default)]
    pub(super) struct Read {
        pub mode5: Option<Mode5Summary>,
        pub mode4_extended: Option<Mode4Extended>,
    }

    /// One Mode 5 item (MD5 or M5N) after its primary: SUM read, everything else stepped over.
    fn mode5(
        b: &mut &[u8],
        primary: u8,
        new_format: bool,
    ) -> Result<Option<Mode5Summary>, Refused> {
        let sum = if primary & 0x80 != 0 {
            Some(Mode5Summary::from_octet(take(b, 1)?[0], new_format)?)
        } else {
            None
        };
        for (bit, len) in SKIPPED {
            if primary & bit != 0 {
                // Stepped over by length: these bytes are never decoded (SP-5 Q3).
                take(b, len)?;
            }
        }
        Ok(sum)
    }

    pub(super) fn decode(data: &mut &[u8]) -> Result<Read, Refused> {
        let len = take(data, 1)?[0] as usize;
        if len < 2 {
            return Err(Refused::InvalidValue(
                "RE length shorter than its items indicator",
            ));
        }
        let mut b = take(data, len - 1)?;
        let items = take(&mut b, 1)?[0];
        if items == 0 {
            return Err(Refused::InvalidValue("RE names no item"));
        }
        if items & !(MD5 | M5N | M4E) != 0 {
            return Err(Refused::InvalidValue(
                "RE carries an item the edge does not read (RPC, ERR, RTC, CPC or GEN48)",
            ));
        }
        let mut out = Read::default();
        if items & MD5 != 0 {
            let p = take(&mut b, 1)?[0];
            if p & 0x01 != 0 {
                return Err(Refused::InvalidValue(
                    "RE MD5 has one primary octet (FX set)",
                ));
            }
            if p == 0 {
                return Err(Refused::InvalidValue("RE MD5 names no subfield"));
            }
            out.mode5 = mode5(&mut b, p, false)?;
        }
        if items & M5N != 0 {
            let p = take(&mut b, 1)?[0];
            let second = if p & 0x01 != 0 {
                take(&mut b, 1)?[0]
            } else {
                0
            };
            if second & 0x7f != 0 {
                return Err(Refused::InvalidValue(
                    "RE M5N second primary octet: spare bit or undefined extension",
                ));
            }
            if p & 0xfe == 0 && second == 0 {
                return Err(Refused::InvalidValue("RE M5N names no subfield"));
            }
            let sum = mode5(&mut b, p, true)?;
            if second & 0x80 != 0 {
                take(&mut b, 1)?; // FOM: stepped over, not used
            }
            match (out.mode5, sum) {
                (Some(a), Some(n)) if a.octet() != n.octet() => {
                    return Err(Refused::InvalidValue("RE MD5 and M5N summaries disagree"));
                }
                (None, Some(n)) => out.mode5 = Some(n),
                _ => {}
            }
        }
        if items & M4E != 0 {
            let o = take(&mut b, 1)?[0];
            if o & 0xf8 != 0 {
                return Err(Refused::InvalidValue("RE M4E spare bits set"));
            }
            if o & 0x01 != 0 {
                return Err(Refused::InvalidValue("RE M4E extension is not defined"));
            }
            out.mode4_extended = Some(Mode4Extended::from_bits(o >> 1));
        }
        if !b.is_empty() {
            return Err(Refused::InvalidValue("RE length does not match its items"));
        }
        Ok(out)
    }

    /// Summary-only field for the simulator and tests: M5N or MD5 with SUM alone, and M4E.
    pub(super) fn encode(mode5: Option<Mode5Summary>, m4e: Option<Mode4Extended>) -> Vec<u8> {
        let mut body = vec![0u8];
        if let Some(m) = mode5 {
            body[0] |= if m.new_format { M5N } else { MD5 };
            body.push(0x80); // SUM only, no extension
            body.push(m.octet());
        }
        if let Some(m) = m4e {
            body[0] |= M4E;
            body.push(m.bits() << 1);
        }
        let mut out = vec![(body.len() + 1) as u8];
        out.extend_from_slice(&body);
        out
    }
}

/// I048/055 Mode-1 code: 5 bits, A4 A2 A1 B2 B1 (two octal digits, the second 0–3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mode1 {
    pub code: u8,
    pub validated: bool,
    pub garbled: bool,
    /// L: smoothed by the radar's local tracker rather than taken from this reply.
    pub smoothed: bool,
}

impl Mode1 {
    /// The code as the two octal digits an operator reads, e.g. "73".
    pub fn octal(&self) -> String {
        format!("{}{}", self.code >> 2, self.code & 0x03)
    }
}

/// I048/050 Mode-2 code: 12 bits, four octal digits A B C D.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mode2 {
    pub code: u16,
    pub validated: bool,
    pub garbled: bool,
    /// L: smoothed by the radar's local tracker rather than taken from this reply.
    pub smoothed: bool,
}

impl Mode2 {
    pub fn octal(&self) -> String {
        format!("{:04o}", self.code)
    }
}

/// I048/100 Mode-C reply, as the transponder sent it: 12 pulses in Gray (Gillham) code, in
/// the item's order C1 A1 C2 A2 C4 A4 B1 D1 B2 D2 B4 D4, with one low-quality bit per pulse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModeC {
    pub gray: u16,
    pub validated: bool,
    pub garbled: bool,
    /// Confidence: a set bit marks a low-quality pulse (same order as `gray`).
    pub low_quality: u16,
}

impl ModeC {
    /// The reply as a flight level (hundreds of feet), or `None` when the pulses are not a
    /// valid Gillham code or fall outside -1,000 ft … 126,700 ft. See [`gillham`].
    pub fn flight_level(&self) -> Option<i32> {
        gillham::decode(self.gray)
    }
}

/// I048/230 Communications/ACAS capability and flight status (Mode S transponders).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    /// COM 0–4 (5–7 not assigned: refused).
    pub com: u8,
    /// STAT 0–5 or 7 (6 not assigned: refused).
    pub stat: u8,
    pub ii_capable: bool,
    pub mode_s_specific_services: bool,
    pub altitude_25_ft: bool,
    pub identification_capable: bool,
    pub b1a: bool,
    pub b1b: u8,
}

/// The IFF / SSR items of one radar report (FD-2, #469). Every field is `None` (or false)
/// when the radar did not send it: nothing is filled in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RadarIff {
    /// I048/020 first extension, ME.
    pub military_emergency: bool,
    /// I048/020 first extension, MI.
    pub military_identification: bool,
    /// I048/020 first extension, FOE/FRI (`None` for "no Mode 4 interrogation" or no extension).
    pub mode4: Option<Mode4>,
    pub mode1: Option<Mode1>,
    /// I048/065: low-quality bits for A4 A2 A1 B2 B1.
    pub mode1_confidence: Option<u8>,
    pub mode2: Option<Mode2>,
    /// I048/060: low-quality bits for A4 A2 A1 B4 B2 B1 C4 C2 C1 D4 D2 D1.
    pub mode2_confidence: Option<u16>,
    /// I048/080: low-quality bits for the Mode-3/A code, same order as I048/060.
    pub mode3a_confidence: Option<u16>,
    pub mode_c: Option<ModeC>,
    pub capability: Option<Capability>,
    /// FD-3: the RE's extended Mode 4 result (M4E).
    pub mode4_extended: Option<Mode4Extended>,
    /// FD-3: the RE's Mode 5 summary (MD5 or M5N SUM).
    pub mode5: Option<Mode5Summary>,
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
    /// FD-2: IFF / SSR items (Modes 1, 2, C, the Mode 4 result, Mode S capability).
    pub iff: RadarIff,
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
        iff: RadarIff::default(),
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
        if b.len() > MAX_020_OCTETS {
            return Err(Refused::InvalidValue(
                "I048/020 longer than the 6 octets edition 1.32 defines",
            ));
        }
        for (octet, spare) in b.iter().zip(SPARE_020) {
            if octet & spare != 0 {
                return Err(Refused::InvalidValue("I048/020 spare bit set"));
            }
        }
        r.detection_type = b[0] >> 5;
        r.simulated = b[0] & 0x10 != 0;
        if let Some(&e1) = b.get(1) {
            r.iff.military_emergency = e1 & 0x10 != 0;
            r.iff.military_identification = e1 & 0x08 != 0;
            r.iff.mode4 = match (e1 >> 1) & 0x03 {
                1 => Some(Mode4::Friendly),
                2 => Some(Mode4::Unknown),
                3 => Some(Mode4::NoReply),
                _ => None,
            };
        }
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
    if has(17) {
        r.iff.mode3a_confidence = Some(confidence12(
            take(&mut rest, 2)?,
            "I048/080 spare bits set",
        )?);
    }
    if has(18) {
        let b = take(&mut rest, 4)?;
        if b[0] & 0x30 != 0 || b[2] & 0xf0 != 0 {
            return Err(Refused::InvalidValue("I048/100 spare bits set"));
        }
        r.iff.mode_c = Some(ModeC {
            gray: u16::from_be_bytes([b[0] & 0x0f, b[1]]),
            validated: b[0] & 0x80 == 0,
            garbled: b[0] & 0x40 != 0,
            low_quality: u16::from_be_bytes([b[2], b[3]]),
        });
    }
    if has(21) {
        let b = take(&mut rest, 2)?;
        if b[0] & 0x01 != 0 {
            return Err(Refused::InvalidValue("I048/230 spare bit set"));
        }
        let com = b[0] >> 5;
        let stat = (b[0] >> 2) & 0x07;
        if com > 4 {
            return Err(Refused::InvalidValue("I048/230 COM 5-7 not assigned"));
        }
        if stat == 6 {
            return Err(Refused::InvalidValue("I048/230 STAT 6 not assigned"));
        }
        r.iff.capability = Some(Capability {
            com,
            stat,
            ii_capable: b[0] & 0x02 != 0,
            mode_s_specific_services: b[1] & 0x80 != 0,
            altitude_25_ft: b[1] & 0x40 != 0,
            identification_capable: b[1] & 0x20 != 0,
            b1a: b[1] & 0x10 != 0,
            b1b: b[1] & 0x0f,
        });
    }
    if has(23) {
        let b = take(&mut rest, 1)?[0];
        r.iff.mode1 = Some(Mode1 {
            code: b & 0x1f,
            validated: b & 0x80 == 0,
            garbled: b & 0x40 != 0,
            smoothed: b & 0x20 != 0,
        });
    }
    if has(24) {
        let b = take(&mut rest, 2)?;
        if b[0] & 0x10 != 0 {
            return Err(Refused::InvalidValue("I048/050 spare bit set"));
        }
        r.iff.mode2 = Some(Mode2 {
            code: u16::from_be_bytes([b[0] & 0x0f, b[1]]),
            validated: b[0] & 0x80 == 0,
            garbled: b[0] & 0x40 != 0,
            smoothed: b[0] & 0x20 != 0,
        });
    }
    if has(25) {
        let b = take(&mut rest, 1)?[0];
        if b & 0xe0 != 0 {
            return Err(Refused::InvalidValue("I048/065 spare bits set"));
        }
        r.iff.mode1_confidence = Some(b);
    }
    if has(26) {
        r.iff.mode2_confidence = Some(confidence12(
            take(&mut rest, 2)?,
            "I048/060 spare bits set",
        )?);
    }
    if has(28) {
        let read = re::decode(&mut rest)?;
        r.iff.mode5 = read.mode5;
        r.iff.mode4_extended = read.mode4_extended;
    }
    used += start - rest.len();
    Ok((r, used))
}

/// A 2-octet confidence item (I048/060, I048/080): 4 spare bits, then 12 low-quality bits.
fn confidence12(b: &[u8], spare_set: &'static str) -> Result<u16, Refused> {
    if b[0] & 0xf0 != 0 {
        return Err(Refused::InvalidValue(spare_set));
    }
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

/// Mode C pressure altitude in Gillham (Gray) code, as ICAO Annex 10 defines it and openly
/// published descriptions (for example *The 1090 Megahertz Riddle*, TU Delft) explain:
///
/// ```text
///  D2 D4 A1 A2 A4 B1 B2 B4   500-ft steps, reflected Gray code, counted from -1,200 ft
///  C1 C2 C4                  100-ft step inside the 500: 001 011 010 110 100 (reversed when
///                            the 500-ft count is odd); 000, 101 and 111 never occur
///  D1                        not used for altitude: set means not a valid Mode C reply
/// ```
///
/// The 12-bit value is in I048/100 order: C1 A1 C2 A2 C4 A4 B1 D1 B2 D2 B4 D4 (MSB first).
pub mod gillham {
    /// -1,000 ft and 126,700 ft: the range a Mode C reply covers.
    pub const MIN_FL: i32 = -10;
    pub const MAX_FL: i32 = 1267;
    /// The 100-ft code C1 C2 C4 for steps 0..5.
    const C_STEPS: [u8; 5] = [0b001, 0b011, 0b010, 0b110, 0b100];
    // Bit positions in I048/100 order (bit 11 = first pulse, C1).
    const C1: u16 = 1 << 11;
    const A1: u16 = 1 << 10;
    const C2: u16 = 1 << 9;
    const A2: u16 = 1 << 8;
    const C4: u16 = 1 << 7;
    const A4: u16 = 1 << 6;
    const B1: u16 = 1 << 5;
    const D1: u16 = 1 << 4;
    const B2: u16 = 1 << 3;
    const D2: u16 = 1 << 2;
    const B4: u16 = 1 << 1;
    const D4: u16 = 1;
    /// The 500-ft Gray code, most significant pulse first.
    const GRAY500: [u16; 8] = [D2, D4, A1, A2, A4, B1, B2, B4];

    /// Gray-coded pulses → flight level, or `None` if not a valid reply in range.
    pub fn decode(gray: u16) -> Option<i32> {
        if gray & D1 != 0 || gray > 0x0fff {
            return None;
        }
        let g = GRAY500
            .iter()
            .fold(0u32, |acc, &bit| (acc << 1) | (gray & bit != 0) as u32);
        let mut n500 = 0u32;
        let mut x = g;
        while x != 0 {
            n500 ^= x;
            x >>= 1;
        }
        let c =
            ((gray & C1 != 0) as u8) << 2 | ((gray & C2 != 0) as u8) << 1 | (gray & C4 != 0) as u8;
        let mut step = C_STEPS.iter().position(|&s| s == c)? as i32;
        if n500 % 2 == 1 {
            step = 4 - step;
        }
        let fl = n500 as i32 * 5 + step - 12;
        (MIN_FL..=MAX_FL).contains(&fl).then_some(fl)
    }

    /// Flight level → Gray-coded pulses (synthetic data for the simulator and tests).
    pub fn encode(fl: i32) -> Option<u16> {
        if !(MIN_FL..=MAX_FL).contains(&fl) {
            return None;
        }
        let n = (fl + 12) as u32;
        let n500 = n / 5;
        let mut step = (n % 5) as usize;
        if n500 % 2 == 1 {
            step = 4 - step;
        }
        let g = n500 ^ (n500 >> 1);
        let mut out = 0u16;
        for (i, &bit) in GRAY500.iter().enumerate() {
            if g & (0x80 >> i) != 0 {
                out |= bit;
            }
        }
        let c = C_STEPS[step];
        if c & 0b100 != 0 {
            out |= C1;
        }
        if c & 0b010 != 0 {
            out |= C2;
        }
        if c & 0b001 != 0 {
            out |= C4;
        }
        Some(out)
    }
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
        let first = (self.detection_type << 5) | if self.simulated { 0x10 } else { 0 };
        let iff = &self.iff;
        if iff.military_emergency || iff.military_identification || iff.mode4.is_some() {
            body.push(first | 0x01);
            body.push(
                (if iff.military_emergency { 0x10 } else { 0 })
                    | (if iff.military_identification { 0x08 } else { 0 })
                    | (iff.mode4.map_or(0, Mode4::bits) << 1),
            );
        } else {
            body.push(first);
        }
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
        if let Some(q) = iff.mode3a_confidence {
            if q > 0x0fff {
                return Err(Refused::InvalidValue("I048/080 confidence is 12 bits"));
            }
            frns.push(17);
            body.extend_from_slice(&q.to_be_bytes());
        }
        if let Some(c) = iff.mode_c {
            if c.gray > 0x0fff || c.low_quality > 0x0fff {
                return Err(Refused::InvalidValue(
                    "I048/100 code and confidence are 12 bits",
                ));
            }
            frns.push(18);
            let hi = (if c.validated { 0 } else { 0x80 })
                | (if c.garbled { 0x40 } else { 0 })
                | (c.gray >> 8) as u8;
            body.extend_from_slice(&[hi, (c.gray & 0xff) as u8]);
            body.extend_from_slice(&c.low_quality.to_be_bytes());
        }
        if let Some(c) = iff.capability {
            if c.com > 4 || c.stat > 7 || c.stat == 6 || c.b1b > 0x0f {
                return Err(Refused::InvalidValue("I048/230 value not assigned"));
            }
            frns.push(21);
            body.push((c.com << 5) | (c.stat << 2) | if c.ii_capable { 0x02 } else { 0 });
            body.push(
                (if c.mode_s_specific_services { 0x80 } else { 0 })
                    | (if c.altitude_25_ft { 0x40 } else { 0 })
                    | (if c.identification_capable { 0x20 } else { 0 })
                    | (if c.b1a { 0x10 } else { 0 })
                    | c.b1b,
            );
        }
        if let Some(m) = iff.mode1 {
            if m.code > 0x1f {
                return Err(Refused::InvalidValue("I048/055 code is 5 bits"));
            }
            frns.push(23);
            body.push(
                (if m.validated { 0 } else { 0x80 })
                    | (if m.garbled { 0x40 } else { 0 })
                    | (if m.smoothed { 0x20 } else { 0 })
                    | m.code,
            );
        }
        if let Some(m) = iff.mode2 {
            if m.code > 0o7777 {
                return Err(Refused::InvalidValue("I048/050 code is 12 bits"));
            }
            frns.push(24);
            let hi = (if m.validated { 0 } else { 0x80 })
                | (if m.garbled { 0x40 } else { 0 })
                | (if m.smoothed { 0x20 } else { 0 })
                | (m.code >> 8) as u8;
            body.extend_from_slice(&[hi, (m.code & 0xff) as u8]);
        }
        if let Some(q) = iff.mode1_confidence {
            if q > 0x1f {
                return Err(Refused::InvalidValue("I048/065 confidence is 5 bits"));
            }
            frns.push(25);
            body.push(q);
        }
        if let Some(q) = iff.mode2_confidence {
            if q > 0x0fff {
                return Err(Refused::InvalidValue("I048/060 confidence is 12 bits"));
            }
            frns.push(26);
            body.extend_from_slice(&q.to_be_bytes());
        }
        if iff.mode5.is_some() || iff.mode4_extended.is_some() {
            if let Some(m) = iff.mode5 {
                Mode5Summary::from_octet(m.octet(), m.new_format)?;
            }
            frns.push(28);
            body.extend_from_slice(&re::encode(iff.mode5, iff.mode4_extended));
        }
        let mut out = write_fspec(&frns);
        out.extend_from_slice(&body);
        Ok(out)
    }
}
