//! N-1 (#203): sensor reports into one measurement type at the edge (FR-1.1).
//!
//! ```text
//!  radar  (CAT048 blocks) ─┐                       ┌─► Measurement (one type for both)
//!  ADS-B  (CAT021 blocks) ─┴─► Ingest::block() ────┤
//!                                                  └─► refused: counted per sensor, with a reason
//!  Ingest::tick(now) ─► "sensor silent" after 1 s without a good block; "resumed" when it returns
//! ```
//!
//! Rules (fail closed, never guess):
//! - A block is accepted only from a **registered** sensor (SAC/SIC), and only in the category
//!   that sensor sends: CAT048 from a radar, CAT021 from an ADS-B station. Anything else is
//!   refused and counted, so a stray or spoofed feed never reaches tracking.
//! - A block the ASTERIX decoder refuses (ADR-007) is refused whole and counted.
//! - Ingest is pure logic with the time passed in: it has no idea whether the edge is isolated,
//!   so islanding can never stop it (Design Principle 3, seeing never stops).
//!
//! Radar measures slant range; the position is placed on the map from the ground range, after
//! removing the aircraft's height (from its flight level). A radar report without a flight level
//! is placed at its slant range and marked `height_corrected: false`.

pub mod feed;
/// LF-2 (#301): is each feed on time and full?
pub mod health;
/// FD-4 (#471): per-sensor `sensor.health.v1` from CAT034 and LF-2.
pub mod sensor_health;

use std::collections::BTreeMap;
use std::fmt;

use nexus_asterix::{decode_block, geo, Refused, Report};

/// How long a sensor may send nothing before it is reported silent (N-1: within 1 s).
pub const SILENCE_MS: u64 = 1000;

/// What kind of sensor a SAC/SIC is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SensorKind {
    Radar,
    Adsb,
}

/// A sensor's identity on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SensorId {
    pub sac: u8,
    pub sic: u8,
}

impl fmt::Display for SensorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.sac, self.sic)
    }
}

/// A sensor the edge is configured to accept.
#[derive(Debug, Clone, PartialEq)]
pub struct Sensor {
    pub id: SensorId,
    pub kind: SensorKind,
    pub name: String,
    /// Radar site position (needed to place polar reports). Unused for ADS-B.
    pub lat: f64,
    pub lon: f64,
}

/// One report from either sensor kind, in the edge's own terms.
#[derive(Debug, Clone, PartialEq)]
pub struct Measurement {
    pub sensor: SensorId,
    pub kind: SensorKind,
    /// Edge time when the block arrived (ms on the edge clock).
    pub received_ms: u64,
    /// Report time, seconds since UTC midnight, as the sensor stamped it.
    pub time_of_day_s: f64,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    /// For radar: was the slant range corrected with the aircraft's height?
    pub height_corrected: bool,
    pub altitude_ft: Option<f64>,
    /// 24-bit aircraft address (Mode S or ADS-B): joins radar to ADS-B in N-2.
    pub address: Option<u32>,
    pub callsign: Option<String>,
    /// Mode-3/A code as four octal digits, radar only.
    pub squawk: Option<String>,
    /// Ground speed (knots) and track (degrees true), when the sensor sends it.
    pub velocity: Option<(f64, f64)>,
    /// ADS-B position integrity (NUCp/NIC, 0–15), for N-3.
    pub position_integrity: Option<u8>,
    /// The sensor flagged this report as simulated (I048/020 or I021/040 SIM).
    pub simulated: bool,
    /// FD-2 (#469): the other IFF codes, radar only.
    pub iff: IffCodes,
}

/// FD-2 (#469): IFF codes from one radar report, for the track's `iff` block
/// (telemetry.track.v3). A code is kept only when the radar marked it validated, not garbled
/// and with every pulse of high quality (V, G and the confidence item); otherwise it is `None`,
/// never shown as valid and never filled in.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IffCodes {
    /// Mode 1, two octal digits (I048/055, I048/065).
    pub mode1: Option<String>,
    /// Mode 2, four octal digits (I048/050, I048/060).
    pub mode2: Option<String>,
    /// Mode C reply decoded from its Gillham code, as a flight level (I048/100).
    pub mode_c_fl: Option<i32>,
    /// The Mode 4 interrogator's result: VALID, INVALID or NO_REPLY (I048/020 FOE/FRI, checked
    /// against the RE's M4E from FD-3: see [`mode4_result`]).
    pub mode4_result: Option<&'static str>,
    /// FD-3: the Mode 5 summary: AUTHENTICATED or NOT_AUTHENTICATED (RE MD5/M5N SUM).
    pub mode5_summary: Option<&'static str>,
}

/// FD-3 (#470): the Mode 4 result from I048/020 FOE/FRI and, when the radar sends it, the RE's
/// extended result (M4E). VALID only when the extended result, if any, also says friendly: a
/// "possibly" or "probably" friendly, or a contradiction, is not certain, so it is null like
/// any other code that is not valid (FD-2). An unknown target or no reply stays as it is.
///
/// ```text
///  I048/020 FOE/FRI   M4E                          mode4_result
///  friendly           absent or friendly        ►  VALID
///  friendly           possibly / probably / none ►  null (not certain)
///  unknown target     any                        ►  INVALID
///  no reply           any                        ►  NO_REPLY
///  not interrogated   any                        ►  null
/// ```
pub fn mode4_result(
    foe_fri: Option<nexus_asterix::cat048::Mode4>,
    m4e: Option<nexus_asterix::cat048::Mode4Extended>,
) -> Option<&'static str> {
    use nexus_asterix::cat048::{Mode4, Mode4Extended};
    match (foe_fri?, m4e) {
        (Mode4::Friendly, None | Some(Mode4Extended::Friendly)) => Some("VALID"),
        (Mode4::Friendly, Some(_)) => None,
        (m, _) => Some(m.result()),
    }
}

impl IffCodes {
    /// The codes a radar report carries, each only if usable (see the type's note).
    pub fn of(r: &nexus_asterix::cat048::RadarReport) -> Self {
        let iff = &r.iff;
        IffCodes {
            mode1: iff
                .mode1
                .filter(|m| m.validated && !m.garbled && iff.mode1_confidence.unwrap_or(0) == 0)
                .map(|m| m.octal()),
            mode2: iff
                .mode2
                .filter(|m| m.validated && !m.garbled && iff.mode2_confidence.unwrap_or(0) == 0)
                .map(|m| m.octal()),
            mode_c_fl: iff
                .mode_c
                .filter(|c| c.validated && !c.garbled && c.low_quality == 0)
                .and_then(|c| c.flight_level()),
            mode4_result: mode4_result(iff.mode4, iff.mode4_extended),
            mode5_summary: iff.mode5.and_then(|m| m.result()),
        }
    }
}

/// Why a block was refused at the edge.
#[derive(Debug, Clone, PartialEq)]
pub enum Refusal {
    /// The ASTERIX decoder refused it (ADR-007).
    Decode(Refused),
    /// A SAC/SIC the edge is not configured to accept.
    UnknownSensor(SensorId),
    /// A registered sensor sent the other category (radar sending CAT021, or the reverse).
    WrongCategory { sensor: SensorId, category: u8 },
    /// One block mixed reports from more than one sensor.
    MixedSensors,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Decode(r) => write!(f, "{r}"),
            Refusal::UnknownSensor(s) => write!(f, "sensor {s} is not registered at this edge"),
            Refusal::WrongCategory { sensor, category } => {
                write!(
                    f,
                    "sensor {sensor} sent CAT{category:03}, not its own category"
                )
            }
            Refusal::MixedSensors => {
                write!(f, "one block carried reports from more than one sensor")
            }
        }
    }
}

impl Refusal {
    /// A short, stable reason code for counting and the security log.
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::Decode(Refused::Truncated { .. }) => "TRUNCATED",
            Refusal::Decode(Refused::BadLength { .. }) => "BAD_LENGTH",
            Refusal::Decode(Refused::UnknownCategory(_)) => "UNKNOWN_CATEGORY",
            Refusal::Decode(Refused::UnsupportedItem { .. }) => "UNSUPPORTED_ITEM",
            Refusal::Decode(Refused::InvalidValue(_)) => "INVALID_VALUE",
            Refusal::Decode(Refused::Missing(_)) => "MISSING_ITEM",
            Refusal::UnknownSensor(_) => "UNKNOWN_SENSOR",
            Refusal::WrongCategory { .. } => "WRONG_CATEGORY",
            Refusal::MixedSensors => "MIXED_SENSORS",
        }
    }
}

/// A sensor going quiet or coming back.
#[derive(Debug, Clone, PartialEq)]
pub enum SensorEvent {
    Silent {
        sensor: SensorId,
        name: String,
        at_ms: u64,
        last_good_ms: Option<u64>,
    },
    Resumed {
        sensor: SensorId,
        name: String,
        at_ms: u64,
    },
}

/// Counters for one sensor (or for unregistered senders under `None`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Counts {
    pub blocks_accepted: u64,
    pub reports_accepted: u64,
    /// FD-4: CAT034 service messages accepted (radar status; not target reports).
    pub service_messages_accepted: u64,
    /// Refused blocks by reason code.
    pub refused: BTreeMap<&'static str, u64>,
}

struct State {
    sensor: Sensor,
    last_good_ms: Option<u64>,
    silent: bool,
    counts: Counts,
}

/// The edge's ingest point.
pub struct Ingest {
    sensors: BTreeMap<SensorId, State>,
    /// Blocks whose sender could not be attributed to a registered sensor.
    unattributed: Counts,
    started_ms: u64,
}

impl Ingest {
    /// N-8: each sensor's liveness (last good report, silent or not) and the start time, for
    /// a standby joining a running primary. Counters are statistics and start again.
    pub fn liveness(&self) -> (u64, Vec<(SensorId, Option<u64>, bool)>) {
        let v = self
            .sensors
            .iter()
            .map(|(id, st)| (*id, st.last_good_ms, st.silent))
            .collect();
        (self.started_ms, v)
    }

    /// N-8: sets what [`Ingest::liveness`] gave. Refused if it names a sensor this edge does
    /// not have, or leaves one out (the two hosts of a site have the same sensors).
    pub fn set_liveness(
        &mut self,
        started_ms: u64,
        v: &[(SensorId, Option<u64>, bool)],
    ) -> Result<(), String> {
        if v.len() != self.sensors.len()
            || v.iter().any(|(id, _, _)| !self.sensors.contains_key(id))
        {
            return Err("sensor list differs from this edge's".into());
        }
        for (id, last, silent) in v {
            let st = self.sensors.get_mut(id).expect("checked above");
            st.last_good_ms = *last;
            st.silent = *silent;
        }
        self.started_ms = started_ms;
        Ok(())
    }

    /// `started_ms` is the edge time ingest starts: a sensor never heard from is reported
    /// silent `SILENCE_MS` after that.
    pub fn new(sensors: Vec<Sensor>, started_ms: u64) -> Self {
        let sensors = sensors
            .into_iter()
            .map(|s| {
                (
                    s.id,
                    State {
                        sensor: s,
                        last_good_ms: None,
                        silent: false,
                        counts: Counts::default(),
                    },
                )
            })
            .collect();
        Ingest {
            sensors,
            unattributed: Counts::default(),
            started_ms,
        }
    }

    /// RH-1 (#372): registers another site's sensor that this edge takes over (re-homing).
    /// `Ok(true)` if it was added, `Ok(false)` if this edge already has the very same sensor
    /// (same kind and position). A different sensor under the same SAC/SIC is refused: a radar
    /// placed at the wrong position would put every report in the wrong place (fail closed).
    pub fn add_sensor(&mut self, sensor: Sensor, now_ms: u64) -> Result<bool, String> {
        if let Some(st) = self.sensors.get(&sensor.id) {
            let have = &st.sensor;
            return if have.kind == sensor.kind && have.lat == sensor.lat && have.lon == sensor.lon {
                Ok(false)
            } else {
                Err(format!(
                    "sensor {} is already registered here as a different sensor",
                    sensor.id
                ))
            };
        }
        // Silence is counted from when it was added, not from this edge's start.
        self.sensors.insert(
            sensor.id,
            State {
                sensor,
                last_good_ms: Some(now_ms),
                silent: false,
                counts: Counts::default(),
            },
        );
        Ok(true)
    }

    /// RH-3 (#374): a re-homed sensor went home; this edge no longer watches it (so it is
    /// never reported silent here). Returns whether it was registered.
    pub fn remove_sensor(&mut self, id: SensorId) -> bool {
        self.sensors.remove(&id).is_some()
    }

    /// Take one ASTERIX data block that arrived at `now_ms`.
    pub fn block(&mut self, bytes: &[u8], now_ms: u64) -> Result<Vec<Measurement>, Refusal> {
        let reports = match decode_block(bytes) {
            Ok(r) => r,
            Err(e) => {
                // A block the decoder refused cannot be trusted to name its sender.
                let refusal = Refusal::Decode(e);
                *self.unattributed.refused.entry(refusal.code()).or_default() += 1;
                return Err(refusal);
            }
        };
        let category = bytes[0];
        let id_of = |r: &Report| match r {
            Report::Radar(x) => SensorId {
                sac: x.sac,
                sic: x.sic,
            },
            Report::Adsb(x) => SensorId {
                sac: x.sac,
                sic: x.sic,
            },
        };
        let id = id_of(&reports[0]);
        if reports.iter().any(|r| id_of(r) != id) {
            let refusal = Refusal::MixedSensors;
            *self.unattributed.refused.entry(refusal.code()).or_default() += 1;
            return Err(refusal);
        }
        let Some(state) = self.sensors.get_mut(&id) else {
            let refusal = Refusal::UnknownSensor(id);
            *self.unattributed.refused.entry(refusal.code()).or_default() += 1;
            return Err(refusal);
        };
        let expected = match state.sensor.kind {
            SensorKind::Radar => 48,
            SensorKind::Adsb => 21,
        };
        if category != expected {
            let refusal = Refusal::WrongCategory {
                sensor: id,
                category,
            };
            *state.counts.refused.entry(refusal.code()).or_default() += 1;
            return Err(refusal);
        }
        let out: Vec<Measurement> = reports
            .iter()
            .map(|r| measure(&state.sensor, r, now_ms))
            .collect();
        state.last_good_ms = Some(now_ms);
        state.counts.blocks_accepted += 1;
        state.counts.reports_accepted += out.len() as u64;
        Ok(out)
    }

    /// FD-4 (#471): take one CAT034 service-message block (radar status) that arrived at
    /// `now_ms`. The same checks as a target-report block: the decoder accepts every record, one
    /// sensor per block, a registered sensor, and that sensor is a **radar** (an ADS-B station
    /// sending CAT034 is refused as the wrong category). A service message is not a target
    /// report, so it does not count as the feed being alive for N-1's silence check.
    pub fn service_block(
        &mut self,
        bytes: &[u8],
        _now_ms: u64,
    ) -> Result<Vec<nexus_asterix::cat034::ServiceMessage>, Refusal> {
        let msgs = match nexus_asterix::cat034::decode_block(bytes) {
            Ok(m) => m,
            Err(e) => {
                let refusal = Refusal::Decode(e);
                *self.unattributed.refused.entry(refusal.code()).or_default() += 1;
                return Err(refusal);
            }
        };
        let id = SensorId {
            sac: msgs[0].sac,
            sic: msgs[0].sic,
        };
        if msgs.iter().any(|m| (m.sac, m.sic) != (id.sac, id.sic)) {
            let refusal = Refusal::MixedSensors;
            *self.unattributed.refused.entry(refusal.code()).or_default() += 1;
            return Err(refusal);
        }
        let Some(state) = self.sensors.get_mut(&id) else {
            let refusal = Refusal::UnknownSensor(id);
            *self.unattributed.refused.entry(refusal.code()).or_default() += 1;
            return Err(refusal);
        };
        if state.sensor.kind != SensorKind::Radar {
            let refusal = Refusal::WrongCategory {
                sensor: id,
                category: 34,
            };
            *state.counts.refused.entry(refusal.code()).or_default() += 1;
            return Err(refusal);
        }
        state.counts.service_messages_accepted += msgs.len() as u64;
        Ok(msgs)
    }

    /// A registered sensor's configuration.
    pub fn sensor(&self, id: SensorId) -> Option<&Sensor> {
        self.sensors.get(&id).map(|s| &s.sensor)
    }

    /// Check for sensors that went silent or came back. Call at least every 100 ms.
    pub fn tick(&mut self, now_ms: u64) -> Vec<SensorEvent> {
        let mut events = Vec::new();
        for state in self.sensors.values_mut() {
            let since = state.last_good_ms.unwrap_or(self.started_ms);
            let quiet = now_ms.saturating_sub(since) > SILENCE_MS;
            if quiet && !state.silent {
                state.silent = true;
                events.push(SensorEvent::Silent {
                    sensor: state.sensor.id,
                    name: state.sensor.name.clone(),
                    at_ms: now_ms,
                    last_good_ms: state.last_good_ms,
                });
            } else if !quiet && state.silent {
                state.silent = false;
                events.push(SensorEvent::Resumed {
                    sensor: state.sensor.id,
                    name: state.sensor.name.clone(),
                    at_ms: now_ms,
                });
            }
        }
        events
    }

    /// Counters for a registered sensor.
    pub fn counts(&self, id: SensorId) -> Option<&Counts> {
        self.sensors.get(&id).map(|s| &s.counts)
    }

    /// Counters for blocks that could not be attributed to a registered sensor.
    pub fn unattributed(&self) -> &Counts {
        &self.unattributed
    }

    /// Is this sensor currently reported silent?
    pub fn is_silent(&self, id: SensorId) -> Option<bool> {
        self.sensors.get(&id).map(|s| s.silent)
    }
}

fn measure(sensor: &Sensor, r: &Report, now_ms: u64) -> Measurement {
    match r {
        Report::Radar(x) => {
            let altitude_ft = x
                .flight_level
                .filter(|(_, valid, garbled)| *valid && !garbled)
                .map(|(fl, _, _)| fl * 100.0);
            let (ground, height_corrected) = match altitude_ft {
                Some(ft) => (geo::ground_range_nm(x.range_nm, ft / geo::FT_PER_NM), true),
                None => (x.range_nm, false),
            };
            let (lat, lon) = geo::destination(sensor.lat, sensor.lon, x.azimuth_deg, ground);
            Measurement {
                sensor: sensor.id,
                kind: SensorKind::Radar,
                received_ms: now_ms,
                time_of_day_s: x.time_of_day_s,
                latitude_deg: lat,
                longitude_deg: lon,
                height_corrected,
                altitude_ft,
                address: x.aircraft_address,
                callsign: x.callsign.clone(),
                // FD-2: a low-quality pulse (I048/080) makes the code as untrusted as V or G.
                squawk: x
                    .mode3a
                    .filter(|m| {
                        m.validated && !m.garbled && x.iff.mode3a_confidence.unwrap_or(0) == 0
                    })
                    .map(|m| m.octal()),
                velocity: x.velocity,
                position_integrity: None,
                simulated: x.simulated,
                iff: IffCodes::of(x),
            }
        }
        Report::Adsb(x) => Measurement {
            sensor: sensor.id,
            kind: SensorKind::Adsb,
            received_ms: now_ms,
            time_of_day_s: x.time_of_day_s,
            latitude_deg: x.latitude_deg,
            longitude_deg: x.longitude_deg,
            height_corrected: true,
            altitude_ft: x.flight_level.map(|fl| fl * 100.0),
            address: Some(x.target_address),
            callsign: x.callsign.clone(),
            squawk: None,
            velocity: x.velocity,
            position_integrity: x.position_integrity,
            simulated: x.simulated,
            iff: IffCodes::default(),
        },
    }
}
