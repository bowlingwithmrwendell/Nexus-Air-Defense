//! LF-1 (#297; FR-1.1): live radar and ADS-B feeds over the site network.
//!
//! ```text
//!  UDP datagram from src ──► bound to a sensor? ── no ──► refused UNKNOWN_SOURCE (counted by address)
//!                                   │ yes
//!                                   ├─► too big for one ASTERIX block? ──► refused OVERSIZE
//!                                   ├─► its SAC/SIC is another sensor's? ──► refused SOURCE_MISMATCH
//!                                   └─► the block goes to Ingest (N-1): malformed refused, never guessed
//! ```
//!
//! Each sensor is bound to exactly one source (address and port) in the site configuration, and
//! one source to one sensor. A datagram is checked here **before** anything is applied, counted
//! for a sensor, or copied to the standby (N-7), so a spoofer on another address, or a known
//! sensor sending under another's identity, changes nothing.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;

use crate::SensorId;

/// Largest ASTERIX block: its 2-byte length field (ADR-007).
pub const MAX_DATAGRAM: usize = 65_535;

/// Why a datagram was refused before it reached ingest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedRefusal {
    /// No sensor is bound to this source.
    UnknownSource(SocketAddr),
    /// A bound source sent a block naming another sensor.
    SourceMismatch {
        source: SocketAddr,
        bound: SensorId,
        claimed: SensorId,
    },
    /// Larger than any ASTERIX block can be.
    Oversize(usize),
    /// Too short to name a sensor at all (the ingest decoder refuses it in detail).
    Unreadable,
}

impl FeedRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            FeedRefusal::UnknownSource(_) => "UNKNOWN_SOURCE",
            FeedRefusal::SourceMismatch { .. } => "SOURCE_MISMATCH",
            FeedRefusal::Oversize(_) => "OVERSIZE",
            FeedRefusal::Unreadable => "UNREADABLE",
        }
    }
}

impl fmt::Display for FeedRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FeedRefusal::UnknownSource(a) => write!(f, "no sensor is bound to source {a}"),
            FeedRefusal::SourceMismatch {
                source,
                bound,
                claimed,
            } => write!(
                f,
                "source {source} is bound to sensor {bound} but sent a block for {claimed}"
            ),
            FeedRefusal::Oversize(n) => write!(f, "datagram of {n} bytes is larger than any block"),
            FeedRefusal::Unreadable => write!(f, "datagram too short to name a sensor"),
        }
    }
}

/// Why a binding was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindError {
    SourceTaken(SocketAddr, SensorId),
    SensorTaken(SensorId, SocketAddr),
}

impl fmt::Display for BindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BindError::SourceTaken(a, s) => write!(f, "source {a} is already bound to sensor {s}"),
            BindError::SensorTaken(s, a) => write!(f, "sensor {s} is already bound to source {a}"),
        }
    }
}

/// The sensor named by a block, from its first record's SAC/SIC (I048/010, I021/010), without
/// decoding the rest. `None` when the block is too short to say.
pub fn claimed_sensor(block: &[u8]) -> Option<SensorId> {
    // CAT (1) · LEN (2) · FSPEC (≥ 1); data source identifier is the first item in both
    // categories (FRN 1), so with FRN 1 set it is the first two bytes after the FSPEC.
    if block.len() < 4 {
        return None;
    }
    let mut i = 3;
    let first = block[i];
    if first & 0x80 == 0 {
        return None;
    }
    while block.get(i)? & 0x01 != 0 {
        i += 1;
    }
    i += 1;
    Some(SensorId {
        sac: *block.get(i)?,
        sic: *block.get(i + 1)?,
    })
}

/// Which source each sensor is bound to, and what was refused.
#[derive(Debug, Default)]
pub struct Feeds {
    by_source: BTreeMap<SocketAddr, SensorId>,
    by_sensor: BTreeMap<SensorId, SocketAddr>,
    /// Datagrams seen, admitted or not.
    pub datagrams: u64,
    /// Refusals by code.
    pub refused: BTreeMap<&'static str, u64>,
    /// Datagrams from sources no sensor is bound to, by address.
    pub unknown_sources: BTreeMap<String, u64>,
}

impl Feeds {
    /// Binds `sensor` to `source`. One source per sensor and one sensor per source.
    pub fn bind(&mut self, sensor: SensorId, source: SocketAddr) -> Result<(), BindError> {
        if let Some(s) = self.by_source.get(&source) {
            return Err(BindError::SourceTaken(source, *s));
        }
        if let Some(a) = self.by_sensor.get(&sensor) {
            return Err(BindError::SensorTaken(sensor, *a));
        }
        self.by_source.insert(source, sensor);
        self.by_sensor.insert(sensor, source);
        Ok(())
    }

    /// RH-3 (#374): the sensor's feed moved home; its source is no longer accepted here.
    /// Returns the source it was bound to.
    pub fn unbind(&mut self, sensor: SensorId) -> Option<SocketAddr> {
        let source = self.by_sensor.remove(&sensor)?;
        self.by_source.remove(&source);
        Some(source)
    }

    pub fn bound(&self) -> impl Iterator<Item = (&SocketAddr, &SensorId)> {
        self.by_source.iter()
    }

    /// Checks one datagram from `source`. `Ok` names the sensor it may be ingested for.
    pub fn check(&mut self, source: SocketAddr, datagram: &[u8]) -> Result<SensorId, FeedRefusal> {
        self.datagrams += 1;
        let result = self.decide(source, datagram);
        if let Err(r) = &result {
            *self.refused.entry(r.code()).or_default() += 1;
            if let FeedRefusal::UnknownSource(a) = r {
                *self.unknown_sources.entry(a.to_string()).or_default() += 1;
            }
        }
        result
    }

    fn decide(&self, source: SocketAddr, datagram: &[u8]) -> Result<SensorId, FeedRefusal> {
        let bound = *self
            .by_source
            .get(&source)
            .ok_or(FeedRefusal::UnknownSource(source))?;
        if datagram.len() > MAX_DATAGRAM {
            return Err(FeedRefusal::Oversize(datagram.len()));
        }
        // Too short to name a sensor: let ingest refuse it in detail (counted there, under this
        // sensor's source). Naming another sensor: refused here, before anything is applied.
        match claimed_sensor(datagram) {
            Some(claimed) if claimed != bound => Err(FeedRefusal::SourceMismatch {
                source,
                bound,
                claimed,
            }),
            _ => Ok(bound),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_asterix::scenario::Scenario;

    fn addr(p: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], p))
    }

    const RADAR: SensorId = SensorId { sac: 0, sic: 1 };
    const ADSB: SensorId = SensorId { sac: 0, sic: 2 };

    fn blocks() -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let sc = Scenario::new(3, 5, 32.9, -97.04);
        (
            sc.radar_blocks(0.0, 1.0).unwrap(),
            sc.adsb_blocks(0.0, 1.0).unwrap(),
        )
    }

    #[test]
    fn the_sensor_a_block_names_is_read_from_its_first_record() {
        let (r, a) = blocks();
        assert_eq!(claimed_sensor(&r[0]), Some(RADAR));
        assert_eq!(claimed_sensor(&a[0]), Some(ADSB));
        assert_eq!(claimed_sensor(&[48, 0]), None);
        assert_eq!(
            claimed_sensor(&[48, 0, 4, 0x00]),
            None,
            "no data source item"
        );
        assert_eq!(
            claimed_sensor(&[48, 0, 5, 0x81]),
            None,
            "FSPEC runs off the end"
        );
    }

    #[test]
    fn only_a_bound_source_is_admitted_and_only_for_its_own_sensor() {
        let (r, a) = blocks();
        let mut f = Feeds::default();
        f.bind(RADAR, addr(4001)).unwrap();
        f.bind(ADSB, addr(4002)).unwrap();
        assert_eq!(f.check(addr(4001), &r[0]), Ok(RADAR));
        assert_eq!(f.check(addr(4002), &a[0]), Ok(ADSB));
        // From a source nobody is bound to: refused, counted by address.
        assert_eq!(
            f.check(addr(4999), &r[0]),
            Err(FeedRefusal::UnknownSource(addr(4999)))
        );
        assert_eq!(f.unknown_sources["127.0.0.1:4999"], 1);
        // The radar's source sending the ADS-B station's identity: refused.
        assert!(matches!(
            f.check(addr(4001), &a[0]),
            Err(FeedRefusal::SourceMismatch { claimed: ADSB, .. })
        ));
        // Same address, other port: a different source.
        assert!(f.check(addr(4003), &r[0]).is_err());
        assert_eq!(
            f.check(addr(4001), &vec![0u8; MAX_DATAGRAM + 1])
                .unwrap_err()
                .code(),
            "OVERSIZE"
        );
        assert_eq!(f.datagrams, 6);
        assert_eq!(f.refused.values().sum::<u64>(), 4);
    }

    #[test]
    fn an_unbound_source_is_refused_again() {
        // RH-3 (#374): a re-homed sensor went home; its source is no longer accepted here.
        let (r, _) = blocks();
        let mut f = Feeds::default();
        f.bind(RADAR, addr(4001)).unwrap();
        assert_eq!(f.unbind(RADAR), Some(addr(4001)));
        assert_eq!(f.unbind(RADAR), None);
        assert_eq!(
            f.check(addr(4001), &r[0]),
            Err(FeedRefusal::UnknownSource(addr(4001)))
        );
        assert_eq!(f.bound().count(), 0);
        f.bind(RADAR, addr(4001)).unwrap();
    }

    #[test]
    fn one_source_per_sensor_and_one_sensor_per_source() {
        let mut f = Feeds::default();
        f.bind(RADAR, addr(4001)).unwrap();
        assert_eq!(
            f.bind(ADSB, addr(4001)),
            Err(BindError::SourceTaken(addr(4001), RADAR))
        );
        assert_eq!(
            f.bind(RADAR, addr(4002)),
            Err(BindError::SensorTaken(RADAR, addr(4001)))
        );
    }

    #[test]
    fn garbage_from_a_bound_source_goes_on_to_be_refused_by_ingest() {
        // Too short to name a sensor: admitted here only so that ingest refuses and counts it.
        let mut f = Feeds::default();
        f.bind(RADAR, addr(4001)).unwrap();
        assert_eq!(f.check(addr(4001), &[0xFF, 0x00]), Ok(RADAR));
    }
}
