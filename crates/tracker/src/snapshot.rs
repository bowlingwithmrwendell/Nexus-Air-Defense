//! N-8 (#210): the tracker's whole state as bytes, for a standby that joins a primary already
//! running (re-admission). Restoring gives back exactly the same tracker: every number is
//! stored as its bits, so nothing is rounded on the way.
//!
//! The bytes carry no secret but are a track picture: the edge sends them only inside the
//! pair's signed replication stream (nexus-standby), never anywhere else.

use std::collections::BTreeMap;

use nexus_ingest::{IffCodes, SensorId, SensorKind};

use crate::{Flag, FlagReason, Model, Track, Tracker, M4};

/// Version 4 (FD-3): adds each track's Mode 5 summary. Version 3 (FD-2) added the other IFF
/// codes, version 2 (PM-7) the turn rate. An older snapshot is refused (both hosts of a pair
/// run the same release).
const MAGIC: &[u8; 6] = b"NTRSN4";
/// The Mode 5 summaries a track can hold, by their byte in the snapshot.
const MODE5_SUMMARIES: [&str; 3] = ["AUTHENTICATED", "NOT_AUTHENTICATED", "NO_REPLY"];
/// The Mode 4 results a track can hold, by their byte in the snapshot.
const MODE4_RESULTS: [&str; 3] = ["VALID", "INVALID", "NO_REPLY"];

/// An IFF code read back must look like one the edge could have written (octal digits, the
/// right count); anything else refuses the snapshot.
fn octal_code(s: String, digits: usize) -> Res<String> {
    if s.len() == digits && s.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        Ok(s)
    } else {
        Err("snapshot: IFF code is not octal digits of the right length".into())
    }
}
/// Refuse anything larger than this many tracks (protects the reader, not a design limit).
const MAX_TRACKS: u64 = 100_000;

struct W(Vec<u8>);

impl W {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn f64(&mut self, v: f64) {
        self.u64(v.to_bits());
    }
    fn str(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.0.extend_from_slice(s.as_bytes());
    }
    fn opt<T>(&mut self, v: &Option<T>, f: impl FnOnce(&mut Self, &T)) {
        match v {
            None => self.u8(0),
            Some(x) => {
                self.u8(1);
                f(self, x);
            }
        }
    }
    fn m4(&mut self, m: &M4) {
        for row in m {
            for v in row {
                self.f64(*v);
            }
        }
    }
    fn sensor(&mut self, s: SensorId) {
        self.u8(s.sac);
        self.u8(s.sic);
    }
}

struct R<'a>(&'a [u8]);

type Res<T> = Result<T, String>;

impl R<'_> {
    fn take(&mut self, n: usize) -> Res<&[u8]> {
        if self.0.len() < n {
            return Err("snapshot cut short".into());
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Res<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Res<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Res<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn f64(&mut self) -> Res<f64> {
        Ok(f64::from_bits(self.u64()?))
    }
    fn bool(&mut self) -> Res<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err("snapshot: bad flag".into()),
        }
    }
    fn str(&mut self) -> Res<String> {
        let n = self.u32()? as usize;
        if n > 1024 {
            return Err("snapshot: text too long".into());
        }
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| "snapshot: text not UTF-8".into())
    }
    fn opt<T>(&mut self, f: impl FnOnce(&mut Self) -> Res<T>) -> Res<Option<T>> {
        if self.bool()? {
            f(self).map(Some)
        } else {
            Ok(None)
        }
    }
    fn m4(&mut self) -> Res<M4> {
        let mut m = [[0.0; 4]; 4];
        for row in &mut m {
            for v in row.iter_mut() {
                *v = self.f64()?;
            }
        }
        Ok(m)
    }
    fn x4(&mut self) -> Res<[f64; 4]> {
        Ok([self.f64()?, self.f64()?, self.f64()?, self.f64()?])
    }
    fn sensor(&mut self) -> Res<SensorId> {
        Ok(SensorId {
            sac: self.u8()?,
            sic: self.u8()?,
        })
    }
    fn kind(&mut self) -> Res<SensorKind> {
        match self.u8()? {
            0 => Ok(SensorKind::Radar),
            1 => Ok(SensorKind::Adsb),
            _ => Err("snapshot: bad sensor kind".into()),
        }
    }
}

fn kind_byte(k: SensorKind) -> u8 {
    match k {
        SensorKind::Radar => 0,
        SensorKind::Adsb => 1,
    }
}

impl Tracker {
    /// Every field of the tracker, exactly.
    pub fn snapshot(&self) -> Vec<u8> {
        let mut w = W(Vec::new());
        w.0.extend_from_slice(MAGIC);
        w.f64(self.site_lat);
        w.f64(self.site_lon);
        w.str(&self.edge_node_id);
        w.u32(self.next_id);
        w.u64(self.withheld);
        w.u64(self.tracks.len() as u64);
        for t in self.tracks.values() {
            w.u32(t.id);
            w.opt(&t.address, |w, a| w.u32(*a));
            w.opt(&t.callsign, |w, s| w.str(s));
            w.opt(&t.squawk, |w, s| w.str(s));
            w.opt(&t.iff.mode1, |w, s| w.str(s));
            w.opt(&t.iff.mode2, |w, s| w.str(s));
            w.opt(&t.iff.mode_c_fl, |w, fl| w.u32(*fl as u32));
            w.opt(&t.iff.mode4_result, |w, r| {
                w.u8(MODE4_RESULTS
                    .iter()
                    .position(|x| x == r)
                    .unwrap_or(u8::MAX as usize) as u8)
            });
            w.opt(&t.iff.mode5_summary, |w, r| {
                let i = MODE5_SUMMARIES.iter().position(|x| x == r);
                w.u8(i.unwrap_or(u8::MAX as usize) as u8)
            });
            for v in t.x {
                w.f64(v);
            }
            w.m4(&t.p);
            w.f64(t.mode[0]);
            w.f64(t.mode[1]);
            for m in &t.models {
                for v in m.x {
                    w.f64(v);
                }
                w.m4(&m.p);
            }
            w.u64(t.created_ms);
            w.u64(t.last_ms);
            w.u32(t.hits);
            w.opt(&t.altitude_baro_ft, |w, v| w.f64(*v));
            w.opt(&t.altitude_geo_ft, |w, v| w.f64(*v));
            w.f64(t.vertical_rate_fpm);
            w.opt(&t.alt_at, |w, (ft, at)| {
                w.f64(*ft);
                w.u64(*at);
            });
            w.f64(t.turn_rate_dps);
            w.opt(&t.turn_ref, |w, (h, at)| {
                w.f64(*h);
                w.u64(*at);
            });
            w.u32(t.sources.len() as u32);
            for (s, at) in &t.sources {
                w.sensor(*s);
                w.u64(*at);
            }
            w.u8(u8::from(t.stale));
            w.opt(&t.radar_fix, |w, (e, n, at, r)| {
                w.f64(*e);
                w.f64(*n);
                w.u64(*at);
                for row in r {
                    for v in row {
                        w.f64(*v);
                    }
                }
            });
            w.opt(&t.last_flag_ms, |w, v| w.u64(*v));
            w.u32(t.flags);
            w.u32(t.withheld);
        }
        w.u32(self.flags.len() as u32);
        for f in &self.flags {
            w.u32(f.track);
            w.sensor(f.sensor);
            w.u8(kind_byte(f.kind));
            w.u8(match f.reason {
                FlagReason::OutsidePrediction => 0,
                FlagReason::DisagreesWithRadar => 1,
            });
            w.u64(f.at_ms);
            w.f64(f.distance_nm);
            w.f64(f.score);
        }
        w.0
    }

    /// The tracker a [`Tracker::snapshot`] was taken of. Anything malformed is refused whole.
    pub fn restore(bytes: &[u8]) -> Result<Tracker, String> {
        let mut r = R(bytes);
        if r.take(MAGIC.len())? != MAGIC {
            return Err("not a tracker snapshot".into());
        }
        let site_lat = r.f64()?;
        let site_lon = r.f64()?;
        let edge_node_id = r.str()?;
        let next_id = r.u32()?;
        let withheld = r.u64()?;
        let n = r.u64()?;
        if n > MAX_TRACKS {
            return Err(format!("snapshot: {n} tracks is more than {MAX_TRACKS}"));
        }
        let mut tracks = BTreeMap::new();
        for _ in 0..n {
            let id = r.u32()?;
            let address = r.opt(|r| r.u32())?;
            let callsign = r.opt(|r| r.str())?;
            let squawk = r.opt(|r| r.str())?;
            let iff = IffCodes {
                mode1: r.opt(|r| octal_code(r.str()?, 2))?,
                mode2: r.opt(|r| octal_code(r.str()?, 4))?,
                mode_c_fl: r.opt(|r| {
                    let fl = r.u32()? as i32;
                    if (-10..=1267).contains(&fl) {
                        Ok(fl)
                    } else {
                        Err("snapshot: Mode C flight level out of range".into())
                    }
                })?,
                mode4_result: r.opt(|r| {
                    MODE4_RESULTS
                        .get(r.u8()? as usize)
                        .copied()
                        .ok_or_else(|| "snapshot: unknown Mode 4 result".into())
                })?,
                mode5_summary: r.opt(|r| {
                    MODE5_SUMMARIES
                        .get(r.u8()? as usize)
                        .copied()
                        .ok_or_else(|| "snapshot: unknown Mode 5 summary".into())
                })?,
            };
            let x = r.x4()?;
            let p = r.m4()?;
            let mode = [r.f64()?, r.f64()?];
            let m0 = Model {
                x: r.x4()?,
                p: r.m4()?,
            };
            let m1 = Model {
                x: r.x4()?,
                p: r.m4()?,
            };
            let created_ms = r.u64()?;
            let last_ms = r.u64()?;
            let hits = r.u32()?;
            let altitude_baro_ft = r.opt(|r| r.f64())?;
            let altitude_geo_ft = r.opt(|r| r.f64())?;
            let vertical_rate_fpm = r.f64()?;
            let alt_at = r.opt(|r| Ok((r.f64()?, r.u64()?)))?;
            let turn_rate_dps = r.f64()?;
            let turn_ref = r.opt(|r| Ok((r.f64()?, r.u64()?)))?;
            let ns = r.u32()?;
            if ns > 256 {
                return Err("snapshot: too many sources".into());
            }
            let mut sources = BTreeMap::new();
            for _ in 0..ns {
                sources.insert(r.sensor()?, r.u64()?);
            }
            let stale = r.bool()?;
            let radar_fix = r.opt(|r| {
                Ok((
                    r.f64()?,
                    r.f64()?,
                    r.u64()?,
                    [[r.f64()?, r.f64()?], [r.f64()?, r.f64()?]],
                ))
            })?;
            let last_flag_ms = r.opt(|r| r.u64())?;
            let flags = r.u32()?;
            let t_withheld = r.u32()?;
            if id >= next_id || tracks.contains_key(&id) {
                return Err(format!("snapshot: track {id} out of order or repeated"));
            }
            tracks.insert(
                id,
                Track {
                    id,
                    address,
                    callsign,
                    squawk,
                    iff,
                    x,
                    p,
                    mode,
                    models: [m0, m1],
                    created_ms,
                    last_ms,
                    hits,
                    altitude_baro_ft,
                    altitude_geo_ft,
                    vertical_rate_fpm,
                    alt_at,
                    turn_rate_dps,
                    turn_ref,
                    sources,
                    stale,
                    radar_fix,
                    last_flag_ms,
                    flags,
                    withheld: t_withheld,
                },
            );
        }
        let nf = r.u32()?;
        if nf > 100_000 {
            return Err("snapshot: too many flags".into());
        }
        let mut pending = Vec::new();
        for _ in 0..nf {
            pending.push(Flag {
                track: r.u32()?,
                sensor: r.sensor()?,
                kind: r.kind()?,
                reason: match r.u8()? {
                    0 => FlagReason::OutsidePrediction,
                    1 => FlagReason::DisagreesWithRadar,
                    _ => return Err("snapshot: bad flag reason".into()),
                },
                at_ms: r.u64()?,
                distance_nm: r.f64()?,
                score: r.f64()?,
            });
        }
        if !r.0.is_empty() {
            return Err("snapshot: trailing bytes".into());
        }
        let by_address = tracks
            .values()
            .filter_map(|t| t.address.map(|a| (a, t.id)))
            .rev()
            .collect();
        Ok(Tracker {
            site_lat,
            site_lon,
            edge_node_id,
            tracks,
            by_address,
            next_id,
            flags: pending,
            withheld,
        })
    }
}
