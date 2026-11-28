//! R-6 (#133): airfields on the console's map layer, and "near KDFW" on track labels.
//!
//! ```text
//!  held aerodrome bundle (R-3) ─► operational airports, public or military, within 60 NM of
//!                                  the site ─► the map layer (east/north NM, like the tracks)
//!  each track ─► nearest of those within 10 NM, by position ─► "near KDFW" on its label
//! ```
//!
//! Display only. The track message (telemetry.track.v2) is unchanged. The label is worked out
//! from the track's position each picture, and the IATA code (R-5) is only ever shown, never
//! used to find anything.

use nexus_asterix::geo;
use serde_json::{json, Value};

use crate::link;

/// How far from the site the map layer reaches (the console's display range).
pub const LAYER_NM: f64 = 60.0;
/// A track is "near" an airfield within this distance.
pub const NEAR_NM: f64 = 10.0;

/// One airfield on the layer, placed east/north of the site in NM.
#[derive(Debug, Clone, PartialEq)]
pub struct OnMap {
    pub id: String,
    pub lid: String,
    pub iata: Option<String>,
    pub name: String,
    pub military: bool,
    pub e: f64,
    pub n: f64,
}

/// The layer, worked out again only when the held bundle changes.
#[derive(Debug, Default)]
pub struct Layer {
    bundle: Option<String>,
    pub fields: Vec<OnMap>,
    json: String,
}

/// Which fields the layer shows: operational airports that are public or military. Private
/// strips, heliports, seaplane and balloon ports would bury the scope (thousands in Texas).
fn shown(f: &nexus_aero_import::edge::Field) -> bool {
    f.facility_type == "AIRPORT"
        && f.status == "OPERATIONAL"
        && (f.ownership == "PUBLIC" || f.military)
}

/// Brings the layer up to date with the held bundle.
pub fn refresh(s: &mut link::Shared) {
    let Some(guard) = s.aero.as_ref() else {
        return;
    };
    let held = guard.held().map(|h| h.bundle_sha256.clone());
    if held == s.airfields.bundle {
        return;
    }
    let (site_lat, site_lon) = link::SITE;
    let mut fields: Vec<OnMap> = guard
        .fields()
        .0
        .iter()
        .filter(|f| shown(f))
        .filter_map(|f| {
            let (r, b) = geo::range_bearing(site_lat, site_lon, f.latitude_deg, f.longitude_deg);
            (r <= LAYER_NM).then(|| {
                let b = b.to_radians();
                OnMap {
                    id: f.display_id().to_string(),
                    lid: f.lid.clone(),
                    iata: f.iata.clone(),
                    name: f.name.clone(),
                    military: f.military,
                    e: r * b.sin(),
                    n: r * b.cos(),
                }
            })
        })
        .collect();
    fields.sort_by(|a, b| a.id.cmp(&b.id));
    let json = Value::Array(
        fields
            .iter()
            .map(|f| {
                json!({"id": f.id, "lid": f.lid, "iata": f.iata, "name": f.name,
                       "military": f.military, "e": f.e, "n": f.n})
            })
            .collect(),
    )
    .to_string();
    s.airfields = Layer {
        bundle: held,
        fields,
        json,
    };
}

/// The layer as the console gets it.
pub fn layer_json(s: &link::Shared) -> String {
    if s.airfields.json.is_empty() {
        "[]".into()
    } else {
        s.airfields.json.clone()
    }
}

/// The nearest airfield on the layer within [`NEAR_NM`] of a point (east/north NM), by
/// position only. Ties go to the first by name, so the label never flickers between two.
pub fn nearest(layer: &Layer, e: f64, n: f64) -> Option<&OnMap> {
    let mut best: Option<(&OnMap, f64)> = None;
    for f in &layer.fields {
        let d = ((f.e - e).powi(2) + (f.n - n).powi(2)).sqrt();
        if d <= NEAR_NM && best.is_none_or(|(_, bd)| d < bd) {
            best = Some((f, d));
        }
    }
    best.map(|(f, _)| f)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(id: &str, e: f64, n: f64) -> OnMap {
        OnMap {
            id: id.into(),
            lid: id.into(),
            iata: None,
            name: id.into(),
            military: false,
            e,
            n,
        }
    }

    #[test]
    fn nearest_within_ten_nm_by_position() {
        let layer = Layer {
            bundle: None,
            fields: vec![
                at("KDFW", 0.0, 0.0),
                at("KDAL", 0.0, 9.0),
                at("KAFW", -20.0, 10.0),
            ],
            json: String::new(),
        };
        assert_eq!(nearest(&layer, 0.5, 0.5).unwrap().id, "KDFW");
        assert_eq!(nearest(&layer, 0.0, 6.0).unwrap().id, "KDAL");
        assert_eq!(
            nearest(&layer, 40.0, 40.0),
            None,
            "nothing within 10 NM: no label"
        );
        // Exactly 10 NM still counts; just over does not.
        assert_eq!(nearest(&layer, 10.0, 0.0).unwrap().id, "KDFW");
        assert_eq!(nearest(&layer, 10.01, -0.0001).map(|f| f.id.as_str()), None);
        // An equal distance keeps the first in the list (sorted by name), not a coin toss.
        let tie = Layer {
            fields: vec![at("KAAA", -1.0, 0.0), at("KBBB", 1.0, 0.0)],
            ..Layer::default()
        };
        assert_eq!(nearest(&tie, 0.0, 0.0).unwrap().id, "KAAA");
    }
}
