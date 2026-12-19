//! FD-4 (#471) acceptance tests: CAT034 radar status and LF-2's figures in one
//! `sensor.health.v1` per sensor, with Caution / Warning alerts for C-3.
//!
//! | Acceptance criterion | Tests |
//! |---|---|
//! | CAT034 read: rotation period, NOGO, overload, jamming strobes | `a_radars_service_messages_fill_its_health`, `service_blocks_get_the_same_checks_as_reports` |
//! | New `sensor.health.v1`, per sensor; `system.health` unchanged | `every_message_matches_the_schema`, `an_adsb_station_has_no_radar_part` |
//! | LF-2's late / thin moves into the same message | `late_and_thin_feeds_show_in_the_same_message` |
//! | Caution / Warning alerts raised through C-3 | `nogo_and_a_stopped_antenna_are_warnings`, `overload_and_jamming_are_cautions_jamming_once_a_minute` |
//!
//! Synthetic data only (G-2 R-3): every message is encoded here from made-up values.

use std::collections::BTreeMap;

use nexus_asterix::cat034::*;
use nexus_asterix::encode_block;
use nexus_ingest::health::{FeedHealth, Problem, Thresholds};
use nexus_ingest::sensor_health::*;
use nexus_ingest::{Ingest, Refusal, Sensor, SensorId, SensorKind};
use serde_json::Value;

const RADAR: SensorId = SensorId { sac: 0, sic: 1 };
const ADSB: SensorId = SensorId { sac: 0, sic: 2 };
const EDGE: &str = "EDGE-US-TX-01";
const ID: &str = "0193f9a0-0000-7000-8000-000000000001";
const TS: &str = "2026-12-19T12:00:00Z";

fn sensors() -> Vec<Sensor> {
    vec![
        Sensor {
            id: RADAR,
            kind: SensorKind::Radar,
            name: "RADAR-DFW".into(),
            lat: 32.9,
            lon: -97.0,
        },
        Sensor {
            id: ADSB,
            kind: SensorKind::Adsb,
            name: "ADSB-DFW".into(),
            lat: 32.9,
            lon: -97.0,
        },
    ]
}

fn names() -> BTreeMap<SensorId, String> {
    sensors().into_iter().map(|s| (s.id, s.name)).collect()
}

fn north(period: f64) -> ServiceMessage {
    let mut m = ServiceMessage::new(0, 1, MessageType::NorthMarker);
    m.rotation_period_s = Some(period);
    m.status = Some(SystemStatus {
        common: Some(Common::default()),
        ..SystemStatus::default()
    });
    m
}

fn block(msgs: &[ServiceMessage]) -> Vec<u8> {
    encode_block(
        34,
        &msgs.iter().map(|m| m.encode().unwrap()).collect::<Vec<_>>(),
    )
}

fn alerts(events: &[Value]) -> Vec<(String, String)> {
    events
        .iter()
        .filter(|e| e["kind"] == "alert")
        .map(|e| {
            (
                e["level"].as_str().unwrap().to_string(),
                e["code"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn radar(h: &mut ServiceHealth, now: u64) -> Value {
    h.message(EDGE, &sensors()[0], None, false, ID, TS, now)
}

// ---- a tiny JSON Schema check (type, const, enum, required, additionalProperties, items, anyOf)

fn type_ok(t: &str, v: &Value) -> bool {
    match t {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "number" => v.is_number(),
        "integer" => v.is_u64() || v.is_i64(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        _ => false,
    }
}

fn check(schema: &Value, v: &Value, path: &str) -> Result<(), String> {
    if let Some(any) = schema["anyOf"].as_array() {
        return any
            .iter()
            .any(|s| check(s, v, path).is_ok())
            .then_some(())
            .ok_or(format!("{path}: matches no anyOf branch"));
    }
    match &schema["type"] {
        Value::String(t) if !type_ok(t, v) => return Err(format!("{path}: not {t}")),
        Value::Array(ts) if !ts.iter().any(|t| type_ok(t.as_str().unwrap(), v)) => {
            return Err(format!("{path}: not any of {ts:?}"))
        }
        _ => {}
    }
    if let Some(c) = schema.get("const") {
        if c != v {
            return Err(format!("{path}: not {c}"));
        }
    }
    if let Some(e) = schema["enum"].as_array() {
        if !e.contains(v) {
            return Err(format!("{path}: {v} not in {e:?}"));
        }
    }
    if let (Some(props), Some(obj)) = (schema["properties"].as_object(), v.as_object()) {
        for r in schema["required"].as_array().into_iter().flatten() {
            if !obj.contains_key(r.as_str().unwrap()) {
                return Err(format!("{path}: missing {r}"));
            }
        }
        for (k, val) in obj {
            match props.get(k) {
                Some(s) => check(s, val, &format!("{path}.{k}"))?,
                None if schema["additionalProperties"] == false => {
                    return Err(format!("{path}: extra {k}"))
                }
                None => {}
            }
        }
    }
    if let (Some(items), Some(arr)) = (schema.get("items"), v.as_array()) {
        for (i, x) in arr.iter().enumerate() {
            check(items, x, &format!("{path}[{i}]"))?;
        }
    }
    Ok(())
}

fn assert_schema(v: &Value) {
    let schema = nexus_schemas::schema("sensor.health.v1").unwrap();
    check(&schema, v, "$").unwrap_or_else(|e| panic!("{e}\n{v:#}"));
}

// ---- CAT034 in ---------------------------------------------------------------------------

#[test]
fn service_blocks_get_the_same_checks_as_reports() {
    let mut ing = Ingest::new(sensors(), 0);
    assert_eq!(
        ing.service_block(&block(&[north(4.0)]), 10).unwrap().len(),
        1
    );
    assert_eq!(ing.counts(RADAR).unwrap().service_messages_accepted, 1);

    let mut stranger = north(4.0);
    stranger.sic = 9;
    let err = ing
        .service_block(&block(&[stranger.clone()]), 10)
        .unwrap_err();
    assert_eq!(err, Refusal::UnknownSensor(SensorId { sac: 0, sic: 9 }));
    assert_eq!(
        ing.service_block(&block(&[north(4.0), stranger]), 10)
            .unwrap_err(),
        Refusal::MixedSensors
    );

    // An ADS-B station has no business sending radar status.
    let mut from_adsb = north(4.0);
    from_adsb.sic = 2;
    assert_eq!(
        ing.service_block(&block(&[from_adsb]), 10).unwrap_err(),
        Refusal::WrongCategory {
            sensor: ADSB,
            category: 34
        }
    );
    // A CAT048 block is not a service block, and a damaged one is refused before it is read.
    let mut wrong = block(&[north(4.0)]);
    wrong[0] = 48;
    assert_eq!(
        ing.service_block(&wrong, 10).unwrap_err().code(),
        "UNKNOWN_CATEGORY"
    );
    let ok = block(&[north(4.0)]);
    assert_eq!(
        ing.service_block(&ok[..ok.len() - 1], 10)
            .unwrap_err()
            .code(),
        "BAD_LENGTH"
    );
    // Service messages do not keep a silent feed alive (N-1 is about target reports).
    assert_eq!(ing.tick(5_000).len(), 2, "both sensors still go silent");
}

#[test]
fn a_radars_service_messages_fill_its_health() {
    let mut h = ServiceHealth::default();
    let mut m = north(4.0);
    m.counts = vec![(1, 120), (2, 85)];
    h.apply(&m, "RADAR-DFW", 1_000);
    let mut strobe = ServiceMessage::new(0, 1, MessageType::JammingStrobe);
    strobe.time_of_day_s = Some(43_200.0);
    strobe.window = Some(PolarWindow {
        range_start_nm: 10.0,
        range_end_nm: 60.0,
        azimuth_start_deg: 45.0,
        azimuth_end_deg: 50.0,
    });
    h.apply(&strobe, "RADAR-DFW", 1_500);

    let v = radar(&mut h, 2_000);
    assert_schema(&v);
    let r = &v["radar"];
    assert_eq!(r["release"], "RELEASED");
    assert_eq!(r["turning"], true);
    assert_eq!(r["rotation_period_s"], 4.0);
    assert_eq!(r["last_north_marker_age_ms"], 1_000);
    assert_eq!(r["jamming_strobes"][0]["channel"], "PSR");
    assert_eq!(r["jamming_strobes"][0]["azimuth_start_deg"], 45.0);
    assert_eq!(r["message_counts"][1]["count"], 85);
    assert_eq!(v["status"], "CAUTION", "a strobe in the last minute");

    // A minute later the strobe has aged out.
    let v = radar(&mut h, 62_000);
    assert_eq!(v["radar"]["jamming_strobes"].as_array().unwrap().len(), 0);
}

// ---- alerts for C-3 ----------------------------------------------------------------------

#[test]
fn nogo_and_a_stopped_antenna_are_warnings() {
    let mut h = ServiceHealth::default();
    assert!(alerts(&h.apply(&north(4.0), "RADAR-DFW", 0)).is_empty());

    let mut nogo = north(4.0);
    nogo.status = Some(SystemStatus {
        common: Some(Common {
            nogo: true,
            ..Common::default()
        }),
        ..SystemStatus::default()
    });
    let ev = h.apply(&nogo, "RADAR-DFW", 4_000);
    assert_eq!(
        alerts(&ev),
        [("WARNING".to_string(), "SENSOR_NOGO".to_string())]
    );
    assert!(ev[0]["message"]
        .as_str()
        .unwrap()
        .contains("not released for operational use"));
    assert!(
        alerts(&h.apply(&nogo, "RADAR-DFW", 8_000)).is_empty(),
        "raised once, not every turn"
    );
    assert_eq!(radar(&mut h, 8_000)["status"], "WARNING");
    let back = h.apply(&north(4.0), "RADAR-DFW", 12_000);
    assert_eq!(back[0]["kind"], "sensor_restored");

    // No north marker for 3 turns of 4 s: the antenna may have stopped.
    assert!(
        alerts(&h.tick(&names(), 23_000)).is_empty(),
        "11 s: not yet"
    );
    let ev = h.tick(&names(), 24_001);
    assert_eq!(
        alerts(&ev),
        [("WARNING".to_string(), "ANTENNA_STOPPED".to_string())]
    );
    assert!(h.tick(&names(), 30_000).is_empty(), "raised once");
    let v = radar(&mut h, 30_000);
    assert_eq!(
        (v["radar"]["turning"].clone(), v["status"].clone()),
        (Value::Bool(false), Value::from("WARNING"))
    );
    let ev = h.apply(&north(4.0), "RADAR-DFW", 31_000);
    assert_eq!(ev[0]["kind"], "sensor_restored");
    assert_eq!(ev[0]["code"], "ANTENNA_STOPPED");
}

#[test]
fn overload_and_jamming_are_cautions_jamming_once_a_minute() {
    let mut h = ServiceHealth::default();
    let mut over = north(4.0);
    over.status = Some(SystemStatus {
        common: Some(Common {
            rdp_overload: true,
            ..Common::default()
        }),
        psr: Some(ChannelStatus {
            overload: true,
            ..ChannelStatus::default()
        }),
        ..SystemStatus::default()
    });
    let ev = h.apply(&over, "RADAR-DFW", 0);
    assert_eq!(
        alerts(&ev),
        [("CAUTION".to_string(), "SENSOR_OVERLOAD".to_string())]
    );
    assert!(ev[0]["message"].as_str().unwrap().contains("RDP, PSR"));
    assert_eq!(
        radar(&mut h, 100)["radar"]["overloads"],
        serde_json::json!(["RDP", "PSR"])
    );
    assert_eq!(
        h.apply(&north(4.0), "RADAR-DFW", 4_000)[0]["kind"],
        "sensor_restored"
    );

    let strobe = |t: MessageType| ServiceMessage::new(0, 1, t);
    let ev = h.apply(&strobe(MessageType::SsrJammingStrobe), "RADAR-DFW", 5_000);
    assert_eq!(
        alerts(&ev),
        [("CAUTION".to_string(), "RF_INTERFERENCE".to_string())]
    );
    assert!(
        alerts(&h.apply(&strobe(MessageType::SsrJammingStrobe), "RADAR-DFW", 30_000)).is_empty()
    );
    assert_eq!(
        alerts(&h.apply(
            &strobe(MessageType::ModeSJammingStrobe),
            "RADAR-DFW",
            30_000
        ))
        .len(),
        1,
        "another channel"
    );
    assert_eq!(
        alerts(&h.apply(&strobe(MessageType::SsrJammingStrobe), "RADAR-DFW", 65_000)).len(),
        1,
        "a minute later"
    );
    assert_eq!(
        radar(&mut h, 65_000)["radar"]["jamming_strobes"]
            .as_array()
            .unwrap()
            .len(),
        4,
        "every strobe of the last minute still listed"
    );
}

// ---- LF-2 in the same message ------------------------------------------------------------

#[test]
fn late_and_thin_feeds_show_in_the_same_message() {
    let mut fh = FeedHealth::new(Thresholds {
        warmup_ms: 1_000,
        baseline_ms: 60_000,
        ..Thresholds::DEFAULT
    });
    // 10 s of a healthy feed (20 reports every 100 ms), then 10 s at a quarter, 3 s late.
    let mut t = 0;
    while t < 10_000 {
        fh.record(RADAR, t, 20, t as f64 / 1000.0, t as f64 / 1000.0);
        fh.check(t);
        t += 100;
    }
    while t < 20_000 {
        fh.record(RADAR, t, 5, t as f64 / 1000.0 - 3.0, t as f64 / 1000.0);
        fh.check(t);
        t += 100;
    }
    let (fig, open) = fh.current(RADAR, t).unwrap();
    assert!(
        open.contains(&Problem::Late) && open.contains(&Problem::Thin),
        "{open:?}"
    );
    let mut h = ServiceHealth::default();
    h.apply(&north(4.0), "RADAR-DFW", t);
    let v = h.message(EDGE, &sensors()[0], Some((fig, open)), false, ID, TS, t);
    assert_schema(&v);
    assert_eq!(
        (v["feed"]["late"].clone(), v["feed"]["thin"].clone()),
        (Value::Bool(true), Value::Bool(true))
    );
    assert!(v["feed"]["delay_ms"].as_f64().unwrap() > 2_000.0);
    assert_eq!(v["status"], "CAUTION");
}

#[test]
fn an_adsb_station_has_no_radar_part() {
    let mut h = ServiceHealth::default();
    let v = h.message(EDGE, &sensors()[1], None, true, ID, TS, 0);
    assert_schema(&v);
    assert_eq!(v["radar"], Value::Null);
    assert_eq!(v["sensor"]["kind"], "ADSB");
    assert_eq!(v["feed"]["silent"], true);
    assert_eq!(v["status"], "CAUTION");
}

#[test]
fn every_message_matches_the_schema() {
    let mut h = ServiceHealth::default();
    let v = radar(&mut h, 0);
    assert_schema(&v);
    assert_eq!(v["radar"]["release"], Value::Null, "nothing reported yet");
    assert_eq!(v["radar"]["turning"], Value::Null);
    assert_eq!(v["status"], "OK");
    // system.health is per node and unchanged: its schema has no sensor fields.
    let sys = nexus_schemas::schema("system.health.v2").unwrap();
    assert!(sys["properties"].get("sensor").is_none() && sys["properties"].get("radar").is_none());
}
