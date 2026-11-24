//! Test-only control channel between the Python harness (`nexus_harness/services.py`)
//! and a Nexus service (F-5).
//!
//! # Safety rules (strict access by default)
//!
//! * Services include this channel **only** when built with the `harness` cargo feature.
//!   A normal (production) build refuses `--harness` and exits, so the channel cannot be
//!   turned on in the field.
//! * The channel is the process's own stdin/stdout. It opens **no network port** and
//!   accepts no credentials, so nothing outside the test runner can reach it.
//!
//! # Protocol (one JSON object per line)
//!
//! Request:  `{"id": 1, "op": "hello"}` or `{"id": 2, "op": "wait", "ms": 50}`
//! Reply:    `{"id": 1, "ok": true, "result": {...}}`
//! Missing:  `{"id": 2, "ok": false, "unsupported": "<capability>"}` — the harness turns
//!           this into a skipped test that names the capability, never a pass.
//! Error:    `{"id": 3, "ok": false, "error": "<message>"}`

use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::time::{Duration, Instant};

/// Protocol version; bump when request or reply shapes change.
pub const PROTOCOL_VERSION: u32 = 1;

/// Longest single `wait` a service accepts (keeps CI runs bounded).
pub const MAX_WAIT_MS: u64 = 60_000;

/// What one service answers to.
pub trait Service {
    /// Service name, e.g. `nexus-edge`.
    fn name(&self) -> &'static str;
    /// Capabilities this service supports beyond the built-in `clock`.
    fn capabilities(&self) -> Vec<&'static str> {
        Vec::new()
    }
    /// Schema ids this service embeds (reported by `hello`).
    fn schema_ids(&self) -> Vec<&'static str> {
        Vec::new()
    }
    /// Handle a service-specific op. Return `None` when the op is not supported.
    fn handle(&mut self, _op: &str, _req: &Value) -> Option<Result<Value, String>> {
        None
    }
}

/// Runs the control loop on the given reader and writer until `shutdown` or end of input.
pub fn serve<S: Service, R: BufRead, W: Write>(
    svc: &mut S,
    input: R,
    output: W,
) -> std::io::Result<()> {
    serve_from(svc, input, output, Instant::now())
}

/// Like [`serve`], but `now` and `wait` count from `started`. A service that runs its own
/// timed work on another thread (the edge link monitor, E-4) passes the same `Instant` to
/// both, so the times the harness reads and the times on events share one clock.
pub fn serve_from<S: Service, R: BufRead, W: Write>(
    svc: &mut S,
    input: R,
    mut output: W,
    started: Instant,
) -> std::io::Result<()> {
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let (reply, stop) = match serde_json::from_str::<Value>(&line) {
            Ok(req) => answer(svc, &req, started),
            Err(e) => (
                json!({"id": null, "ok": false, "error": format!("bad JSON: {e}")}),
                false,
            ),
        };
        writeln!(output, "{reply}")?;
        output.flush()?;
        if stop {
            break;
        }
    }
    Ok(())
}

fn answer<S: Service>(svc: &mut S, req: &Value, started: Instant) -> (Value, bool) {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let op = req.get("op").and_then(Value::as_str).unwrap_or("");
    let now = || started.elapsed().as_millis() as u64;
    let ok = |result: Value| json!({"id": id, "ok": true, "result": result});
    match op {
        "hello" => {
            let mut caps = vec!["clock"];
            caps.extend(svc.capabilities());
            (
                ok(json!({
                    "service": svc.name(),
                    "version": env!("CARGO_PKG_VERSION"),
                    "protocol": PROTOCOL_VERSION,
                    "capabilities": caps,
                    "schemas": svc.schema_ids(),
                })),
                false,
            )
        }
        "now" => (ok(json!({"now_ms": now()})), false),
        "wait" => {
            let ms = req.get("ms").and_then(Value::as_u64).unwrap_or(0);
            if ms > MAX_WAIT_MS {
                return (
                    json!({"id": id, "ok": false,
                           "error": format!("wait {ms} ms exceeds limit {MAX_WAIT_MS} ms")}),
                    false,
                );
            }
            std::thread::sleep(Duration::from_millis(ms));
            (ok(json!({"now_ms": now()})), false)
        }
        "shutdown" => (ok(json!({})), true),
        _ => match svc.handle(op, req) {
            Some(Ok(v)) => (ok(v), false),
            Some(Err(e)) => (json!({"id": id, "ok": false, "error": e}), false),
            None => (
                json!({"id": id, "ok": false, "unsupported": if op.is_empty() { "<no op>" } else { op }}),
                false,
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Stub;
    impl Service for Stub {
        fn name(&self) -> &'static str {
            "stub"
        }
    }

    fn run(input: &str) -> Vec<Value> {
        let mut out = Vec::new();
        serve(&mut Stub, input.as_bytes(), &mut out).unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn hello_reports_clock_capability() {
        let r = run("{\"id\":1,\"op\":\"hello\"}\n");
        assert_eq!(r[0]["ok"], true);
        assert_eq!(r[0]["result"]["service"], "stub");
        assert_eq!(r[0]["result"]["capabilities"], json!(["clock"]));
    }

    #[test]
    fn unknown_op_is_unsupported_not_ok() {
        let r = run("{\"id\":7,\"op\":\"cut_backhaul\"}\n");
        assert_eq!(r[0]["ok"], false);
        assert_eq!(r[0]["unsupported"], "cut_backhaul");
    }

    #[test]
    fn overlong_wait_is_refused() {
        let r = run("{\"id\":2,\"op\":\"wait\",\"ms\":600000}\n");
        assert_eq!(r[0]["ok"], false);
        assert!(r[0]["error"].as_str().unwrap().contains("exceeds"));
    }

    #[test]
    fn shutdown_stops_the_loop() {
        let r = run("{\"id\":1,\"op\":\"shutdown\"}\n{\"id\":2,\"op\":\"now\"}\n");
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn bad_json_gets_an_error_reply() {
        let r = run("not json\n");
        assert_eq!(r[0]["ok"], false);
    }
}
