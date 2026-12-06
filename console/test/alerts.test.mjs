// C-3 (#215): tiered alerts on the console, without a browser. Runs on the built dist/app.js.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  parseFrame, tierStyle, alertText, alertingNotice, ackPath, soundDue,
} from "../dist/app.js";

const base = {
  frame_ms: 1, picture_ms: 1, link: "HEALTHY", tracks: [], aero: null, airfields: [],
};
const line = (o = {}) => ({
  id: 1, tier: "WARNING", priority: null, message: "EDGE-US-SW-04: failover", count: 1,
  first_ms: 0, last_ms: 5, acknowledged: false, acked_by: null, acked_at_ms: null,
  new_since_ack: 1, ...o,
});
const frame = (alerts, alerting = "OK") =>
  JSON.stringify({ ...base, alerting, alerts: { total: 1, unacknowledged: 1, lines: alerts } });

test("frames with alerts are read; anything malformed refuses the whole frame", () => {
  const f = parseFrame(frame([line()]));
  assert.equal(f.alerting, "OK");
  assert.equal(f.alerts.lines[0].tier, "WARNING");
  const old = parseFrame(JSON.stringify(base));
  assert.equal(old.alerting, null, "a node without alerting");
  assert.equal(old.alerts, null);
  for (const bad of [
    frame([line({ tier: "LOUD" })]),
    frame([line({ count: "1" })]),
    frame([line({ message: 7 })]),
    frame([line({ acknowledged: "yes" })]),
    frame([line()], "MAYBE"),
    JSON.stringify({ ...base, alerting: "OK", alerts: { total: 1, lines: "x", unacknowledged: 0 } }),
  ]) {
    assert.equal(parseFrame(bad), null, bad);
  }
});

test("each tier has its own symbol, word, colour class and sound; colour is never alone", () => {
  const all = ["ADVISORY", "CAUTION", "WARNING"].map(tierStyle);
  for (const k of ["symbol", "word", "cls", "freqHz"]) {
    assert.equal(new Set(all.map((s) => s[k])).size, 3, `${k} differs per tier`);
  }
  assert.deepEqual(all.map((s) => s.beeps), [1, 2, 3]);
  assert.equal(tierStyle("WARNING").repeatMs, 4000, "a Warning repeats while unacknowledged");
  assert.equal(tierStyle("CAUTION").repeatMs, 0);
});

test("a line reads symbol, word, P1, count and message; then who saw it", () => {
  assert.equal(alertText(line({ priority: "P1", count: 3 })).head,
    "⬣ WARNING P1 ×3  EDGE-US-SW-04: failover");
  assert.equal(alertText(line()).seen, null);
  assert.equal(alertText(line({ acknowledged: true, acked_by: "Test Operator 01", new_since_ack: 0 })).seen,
    "✓ seen by Test Operator 01");
  assert.equal(alertText(line({ acked_by: "Test Operator 01", new_since_ack: 2 })).seen,
    "2 new since seen by Test Operator 01");
});

test("the header says when alerting has failed (TC-G-14)", () => {
  assert.equal(alertingNotice(parseFrame(frame([], "FAILED"))), "ALERTING FAILED · alerts may not be shown");
  assert.equal(alertingNotice(parseFrame(frame([], "OK"))), null);
  assert.equal(alertingNotice(null), null);
});

test("one click sends one acknowledgment for that line", () => {
  assert.equal(ackPath(42), "/alerts/42/ack");
  assert.equal(ackPath(42.9), "/alerts/42/ack");
});

test("sound: anything new sounds once, loudest first; a Warning repeats every 4 s until seen", () => {
  const heard = new Map();
  const lines = [line({ id: 1, tier: "CAUTION" }), line({ id: 2, tier: "ADVISORY" })];
  assert.equal(soundDue(lines, heard, 0, -Infinity), "CAUTION", "loudest new tier");
  lines.forEach((l) => heard.set(l.id, l.count));
  assert.equal(soundDue(lines, heard, 100, -Infinity), null, "nothing new, no Warning: quiet");
  const w = [line({ id: 3 })];
  assert.equal(soundDue(w, heard, 0, -Infinity), "WARNING");
  heard.set(3, 1);
  assert.equal(soundDue(w, heard, 1000, 0), null, "not yet 4 s");
  assert.equal(soundDue(w, heard, 4000, 0), "WARNING", "repeats while unacknowledged");
  assert.equal(soundDue([line({ id: 3, acknowledged: true })], heard, 9000, 0), null, "seen: quiet");
  heard.set(1, 1);
  assert.equal(soundDue([line({ id: 1, tier: "CAUTION", count: 2 })], heard, 0, 0), "CAUTION",
    "a new alert on a known line sounds again");
});

test("the page has the alert panel and notices, and no form", () => {
  const html = readFileSync("dist/index.html", "utf8");
  for (const id of ["alerts", "alerting", "sound"]) assert.match(html, new RegExp(`id="${id}"`));
  assert.doesNotMatch(html, /<form|<input/i);
});

test("the only non-GET requests are the acknowledgment, (C-5) the card sign-in, (C-7) the failover control and (C-6) the co-sign step", () => {
  const code = readFileSync("dist/app.js", "utf8");
  const methods = [...code.matchAll(/method:\s*"([A-Z]+)"/g)].map((m) => m[1]);
  assert.deepEqual(methods, ["POST", "POST", "POST", "POST"]);
  assert.match(code, /await fetch\(coSignPath, \{\s*method: "POST"/);
  assert.match(code, /await fetch\(ackPath\(id\), \{\s*method: "POST"/);
  assert.match(code, /await fetch\(SIGNIN_PATH, \{\s*method: "POST"/);
  assert.match(code, /await fetch\(path, \{\s*method: "POST"/);
  assert.match(code, /"X-Nexus-Ack": "1"/);
  assert.doesNotMatch(code, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/,
    "alert text is never treated as HTML");
});
