// C-2: the track layer, without a browser.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  parseFrame, isStale, position, flightLevel, label, banner, RateMeter, drawTracks, aeroNotice,
  POLL_MS, FEED_LOST_MS,
} from "../dist/app.js";

const track = (over = {}) => ({
  id: "EDGE-US-SW-04-T00001", e: 10, n: -5, ve_kt: 360, vn_kt: 0, age_ms: 0,
  alt_ft: 3500, squawk: "1200", callsign: null, stale: false, near: null, ...over,
});
const frame = (over = {}) => ({ frame_ms: 100, picture_ms: 90, link: "HEALTHY", tracks: [track()], aero: null, airfields: [], ...over });
const aero = (over = {}) => ({ cycle_effective: "2026-10-01", cycle_expires: "2026-10-29", expired: false, caution: null, ...over });

test("a good picture is read; anything malformed is refused whole", () => {
  // C-3: a frame from a node without alerting reads as alerting null, no alerts.
  // C-4: a track from a node that does not send a classification or sources reads as UNKNOWN
  // (never hidden by a filter) with no sources.
  assert.deepEqual(parseFrame(JSON.stringify(frame())), {
    ...frame(), tracks: [{ ...track(), class: "UNKNOWN", sources: [] }],
    mode: null, alerting: null, alerts: null, feeds: [],
  });
  assert.deepEqual(parseFrame(JSON.stringify(frame({ picture_ms: null, tracks: [] }))).tracks, []);
  const bad = [
    "not json", "null", "[]",
    JSON.stringify(frame({ link: "FINE" })),
    JSON.stringify(frame({ frame_ms: "100" })),
    JSON.stringify(frame({ tracks: [track({ e: "10" })] })),
    JSON.stringify(frame({ tracks: [track({ e: null })] })),
    JSON.stringify(frame({ tracks: [track({ stale: "no" })] })),
    JSON.stringify(frame({ tracks: [track({ squawk: 1200 })] })),
    JSON.stringify(frame({ tracks: [track(), 7] })),
    '{"frame_ms":1e999,"picture_ms":null,"link":"HEALTHY","tracks":[]}',
  ];
  for (const b of bad) assert.equal(parseFrame(b), null, b);
});

test("stale: as the node says, or every track once the feed is lost", () => {
  assert.equal(isStale(track(), 0), false);
  assert.equal(isStale(track({ stale: true }), 0), true);
  assert.equal(isStale(track(), FEED_LOST_MS - 1), false);
  assert.equal(isStale(track(), FEED_LOST_MS), true);
});

test("live tracks move along their velocity; stale ones stay put", () => {
  // 360 kt east = 0.1 NM per second.
  assert.deepEqual(position(track(), 0, false), [10, -5]);
  const [e, n] = position(track({ age_ms: 500 }), 500, false);
  assert.ok(Math.abs(e - 10.1) < 1e-9 && n === -5, `${e},${n}`);
  const [ce] = position(track(), 60_000, false);
  assert.ok(Math.abs(ce - 10.5) < 1e-9, "coasting stops at 5 s");
  assert.deepEqual(position(track(), 60_000, true), [10, -5]);
});

test("labels: squawk or callsign, flight level, STALE when it is", () => {
  assert.equal(flightLevel(3500), "FL035");
  assert.equal(flightLevel(36_049), "FL360");
  assert.equal(flightLevel(-200), "FL000");
  assert.equal(flightLevel(null), "FL---");
  assert.equal(label(track(), false), "1200 FL035");
  assert.equal(label(track({ squawk: null, callsign: "AAL123" }), true), "AAL123 FL035 STALE");
  assert.equal(label(track({ squawk: null, alt_ft: null }), false), "---- FL---");
});

test("the banner always says VIEW ONLY, with the link and a lost feed first", () => {
  assert.deepEqual(banner("HEALTHY", 0), { text: "VIEW ONLY", level: "normal" });
  assert.deepEqual(banner("ISOLATED", 0), { text: "ISOLATED · VIEW ONLY", level: "warning" });
  assert.deepEqual(banner("DEGRADED", 0), { text: "LINK DEGRADED · VIEW ONLY", level: "caution" });
  assert.deepEqual(banner("UNKNOWN", 0).level, "caution");
  assert.deepEqual(banner("HEALTHY", FEED_LOST_MS), { text: "NO TRACK FEED · VIEW ONLY", level: "warning" });
  assert.deepEqual(banner(null, 0).text, "NO TRACK FEED · VIEW ONLY");
  for (const l of ["HEALTHY", "DEGRADED", "ISOLATED", "UNKNOWN", null]) {
    assert.match(banner(l, 0).text, /VIEW ONLY$/);
  }
});

test("rate meter counts the last second", () => {
  const m = new RateMeter();
  for (let t = 0; t <= 2_000; t += 50) m.tick(t);
  assert.equal(m.hz(2_000), 20);
  assert.equal(m.hz(3_100), 0);
});

test("the page asks at least ten times a second", () => {
  assert.ok(POLL_MS <= 100, `${POLL_MS} ms`);
});

class FakePen {
  constructor() { this.ops = []; this.dash = []; this.fills = 0; this.strokes = 0; this.texts = []; }
  beginPath() {} moveTo() {} lineTo() {} closePath() {}
  fill() { this.fills++; this.ops.push(["fill", this.fillStyle, this.dash.length]); }
  stroke() { this.strokes++; this.ops.push(["stroke", this.strokeStyle, this.dash.length]); }
  fillText(t) { this.texts.push(t); }
  setLineDash(d) { this.dash = d; }
}

test("live tracks are filled; stale ones hollow, dashed and dimmed", () => {
  const g = new FakePen();
  const colors = { live: "#6fd3a0", stale: "#9aa7b4" };
  drawTracks(g, [track(), track({ id: "T2", stale: true })], 500, 500, 5, 0, 0, colors);
  assert.deepEqual(g.ops, [
    ["fill", "#6fd3a0", 0],     // live symbol
    ["stroke", "#6fd3a0", 0],   // its heading line
    ["stroke", "#9aa7b4", 2],   // stale: dashed outline only
  ]);
  assert.deepEqual(g.texts, ["1200 FL035", "1200 FL035 STALE"]);
});

test("5,000 tracks draw well inside one 100 ms frame", () => {
  const tracks = Array.from({ length: 5_000 }, (_, i) =>
    track({ id: `T${i}`, e: (i % 100) - 50, n: Math.floor(i / 100) - 25, stale: i % 7 === 0 }));
  const g = new FakePen();
  drawTracks(g, tracks, 500, 500, 5, 0, 0, { live: "a", stale: "b" }); // warm up
  const t0 = performance.now();
  for (let k = 0; k < 10; k++) drawTracks(g, tracks, 500, 500, 5, 50, 50, { live: "a", stale: "b" });
  const perFrame = (performance.now() - t0) / 10;
  assert.ok(perFrame < 50, `${perFrame.toFixed(1)} ms per frame for 5,000 tracks`);
});

test("R-3: an out-of-date aerodrome cycle shows its Caution; a current one shows nothing", () => {
  const old = aero({ expired: true, caution: "Aeronautical data out of date — cycle 2026-10-01 expired" });
  assert.equal(aeroNotice(parseFrame(JSON.stringify(frame({ aero: old })))),
    "Aeronautical data out of date — cycle 2026-10-01 expired");
  assert.equal(aeroNotice(parseFrame(JSON.stringify(frame({ aero: aero() })))), null);
  assert.equal(aeroNotice(parseFrame(JSON.stringify(frame({ aero: null })))), null);
  assert.equal(aeroNotice(null), null);
  const none = aero({ cycle_effective: null, cycle_expires: null, caution: "Aeronautical data not loaded" });
  assert.equal(aeroNotice(parseFrame(JSON.stringify(frame({ aero: none })))), "Aeronautical data not loaded");
  // A picture without the field (older node) still reads; a malformed one is refused whole.
  const legacy = frame();
  delete legacy.aero;
  assert.equal(parseFrame(JSON.stringify(legacy)).aero, null);
  for (const bad of [aero({ expired: "yes" }), aero({ caution: 7 }), "old", aero({ cycle_effective: 1 })]) {
    assert.equal(parseFrame(JSON.stringify(frame({ aero: bad }))), null, JSON.stringify(bad));
  }
});
