// OP-1 (#294): a training node marks the console and every track TRAINING. Runs on dist/app.js.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parseFrame, label, modeNotice } from "../dist/app.js";

const base = { frame_ms: 1, picture_ms: 1, link: "HEALTHY", tracks: [], aero: null, airfields: [] };
const track = { id: "T1", e: 1, n: 2, ve_kt: 0, vn_kt: 0, age_ms: 0, alt_ft: 3500, squawk: "1200",
  callsign: null, stale: false, near: null };

test("the frame's mode is read; anything else refuses the frame", () => {
  assert.equal(parseFrame(JSON.stringify({ ...base, mode: "TRAINING" })).mode, "TRAINING");
  assert.equal(parseFrame(JSON.stringify({ ...base, mode: "OPERATIONAL" })).mode, "OPERATIONAL");
  assert.equal(parseFrame(JSON.stringify(base)).mode, null);
  assert.equal(parseFrame(JSON.stringify({ ...base, mode: "MIXED" })), null);
});

test("training marks the header and every track; operational marks nothing", () => {
  const t = parseFrame(JSON.stringify({ ...base, mode: "TRAINING" }));
  assert.match(modeNotice(t), /^TRAINING/);
  assert.equal(label(track, false, true), "TRAINING · 1200 FL035");
  const o = parseFrame(JSON.stringify({ ...base, mode: "OPERATIONAL" }));
  assert.equal(modeNotice(o), null);
  assert.equal(label(track, false, false), "1200 FL035");
});

test("the page has the training notice", () => {
  assert.match(readFileSync("dist/index.html", "utf8"), /id="training"/);
});
