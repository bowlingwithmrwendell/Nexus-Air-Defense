// R-6 (#133): airfields on the scope and "near KDFW" on track labels, without a browser.
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseFrame, label, airfieldLabel, drawAirfields } from "../dist/app.js";

const track = (over = {}) => ({
  id: "EDGE-US-SW-04-T00001", e: 1, n: 1, ve_kt: 0, vn_kt: 0, age_ms: 0,
  alt_ft: 3500, squawk: "1200", callsign: null, stale: false, near: "KDFW", ...over,
});
const field = (over = {}) => ({
  id: "KDFW", lid: "DFW", iata: "DFW", name: "DALLAS-FORT WORTH INTL", military: false, e: 0.1, n: -0.2, ...over,
});
const frame = (over = {}) => ({
  frame_ms: 1, picture_ms: 1, link: "HEALTHY", tracks: [track()], aero: null, airfields: [field()], ...over,
});

test("airfields and the nearest-airfield name are read; anything malformed is refused whole", () => {
  const f = parseFrame(JSON.stringify(frame()));
  assert.deepEqual(f.airfields, [field()]);
  assert.equal(f.tracks[0].near, "KDFW");
  // A node from before R-6 sends neither: no layer, no "near".
  const old = frame({ tracks: [track({ near: undefined })] });
  delete old.airfields;
  const o = parseFrame(JSON.stringify(old));
  assert.deepEqual(o.airfields, []);
  assert.equal(o.tracks[0].near, null);
  for (const bad of [
    { airfields: "KDFW" },
    { airfields: [field({ e: "0.1" })] },
    { airfields: [field({ iata: 3 })] },
    { airfields: [field({ military: "no" })] },
    { tracks: [track({ near: 7 })] },
  ]) {
    assert.equal(parseFrame(JSON.stringify(frame(bad))), null, JSON.stringify(bad));
  }
});

test('the label says "near KDFW" only when the node gives a nearest airfield', () => {
  assert.equal(label(track(), false), "1200 FL035 near KDFW");
  assert.equal(label(track(), true), "1200 FL035 near KDFW STALE");
  assert.equal(label(track({ near: null }), false), "1200 FL035");
});

test("an airfield shows its code, and the IATA code only as an extra label", () => {
  assert.equal(airfieldLabel(field()), "KDFW DFW");
  assert.equal(airfieldLabel(field({ id: "0TE7", lid: "0TE7", iata: "JCY" })), "0TE7 JCY");
  assert.equal(airfieldLabel(field({ id: "GKY", lid: "GKY", iata: null })), "GKY");
  assert.equal(airfieldLabel(field({ id: "DAL", iata: "DAL" })), "DAL", "not said twice");
});

test("each airfield is drawn as a ringed cross with its label at its position", () => {
  const calls = [];
  const pen = new Proxy({}, {
    get: (_, k) => (typeof k === "string" && /^[a-z]/.test(k) && !["font", "textAlign", "textBaseline", "lineWidth", "strokeStyle", "fillStyle"].includes(k))
      ? (...a) => calls.push([k, ...a]) : undefined,
    set: () => true,
  });
  const n = drawAirfields(pen, [field(), field({ id: "KDAL", iata: "DAL", e: 10, n: 5 })], 100, 100, 2, "#9aa7b4");
  assert.equal(n, 2);
  const texts = calls.filter((c) => c[0] === "fillText");
  assert.deepEqual(texts.map((c) => c[1]), ["KDFW DFW", "KDAL DAL"]);
  // KDAL at 10 NM east, 5 NM north, 2 px/NM from (100, 100): its label just right of (120, 90).
  assert.deepEqual(texts[1].slice(2), [129, 99]);
  assert.equal(calls.filter((c) => c[0] === "stroke").length, 2);
});
