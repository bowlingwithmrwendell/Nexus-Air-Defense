// LF-2 (#301): sensor feed health on the console. Runs on dist/app.js.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parseFrame, feedNotice } from "../dist/app.js";

const base = { frame_ms: 1, picture_ms: 1, link: "HEALTHY", tracks: [], aero: null, airfields: [] };

test("feeds are read from the frame; a node that does not report them shows none", () => {
  assert.deepEqual(parseFrame(JSON.stringify(base)).feeds, []);
  const f = parseFrame(JSON.stringify({ ...base, feeds: [
    { sensor: "0/1", status: "OK", problems: [], delay_ms: 200 },
    { sensor: "0/2", status: "FEED_LATE", problems: ["FEED_LATE"], delay_ms: 3600 },
  ] }));
  assert.equal(f.feeds.length, 2);
  assert.equal(f.feeds[1].status, "FEED_LATE");
});

test("a malformed feeds part refuses the whole frame", () => {
  for (const feeds of ["x", [{ sensor: 1, status: "OK" }], [{ sensor: "0/1", status: "FINE" }],
                       [{ sensor: "0/1", status: "OK", delay_ms: "soon" }]]) {
    assert.equal(parseFrame(JSON.stringify({ ...base, feeds })), null, JSON.stringify(feeds));
  }
});

test("late and thin feeds are named in the header, in words; healthy feeds say nothing", () => {
  const ok = parseFrame(JSON.stringify({ ...base, feeds: [{ sensor: "0/1", status: "OK", delay_ms: 100 }] }));
  assert.equal(feedNotice(ok), null);
  assert.equal(feedNotice(null), null);
  const bad = parseFrame(JSON.stringify({ ...base, feeds: [
    { sensor: "0/1", status: "FEED_LATE", delay_ms: 3600 },
    { sensor: "0/2", status: "FEED_THIN", delay_ms: 120 },
  ] }));
  assert.equal(feedNotice(bad), "SENSOR FEED 0/1 LATE 3.6 s · 0/2 THIN");
});

test("the page has the feed notice", () => {
  assert.match(readFileSync("dist/index.html", "utf8"), /id="feeds"/);
});
