// C-4 (#375): declutter filters, without a browser. Runs on the built dist/app.js.
// Filters by classification, altitude band, sensor source and alert tier; per operator, page
// memory only, dropped at sign-out; a banner while any filter is on. Q3: HOSTILE and UNKNOWN
// tracks, and Warning (Critical) and P1 alerts, can never be hidden, even by a tampered filter.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  parseFrame, altitudeBand, cleanFilters, filtersOn, trackProtected, alertProtected, trackHidden,
  alertHidden, declutter, filterBanner, toggleFilter, holdFilters, sourceChoices, NO_FILTERS,
  NO_HOLDER, HIDEABLE_CLASSES, HIDEABLE_TIERS, CLASSES, BANDS, SESSION_STALE_MS,
} from "../dist/app.js";

const track = (o = {}) => ({
  id: "EDGE-US-SW-04-T00001", e: 1, n: 1, ve_kt: 0, vn_kt: 0, age_ms: 0, alt_ft: 3500,
  squawk: "1200", callsign: null, stale: false, near: null, class: "FRIENDLY", sources: ["0/1"], ...o,
});
const line = (o = {}) => ({
  id: 1, tier: "ADVISORY", priority: null, message: "m", count: 1, last_ms: 0,
  acknowledged: false, acked_by: null, new_since_ack: 0, ...o,
});
const session = (o = {}) => ({
  card: "Test Operator 01", state: "CONTROL", reason: "SIGNED_IN", can_sign_in: true,
  expires_in_s: 899, ...o,
});
const EVERYTHING = { classes: [...CLASSES], bands: [...BANDS], sources: ["0/1", "0/2"], tiers: ["ADVISORY", "CAUTION", "WARNING"] };

test("the node's classification and sources are read; anything malformed refuses the frame", () => {
  const base = { frame_ms: 1, picture_ms: 1, link: "HEALTHY", tracks: [], aero: null, airfields: [] };
  const f = parseFrame(JSON.stringify({ ...base, tracks: [track({ class: "HOSTILE", sources: ["0/1", "0/2"] })] }));
  assert.equal(f.tracks[0].class, "HOSTILE");
  assert.deepEqual(f.tracks[0].sources, ["0/1", "0/2"]);
  const { class: _c, sources: _s, ...old } = track();
  const o = parseFrame(JSON.stringify({ ...base, tracks: [old] }));
  assert.equal(o.tracks[0].class, "UNKNOWN", "a node that does not say: UNKNOWN, never hidden");
  assert.deepEqual(o.tracks[0].sources, []);
  for (const bad of [{ class: "ENEMY" }, { class: "hostile" }, { class: 3 }, { class: null },
    { sources: "0/1" }, { sources: [1] }, { sources: null }]) {
    assert.equal(parseFrame(JSON.stringify({ ...base, tracks: [track(bad)] })), null, JSON.stringify(bad));
  }
});

test("altitude bands: below 10,000 ft, 10,000 ft to FL180, FL180 and above, no altitude", () => {
  assert.equal(altitudeBand(9_999), "LOW");
  assert.equal(altitudeBand(-200), "LOW");
  assert.equal(altitudeBand(10_000), "MEDIUM");
  assert.equal(altitudeBand(17_999), "MEDIUM");
  assert.equal(altitudeBand(18_000), "HIGH");
  assert.equal(altitudeBand(null), "NO_ALT");
  assert.equal(altitudeBand(NaN), "NO_ALT");
});

test("each filter hides what it names, and only that", () => {
  const friendlyLow = track();
  const neutralHigh = track({ class: "NEUTRAL", alt_ft: 30_000, sources: ["0/2"] });
  assert.equal(trackHidden(friendlyLow, NO_FILTERS), false);
  assert.equal(trackHidden(friendlyLow, { classes: ["FRIENDLY"] }), true);
  assert.equal(trackHidden(neutralHigh, { classes: ["FRIENDLY"] }), false);
  assert.equal(trackHidden(neutralHigh, { bands: ["HIGH"] }), true);
  assert.equal(trackHidden(friendlyLow, { bands: ["HIGH"] }), false);
  assert.equal(trackHidden(track({ alt_ft: null }), { bands: ["NO_ALT"] }), true);
  assert.equal(trackHidden(neutralHigh, { sources: ["0/2"] }), true);
  // Seen by two sensors: hidden by the source filter only when both are hidden.
  const both = track({ sources: ["0/1", "0/2"] });
  assert.equal(trackHidden(both, { sources: ["0/2"] }), false);
  assert.equal(trackHidden(both, { sources: ["0/1", "0/2"] }), true);
  assert.equal(trackHidden(track({ sources: [] }), { sources: ["0/1", "0/2"] }), false, "no sources: not hidden by source");
  assert.equal(alertHidden(line(), { tiers: ["ADVISORY"] }), true);
  assert.equal(alertHidden(line({ tier: "CAUTION" }), { tiers: ["ADVISORY"] }), false);
  assert.equal(alertHidden(line({ tier: "CAUTION" }), { tiers: ["CAUTION"] }), true);
});

test("Q3: HOSTILE and UNKNOWN tracks and Warning or P1 alerts are never hidden, by any filter", () => {
  for (const cls of ["HOSTILE", "UNKNOWN"]) {
    for (const alt of [null, 500, 12_000, 40_000]) {
      const t = track({ class: cls, alt_ft: alt, sources: ["0/1", "0/2"] });
      assert.equal(trackProtected(t), true);
      assert.equal(trackHidden(t, EVERYTHING), false, `${cls} at ${alt}`);
    }
  }
  for (const a of [line({ tier: "WARNING" }), line({ tier: "WARNING", priority: "P1" }),
    line({ tier: "CAUTION", priority: "P1" }), line({ tier: "ADVISORY", priority: "P1" })]) {
    assert.equal(alertProtected(a), true);
    assert.equal(alertHidden(a, EVERYTHING), false, JSON.stringify(a));
  }
  // The whole picture with every filter on: only FRIENDLY/NEUTRAL tracks and plain
  // Advisory/Caution lines go.
  const tracks = [track(), track({ class: "NEUTRAL" }), track({ class: "HOSTILE" }), track({ class: "UNKNOWN" })];
  const lines = [line(), line({ tier: "CAUTION" }), line({ tier: "WARNING" }), line({ tier: "CAUTION", priority: "P1" })];
  const v = declutter(tracks, lines, EVERYTHING);
  assert.deepEqual(v.tracks.map((t) => t.class), ["HOSTILE", "UNKNOWN"]);
  assert.deepEqual(v.lines.map((l) => [l.tier, l.priority]), [["WARNING", null], ["CAUTION", "P1"]]);
  assert.deepEqual([v.hiddenTracks, v.hiddenLines], [2, 2]);
});

test("Q3 holds against a tampered filter state", () => {
  const hostile = track({ class: "HOSTILE" });
  const unknown = track({ class: "UNKNOWN", alt_ft: null });
  const warning = line({ tier: "WARNING" });
  const throwing = { get classes() { throw new Error("boom"); } };
  const inherited = Object.create({ classes: ["FRIENDLY", "HOSTILE"], tiers: ["WARNING"] });
  const polluted = JSON.parse('{"__proto__":{"classes":["HOSTILE"]},"tiers":["WARNING"]}');
  const proxy = new Proxy({}, { get: () => ["HOSTILE", "UNKNOWN", "WARNING", "FRIENDLY"], has: () => true,
    getOwnPropertyDescriptor: () => ({ value: ["HOSTILE"], enumerable: true, configurable: true }) });
  const tampered = [
    { classes: ["HOSTILE", "UNKNOWN"], tiers: ["WARNING"] },
    { classes: "HOSTILE", tiers: "WARNING" },
    { classes: [{ toString: () => "HOSTILE" }], tiers: [["WARNING"]] },
    { classes: ["hostile", " HOSTILE", "HOSTILE\u0000"] },
    { classes: new Array(100_000).fill("HOSTILE") },
    throwing, inherited, polluted, proxy, EVERYTHING, "HOSTILE", 42, null, undefined, [],
  ];
  for (const f of tampered) {
    assert.equal(trackHidden(hostile, f), false);
    assert.equal(trackHidden(unknown, f), false);
    assert.equal(alertHidden(warning, f), false);
    const c = cleanFilters(f);
    assert.ok(!c.classes.includes("HOSTILE") && !c.classes.includes("UNKNOWN"), "cleaned out");
    assert.ok(!c.tiers.includes("WARNING"));
  }
  assert.deepEqual(cleanFilters(throwing), NO_FILTERS, "a getter that throws: no filter at all");
  assert.deepEqual(cleanFilters(inherited), NO_FILTERS, "inherited properties are ignored");
  // The lists the rules read cannot be widened at run time.
  assert.throws(() => HIDEABLE_CLASSES.push("HOSTILE"), TypeError);
  assert.throws(() => HIDEABLE_TIERS.push("WARNING"), TypeError);
  assert.throws(() => NO_FILTERS.classes.push("FRIENDLY"), TypeError);
  // Even with Array.prototype.includes replaced, the protection is written out, not looked up.
  const saved = Array.prototype.includes;
  try {
    Array.prototype.includes = () => true;
    assert.equal(trackProtected(hostile), true);
    assert.equal(trackHidden(hostile, EVERYTHING), false);
    assert.equal(alertHidden(warning, EVERYTHING), false);
  } finally {
    Array.prototype.includes = saved;
  }
  // A track whose class was changed after parsing to something odd is protected, not hidden.
  assert.equal(trackHidden(track({ class: "ENEMY" }), EVERYTHING), false);
  assert.equal(trackHidden(track({ class: undefined }), EVERYTHING), false);
  // Toggling a protected value does nothing.
  assert.deepEqual(toggleFilter(NO_FILTERS, "classes", "HOSTILE"), NO_FILTERS);
  assert.deepEqual(toggleFilter(NO_FILTERS, "tiers", "WARNING"), NO_FILTERS);
  assert.deepEqual(toggleFilter(NO_FILTERS, "classes", "FRIENDLY").classes, ["FRIENDLY"]);
  assert.deepEqual(toggleFilter({ classes: ["FRIENDLY"] }, "classes", "FRIENDLY").classes, []);
});

test("the banner shows while any filter is on and says what is hidden", () => {
  assert.equal(filterBanner(NO_FILTERS, 0, 0), null);
  assert.equal(filterBanner({ classes: ["HOSTILE"] }, 0, 0), null, "a filter that can hide nothing is no filter");
  const b = filterBanner({ classes: ["FRIENDLY"], bands: ["LOW"], tiers: ["ADVISORY"] }, 37, 4);
  assert.equal(b.text, "FILTERS ON: 37 tracks hidden · 4 alert lines hidden");
  assert.equal(b.detail,
    "Hiding: FRIENDLY · below 10,000 ft · ADVISORY. Always shown: HOSTILE and UNKNOWN tracks, WARNING and P1 alerts.");
  assert.equal(filterBanner({ sources: ["0/2"] }, 1, 1).text, "FILTERS ON: 1 track hidden · 1 alert line hidden");
  assert.equal(filterBanner({ bands: ["HIGH"] }, 0, 0).text, "FILTERS ON: 0 tracks hidden · 0 alert lines hidden",
    "on with nothing to hide yet: still shown");
  assert.equal(filtersOn({ bands: ["HIGH"] }), true);
  assert.equal(filtersOn({ bands: ["SIDEWAYS"] }), false);
});

test("per operator: kept for the same card, dropped at sign-out, card change or lost session", () => {
  const f = { ...NO_FILTERS, classes: ["FRIENDLY"] };
  let h = holdFilters(NO_HOLDER, session(), 0);
  assert.equal(h.owner, "Test Operator 01");
  h = { ...h, filters: f };
  assert.deepEqual(holdFilters(h, session(), 100).filters, f, "same card, still signed in: kept");
  assert.deepEqual(holdFilters(h, session({ expires_in_s: 30 }), 100).filters, f);
  // Sign-out, expiry, islanding: any end of a signed-in session drops them.
  for (const reason of ["NOT_SIGNED_IN", "TOKEN_EXPIRED", "EDGE_ISOLATED", "SIGN_IN_AGAIN", "AUDIT_LOG_UNAVAILABLE"]) {
    const after = holdFilters(h, session({ state: "VIEW_ONLY", reason, expires_in_s: null }), 0);
    assert.deepEqual(after.filters, NO_FILTERS, reason);
    assert.equal(after.signedIn, false);
  }
  // Another card at the console: never the last operator's filters.
  assert.deepEqual(holdFilters(h, session({ card: "Test Operator 02" }), 0).filters, NO_FILTERS);
  // No answer, or an answer too old: nobody is known, nothing is filtered.
  assert.deepEqual(holdFilters(h, null, 0), NO_HOLDER);
  assert.deepEqual(holdFilters(h, session(), SESSION_STALE_MS), NO_HOLDER);
  assert.deepEqual(holdFilters(h, session(), NaN), NO_HOLDER);
  // A card holder who is not signed in may declutter too (a display choice, not a control);
  // the filters stay theirs until the card changes or the answer is lost.
  const v = { ...holdFilters(NO_HOLDER, session({ state: "VIEW_ONLY", reason: "NOT_SIGNED_IN" }), 0), filters: f };
  assert.deepEqual(holdFilters(v, session({ state: "VIEW_ONLY", reason: "NOT_SIGNED_IN" }), 0).filters, f);
  // Signing in keeps them; signing out after that drops them.
  const signedIn = holdFilters(v, session(), 0);
  assert.deepEqual(signedIn.filters, f);
  assert.deepEqual(holdFilters(signedIn, session({ state: "VIEW_ONLY", reason: "NOT_SIGNED_IN" }), 0).filters, NO_FILTERS);
  // A held filter is cleaned on every pass, so a tampered one cannot survive.
  assert.deepEqual(holdFilters({ ...h, filters: { classes: ["HOSTILE", "FRIENDLY"] } }, session(), 0).filters.classes, ["FRIENDLY"]);
});

test("the sensor choices are the feeds' and the tracks' sensors", () => {
  assert.deepEqual(sourceChoices(null), []);
  assert.deepEqual(sourceChoices({ feeds: [{ sensor: "0/2", status: "OK", delay_ms: null }],
    tracks: [track({ sources: ["0/1", "bad"] })] }), ["0/1", "0/2"]);
});

test("the page: banner and panel present, filtered picture drawn, no form, no new request", () => {
  const html = readFileSync("dist/index.html", "utf8");
  assert.match(html, /<div id="filters-on" class="filters-on" role="alert"/);
  assert.match(html, /<aside id="declutter" class="declutter"/);
  assert.doesNotMatch(html, /<form|<input|<select/i);
  const code = readFileSync("dist/app.js", "utf8");
  assert.match(code, /drawTracks\(g, view\.tracks,/, "the scope draws the filtered tracks");
  assert.doesNotMatch(code, /drawTracks\(g, frame\.tracks/);
  assert.match(code, /renderAlerts\(panel, frame\?\.alerts \? \{ \.\.\.frame\.alerts, lines \}/);
  // C-4 adds no request and keeps nothing: its whole block has no fetch and no browser store
  // (test/storage.test.mjs checks the whole file for stores; the pins in alerts.test.mjs and
  // test_c2_console_services.py count the requests and are unchanged by C-4).
  const src = readFileSync("src/app.ts", "utf8");
  const block = src.slice(src.indexOf("// ─── C-4 (#375)"), src.indexOf("function theme(): Theme {"));
  assert.ok(block.length > 1000);
  assert.doesNotMatch(block, /fetch\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource/);
  const css = readFileSync("dist/theme.css", "utf8");
  assert.match(css, /\.filters-on \{[^}]*background: var\(--caution\);[^}]*color: var\(--bg\);/,
    "the banner is inverted caution colours");
});

test("bug C-4 (#465): the left-hand panels share one column, so none can cover another", () => {
  const html = readFileSync("dist/index.html", "utf8");
  const col = html.match(/<div class="left-column">([\s\S]*?)<\/div>/);
  assert.ok(col, "the sign-in, Declutter, failover and co-sign panels sit in one column");
  const order = [...col[1].matchAll(/<aside id="([a-z]+)"/g)].map((m) => m[1]);
  assert.deepEqual(order, ["signin", "declutter", "failover", "cosign"], "top to bottom");
  const css = readFileSync("dist/theme.css", "utf8");
  const rule = (sel) => css.match(new RegExp(`\\n${sel.replace(".", "\\.")} \\{([^}]*)\\}`))?.[1] ?? "";
  assert.match(rule(".left-column"), /flex-direction: column/);
  assert.match(rule(".declutter"), /overflow-y: auto/, "Declutter scrolls inside itself when space is short");
  assert.match(rule(".declutter"), /flex: 0 1 auto/, "Declutter shrinks to the space left");
  for (const sel of [".signin", ".declutter", ".failover", ".cosign"]) {
    assert.doesNotMatch(rule(sel), /position: absolute/, `${sel} is placed by the column, not on its own`);
  }
  assert.match(rule(".filters-on"), /left: calc\(0\.5rem \+ min\(24rem, 30vw\) \+ 1\.4rem \+ 7px \+ 0\.75rem\)/,
    "the FILTERS ON banner starts clear of the sign-in screen's full width");
});
