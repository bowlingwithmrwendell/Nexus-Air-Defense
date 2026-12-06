// C-7 (#378): the core failover panel, without a browser. Runs on the built dist/app.js.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  parseFailover, failoverView, reasonText, actionResult, FAILOVER_PATHS, FAILOVER_POLL_MS,
} from "../dist/app.js";

const state = (o = {}) => ({
  core: "CORE-B", role: "ACTIVE", primary: false, may_act: true, fail_over_now: true,
  failback_ready: false, failback: false, failback_blocked: "PRIMARY_NOT_RESYNCED", ...o,
});

test("the core's state is read; anything malformed is refused whole", () => {
  assert.deepEqual(parseFailover(JSON.stringify(state())), state());
  for (const bad of [
    "", "null", "[]", "{",
    JSON.stringify(state({ may_act: "true" })),
    JSON.stringify(state({ core: 7 })),
    JSON.stringify(state({ failback_blocked: 3 })),
    JSON.stringify({ ...state(), failback: undefined }),
  ]) {
    assert.equal(parseFailover(bad), null, bad);
  }
});

test("an operator sees the state but no control", () => {
  const v = failoverView(state({ may_act: false, failback_ready: true, failback: true, failback_blocked: null }));
  assert.equal(v.status, "CORE-B · ACTIVE · SECONDARY");
  assert.match(v.failback, /FAILBACK READY/);
  assert.equal(v.controls, false);
  assert.equal(v.nowEnabled, false);
  assert.equal(v.failbackEnabled, false);
});

test("a supervisor gets both controls; failback only while the primary reports ready", () => {
  const waiting = failoverView(state());
  assert.equal(waiting.controls, true);
  assert.equal(waiting.nowEnabled, true);
  assert.equal(waiting.failbackEnabled, false);
  assert.equal(waiting.failback,
    "Failback not available: the primary core is not ready: its copy is not complete (PRIMARY_NOT_RESYNCED)");
  const ready = failoverView(state({ failback_ready: true, failback: true, failback_blocked: null }));
  assert.equal(ready.failbackEnabled, true);
  assert.equal(ready.failback, "FAILBACK READY · the primary core has resynced");
  const onPrimary = failoverView(state({
    core: "CORE-A", primary: true, failback_blocked: "ALREADY_ON_PRIMARY",
  }));
  assert.equal(onPrimary.status, "CORE-A · ACTIVE · PRIMARY");
  assert.equal(onPrimary.failbackEnabled, false);
  const standby = failoverView(state({ role: "STANDBY", fail_over_now: false, failback_blocked: "NOT_ACTIVE" }));
  assert.equal(standby.nowEnabled, false, "only the active core fails over");
});

test("an unreadable state shows no control at all", () => {
  const v = failoverView(null);
  assert.equal(v.status, "FAILOVER STATE UNAVAILABLE");
  assert.equal(v.controls || v.nowEnabled || v.failbackEnabled, false);
});

test("the core's answer is shown in words, with the reason code", () => {
  assert.equal(
    actionResult(200, JSON.stringify({ decision: "ALLOW", action: "FAIL_OVER_NOW", by: "Test Supervisor 01" })),
    "Accepted: Fail over now, by Test Supervisor 01",
  );
  assert.equal(
    actionResult(403, JSON.stringify({ decision: "DENY", action: "FAILBACK", reason: "NOT_SUPERVISOR" })),
    "Refused: only a shift supervisor may do this (NOT_SUPERVISOR)",
  );
  assert.equal(actionResult(403, "actions come from the console only"),
    "Not done: the console's request was refused (HTTP 403)");
  for (const code of ["NOT_ACTIVE", "ALREADY_ON_PRIMARY", "PRIMARY_NOT_RESYNCED", "FAILBACK_IN_PROGRESS",
    "HANDOVER_IN_PROGRESS", "NO_OTHER_CORE", "NO_DECISION"]) {
    assert.doesNotMatch(reasonText(code), /refused by the core/, code);
    assert.ok(reasonText(code).endsWith(`(${code})`));
  }
  assert.equal(reasonText("SOMETHING_NEW"), "refused by the core (SOMETHING_NEW)");
});

test("one click is one POST with the console's header; nothing is kept in the browser", () => {
  assert.deepEqual(FAILOVER_PATHS, { now: "/failover/now", failback: "/failover/failback" });
  assert.equal(FAILOVER_POLL_MS, 1_000);
  const code = readFileSync("dist/app.js", "utf8");
  const act = code.slice(code.indexOf("const act = async (path)"));
  assert.match(act, /method: "POST", cache: "no-store", headers: \{ "X-Nexus-Ack": "1" \}/);
  assert.doesNotMatch(act.slice(0, 600), /confirm\(|prompt\(|body:/, "single action, no wizard, no body");
  assert.match(code, /fetch\("\/failover", \{ cache: "no-store"/);
  const html = readFileSync("dist/index.html", "utf8");
  assert.match(html, /<aside id="failover" class="failover" aria-label="Core failover" aria-live="polite" hidden><\/aside>/);
});

test("#438: a hidden panel is not drawn, even though the panel is a flex box", () => {
  // bootFailover() sets `hidden` when /failover answers 404 (an edge's console). An author
  // rule `.failover { display: flex }` beats the browser's `[hidden] { display: none }`,
  // so the theme itself must hide `.failover[hidden]`.
  const css = readFileSync("dist/theme.css", "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  const rules = [...css.matchAll(/([^{}]+)\{([^}]*)\}/g)]
    .map((m) => ({ sel: m[1].trim(), display: /(?:^|;)\s*display\s*:\s*([^;]+)/.exec(m[2])?.[1].trim() }));
  const shown = rules.find((r) => r.sel === ".failover");
  assert.equal(shown?.display, "flex", "the panel is laid out as a flex box");
  const hidden = rules.filter((r) => r.sel.split(",").map((x) => x.trim()).includes(".failover[hidden]"));
  assert.equal(hidden.length, 1, ".failover[hidden] rule missing");
  assert.equal(hidden[0].display, "none");
  const html = readFileSync("dist/index.html", "utf8");
  assert.match(html, /<aside id="failover" class="failover"[^>]* hidden>/, "starts hidden");
  const code = readFileSync("dist/app.js", "utf8");
  assert.match(code, /r\.status === 404\) \{\s*el\.hidden = true;/, "a 404 hides the panel");
});
