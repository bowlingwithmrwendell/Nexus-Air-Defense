// C-6 (#377): the isolated co-sign on the console, without a browser. Runs on the built
// dist/app.js. One button at a time, as the node allows; a 15-minute countdown; renewal and
// expiry shown; at 0:00 the page shows VIEW ONLY without waiting for the node.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  parseCoSign, coSignScreen, countdown, hasControl, banner, COSIGN_PATHS, RENEW_SOON_S,
  SESSION_STALE_MS,
} from "../dist/app.js";

const OP = "Test Operator 01";
const SUP = "Test Supervisor 01";
const session = (o = {}) => ({
  card: OP, state: "VIEW_ONLY", reason: "EDGE_ISOLATED", can_sign_in: false, expires_in_s: null, ...o,
});
const granted = (left, o = {}) => session({ state: "CONTROL", reason: "COSIGN_GRANT", expires_in_s: left, ...o });
const cosign = (o = {}) => ({
  step: "NONE", operator: null, supervisor: null, step_expires_in_s: null, may: "NONE", last: null,
  last_reason: null, last_operator: null, last_supervisor: null, ...o,
});
const answer = (c) => JSON.stringify({ ...session(), cosign: c });

test("the co-sign part of the session is read strictly; anything odd offers no button", () => {
  assert.deepEqual(parseCoSign(answer(cosign({ may: "REQUEST" }))), cosign({ may: "REQUEST" }));
  const open = cosign({ step: "WAITING_FOR_OPERATOR", operator: OP, supervisor: SUP, step_expires_in_s: 41, may: "CONFIRM" });
  assert.deepEqual(parseCoSign(answer(open)), open);
  assert.equal(parseCoSign(answer(null)), null, "connected: nothing to co-sign");
  assert.equal(parseCoSign(JSON.stringify(session())), null, "an older node: no co-sign");
  for (const bad of [
    cosign({ step: "GRANTED" }), cosign({ may: "ADMIN" }), cosign({ may: "approve" }),
    cosign({ last: "WON" }), cosign({ last_reason: "nad1.ab.cd" }), cosign({ operator: "<b>x</b>" }),
    cosign({ supervisor: "x".repeat(65) }), cosign({ operator: "" }), cosign({ step_expires_in_s: "5" }),
    cosign({ last_supervisor: 7 }),
  ]) {
    assert.equal(parseCoSign(answer(bad)), null, JSON.stringify(bad));
  }
  for (const bad of ["", "{", "null", "[]"]) assert.equal(parseCoSign(bad), null, bad);
});

test("countdown: m:ss, rounded up, never below 0:00", () => {
  assert.equal(countdown(900), "15:00");
  assert.equal(countdown(899.2), "15:00");
  assert.equal(countdown(898.9), "14:59");
  assert.equal(countdown(59.01), "1:00");
  assert.equal(countdown(9), "0:09");
  assert.equal(countdown(0), "0:00");
  assert.equal(countdown(-3), "0:00");
});

test("the steps: the operator asks, a supervisor co-signs, the operator confirms", () => {
  const ask = coSignScreen(session(), cosign({ may: "REQUEST" }), 0, "ISOLATED");
  assert.deepEqual(ask.button, { text: "Ask a supervisor to co-sign", path: COSIGN_PATHS.REQUEST });
  assert.equal(ask.title, "SUPERVISOR CO-SIGN · VIEW ONLY");
  assert.match(ask.lines[0], /supervisor on site to co-sign, for at most 15 minutes/);

  const waiting = cosign({ step: "WAITING_FOR_SUPERVISOR", operator: OP, step_expires_in_s: 50 });
  const opSees = coSignScreen(session(), waiting, 0, "ISOLATED");
  assert.equal(opSees.button, null, "the operator cannot co-sign their own request");
  assert.ok(opSees.lines.includes(`1 ✓ ${OP} asked · 2 … a supervisor's card co-signs · 3 … ${OP} confirms`));
  assert.ok(opSees.lines.includes("0:50 left to finish, or the request lapses."));
  assert.ok(opSees.lines.some((l) => /same person cannot co-sign/.test(l)));

  const supSees = coSignScreen(session({ card: SUP, reason: "NOT_SIGNED_IN" }), { ...waiting, may: "APPROVE" }, 0, "ISOLATED");
  assert.deepEqual(supSees.button, { text: `Co-sign for ${OP} with your card`, path: COSIGN_PATHS.APPROVE });

  const confirm = cosign({ step: "WAITING_FOR_OPERATOR", operator: OP, supervisor: SUP, step_expires_in_s: 30, may: "CONFIRM" });
  const c = coSignScreen(session(), confirm, 0, "ISOLATED");
  assert.deepEqual(c.button, { text: "Confirm with your card", path: COSIGN_PATHS.CONFIRM });
  assert.ok(c.lines.includes(`1 ✓ ${OP} asked · 2 ✓ ${SUP} co-signed · 3 … ${OP} confirms`));
  // The supervisor's card still in the reader: told to hand back, no button.
  const s2 = coSignScreen(session({ card: SUP }), { ...confirm, may: "NONE" }, 0, "ISOLATED");
  assert.equal(s2.button, null);
  assert.ok(s2.lines.includes(`${OP}: put your card back in the reader to confirm.`));
  assert.deepEqual(Object.values(COSIGN_PATHS), ["/cosign/request", "/cosign/approve", "/cosign/confirm"]);
});

test("under the grant: CONTROL (co-signed by …) with a 15-minute countdown, renewal offered", () => {
  const g = cosign({ may: "REQUEST", last: "GRANTED", last_operator: OP, last_supervisor: SUP });
  const s = coSignScreen(granted(900), g, 0, "ISOLATED");
  assert.equal(s.title, `${OP} · CONTROL (co-signed by ${SUP})`);
  assert.equal(s.clock, "15:00 left");
  assert.equal(s.level, "control");
  assert.deepEqual(s.button, { text: "Renew: ask a supervisor to co-sign", path: COSIGN_PATHS.REQUEST });
  assert.match(s.lines[0], /Renewing is a new co-sign/);
  // The countdown runs on the page between answers.
  assert.equal(coSignScreen(granted(9.5), g, 0, "ISOLATED").clock, "0:10 left");
  assert.equal(coSignScreen(granted(9.5), g, 600, "ISOLATED").clock, "0:09 left");
  // Under 3 minutes: caution, and "Renew now".
  const soon = coSignScreen(granted(RENEW_SOON_S), g, 0, "ISOLATED");
  assert.equal(soon.level, "caution");
  assert.match(soon.lines[0], /^Renew now/);
  // A renewal shows the same way.
  assert.equal(coSignScreen(granted(899, {}), { ...g, last: "RENEWED" }, 0, "ISOLATED").clock, "14:59 left");
  assert.equal(banner("ISOLATED", 0, hasControl(granted(900), 0, "ISOLATED")).text, "ISOLATED · CONTROL");
});

test("expiry: VIEW ONLY at 0:00 at once, without waiting for the node; shown as ended", () => {
  const g = cosign({ may: "REQUEST", last: "GRANTED", last_supervisor: SUP });
  // The node said 0.4 s left: 399 ms later still CONTROL, at 400 ms VIEW ONLY.
  assert.equal(hasControl(granted(0.4), 399, "ISOLATED"), true);
  assert.equal(hasControl(granted(0.4), 400, "ISOLATED"), false);
  assert.equal(banner("ISOLATED", 0, hasControl(granted(0.4), 400, "ISOLATED")).text, "ISOLATED · VIEW ONLY");
  const local = coSignScreen(granted(0.4), g, 400, "ISOLATED");
  assert.equal(local.title, "SUPERVISOR CO-SIGN · VIEW ONLY", "no CONTROL title past 0:00");
  assert.equal(local.clock, null);
  // The node's next answer: VIEW ONLY, and the co-sign says it EXPIRED.
  const ended = coSignScreen(session(), { ...g, last: "EXPIRED" }, 0, "ISOLATED");
  assert.equal(ended.title, "CO-SIGNED CONTROL ENDED · VIEW ONLY");
  assert.equal(ended.clock, "0:00");
  assert.equal(ended.level, "warning");
  assert.match(ended.lines[0], /A new co-sign is needed/);
  assert.deepEqual(ended.button, { text: "Ask a supervisor to co-sign", path: COSIGN_PATHS.REQUEST });
  // The same holds for a C-5 sign-in's own end.
  assert.equal(hasControl(session({ state: "CONTROL", reason: "SIGNED_IN", expires_in_s: 0.1 }), 100, "HEALTHY"), false);
});

test("refusals and lapses are shown in words; nothing shows without a fresh answer", () => {
  const c = cosign({ may: "APPROVE", step: "WAITING_FOR_SUPERVISOR", operator: OP, step_expires_in_s: 40 });
  const same = coSignScreen(session(), c, 0, "ISOLATED", { decision: "DENY", reason: "SAME_PERSON" });
  assert.ok(same.lines.some((l) => /different person/.test(l)));
  const lapsed = coSignScreen(session(), cosign({ may: "REQUEST", last: "LAPSED", last_reason: "COSIGN_STEP_LAPSED" }), 0, "ISOLATED");
  assert.ok(lapsed.lines.some((l) => /within 60 seconds and has lapsed/.test(l)));
  const odd = coSignScreen(session(), cosign({ last: "REFUSED", last_reason: "SOMETHING_NEW" }), 0, "ISOLATED");
  assert.ok(odd.lines.includes("The last co-sign was refused (SOMETHING_NEW)."));
  assert.equal(coSignScreen(session(), null, 0, "HEALTHY"), null, "connected: no panel");
  assert.equal(coSignScreen(null, cosign(), 0, "ISOLATED"), null, "no answer: no panel");
  assert.equal(coSignScreen(session(), cosign({ may: "REQUEST" }), SESSION_STALE_MS, "ISOLATED"), null, "stale: no button");
});

test("the page has the co-sign panel and no form; the step is one POST with no body", () => {
  const html = readFileSync("dist/index.html", "utf8");
  assert.match(html, /<aside id="cosign" class="cosign"[^>]*hidden><\/aside>/);
  assert.doesNotMatch(html, /<form|<input/i);
  const code = readFileSync("dist/app.js", "utf8");
  const call = code.slice(code.indexOf("await fetch(coSignPath"), code.indexOf("await fetch(coSignPath") + 160);
  assert.match(call, /method: "POST", cache: "no-store", headers: \{ "X-Nexus-Ack": "1" \},\s*\}\)/);
  assert.doesNotMatch(call, /body:/, "no request body");
  assert.doesNotMatch(code, /challenge|signature|privateKey|crypto\.subtle/i, "the page never handles card crypto");
});
