// C-5 (#376): card sign-in and session state on the console, without a browser. Runs on the
// built dist/app.js. CONTROL or VIEW ONLY is always shown; anything unknown is VIEW ONLY.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  parseSession, hasControl, banner, signInScreen, parseSignIn, SESSION_STALE_MS, SESSION_POLL_MS,
  SIGNIN_PATH, FEED_LOST_MS,
} from "../dist/app.js";

const session = (o = {}) => ({
  card: "Test Operator 01", state: "CONTROL", reason: "SIGNED_IN", can_sign_in: true,
  expires_in_s: 899, ...o,
});
const viewOnly = (reason, o = {}) => session({ state: "VIEW_ONLY", reason, expires_in_s: null, ...o });

test("session answers are read strictly; anything malformed is refused whole", () => {
  assert.deepEqual(parseSession(JSON.stringify(session())), session());
  assert.deepEqual(parseSession(JSON.stringify(viewOnly("NOT_SIGNED_IN"))), viewOnly("NOT_SIGNED_IN"));
  for (const bad of [
    "", "null", "[]", "{", "CONTROL",
    JSON.stringify(session({ state: "ADMIN" })),
    JSON.stringify(session({ state: "control" })),
    JSON.stringify(session({ card: "" })),
    JSON.stringify(session({ card: 7 })),
    JSON.stringify(session({ reason: "signed in" })),
    JSON.stringify(session({ reason: "nad1.ab.cd" })),
    JSON.stringify(session({ can_sign_in: "yes" })),
    JSON.stringify(session({ expires_in_s: "899" })),
  ]) {
    assert.equal(parseSession(bad), null, bad);
  }
});

test("CONTROL only for a fresh answer, a known reason and a link that allows it (fail closed)", () => {
  assert.equal(hasControl(session(), 0, "HEALTHY"), true);
  assert.equal(hasControl(session(), 0, "DEGRADED"), true);
  assert.equal(hasControl(session(), SESSION_STALE_MS - 1, "HEALTHY"), true);
  // Unknown or late: VIEW ONLY.
  assert.equal(hasControl(null, 0, "HEALTHY"), false, "no answer yet");
  assert.equal(hasControl(session(), SESSION_STALE_MS, "HEALTHY"), false, "answer too old");
  assert.equal(hasControl(session(), Infinity, "HEALTHY"), false);
  assert.equal(hasControl(session(), NaN, "HEALTHY"), false);
  assert.equal(hasControl(session(), -1, "HEALTHY"), false);
  assert.equal(hasControl(session({ reason: "SOMETHING_NEW" }), 0, "HEALTHY"), false, "unknown reason");
  assert.equal(hasControl(viewOnly("NOT_SIGNED_IN"), 0, "HEALTHY"), false);
  // The link: cut off, unknown, or no picture is VIEW ONLY, unless a co-sign grant allows it.
  assert.equal(hasControl(session(), 0, "ISOLATED"), false, "islanding wins over a late answer");
  assert.equal(hasControl(session(), 0, "UNKNOWN"), false);
  assert.equal(hasControl(session(), 0, null), false);
  assert.equal(hasControl(session({ reason: "COSIGN_GRANT" }), 0, "ISOLATED"), true);
  assert.equal(hasControl(session({ reason: "COSIGN_GRANT" }), 0, null), false);
  // Polling is well inside the staleness limit.
  assert.ok(SESSION_POLL_MS * 3 < SESSION_STALE_MS);
});

test("the banner always ends in CONTROL or VIEW ONLY, and defaults to VIEW ONLY", () => {
  for (const link of ["HEALTHY", "DEGRADED", "ISOLATED", "UNKNOWN", null]) {
    assert.match(banner(link, 0).text, /VIEW ONLY$/, String(link));
    assert.match(banner(link, 0, false).text, /VIEW ONLY$/, String(link));
    assert.match(banner(link, 0, true).text, /CONTROL$/, String(link));
  }
  assert.deepEqual(banner("HEALTHY", 0, true), { text: "CONTROL", level: "control" });
  assert.deepEqual(banner("HEALTHY", 0, false), { text: "VIEW ONLY", level: "normal" });
  assert.deepEqual(banner("ISOLATED", 0, true), { text: "ISOLATED · CONTROL", level: "warning" });
  assert.deepEqual(banner("HEALTHY", FEED_LOST_MS, false).text, "NO TRACK FEED · VIEW ONLY");
});

test("the sign-in screen: who, the state, why, and the one button", () => {
  const s = signInScreen(viewOnly("NOT_SIGNED_IN"), 0, "HEALTHY");
  assert.equal(s.title, "CARD SIGN-IN · Test Operator 01 · VIEW ONLY");
  assert.equal(s.lines[0], "Not signed in. Sign in with your card to take control.");
  assert.ok(s.lines.includes("Your card PIN is asked by the card reader, never by this page."));
  assert.deepEqual([s.button, s.enabled, s.control], [true, true, false]);

  const c = signInScreen(session(), 0, "HEALTHY");
  assert.equal(c.title, "Test Operator 01 · CONTROL · 14 min left");
  assert.deepEqual([c.button, c.control, c.lines.length], [false, true, 0]);
  assert.equal(signInScreen(session({ reason: "COSIGN_GRANT", expires_in_s: 600 }), 0, "ISOLATED").title,
    "Test Operator 01 · CONTROL (co-signed) · 10 min left");
});

test("after islanding: no sign-in while cut off; sign in again once the link is back (A-8)", () => {
  const cut = signInScreen(viewOnly("EDGE_ISOLATED", { can_sign_in: false }), 0, "ISOLATED");
  assert.match(cut.lines[0], /cut off from the core/);
  assert.match(cut.lines[0], /never taken from a cache/);
  assert.deepEqual([cut.button, cut.enabled], [true, false], "shown, but cannot be pressed");
  assert.ok(!cut.lines.some((l) => l.includes("PIN")), "no card prompt while sign-in is impossible");
  const back = signInScreen(viewOnly("SIGN_IN_AGAIN"), 0, "HEALTHY");
  assert.match(back.lines[0], /Sign in again with your card/);
  assert.deepEqual([back.button, back.enabled], [true, true]);
  // The node still says CONTROL but the picture says ISOLATED: VIEW ONLY, and it says why.
  const lag = signInScreen(session(), 0, "ISOLATED");
  assert.equal(lag.control, false);
  assert.match(lag.title, /VIEW ONLY$/);
});

test("a failed or revoked card: VIEW ONLY and the reason; an unknown state: VIEW ONLY", () => {
  const revoked = signInScreen(viewOnly("NOT_SIGNED_IN"), 0, "HEALTHY",
    { decision: "DENY", reason: "CREDENTIAL_REVOKED" });
  assert.ok(revoked.lines.includes("Sign-in refused: this card has been revoked."));
  assert.ok(revoked.lines.includes("The picture keeps running whether or not you are signed in."));
  const other = signInScreen(viewOnly("NOT_SIGNED_IN"), 0, "HEALTHY", { decision: "DENY", reason: "POSTURE_X" });
  assert.ok(other.lines.includes("Sign-in refused (POSTURE_X)."));
  const unknown = signInScreen(null, 0, "HEALTHY");
  assert.equal(unknown.title, "CARD SIGN-IN · VIEW ONLY");
  assert.equal(unknown.button, false);
  assert.equal(signInScreen(session(), SESSION_STALE_MS + 1, "HEALTHY").control, false, "stale");
  const odd = signInScreen(viewOnly("SOMETHING_NEW"), 0, "HEALTHY");
  assert.equal(odd.lines[0], "VIEW ONLY (SOMETHING_NEW).");
  const none = signInScreen(viewOnly("NO_SIGN_IN_ON_THIS_NODE", { can_sign_in: false }), 0, "HEALTHY");
  assert.equal(none.button, false);
});

test("the sign-in reply is checked; a malformed reply is a refusal with no detail", () => {
  const ok = parseSignIn(JSON.stringify({ decision: "ALLOW", reason: "SESSION_OPEN", session: session() }));
  assert.deepEqual(ok.attempt, { decision: "ALLOW", reason: "SESSION_OPEN" });
  assert.deepEqual(ok.session, session());
  assert.deepEqual(parseSignIn("not json"), { attempt: { decision: "DENY", reason: "REFUSED" }, session: null });
  const odd = parseSignIn(JSON.stringify({ decision: "allow", reason: "nad1.x.y", session: { state: "CONTROL" } }));
  assert.deepEqual(odd, { attempt: { decision: "DENY", reason: "REFUSED" }, session: null });
});

test("TC-4.1-05 (console side): the page asks for nothing, keeps nothing and sends no body", () => {
  const html = readFileSync("dist/index.html", "utf8");
  assert.match(html, /<aside id="signin" class="signin" aria-label="Card sign-in"/);
  assert.doesNotMatch(html, /<form|<input|password|pin/i, "no PIN or password field anywhere");
  const code = readFileSync("dist/app.js", "utf8");
  assert.equal(SIGNIN_PATH, "/signin");
  assert.match(code, /fetch\("\/session", \{ cache: "no-store"/);
  assert.match(code, /await fetch\(SIGNIN_PATH, \{\s*method: "POST", cache: "no-store", headers: \{ "X-Nexus-Ack": "1" \},?\s*\}\)/);
  assert.doesNotMatch(code, /\bbody:/, "no request carries a body");
  assert.doesNotMatch(code, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
  assert.doesNotMatch(code, /Authorization|Bearer|\btoken\b|nad1\./i, "the page never handles a token");
});
