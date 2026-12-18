// Operator console shell (C-1, #213; FR-4.1, Design Principle 1).
//
// Plain TypeScript and one HTML canvas, no UI framework (Product Owner, 2026-11-25).
//
//   ┌ NEXUS · EDGE ── VIEW ONLY · NO TRACK FEED ───────────── 14:02:07 UTC ┐
//   │                 ·   ·   ·  N  ·   ·   ·                              │
//   │             ·     ╭──────────────────╮     ·                         │
//   │                 ╭─┤    ╭────────╮    ├─╮         range rings, 10 NM  │
//   │             ·   │ │    │   +    │    │ │   ·     north up            │
//   │                 ╰─┤    ╰────────╯    ├─╯                             │
//   │             ·     ╰──────────────────╯     ·                         │
//   └──────────────────────────────────────────────────────────────────────┘
//
// C-2 (#214): live tracks. The page polls GET /tracks on its own node twenty times a second
// over the same mTLS connection, and redraws every animation frame (≥ 10 Hz):
//
//   ◆──  live track: filled, heading line (1 min ahead), squawk and flight level
//   ◇    stale track: hollow, dimmed, labelled STALE (no update for 6 s; dropped at 20 s)
//   ISOLATED · VIEW ONLY   edge cut off from the core; the picture keeps running
//   NO TRACK FEED          no fresh picture for 2 s: every track is drawn as stale
//   R-3: "Aeronautical data out of date — cycle … expired" in caution colour while the node's
//   aerodrome cycle has expired (the data stays in use).
//
// R-6 (#133): airfields on the scope, and "near KDFW" on track labels.
//
//   ⊕ KDFW DFW     operational public or military airport within 60 NM: a ringed cross,
//                  ICAO code (or FAA LID), and the IATA code as a display label only
//   ◆── 1200 FL035 near KDFW   the nearest of those within 10 NM, worked out by the node
//                              from the track's position; the track message is unchanged
//
// Rules this file keeps:
// - Nothing is stored in the browser: no cookies, localStorage, sessionStorage, IndexedDB,
//   Cache API or service worker (test/storage.test.mjs checks the built file). The server also
//   clears site data whenever the console opens.
// - Read-only, with two exceptions. The requests are GET /tracks and, since C-3, one
//   POST /alerts/<id>/ack when the operator clicks an alert ("I've seen it"; Product Owner
//   2026-11-28, option A). Since C-5, GET /session and one POST /signin ("Sign in with card").
//   The node takes the name from the card and audits it. Since C-7, a console served from a
//   core also has the two failover controls (below), shown only to a shift supervisor's card
//   and checked again by the core. Since C-6, three co-sign steps (POST /cosign/request,
//   /approve, /confirm), one button at a time, as the node allows. No other button, form or
//   command exists: no control is offered without a verified session. (C-4's declutter
//   buttons change only what this page draws; they send nothing and keep nothing.)
//
// C-3 (#215): tiered alerts, beside the scope.
//
//   ⬣ WARNING ×1   EDGE-US-SW-04: failover, edge-us-sw-04b took over     ← red, 3 high beeps,
//   ▲ CAUTION ×600 sensor 0/599 report rejected                             again every 4 s
//   ● ADVISORY ×40 aerodrome data expires in 39 days                     ← amber 2 / blue 1 beep
//   ✓ seen by Test Operator 01 (dimmed, still listed; a new alert reopens it)
//
//   Colour is never the only sign: each tier has its own symbol and word. Alike alerts are one
//   line with a count, so a storm never hides a P1 (P1 is always first). ALERTING FAILED in
//   the header when the node says its alert service has stopped (TC-G-14).
//
// C-7 (#378): failover controls, on a console served from a core (an edge's has none).
//
//   ┌ CORE FAILOVER ─────────────────────────────────────────┐
//   │ CORE-B · ACTIVE · SECONDARY                            │
//   │ FAILBACK READY · the primary core has resynced         │
//   │ [ FAIL OVER NOW ]  [ APPROVE FAILBACK ]                │  ← shift supervisor only
//   │ Refused: the primary core is not ready … (PRIMARY_…)   │  ← the core's answer
//   └────────────────────────────────────────────────────────┘
//
//   Everyone sees the state (GET /failover, once a second). Only a shift supervisor's card
//   is shown the two buttons; each is one click, one POST, no confirmation step (as C-3's
//   acknowledgment). The core checks the card's role again, refuses anyone else and audits
//   every request by name. Failback is enabled only while the primary reports itself ready.
// C-6 (#377): the isolated co-sign, bottom left (an edge's console has no failover panel).
//
//   ┌ SUPERVISOR CO-SIGN ─────────────────────────────────────┐
//   │ Cut off from the core: control needs a supervisor on    │
//   │ site to co-sign, for at most 15 minutes.                 │
//   │ 1 ✓ Test Operator 01 asked  2 ✓ Test Supervisor 01 co-signed  3 … operator confirms │
//   │ [ Confirm with your card ]           0:48 left to finish │
//   └──────────────────────────────────────────────────────────┘
//   under the grant:  CONTROL (co-signed by Test Supervisor 01) · 14:59 left   [ Renew … ]
//   ended:            Co-signed control ENDED at 0:00 · VIEW ONLY · a new co-sign is needed
//
//   One card in the reader, one press per step: the operator's card asks, a supervisor's card
//   co-signs (a different person, read on this same console: on site), the operator's card
//   confirms. The node says which one button this card gets; it checks again and audits every
//   step. The countdown runs on the page between answers, and at 0:00 the page shows VIEW ONLY
//   at once, without waiting for the node (fail closed).
// - Every function that does arithmetic is exported and tested without a browser.

/** Default display range: the radius from the node to the edge of the scope, in nautical miles. */
export const RANGE_NM = 60;
/** Distance between range rings, in nautical miles. */
export const RING_STEP_NM = 10;

/** Ring radii in NM: every `step` up to and including `max`. */
export function rings(maxNm: number, stepNm: number): number[] {
  if (!(maxNm > 0) || !(stepNm > 0)) return [];
  const out: number[] = [];
  for (let r = stepNm; r <= maxNm + 1e-9; r += stepNm) out.push(Math.round(r * 1e6) / 1e6);
  return out;
}

/** Pixels per NM so that `rangeNm` fits the shorter side of the scope, with a margin. */
export function pixelsPerNm(widthPx: number, heightPx: number, rangeNm: number): number {
  const radius = Math.max(0, Math.min(widthPx, heightPx) / 2 - 24);
  return rangeNm > 0 ? radius / rangeNm : 0;
}

/** A point `nm` from the centre on true bearing `deg` (north up, clockwise), in canvas pixels. */
export function toScreen(
  cx: number,
  cy: number,
  ppn: number,
  bearingDeg: number,
  nm: number,
): [number, number] {
  const a = (bearingDeg * Math.PI) / 180;
  return [cx + Math.sin(a) * nm * ppn, cy - Math.cos(a) * nm * ppn];
}

/** "HH:MM:SS UTC" for the header clock. */
export function utcClock(d: Date): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} UTC`;
}

/** How often the page asks its node for the air picture (ms): 20 Hz, matching the display frames. */
export const POLL_MS = 50;
/** With no fresh picture for this long, the feed counts as lost and every track is stale. */
export const FEED_LOST_MS = 2_000;
/** Live tracks are moved along their velocity for at most this long between pictures. */
export const MAX_COAST_MS = 5_000;

/** One track as the node sends it: east/north of the node in NM, velocity in knots. */
export interface Track {
  id: string;
  e: number;
  n: number;
  ve_kt: number;
  vn_kt: number;
  age_ms: number;
  alt_ft: number | null;
  squawk: string | null;
  callsign: string | null;
  stale: boolean;
  /** R-6: the nearest airfield within 10 NM (its ICAO code or LID), or null. */
  near: string | null;
  /** C-4: the track's classification; UNKNOWN from a node that does not say. */
  class: Classification;
  /** C-4: every sensor that has updated the track ("sac/sic"); empty from a node that does not say. */
  sources: string[];
  /** FD-3: the track's IFF, shown on its label as evidence; all null from a node that does not say. */
  iff: Iff;
}

/**
 * FD-3 (#470): IFF as the node sends it: the same values as the track message's `iff` block,
 * each null when not received or not valid. Evidence only: it never sets or changes a track's
 * classification (SP-5 Q2), and its words are never FRIENDLY or HOSTILE.
 */
export interface Iff {
  mode1: string | null;
  mode2: string | null;
  mode4: "VALID" | "INVALID" | "NO_REPLY" | null;
  mode5: "AUTHENTICATED" | "NOT_AUTHENTICATED" | "NO_REPLY" | null;
}

export const NO_IFF: Iff = Object.freeze({ mode1: null, mode2: null, mode4: null, mode5: null });
const MODE4 = ["VALID", "INVALID", "NO_REPLY"] as const;
const MODE5 = ["AUTHENTICATED", "NOT_AUTHENTICATED", "NO_REPLY"] as const;

/** FD-3: an `iff` object from the node, or null when anything in it is not a value it may hold. */
export function parseIff(v: unknown): Iff | null {
  if (v === undefined) return NO_IFF;
  if (typeof v !== "object" || v === null) return null;
  const f = v as Record<string, unknown>;
  const code = (x: unknown, digits: number) =>
    x === null || (typeof x === "string" && new RegExp(`^[0-7]{${digits}}$`).test(x));
  const oneOf = (x: unknown, allowed: readonly string[]) =>
    x === null || (typeof x === "string" && allowed.includes(x));
  for (const k of ["mode1", "mode2", "mode4", "mode5"]) if (!(k in f)) return null;
  if (!code(f.mode1, 2) || !code(f.mode2, 4)) return null;
  if (!oneOf(f.mode4, MODE4) || !oneOf(f.mode5, MODE5)) return null;
  return {
    mode1: f.mode1 as string | null,
    mode2: f.mode2 as string | null,
    mode4: f.mode4 as Iff["mode4"],
    mode5: f.mode5 as Iff["mode5"],
  };
}

/** FD-3: the IFF part of a track label, e.g. "M1 73 M2 1234 M4 VALID M5 AUTH"; "" when none. */
export function iffLabel(iff: Iff | undefined): string {
  if (!iff) return "";
  const parts: string[] = [];
  if (iff.mode1) parts.push(`M1 ${iff.mode1}`);
  if (iff.mode2) parts.push(`M2 ${iff.mode2}`);
  if (iff.mode4) parts.push(`M4 ${iff.mode4 === "NO_REPLY" ? "NO REPLY" : iff.mode4}`);
  if (iff.mode5)
    parts.push(
      `M5 ${iff.mode5 === "AUTHENTICATED" ? "AUTH" : iff.mode5 === "NOT_AUTHENTICATED" ? "NOT AUTH" : "NO REPLY"}`,
    );
  return parts.join(" ");
}

/** R-6: one airfield on the map layer, east/north of the node in NM. */
export interface Airfield {
  id: string;
  lid: string;
  /** IATA code: a display label only, never used to find anything. */
  iata: string | null;
  name: string;
  military: boolean;
  e: number;
  n: number;
}

/** R-3: the node's aerodrome data status. Old data stays in use; `caution` says when it is old. */
export interface Aero {
  cycle_effective: string | null;
  cycle_expires: string | null;
  expired: boolean;
  caution: string | null;
}

/** C-3: one line on the alert panel, as the node sends it. */
export interface AlertLine {
  id: number;
  tier: "ADVISORY" | "CAUTION" | "WARNING";
  priority: string | null;
  message: string;
  count: number;
  last_ms: number;
  acknowledged: boolean;
  acked_by: string | null;
  new_since_ack: number;
}

/** C-3: the alert panel: every line, and the count of every alert ever raised. */
export interface Alerts {
  total: number;
  unacknowledged: number;
  lines: AlertLine[];
}

/** One air picture: the node's link state, its tracks and its aerodrome data status. */
export interface Frame {
  frame_ms: number;
  picture_ms: number | null;
  link: "HEALTHY" | "DEGRADED" | "ISOLATED" | "UNKNOWN";
  tracks: Track[];
  /** null when the node has no aerodrome data set up at all. */
  aero: Aero | null;
  /** R-6: the airfields on the map layer (none before the node holds aerodrome data). */
  airfields: Airfield[];
  /** OP-1: the node's mode; null from a node that does not say. */
  mode: "OPERATIONAL" | "TRAINING" | null;
  /** C-3: OK or FAILED; null from a node without alerting. */
  alerting: "OK" | "FAILED" | null;
  alerts: Alerts | null;
  /** LF-2: each sensor feed's health (empty from a node that does not report it). */
  feeds: FeedHealth[];
}

/** LF-2: one sensor feed. `status` is OK, FEED_LATE or FEED_THIN. */
export interface FeedHealth {
  sensor: string;
  status: "OK" | "FEED_LATE" | "FEED_THIN";
  delay_ms: number | null;
}

const FEED_STATUS = ["OK", "FEED_LATE", "FEED_THIN"];

/** LF-2: the feeds part of a frame; anything malformed refuses the whole frame. */
function parseFeeds(v: unknown): FeedHealth[] | undefined {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) return undefined;
  const out: FeedHealth[] = [];
  for (const x of v) {
    if (typeof x !== "object" || x === null) return undefined;
    const f = x as Record<string, unknown>;
    if (typeof f.sensor !== "string" || typeof f.status !== "string") return undefined;
    if (!FEED_STATUS.includes(f.status)) return undefined;
    if (f.delay_ms !== null && f.delay_ms !== undefined && typeof f.delay_ms !== "number") return undefined;
    out.push({ sensor: f.sensor, status: f.status as FeedHealth["status"],
               delay_ms: typeof f.delay_ms === "number" ? f.delay_ms : null });
  }
  return out;
}

/** LF-2: the header line when any feed is late or thin, else null. Text, never colour alone. */
export function feedNotice(frame: Frame | null): string | null {
  const bad = (frame?.feeds ?? []).filter((f) => f.status !== "OK");
  if (bad.length === 0) return null;
  const what = bad.map((f) =>
    f.status === "FEED_LATE"
      ? `${f.sensor} LATE${f.delay_ms !== null ? ` ${(f.delay_ms / 1000).toFixed(1)} s` : ""}`
      : `${f.sensor} THIN`);
  return `SENSOR FEED ${what.join(" · ")}`;
}

const TIERS = ["ADVISORY", "CAUTION", "WARNING"];

/** C-3: the alert part of a frame. Anything malformed refuses the whole frame. */
function parseAlerts(v: unknown): Alerts | null | undefined {
  if (v === undefined || v === null) return null;
  if (typeof v !== "object") return undefined;
  const a = v as Record<string, unknown>;
  if (!num(a.total) || !num(a.unacknowledged) || !Array.isArray(a.lines)) return undefined;
  const lines: AlertLine[] = [];
  for (const x of a.lines as unknown[]) {
    if (typeof x !== "object" || x === null) return undefined;
    const r = x as Record<string, unknown>;
    if (!num(r.id) || typeof r.tier !== "string" || !TIERS.includes(r.tier)) return undefined;
    if (!strOrNull(r.priority) || typeof r.message !== "string" || !num(r.count)) return undefined;
    if (!num(r.last_ms) || typeof r.acknowledged !== "boolean" || !strOrNull(r.acked_by))
      return undefined;
    if (!num(r.new_since_ack)) return undefined;
    lines.push({
      id: r.id, tier: r.tier as AlertLine["tier"], priority: r.priority, message: r.message,
      count: r.count, last_ms: r.last_ms, acknowledged: r.acknowledged, acked_by: r.acked_by,
      new_since_ack: r.new_since_ack,
    });
  }
  return { total: a.total, unacknowledged: a.unacknowledged, lines };
}

const LINKS = ["HEALTHY", "DEGRADED", "ISOLATED", "UNKNOWN"];
const num = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);
const strOrNull = (v: unknown): v is string | null => v === null || typeof v === "string";

/** Checks a picture from the network. Anything malformed is refused whole (null), never guessed. */
export function parseFrame(text: string): Frame | null {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof v !== "object" || v === null) return null;
  const f = v as Record<string, unknown>;
  if (!num(f.frame_ms) || !(f.picture_ms === null || num(f.picture_ms))) return null;
  if (typeof f.link !== "string" || !LINKS.includes(f.link)) return null;
  if (!Array.isArray(f.tracks)) return null;
  const tracks: Track[] = [];
  for (const t of f.tracks as unknown[]) {
    if (typeof t !== "object" || t === null) return null;
    const r = t as Record<string, unknown>;
    if (typeof r.id !== "string" || !num(r.e) || !num(r.n) || !num(r.ve_kt) || !num(r.vn_kt))
      return null;
    if (!num(r.age_ms) || !(r.alt_ft === null || num(r.alt_ft))) return null;
    if (!strOrNull(r.squawk) || !strOrNull(r.callsign) || typeof r.stale !== "boolean") return null;
    const near = r.near === undefined ? null : r.near;
    if (!strOrNull(near)) return null;
    // C-4: a node that does not say is UNKNOWN (never hidden); a value outside the four is
    // refused with the frame, as anything else malformed is.
    const cls = r.class === undefined ? "UNKNOWN" : r.class;
    if (typeof cls !== "string" || !(CLASSES as readonly string[]).includes(cls)) return null;
    const sources = r.sources === undefined ? [] : r.sources;
    if (!Array.isArray(sources) || !sources.every((x) => typeof x === "string")) return null;
    // FD-3: a node that does not say sends no IFF (all null); anything malformed refuses the frame.
    const iff = parseIff(r.iff);
    if (iff === null) return null;
    tracks.push({
      id: r.id, e: r.e, n: r.n, ve_kt: r.ve_kt, vn_kt: r.vn_kt, age_ms: r.age_ms,
      alt_ft: r.alt_ft, squawk: r.squawk, callsign: r.callsign, stale: r.stale, near,
      class: cls as Classification, sources: [...(sources as string[])], iff,
    });
  }
  const airfields: Airfield[] = [];
  if (f.airfields !== undefined) {
    if (!Array.isArray(f.airfields)) return null;
    for (const a of f.airfields as unknown[]) {
      if (typeof a !== "object" || a === null) return null;
      const r = a as Record<string, unknown>;
      if (typeof r.id !== "string" || typeof r.lid !== "string" || !strOrNull(r.iata)) return null;
      if (typeof r.name !== "string" || typeof r.military !== "boolean" || !num(r.e) || !num(r.n))
        return null;
      airfields.push({ id: r.id, lid: r.lid, iata: r.iata, name: r.name, military: r.military, e: r.e, n: r.n });
    }
  }
  let aero: Aero | null = null;
  if (f.aero !== undefined && f.aero !== null) {
    if (typeof f.aero !== "object") return null;
    const a = f.aero as Record<string, unknown>;
    if (!strOrNull(a.cycle_effective) || !strOrNull(a.cycle_expires)) return null;
    if (typeof a.expired !== "boolean" || !strOrNull(a.caution)) return null;
    aero = {
      cycle_effective: a.cycle_effective, cycle_expires: a.cycle_expires,
      expired: a.expired, caution: a.caution,
    };
  }
  let mode: Frame["mode"] = null;
  if (f.mode !== undefined) {
    if (f.mode !== "OPERATIONAL" && f.mode !== "TRAINING") return null;
    mode = f.mode;
  }
  let alerting: Frame["alerting"] = null;
  if (f.alerting !== undefined) {
    if (f.alerting !== "OK" && f.alerting !== "FAILED") return null;
    alerting = f.alerting;
  }
  const alerts = parseAlerts(f.alerts);
  if (alerts === undefined) return null;
  const feeds = parseFeeds(f.feeds);
  if (feeds === undefined) return null;
  return {
    frame_ms: f.frame_ms, picture_ms: f.picture_ms, link: f.link as Frame["link"], tracks, aero,
    airfields, mode, alerting, alerts, feeds,
  };
}

/** C-3: how each tier looks and sounds. Colour is never the only sign. */
export interface TierStyle {
  symbol: string;
  word: string;
  cls: "advisory" | "caution" | "warning";
  beeps: number;
  freqHz: number;
  /** Repeat the beeps this often while any line of this tier is unacknowledged (0: once). */
  repeatMs: number;
}

export function tierStyle(tier: AlertLine["tier"]): TierStyle {
  switch (tier) {
    case "WARNING":
      return { symbol: "⬣", word: "WARNING", cls: "warning", beeps: 3, freqHz: 1_320, repeatMs: 4_000 };
    case "CAUTION":
      return { symbol: "▲", word: "CAUTION", cls: "caution", beeps: 2, freqHz: 880, repeatMs: 0 };
    default:
      return { symbol: "●", word: "ADVISORY", cls: "advisory", beeps: 1, freqHz: 520, repeatMs: 0 };
  }
}

/** C-3: one line's text: symbol, word, P1, count, message; then who saw it. */
export function alertText(a: AlertLine): { head: string; seen: string | null } {
  const st = tierStyle(a.tier);
  const p1 = a.priority === "P1" ? " P1" : "";
  const head = `${st.symbol} ${st.word}${p1} ×${a.count}  ${a.message}`;
  if (a.acknowledged && a.acked_by) return { head, seen: `✓ seen by ${a.acked_by}` };
  if (a.acked_by && a.new_since_ack > 0)
    return { head, seen: `${a.new_since_ack} new since seen by ${a.acked_by}` };
  return { head, seen: null };
}

/** C-3: the header notice when alerting itself has failed (TC-G-14), else null. */
export function alertingNotice(frame: Frame | null): string | null {
  return frame?.alerting === "FAILED" ? "ALERTING FAILED · alerts may not be shown" : null;
}

/** C-3: the path one click sends. */
export function ackPath(id: number): string {
  return `/alerts/${Math.trunc(id)}/ack`;
}

/** C-7: the core's failover state, as GET /failover sends it. */
export interface FailoverState {
  core: string;
  role: string;
  primary: boolean;
  /** The card holder is a shift supervisor: the controls are shown. */
  may_act: boolean;
  fail_over_now: boolean;
  /** The restored primary reports itself resynced (CORE-5 core_failback_ready). */
  failback_ready: boolean;
  failback: boolean;
  failback_blocked: string | null;
}

/** C-7: GET /failover's body, or null if anything is missing or malformed. */
export function parseFailover(text: string): FailoverState | null {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof v !== "object" || v === null) return null;
  const f = v as Record<string, unknown>;
  const bools = ["primary", "may_act", "fail_over_now", "failback_ready", "failback"];
  if (typeof f.core !== "string" || typeof f.role !== "string") return null;
  if (!bools.every((k) => typeof f[k] === "boolean")) return null;
  if (f.failback_blocked !== null && typeof f.failback_blocked !== "string") return null;
  return {
    core: f.core, role: f.role, primary: f.primary as boolean, may_act: f.may_act as boolean,
    fail_over_now: f.fail_over_now as boolean, failback_ready: f.failback_ready as boolean,
    failback: f.failback as boolean, failback_blocked: f.failback_blocked as string | null,
  };
}

/** C-7: the two controls' paths (POST, the console's header, no body). */
export const FAILOVER_PATHS = { now: "/failover/now", failback: "/failover/failback" } as const;

const REASONS: Record<string, string> = {
  NOT_SUPERVISOR: "only a shift supervisor may do this",
  NOT_ACTIVE: "this core is not the active core",
  ALREADY_ON_PRIMARY: "traffic is already on the primary core",
  PRIMARY_NOT_RESYNCED: "the primary core is not ready: its copy is not complete",
  FAILBACK_IN_PROGRESS: "a failback is already under way",
  HANDOVER_IN_PROGRESS: "a hand-over is already under way",
  NO_OTHER_CORE: "the other core is not running",
  NO_DECISION: "the core did not answer in time",
};

/** C-7: a reason code from the core in plain words, with the code itself. */
export function reasonText(code: string): string {
  return `${REASONS[code] ?? "refused by the core"} (${code})`;
}

/** C-7: what the panel shows for `s` (null: the state could not be read). */
export function failoverView(s: FailoverState | null): {
  status: string; failback: string; controls: boolean; nowEnabled: boolean; failbackEnabled: boolean;
} {
  if (!s) {
    return {
      status: "FAILOVER STATE UNAVAILABLE", failback: "", controls: false,
      nowEnabled: false, failbackEnabled: false,
    };
  }
  const status = `${s.core} · ${s.role} · ${s.primary ? "PRIMARY" : "SECONDARY"}`;
  let failback: string;
  if (s.failback_ready) failback = "FAILBACK READY · the primary core has resynced";
  else if (s.failback_blocked) failback = `Failback not available: ${reasonText(s.failback_blocked)}`;
  else failback = "Failback available";
  return {
    status, failback, controls: s.may_act,
    nowEnabled: s.may_act && s.fail_over_now,
    failbackEnabled: s.may_act && s.failback,
  };
}

/** C-7: the line shown after one click, from the core's reply. */
export function actionResult(httpStatus: number, body: string): string {
  let r: Record<string, unknown> = {};
  try {
    const v: unknown = JSON.parse(body);
    if (typeof v === "object" && v !== null) r = v as Record<string, unknown>;
  } catch {
    // Not the core's answer (e.g. refused before it): said below.
  }
  const what = r.action === "FAILBACK" ? "Failback" : "Fail over now";
  if (httpStatus === 200 && r.decision === "ALLOW") {
    return `Accepted: ${what}, by ${typeof r.by === "string" ? r.by : "you"}`;
  }
  if (r.decision === "DENY" && typeof r.reason === "string") {
    return `Refused: ${reasonText(r.reason)}`;
  }
  return `Not done: the console's request was refused (HTTP ${httpStatus})`;
}

/**
 * C-3: which tier to sound now, loudest first, or null. A tier sounds when one of its lines is
 * new or has new alerts since the last frame heard (`heard`: id → count), and a Warning repeats
 * every `repeatMs` while any Warning line is unacknowledged. `lastWarnMs` is when it last did.
 */
export function soundDue(
  lines: AlertLine[],
  heard: Map<number, number>,
  nowMs: number,
  lastWarnMs: number,
): AlertLine["tier"] | null {
  let due: AlertLine["tier"] | null = null;
  const rank = (t: AlertLine["tier"]) => TIERS.indexOf(t);
  for (const l of lines) {
    if (l.acknowledged) continue;
    const fresh = (heard.get(l.id) ?? 0) < l.count;
    const repeat = l.tier === "WARNING" && nowMs - lastWarnMs >= tierStyle("WARNING").repeatMs;
    if ((fresh || repeat) && (due === null || rank(l.tier) > rank(due))) due = l.tier;
  }
  return due;
}

/** R-3: the Caution line for the header, or null when the aerodrome data is current. */
export function aeroNotice(frame: Frame | null): string | null {
  return frame?.aero?.caution ?? null;
}

/** Is this track drawn as stale? Yes if the node says so, or if the feed itself is lost. */
export function isStale(t: Track, feedAgeMs: number): boolean {
  return t.stale || feedAgeMs >= FEED_LOST_MS;
}

/** Where to draw a track `sinceMs` after its picture arrived. Live tracks move along their
 *  velocity (capped); stale ones stay where they were last seen. */
export function position(t: Track, sinceMs: number, stale: boolean): [number, number] {
  if (stale) return [t.e, t.n];
  const dt = Math.min(Math.max(0, t.age_ms + sinceMs), MAX_COAST_MS) / 3_600_000;
  return [t.e + t.ve_kt * dt, t.n + t.vn_kt * dt];
}

/** Flight level text: "FL035" from 3,500 ft, "FL---" when the altitude is unknown. */
export function flightLevel(altFt: number | null): string {
  if (altFt === null) return "FL---";
  const fl = Math.max(0, Math.round(altFt / 100));
  return `FL${String(fl).padStart(3, "0")}`;
}

/**
 * The track label: squawk (or callsign), flight level, IFF as evidence (FD-3), "near KDFW"
 * (R-6), STALE when it is.
 */
export function label(t: Track, stale: boolean, training = false): string {
  const who = t.squawk ?? t.callsign ?? "----";
  const iff = iffLabel(t.iff);
  const near = t.near ? ` near ${t.near}` : "";
  // OP-1: a training node marks every track, so no one mistakes it for the live picture.
  return `${training ? "TRAINING · " : ""}${who} ${flightLevel(t.alt_ft)}${iff ? ` ${iff}` : ""}${near}${stale ? " STALE" : ""}`;
}

/** OP-1: the header notice for a training node, else null. */
export function modeNotice(frame: Frame | null): string | null {
  return frame?.mode === "TRAINING" ? "TRAINING · simulated traffic, not the live picture" : null;
}

/** R-6: an airfield's label: its code, then the IATA code when it adds something. */
export function airfieldLabel(a: Airfield): string {
  return a.iata && a.iata !== a.id ? `${a.id} ${a.iata}` : a.id;
}

/** R-6: draws each airfield as a ringed cross with its label; returns how many it drew. */
export function drawAirfields(
  g: Pen,
  airfields: Airfield[],
  cx: number,
  cy: number,
  ppn: number,
  color: string,
): number {
  g.font = "11px system-ui, sans-serif";
  g.textAlign = "left";
  g.textBaseline = "middle";
  g.lineWidth = 1;
  g.strokeStyle = color;
  g.fillStyle = color;
  g.setLineDash([]);
  for (const a of airfields) {
    const x = cx + a.e * ppn;
    const y = cy - a.n * ppn;
    g.beginPath();
    // A ring drawn as an octagon (the Pen has no arc), with a cross through it.
    for (let k = 0; k <= 8; k++) {
      const ang = (k * Math.PI) / 4;
      const px = x + 5 * Math.cos(ang);
      const py = y + 5 * Math.sin(ang);
      if (k === 0) g.moveTo(px, py);
      else g.lineTo(px, py);
    }
    g.moveTo(x - 7, y);
    g.lineTo(x + 7, y);
    g.moveTo(x, y - 7);
    g.lineTo(x, y + 7);
    g.stroke();
    g.fillText(airfieldLabel(a), x + 9, y + 9);
  }
  return airfields.length;
}

/** The banner: always ends in CONTROL or VIEW ONLY (C-5); the link state and a lost feed come
 *  first, so the operator sees them at once. `control` is {@link hasControl}; it defaults to
 *  false, so anything that does not ask gets VIEW ONLY. */
export function banner(
  link: Frame["link"] | null,
  feedAgeMs: number,
  control = false,
): { text: string; level: "normal" | "caution" | "warning" | "control" } {
  const word = control ? "CONTROL" : "VIEW ONLY";
  if (link === null || feedAgeMs >= FEED_LOST_MS) return { text: `NO TRACK FEED · ${word}`, level: "warning" };
  switch (link) {
    case "ISOLATED":
      return { text: `ISOLATED · ${word}`, level: "warning" };
    case "DEGRADED":
      return { text: `LINK DEGRADED · ${word}`, level: "caution" };
    case "UNKNOWN":
      return { text: `LINK UNKNOWN · ${word}`, level: "caution" };
    default:
      return { text: word, level: control ? "control" : "normal" };
  }
}

// C-5 (#376): card sign-in and session state.
//
//   ┌ NEXUS · EDGE ── CONTROL ─────────────────────────────── 14:02:07 UTC ┐
//   │ ┌ CARD SIGN-IN ─────────────────────────┐                             │
//   │ │ Test Operator 01 · VIEW ONLY          │   (the scope keeps running  │
//   │ │ Not signed in. Sign in with your card │    beside it: seeing never  │
//   │ │ to take control.                      │    waits for a login)       │
//   │ │ [ Sign in with card ]                 │                             │
//   │ │ Your card PIN is asked by the card    │                             │
//   │ │ reader, never by this page.           │                             │
//   │ └───────────────────────────────────────┘                             │
//
// The page asks its node for this card holder's state (GET /session) four times a second. The
// node keeps the session; the page keeps only the last answer, in memory, and shows CONTROL
// only while that answer is fresh, says CONTROL for a known reason, and the link allows it.
// Anything missing, late, malformed or unknown is VIEW ONLY (fail closed).

/** How often the page asks for the session state (ms). */
export const SESSION_POLL_MS = 250;
/** An answer older than this counts for nothing: VIEW ONLY until the node answers again. */
export const SESSION_STALE_MS = 1_000;
/** The one sign-in request (POST, the console's header, no body). */
export const SIGNIN_PATH = "/signin";

/** C-5: a card holder's session as the node sends it. Never a token. */
export interface Session {
  card: string;
  state: "CONTROL" | "VIEW_ONLY";
  reason: string;
  can_sign_in: boolean;
  expires_in_s: number | null;
}

const CODE = /^[A-Z_]{1,40}$/;

/** Checks a session answer. Anything malformed is refused whole (null): VIEW ONLY. */
export function parseSession(text: string): Session | null {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof v !== "object" || v === null) return null;
  const s = v as Record<string, unknown>;
  if (typeof s.card !== "string" || s.card.length === 0) return null;
  if (s.state !== "CONTROL" && s.state !== "VIEW_ONLY") return null;
  if (typeof s.reason !== "string" || !CODE.test(s.reason)) return null;
  if (typeof s.can_sign_in !== "boolean") return null;
  if (!(s.expires_in_s === null || num(s.expires_in_s))) return null;
  return {
    card: s.card, state: s.state, reason: s.reason, can_sign_in: s.can_sign_in,
    expires_in_s: s.expires_in_s,
  };
}

/** C-5: CONTROL is shown only when all of these hold; otherwise VIEW ONLY.
 *  - the node's answer is no older than {@link SESSION_STALE_MS}
 *  - it says CONTROL, for a reason the console knows: signed in, or an isolated co-sign grant
 *  - the picture is live and its link allows it: connected (healthy or degraded), or cut off
 *    only under a co-sign grant. An unknown link, or no picture, is VIEW ONLY. */
export function hasControl(s: Session | null, ageMs: number, link: Frame["link"] | null): boolean {
  if (s === null || !(ageMs >= 0 && ageMs < SESSION_STALE_MS)) return false;
  if (s.state !== "CONTROL") return false;
  // C-6: control ends on the page the moment its countdown does, without waiting for the node.
  if (s.expires_in_s !== null && ageMs >= s.expires_in_s * 1000) return false;
  if (s.reason === "SIGNED_IN") return link === "HEALTHY" || link === "DEGRADED";
  if (s.reason === "COSIGN_GRANT") return link === "HEALTHY" || link === "DEGRADED" || link === "ISOLATED";
  return false;
}

/** C-5: what each VIEW ONLY reason means, in plain words. */
const WHY: Record<string, string> = {
  NOT_SIGNED_IN: "Not signed in. Sign in with your card to take control.",
  SIGN_IN_AGAIN: "The link to the core is back. Sign in again with your card to regain control.",
  EDGE_ISOLATED:
    "This site is cut off from the core. Sign-in waits for the link: a login is never taken from a cache. Control while cut off needs a supervisor co-sign.",
  TOKEN_EXPIRED: "Your sign-in has run its 15 minutes. Sign in again with your card.",
  GRANT_EXPIRED: "The co-signed control period has ended.",
  AUDIT_LOG_UNAVAILABLE: "The security log cannot be written, so no control until it can.",
  NO_SIGN_IN_ON_THIS_NODE: "Sign-in is not offered on this console.",
};

/** C-5: why a sign-in was refused, in plain words. */
const REFUSED: Record<string, string> = {
  NO_CACHED_LOGIN: "Sign-in refused: the site is cut off from the core, and a login is never taken from a cache.",
  CREDENTIAL_REVOKED: "Sign-in refused: this card has been revoked.",
  SIGN_IN_NOT_NEW: "Sign-in refused: it was not a new sign-in. Try again.",
};

/** C-5: the last sign-in attempt from this page (memory only, gone with the page). */
export interface Attempt {
  decision: "ALLOW" | "DENY";
  reason: string;
}

/** C-5: the sign-in reply, checked. Anything malformed: refused, with no detail. */
export function parseSignIn(text: string): { attempt: Attempt; session: Session | null } {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return { attempt: { decision: "DENY", reason: "REFUSED" }, session: null };
  }
  const r = (typeof v === "object" && v !== null ? v : {}) as Record<string, unknown>;
  const decision = r.decision === "ALLOW" ? "ALLOW" : "DENY";
  const reason = typeof r.reason === "string" && CODE.test(r.reason) ? r.reason : "REFUSED";
  const session = r.session === undefined ? null : parseSession(JSON.stringify(r.session));
  return { attempt: { decision, reason }, session };
}

/** C-5: the sign-in screen's content. Text only; the page builds it with textContent. */
export function signInScreen(
  s: Session | null,
  ageMs: number,
  link: Frame["link"] | null,
  last: Attempt | null = null,
): { title: string; lines: string[]; button: boolean; enabled: boolean; control: boolean } {
  const control = hasControl(s, ageMs, link);
  const pin = "Your card PIN is asked by the card reader, never by this page.";
  if (s === null || !(ageMs >= 0 && ageMs < SESSION_STALE_MS)) {
    return {
      title: "CARD SIGN-IN · VIEW ONLY",
      lines: ["Session state unknown: VIEW ONLY until the node answers. The picture keeps running."],
      button: false, enabled: false, control: false,
    };
  }
  if (control) {
    const left = s.expires_in_s === null ? "" : ` · ${Math.max(0, Math.floor(s.expires_in_s / 60))} min left`;
    const how = s.reason === "COSIGN_GRANT" ? " (co-signed)" : "";
    return {
      title: `${s.card} · CONTROL${how}${left}`, lines: [], button: false, enabled: false, control: true,
    };
  }
  const why = s.state === "CONTROL"
    ? "Control is not confirmed for this link state: VIEW ONLY."
    : WHY[s.reason] ?? `VIEW ONLY (${s.reason}).`;
  const lines = [why];
  if (last && last.decision === "DENY") lines.push(REFUSED[last.reason] ?? `Sign-in refused (${last.reason}).`);
  lines.push("The picture keeps running whether or not you are signed in.");
  if (s.can_sign_in) lines.push(pin);
  return {
    title: `CARD SIGN-IN · ${s.card} · VIEW ONLY`, lines,
    button: s.reason !== "NO_SIGN_IN_ON_THIS_NODE", enabled: s.can_sign_in, control: false,
  };
}

// C-6 (#377): the isolated co-sign from the console. Pure functions; drawn by renderCoSign.

/** C-6: the three co-sign steps (POST, the console's header, no body). */
export const COSIGN_PATHS = {
  REQUEST: "/cosign/request",
  APPROVE: "/cosign/approve",
  CONFIRM: "/cosign/confirm",
} as const;
/** C-6: under this many seconds left, the panel asks for renewal in the caution colour. */
export const RENEW_SOON_S = 180;

/** C-6: the co-sign as the node sends it with the session (names from verified cards). */
export interface CoSign {
  step: "NONE" | "WAITING_FOR_SUPERVISOR" | "WAITING_FOR_OPERATOR";
  operator: string | null;
  supervisor: string | null;
  step_expires_in_s: number | null;
  may: "NONE" | "REQUEST" | "APPROVE" | "CONFIRM";
  last: "GRANTED" | "RENEWED" | "EXPIRED" | "LAPSED" | "REFUSED" | null;
  last_reason: string | null;
  last_operator: string | null;
  last_supervisor: string | null;
}

const NAME = /^[^\u0000-\u001f<>]{1,64}$/;
const COSIGN_STEPS = ["NONE", "WAITING_FOR_SUPERVISOR", "WAITING_FOR_OPERATOR"] as const;
const COSIGN_MAY = ["NONE", "REQUEST", "APPROVE", "CONFIRM"] as const;
const COSIGN_LAST = ["GRANTED", "RENEWED", "EXPIRED", "LAPSED", "REFUSED"] as const;

function oneOf<T extends string>(v: unknown, ok: readonly T[]): T | undefined {
  return ok.find((k) => k === v);
}

/** C-6: the `cosign` part of a session answer (or of a step's reply's session). `null`: no
 *  co-sign to show (connected, or nothing from the node). Anything malformed: `null` too, so no
 *  button is offered (fail closed). */
export function parseCoSign(text: string): CoSign | null {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof v !== "object" || v === null) return null;
  const c = (v as Record<string, unknown>).cosign;
  if (typeof c !== "object" || c === null) return null;
  const o = c as Record<string, unknown>;
  const name = (x: unknown): string | null | undefined =>
    x === null ? null : typeof x === "string" && NAME.test(x) ? x : undefined;
  const step = oneOf(o.step, COSIGN_STEPS);
  const may = oneOf(o.may, COSIGN_MAY);
  const last = o.last === null ? null : oneOf(o.last, COSIGN_LAST);
  const reason = o.last_reason === null ? null
    : typeof o.last_reason === "string" && CODE.test(o.last_reason) ? o.last_reason : undefined;
  const left = o.step_expires_in_s === null ? null : num(o.step_expires_in_s) ? o.step_expires_in_s : undefined;
  const [operator, supervisor] = [name(o.operator), name(o.supervisor)];
  const [lastOp, lastSup] = [name(o.last_operator), name(o.last_supervisor)];
  if (step === undefined || may === undefined || last === undefined || reason === undefined) return null;
  if (left === undefined || operator === undefined || supervisor === undefined) return null;
  if (lastOp === undefined || lastSup === undefined) return null;
  return {
    step, operator, supervisor, step_expires_in_s: left, may, last, last_reason: reason,
    last_operator: lastOp, last_supervisor: lastSup,
  };
}

/** C-6: a countdown as m:ss, never below 0:00. */
export function countdown(seconds: number): string {
  const s = Math.max(0, Math.ceil(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/** C-6: why a co-sign step was refused, in plain words. */
const COSIGN_REFUSED: Record<string, string> = {
  SAME_PERSON: "Refused: the co-sign must come from a different person. One person cannot ask and co-sign.",
  COSIGNER_NOT_SUPERVISOR: "Refused: this card is not a supervisor's.",
  NO_SESSION: "Refused: only an operator signed in on this console before the cut can ask.",
  NO_COSIGN_REQUEST: "Refused: there is no open request to co-sign (it may have lapsed).",
  COSIGN_IN_PROGRESS: "Refused: another operator's request is open. Wait for it to finish or lapse.",
  NOT_THE_REQUESTING_OPERATOR: "Refused: only the operator who asked confirms, with their own card.",
  ALREADY_COSIGNED: "Refused: this request is already co-signed.",
  CARD_DID_NOT_SIGN: "Refused: the card in the reader did not sign.",
  CARD_CERT_REVOKED: "Refused: this card has been revoked.",
  CARD_CERT_EXPIRED: "Refused: this card has expired.",
  AUDIT_LOG_UNAVAILABLE: "Refused: the security log cannot be written, so no control until it can.",
  EDGE_CONNECTED: "Not needed: the link to the core is back. Sign in again instead.",
  COSIGN_STEP_LAPSED: "The request was not finished within 60 seconds and has lapsed.",
};

/** C-6: what the co-sign panel shows. Text and at most one button, chosen by the node. */
export interface CoSignScreen {
  title: string;
  lines: string[];
  /** The one step this card may take, or null. */
  button: { text: string; path: string } | null;
  /** A countdown shown large (the grant's, or the open request's). */
  clock: string | null;
  level: "control" | "caution" | "warning" | "normal";
}

/** C-6: the co-sign panel for the session `s` (answer `ageMs` old) and its co-sign `c`.
 *  `null`: nothing to show (connected, or no answer: the sign-in panel already says why). */
export function coSignScreen(
  s: Session | null, c: CoSign | null, ageMs: number, link: Frame["link"] | null,
  last: Attempt | null = null,
): CoSignScreen | null {
  if (s === null || c === null || !(ageMs >= 0 && ageMs < SESSION_STALE_MS)) return null;
  const control = hasControl(s, ageMs, link) && s.reason === "COSIGN_GRANT";
  const left = control && s.expires_in_s !== null ? s.expires_in_s - ageMs / 1000 : null;
  const stepLeft = c.step_expires_in_s === null ? null : c.step_expires_in_s - ageMs / 1000;
  const lines: string[] = [];
  let title = "SUPERVISOR CO-SIGN · VIEW ONLY";
  let clock: string | null = null;
  let level: CoSignScreen["level"] = "caution";
  if (control && left !== null) {
    const by = c.last_supervisor ? ` by ${c.last_supervisor}` : "";
    title = `${s.card} · CONTROL (co-signed${by})`;
    clock = `${countdown(left)} left`;
    level = left <= RENEW_SOON_S ? "caution" : "control";
    lines.push(left <= RENEW_SOON_S
      ? "Renew now: control ends at 0:00 and the console returns to VIEW ONLY."
      : "Control ends at 0:00 and the console returns to VIEW ONLY. Renewing is a new co-sign.");
  } else if (c.last === "EXPIRED") {
    title = "CO-SIGNED CONTROL ENDED · VIEW ONLY";
    clock = "0:00";
    level = "warning";
    lines.push("The co-signed control period has ended. A new co-sign is needed for control.");
  } else {
    lines.push("Cut off from the core: control needs a supervisor on site to co-sign, for at most 15 minutes.");
  }
  if (c.step !== "NONE") {
    const who = c.operator ?? "the operator";
    lines.push(c.step === "WAITING_FOR_SUPERVISOR"
      ? `1 ✓ ${who} asked · 2 … a supervisor's card co-signs · 3 … ${who} confirms`
      : `1 ✓ ${who} asked · 2 ✓ ${c.supervisor ?? "a supervisor"} co-signed · 3 … ${who} confirms`);
    if (stepLeft !== null) lines.push(`${countdown(stepLeft)} left to finish, or the request lapses.`);
  }
  if (c.last === "LAPSED" || c.last === "REFUSED") {
    lines.push(COSIGN_REFUSED[c.last_reason ?? ""] ?? `The last co-sign was refused (${c.last_reason ?? "REFUSED"}).`);
  }
  if (last && last.decision === "DENY") {
    lines.push(COSIGN_REFUSED[last.reason] ?? `Refused (${last.reason}).`);
  }
  const renew = control ? "Renew: ask a supervisor to co-sign" : "Ask a supervisor to co-sign";
  const button = c.may === "REQUEST" ? { text: renew, path: COSIGN_PATHS.REQUEST }
    : c.may === "APPROVE" ? { text: `Co-sign for ${c.operator ?? "the operator"} with your card`, path: COSIGN_PATHS.APPROVE }
      : c.may === "CONFIRM" ? { text: "Confirm with your card", path: COSIGN_PATHS.CONFIRM }
        : null;
  if (c.step === "WAITING_FOR_SUPERVISOR" && c.may !== "APPROVE") {
    lines.push("Supervisor: put your card in the reader to co-sign. The same person cannot co-sign.");
  }
  if (c.step === "WAITING_FOR_OPERATOR" && c.may !== "CONFIRM") {
    lines.push(`${c.operator ?? "The operator"}: put your card back in the reader to confirm.`);
  }
  return { title, lines, button, clock, level };
}

/** Counts events in the last second, for the redraw and feed rates shown in the header. */
export class RateMeter {
  private times: number[] = [];
  tick(nowMs: number): void {
    this.times.push(nowMs);
    while (this.times.length > 0 && (this.times[0] ?? 0) <= nowMs - 1_000) this.times.shift();
  }
  hz(nowMs: number): number {
    return this.times.filter((t) => t > nowMs - 1_000).length;
  }
}

interface Theme {
  bg: string;
  text: string;
  textDim: string;
  grid: string;
  accent: string;
}

/** The minimal 2D drawing surface the track layer needs (a canvas context, or a test fake). */
export interface Pen {
  fillStyle: string | CanvasGradient | CanvasPattern;
  strokeStyle: string | CanvasGradient | CanvasPattern;
  lineWidth: number;
  font: string;
  textAlign: CanvasTextAlign;
  textBaseline: CanvasTextBaseline;
  beginPath(): void;
  moveTo(x: number, y: number): void;
  lineTo(x: number, y: number): void;
  closePath(): void;
  fill(): void;
  stroke(): void;
  fillText(text: string, x: number, y: number): void;
  setLineDash(segments: number[]): void;
}

/** Draws every track: live filled with a heading line, stale hollow and dimmed. */
export function drawTracks(
  g: Pen,
  tracks: Track[],
  cx: number,
  cy: number,
  ppn: number,
  sinceMs: number,
  feedAgeMs: number,
  colors: { live: string; stale: string },
  training = false,
): number {
  g.font = "12px system-ui, sans-serif";
  g.textAlign = "left";
  g.textBaseline = "middle";
  g.lineWidth = 1.5;
  let drawn = 0;
  for (const t of tracks) {
    const stale = isStale(t, feedAgeMs);
    const [e, n] = position(t, sinceMs, stale);
    const x = cx + e * ppn;
    const y = cy - n * ppn;
    const c = stale ? colors.stale : colors.live;
    g.strokeStyle = c;
    g.fillStyle = c;
    g.setLineDash(stale ? [3, 3] : []);
    g.beginPath();
    g.moveTo(x, y - 6);
    g.lineTo(x + 6, y);
    g.lineTo(x, y + 6);
    g.lineTo(x - 6, y);
    g.closePath();
    if (stale) g.stroke();
    else {
      g.fill();
      // Heading line: where the aircraft will be in one minute.
      g.beginPath();
      g.moveTo(x, y);
      g.lineTo(x + (t.ve_kt / 60) * ppn, y - (t.vn_kt / 60) * ppn);
      g.stroke();
    }
    g.setLineDash([]);
    g.fillText(label(t, stale, training), x + 10, y - 10);
    drawn++;
  }
  return drawn;
}

// ─── C-4 (#375): declutter filters ──────────────────────────────────────────────────────────
//
//   ┌ DECLUTTER ▾ ───────────────────┐        ┏━ FILTERS ON: 37 tracks hidden · 4 alert lines hidden ━┓
//   │ Classification  FRIENDLY HIDDEN│        ┃ Hiding: FRIENDLY · below 10,000 ft · ADVISORY          ┃
//   │                 NEUTRAL  shown │        ┃ Always shown: HOSTILE and UNKNOWN tracks, WARNING and  ┃
//   │                 HOSTILE  always│        ┃ P1 alerts                      [ CLEAR ALL FILTERS ]   ┃
//   │ Altitude band   below 10,000 ft│        ┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛
//   │ Sensor source   0/1  0/2       │         (top centre of the scope, inverted caution colours)
//   │ Alert tier      ADVISORY CAUTION│
//   └────────────────────────────────┘
//
// Rules (ADR-022):
// - Q3 (Product Owner, 2026-12-02): a filter can never hide a HOSTILE or UNKNOWN track, or a
//   Warning (Critical) or P1 alert. The check runs before the filter is read, and the filter is
//   cleaned of anything else first, so a tampered filter can still hide nothing protected.
// - Per operator, page memory only: the filters belong to the card the node names in GET /session
//   (C-5). They are dropped when the card changes, when a signed-in session ends (sign-out,
//   expiry, islanding), when the node has not answered for 1 s, and on reload. Nothing is
//   written anywhere, and no request is added.
// - While any filter is on, a banner over the scope says so and counts what is hidden.

/** The four classifications a track can carry (telemetry.track.v3, as v2). */
export const CLASSES = Object.freeze(["FRIENDLY", "NEUTRAL", "UNKNOWN", "HOSTILE"] as const);
export type Classification = (typeof CLASSES)[number];
/** Q3: the only classifications a filter may hide. Everything else, known or not, stays. */
export const HIDEABLE_CLASSES: readonly string[] = Object.freeze(["FRIENDLY", "NEUTRAL"]);
/** Q3: the only alert tiers a filter may hide (and never a P1 line). */
export const HIDEABLE_TIERS: readonly string[] = Object.freeze(["ADVISORY", "CAUTION"]);
/** Altitude bands: below 10,000 ft; 10,000 ft to below FL180; FL180 and above; no altitude. */
export const BANDS = Object.freeze(["LOW", "MEDIUM", "HIGH", "NO_ALT"] as const);
export type Band = (typeof BANDS)[number];
export const BAND_MEDIUM_FT = 10_000;
export const BAND_HIGH_FT = 18_000;
const BAND_TEXT: Record<Band, string> = {
  LOW: "below 10,000 ft", MEDIUM: "10,000 ft to FL180", HIGH: "FL180 and above", NO_ALT: "no altitude",
};
const SENSOR = /^[0-9]{1,3}\/[0-9]{1,3}$/;

/** C-4: which band a track's altitude is in. */
export function altitudeBand(altFt: number | null): Band {
  if (altFt === null || !Number.isFinite(altFt)) return "NO_ALT";
  if (altFt < BAND_MEDIUM_FT) return "LOW";
  if (altFt < BAND_HIGH_FT) return "MEDIUM";
  return "HIGH";
}

/** C-4: what one operator has chosen to hide. Each list holds values to hide. */
export interface Filters {
  classes: string[];
  bands: string[];
  sources: string[];
  tiers: string[];
}
export const NO_FILTERS: Filters = Object.freeze({
  classes: Object.freeze([]), bands: Object.freeze([]), sources: Object.freeze([]), tiers: Object.freeze([]),
}) as unknown as Filters;
export type FilterGroup = keyof Filters;

/** C-4: a filter as the rules allow it, whatever it was given. Only hideable values survive;
 *  anything odd (not a list, not text, a getter that throws) counts as no filter at all. */
export function cleanFilters(v: unknown): Filters {
  try {
    if (typeof v !== "object" || v === null) return NO_FILTERS;
    const own = (k: FilterGroup, ok: (x: string) => boolean): string[] => {
      if (!Object.prototype.hasOwnProperty.call(v, k)) return [];
      const list: unknown = (v as Record<string, unknown>)[k];
      if (!Array.isArray(list)) return [];
      const out = new Set<string>();
      for (let i = 0; i < list.length && i < 64; i++) {
        const x: unknown = list[i];
        if (typeof x === "string" && ok(x)) out.add(x);
      }
      return [...out].sort();
    };
    return {
      classes: own("classes", (x) => HIDEABLE_CLASSES.includes(x)),
      bands: own("bands", (x) => (BANDS as readonly string[]).includes(x)),
      sources: own("sources", (x) => SENSOR.test(x)),
      tiers: own("tiers", (x) => HIDEABLE_TIERS.includes(x)),
    };
  } catch {
    return NO_FILTERS;
  }
}

/** C-4: is any filter on? */
export function filtersOn(v: unknown): boolean {
  const f = cleanFilters(v);
  return f.classes.length + f.bands.length + f.sources.length + f.tiers.length > 0;
}

/** Q3: a track no filter may hide: anything but FRIENDLY or NEUTRAL. Written out, not looked
 *  up, so nothing the page holds at run time can widen it. */
export function trackProtected(t: Track): boolean {
  const c: unknown = t.class;
  return !(c === "FRIENDLY" || c === "NEUTRAL");
}

/** Q3: an alert line no filter may hide: a Warning (Critical), anything not Advisory or
 *  Caution, and any P1. */
export function alertProtected(a: AlertLine): boolean {
  const t: unknown = a.tier;
  return !(t === "ADVISORY" || t === "CAUTION") || a.priority === "P1";
}

/** C-4: is this track hidden? Protected tracks are decided before the filter is read. A track
 *  seen by several sensors is hidden by the source filter only when every one is hidden. */
export function trackHidden(t: Track, filter: unknown): boolean {
  if (trackProtected(t)) return false;
  const f = cleanFilters(filter);
  if (f.classes.includes(t.class)) return true;
  if (f.bands.includes(altitudeBand(t.alt_ft))) return true;
  return t.sources.length > 0 && t.sources.every((x) => f.sources.includes(x));
}

/** C-4: is this alert line hidden? Protected lines are decided before the filter is read. */
export function alertHidden(a: AlertLine, filter: unknown): boolean {
  if (alertProtected(a)) return false;
  return cleanFilters(filter).tiers.includes(a.tier);
}

/** C-4: the picture after the operator's filters, and how much they hide. */
export function declutter(
  tracks: Track[], lines: AlertLine[], filter: unknown,
): { tracks: Track[]; lines: AlertLine[]; hiddenTracks: number; hiddenLines: number } {
  const f = cleanFilters(filter);
  const shownTracks = tracks.filter((t) => !trackHidden(t, f));
  const shownLines = lines.filter((a) => !alertHidden(a, f));
  return {
    tracks: shownTracks, lines: shownLines,
    hiddenTracks: tracks.length - shownTracks.length, hiddenLines: lines.length - shownLines.length,
  };
}

/** C-4: one value's words on the panel and the banner. */
export function filterValueText(group: FilterGroup, value: string): string {
  if (group === "bands") return BAND_TEXT[value as Band] ?? value;
  if (group === "sources") return `sensor ${value}`;
  return value;
}

/** C-4: the banner while any filter is on (null when none is): what is hidden, and how much. */
export function filterBanner(
  filter: unknown, hiddenTracks: number, hiddenLines: number,
): { text: string; detail: string } | null {
  const f = cleanFilters(filter);
  if (!filtersOn(f)) return null;
  const n = (k: number, one: string, many: string) => `${k} ${k === 1 ? one : many} hidden`;
  const what = (["classes", "bands", "sources", "tiers"] as FilterGroup[])
    .flatMap((g) => f[g].map((v) => filterValueText(g, v)));
  return {
    text: `FILTERS ON: ${n(hiddenTracks, "track", "tracks")} · ${n(hiddenLines, "alert line", "alert lines")}`,
    detail: `Hiding: ${what.join(" · ")}. Always shown: HOSTILE and UNKNOWN tracks, WARNING and P1 alerts.`,
  };
}

/** C-4: one value switched between shown and hidden; the result is cleaned. */
export function toggleFilter(filter: unknown, group: FilterGroup, value: string): Filters {
  const f = cleanFilters(filter);
  const list = f[group].includes(value) ? f[group].filter((x) => x !== value) : [...f[group], value];
  return cleanFilters({ ...f, [group]: list });
}

/** C-4: whose filters these are (the card the node names), and whether that card was signed in. */
export interface FilterHolder {
  owner: string | null;
  signedIn: boolean;
  filters: Filters;
}
export const NO_HOLDER: FilterHolder = Object.freeze({ owner: null, signedIn: false, filters: NO_FILTERS });

/** C-4: the filters after the node's latest session answer. They are dropped (everything shown)
 *  when the answer is missing or older than {@link SESSION_STALE_MS}, when the card changes, and
 *  when a signed-in session ends: sign-out, expiry, islanding, anything. Never kept past that. */
export function holdFilters(prev: FilterHolder, s: Session | null, ageMs: number): FilterHolder {
  if (s === null || !(ageMs >= 0 && ageMs < SESSION_STALE_MS)) return NO_HOLDER;
  const signedIn = s.state === "CONTROL" && (s.reason === "SIGNED_IN" || s.reason === "COSIGN_GRANT");
  if (s.card !== prev.owner || (prev.signedIn && !signedIn)) {
    return { owner: s.card, signedIn, filters: NO_FILTERS };
  }
  return { owner: s.card, signedIn, filters: cleanFilters(prev.filters) };
}

/** C-4: the sensors offered in the source filter: those the feeds report and the tracks name. */
export function sourceChoices(frame: Frame | null): string[] {
  const all = new Set<string>();
  for (const f of frame?.feeds ?? []) if (SENSOR.test(f.sensor)) all.add(f.sensor);
  for (const t of frame?.tracks ?? []) for (const x of t.sources) if (SENSOR.test(x)) all.add(x);
  return [...all].sort();
}

/** C-4: the filter panel. Text only; every button made here (the page has no form). */
function renderDeclutter(
  el: HTMLElement, holder: FilterHolder, choices: string[], open: boolean,
  onToggle: (g: FilterGroup, v: string) => void, onOpen: () => void, onClear: () => void,
): void {
  const on = filtersOn(holder.filters);
  const head = document.createElement("button");
  head.type = "button";
  head.className = "dc-head";
  head.textContent = `DECLUTTER ${on ? "· FILTERS ON " : ""}${open ? "▾" : "▸"}`;
  head.setAttribute("aria-expanded", String(open));
  head.addEventListener("click", onOpen);
  const parts: HTMLElement[] = [head];
  if (open && holder.owner === null) {
    const p = document.createElement("div");
    p.className = "dc-note";
    p.textContent = "Filters are off: the node has not said whose card this is. Everything is shown.";
    parts.push(p);
  } else if (open) {
    const groups: [FilterGroup, string, string[], readonly string[]][] = [
      ["classes", "Classification", [...CLASSES], HIDEABLE_CLASSES],
      ["bands", "Altitude band", [...BANDS], BANDS],
      ["sources", "Sensor source", choices, choices],
      ["tiers", "Alert tier", ["ADVISORY", "CAUTION", "WARNING"], HIDEABLE_TIERS],
    ];
    for (const [g, title, values, hideable] of groups) {
      const row = document.createElement("div");
      row.className = "dc-group";
      const t = document.createElement("div");
      t.className = "dc-title";
      t.textContent = title;
      row.append(t);
      if (values.length === 0) {
        const none = document.createElement("span");
        none.className = "dc-note";
        none.textContent = "no sensors reported yet";
        row.append(none);
      }
      for (const v of values) {
        const b = document.createElement("button");
        b.type = "button";
        const hidden = holder.filters[g].includes(v);
        const may = hideable.includes(v);
        b.className = `dc-value${hidden ? " hidden" : ""}${may ? "" : " always"}`;
        b.textContent = `${filterValueText(g, v)} · ${may ? (hidden ? "HIDDEN" : "shown") : "always shown"}`;
        b.setAttribute("aria-pressed", String(hidden));
        b.disabled = !may;
        if (may) b.addEventListener("click", () => onToggle(g, v));
        row.append(b);
      }
      parts.push(row);
    }
    const note = document.createElement("div");
    note.className = "dc-note";
    note.textContent = `Filters for ${holder.owner}: kept only in this page, dropped at sign-out.`;
    parts.push(note);
    if (on) {
      const c = document.createElement("button");
      c.type = "button";
      c.className = "dc-clear";
      c.textContent = "CLEAR ALL FILTERS";
      c.addEventListener("click", onClear);
      parts.push(c);
    }
  }
  el.replaceChildren(...parts);
  el.hidden = false;
}

/** C-4: the "filters on" banner over the scope, with one button to clear every filter. */
function renderFilterBanner(
  el: HTMLElement, b: ReturnType<typeof filterBanner>, onClear: () => void,
): void {
  if (b === null) {
    el.replaceChildren();
    el.hidden = true;
    return;
  }
  const text = document.createElement("div");
  text.className = "fb-text";
  text.textContent = b.text;
  const detail = document.createElement("div");
  detail.className = "fb-detail";
  detail.textContent = b.detail;
  const clear = document.createElement("button");
  clear.type = "button";
  clear.className = "fb-clear";
  clear.textContent = "CLEAR ALL FILTERS";
  clear.addEventListener("click", onClear);
  el.replaceChildren(text, detail, clear);
  el.hidden = false;
}

/** C-4: the filters for one page. Memory only; `apply` is called on every redraw. */
function bootDeclutter(panel: HTMLElement | null, bannerEl: HTMLElement | null): {
  apply(s: Session | null, sessionAgeMs: number, frame: Frame | null): ReturnType<typeof declutter>;
} {
  let holder: FilterHolder = NO_HOLDER;
  let open = false;
  let shownPanel = "";
  let shownBanner = "";
  const set = (f: Filters) => {
    if (holder.owner !== null) holder = { ...holder, filters: cleanFilters(f) };
  };
  return {
    apply(s, sessionAgeMs, frame) {
      holder = holdFilters(holder, s, sessionAgeMs);
      const out = declutter(frame?.tracks ?? [], frame?.alerts?.lines ?? [], holder.filters);
      if (panel) {
        const choices = sourceChoices(frame);
        const key = JSON.stringify([holder, choices, open]);
        if (key !== shownPanel) {
          shownPanel = key;
          renderDeclutter(panel, holder, choices, open,
            (g, v) => set(toggleFilter(holder.filters, g, v)),
            () => { open = !open; },
            () => set(NO_FILTERS));
        }
      }
      if (bannerEl) {
        const b = filterBanner(holder.filters, out.hiddenTracks, out.hiddenLines);
        const key = JSON.stringify(b);
        if (key !== shownBanner) {
          shownBanner = key;
          renderFilterBanner(bannerEl, b, () => set(NO_FILTERS));
        }
      }
      return out;
    },
  };
}

function theme(): Theme {
  const css = getComputedStyle(document.documentElement);
  const v = (name: string, fallback: string) => css.getPropertyValue(name).trim() || fallback;
  return {
    bg: v("--bg", "#0b0f14"),
    text: v("--text", "#d5dce4"),
    textDim: v("--text-dim", "#9aa7b4"),
    grid: v("--grid", "#4b6a5c"),
    accent: v("--accent", "#6fd3a0"),
  };
}

function draw(canvas: HTMLCanvasElement, t: Theme): void {
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth;
  const h = canvas.clientHeight;
  if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
  }
  const g = canvas.getContext("2d");
  if (!g) return;
  g.setTransform(dpr, 0, 0, dpr, 0, 0);
  g.fillStyle = t.bg;
  g.fillRect(0, 0, w, h);

  const cx = w / 2;
  const cy = h / 2;
  const ppn = pixelsPerNm(w, h, RANGE_NM);
  g.lineWidth = 1;
  g.strokeStyle = t.grid;
  g.fillStyle = t.textDim;
  g.font = "12px system-ui, sans-serif";
  g.textAlign = "left";
  g.textBaseline = "bottom";
  for (const r of rings(RANGE_NM, RING_STEP_NM)) {
    g.beginPath();
    g.arc(cx, cy, r * ppn, 0, Math.PI * 2);
    g.stroke();
    const [lx, ly] = toScreen(cx, cy, ppn, 45, r);
    g.fillText(`${r}`, lx + 3, ly - 2);
  }
  // Bearing ticks every 30°, with N at the top.
  g.textAlign = "center";
  g.textBaseline = "middle";
  for (let b = 0; b < 360; b += 30) {
    const [x1, y1] = toScreen(cx, cy, ppn, b, RANGE_NM - 1.5);
    const [x2, y2] = toScreen(cx, cy, ppn, b, RANGE_NM);
    g.beginPath();
    g.moveTo(x1, y1);
    g.lineTo(x2, y2);
    g.stroke();
    const [tx, ty] = toScreen(cx, cy, ppn, b, RANGE_NM + 0.25 * RING_STEP_NM);
    g.fillStyle = b === 0 ? t.text : t.textDim;
    g.fillText(b === 0 ? "N" : String(b).padStart(3, "0"), tx, ty);
  }
  // The node itself.
  g.strokeStyle = t.accent;
  g.beginPath();
  g.moveTo(cx - 6, cy);
  g.lineTo(cx + 6, cy);
  g.moveTo(cx, cy - 6);
  g.lineTo(cx, cy + 6);
  g.stroke();
}

/** C-3: beeps through Web Audio. Browsers allow sound only after the operator's first click or
 * key, so until then the header says SOUND OFF. */
class Beeper {
  private ctx: AudioContext | null = null;

  get on(): boolean {
    return this.ctx !== null && this.ctx.state === "running";
  }

  enable(): void {
    if (this.ctx === null && typeof AudioContext !== "undefined") this.ctx = new AudioContext();
    void this.ctx?.resume();
  }

  play(st: TierStyle): void {
    const c = this.ctx;
    if (!c || c.state !== "running") return;
    for (let i = 0; i < st.beeps; i++) {
      const at = c.currentTime + i * 0.22;
      const o = c.createOscillator();
      const g = c.createGain();
      o.frequency.value = st.freqHz;
      g.gain.setValueAtTime(st.cls === "advisory" ? 0.08 : 0.2, at);
      g.gain.exponentialRampToValueAtTime(0.0001, at + 0.16);
      o.connect(g).connect(c.destination);
      o.start(at);
      o.stop(at + 0.17);
    }
  }
}

/** C-3: draws the alert panel. Text only (never HTML from the network); one click acknowledges. */
function renderAlerts(panel: HTMLElement, alerts: Alerts | null, onAck: (id: number) => void): void {
  const rows: HTMLElement[] = [];
  for (const a of alerts?.lines ?? []) {
    const st = tierStyle(a.tier);
    const t = alertText(a);
    const b = document.createElement("button");
    b.type = "button";
    b.className = `alert ${st.cls}${a.acknowledged ? " seen" : ""}${a.priority === "P1" ? " p1" : ""}`;
    b.dataset.id = String(a.id);
    const head = document.createElement("span");
    head.className = "head";
    head.textContent = t.head;
    b.append(head);
    if (t.seen) {
      const seen = document.createElement("span");
      seen.className = "who";
      seen.textContent = t.seen;
      b.append(seen);
    }
    b.title = a.acknowledged ? "Seen" : "Click once: seen";
    b.addEventListener("click", () => onAck(a.id));
    rows.push(b);
  }
  panel.replaceChildren(...rows);
  panel.hidden = rows.length === 0;
}

/** C-5: draws the sign-in screen. Text only; one button, made here (the page has no form). */
function renderSignIn(
  el: HTMLElement,
  screen: ReturnType<typeof signInScreen>,
  busy: boolean,
  onSignIn: () => void,
): void {
  const title = document.createElement("div");
  title.className = "head";
  title.textContent = screen.title;
  const parts: HTMLElement[] = [title];
  for (const l of screen.lines) {
    const p = document.createElement("div");
    p.className = "line";
    p.textContent = l;
    parts.push(p);
  }
  if (screen.button) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "signin-button";
    b.textContent = busy ? "Signing in…" : "Sign in with card";
    b.disabled = busy || !screen.enabled;
    b.addEventListener("click", onSignIn);
    parts.push(b);
  }
  el.replaceChildren(...parts);
  el.className = screen.control ? "signin control" : "signin";
}

/** C-6: draws the co-sign panel. Text only; at most one button, the step the node allows. */
function renderCoSign(
  el: HTMLElement, screen: CoSignScreen | null, busy: boolean, onStep: (path: string) => void,
): void {
  if (screen === null) {
    el.replaceChildren();
    el.hidden = true;
    return;
  }
  const line = (cls: string, text: string) => {
    const d = document.createElement("div");
    d.className = cls;
    d.textContent = text;
    return d;
  };
  const parts: HTMLElement[] = [line("cs-title", screen.title)];
  if (screen.clock) parts.push(line("cs-clock", screen.clock));
  for (const l of screen.lines) parts.push(line("cs-line", l));
  if (screen.button) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "cs-action";
    b.textContent = busy ? "Sent…" : screen.button.text;
    b.disabled = busy;
    const path = screen.button.path;
    b.addEventListener("click", () => onStep(path));
    parts.push(b);
  }
  el.replaceChildren(...parts);
  el.className = `cosign ${screen.level}`;
  el.hidden = false;
}

/** C-6: the co-sign panel's state and its one request. Memory only; the session it shows comes
 *  from the C-5 poll, and a step's reply updates it through `onSession`. */
function coSignPanel(el: HTMLElement, onSession: (text: string) => void) {
  let busy = false;
  let last: Attempt | null = null;
  let shown = "";
  const send = async (coSignPath: string) => {
    if (busy) return;
    busy = true;
    shown = "";
    try {
      const r = await fetch(coSignPath, {
        method: "POST", cache: "no-store", headers: { "X-Nexus-Ack": "1" },
      });
      const text = await r.text();
      last = parseSignIn(text).attempt;
      // The reply's session (with its co-sign) is the node's newest answer.
      const inner = (() => {
        try {
          return JSON.stringify((JSON.parse(text) as { session?: unknown }).session ?? null);
        } catch {
          return "null";
        }
      })();
      onSession(inner);
    } catch {
      last = { decision: "DENY", reason: "REFUSED" };
    } finally {
      busy = false;
      shown = "";
    }
  };
  return (s: Session | null, c: CoSign | null, ageMs: number, link: Frame["link"] | null) => {
    const screen = coSignScreen(s, c, ageMs, link, last);
    // Redraw when anything shown changes (the countdown changes once a second).
    const key = JSON.stringify([screen, busy]);
    if (key === shown) return;
    shown = key;
    renderCoSign(el, screen, busy, (path) => void send(path));
  };
}

/** C-7: draws the failover panel. Text only; the buttons exist only for a shift supervisor. */
function renderFailover(
  el: HTMLElement, s: FailoverState | null, result: string, busy: boolean,
  onAct: (path: string) => void,
): void {
  const v = failoverView(s);
  const line = (cls: string, text: string) => {
    const d = document.createElement("div");
    d.className = cls;
    d.textContent = text;
    return d;
  };
  const rows: HTMLElement[] = [line("fo-title", "CORE FAILOVER"), line("fo-status", v.status)];
  if (v.failback) rows.push(line(s?.failback_ready ? "fo-ready" : "fo-note", v.failback));
  if (v.controls) {
    const bar = document.createElement("div");
    bar.className = "fo-controls";
    const button = (text: string, path: string, enabled: boolean) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "fo-action";
      b.textContent = text;
      b.disabled = !enabled || busy;
      b.addEventListener("click", () => onAct(path));
      return b;
    };
    bar.append(
      button("FAIL OVER NOW", FAILOVER_PATHS.now, v.nowEnabled),
      button("APPROVE FAILBACK", FAILOVER_PATHS.failback, v.failbackEnabled),
    );
    rows.push(bar);
  } else if (s) {
    rows.push(line("fo-note", "Controls: shift supervisor only"));
  }
  if (result) rows.push(line(result.startsWith("Accepted") ? "fo-ok" : "fo-refused", result));
  el.replaceChildren(...rows);
  el.hidden = false;
}

/** C-7: polls the core's failover state and sends the two controls. Nothing is kept. */
function bootFailover(el: HTMLElement): void {
  let state: FailoverState | null = null;
  let result = "";
  let busy = false;
  let shown = "";
  let timer: ReturnType<typeof setTimeout> | undefined;
  const draw = () => {
    const key = JSON.stringify([state, result, busy]);
    if (key === shown) return;
    shown = key;
    renderFailover(el, state, result, busy, (path) => void act(path));
  };
  const poll = async () => {
    clearTimeout(timer);
    const abort = new AbortController();
    const t = setTimeout(() => abort.abort(), 1_000);
    try {
      const r = await fetch("/failover", { cache: "no-store", signal: abort.signal });
      // A console without failover controls (an edge's): no panel, no more polling.
      if (r.status === 404) {
        el.hidden = true;
        return;
      }
      state = r.ok ? parseFailover(await r.text()) : null;
    } catch {
      state = null;
    } finally {
      clearTimeout(t);
    }
    draw();
    timer = setTimeout(() => void poll(), FAILOVER_POLL_MS);
  };
  const act = async (path: string) => {
    if (busy) return;
    busy = true;
    result = "Sent…";
    draw();
    try {
      const r = await fetch(path, {
        method: "POST", cache: "no-store", headers: { "X-Nexus-Ack": "1" },
      });
      result = actionResult(r.status, await r.text());
    } catch {
      result = "Not done: no answer from the core";
    }
    busy = false;
    void poll();
  };
  void poll();
}

/** C-7: how often the failover panel reads the core's state. */
export const FAILOVER_POLL_MS = 1_000;

function boot(): void {
  const canvas = document.getElementById("scope");
  const clock = document.getElementById("clock");
  const mode = document.getElementById("mode");
  const rates = document.getElementById("rates");
  const aero = document.getElementById("aero");
  const alerting = document.getElementById("alerting");
  const training = document.getElementById("training");
  const sound = document.getElementById("sound");
  const panel = document.getElementById("alerts");
  const feedsEl = document.getElementById("feeds");
  const signinEl = document.getElementById("signin");
  if (!(canvas instanceof HTMLCanvasElement) || !clock || !mode || !rates || !aero) return;
  if (!alerting || !sound || !panel || !training) return;
  // C-3: sound needs one click or key first (the browser's rule); then it stays on.
  const beeper = new Beeper();
  const wake = () => {
    beeper.enable();
  };
  document.addEventListener("pointerdown", wake);
  document.addEventListener("keydown", wake);
  const heard = new Map<number, number>();
  let lastWarn = -Infinity;
  let shown = "";
  const ack = async (id: number) => {
    try {
      await fetch(ackPath(id), {
        method: "POST", cache: "no-store", headers: { "X-Nexus-Ack": "1" },
      });
    } catch {
      // Not acknowledged: the line stays as it is and can be clicked again.
    }
  };
  // A console, not a web page: no context menu, no dragging things out of it.
  document.addEventListener("contextmenu", (e) => e.preventDefault());
  document.addEventListener("dragstart", (e) => e.preventDefault());
  const t = theme();
  const css = getComputedStyle(document.documentElement);
  const colors = {
    live: css.getPropertyValue("--accent").trim() || t.accent,
    stale: css.getPropertyValue("--text-dim").trim() || t.textDim,
  };

  let frame: Frame | null = null;
  let frameAt = -Infinity; // performance.now() when the last good picture arrived
  const redraws = new RateMeter();
  const pictures = new RateMeter();

  const poll = async () => {
    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(), 1_000);
    try {
      const r = await fetch("/tracks", { cache: "no-store", signal: abort.signal });
      if (r.ok) {
        const f = parseFrame(await r.text());
        if (f) {
          frame = f;
          frameAt = performance.now();
          pictures.tick(frameAt);
        }
      }
    } catch {
      // A failed poll changes nothing: the feed ages, and after 2 s the banner says so.
    } finally {
      clearTimeout(timer);
      setTimeout(poll, POLL_MS);
    }
  };

  // C-5: this card holder's session, as the node last said (memory only), and when.
  let session: Session | null = null;
  let sessionAt = -Infinity;
  let lastAttempt: Attempt | null = null;
  let signingIn = false;
  let shownSignIn = "";
  // C-4: this operator's declutter filters (memory only; see bootDeclutter).
  const filters = bootDeclutter(document.getElementById("declutter"), document.getElementById("filters-on"));
  // C-6: the co-sign that came with that answer.
  let cosign: CoSign | null = null;
  const takeSession = (text: string) => {
    const s = parseSession(text);
    if (s) {
      session = s;
      cosign = parseCoSign(text);
      sessionAt = performance.now();
    }
  };
  const cosignEl = document.getElementById("cosign");
  const drawCoSign = cosignEl ? coSignPanel(cosignEl, takeSession) : null;
  const pollSession = async () => {
    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(), 1_000);
    try {
      const r = await fetch("/session", { cache: "no-store", signal: abort.signal });
      // A bad answer is no answer: the old one ages out and the page shows VIEW ONLY.
      if (r.ok) takeSession(await r.text());
    } catch {
      // As a failed poll of the picture: the answer ages, and after 1 s it counts for nothing.
    } finally {
      clearTimeout(timer);
      setTimeout(pollSession, SESSION_POLL_MS);
    }
  };
  const signIn = async () => {
    if (signingIn) return;
    signingIn = true;
    shownSignIn = "";
    try {
      const r = await fetch(SIGNIN_PATH, {
        method: "POST", cache: "no-store", headers: { "X-Nexus-Ack": "1" },
      });
      const got = parseSignIn(await r.text());
      lastAttempt = got.attempt;
      if (got.session) {
        session = got.session;
        sessionAt = performance.now();
      }
    } catch {
      lastAttempt = { decision: "DENY", reason: "REFUSED" };
    } finally {
      signingIn = false;
      shownSignIn = "";
    }
  };

  const render = (now: number) => {
    draw(canvas, t);
    const feedAge = now - frameAt;
    // C-5: a lost feed means the link is not known either: VIEW ONLY (fail closed).
    const linkNow = frame && feedAge < FEED_LOST_MS ? frame.link : null;
    const control = hasControl(session, now - sessionAt, linkNow);
    const b = banner(frame ? frame.link : null, feedAge, control);
    if (mode.textContent !== b.text) mode.textContent = b.text;
    mode.className = `mode ${b.level}`;
    if (signinEl) {
      const screen = signInScreen(session, now - sessionAt, linkNow, lastAttempt);
      const key = JSON.stringify([screen, signingIn]);
      if (key !== shownSignIn) {
        shownSignIn = key;
        renderSignIn(signinEl, screen, signingIn, () => void signIn());
      }
    }
    // C-6: the co-sign panel (hidden while connected).
    if (drawCoSign) drawCoSign(session, cosign, now - sessionAt, linkNow);
    const notice = aeroNotice(frame);
    if (aero.textContent !== (notice ?? "")) aero.textContent = notice ?? "";
    aero.hidden = notice === null;
    // LF-2: a late or thin sensor feed is named in the header.
    if (feedsEl) {
      const fn = feedNotice(frame);
      if (feedsEl.textContent !== (fn ?? "")) feedsEl.textContent = fn ?? "";
      feedsEl.hidden = fn === null;
    }
    // OP-1: a training node says so in the header; its tracks say so too (drawTracks).
    const tn = modeNotice(frame);
    if (training.textContent !== (tn ?? "")) training.textContent = tn ?? "";
    training.hidden = tn === null;
    // C-3: alerting failure in the header, the panel, and the sound for anything new.
    const failed = alertingNotice(frame);
    if (alerting.textContent !== (failed ?? "")) alerting.textContent = failed ?? "";
    alerting.hidden = failed === null;
    const soundText = beeper.on ? "SOUND ON" : "SOUND OFF · click to enable";
    if (sound.textContent !== soundText) sound.textContent = soundText;
    sound.className = beeper.on ? "sound" : "sound off";
    // C-4: what the operator's filters leave on screen (never a protected track or alert).
    const view = filters.apply(session, now - sessionAt, frame);
    const lines = view.lines;
    const key = JSON.stringify(lines);
    if (key !== shown) {
      shown = key;
      renderAlerts(panel, frame?.alerts ? { ...frame.alerts, lines } : null, (id) => void ack(id));
    }
    const due = soundDue(lines, heard, now, lastWarn);
    if (due !== null) {
      beeper.play(tierStyle(due));
      if (due === "WARNING") lastWarn = now;
    }
    for (const l of lines) heard.set(l.id, l.count);
    const g = canvas.getContext("2d");
    if (g && frame) {
      const w = canvas.clientWidth;
      const h = canvas.clientHeight;
      const ppn = pixelsPerNm(w, h, RANGE_NM);
      // R-6: airfields under the tracks, in the dim text colour so tracks stay on top.
      drawAirfields(g, frame.airfields, w / 2, h / 2, ppn, colors.stale);
      drawTracks(g, view.tracks, w / 2, h / 2, ppn, feedAge, feedAge, colors, frame.mode === "TRAINING");
    }
    redraws.tick(now);
    clock.textContent = utcClock(new Date());
    rates.textContent = `draw ${redraws.hz(now)} Hz · feed ${pictures.hz(now)} Hz · ${frame ? frame.tracks.length : 0} tracks`;
    requestAnimationFrame(render);
  };

  void poll();
  void pollSession();
  requestAnimationFrame(render);
  const fo = document.getElementById("failover");
  if (fo) bootFailover(fo);
}

if (typeof document !== "undefined") boot();
