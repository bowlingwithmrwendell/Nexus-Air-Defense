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
// Rules this file keeps:
// - Nothing is stored in the browser: no cookies, localStorage, sessionStorage, IndexedDB,
//   Cache API or service worker (test/storage.test.mjs checks the built file). The server also
//   clears site data whenever the console opens.
// - No network calls yet. Tracks arrive in C-2.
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

interface Theme {
  bg: string;
  text: string;
  textDim: string;
  grid: string;
  accent: string;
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

function boot(): void {
  const canvas = document.getElementById("scope");
  const clock = document.getElementById("clock");
  if (!(canvas instanceof HTMLCanvasElement) || !clock) return;
  // A console, not a web page: no context menu, no dragging things out of it.
  document.addEventListener("contextmenu", (e) => e.preventDefault());
  document.addEventListener("dragstart", (e) => e.preventDefault());
  const t = theme();
  const tick = () => {
    clock.textContent = utcClock(new Date());
    draw(canvas, t);
  };
  window.addEventListener("resize", () => draw(canvas, t));
  tick();
  setInterval(tick, 1000);
}

if (typeof document !== "undefined") boot();
