// C-1: dark, high-contrast, low-glare theme. Contrast by the WCAG 2.x formula.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const css = readFileSync("dist/theme.css", "utf8");
const vars = Object.fromEntries(
  [...css.matchAll(/--([a-z-]+):\s*(#[0-9a-f]{6});/gi)].map((m) => [m[1], m[2].toLowerCase()]),
);

function luminance(hex) {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}
const contrast = (a, b) => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};

test("every colour is declared once, as a 6-digit hex", () => {
  for (const k of ["bg", "panel", "text", "text-dim", "grid", "accent", "caution", "warning", "advisory"]) {
    assert.ok(vars[k], `--${k} missing`);
  }
  assert.doesNotMatch(css.replace(/:root\s*{[^}]*}/, ""), /#[0-9a-f]{3,8}\b/i,
    "colours outside :root would escape these checks");
});

test("dark: the background is very dark but not pure black", () => {
  assert.ok(luminance(vars.bg) <= 0.01, `bg luminance ${luminance(vars.bg)}`);
  assert.notEqual(vars.bg, "#000000");
  assert.ok(luminance(vars.panel) <= 0.02);
});

test("low glare: nothing pure white, nothing brighter than the text", () => {
  const top = luminance(vars.text);
  assert.ok(top < 0.8, `text luminance ${top}`);
  for (const [k, v] of Object.entries(vars)) {
    assert.notEqual(v, "#ffffff", `--${k}`);
    assert.ok(luminance(v) <= top + 1e-9, `--${k} is brighter than the text`);
  }
});

test("high contrast: text 7:1 (AAA), alerts 7:1, scope lines 3:1", () => {
  for (const k of ["text", "text-dim", "caution", "warning", "accent", "advisory"]) {
    for (const bg of ["bg", "panel"]) {
      const r = contrast(vars[k], vars[bg]);
      assert.ok(r >= 7, `--${k} on --${bg}: ${r.toFixed(2)}:1`);
    }
  }
  assert.ok(contrast(vars.grid, vars.bg) >= 3, `--grid ${contrast(vars.grid, vars.bg).toFixed(2)}:1`);
});
