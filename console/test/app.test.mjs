// C-1: the console's arithmetic, without a browser. Runs on the built dist/app.js.
import { test } from "node:test";
import assert from "node:assert/strict";
import { rings, pixelsPerNm, toScreen, utcClock, RANGE_NM, RING_STEP_NM } from "../dist/app.js";

test("range rings every 10 NM out to the display range", () => {
  assert.deepEqual(rings(RANGE_NM, RING_STEP_NM), [10, 20, 30, 40, 50, 60]);
  assert.deepEqual(rings(1, 0.3), [0.3, 0.6, 0.9]);
  assert.deepEqual(rings(0, 10), []);
  assert.deepEqual(rings(60, 0), [], "a zero step never loops forever");
  assert.deepEqual(rings(60, -5), []);
});

test("the scope fits the shorter side of the screen", () => {
  assert.equal(pixelsPerNm(1920, 1080, 60), (540 - 24) / 60);
  assert.equal(pixelsPerNm(1080, 1920, 60), (540 - 24) / 60);
  assert.equal(pixelsPerNm(10, 10, 60), 0, "never negative");
  assert.equal(pixelsPerNm(1920, 1080, 0), 0);
});

test("north is up and bearings go clockwise", () => {
  const near = (a, b) => assert.ok(Math.abs(a - b) < 1e-9, `${a} vs ${b}`);
  const [nx, ny] = toScreen(100, 100, 2, 0, 10);
  near(nx, 100); near(ny, 80);
  const [ex, ey] = toScreen(100, 100, 2, 90, 10);
  near(ex, 120); near(ey, 100);
  const [sx, sy] = toScreen(100, 100, 2, 180, 10);
  near(sx, 100); near(sy, 120);
  const [wx, wy] = toScreen(100, 100, 2, 270, 10);
  near(wx, 80); near(wy, 100);
});

test("the clock shows UTC, not local time", () => {
  assert.equal(utcClock(new Date(Date.UTC(2026, 10, 26, 3, 4, 5))), "03:04:05 UTC");
  assert.equal(utcClock(new Date(Date.UTC(2026, 10, 26, 23, 59, 59))), "23:59:59 UTC");
});
