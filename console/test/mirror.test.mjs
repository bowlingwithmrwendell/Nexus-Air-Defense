// C-1: the build uses only checked packages from the offline mirror.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const lock = JSON.parse(readFileSync("package-lock.json", "utf8"));
const listed = readFileSync("mirror/README.md", "utf8");
const npmrc = readFileSync(".npmrc", "utf8");

test("npm runs offline and never runs install scripts", () => {
  assert.match(npmrc, /^offline=true$/m);
  assert.match(npmrc, /^ignore-scripts=true$/m);
});

test("every package comes from the mirror, is listed, and matches its hash", () => {
  const pkgs = Object.entries(lock.packages).filter(([k]) => k.startsWith("node_modules/"));
  assert.ok(pkgs.length > 0);
  for (const [path, p] of pkgs) {
    const name = path.slice("node_modules/".length);
    assert.match(p.resolved ?? "", /^file:mirror\/[^/]+\.tgz$/, `${name} not from the mirror`);
    assert.ok(listed.includes(`| ${name} | ${p.version} |`), `${name} ${p.version} not listed`);
    assert.ok(listed.includes(p.integrity), `${name} hash not listed`);
    const file = p.resolved.slice("file:".length);
    const actual = "sha512-" + createHash("sha512").update(readFileSync(file)).digest("base64");
    assert.equal(actual, p.integrity, `${file} does not match the lock file`);
  }
});
