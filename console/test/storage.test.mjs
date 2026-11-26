// C-1: nothing the console ships can keep a login, token or anything else in the browser.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";

const FORBIDDEN = [
  "localStorage", "sessionStorage", "indexedDB", "document.cookie", "caches",
  "serviceWorker", "openDatabase", "Storage", "persist(", "credentials",
];

test("dist holds exactly the three served files", () => {
  assert.deepEqual(readdirSync("dist").sort(), ["app.js", "index.html", "theme.css"]);
});

for (const f of ["dist/app.js", "dist/index.html", "src/app.ts"]) {
  test(`${f} uses no browser storage`, () => {
    // Comments may name the APIs to say they are not used; code may not.
    const code = readFileSync(f, "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/(^|[^:"'`])\/\/.*$/gm, "$1")
      .replace(/<!--[\s\S]*?-->/g, "");
    for (const word of FORBIDDEN) assert.ok(!code.includes(word), `${f} mentions ${word}`);
  });
}

test("the page has no inline script or style and loads only from its own node", () => {
  const html = readFileSync("dist/index.html", "utf8");
  assert.match(html, /<script type="module" src="\/app\.js"><\/script>/);
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/, "inline script");
  assert.doesNotMatch(html, /<style|\sstyle=|\son[a-z]+=/i, "inline style or handler");
  assert.doesNotMatch(html, /https?:\/\//, "nothing loaded from elsewhere");
  assert.doesNotMatch(html, /<form|<input|password/i, "no login form in the shell");
});
