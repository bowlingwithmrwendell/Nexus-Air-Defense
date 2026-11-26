// Copies the two static files next to the compiled app.js, so dist/ holds exactly the three
// files the console server serves: index.html, app.js, theme.css.
import { copyFileSync, readdirSync } from "node:fs";

for (const f of ["index.html", "theme.css"]) copyFileSync(`src/${f}`, `dist/${f}`);
const files = readdirSync("dist").sort();
const want = ["app.js", "index.html", "theme.css"];
if (JSON.stringify(files) !== JSON.stringify(want)) {
  console.error(`dist/ must hold exactly ${want.join(", ")}; it holds ${files.join(", ")}`);
  process.exit(1);
}
