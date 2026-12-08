// Builds web/dist: one JS bundle, one stylesheet, fonts, and index.html with
// Subresource Integrity hashes so the page only runs the exact bundle built
// here (and the hash can be published for people to compare).
import { build } from "esbuild";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const dist = "dist";
for (const f of readdirSync(dist)) if (f !== ".gitkeep") rmSync(join(dist, f), { recursive: true, force: true });
mkdirSync(dist, { recursive: true });

await build({
  entryPoints: ["src/main.ts"],
  outfile: join(dist, "app.js"),
  bundle: true,
  format: "esm",
  target: "es2022",
  platform: "browser",
  minify: true,
  legalComments: "eof",
  logLevel: "warning",
});
const css = readFileSync("src/ui/design.css", "utf8") + "\n" + readFileSync("src/ui/app.css", "utf8");
await build({ stdin: { contents: css, loader: "css" }, outfile: join(dist, "app.css"), minify: true, logLevel: "warning" });
cpSync("static/fonts", join(dist, "fonts"), { recursive: true, filter: (p) => !p.endsWith(".md") });

const sri = (f) => "sha384-" + createHash("sha384").update(readFileSync(join(dist, f))).digest("base64");
const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>SteelPass</title>
<link rel="stylesheet" href="/app.css" integrity="${sri("app.css")}">
<script type="module" src="/app.js" integrity="${sri("app.js")}"></script>
</head>
<body>
<div id="app"></div>
<div id="toasts" aria-live="polite"></div>
<div id="modal"></div>
<noscript>SteelPass needs JavaScript.</noscript>
</body>
</html>
`;
writeFileSync(join(dist, "index.html"), html);
writeFileSync(join(dist, "BUNDLE-SHA384.txt"), `app.js ${sri("app.js")}\napp.css ${sri("app.css")}\n`);
for (const f of ["app.js", "app.css"]) console.log(f.padEnd(8), (statSync(join(dist, f)).size / 1024).toFixed(0), "KiB");
