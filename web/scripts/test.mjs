// Bundles each test file with esbuild and runs it with Node's built-in test
// runner. Tests are not type-checked (that would need @types/node, which is
// not an approved dependency); `npm run typecheck` covers src/.
import { build } from "esbuild";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// `node scripts/test.mjs --e2e` runs test/*.e2e.ts (needs Go); otherwise test/*.test.ts.
const e2e = process.argv.includes("--e2e");
const only = process.argv.slice(2).filter((a) => a !== "--e2e");
const suffix = e2e ? ".e2e.ts" : ".test.ts";
const files = readdirSync("test").filter((f) => f.endsWith(suffix) && (only.length === 0 || only.some((o) => f.includes(o))));
const out = mkdtempSync(join(tmpdir(), "sp-test-"));
try {
  await build({
    entryPoints: files.map((f) => join("test", f)),
    outdir: out,
    bundle: true,
    platform: "node",
    format: "esm",
    outExtension: { ".js": ".mjs" },
    external: ["node:*"],
    logLevel: "warning",
  });
  const r = spawnSync(process.execPath, ["--test", ...files.map((f) => join(out, f.replace(/\.ts$/, ".mjs")))], { stdio: "inherit" });
  process.exitCode = r.status ?? 1;
} finally {
  rmSync(out, { recursive: true, force: true });
}
