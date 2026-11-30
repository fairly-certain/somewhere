#!/usr/bin/env node
/**
 * Zero-dependency Vite-style ESM dev server fixture for two-branch workload lifecycle testing.
 *
 * Usage:
 *   node bundler.mjs [--host 127.0.0.1] [--port 0] [--branch branch-a|branch-b]
 *     [--cache-dir <dir>] [--poison-cache]
 *
 * Prints a single ready JSON line on stdout once listening:
 *   {"url":"http://127.0.0.1:<port>","port":<port>,"branch":"...","marker":"...","poisoned":false}
 */

import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const fixtureDir = path.dirname(fileURLToPath(import.meta.url));

function parseArgs(argv) {
  const opts = {
    host: "127.0.0.1",
    port: 0,
    branch: "branch-a",
    cacheDir: "",
    poisonCache: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case "--host":
        opts.host = argv[++i] || "127.0.0.1";
        break;
      case "--port":
        opts.port = Number.parseInt(argv[++i] || "0", 10);
        break;
      case "--branch":
        opts.branch = argv[++i] || "branch-a";
        break;
      case "--cache-dir":
        opts.cacheDir = argv[++i] || "";
        break;
      case "--poison-cache":
        opts.poisonCache = true;
        break;
      default:
        throw new Error(`unknown argument: ${arg}`);
    }
  }
  return opts;
}

function loadBranchSpec(branch) {
  const specPath = branch.endsWith(".json")
    ? path.resolve(branch)
    : path.join(fixtureDir, `${branch}.json`);
  return JSON.parse(fs.readFileSync(specPath, "utf8"));
}

function loadCacheState(cacheDir, branchSpec, poisonFlag) {
  const defaultState = {
    lockfile_hash: branchSpec.lockfile_hash,
    deps_version: poisonFlag ? "stale" : branchSpec.deps_version,
    omit_exports: poisonFlag ? ["t"] : [],
    poisoned: poisonFlag,
  };

  if (!cacheDir) return defaultState;
  const cacheFile = path.join(cacheDir, "deps.json");
  if (fs.existsSync(cacheFile)) {
    try {
      const disk = JSON.parse(fs.readFileSync(cacheFile, "utf8"));
      return {
        lockfile_hash: disk.lockfile_hash || defaultState.lockfile_hash,
        deps_version: disk.deps_version || defaultState.deps_version,
        omit_exports: Array.isArray(disk.omit_exports)
          ? disk.omit_exports
          : poisonFlag
            ? ["t"]
            : [],
        poisoned: Boolean(disk.poisoned || poisonFlag || (Array.isArray(disk.omit_exports) && disk.omit_exports.length > 0)),
      };
    } catch {
      return { ...defaultState, deps_version: "stale", omit_exports: ["t"], poisoned: true };
    }
  }

  fs.mkdirSync(cacheDir, { recursive: true });
  fs.writeFileSync(cacheFile, `${JSON.stringify(defaultState, null, 2)}\n`, "utf8");
  return defaultState;
}

function renderDayjsModule(branchSpec, cacheState) {
  const omitted = new Set(cacheState.omit_exports || []);
  const lines = [
    `// Prebundled dayjs (${branchSpec.branch}, version=${cacheState.deps_version})`,
    `const marker = ${JSON.stringify(branchSpec.marker)};`,
  ];
  if (!omitted.has("default")) {
    lines.push("export default function dayjs(input) { return { marker, input }; }");
  }
  if (!omitted.has("formatDate")) {
    lines.push("export function formatDate(d) { return `${marker}:${d}`; }");
  }
  if (!omitted.has("t")) {
    lines.push("export function t(key) { return `${marker}:${key}`; }");
  }
  if (branchSpec.dayjs_exports.includes("parseISO") && !omitted.has("parseISO")) {
    lines.push("export function parseISO(s) { return Date.parse(s); }");
  }
  return `${lines.join("\n")}\n`;
}

function createRoutes(branchSpec, cacheState) {
  const depsQuery = `?v=${cacheState.deps_version}`;
  const dayjsUrl = `/deps/dayjs.js${depsQuery}`;
  const isBranchB = branchSpec.dayjs_exports.includes("parseISO");

  const indexHtml = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>GWR Fixture (${branchSpec.branch})</title>
  </head>
  <body>
    <main data-branch="${branchSpec.branch}" data-marker="${branchSpec.marker}">${branchSpec.marker}</main>
    <script type="module" src="/src/app.js"></script>
  </body>
</html>
`;

  const appJs = `import dayjs, { t } from "${dayjsUrl}";
import { formatLabel, buildMarker } from "/src/reexports.js";
${isBranchB ? `import { parseTimestamp } from "/src/branch-b-feature.js";\n` : ""}
export const appMarker = ${JSON.stringify(branchSpec.marker)};
export function render() {
  return formatLabel(dayjs(buildMarker), t("ready")${isBranchB ? ", parseTimestamp('2026-11-28T00:00:00Z')" : ""});
}
`;

  const reexportsJs = `export * from "/src/helpers.js";
export { formatDate as formatLabel } from "${dayjsUrl}";
`;

  const helpersJs = `export const buildMarker = ${JSON.stringify(branchSpec.marker)};
export function describeBranch() {
  return ${JSON.stringify(branchSpec.branch)};
}
`;

  const branchBFeatureJs = `import { parseISO } from "${dayjsUrl}";
export function parseTimestamp(value) {
  return parseISO(value);
}
`;

  const lazyRouteJs = `import { describeBranch } from "/src/reexports.js";
export default function lazyRoute() {
  return { branch: describeBranch(), marker: ${JSON.stringify(branchSpec.marker)} };
}
`;

  return {
    indexHtml,
    dayjsUrl,
    modules: new Map([
      ["/src/app.js", appJs],
      ["/src/reexports.js", reexportsJs],
      ["/src/helpers.js", helpersJs],
      ["/src/branch-b-feature.js", branchBFeatureJs],
      ["/src/lazy-route.js", lazyRouteJs],
      [dayjsUrl, renderDayjsModule(branchSpec, cacheState)],
    ]),
  };
}

const opts = parseArgs(process.argv.slice(2));
const branchSpec = loadBranchSpec(opts.branch);

const server = http.createServer((req, res) => {
  const reqUrl = req.url || "/";
  const cacheState = loadCacheState(opts.cacheDir, branchSpec, opts.poisonCache);
  const routes = createRoutes(branchSpec, cacheState);

  if (reqUrl === "/" || reqUrl.startsWith("/index.html")) {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(routes.indexHtml);
    return;
  }

  if (reqUrl === "/healthz") {
    res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
    res.end(
      JSON.stringify({
        ok: true,
        branch: branchSpec.branch,
        marker: branchSpec.marker,
        lockfile_hash: branchSpec.lockfile_hash,
        poisoned: cacheState.poisoned,
      }),
    );
    return;
  }

  if (routes.modules.has(reqUrl)) {
    res.writeHead(200, { "content-type": "application/javascript; charset=utf-8" });
    res.end(routes.modules.get(reqUrl));
    return;
  }

  // Fallback for stale/alternate query on /deps/dayjs.js still returning 200 OK
  if (reqUrl.startsWith("/deps/dayjs.js")) {
    res.writeHead(200, { "content-type": "application/javascript; charset=utf-8" });
    res.end(renderDayjsModule(branchSpec, cacheState));
    return;
  }

  res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
  res.end(`Not found: ${reqUrl}\n`);
});

server.listen(opts.port, opts.host, () => {
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : opts.port;
  const cacheState = loadCacheState(opts.cacheDir, branchSpec, opts.poisonCache);
  process.stdout.write(
    `${JSON.stringify({
      url: `http://${opts.host}:${port}`,
      port,
      branch: branchSpec.branch,
      marker: branchSpec.marker,
      poisoned: cacheState.poisoned,
    })}\n`,
  );
});

const shutdown = () => {
  server.close(() => process.exit(0));
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
