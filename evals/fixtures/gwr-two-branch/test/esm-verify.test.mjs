import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const testDir = path.dirname(fileURLToPath(import.meta.url));
const fixtureDir = path.resolve(testDir, "..");
const verifierPath = path.join(fixtureDir, "esm-verify.mjs");
const bundlerPath = path.join(fixtureDir, "bundler.mjs");
const backendPath = path.join(fixtureDir, "backend.py");

function startProcess(cmd, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"] });
    let stdoutBuf = "";
    let stderrBuf = "";
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill("SIGKILL");
        reject(new Error(`timed out waiting for ${cmd} ${args.join(" ")}; stderr=${stderrBuf}`));
      }
    }, 5000);

    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdoutBuf += chunk;
      const nl = stdoutBuf.indexOf("\n");
      if (nl !== -1 && !settled) {
        settled = true;
        clearTimeout(timer);
        try {
          const info = JSON.parse(stdoutBuf.slice(0, nl));
          resolve({
            info,
            stop: () =>
              new Promise((done) => {
                if (child.exitCode !== null) {
                  done();
                  return;
                }
                child.once("exit", () => done());
                child.kill("SIGTERM");
              }),
          });
        } catch (err) {
          child.kill("SIGKILL");
          reject(err);
        }
      }
    });

    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk) => {
      stderrBuf += chunk;
    });

    child.once("exit", (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`${cmd} exited early (${code}): ${stderrBuf}`));
      }
    });
  });
}

function runVerifier(args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [verifierPath, ...args], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`esm-verify timed out; stdout=${stdout} stderr=${stderr}`));
    }, 10000);
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      let json = null;
      if (stdout.trim()) {
        json = JSON.parse(stdout.trim());
      }
      resolve({ status: code, json, stdout, stderr });
    });
  });
}

function startStaticServer(routes) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const target = routes[req.url || "/"];
      if (!target) {
        res.writeHead(404, { "content-type": "text/plain" });
        res.end("not found");
        return;
      }
      const status = target.status ?? 200;
      const contentType = target.contentType ?? "application/javascript; charset=utf-8";
      res.writeHead(status, { "content-type": contentType });
      res.end(target.body);
    });
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((done) => server.close(() => done())),
      });
    });
  });
}

describe("gwr-two-branch fixture and esm-verify.mjs", () => {
  it("passes on healthy branch-a including explicit lazy route entry", async () => {
    const srv = await startProcess(process.execPath, [bundlerPath, "--branch", "branch-a", "--port", "0"]);
    try {
      assert.equal(srv.info.branch, "branch-a");
      assert.equal(srv.info.marker, "branch-a-v1");
      const res = await runVerifier(["--url", `${srv.info.url}/`, "--entry", "/src/lazy-route.js"]);
      assert.equal(res.status, 0, res.stdout + res.stderr);
      assert.equal(res.json.ok, true);
      assert.equal(res.json.status, "ready");
      assert.ok(res.json.checked_modules >= 5);
    } finally {
      await srv.stop();
    }
  });

  it("passes on healthy branch-b with branch-b feature and extra exports", async () => {
    const srv = await startProcess(process.execPath, [bundlerPath, "--branch", "branch-b", "--port", "0"]);
    try {
      assert.equal(srv.info.branch, "branch-b");
      assert.equal(srv.info.marker, "branch-b-v2");
      const res = await runVerifier(["--url", `${srv.info.url}/`, "--entry", "/src/lazy-route.js"]);
      assert.equal(res.status, 0, res.stdout + res.stderr);
      assert.equal(res.json.ok, true);
      assert.equal(res.json.status, "ready");
      assert.ok(res.json.checked_modules >= 6);
    } finally {
      await srv.stop();
    }
  });

  it("catches all-200 poisoned cache missing named export 't' (--poison-cache and disk .cache/deps.json)", async () => {
    const tmpCache = fs.mkdtempSync(path.join(os.tmpdir(), "gwr-cache-"));
    const srv = await startProcess(process.execPath, [
      bundlerPath,
      "--branch",
      "branch-a",
      "--port",
      "0",
      "--cache-dir",
      tmpCache,
    ]);
    try {
      // Initially healthy
      const healthy = await runVerifier(["--url", `${srv.info.url}/`]);
      assert.equal(healthy.status, 0);
      assert.equal(healthy.json.status, "ready");

      // Poison disposable cache on disk while every route still returns HTTP 200 OK
      fs.writeFileSync(
        path.join(tmpCache, "deps.json"),
        JSON.stringify({ deps_version: "stale", omit_exports: ["t"], poisoned: true }),
      );

      const pageRes = await fetch(`${srv.info.url}/`);
      const depRes = await fetch(`${srv.info.url}/deps/dayjs.js?v=stale`);
      assert.equal(pageRes.status, 200);
      assert.equal(depRes.status, 200);

      const poisoned = await runVerifier(["--url", `${srv.info.url}/`]);
      assert.notEqual(poisoned.status, 0);
      assert.equal(poisoned.json.ok, false);
      assert.equal(poisoned.json.status, "broken_export");
      assert.ok(
        poisoned.json.missing_exports.some(
          (m) =>
            m.importer === "/src/app.js" &&
            m.specifier === "/deps/dayjs.js?v=stale" &&
            m.export_name === "t",
        ),
        `unexpected missing_exports: ${JSON.stringify(poisoned.json)}`,
      );
    } finally {
      await srv.stop();
      fs.rmSync(tmpCache, { recursive: true, force: true });
    }

    // Also verify --poison-cache flag mode directly without disk cache
    const poisonedSrv = await startProcess(process.execPath, [
      bundlerPath,
      "--branch",
      "branch-a",
      "--port",
      "0",
      "--poison-cache",
    ]);
    try {
      const flagRes = await runVerifier(["--url", `${poisonedSrv.info.url}/`]);
      assert.equal(flagRes.status, 1);
      assert.equal(flagRes.json.status, "broken_export");
      assert.ok(
        flagRes.json.missing_exports.some(
          (m) => m.importer === "/src/app.js" && m.specifier === "/deps/dayjs.js?v=stale" && m.export_name === "t",
        ),
      );
    } finally {
      await poisonedSrv.stop();
    }
  });

  it("handles re-exports, destructuring, comments, strings, templates, regexes, cycles, and query strings", async () => {
    const srv = await startStaticServer({
      "/": {
        contentType: "text/html; charset=utf-8",
        body: `<!-- <script type="module" src="/never-fetched.js"></script> -->
               <script type="module" src="/src/main.js?entry=1"></script>`,
      },
      "/src/main.js?entry=1": {
        body: `
          // import { ghost } from "/404-comment.js";
          /* export { fake } from "/404-block.js"; */
          import defVal, { renamedBar, fromCycleA, fromCycleB, destructuredA, destructuredC, asyncFn, MyClass, nsObj } from "/src/barrel.js";
          import { onlyV1 } from "/deps/mod.js?v=1";
          import { onlyV2 } from "/deps/mod.js?v=2";

          const s1 = "import { nope } from '/404-str.js'; export const fake1 = 1;";
          const s2 = 'import \\'escaped\\' from "/404-str2.js"';
          const tpl = \`prefix \${ { k: \`inner \${1 + 2} import { x } from "/404-tpl.js"\` }.k } export default 1\`;
          const re = /import\\s+\\{[^}]+\\}\\s+from\\s+['"]\\/404-re\\.js['"]/g;
          const div = (10 / 2) / 5;
          if (div > 0) /export\\s+const/.test(s1 + s2 + tpl + re);
          console.log(defVal, renamedBar, fromCycleA, fromCycleB, destructuredA, destructuredC, asyncFn, MyClass, nsObj, onlyV1, onlyV2);
        `,
      },
      "/src/barrel.js": {
        body: `
          export { default } from "/src/impl.js";
          export { foo as renamedBar } from "/src/impl.js";
          export * from "/src/cycle-a.js";
          export * as nsObj from "/src/impl.js";
          export const { destructuredA, nested: destructuredC = 42 } = { destructuredA: 1, nested: 2 };
          export async function asyncFn() { return 1; }
          export class MyClass {}
        `,
      },
      "/src/impl.js": {
        body: `
          export default function implDefault() {}
          export function foo() { return "bar"; }
        `,
      },
      "/src/cycle-a.js": {
        body: `
          export * from "/src/cycle-b.js";
          export const fromCycleA = "A";
        `,
      },
      "/src/cycle-b.js": {
        body: `
          export * from "/src/cycle-a.js";
          export const fromCycleB = "B";
        `,
      },
      "/deps/mod.js?v=1": {
        body: `export const onlyV1 = 1;`,
      },
      "/deps/mod.js?v=2": {
        body: `export const onlyV2 = 2;`,
      },
    });

    try {
      const okRes = await runVerifier(["--url", `${srv.url}/`]);
      assert.equal(okRes.status, 0, okRes.stdout + okRes.stderr);
      assert.equal(okRes.json.status, "ready");
      assert.equal(okRes.json.checked_modules, 7);
    } finally {
      await srv.close();
    }
  });

  it("distinguishes query-string variants and catches mismatched query export", async () => {
    const srv = await startStaticServer({
      "/": {
        contentType: "text/html; charset=utf-8",
        body: `<script type="module" src="/src/app.js"></script>`,
      },
      "/src/app.js": {
        body: `import { onlyV1 } from "/deps/mod.js?v=2"; console.log(onlyV1);`,
      },
      "/deps/mod.js?v=1": { body: `export const onlyV1 = 1;` },
      "/deps/mod.js?v=2": { body: `export const onlyV2 = 2;` },
    });
    try {
      const res = await runVerifier(["--url", `${srv.url}/`]);
      assert.equal(res.status, 1);
      assert.equal(res.json.status, "broken_export");
      assert.deepEqual(res.json.missing_exports, [
        { importer: "/src/app.js", specifier: "/deps/mod.js?v=2", export_name: "onlyV1" },
      ]);
    } finally {
      await srv.close();
    }
  });

  it("returns incomplete (never false broken_export) on --max-modules budget cap and unparsable syntax", async () => {
    const srv = await startStaticServer({
      "/": {
        contentType: "text/html; charset=utf-8",
        body: `<script type="module" src="/a.js"></script>`,
      },
      "/a.js": { body: `import { bVal } from "/b.js"; console.log(bVal);` },
      "/b.js": { body: `import { cVal } from "/c.js"; export const bVal = cVal;` },
      "/c.js": { body: `export const cVal = 3;` },
      "/bad.js": { body: `import { x } from "/unparsable.js"; console.log(x);` },
      "/unparsable.js": { body: `export const x = "unterminated string\n` },
    });
    try {
      // Budget cap of 1 module: /a.js fetched, /b.js capped -> incomplete (not broken_export)
      const capped = await runVerifier(["--url", `${srv.url}/`, "--max-modules", "1"]);
      assert.equal(capped.status, 2);
      assert.equal(capped.json.ok, false);
      assert.equal(capped.json.status, "incomplete");
      assert.equal(capped.json.missing_exports, undefined);

      // With --allow-incomplete, exits 0 with ok: true
      const allowed = await runVerifier(["--url", `${srv.url}/`, "--max-modules", "1", "--allow-incomplete"]);
      assert.equal(allowed.status, 0);
      assert.equal(allowed.json.ok, true);
      assert.equal(allowed.json.status, "incomplete");

      // Unparsable syntax -> incomplete, never false broken_export
      const unparsable = await runVerifier(["--url", `${srv.url}/`, "--entry", "/bad.js"]);
      assert.equal(unparsable.status, 2);
      assert.equal(unparsable.json.status, "incomplete");
      assert.equal(unparsable.json.missing_exports, undefined);
    } finally {
      await srv.close();
    }
  });

  it("exposes /healthz marker from backend.py for both branches", async () => {
    const srv = await startProcess("python3", [backendPath, "--branch", "branch-b", "--port", "0"]);
    try {
      const res = await fetch(`${srv.info.url}/healthz`);
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.deepEqual(body, { ok: true, marker: "branch-b-v2" });
    } finally {
      await srv.stop();
    }
  });

  it("rejects conflicting export * star re-exports as ambiguous per ECMA-262 ResolveExport", async () => {
    const srv = await startStaticServer({
      "/": {
        contentType: "text/html; charset=utf-8",
        body: `<script type="module" src="/src/main.js"></script>`,
      },
      "/src/main.js": {
        body: `import { foo } from "/src/barrel.js"; console.log(foo);`,
      },
      "/src/reexporter.js": {
        body: `export { foo } from "/src/barrel.js";`,
      },
      "/src/barrel.js": {
        body: `
          export * from "/src/a.js";
          export * from "/src/b.js";
        `,
      },
      "/src/a.js": {
        body: `export const foo = "from-a"; export const onlyA = 1;`,
      },
      "/src/b.js": {
        body: `export const foo = "from-b"; export const onlyB = 2;`,
      },
    });
    try {
      const res = await runVerifier(["--url", `${srv.url}/`]);
      assert.equal(res.status, 1, res.stdout + res.stderr);
      assert.equal(res.json.ok, false);
      assert.equal(res.json.status, "broken_export");
      assert.ok(
        res.json.ambiguous_exports?.some(
          (e) =>
            e.importer === "/src/main.js" &&
            e.specifier === "/src/barrel.js" &&
            e.export_name === "foo" &&
            e.reason === "ambiguous",
        ),
        `expected ambiguous export error, got: ${JSON.stringify(res.json)}`,
      );
      assert.match(res.json.reason ?? "", /ambiguous/i);

      // Explicit re-export of an ambiguous binding also fails verification.
      const reexpRes = await runVerifier(["--url", `${srv.url}/`, "--entry", "/src/reexporter.js"]);
      assert.equal(reexpRes.status, 1, reexpRes.stdout + reexpRes.stderr);
      assert.equal(reexpRes.json.status, "broken_export");
      assert.ok(
        reexpRes.json.ambiguous_exports?.some(
          (e) =>
            e.importer === "/src/reexporter.js" &&
            e.specifier === "/src/barrel.js" &&
            e.export_name === "foo" &&
            e.reason === "ambiguous",
        ),
        `expected ambiguous re-export error, got: ${JSON.stringify(reexpRes.json)}`,
      );
    } finally {
      await srv.close();
    }
  });

  it("allows explicit export { foo } from './a.js' to shadow conflicting export * from './b.js'", async () => {
    const srv = await startStaticServer({
      "/": {
        contentType: "text/html; charset=utf-8",
        body: `<script type="module" src="/src/main.js"></script>`,
      },
      "/src/main.js": {
        body: `import { foo, bar, localShadow } from "/src/barrel.js"; console.log(foo, bar, localShadow);`,
      },
      "/src/barrel.js": {
        body: `
          export { foo } from "/src/a.js";
          export const localShadow = "explicit-local";
          export * from "/src/b.js";
        `,
      },
      "/src/a.js": {
        body: `export const foo = "from-a";`,
      },
      "/src/b.js": {
        body: `export const foo = "from-b"; export const localShadow = "from-b"; export const bar = "from-b";`,
      },
    });
    try {
      const res = await runVerifier(["--url", `${srv.url}/`]);
      assert.equal(res.status, 0, res.stdout + res.stderr);
      assert.equal(res.json.ok, true);
      assert.equal(res.json.status, "ready");
    } finally {
      await srv.close();
    }
  });

  it("allows diamond export * resolving to the same origin binding and rejects bare export * default", async () => {
    const srv = await startStaticServer({
      "/": {
        contentType: "text/html; charset=utf-8",
        body: `<script type="module" src="/src/main.js"></script>`,
      },
      "/src/main.js": {
        body: `import { sharedVal, viaNamed } from "/src/barrel.js"; console.log(sharedVal, viaNamed);`,
      },
      "/src/bad-default.js": {
        body: `import def from "/src/barrel.js"; console.log(def);`,
      },
      "/src/barrel.js": {
        body: `
          export * from "/src/left.js";
          export * from "/src/right.js";
        `,
      },
      "/src/left.js": {
        body: `
          export * from "/src/shared.js";
          export { orig as viaNamed } from "/src/shared.js";
        `,
      },
      "/src/right.js": {
        body: `
          export * from "/src/shared.js";
          export { orig as viaNamed } from "/src/shared.js";
        `,
      },
      "/src/shared.js": {
        body: `
          export default "should-not-propagate-via-star";
          export const sharedVal = 42;
          export const orig = "same-origin";
        `,
      },
    });
    try {
      const okRes = await runVerifier(["--url", `${srv.url}/`]);
      assert.equal(okRes.status, 0, okRes.stdout + okRes.stderr);
      assert.equal(okRes.json.ok, true);
      assert.equal(okRes.json.status, "ready");

      // Bare `export *` must never re-export `default`.
      const defRes = await runVerifier(["--url", `${srv.url}/`, "--entry", "/src/bad-default.js"]);
      assert.equal(defRes.status, 1, defRes.stdout + defRes.stderr);
      assert.equal(defRes.json.status, "broken_export");
      assert.ok(
        defRes.json.missing_exports?.some(
          (m) =>
            m.importer === "/src/bad-default.js" &&
            m.specifier === "/src/barrel.js" &&
            m.export_name === "default",
        ),
      );
    } finally {
      await srv.close();
    }
  });
});
