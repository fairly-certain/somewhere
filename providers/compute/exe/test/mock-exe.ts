/**
 * Realistic mock HTTPS server emulating `exe.dev` (`POST /exec`) for unit
 * tests and `forge provider conform` (15/15 checks).
 *
 * Uses Bun's HTTPS server (`startMockExeServer`) with a local self-signed TLS
 * cert when run standalone for conformance, or HTTP when bound dynamically in
 * unit tests.
 */
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * macOS hosts have `/usr/bin/true` and no `/bin/true`, so a guest `waitForExecReady` probe run
 * on the host shell would exit 127. Rewrite each `/bin/true` word to the PATH `true`.
 */
function portableBinTrue(cmd: string): string {
  const b64Match = /^echo\s+([A-Za-z0-9+/=]+)\s*\|\s*base64\s+-d\s*\|\s*sh$/.exec(cmd.trim());
  if (b64Match) {
    const decoded = Buffer.from(b64Match[1]!, "base64").toString("utf8");
    const rewritten = portableBinTrue(decoded);
    return rewritten === decoded ? cmd : `echo ${Buffer.from(rewritten, "utf8").toString("base64")} | base64 -d | sh`;
  }
  if (cmd.trim() === "/bin/true") return "true";
  return cmd.replace(/(^|[\s;&|('"])\/bin\/true(?=$|[\s;&|)'"])/g, "$1true");
}

interface MockVm {
  vm_name: string;
  status: "running" | "paused";
  allocated_cpus: number;
  memory_capacity_bytes: number;
  disk_capacity_bytes: number;
  region: string;
  region_display: string;
  https_url: string;
  proxy_port: number;
  proxy_share: "private" | "public";
  tags: string[];
  comment: string;
  generation: number;
  homeDir: string;
}

interface StoredOp {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
}

function splitShellArgs(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        cur += ch;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '"') {
        inDouble = false;
      } else if (ch === "\\" && i + 1 < line.length) {
        cur += line[++i]!;
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === "'" ) {
      inSingle = true;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "\\" && i + 1 < line.length) {
      cur += line[++i]!;
    } else if (/\s/.test(ch)) {
      if (cur.length > 0) {
        out.push(cur);
        cur = "";
      }
    } else {
      cur += ch;
    }
  }
  if (cur.length > 0) out.push(cur);
  return out;
}

function parseSizeBytes(raw: string | undefined, defaultGiB: number): number {
  if (!raw) return defaultGiB * 1024 * 1024 * 1024;
  const m = /^(\d+)/.exec(raw.trim());
  const gib = m ? Number(m[1]) : defaultGiB;
  return Math.max(1, gib) * 1024 * 1024 * 1024;
}

export interface MockExeOptions {
  port?: number;
  token?: string;
  region?: string;
  tls?: { cert: string; key: string };
  /** When set, emulates a tag-scoped exe.dev SSH key: rejects `--tag` with 422 and auto-applies this tag on `new`. */
  scopedTag?: string;
  /** Format for the 422 tag-scoped error body (default: "json"). */
  scopedTagErrorFormat?: "json" | "text";
  /** When true, GET /v1/operations/* returns 404 without a revision (matching real exe.dev). */
  disableOperationsLedger?: boolean;
  /** When true, `ls --json` omits VM comments so tag-only ownership matching is exercised. */
  omitCommentsInList?: boolean;
  /** When true, mimics real exe.dev where `cp` copies `src.comment` and `comment` command is unsupported. */
  inheritCommentOnCopy?: boolean;
}

export function startMockExeServer(options?: MockExeOptions) {
  const expectedToken = options?.token ?? "exe1.mock-test-token";
  const region = options?.region ?? "fra";
  const scopedTag = options?.scopedTag;
  const scopedTagErrorFormat = options?.scopedTagErrorFormat ?? "json";
  const rootTmp = mkdtempSync(join(tmpdir(), "forge-mock-exe-"));
  const vms = new Map<string, MockVm>();
  const ops = new Map<string, StoredOp>();
  const commands: string[] = [];
  let revision = 1;

  const publicVm = (vm: MockVm) => {
    const { homeDir: _h, ...rest } = vm;
    return rest;
  };

  const jsonResp = (status: number, body: unknown, extraHeaders?: Record<string, string>) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json", ...extraHeaders },
    });

  const scopedTagErrorResp = () =>
    scopedTagErrorFormat === "text"
      ? new Response("--tag SSH key scoped to tag\n", {
          status: 422,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        })
      : jsonResp(422, { error: "--tag SSH key scoped to tag" });

  const server = Bun.serve({
    port: options?.port ?? 0,
    hostname: "127.0.0.1",
    ...(options?.tls ? { tls: options.tls } : {}),
    async fetch(req) {
      const auth = req.headers.get("authorization") ?? "";
      if (auth !== `Bearer ${expectedToken}`) {
        return jsonResp(401, { error: "unauthorized" });
      }
      const url = new URL(req.url);

      if (req.method === "GET" && url.pathname.startsWith("/v1/operations/")) {
        if (options?.disableOperationsLedger) {
          return jsonResp(404, { error: "not found" });
        }
        const key = decodeURIComponent(url.pathname.slice("/v1/operations/".length));
        const op = ops.get(key);
        if (!op) return jsonResp(404, { revision });
        return jsonResp(200, op);
      }

      if (req.method === "POST" && url.pathname === "/exec") {
        const idemKey = req.headers.get("idempotency-key") ?? undefined;
        const rawBody = await req.text();
        if (Buffer.byteLength(rawBody, "utf8") > 65_536) {
          return jsonResp(413, { error: "request body exceeds 64KB limit" });
        }
        const bodyText = rawBody.trim();
        commands.push(bodyText);
        const tokens = splitShellArgs(bodyText);
        const cmd = tokens[0] ?? "";

        if (cmd === "whoami") {
          return jsonResp(200, { email: "mock@forge.test", region, region_display: "Frankfurt, Germany" });
        }

        if (cmd === "ls") {
          const list = [...vms.values()].map((vm) => {
            const pub = publicVm(vm);
            return options?.omitCommentsInList ? { ...pub, comment: "" } : pub;
          });
          return jsonResp(200, { vms: list });
        }

        if (cmd === "new") {
          if (idemKey && ops.has(idemKey)) {
            const prev = ops.get(idemKey)!;
            return jsonResp(prev.status, prev.response, { "Idempotent-Replayed": "true" });
          }
          let name = `vm-${revision}`;
          let cpu = 2;
          let memBytes = 8 * 1024 * 1024 * 1024;
          let diskBytes = 25 * 1024 * 1024 * 1024;
          let tags: string[] = [];
          let hasTagFlag = false;
          let comment = "";
          for (let i = 1; i < tokens.length; i++) {
            const t = tokens[i]!;
            if (t.startsWith("--name=")) name = t.slice("--name=".length);
            else if (t.startsWith("--cpu=")) cpu = Number(t.slice("--cpu=".length)) || 2;
            else if (t.startsWith("--memory=")) memBytes = parseSizeBytes(t.slice("--memory=".length), 8);
            else if (t.startsWith("--disk=")) diskBytes = parseSizeBytes(t.slice("--disk=".length), 25);
            else if (t.startsWith("--tag=") || t === "--tag") {
              hasTagFlag = true;
              if (t.startsWith("--tag=")) tags = t.slice("--tag=".length).split(",").filter(Boolean);
            } else if (t.startsWith("--comment=")) comment = t.slice("--comment=".length);
          }
          if (scopedTag && hasTagFlag) {
            return scopedTagErrorResp();
          }
          if (scopedTag && tags.length === 0) {
            tags = [scopedTag];
          }
          if (vms.has(name)) {
            return jsonResp(409, { error: `VM ${name} already exists` });
          }
          revision++;
          const homeDir = join(rootTmp, `vm-${name}-${revision}`);
          mkdirSync(homeDir, { recursive: true });
          const vm: MockVm = {
            vm_name: name,
            status: "paused",
            allocated_cpus: cpu,
            memory_capacity_bytes: memBytes,
            disk_capacity_bytes: diskBytes,
            region,
            region_display: "Frankfurt, Germany",
            https_url: `https://${name}.exe.xyz`,
            proxy_port: 8000,
            proxy_share: "private",
            tags,
            comment,
            generation: revision,
            homeDir,
          };
          vms.set(name, vm);
          const pub = publicVm(vm);
          if (idemKey) {
            ops.set(idemKey, { key: idemKey, method: "POST", path: "/exec#new", status: 200, response: pub });
          }
          return jsonResp(200, pub);
        }

        if (cmd === "rm") {
          if (idemKey && ops.has(idemKey)) {
            const prev = ops.get(idemKey)!;
            return jsonResp(prev.status, prev.response, { "Idempotent-Replayed": "true" });
          }
          const name = tokens[1] ?? "";
          const vm = vms.get(name);
          if (!vm) return jsonResp(404, { error: `VM ${name} not found` });
          vms.delete(name);
          rmSync(vm.homeDir, { recursive: true, force: true });
          revision++;
          const pub = publicVm(vm);
          if (idemKey) {
            ops.set(idemKey, { key: idemKey, method: "DELETE", path: `/exec#rm:${name}`, status: 200, response: pub });
          }
          return jsonResp(200, pub);
        }

        if (cmd === "pause" || cmd === "resume") {
          if (idemKey && ops.has(idemKey)) {
            const prev = ops.get(idemKey)!;
            const d = prev.response as { vm: ReturnType<typeof publicVm> };
            return jsonResp(prev.status, { vm: d.vm, status: d.vm.status, generation: d.vm.generation }, { "Idempotent-Replayed": "true" });
          }
          const name = tokens[1] ?? "";
          const vm = vms.get(name);
          if (!vm) return jsonResp(404, { error: `VM ${name} not found` });
          const want: "paused" | "running" = cmd === "pause" ? "paused" : "running";
          const changed = vm.status !== want;
          if (changed) {
            vm.status = want;
            vm.generation++;
            revision++;
          }
          const pub = publicVm(vm);
          if (idemKey) {
            ops.set(idemKey, {
              key: idemKey,
              method: "POST",
              path: `/exec#${cmd}`,
              status: 200,
              response: { vm: pub, changed, action: cmd === "pause" ? "stop" : "start" },
            });
          }
          return jsonResp(200, { status: vm.status, vm_name: vm.vm_name, generation: vm.generation, vm: pub });
        }

        if (cmd === "cp") {
          if (idemKey && ops.has(idemKey)) {
            const prev = ops.get(idemKey)!;
            const resp = (prev.response as { vm?: unknown }).vm ?? prev.response;
            return jsonResp(prev.status, resp, { "Idempotent-Replayed": "true" });
          }
          const srcName = tokens[1] ?? "";
          const dstName = tokens[2] ?? "";
          const src = vms.get(srcName);
          if (!src) return jsonResp(404, { error: `source VM ${srcName} not found` });
          if (!dstName) return jsonResp(400, { error: "destination name required" });
          if (vms.has(dstName)) return jsonResp(409, { error: `VM ${dstName} already exists` });
          revision++;
          const copyTags = !tokens.includes("--copy-tags=false");
          const dstHome = join(rootTmp, `vm-${dstName}-${revision}`);
          mkdirSync(dstHome, { recursive: true });
          cpSync(src.homeDir, dstHome, { recursive: true });
          const dst: MockVm = {
            ...src,
            vm_name: dstName,
            https_url: `https://${dstName}.exe.xyz`,
            tags: copyTags ? [...src.tags] : [],
            comment: options?.inheritCommentOnCopy ? src.comment : "",
            generation: revision,
            homeDir: dstHome,
          };
          vms.set(dstName, dst);
          const pub = publicVm(dst);
          if (idemKey) {
            const isSnap = dstName.startsWith("fgsnap-");
            ops.set(idemKey, {
              key: idemKey,
              method: "POST",
              path: `/exec#cp`,
              status: 200,
              response: isSnap ? { capture: dstName, vm: publicVm(src) } : pub,
            });
          }
          return jsonResp(200, pub);
        }

        if (cmd === "tag") {
          if (scopedTag) return scopedTagErrorResp();
          const name = tokens[1] ?? "";
          const vm = vms.get(name);
          if (!vm) return jsonResp(404, { error: `VM ${name} not found` });
          const add = tokens.slice(2).filter((t) => !t.startsWith("-"));
          vm.tags = [...new Set([...vm.tags, ...add])];
          return jsonResp(200, publicVm(vm));
        }

        if (cmd === "comment") {
          if (options?.inheritCommentOnCopy) {
            return jsonResp(422, { error: "unsupported command: comment" });
          }
          const name = tokens[1] ?? "";
          const vm = vms.get(name);
          if (!vm) return jsonResp(404, { error: `VM ${name} not found` });
          vm.comment = tokens[2] ?? "";
          return jsonResp(200, publicVm(vm));
        }

        if (cmd === "share" && tokens[1] === "port") {
          const name = tokens[2] ?? "";
          const port = Number(tokens[3] ?? 8000);
          const vm = vms.get(name);
          if (!vm) return jsonResp(404, { error: `VM ${name} not found` });
          vm.proxy_port = port;
          return jsonResp(200, publicVm(vm));
        }

        if (cmd === "ssh") {
          const name = tokens[1] ?? "";
          const vm = vms.get(name);
          if (!vm) return jsonResp(404, { error: `VM ${name} not found` });
          if (vm.status !== "running") return jsonResp(409, { error: `VM ${name} is paused` });
          // Emulate real exe.dev `ssh <vm> '<shell command>'` (lobby unquotes args,
          // then joins and passes the command to the guest shell via `sh -c`).
          const remoteShellCmd = portableBinTrue(tokens.slice(2).join(" "));
          const proc = spawnSync("sh", ["-c", remoteShellCmd], {
            cwd: vm.homeDir,
            env: { ...process.env, HOME: vm.homeDir },
            encoding: "utf8",
            timeout: 30_000,
          });
          const merged = `${proc.stdout ?? ""}${proc.stderr ?? ""}`;
          return new Response(merged, {
            status: 200,
            headers: {
              "Content-Type": "text/plain; charset=utf-8",
              "X-Exe-Exit": String(proc.status ?? 0),
            },
          });
        }

        return jsonResp(422, { error: `unsupported mock command: ${cmd}` });
      }

      return jsonResp(404, { error: `unknown route ${req.method} ${url.pathname}` });
    },
  });

  return {
    server,
    baseUrl: `http://127.0.0.1:${server.port}`,
    commands,
    seedVm(seed: { vm_name: string; tags?: string[]; comment?: string; status?: "running" | "paused" }) {
      revision++;
      const homeDir = join(rootTmp, `vm-${seed.vm_name}-${revision}`);
      mkdirSync(homeDir, { recursive: true });
      vms.set(seed.vm_name, {
        vm_name: seed.vm_name,
        status: seed.status ?? "paused",
        allocated_cpus: 2,
        memory_capacity_bytes: 8 * 1024 * 1024 * 1024,
        disk_capacity_bytes: 25 * 1024 * 1024 * 1024,
        region,
        region_display: "Frankfurt, Germany",
        https_url: `https://${seed.vm_name}.exe.xyz`,
        proxy_port: 8000,
        proxy_share: "private",
        tags: seed.tags ?? [],
        comment: seed.comment ?? "",
        generation: revision,
        homeDir,
      });
    },
    stop() {
      server.stop(true);
      rmSync(rootTmp, { recursive: true, force: true });
    },
  };
}

if (import.meta.main) {
  const port = Number(process.env.MOCK_EXE_PORT ?? "47114");
  const certFile = process.env.MOCK_EXE_CERT;
  const keyFile = process.env.MOCK_EXE_KEY;
  const tls =
    certFile && keyFile
      ? {
          cert: await Bun.file(certFile).text(),
          key: await Bun.file(keyFile).text(),
        }
      : undefined;
  const mock = startMockExeServer({
    port,
    token: process.env.EXE_DEV_API_KEY ?? "exe1.mock-test-token",
    tls,
  });
  console.log(`mock-exe listening on ${tls ? "https" : "http"}://127.0.0.1:${mock.server.port}`);
}
