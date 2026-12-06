import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import {
  Reason,
  type HttpResponse,
  type Net,
  type RunOutputWriter,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  DEFAULT_LIMA_SOCKET,
  startLimaBridge,
  validateNormalizedGuestCwd,
} from "../bridge/server.ts";
import { createLimaProvider, DEST_LIMA_BRIDGE } from "../src/provider.ts";
import { createFakeLimaRunner } from "./mock-lima.ts";

/** Adapts `Net.http` calls directly to a real local Unix domain socket using Bun's `fetch({ unix })`. */
function makeUnixBridgeNet(unixSocket: string): Net {
  return {
    async http(
      dest: string,
      opts: {
        method: string;
        path: string;
        json?: unknown;
        headers?: Array<[string, string]> | Record<string, string>;
        signal?: AbortSignal;
      },
    ): Promise<HttpResponse> {
      if (dest !== DEST_LIMA_BRIDGE) {
        throw new Error(`unexpected destination ${dest}`);
      }
      const headers: Record<string, string> = {};
      if (Array.isArray(opts.headers)) {
        for (const [k, v] of opts.headers) headers[k] = v;
      } else if (opts.headers) {
        Object.assign(headers, opts.headers);
      }
      let body: string | undefined;
      if (opts.json !== undefined) {
        headers["content-type"] = "application/json";
        body = JSON.stringify(opts.json);
      }
      const resp = await fetch(`http://localhost${opts.path}`, {
        unix: unixSocket,
        method: opts.method,
        headers,
        body,
        signal: opts.signal,
      } as RequestInit);
      const buf = new Uint8Array(await resp.arrayBuffer());
      const text = Buffer.from(buf).toString("utf8");
      const hdrs: Array<[string, string]> = [];
      resp.headers.forEach((v, k) => hdrs.push([k, v]));
      return {
        status: resp.status,
        headers: hdrs,
        body: buf,
        text: () => text,
        json: <T>() => JSON.parse(text) as T,
        header: (name: string) => resp.headers.get(name) ?? undefined,
      };
    },
  } as unknown as Net;
}

function makeCx(key: string) {
  return {
    attempt: { operation: key, restart: 0, fence: 1 },
    key,
    daemon: { id: "daemon-local" },
    capability: "test",
    signal: new AbortController().signal,
    metadata: {},
  };
}

function makeReadCx(instance = "lima-test") {
  return {
    instance,
    clock: { now: () => new Date("2026-12-06T00:00:00Z"), isManual: () => true },
    signal: new AbortController().signal,
  };
}

function collectOutput(): {
  writer: RunOutputWriter;
  stdout: () => string;
  stderr: () => string;
  stdoutBytes: () => Uint8Array;
} {
  const outChunks: Buffer[] = [];
  const errChunks: Buffer[] = [];
  return {
    writer: {
      stdout: async (chunk) => {
        outChunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.from(chunk));
      },
      stderr: async (chunk) => {
        errChunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.from(chunk));
      },
      truncated: () => {},
    },
    stdout: () => Buffer.concat(outChunks).toString("utf8"),
    stderr: () => Buffer.concat(errChunks).toString("utf8"),
    stdoutBytes: () => new Uint8Array(Buffer.concat(outChunks)),
  };
}

describe("provider-lima manifest, bridge validation, and full Unix-socket lifecycle", () => {
  test("declares local VM constraints (amd64 + arm64), unix socket destination, and all 8 verbs", () => {
    const app = createLimaProvider();
    const { manifest } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-lima");
    const provider = manifest.provider as Record<string, unknown>;
    expect(provider.kind).toBe("lima");
    expect(provider.verbs).toEqual([
      "inventory",
      "allocate",
      "start",
      "stop",
      "run",
      "capture",
      "restore",
      "delete",
    ]);
    expect(provider.ready).toEqual(["runtime"]);
    expect(provider.sockets).toEqual([{ pointer: "/socket", default: DEFAULT_LIMA_SOCKET }]);
    const constraints = provider.constraints as Record<string, unknown>;
    expect(constraints.architectures).toEqual(["amd64", "arm64"]);
    expect(constraints.isolation).toBe("vm");
    expect(constraints.persistence).toBe("persistent");
    expect(constraints.allocation).toBe("allocate");

    // Normalized guest cwd validation rejects traversal and sibling prefixes
    expect(validateNormalizedGuestCwd("/root", "/root")).toBe("/root");
    expect(validateNormalizedGuestCwd("/root/project/sub", "/root")).toBe("/root/project/sub");
    expect(() => validateNormalizedGuestCwd("/root/../etc", "/root")).toThrow();
    expect(() => validateNormalizedGuestCwd("/rootfoo", "/root")).toThrow();
  });

  test("full lifecycle over real Unix socket: allocate -> run (UTF-8, binary stdin, split streams, exit codes, under_home) -> stop -> start -> capture -> restore (in_place & new) -> retire -> delete -> economics -> checkReady", async () => {
    // Keep Unix socket path short (< 100 bytes) for macOS & Linux compatibility.
    const dir = mkdtempSync("/tmp/sw-lima-t-");
    const unixSocket = join(dir, "lima.sock");
    const fake = createFakeLimaRunner(dir);
    const bridge = await startLimaBridge({ unixSocket, runner: fake.runner });
    try {
      const app = createLimaProvider();
      const inst = await app.spec.configure(
        { socket: unixSocket, cpus: 2, memory_mib: 2048 },
        { instance: "lima-test", clock: makeReadCx().clock, net: makeUnixBridgeNet(unixSocket) },
      );

      // checkReady (online & offline runner)
      const ready = await inst.checkReady!("runtime");
      expect(ready.holds).toBe(true);
      expect(ready.detail).toContain("limactl version 2.3.0-mock");

      // allocate
      const alloc = await inst.allocate!(makeCx("k-alloc"), { name: "dev-vm", spec: { cpus: 2, memory_mib: 2048 } });
      expect(alloc.action).toBe("create");
      expect(alloc.resource.name).toBe("dev-vm");
      expect(alloc.resource.state.kind).toBe("running");
      expect(alloc.resource.generation).toBe(1);
      expect(
        fake.history.some(
          (args) => args[0] === "create" && args.includes("--cpus=2") && args.includes("--memory=2") && args.includes("--tty=false"),
        ),
      ).toBe(true);

      // idempotent allocate replay
      const replay = await inst.allocate!(makeCx("k-alloc"), { name: "dev-vm", spec: { cpus: 2, memory_mib: 2048 } });
      expect(replay.repeated).toBe(true);
      expect(replay.resource.id).toBe(alloc.resource.id);

      // run: UTF-8 stdin + split stdout/stderr + non-zero exit code
      const out1 = collectOutput();
      const ran1 = await inst.run!(
        makeCx("k-run-utf8"),
        {
          machine: "dev-vm",
          argv: ["sh", "-c", "cat > greeting.txt && cat greeting.txt && printf 'warn-msg\\n' >&2 && exit 9"],
          dir: "home",
          stdin: Buffer.from("hello from lima\n", "utf8"),
          timeoutMs: 15_000,
          timeoutRaw: "PT15S",
        },
        out1.writer,
      );
      expect(ran1).toEqual({ kind: "exited", status: 9 });
      expect(out1.stdout()).toBe("hello from lima\n");
      expect(out1.stderr()).toBe("warn-msg\n");

      // run: binary stdin round-trip with exact SHA-256 verification
      const binaryData = new Uint8Array(256);
      for (let i = 0; i < 256; i++) binaryData[i] = i;
      const expectedSha = createHash("sha256").update(binaryData).digest("hex");
      const out2 = collectOutput();
      const ran2 = await inst.run!(
        makeCx("k-run-bin"),
        {
          machine: "dev-vm",
          argv: [
            "sh",
            "-c",
            "mkdir -p workspace && cat > workspace/raw.bin && (sha256sum workspace/raw.bin 2>/dev/null || shasum -a 256 workspace/raw.bin) | awk '{print $1}'",
          ],
          dir: "home",
          stdin: binaryData,
          timeoutMs: 15_000,
          timeoutRaw: "PT15S",
        },
        out2.writer,
      );
      expect(ran2).toEqual({ kind: "exited", status: 0 });
      expect(out2.stdout().trim()).toBe(expectedSha);

      // run: under_home + env passing
      const out3 = collectOutput();
      const ran3 = await inst.run!(
        makeCx("k-run-sub"),
        {
          machine: "dev-vm",
          argv: ["sh", "-c", "printf '%s:%s' \"$FOO\" \"$(ls raw.bin)\""],
          dir: { under_home: "workspace" },
          env: { FOO: "bar-val" },
          timeoutMs: 15_000,
          timeoutRaw: "PT15S",
        },
        out3.writer,
      );
      expect(ran3).toEqual({ kind: "exited", status: 0 });
      expect(out3.stdout()).toBe("bar-val:raw.bin");

      // stop -> run returns not_running -> start
      const stopped = await inst.stop!(makeCx("k-stop"), { resource: "dev-vm", generation: 1 });
      expect(stopped.changed).toBe(true);
      expect(stopped.resource.state.kind).toBe("stopped");
      expect(stopped.resource.generation).toBe(2);

      const ranStopped = await inst.run!(
        makeCx("k-run-stopped"),
        { machine: "dev-vm", argv: ["true"], dir: "home", timeoutMs: 5_000, timeoutRaw: "PT5S" },
        collectOutput().writer,
      );
      expect(ranStopped.kind).toBe("not_running");

      const started = await inst.start!(makeCx("k-start"), { resource: "dev-vm", generation: 2 });
      expect(started.changed).toBe(true);
      expect(started.resource.state.kind).toBe("running");
      expect(started.resource.generation).toBe(3);

      // stop before capture (Protocol 2: capture requires a stopped machine)
      const stoppedForCap = await inst.stop!(makeCx("k-stop-cap"), { resource: "dev-vm", generation: 3 });
      expect(stoppedForCap.resource.state.kind).toBe("stopped");
      expect(stoppedForCap.resource.generation).toBe(4);

      // capture (uses limactl clone)
      const cap = await inst.capture!(makeCx("k-cap"), { resource: "dev-vm", generation: 4 });
      expect(cap.action).toBe("checkpoint");
      expect(cap.capture).toStartWith("lima-test::");
      expect(cap.resource.state.kind).toBe("stopped");

      // Start, mutate file in VM after capture, then stop before in_place restore
      await inst.start!(makeCx("k-start-mut"), { resource: "dev-vm", generation: 4 });
      await inst.run!(
        makeCx("k-mutate"),
        {
          machine: "dev-vm",
          argv: ["sh", "-c", "echo mutated > greeting.txt"],
          dir: "home",
          timeoutMs: 10_000,
          timeoutRaw: "PT10S",
        },
        collectOutput().writer,
      );
      await inst.stop!(makeCx("k-stop-res"), { resource: "dev-vm", generation: 5 });

      // restore in_place: preserves resource ID, bumps generation, and rolls back disk state
      const restoredInPlace = await inst.restore!(makeCx("k-res-in"), {
        capture: cap.capture,
        into: { in_place: { resource: "dev-vm", generation: 6 } },
      });
      expect(restoredInPlace.resource.id).toBe(alloc.resource.id);
      expect(restoredInPlace.resource.generation).toBe(7);
      expect(restoredInPlace.resource.state.kind).toBe("running");

      const outRolledBack = collectOutput();
      await inst.run!(
        makeCx("k-verify-rollback"),
        { machine: "dev-vm", argv: ["cat", "greeting.txt"], dir: "home", timeoutMs: 10_000, timeoutRaw: "PT10S" },
        outRolledBack.writer,
      );
      expect(outRolledBack.stdout()).toBe("hello from lima\n");

      // restore into new VM
      const restoredNew = await inst.restore!(makeCx("k-res-new"), {
        capture: cap.capture,
        into: { new: { name: "dev-vm-clone", spec: {} } },
      });
      expect(restoredNew.resource.name).toBe("dev-vm-clone");
      expect(restoredNew.resource.state.kind).toBe("running");
      const outClone = collectOutput();
      await inst.run!(
        makeCx("k-verify-clone"),
        { machine: "dev-vm-clone", argv: ["cat", "greeting.txt"], dir: "home", timeoutMs: 10_000, timeoutRaw: "PT10S" },
        outClone.writer,
      );
      expect(outClone.stdout()).toBe("hello from lima\n");

      // lookup confirms recorded allocation
      const found = await inst.lookup!(
        makeCx("k-alloc"),
        { verb: "allocate", request: { name: "dev-vm", spec: {} } },
      );
      expect(found.kind).toBe("completed");

      // preview
      const preview = await inst.preview!(makeReadCx(), "dev-vm", 3000);
      expect(preview.url).toBe("http://127.0.0.1:3000");

      // economics: local_free, residency: local, $0 running & stopped
      const econ = await inst.economics!(makeReadCx());
      expect(econ.billing_model).toBe("local_free");
      expect(econ.data_locality?.residency).toBe("local");
      expect(econ.tiers[0]?.running_usd_per_hour).toBe(0);
      expect(econ.tiers[0]?.stopped_usd_per_day).toBe(0);

      // retire capture
      const retired = await inst.retire!(makeCx("k-retire"), { capture: cap.capture, resource: "dev-vm" });
      expect(retired.action).toBe("retire");

      // stop before delete (Protocol 2: delete starts from a stopped or broken machine)
      await inst.stop!(makeCx("k-stop-del-1"), { resource: "dev-vm", generation: 7 });
      await inst.stop!(makeCx("k-stop-del-2"), { resource: "dev-vm-clone", generation: 1 });

      // stale generation delete refused
      await expect(
        inst.delete!(makeCx("k-del-stale"), { id: restoredInPlace.resource.id, generation: 1 }),
      ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_TARGET_CHANGED });

      // delete both VMs
      await inst.delete!(makeCx("k-del-1"), { id: restoredInPlace.resource.id, generation: 8 });
      await inst.delete!(makeCx("k-del-2"), { id: restoredNew.resource.id, generation: 2 });
      const invAfter = await inst.list(makeReadCx(), { names: [] });
      expect(invAfter.resources).toEqual([]);
      expect(fake.vms.size).toBe(0);

      // checkReady reports false when limactl is unavailable
      fake.setAvailable(false);
      const notReady = await inst.checkReady!("runtime");
      expect(notReady.holds).toBe(false);
    } finally {
      await bridge.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
