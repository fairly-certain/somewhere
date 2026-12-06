import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  NetError,
  OutcomeUnknown,
  Reason,
  type HttpResponse,
  type Net,
  type RunOutputWriter,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";
import {
  defaultLimaSocket,
  defaultLimaStateFile,
  ensureSocketDir,
  limaVmNameFor,
  startLimaBridge,
  validateLimaTemplate,
  validateLimaVmType,
  validateNormalizedGuestCwd,
} from "../bridge/server.ts";
import {
  createLimaProvider,
  DEFAULT_LIMA_SOCKET,
  defaultLimaSocket as providerDefaultLimaSocket,
  DEST_LIMA_BRIDGE,
} from "../src/provider.ts";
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

describe("provider-lima manifest, security hardening, durable state, and full Unix-socket lifecycle", () => {
  test("declares local VM constraints, validates template/vm_type/cwd, and hashes VM names unambiguously", () => {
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
    // Unified per-UID default socket path between provider.ts and bridge/server.ts
    const expectedUid = typeof process.getuid === "function" ? process.getuid() : 0;
    expect(defaultLimaSocket()).toBe(`/tmp/sw-lima-${expectedUid}/bridge.sock`);
    expect(providerDefaultLimaSocket()).toBe(defaultLimaSocket());
    expect(DEFAULT_LIMA_SOCKET).toBe(defaultLimaSocket());
    expect(DEFAULT_LIMA_SOCKET.length).toBeLessThanOrEqual(100);

    // Durable default state path under XDG_STATE_HOME (isolated hash for custom sockets)
    expect(defaultLimaStateFile(defaultLimaSocket(), { XDG_STATE_HOME: "/var/state" })).toBe(
      "/var/state/somewhere/lima/state.json",
    );
    expect(defaultLimaStateFile("/tmp/custom-test/bridge.sock", { XDG_STATE_HOME: "/var/state" })).toMatch(
      /^\/var\/state\/somewhere\/lima\/state-[0-9a-f]{12}\.json$/,
    );

    // Normalized guest cwd validation rejects traversal and sibling prefixes
    expect(validateNormalizedGuestCwd("/tmp", "/tmp")).toBe("/tmp");
    expect(validateNormalizedGuestCwd("/tmp/project/sub", "/tmp")).toBe("/tmp/project/sub");
    expect(() => validateNormalizedGuestCwd("/tmp/../etc", "/tmp")).toThrow();
    expect(() => validateNormalizedGuestCwd("/tmpfoo", "/tmp")).toThrow();

    // Template canonicalization & rejection of local YAML / paths / URLs
    expect(validateLimaTemplate("template:ubuntu-24.04")).toBe("template:ubuntu-24.04");
    expect(validateLimaTemplate("alpine")).toBe("template:alpine");
    expect(validateLimaTemplate("ubuntu-lts")).toBe("template:ubuntu-lts");
    expect(() => validateLimaTemplate("local.yaml")).toThrow();
    expect(() => validateLimaTemplate("custom.YML")).toThrow();
    expect(() => validateLimaTemplate("template:local.yaml")).toThrow();
    expect(() => validateLimaTemplate("https://evil.example/a.yaml")).toThrow();
    expect(() => validateLimaTemplate("--mount=host")).toThrow();
    expect(() => validateLimaTemplate("../evil.yaml")).toThrow();
    expect(() => validateLimaTemplate("/etc/passwd")).toThrow();
    expect(validateLimaVmType("qemu")).toBe("qemu");
    expect(validateLimaVmType("vz")).toBe("vz");
    expect(() => validateLimaVmType("wsl2")).toThrow();
    expect(() => validateLimaVmType("krunkit")).toThrow();

    // Unambiguous VM name hashing prevents delimiter & case collisions
    expect(limaVmNameFor("a-b", "c")).not.toBe(limaVmNameFor("a", "b-c"));
    expect(limaVmNameFor("inst", "Foo")).not.toBe(limaVmNameFor("inst", "foo"));
  });

  test("disables host mounts, refuses hijacking live socket, persists durable state across restart, and handles crash-safe restore", async () => {
    const dir = mkdtempSync("/tmp/sw-lima-t-");
    const unixSocket = join(dir, "lima.sock");
    const stateFile = join(dir, "state.json");
    const fake = createFakeLimaRunner(dir);
    let bridge = await startLimaBridge({ unixSocket, stateFile, runner: fake.runner });
    try {
      // Live-bridge hijack probe refuses a second bridge on the same active socket
      await expect(
        startLimaBridge({ unixSocket, stateFile, runner: fake.runner }),
      ).rejects.toThrow(/refusing to hijack live Lima bridge/i);

      const app = createLimaProvider();
      const inst = await app.spec.configure(
        { socket: unixSocket, cpus: 2, memory_mib: 2048, vm_type: "qemu", template: "template:ubuntu" },
        { instance: "lima-test", clock: makeReadCx().clock, net: makeUnixBridgeNet(unixSocket) },
      );

      const ready = await inst.checkReady!("runtime");
      expect(ready.holds).toBe(true);
      expect(ready.detail).toContain("limactl version 2.3.0-mock");

      // allocate -> Stopped VM with host mounts disabled (--mount-none --set=.mounts=[])
      const alloc = await inst.allocate!(makeCx("k-alloc"), { name: "dev-vm", spec: { cpus: 2, memory_mib: 2048 } });
      expect(alloc.action).toBe("create");
      expect(alloc.resource.name).toBe("dev-vm");
      expect(alloc.resource.state.kind).toBe("stopped");
      expect(alloc.resource.generation).toBe(1);
      const createCall = fake.history.find((args) => args[0] === "create");
      expect(createCall).toBeDefined();
      expect(createCall).toContain("--mount-none");
      expect(createCall).not.toContain("--mount=none");
      expect(createCall).toContain("--set=.mounts=[]");
      expect(createCall).toContain("--vm-type=qemu");
      expect(createCall).toContain("template:ubuntu");

      // Idempotent allocate replay & key conflict validation
      const replay = await inst.allocate!(makeCx("k-alloc"), { name: "dev-vm", spec: { cpus: 2, memory_mib: 2048 } });
      expect(replay.repeated).toBe(true);
      expect(replay.resource.id).toBe(alloc.resource.id);
      await expect(
        inst.allocate!(makeCx("k-alloc"), { name: "other-vm", spec: { cpus: 2, memory_mib: 2048 } }),
      ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_KEY_CONFLICT });

      // start -> does NOT bump generation
      const booted = await inst.start!(makeCx("k-boot"), { resource: "dev-vm", generation: 1 });
      expect(booted.changed).toBe(true);
      expect(booted.resource.state.kind).toBe("running");
      expect(booted.resource.generation).toBe(1);

      // run: UTF-8 stdin + split stdout/stderr + non-zero exit code + sh -c 'exec "$@"' sh wrapper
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

      // run: timed_out surfaces SW_PROVIDER_TIMEOUT cleanly (not fake exited)
      fake.timeoutNextShell();
      await expect(
        inst.run!(
          makeCx("k-run-to"),
          { machine: "dev-vm", argv: ["sleep", "60"], dir: "home", timeoutMs: 100, timeoutRaw: "PT0.1S" },
          collectOutput().writer,
        ),
      ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_TIMEOUT });

      // stop -> does NOT bump generation
      const stopped = await inst.stop!(makeCx("k-stop"), { resource: "dev-vm", generation: 1 });
      expect(stopped.changed).toBe(true);
      expect(stopped.resource.state.kind).toBe("stopped");
      expect(stopped.resource.generation).toBe(1);

      // capture while stopped
      const cap = await inst.capture!(makeCx("k-cap"), { resource: "dev-vm", generation: 1 });
      expect(cap.action).toBe("checkpoint");
      expect(cap.capture).toStartWith("lima-test::");

      // Restart bridge completely and verify durable state (VMs, captures, ops) survived!
      await bridge.close();
      bridge = await startLimaBridge({ unixSocket, stateFile, runner: fake.runner });

      const invAfterRestart = await inst.list(makeReadCx(), { names: [] });
      expect(invAfterRestart.resources.map((r) => r.id)).toEqual([alloc.resource.id]);
      const foundAlloc = await inst.lookup!(
        makeCx("k-alloc"),
        { verb: "allocate", request: { name: "dev-vm", spec: {} } },
      );
      expect(foundAlloc.kind).toBe("completed");

      // Crash-safe in_place restore: if limactl clone fails, original VM is 100% untouched!
      fake.failNext("clone", "disk full during clone");
      await expect(
        inst.restore!(makeCx("k-res-fail"), {
          capture: cap.capture,
          into: { in_place: { resource: "dev-vm", generation: 1 } },
        }),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
      const stillIntact = await inst.list(makeReadCx(), { names: ["dev-vm"] });
      expect(stillIntact.resources.length).toBe(1);
      expect(stillIntact.resources[0]?.id).toBe(alloc.resource.id);
      expect(stillIntact.resources[0]?.generation).toBe(1);

      // Mutate file in VM, stop, then restore in_place -> leaves VM STOPPED, preserves ID & forgeName, bumps generation
      await inst.start!(makeCx("k-start-mut"), { resource: "dev-vm", generation: 1 });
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
      await inst.stop!(makeCx("k-stop-mut"), { resource: "dev-vm", generation: 1 });

      // Pass resourceId to verify existing.forgeName is preserved!
      const restoredInPlace = await inst.restore!(makeCx("k-res-in"), {
        capture: cap.capture,
        into: { in_place: { resource: alloc.resource.id, generation: 1 } },
      });
      expect(restoredInPlace.resource.id).toBe(alloc.resource.id);
      expect(restoredInPlace.resource.name).toBe("dev-vm");
      expect(restoredInPlace.resource.generation).toBe(2);
      expect(restoredInPlace.resource.state.kind).toBe("stopped");

      // Start restored VM and verify disk rolled back
      await inst.start!(makeCx("k-start-verify"), { resource: "dev-vm", generation: 2 });
      const outRolledBack = collectOutput();
      await inst.run!(
        makeCx("k-verify-rollback"),
        { machine: "dev-vm", argv: ["cat", "greeting.txt"], dir: "home", timeoutMs: 10_000, timeoutRaw: "PT10S" },
        outRolledBack.writer,
      );
      expect(outRolledBack.stdout()).toBe("hello from lima\n");

      // Restore into new VM -> ends STOPPED
      const restoredNew = await inst.restore!(makeCx("k-res-new"), {
        capture: cap.capture,
        into: { new: { name: "dev-vm-clone", spec: {} } },
      });
      expect(restoredNew.resource.name).toBe("dev-vm-clone");
      expect(restoredNew.resource.state.kind).toBe("stopped");

      // Retire capture + lookup confirms retirement
      const retired = await inst.retire!(makeCx("k-retire"), { capture: cap.capture, resource: "dev-vm" });
      expect(retired.action).toBe("retire");
      const retireLookup = await inst.lookup!(
        makeCx("k-retire"),
        { verb: "retire", request: { capture: cap.capture, resource: "dev-vm" } },
      );
      expect(retireLookup.kind).toBe("completed");

      // Stop dev-vm before delete; dev-vm-clone is already stopped
      await inst.stop!(makeCx("k-stop-del"), { resource: "dev-vm", generation: 2 });
      await expect(
        inst.delete!(makeCx("k-del-stale"), { id: restoredInPlace.resource.id, generation: 1 }),
      ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_TARGET_CHANGED });

      await inst.delete!(makeCx("k-del-1"), { id: restoredInPlace.resource.id, generation: 2 });
      await inst.delete!(makeCx("k-del-2"), { id: restoredNew.resource.id, generation: 1 });
      expect(fake.vms.size).toBe(0);

      // Non-exec write timeout maps to OutcomeUnknown (not Refusal)
      const timeoutNet: Net = {
        async http() {
          throw new NetError("timeout", DEST_LIMA_BRIDGE, "socket timed out");
        },
      } as unknown as Net;
      const timeoutInst = await app.spec.configure(
        { socket: unixSocket },
        { instance: "lima-timeout", clock: makeReadCx().clock, net: timeoutNet },
      );
      await expect(
        timeoutInst.allocate!(makeCx("k-to-alloc"), { name: "slow-vm", spec: {} }),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
    } finally {
      await bridge.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("hardens socket dir, serves /v1/ping without limactl, fails closed on corrupt state, reports in-flight lookup pending, and recovers crashed allocate/restore", async () => {
    const dir = mkdtempSync("/tmp/sw-lima-hard-");
    const unixSocket = join(dir, "lima.sock");
    const stateFile = join(dir, "state.json");
    const fake = createFakeLimaRunner(dir);

    // 1. ensureSocketDir refuses symlinks and tightens loose permissions to 0700
    const realSub = join(dir, "real-sub");
    mkdirSync(realSub, { mode: 0o755 });
    chmodSync(realSub, 0o755);
    ensureSocketDir(realSub);
    expect(lstatSync(realSub).mode & 0o777).toBe(0o700);
    const linkPath = join(dir, "sym-dir");
    symlinkSync(realSub, linkPath);
    expect(() => ensureSocketDir(linkPath)).toThrow(/not a real directory/i);

    // 2. Corrupt state file fails closed instead of silently overwriting with empty state
    writeFileSync(stateFile, "{not valid json", { mode: 0o600 });
    await expect(startLimaBridge({ unixSocket, stateFile, runner: fake.runner })).rejects.toThrow(
      /corrupt Lima bridge state file/i,
    );
    expect(readFileSync(stateFile, "utf8")).toBe("{not valid json");
    rmSync(stateFile);

    let bridge = await startLimaBridge({ unixSocket, stateFile, runner: fake.runner });
    try {
      // 3. Lightweight /v1/ping responds without spawning limactl
      fake.setAvailable(false);
      const historyBeforePing = fake.history.length;
      const pingResp = await fetch("http://localhost/v1/ping", { unix: unixSocket } as RequestInit);
      expect(pingResp.status).toBe(200);
      expect(await pingResp.json()).toEqual({ ok: true, pid: process.pid });
      expect(fake.history.length).toBe(historyBeforePing);
      fake.setAvailable(true);

      const app = createLimaProvider();
      const inst = await app.spec.configure(
        { socket: unixSocket, template: "ubuntu-lts" },
        { instance: "lima-hard", clock: makeReadCx().clock, net: makeUnixBridgeNet(unixSocket) },
      );

      // 4. In-flight allocate returns { kind: "pending" } on /v1/lookup instead of "absent"
      fake.delayNext("create", 120);
      const allocPromise = inst.allocate!(makeCx("k-inflight"), { name: "slow-vm", spec: {} });
      await Bun.sleep(25);
      const midLookup = await inst.lookup!(
        makeCx("k-inflight"),
        { verb: "allocate", request: { name: "slow-vm", spec: {} } },
      );
      expect(midLookup.kind).toBe("pending");
      const allocRes = await allocPromise;
      expect(allocRes.resource.name).toBe("slow-vm");
      // Verify bare template "ubuntu-lts" was canonicalized to "template:ubuntu-lts"
      const createCall = fake.history.find((args) => args[0] === "create");
      expect(createCall).toContain("template:ubuntu-lts");
      expect(createCall).toContain("--mount-none");

      // 5. Crash-safe allocate replay: simulate a crash AFTER limactl create succeeded, BEFORE state commit
      const crashedVmName = limaVmNameFor("lima-hard", "crashed-vm");
      const crashedHome = join(dir, `lima-vm-${crashedVmName}`);
      mkdirSync(crashedHome, { recursive: true });
      fake.vms.set(crashedVmName, {
        name: crashedVmName,
        status: "Stopped",
        arch: "x86_64",
        cpus: 2,
        memory: 2 * 1024 * 1024 * 1024,
        homeDir: crashedHome,
      });
      await bridge.close();
      const persisted = JSON.parse(readFileSync(stateFile, "utf8")) as Record<string, unknown>;
      persisted.pendingAllocations = [
        [
          "lima-hard\0k-crash-alloc",
          {
            instanceId: "lima-hard",
            key: "k-crash-alloc",
            forgeName: "crashed-vm",
            vmName: crashedVmName,
            resourceId: "res_lima_recovered",
            arch: "amd64",
            cpus: 2,
            memoryMib: 2048,
            autostart: false,
            metadata: { "sw.attempt": "k-crash-alloc" },
          },
        ],
      ];
      writeFileSync(stateFile, JSON.stringify(persisted), { mode: 0o600 });
      bridge = await startLimaBridge({ unixSocket, stateFile, runner: fake.runner });
      // Lookup reports pending while pendingAllocation exists
      const pendingCrashLookup = await inst.lookup!(
        makeCx("k-crash-alloc"),
        { verb: "allocate", request: { name: "crashed-vm", spec: {} } },
      );
      expect(pendingCrashLookup.kind).toBe("pending");
      // Replay adopts the already-created VM cleanly instead of failing on duplicate limactl create!
      const adopted = await inst.allocate!(makeCx("k-crash-alloc"), { name: "crashed-vm", spec: {} });
      expect(adopted.resource.id).toBe("res_lima_recovered");
      expect(adopted.resource.name).toBe("crashed-vm");
      expect(adopted.repeated).toBe(true);

      // 6. Crash-safe in_place restore retirement: if old VM delete fails initially, pendingRestore persists
      // and is retried & completed cleanly on bridge restart / replay!
      const cap = await inst.capture!(makeCx("k-cap-ret"), { resource: "slow-vm", generation: 1 });
      const oldVmName = allocRes.resource.external_id!;
      fake.failNext("delete", "temporary busy lock");
      await expect(
        inst.restore!(makeCx("k-res-ret"), {
          capture: cap.capture,
          into: { in_place: { resource: "slow-vm", generation: 1 } },
        }),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
      // Old VM still exists because delete failed; state recorded pendingRestore with retireLimaName
      expect(fake.vms.has(oldVmName)).toBe(true);

      // Restarting bridge retries the unfinished retireLimaName delete automatically!
      await bridge.close();
      bridge = await startLimaBridge({ unixSocket, stateFile, runner: fake.runner });
      expect(fake.vms.has(oldVmName)).toBe(false);
      const afterRestartLookup = await inst.lookup!(
        makeCx("k-res-ret"),
        { verb: "restore", request: { capture: cap.capture, into: { in_place: { resource: "slow-vm", generation: 1 } } } },
      );
      expect(afterRestartLookup.kind).toBe("completed");
    } finally {
      await bridge.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
