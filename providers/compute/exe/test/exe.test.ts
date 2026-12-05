import { describe, expect, test } from "bun:test";
import {
  createExeProvider,
  encodeExeComment,
  isAllowedUnderHome,
  isTagScopedKeyError,
  normalizeExeVmName,
  parseExeComment,
  parseFramedExeOutput,
} from "../src/provider.ts";
import { startMockExeServer } from "./mock-exe.ts";
import {
  buildForgeMetadata,
  deriveAccountScope,
  SW_META_ACCOUNT_SCOPE,
  SW_META_ATTEMPT,
  SW_META_INSTANCE,
  SW_META_LEASE_UNTIL,
  SW_META_MANAGED,
  SW_META_OWNER_DAEMON,
  SW_META_REAP_ACTION,
  OutcomeUnknown,
  type AllocateContext,
  type HttpResponse,
  type LookupContext,
  type Net,
  type ReadContext,
  type RunOutputWriter,
  type SetupContext,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

const TEST_CLOCK = { now: () => new Date("2026-11-25T22:00:00Z"), isManual: () => true };

function makeSetupCtx(instance: string, net: Net): SetupContext {
  return { instance, clock: TEST_CLOCK, net };
}

function makeNet(baseUrl: string, token: string): Net {
  return {
    async http(_dest: string, req: { method: string; path: string; headers?: Array<[string, string]> | Record<string, string>; json?: unknown; body?: string | Uint8Array | AsyncIterable<Uint8Array>; signal?: AbortSignal }): Promise<HttpResponse> {
      const headers = new Headers(req.headers ?? {});
      headers.set("Authorization", `Bearer ${token}`);
      let body: ConstructorParameters<typeof Response>[0] | undefined;
      if (req.json !== undefined) {
        headers.set("Content-Type", "application/json");
        body = JSON.stringify(req.json);
      } else if (typeof req.body === "string") {
        body = req.body;
      } else if (req.body instanceof Uint8Array) {
        body = Buffer.from(req.body);
      }
      const res = await fetch(`${baseUrl}${req.path}`, {
        method: req.method,
        headers,
        body: body as RequestInit["body"],
        signal: req.signal,
      });
      const buf = new Uint8Array(await res.arrayBuffer());
      const hdrs: Array<[string, string]> = [];
      res.headers.forEach((v, k) => hdrs.push([k, v]));
      return {
        status: res.status,
        headers: hdrs,
        body: buf,
        text() {
          return Buffer.from(buf).toString("utf8");
        },
        json<T>() {
          return JSON.parse(Buffer.from(buf).toString("utf8")) as T;
        },
        header(name: string) {
          return res.headers.get(name) ?? undefined;
        },
      };
    },
  } as unknown as Net;
}

function makeReadCtx(instance: string): ReadContext {
  return {
    instance,
    clock: TEST_CLOCK,
    signal: new AbortController().signal,
  };
}

function makeEffectCtx(key: string): AllocateContext {
  return {
    attempt: { operation: "op_test", restart: 0, fence: 0 },
    key,
    daemon: { id: "dmn_test" },
    capability: "test.v1",
    signal: new AbortController().signal,
    metadata: {},
  };
}

function makeLookupCtx(key: string): LookupContext {
  return {
    attempt: { operation: "op_test", restart: 0, fence: 0 },
    key,
    daemon: { id: "dmn_test" },
    capability: "test.v1",
    signal: new AbortController().signal,
  };
}

function makeFakeHttpResponse(status: number, bodyText: string): HttpResponse {
  const buf = new Uint8Array(Buffer.from(bodyText, "utf8"));
  return {
    status,
    headers: [],
    body: buf,
    text() {
      return bodyText;
    },
    json<T>() {
      return JSON.parse(bodyText) as T;
    },
    header() {
      return undefined;
    },
  };
}

describe("provider-exe manifest, framing, and lifecycle", () => {
  test("declares single exe HTTPS destination with bearer auth and all 8 verbs", () => {
    const app = createExeProvider();
    const { manifest } = app.manifest();
    const provider = manifest.provider as Record<string, unknown>;
    expect(manifest.bundle).toBe("sw-kind-exe");
    expect(provider.kind).toBe("exe");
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
    expect(manifest.destinations).toEqual([
      { name: "exe", base: "https://exe.dev", account: "EXE_DEV_API_KEY", credential: "bearer" },
    ]);
    expect((provider.sealed as Record<string, unknown>).pointers).toEqual(["/capture"]);
  });

  test("normalizes VM names, round-trips comment metadata, and parses framed output", () => {
    expect(normalizeExeVmName("My_Test.VM")).toBe("my-test-vm");
    expect(normalizeExeVmName("123-box")).toBe("fg-123-box");

    const encoded = encodeExeComment("exe-eu", "attempt123", "worker-1");
    expect(parseExeComment(encoded)).toEqual({
      instance: "exe-eu",
      attempt: "attempt123",
      name: "worker-1",
    });

    const outB64 = Buffer.from("hello stdout\n").toString("base64");
    const errB64 = Buffer.from("hello stderr\n").toString("base64");
    const raw = `noise<<FG_OUT_S_abc123>>${outB64}<<FG_OUT_E_abc123>><<FG_ERR_S_abc123>>${errB64}<<FG_ERR_E_abc123>><<FG_EXIT_abc123:7>>`;
    const parsed = parseFramedExeOutput(raw, "abc123");
    expect(parsed.framed).toBe(true);
    expect(parsed.exitCode).toBe(7);
    expect(parsed.stdout.toString("utf8")).toBe("hello stdout\n");
    expect(parsed.stderr.toString("utf8")).toBe("hello stderr\n");
  });

  test("allocate -> run (stdin + split stdout/stderr + exit code) -> pause/resume -> capture/restore -> economics -> delete", async () => {
    const token = "exe1.unit-test-token";
    const mock = startMockExeServer({ token, region: "fra" });
    try {
      const app = createExeProvider({ base: mock.baseUrl });
      const inst = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra" },
        makeSetupCtx("exe", makeNet(mock.baseUrl, token)),
      );

      const alloc = await inst.allocate!(makeEffectCtx("k-alloc-1"), {
        name: "dev-box",
        spec: { memory_mib: 4096 },
      });
      expect(alloc.resource.name).toBe("dev-box");
      expect(alloc.resource.state.kind).toBe("stopped");

      const startedFirst = await inst.start!(makeEffectCtx("k-start-0"), {
        resource: "dev-box",
        generation: alloc.resource.generation,
      });
      expect(startedFirst.resource.state.kind).toBe("running");
      expect(startedFirst.resource.address).toBe("https://dev-box.exe.xyz");

      // Economics reports Frankfurt EU residency under US operating entity and live VM count.
      const econ = await inst.economics!(makeReadCtx("exe"));
      expect(econ.billing_model).toBe("included_pool");
      expect(econ.data_locality).toEqual({
        region: "fra",
        residency: "eu",
        jurisdiction: "us_entity",
      });
      expect(econ.quotas?.active_sandboxes?.used).toBe(1);
      expect(econ.quotas?.active_sandboxes?.limit).toBe(25);

      // Run with binary stdin, env var, home dir, split stdout/stderr, and non-zero exit code.
      const stdoutChunks: Buffer[] = [];
      const stderrChunks: Buffer[] = [];
      const writer: RunOutputWriter = {
        async stdout(chunk) {
          stdoutChunks.push(Buffer.from(chunk));
        },
        async stderr(chunk) {
          stderrChunks.push(Buffer.from(chunk));
        },
        truncated() {},
      };
      const ran = await inst.run!(
        makeEffectCtx("k-run-1"),
        {
          machine: "dev-box",
          argv: ["sh", "-c", "cat > saved.txt; cat saved.txt; echo ERR_LINE >&2; echo GREET=$GREET; exit 5"],
          dir: "home",
          env: { GREET: "frankfurt" },
          stdin: Buffer.from("binary-ok-payload\n"),
          timeoutMs: 10_000,
          timeoutRaw: "PT10S",
        },
        writer,
      );
      expect(ran.kind).toBe("exited");
      if (ran.kind === "exited") expect(ran.status).toBe(5);
      expect(Buffer.concat(stdoutChunks).toString("utf8")).toContain("binary-ok-payload\nGREET=frankfurt\n");
      expect(Buffer.concat(stderrChunks).toString("utf8")).toBe("ERR_LINE\n");

      // Stop (pause) and start (resume).
      const stopped = await inst.stop!(makeEffectCtx("k-stop-1"), {
        resource: "dev-box",
        generation: startedFirst.resource.generation,
      });
      expect(stopped.changed).toBe(true);
      expect(stopped.resource.state.kind).toBe("stopped");

      const started = await inst.start!(makeEffectCtx("k-start-1"), {
        resource: "dev-box",
        generation: stopped.resource.generation,
      });
      expect(started.changed).toBe(true);
      expect(started.resource.state.kind).toBe("running");

      // Stop before capture (Forge capture invariant: starts from a stopped machine).
      const stoppedForCap = await inst.stop!(makeEffectCtx("k-stop-2"), {
        resource: "dev-box",
        generation: started.resource.generation,
      });
      expect(stoppedForCap.resource.state.kind).toBe("stopped");

      // Capture (cloned paused VM) and restore into a new VM, verifying persisted file survived.
      const cap = await inst.capture!(makeEffectCtx("k-cap-1"), {
        resource: "dev-box",
        generation: stoppedForCap.resource.generation,
      });
      expect(typeof cap.capture).toBe("string");

      const restored = await inst.restore!(makeEffectCtx("k-restore-1"), {
        capture: cap.capture,
        into: { new: { name: "dev-box-clone", spec: {} } },
      });
      expect(restored.resource.name).toBe("dev-box-clone");
      expect(restored.resource.state.kind).toBe("stopped");

      const startedClone = await inst.start!(makeEffectCtx("k-start-clone"), {
        resource: "dev-box-clone",
        generation: restored.resource.generation,
      });
      expect(startedClone.resource.state.kind).toBe("running");

      const cloneOut: Buffer[] = [];
      const ranClone = await inst.run!(
        makeEffectCtx("k-run-2"),
        {
          machine: "dev-box-clone",
          argv: ["cat", "saved.txt"],
          dir: "home",
          env: {},
          timeoutMs: 10_000,
          timeoutRaw: "PT10S",
        },
        {
          async stdout(c) {
            cloneOut.push(Buffer.from(c));
          },
          async stderr() {},
          truncated() {},
        },
      );
      expect(ranClone.kind).toBe("exited");
      if (ranClone.kind === "exited") expect(ranClone.status).toBe(0);
      expect(Buffer.concat(cloneOut).toString("utf8")).toBe("binary-ok-payload\n");

      // Preview returns clean https://<vm>.exe.xyz URL.
      const prev = await inst.preview!(makeReadCtx("exe"), "dev-box", 5173);
      expect(prev.url).toBe("https://dev-box.exe.xyz");

      // Retire snapshot, stop clone, and delete both VMs cleanly.
      const stoppedClone = await inst.stop!(makeEffectCtx("k-stop-clone"), {
        resource: "dev-box-clone",
        generation: startedClone.resource.generation,
      });
      await inst.retire!(makeEffectCtx("k-retire-1"), { capture: cap.capture, resource: "dev-box" });
      await inst.delete!(makeEffectCtx("k-del-1"), { id: "dev-box", generation: stoppedForCap.resource.generation });
      await inst.delete!(makeEffectCtx("k-del-2"), { id: "dev-box-clone", generation: stoppedClone.resource.generation });

      const finalPage = await inst.list(makeReadCtx("exe"), { names: [] });
      expect(finalPage.resources).toHaveLength(0);
    } finally {
      mock.stop();
    }
  });

  test("detects 422 tag-scoped SSH key errors and ignores other failures", () => {
    expect(isTagScopedKeyError(makeFakeHttpResponse(422, "--tag SSH key scoped to tag"))).toBe(true);
    expect(isTagScopedKeyError(makeFakeHttpResponse(422, JSON.stringify({ error: "--tag SSH key scoped to tag" })))).toBe(true);
    expect(isTagScopedKeyError(makeFakeHttpResponse(422, JSON.stringify({ message: "key is scoped to tag forge" })))).toBe(true);
    expect(isTagScopedKeyError(makeFakeHttpResponse(422, JSON.stringify({ error: "invalid cpu count" })))).toBe(false);
    expect(isTagScopedKeyError(makeFakeHttpResponse(400, "--tag SSH key scoped to tag"))).toBe(false);
  });

  test("retries create without --tag when SSH key is tag-scoped and matches inventory, lookup, and delete", async () => {
    const token = "exe1.scoped-key-token";
    const mock = startMockExeServer({
      token,
      region: "fra",
      scopedTag: "forge-scoped",
      scopedTagErrorFormat: "text",
      disableOperationsLedger: true,
    });
    try {
      // Seed an unrelated VM from another instance sharing the same scoped tag, plus an untagged foreign VM.
      mock.seedVm({
        vm_name: "other-inst-vm",
        tags: ["forge-scoped"],
        comment: encodeExeComment("exe-other", "k-other", "other-inst-vm"),
      });
      mock.seedVm({
        vm_name: "unrelated-vm",
        tags: ["other-tag"],
        comment: "",
      });

      const app = createExeProvider({ base: mock.baseUrl });
      const inst = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra" },
        makeSetupCtx("exe", makeNet(mock.baseUrl, token)),
      );

      // First allocate hits 422 on `--tag=...`, then retries without `--tag` and succeeds.
      const alloc1 = await inst.allocate!(makeEffectCtx("k-scoped-1"), {
        name: "scoped-box-1",
        spec: { memory_mib: 4096 },
      });
      expect(alloc1.resource.name).toBe("scoped-box-1");
      expect((alloc1.native as { tags?: string[] }).tags).toEqual(["forge-scoped"]);

      const firstNewCmds = mock.commands.filter((c) => c.startsWith("new "));
      expect(firstNewCmds).toHaveLength(2);
      expect(firstNewCmds[0]).toContain("--tag=");
      expect(firstNewCmds[1]).not.toContain("--tag=");

      // Second allocate remembers the key is tag-scoped and omits `--tag` immediately.
      const alloc2 = await inst.allocate!(makeEffectCtx("k-scoped-2"), {
        name: "scoped-box-2",
        spec: { memory_mib: 4096 },
      });
      expect(alloc2.resource.name).toBe("scoped-box-2");
      const allNewCmds = mock.commands.filter((c) => c.startsWith("new "));
      expect(allNewCmds).toHaveLength(3);
      expect(allNewCmds[2]).not.toContain("--tag=");

      // Inventory returns only this instance's VMs (excluding other-inst-vm and unrelated-vm).
      const page = await inst.list(makeReadCtx("exe"), { names: [] });
      expect(page.resources.map((r) => r.name).sort()).toEqual(["scoped-box-1", "scoped-box-2"]);

      // Lookup without an operations ledger matches the created VM via ls + comment metadata.
      const looked = await inst.lookup!(makeLookupCtx("k-scoped-1"), {
        verb: "allocate",
        request: { name: "scoped-box-1", spec: { memory_mib: 4096 } },
      });
      expect(looked.kind).toBe("completed");
      if (looked.kind === "completed") {
        expect(looked.done.kind).toBe("allocated");
        if (looked.done.kind === "allocated") {
          expect(looked.done.receipt.action).toBe("create");
          expect(looked.done.receipt.resource.name).toBe("scoped-box-1");
        }
      }

      // Delete removes both VMs cleanly.
      await inst.delete!(makeEffectCtx("k-del-scoped-1"), {
        id: "scoped-box-1",
        generation: alloc1.resource.generation,
      });
      await inst.delete!(makeEffectCtx("k-del-scoped-2"), {
        id: "scoped-box-2",
        generation: alloc2.resource.generation,
      });

      const afterDelete = await inst.list(makeReadCtx("exe"), { names: [] });
      expect(afterDelete.resources).toHaveLength(0);
    } finally {
      mock.stop();
    }
  });

  test("matches tag-scoped VMs in inventory and delete via observed scoped tag and config.tag when comments are omitted", async () => {
    const token = "exe1.scoped-tag-match-token";
    const mock = startMockExeServer({
      token,
      region: "fra",
      scopedTag: "team-forge",
      omitCommentsInList: true,
    });
    try {
      mock.seedVm({
        vm_name: "foreign-vm",
        tags: ["other-team"],
      });

      const app = createExeProvider({ base: mock.baseUrl });

      // Instance without config.tag learns the key's scoped tag from the create response.
      const instLearned = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra" },
        makeSetupCtx("exe", makeNet(mock.baseUrl, token)),
      );
      const created = await instLearned.allocate!(makeEffectCtx("k-learned-1"), {
        name: "learned-box",
        spec: { memory_mib: 4096 },
      });
      expect(created.resource.name).toBe("learned-box");

      const pageSameInstance = await instLearned.list(makeReadCtx("exe"), { names: [] });
      expect(pageSameInstance.resources.map((r) => r.id)).toEqual(["learned-box"]);

      // A fresh instance configured with `tag: "team-forge"` (e.g. after restart) still matches and deletes it.
      const instConfigured = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra", tag: "team-forge" },
        makeSetupCtx("exe", makeNet(mock.baseUrl, token)),
      );
      const pageFreshInstance = await instConfigured.list(makeReadCtx("exe"), { names: [] });
      expect(pageFreshInstance.resources.map((r) => r.id)).toEqual(["learned-box"]);

      await instConfigured.delete!(makeEffectCtx("k-del-configured"), {
        id: "learned-box",
        generation: pageFreshInstance.resources[0]!.generation,
      });

      const emptyPage = await instConfigured.list(makeReadCtx("exe"), { names: [] });
      expect(emptyPage.resources).toHaveLength(0);
    } finally {
      mock.stop();
    }
  });

  test("stages large binary stdin in parallel chunks, preserves exact bytes, and cleans up temp parts", async () => {
    const token = "exe1.large-stdin-token";
    const mock = startMockExeServer({ token, region: "fra" });
    try {
      const app = createExeProvider({ base: mock.baseUrl });
      const inst = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra" },
        makeSetupCtx("exe", makeNet(mock.baseUrl, token)),
      );
      const alloc = await inst.allocate!(makeEffectCtx("k-alloc-large"), {
        name: "large-box",
        spec: { memory_mib: 4096 },
      });
      await inst.start!(makeEffectCtx("k-start-large"), {
        resource: "large-box",
        generation: alloc.resource.generation,
      });

      // Build deterministic binary payload spanning multiple 45 KiB chunks (within exe.dev's 64 KiB body cap).
      const totalBytes = 45 * 1024 * 3 + 1234;
      const payload = Buffer.alloc(totalBytes);
      for (let i = 0; i < totalBytes; i++) {
        payload[i] = (i * 31 + (i >> 8)) & 0xff;
      }

      const outChunks: Buffer[] = [];
      const ran = await inst.run!(
        makeEffectCtx("k-run-large-stdin"),
        {
          machine: "large-box",
          argv: [
            "sh",
            "-c",
            "cat > uploaded.bin && wc -c < uploaded.bin && (sha256sum uploaded.bin 2>/dev/null || shasum -a 256 uploaded.bin) | awk '{print $1}'",
          ],
          dir: "home",
          env: {},
          stdin: payload,
          timeoutMs: 30_000,
          timeoutRaw: "PT30S",
        },
        {
          async stdout(c) {
            outChunks.push(Buffer.from(c));
          },
          async stderr() {},
          truncated() {},
        },
      );
      expect(ran.kind).toBe("exited");
      if (ran.kind === "exited") expect(ran.status).toBe(0);

      const { createHash } = await import("node:crypto");
      const wantHash = createHash("sha256").update(payload).digest("hex");
      const lines = Buffer.concat(outChunks).toString("utf8").trim().split(/\s+/);
      expect(lines[0]).toBe(String(totalBytes));
      expect(lines[1]).toBe(wantHash);

      // Verify all chunk commands used single-layer base64 staging and temp files were cleaned up.
      const chunkCmds = mock.commands.filter((c) => c.includes("base64 -d > /tmp/fgexe-in-"));
      expect(chunkCmds).toHaveLength(4);
      const checkCleanupOut: Buffer[] = [];
      await inst.run!(
        makeEffectCtx("k-check-cleanup"),
        {
          machine: "large-box",
          argv: ["sh", "-c", "ls /tmp/fgexe-in-k-run-large-stdi* 2>/dev/null || echo clean"],
          dir: "home",
          env: {},
          timeoutMs: 10_000,
          timeoutRaw: "PT10S",
        },
        {
          async stdout(c) {
            checkCleanupOut.push(Buffer.from(c));
          },
          async stderr() {},
          truncated() {},
        },
      );
      expect(Buffer.concat(checkCleanupOut).toString("utf8").trim()).toBe("clean");
    } finally {
      mock.stop();
    }
  });

  test("allocates from configured paused snapshot (`from`) and preserves snapshot state", async () => {
    const token = "exe1.from-snapshot-token";
    const mock = startMockExeServer({
      token,
      region: "fra",
      scopedTag: "forge",
      inheritCommentOnCopy: true,
    });
    try {
      const app = createExeProvider({ base: mock.baseUrl });
      const baseInst = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra", tag: "forge" },
        makeSetupCtx("exe", makeNet(mock.baseUrl, token)),
      );
      const src = await baseInst.allocate!(makeEffectCtx("k-src-alloc"), { name: "seed-box", spec: { memory_mib: 4096 } });
      await baseInst.start!(makeEffectCtx("k-src-start"), { resource: "seed-box", generation: src.resource.generation });
      await baseInst.run!(
        makeEffectCtx("k-src-seed"),
        { machine: "seed-box", argv: ["sh", "-c", "echo warm-seed-ok > seed.txt"], dir: "home", env: {}, timeoutMs: 10_000, timeoutRaw: "PT10S" },
        { async stdout() {}, async stderr() {}, truncated() {} },
      );
      const stopped = await baseInst.stop!(makeEffectCtx("k-src-stop"), { resource: "seed-box", generation: src.resource.generation + 1 });
      const cap = await baseInst.capture!(makeEffectCtx("k-src-cap"), { resource: "seed-box", generation: stopped.resource.generation });

      // Configure a separate warm profile pointing `from` at the snapshot created by `exe`.
      // Even though exe.dev `cp` inherits `exe`'s comment and rejects `comment`, `exe-forge-dev`
      // must still own, list, start, run on, and delete the cloned VM under its own name.
      const warmInst = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra", tag: "forge", from: cap.capture },
        makeSetupCtx("exe-forge-dev", makeNet(mock.baseUrl, token)),
      );
      const econ = await warmInst.economics!(makeReadCtx("exe-forge-dev"));
      expect(econ.notes).toContain(`from ${cap.capture}`);

      const cloned = await warmInst.allocate!(makeEffectCtx("k-warm-alloc"), { name: "warm-box", spec: { memory_mib: 4096 } });
      expect(cloned.resource.name).toBe("warm-box");
      const listed = await warmInst.list(makeReadCtx("exe-forge-dev"), { names: [] });
      expect(listed.resources.map((r) => r.name)).toContain("warm-box");
      await warmInst.start!(makeEffectCtx("k-warm-start"), { resource: "warm-box", generation: cloned.resource.generation });

      const out: Buffer[] = [];
      const ran = await warmInst.run!(
        makeEffectCtx("k-warm-read"),
        { machine: "warm-box", argv: ["cat", "seed.txt"], dir: "home", env: {}, timeoutMs: 10_000, timeoutRaw: "PT10S" },
        {
          async stdout(c) {
            out.push(Buffer.from(c));
          },
          async stderr() {},
          truncated() {},
        },
      );
      expect(ran.kind).toBe("exited");
      expect(Buffer.concat(out).toString("utf8").trim()).toBe("warm-seed-ok");
    } finally {
      mock.stop();
    }
  });

  test("stamps v2 forge.* comment metadata, marks server_ttl_exempt, hashes accountIdentity, guards inherited comments, and recovers via defaultLookupByAttempt", async () => {
    const token = "exe1.std-test-token";
    const mock = startMockExeServer({
      token,
      region: "fra",
      disableOperationsLedger: true,
    });
    try {
      const app = createExeProvider({ base: mock.baseUrl });
      const inst = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra" },
        makeSetupCtx("exe", makeNet(mock.baseUrl, token)),
      );

      // 1. economics() sets server_ttl_exempt: true (flat-rate $0.000/h, no server-side TTL).
      const econ = await inst.economics!(makeReadCtx("exe"));
      expect(econ.server_ttl_exempt).toBe(true);

      // 2. accountIdentity() derives a non-secret hashed identifier (never raw token or plaintext email).
      const identity = await inst.accountIdentity!(makeReadCtx("exe"));
      expect(identity?.kind).toBe("exe");
      expect(identity?.accountId).toMatch(/^email:[0-9a-f]{32}$/);
      expect(identity?.accountId).not.toContain(token);
      expect(identity?.accountId).not.toContain("mock@forge.test");
      const scope = deriveAccountScope(identity!.kind, identity!.accountId);
      expect(scope).toMatch(/^[0-9a-f]{64}$/);

      // 3. Allocate with canonical cx.metadata stamps fg|v2| comment and surfaces Resource.metadata.
      const leaseUntil = "2026-11-27T12:00:00Z";
      const meta = buildForgeMetadata({
        attemptKey: "k-exe-std-1",
        instanceId: "exe",
        daemon: { id: "dmn_exe" },
        accountScope: scope,
        leaseUntil,
        reapAction: "stop",
      });
      const alloc = await inst.allocate!(
        { ...makeEffectCtx("k-exe-std-1"), metadata: meta },
        { name: "orig-box", spec: { memory_mib: 4096 } },
      );
      expect(alloc.resource.metadata).toMatchObject({
        [SW_META_MANAGED]: "true",
        [SW_META_INSTANCE]: "exe",
        [SW_META_ATTEMPT]: "k-exe-std-1",
        [SW_META_OWNER_DAEMON]: "dmn_exe",
        [SW_META_LEASE_UNTIL]: leaseUntil,
        [SW_META_REAP_ACTION]: "stop",
        [SW_META_ACCOUNT_SCOPE]: scope,
      });

      // 4. Inherited-comment safety: a foreign VM carrying orig-box's copied comment under a
      // different vm_name (and without exe's instance tag) must be ignored by list() and lookup().
      mock.seedVm({
        vm_name: "foreign-clone",
        tags: ["unrelated"],
        comment: encodeExeComment("exe", "k-exe-std-1", "orig-box", meta),
      });
      mock.seedVm({
        vm_name: "other-instance-box",
        tags: ["forge-other"],
        comment: encodeExeComment("exe-other", "k-other", "other-instance-box", {
          [SW_META_OWNER_DAEMON]: "dmn_other",
        }),
      });

      const inv = await inst.list(makeReadCtx("exe"), { names: [] });
      expect(inv.resources.map((r) => r.name)).toEqual(["orig-box"]);
      expect(inv.resources[0]?.metadata).toMatchObject({
        [SW_META_MANAGED]: "true",
        [SW_META_INSTANCE]: "exe",
        [SW_META_ATTEMPT]: "k-exe-std-1",
        [SW_META_OWNER_DAEMON]: "dmn_exe",
        [SW_META_LEASE_UNTIL]: leaseUntil,
        [SW_META_REAP_ACTION]: "stop",
        [SW_META_ACCOUNT_SCOPE]: scope,
      });

      // 5. Crash recovery via defaultLookupByAttempt (no /operations ledger).
      const allocLook = await inst.lookup!(makeLookupCtx("k-exe-std-1"), {
        verb: "allocate",
        request: { name: "orig-box", spec: {} },
      });
      expect(allocLook.kind).toBe("completed");
      const missLook = await inst.lookup!(makeLookupCtx("k-exe-missing"), {
        verb: "allocate",
        request: { name: "no-such-box", spec: {} },
      });
      expect(missLook.kind).toBe("absent");

      await inst.delete!(makeEffectCtx("k-exe-del"), { id: "orig-box", generation: alloc.resource.generation });
      // Deleting orig-box must NOT mistakenly treat `foreign-clone` (with inherited comment) as orig-box!
      const afterDelLook = await inst.lookup!(makeLookupCtx("k-exe-std-1"), {
        verb: "allocate",
        request: { name: "orig-box", spec: {} },
      });
      expect(afterDelLook.kind).toBe("absent");
      const delLook = await inst.lookup!(makeLookupCtx("k-exe-del"), {
        verb: "delete",
        request: { id: "orig-box", generation: alloc.resource.generation },
      });
      expect(delLook.kind).toBe("completed");
    } finally {
      mock.stop();
    }
  });

  test("does not claim sibling instance VMs carrying a foreign forge-inst-* tag even when config.tag is shared", async () => {
    const token = "exe1.sibling-isolation-token";
    const mock = startMockExeServer({
      token,
      region: "fra",
      inheritCommentOnCopy: true,
    });
    try {
      const app = createExeProvider({ base: mock.baseUrl });
      const baseInst = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra", tag: "forge" },
        makeSetupCtx("exe", makeNet(mock.baseUrl, token)),
      );
      const devInst = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra", tag: "forge" },
        makeSetupCtx("exe-forge-dev", makeNet(mock.baseUrl, token)),
      );

      // Seed a cloned VM tagged with exe-forge-dev's instance tag + shared "forge" tag,
      // mimicking exe.dev `cp` where comment is inherited from a snapshot VM name.
      mock.seedVm({
        vm_name: "w4-cloned-dev",
        tags: ["forge-inst-exe-forge-dev", "forge"],
        comment: encodeExeComment("exe", "k-snap", "fgsnap-exe-seed"),
      });

      const baseList = await baseInst.list(makeReadCtx("exe"), { names: [] });
      const devList = await devInst.list(makeReadCtx("exe-forge-dev"), { names: [] });
      expect(baseList.resources.map((r) => r.name)).toEqual([]);
      expect(devList.resources.map((r) => r.name)).toEqual(["w4-cloned-dev"]);
    } finally {
      mock.stop();
    }
  });

  test("isolates cp-cloned VMs between sibling instances sharing tag: forge when post-cp tag and comment fail", async () => {
    const token = "exe1.sibling-cp-collision-token";
    const mock = startMockExeServer({
      token,
      region: "fra",
      scopedTag: "forge",
      inheritCommentOnCopy: true,
      disableOperationsLedger: true,
    });
    try {
      const snapName = "fgsnap-exe-7ada69ab0ae6847b";
      mock.seedVm({
        vm_name: snapName,
        tags: ["forge"],
        comment: encodeExeComment("exe", "k-snap", snapName, {
          [SW_META_OWNER_DAEMON]: "dmn_snap",
        }),
      });

      const app = createExeProvider({ base: mock.baseUrl });
      const baseInst = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra", tag: "forge" },
        makeSetupCtx("exe", makeNet(mock.baseUrl, token)),
      );
      const devInst = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra", tag: "forge", from: snapName },
        makeSetupCtx("exe-forge-dev", makeNet(mock.baseUrl, token)),
      );

      // Even if baseInst creates its own VM first under the tag-scoped key (and would have
      // previously learned "forge" into scopedKeyTags), it must never claim devInst's clone.
      const baseOwn = await baseInst.allocate!(makeEffectCtx("k-base-own"), {
        name: "base-own-vm",
        spec: { memory_mib: 4096 },
      });
      expect(baseOwn.resource.name).toBe("base-own-vm");

      const devCloned = await devInst.allocate!(makeEffectCtx("k-dev-offload"), {
        name: "offload-check-1984311",
        spec: { memory_mib: 4096 },
      });
      expect(devCloned.resource.id).toBe("offload-check-1984311");
      expect(devCloned.resource.metadata?.[SW_META_INSTANCE]).toBe("exe-forge-dev");

      // Verify post-cp tag and comment actually failed/were ignored on the mock server
      // (only inherited tag "forge" and inherited fgsnap-* comment remain).
      const lsRes = await makeNet(mock.baseUrl, token).http("exe", {
        method: "POST",
        path: "/exec",
        body: "ls --json",
      });
      const rawVm = lsRes.json<{ vms: Array<{ vm_name: string; tags?: string[]; comment?: string }> }>().vms.find(
        (v) => v.vm_name === "offload-check-1984311",
      );
      expect(rawVm?.tags).toEqual(["forge"]);
      expect(rawVm?.comment).toContain(snapName);

      // Sibling `exe` must ONLY see its own VM and NEVER claim `offload-check-1984311`.
      const baseList = await baseInst.list(makeReadCtx("exe"), { names: [] });
      expect(baseList.resources.map((r) => r.id)).toEqual(["base-own-vm"]);

      // Creating instance `exe-forge-dev` owns and can start/stop/delete `offload-check-1984311`.
      const devList = await devInst.list(makeReadCtx("exe-forge-dev"), { names: [] });
      expect(devList.resources.map((r) => r.id)).toEqual(["offload-check-1984311"]);
      expect(devList.resources[0]?.metadata?.[SW_META_INSTANCE]).toBe("exe-forge-dev");

      const started = await devInst.start!(makeEffectCtx("k-dev-start"), {
        resource: "offload-check-1984311",
        generation: devCloned.resource.generation,
      });
      expect(started.resource.state.kind).toBe("running");

      const stopped = await devInst.stop!(makeEffectCtx("k-dev-stop"), {
        resource: "offload-check-1984311",
        generation: started.resource.generation,
      });
      expect(stopped.resource.state.kind).toBe("stopped");

      await devInst.delete!(makeEffectCtx("k-dev-del"), {
        id: "offload-check-1984311",
        generation: stopped.resource.generation,
      });
      const afterDelDev = await devInst.list(makeReadCtx("exe-forge-dev"), { names: [] });
      expect(afterDelDev.resources).toEqual([]);
      const afterDelBase = await baseInst.list(makeReadCtx("exe"), { names: [] });
      expect(afterDelBase.resources.map((r) => r.id)).toEqual(["base-own-vm"]);
    } finally {
      mock.stop();
    }
  });

  test("isolates cp-cloned VMs when sibling instances share tag: forge without config.tag fallback on stale v1/v2 snapshot comments", async () => {
    const token = "exe1.sibling-no-scoped-tag-token";
    const mock = startMockExeServer({
      token,
      region: "fra",
      inheritCommentOnCopy: true,
      disableOperationsLedger: true,
    });
    try {
      const snapName = "fgsnap-exe-dev-seed01";
      mock.seedVm({
        vm_name: snapName,
        tags: ["forge"],
        comment: encodeExeComment("exe-forge-dev", "k-snap", snapName),
      });
      // Seed a VM already cloned from the snapshot on exe.dev whose tag/comment mutations failed,
      // leaving tags: ["forge"] and stale snapshot comment.
      mock.seedVm({
        vm_name: "offload-stale-clone",
        tags: ["forge"],
        comment: encodeExeComment("exe-forge-dev", "k-snap", snapName),
      });

      const app = createExeProvider({ base: mock.baseUrl });
      const baseInst = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra", tag: "forge" },
        makeSetupCtx("exe", makeNet(mock.baseUrl, token)),
      );

      // Even after a restart (no session metadataByVm/scopedKeyCreatedVms), `exe` must NOT
      // fall back to shared `config.tag` when a stale Forge snapshot comment is present.
      const baseList = await baseInst.list(makeReadCtx("exe"), { names: [] });
      expect(baseList.resources).toEqual([]);
    } finally {
      mock.stop();
    }
  });

  test("stop() flushes guest filesystem (sync) before exe.dev pause on running VM, skips sync when already stopped, and proceeds if SSH fails", async () => {
    const token = "exe1.sync-before-pause-token";
    const mock = startMockExeServer({ token, region: "fra" });
    try {
      const app = createExeProvider({ base: mock.baseUrl });
      const baseNet = makeNet(mock.baseUrl, token);
      const inst = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra" },
        makeSetupCtx("exe", baseNet),
      );

      const alloc = await inst.allocate!(makeEffectCtx("k-sync-alloc"), {
        name: "sync-box",
        spec: { memory_mib: 4096 },
      });
      const started = await inst.start!(makeEffectCtx("k-sync-start"), {
        resource: "sync-box",
        generation: alloc.resource.generation,
      });
      expect(started.resource.state.kind).toBe("running");

      // 1. Stopping a running VM runs `sync` inside the guest before `pause sync-box --json`.
      const markRunning = mock.commands.length;
      const stopped1 = await inst.stop!(makeEffectCtx("k-sync-stop-1"), {
        resource: "sync-box",
        generation: started.resource.generation,
      });
      expect(stopped1.changed).toBe(true);
      expect(stopped1.resource.state.kind).toBe("stopped");

      const stopCmds1 = mock.commands.slice(markRunning);
      const syncB64 = Buffer.from("sync", "utf8").toString("base64");
      const sshIdx = stopCmds1.findIndex((c) => c.startsWith("ssh sync-box ") && c.includes(syncB64));
      const pauseIdx = stopCmds1.findIndex((c) => c === "pause sync-box --json");
      expect(sshIdx).toBeGreaterThanOrEqual(0);
      expect(pauseIdx).toBeGreaterThan(sshIdx);

      // 2. Stopping an already-stopped VM does not issue `ssh` or `pause`.
      const markStopped = mock.commands.length;
      const stoppedAgain = await inst.stop!(makeEffectCtx("k-sync-stop-2"), {
        resource: "sync-box",
        generation: stopped1.resource.generation,
      });
      expect(stoppedAgain.changed).toBe(false);
      expect(stoppedAgain.resource.state.kind).toBe("stopped");
      const stopCmds2 = mock.commands.slice(markStopped);
      expect(stopCmds2.some((c) => c.startsWith("ssh "))).toBe(false);
      expect(stopCmds2.some((c) => c.startsWith("pause "))).toBe(false);

      // 3. Best-effort `sync`: if SSH fails (e.g. unreachable / 500 or network error), `stop()` still pauses cleanly.
      const restarted = await inst.start!(makeEffectCtx("k-sync-restart"), {
        resource: "sync-box",
        generation: stopped1.resource.generation,
      });
      expect(restarted.resource.state.kind).toBe("running");

      let sshFailureAttempted = false;
      const failingSshNet = {
        async http(dest: string, req: { method: string; path: string; body?: string | Uint8Array | AsyncIterable<Uint8Array> }) {
          if (req.method === "POST" && req.path === "/exec" && typeof req.body === "string" && req.body.startsWith("ssh sync-box ")) {
            sshFailureAttempted = true;
            throw new Error("ssh tunnel unreachable");
          }
          return baseNet.http(dest, req);
        },
      } as unknown as Net;
      const instWithFlakySsh = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra" },
        makeSetupCtx("exe", failingSshNet),
      );

      const markFlaky = mock.commands.length;
      const stoppedFlaky = await instWithFlakySsh.stop!(makeEffectCtx("k-sync-stop-flaky"), {
        resource: "sync-box",
        generation: restarted.resource.generation,
      });
      expect(sshFailureAttempted).toBe(true);
      expect(stoppedFlaky.changed).toBe(true);
      expect(stoppedFlaky.resource.state.kind).toBe("stopped");
      expect(mock.commands.slice(markFlaky)).toContain("pause sync-box --json");
    } finally {
      mock.stop();
    }
  });

  test("capture() flushes guest filesystem (sync) before pausing snapshot VM if cp leaves it running, and skips sync when paused", async () => {
    const token = "exe1.capture-sync-token";
    const mock = startMockExeServer({ token, region: "fra" });
    try {
      const app = createExeProvider({ base: mock.baseUrl });
      const baseNet = makeNet(mock.baseUrl, token);

      const recordedExecs: string[] = [];
      let forceCpRunning = true;
      const interceptNet = {
        async http(dest: string, req: { method: string; path: string; body?: string | Uint8Array | AsyncIterable<Uint8Array> }): Promise<HttpResponse> {
          if (req.method === "POST" && req.path === "/exec" && typeof req.body === "string") {
            recordedExecs.push(req.body.trim());
            if (forceCpRunning && req.body.startsWith("cp ")) {
              const res = await baseNet.http(dest, req);
              if (res.status === 200) {
                const parsed = res.json<Record<string, unknown>>();
                const modified = JSON.stringify({ ...parsed, status: "running" });
                const buf = new Uint8Array(Buffer.from(modified, "utf8"));
                return {
                  status: res.status,
                  headers: res.headers,
                  body: buf,
                  text: () => modified,
                  json: <T>() => JSON.parse(modified) as T,
                  header: (n) => res.header(n),
                };
              }
              return res;
            }
            if (forceCpRunning && req.body.startsWith("ssh fgsnap-")) {
              const buf = new Uint8Array(0);
              return {
                status: 200,
                headers: [],
                body: buf,
                text: () => "",
                json: <T>() => ({}) as T,
                header: () => undefined,
              };
            }
          }
          return baseNet.http(dest, req);
        },
      } as unknown as Net;

      const inst = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra" },
        makeSetupCtx("exe", interceptNet),
      );

      const alloc = await inst.allocate!(makeEffectCtx("k-cap-sync-alloc"), {
        name: "cap-sync-box",
        spec: { memory_mib: 4096 },
      });
      expect(alloc.resource.state.kind).toBe("stopped");

      recordedExecs.length = 0;
      const cap1 = await inst.capture!(makeEffectCtx("k-cap-sync-1"), {
        resource: "cap-sync-box",
        generation: alloc.resource.generation,
      });
      expect(cap1.capture).toContain("fgsnap-exe-");

      const syncB64 = Buffer.from("sync", "utf8").toString("base64");
      const cpIdx = recordedExecs.findIndex((c) => c.startsWith("cp cap-sync-box fgsnap-exe-"));
      const sshIdx = recordedExecs.findIndex((c) => c.startsWith("ssh fgsnap-exe-") && c.includes(syncB64));
      const pauseIdx = recordedExecs.findIndex((c) => c.startsWith("pause fgsnap-exe-"));
      expect(cpIdx).toBeGreaterThanOrEqual(0);
      expect(sshIdx).toBeGreaterThan(cpIdx);
      expect(pauseIdx).toBeGreaterThan(sshIdx);

      // When `cp` returns a paused snapshot VM (normal case), no extra `ssh` sync is executed.
      forceCpRunning = false;
      recordedExecs.length = 0;
      const cap2 = await inst.capture!(makeEffectCtx("k-cap-sync-2"), {
        resource: "cap-sync-box",
        generation: alloc.resource.generation,
      });
      expect(cap2.capture).toContain("fgsnap-exe-");
      expect(recordedExecs.some((c) => c.startsWith("ssh "))).toBe(false);
      expect(recordedExecs.some((c) => c.startsWith("pause fgsnap-exe-"))).toBe(true);
    } finally {
      mock.stop();
    }
  });

  test("rejects traversal/absolute under_home paths in run() and degrades unreachable or malformed inventory to unavailable coverage", async () => {
    expect(isAllowedUnderHome("repo")).toBe(true);
    expect(isAllowedUnderHome("work/app/src")).toBe(true);
    expect(isAllowedUnderHome("../etc")).toBe(false);
    expect(isAllowedUnderHome("sub/../../etc")).toBe(false);
    expect(isAllowedUnderHome("/etc/passwd")).toBe(false);
    expect(isAllowedUnderHome("~/escape")).toBe(false);
    expect(isAllowedUnderHome("")).toBe(false);
    expect(isAllowedUnderHome("a\0b")).toBe(false);

    const token = "exe1.hardening-token";
    const mock = startMockExeServer({ token, region: "fra" });
    try {
      const app = createExeProvider({ base: mock.baseUrl });
      const inst = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra" },
        makeSetupCtx("exe", makeNet(mock.baseUrl, token)),
      );
      const alloc = await inst.allocate!(makeEffectCtx("k-cwd-alloc"), { name: "cwd-box", spec: {} });
      await inst.start!(makeEffectCtx("k-cwd-start"), { resource: "cwd-box", generation: alloc.resource.generation });

      const sink: RunOutputWriter = { stdout: async () => {}, stderr: async () => {}, truncated: () => {} };
      const cmdsBefore = mock.commands.length;
      for (const badDir of ["../etc", "sub/../escape", "/etc", "~/other"]) {
        await expect(
          inst.run!(
            makeEffectCtx(`k-cwd-bad-${badDir}`),
            { machine: "cwd-box", argv: ["pwd"], dir: { under_home: badDir }, timeoutMs: 5_000, timeoutRaw: "PT5S" },
            sink,
          ),
        ).rejects.toMatchObject({ reason: "SW_PROVIDER_ACTION_UNSUPPORTED" });
      }
      // Refused before any ssh command was sent.
      expect(mock.commands.slice(cmdsBefore).some((c) => c.startsWith("ssh "))).toBe(false);

      // Unreachable, 500, truncated JSON, and malformed 200 envelope -> coverage unavailable (never SW_OUTCOME_UNKNOWN or checked empty).
      let invMode = "throw";
      const flakyNet = {
        async http(): Promise<HttpResponse> {
          if (invMode === "throw") throw new Error("ECONNREFUSED exe.dev");
          if (invMode === "500") return makeFakeHttpResponse(500, "internal error");
          if (invMode === "truncated") return makeFakeHttpResponse(200, '{"vms":[');
          return makeFakeHttpResponse(200, '{"data":[]}');
        },
      } as unknown as Net;
      const flakyInst = await app.spec.configure(
        { cpu: 2, memory_gib: 8, disk_gib: 25, region: "fra" },
        makeSetupCtx("exe", flakyNet),
      );
      for (const m of ["throw", "500", "truncated", "bad-envelope"]) {
        invMode = m;
        const page = await flakyInst.list(makeReadCtx("exe"), { names: [] });
        expect(page.resources).toEqual([]);
        expect(page.coverage).toMatchObject([{ scope: "inventory", status: "unavailable", complete: false }]);
        expect(page.coverage[0]?.detail).toBeTruthy();
      }
    } finally {
      mock.stop();
    }
  });

  test("G06: unframed, truncated, empty-exit, or non-numeric SSH exec responses throw OutcomeUnknown (never exit 0)", async () => {
    const VM = { vm_name: "box-a", status: "running", generation: 1, comment: "fg|v1|exe|att-1|box-a", tags: [], region: "fra" };
    const frame = (marker: string, out: Buffer, code: string | number) =>
      `<<FG_OUT_S_${marker}>>${out.toString("base64")}<<FG_OUT_E_${marker}>>` +
      `<<FG_ERR_S_${marker}>><<FG_ERR_E_${marker}>><<FG_EXIT_${marker}:${code}>>`;

    const cases: Array<[string, string]> = [
      ["unframed ssh error", "ssh: connect to host box-a port 22: Connection refused\n"],
      ["truncated frame", frame("m1", Buffer.from("x".repeat(200)), 7).slice(0, 40)],
      ["empty exit marker", frame("m1", Buffer.from("partial"), "")],
      ["non-numeric exit marker", frame("m1", Buffer.alloc(0), "boom")],
    ];

    const app = createExeProvider();
    for (const [, sshBody] of cases) {
      let truncatedCalled = false;
      const net = {
        async http(_d: string, o: { path: string; body?: string | Uint8Array }): Promise<HttpResponse> {
          const body = typeof o.body === "string" ? o.body : Buffer.from(o.body ?? "").toString();
          if (o.path.startsWith("/v1/operations/")) return makeFakeHttpResponse(404, '{"revision":1}');
          if (body.startsWith("ls --json")) return makeFakeHttpResponse(200, JSON.stringify({ vms: [VM] }));
          if (body.startsWith("ssh ")) return makeFakeHttpResponse(200, sshBody);
          return makeFakeHttpResponse(200, "{}");
        },
      } as unknown as Net;
      const inst = await app.spec.configure({ region: "fra" }, makeSetupCtx("exe", net));
      await expect(
        inst.run!(
          makeEffectCtx("m1"),
          { machine: "box-a", argv: ["true"], dir: "home", env: {}, timeoutMs: 5000, timeoutRaw: "PT5S" },
          {
            stdout: async () => {},
            stderr: async () => {},
            truncated: () => {
              truncatedCalled = true;
            },
          },
        ),
      ).rejects.toBeInstanceOf(OutcomeUnknown);
      if (!sshBody.includes("<<FG_EXIT_")) {
        expect(truncatedCalled).toBe(true);
      }
    }
  });

  test("G07: truncated/empty/HTML 2xx write bodies on allocate, capture, and restore throw OutcomeUnknown", async () => {
    const VM = { vm_name: "box-a", status: "running", generation: 1, comment: "fg|v1|exe|att-1|box-a", tags: [], region: "fra" };
    const app = createExeProvider();
    const makeInst = async (writeBody: string, vms: unknown[] = [VM], cfg: Record<string, unknown> = { region: "fra" }) => {
      const net = {
        async http(_d: string, o: { path: string; body?: string | Uint8Array }): Promise<HttpResponse> {
          const body = typeof o.body === "string" ? o.body : Buffer.from(o.body ?? "").toString();
          if (o.path.startsWith("/v1/operations/")) return makeFakeHttpResponse(404, '{"revision":1}');
          if (body.startsWith("ls --json")) return makeFakeHttpResponse(200, JSON.stringify({ vms }));
          if (body.startsWith("new ") || body.startsWith("cp ")) return makeFakeHttpResponse(200, writeBody);
          return makeFakeHttpResponse(200, "{}");
        },
      } as unknown as Net;
      return app.spec.configure(cfg, makeSetupCtx("exe", net));
    };

    const allocCtx = (key: string): AllocateContext => ({
      ...makeEffectCtx(key),
      metadata: {},
    });

    await expect((await makeInst('{"vm_name": "fg-box')).allocate!(allocCtx("k1"), { name: "w-box", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect((await makeInst("")).allocate!(allocCtx("k2"), { name: "w-box", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect((await makeInst("<html>502</html>")).allocate!(allocCtx("k3"), { name: "w-box", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect((await makeInst('{"vm_name": "fg-clone', [VM], { region: "fra", from: "seed" })).allocate!(allocCtx("k4"), { name: "w-box", spec: {} })).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect((await makeInst('{"vm_name": "fgsnap', [{ ...VM, status: "paused" }])).capture!(makeEffectCtx("k5"), { resource: "box-a", generation: 1 })).rejects.toBeInstanceOf(OutcomeUnknown);
    await expect(
      (await makeInst('{"vm_name": "fg-restored', [VM, { ...VM, vm_name: "fgsnap-exe-abc", status: "paused" }])).restore!(makeEffectCtx("k6"), {
        capture: "exe::fgsnap-exe-abc",
        into: { new: { name: "restored", spec: {} } },
      }),
    ).rejects.toBeInstanceOf(OutcomeUnknown);
  });
});
