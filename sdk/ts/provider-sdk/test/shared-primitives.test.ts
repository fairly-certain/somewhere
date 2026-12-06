import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildGuestRunCommand,
  checkApiReadiness,
  collectCursorPages,
  decodeBinaryOutputEnvelope,
  decodeKeyValueLabels,
  encodeKeyValueLabels,
  ensurePrivateSocketDir,
  MAX_UNIX_SOCKET_PATH_BYTES,
  portableShellExec,
  Reason,
  Refusal,
  resolveBridgeStatePath,
  serveInventoryPage,
  State,
  validateCloudBaseUrl,
  validateNormalizedGuestDir,
  validatePosixEnv,
  wrapBinaryOutputCommand,
  wrapCommandWithStdin,
  writeAtomicStateFile,
  type GuestExec,
} from "../src/index.ts";

describe("validateCloudBaseUrl", () => {
  test("accepts https and loopback http, trims whitespace, strips trailing slashes and optional path suffix", () => {
    expect(validateCloudBaseUrl("  https://api.example.com///  ", { provider: "Example" })).toBe(
      "https://api.example.com",
    );
    expect(validateCloudBaseUrl("http://127.0.0.1:8080/", { provider: "Example" })).toBe(
      "http://127.0.0.1:8080",
    );
    expect(validateCloudBaseUrl("http://localhost:9000", { provider: "Example" })).toBe(
      "http://localhost:9000",
    );
    expect(validateCloudBaseUrl("http://[::1]:4444/", { provider: "Example" })).toBe(
      "http://[::1]:4444",
    );
    expect(
      validateCloudBaseUrl("https://api.fra.unikraft.cloud/v1/", {
        provider: "Unikraft Cloud",
        stripTrailingPath: "/v1",
      }),
    ).toBe("https://api.fra.unikraft.cloud");
    expect(
      validateCloudBaseUrl("https://api.fra.unikraft.cloud/v1", {
        provider: "Unikraft Cloud",
        stripTrailingPath: "/v1",
      }),
    ).toBe("https://api.fra.unikraft.cloud");
  });

  test("rejects missing, malformed, non-loopback http, credentials, query, fragment, trailing delimiters, and disallowed loopback without leaking secrets", () => {
    const cases = [
      "",
      "   ",
      "not-a-url",
      "https://user:secret-pass@not a valid url",
      "http://api.example.com",
      "http://user:secret-pass@api.example.com",
      "ftp://api.example.com",
      "https://user:secret-pass@api.example.com",
      "https://user@api.example.com",
      "https://api.example.com?api_key=secret-token",
      "https://api.example.com#secret-token",
      "https://api.example.com?",
      "https://api.example.com#",
      "https://api.example.com/?",
      "https://api.example.com/#",
    ];
    for (const raw of cases) {
      let caught: unknown;
      try {
        validateCloudBaseUrl(raw, { provider: "TestProvider" });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(Refusal);
      const refusal = caught as Refusal;
      expect(refusal.reason).toBe(Reason.SW_PROVIDER_CONFIGURATION);
      expect(refusal.message).not.toContain("secret-pass");
      expect(refusal.message).not.toContain("secret-token");
    }

    expect(() =>
      validateCloudBaseUrl("http://127.0.0.1:8080", {
        provider: "StrictProvider",
        allowLoopbackHttp: false,
      }),
    ).toThrow(Refusal);
  });
});

describe("validatePosixEnv and validateNormalizedGuestDir", () => {
  test("validates Record and tuple arrays and rejects invalid keys or NUL bytes", () => {
    expect(validatePosixEnv(undefined, "vm-1")).toEqual([]);
    expect(validatePosixEnv({ FOO: "bar", _BAZ_2: "" }, "vm-1")).toEqual([
      ["FOO", "bar"],
      ["_BAZ_2", ""],
    ]);
    expect(
      validatePosixEnv(
        [
          ["A", "1"],
          ["B_2", "two=2"],
        ],
        "vm-1",
      ),
    ).toEqual([
      ["A", "1"],
      ["B_2", "two=2"],
    ]);

    const badCases: Array<Record<string, string>> = [
      { "1BAD": "x" },
      { "BAD-KEY": "x" },
      { "BAD;id": "x" },
      { "": "x" },
      { "A=B": "x" },
      { GOOD: "has\0nul" },
    ];
    for (const bad of badCases) {
      let caught: unknown;
      try {
        validatePosixEnv(bad, "vm-1");
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(Refusal);
      expect((caught as Refusal).reason).toBe(Reason.SW_PROVIDER_ACTION_UNSUPPORTED);
    }

    // buildGuestRunCommand also enforces validatePosixEnv before building shell lines.
    expect(() =>
      buildGuestRunCommand({
        machine: "vm-1",
        argv: ["echo", "hi"],
        dir: "home",
        env: { "BAD;rm": "1" },
      }),
    ).toThrow(Refusal);
  });

  test("validateNormalizedGuestDir enforces normalized paths inside root", () => {
    expect(validateNormalizedGuestDir("/root", "/root", { resource: "m1" })).toBe("/root");
    expect(validateNormalizedGuestDir("/root/sub/dir", "/root", { resource: "m1" })).toBe("/root/sub/dir");
    expect(validateNormalizedGuestDir("/tmp/work", "/", { resource: "m1" })).toBe("/tmp/work");

    for (const bad of [
      "root/sub",
      "/root/../etc",
      "/root//sub",
      "/root/",
      "/root2",
      "/etc",
      "/root/a\0b",
    ]) {
      let caught: unknown;
      try {
        validateNormalizedGuestDir(bad, "/root", { resource: "m1" });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(Refusal);
      expect((caught as Refusal).reason).toBe(Reason.SW_PROVIDER_ACTION_UNSUPPORTED);
    }
  });
});

describe("encodeKeyValueLabels and decodeKeyValueLabels", () => {
  test("round-trips metadata, sorts keys, preserves '=' in values, and drops malformed entries", () => {
    const encoded = encodeKeyValueLabels({
      "sw.name": "dev-1",
      "sw.attempt": "k=1=2",
      "bad=key": "ignored",
      "": "ignored",
      empty: "",
    });
    expect(encoded).toEqual(["sw.attempt=k=1=2", "sw.name=dev-1"]);
    expect(decodeKeyValueLabels(encoded)).toEqual({
      "sw.attempt": "k=1=2",
      "sw.name": "dev-1",
    });
    expect(decodeKeyValueLabels(["noequals", "=leading", "trailing="])).toBeUndefined();
    expect(decodeKeyValueLabels([])).toBeUndefined();
    expect(decodeKeyValueLabels(undefined)).toBeUndefined();
  });
});

describe("collectCursorPages", () => {
  test("collects all pages until cursor exhausted and supports deduplication", async () => {
    const pages: Record<string, { items: Array<{ id: string; v: number }>; nextCursor?: string }> = {
      "": { items: [{ id: "a", v: 1 }, { id: "b", v: 1 }], nextCursor: "c1" },
      c1: { items: [{ id: "b", v: 2 }, { id: "c", v: 1 }], nextCursor: "c2" },
      c2: { items: [{ id: "d", v: 1 }] },
    };
    const res = await collectCursorPages({
      fetchPage: async (cursor) => pages[cursor ?? ""]!,
      dedupeKey: (item) => item.id,
    });
    expect(res.complete).toBe(true);
    expect(res.pagesFetched).toBe(3);
    expect(res.items).toEqual([
      { id: "a", v: 1 },
      { id: "b", v: 2 },
      { id: "c", v: 1 },
      { id: "d", v: 1 },
    ]);
  });

  test("stops cleanly on hasMore: false, detects cursor cycles, and enforces maxPages", async () => {
    const early = await collectCursorPages({
      fetchPage: async () => ({ items: ["x"], nextCursor: "ignored", hasMore: false }),
    });
    expect(early).toEqual({ items: ["x"], complete: true, pagesFetched: 1 });

    const cyclic = await collectCursorPages({
      fetchPage: async (cursor) => ({
        items: [cursor ?? "p0"],
        nextCursor: cursor === "c1" ? "c1" : "c1",
      }),
    });
    expect(cyclic.complete).toBe(false);
    expect(cyclic.pagesFetched).toBe(2);

    const capped = await collectCursorPages({
      maxPages: 2,
      fetchPage: async (_cursor, idx) => ({
        items: [`p${idx}`],
        nextCursor: `next-${idx + 1}`,
      }),
    });
    expect(capped.complete).toBe(false);
    expect(capped.pagesFetched).toBe(2);
    expect(capped.items).toEqual(["p0", "p1"]);

    // hasMore: true with missing/empty/whitespace nextCursor must return complete: false
    for (const missingCursor of [undefined, null, "", "   "] as const) {
      const truncated = await collectCursorPages({
        fetchPage: async () => ({
          items: ["partial"],
          hasMore: true,
          nextCursor: missingCursor,
        }),
      });
      expect(truncated.complete).toBe(false);
      expect(truncated.pagesFetched).toBe(1);
      expect(truncated.items).toEqual(["partial"]);
    }
  });
});

describe("serveInventoryPage, checkApiReadiness, and wrapCommandWithStdin", () => {
  test("serveInventoryPage handles ETag 304, name filter, credential rethrow, and unavailable fallback", async () => {
    const r304 = await serveInventoryPage({
      query: { names: [], if_none_match: '"v1"' },
      fetch: async () => ({ items: [], etag: '"v1"', notModified: true }),
      matchesName: () => true,
      toResource: () => {
        throw new Error("should not map");
      },
    });
    expect(r304.not_modified).toBe(true);
    expect(r304.etag).toBe('"v1"');

    const rFiltered = await serveInventoryPage({
      query: { names: ["m2"] },
      fetch: async () => ({ items: ["m1", "m2"], complete: false }),
      matchesName: (name, wanted) => wanted.has(name),
      toResource: (name) => ({
        id: name,
        name,
        generation: 1,
        state: State.running(),
        platform: { os: "linux", arch: "amd64" },
        actions: [],
      }),
    });
    expect(rFiltered.resources.map((r) => r.name)).toEqual(["m2"]);
    expect(rFiltered.coverage[0]?.complete).toBe(false);

    await expect(
      serveInventoryPage({
        query: { names: [] },
        fetch: async () => {
          throw new Refusal(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED, "expired");
        },
        matchesName: () => true,
        toResource: () => {
          throw new Error("unused");
        },
      }),
    ).rejects.toMatchObject({ reason: Reason.SW_PROVIDER_CREDENTIALS_EXPIRED });

    const rFail = await serveInventoryPage({
      query: { names: [] },
      fetch: async () => {
        throw new Error("upstream 503");
      },
      matchesName: () => true,
      toResource: () => {
        throw new Error("unused");
      },
    });
    expect(rFail.coverage[0]?.status).toBe("unavailable");
  });

  test("checkApiReadiness refuses unknown steps and maps probe outcomes", async () => {
    await expect(checkApiReadiness("demo", "other", async () => "ok", "fix")).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
    });
    expect(await checkApiReadiness("demo", "api", async () => "reachable", "fix")).toEqual({
      holds: true,
      detail: "reachable",
    });
    expect(
      await checkApiReadiness(
        "demo",
        "api",
        async () => {
          throw new Error("boom");
        },
        "set key",
      ),
    ).toEqual({
      holds: false,
      detail: "boom",
      fix: "set key",
    });
  });

  test("wrapCommandWithStdin inlines small payloads and propagates not_running during staging", async () => {
    const unusedExec: GuestExec = async () => ({ kind: "not_running", state: State.stopped() });

    const empty = await wrapCommandWithStdin({
      command: "echo hi",
      exec: unusedExec,
      instanceId: "i1",
      key: "k1",
      resource: "m1",
      label: "test",
    });
    expect(empty).toEqual({ kind: "command", command: "echo hi" });

    const inline = await wrapCommandWithStdin({
      command: "cat",
      stdin: Buffer.from("hello"),
      inlineMaxBytes: 16,
      exec: unusedExec,
      instanceId: "i1",
      key: "k1",
      resource: "m1",
      label: "test",
    });
    expect(inline.kind).toBe("command");
    if (inline.kind === "command") {
      expect(inline.command).toContain(Buffer.from("hello").toString("base64"));
    }

    const stopped = await wrapCommandWithStdin({
      command: "cat",
      stdin: Buffer.alloc(64, 0x41),
      inlineMaxBytes: 16,
      exec: unusedExec,
      instanceId: "i1",
      key: "k1",
      resource: "m1",
      label: "test",
    });
    expect(stopped).toEqual({ kind: "not_running", state: State.stopped() });
  });
});

describe("bridge socket dir, state path, and atomic state file helpers", () => {
  test("ensurePrivateSocketDir creates/tightens 0700 dirs, repairs 0500, refuses symlinks/files, relative sockets, shared system dirs, and >100 byte socket paths", () => {
    const dir = mkdtempSync("/tmp/sw-sdk-bridge-");
    try {
      const sub = join(dir, "private-sub");
      mkdirSync(sub, { mode: 0o755 });
      chmodSync(sub, 0o755);
      ensurePrivateSocketDir(sub, join(sub, "bridge.sock"));
      expect(lstatSync(sub).mode & 0o777).toBe(0o700);

      // Owner-readonly 0500 directory is repaired to 0700
      const roSub = join(dir, "readonly-sub");
      mkdirSync(roSub, { mode: 0o700 });
      chmodSync(roSub, 0o500);
      ensurePrivateSocketDir(roSub, join(roSub, "bridge.sock"));
      expect(lstatSync(roSub).mode & 0o777).toBe(0o700);

      // Relative socket paths are refused
      expect(() => ensurePrivateSocketDir(sub, "bridge.sock")).toThrow(/relative Unix socket path/i);
      expect(() => ensurePrivateSocketDir(".", "./bridge.sock")).toThrow(/relative Unix socket path/i);

      // Shared system root/temp directories are refused
      for (const sysDir of ["/", "/tmp", "/private/tmp", "/var/tmp", tmpdir()]) {
        expect(() => ensurePrivateSocketDir(sysDir)).toThrow(/shared system directory/i);
      }

      const sym = join(dir, "sym-dir");
      symlinkSync(sub, sym);
      expect(() => ensurePrivateSocketDir(sym)).toThrow(/not a real directory/i);

      const filePath = join(dir, "plain-file");
      writeFileSync(filePath, "hi");
      expect(() => ensurePrivateSocketDir(filePath)).toThrow(/not a real directory/i);

      const tooLong = `/tmp/${"a".repeat(MAX_UNIX_SOCKET_PATH_BYTES)}.sock`;
      expect(() => ensurePrivateSocketDir(sub, tooLong)).toThrow(/longer than 100 bytes/i);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("resolveBridgeStatePath respects explicit path, default socket, and custom socket hash", () => {
    const env = { XDG_STATE_HOME: "/var/state" };
    expect(
      resolveBridgeStatePath("lima", "/tmp/a.sock", "/tmp/a.sock", "/custom/state.json", env),
    ).toBe("/custom/state.json");
    expect(
      resolveBridgeStatePath("lima", "/tmp/a.sock", "/tmp/a.sock", undefined, env),
    ).toBe("/var/state/somewhere/lima/state.json");
    expect(
      resolveBridgeStatePath("lima", "/tmp/other.sock", "/tmp/a.sock", undefined, env),
    ).toMatch(/^\/var\/state\/somewhere\/lima\/state-[0-9a-f]{12}\.json$/);
  });

  test("writeAtomicStateFile writes 0600 JSON atomically and leaves no temp files", () => {
    const dir = mkdtempSync("/tmp/sw-sdk-state-");
    try {
      const statePath = join(dir, "nested", "state.json");
      writeAtomicStateFile(statePath, { version: 1, ok: true });
      expect(JSON.parse(readFileSync(statePath, "utf8"))).toEqual({ version: 1, ok: true });
      expect(lstatSync(statePath).mode & 0o777).toBe(0o600);
      expect(lstatSync(join(dir, "nested")).mode & 0o777).toBe(0o700);
      expect(readdirSync(join(dir, "nested"))).toEqual(["state.json"]);

      // Second overwrite succeeds cleanly
      writeAtomicStateFile(statePath, { version: 1, count: 2 });
      expect(JSON.parse(readFileSync(statePath, "utf8"))).toEqual({ version: 1, count: 2 });
      expect(readdirSync(join(dir, "nested"))).toEqual(["state.json"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("wrapBinaryOutputCommand and decodeBinaryOutputEnvelope", () => {
  test("round-trips non-UTF-8 binary stdout/stderr bytes and non-zero exit code losslessly through shell", async () => {
    const wrapped = wrapBinaryOutputCommand(
      "printf '\\377\\000\\001\\002ok'; printf '\\376\\000err' >&2; exit 42",
    );
    const ran = await portableShellExec(wrapped);
    // Outer stdout is pure ASCII JSON-safe framing
    expect(ran.stdout).toMatch(/^SWBIN1:42:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+:END\n$/);
    const decoded = decodeBinaryOutputEnvelope(ran.stdout, ran.stderr, ran.exitCode);
    expect(decoded.exitCode).toBe(42);
    expect([...decoded.stdoutBytes]).toEqual([0xff, 0x00, 0x01, 0x02, 0x6f, 0x6b]);
    expect([...decoded.stderrBytes]).toEqual([0xfe, 0x00, 0x65, 0x72, 0x72]);
  });

  test("handles subshell-leading commands, trailing comments, and spoofed marker text safely", async () => {
    const wrapped = wrapBinaryOutputCommand("( printf 'SWBIN1:0:Zm9v::END\\n'; exit 7 ) # trailing comment");
    const ran = await portableShellExec(wrapped);
    const decoded = decodeBinaryOutputEnvelope(ran.stdout, ran.stderr, ran.exitCode);
    expect(decoded.exitCode).toBe(7);
    expect(Buffer.from(decoded.stdoutBytes).toString("utf8")).toBe("SWBIN1:0:Zm9v::END\n");
    expect(decoded.stderrBytes.byteLength).toBe(0);
  });

  test("falls back cleanly to UTF-8 stdout/stderr and fallbackExitCode when marker is absent", () => {
    const decoded = decodeBinaryOutputEnvelope("plain stdout\n", "plain stderr\n", 137);
    expect(decoded.exitCode).toBe(137);
    expect(Buffer.from(decoded.stdoutBytes).toString("utf8")).toBe("plain stdout\n");
    expect(Buffer.from(decoded.stderrBytes).toString("utf8")).toBe("plain stderr\n");
  });
});
