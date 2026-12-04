import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import {
  buildNetworkManifest,
  checkCarries,
  CONDITION_TYPES,
  DEFAULT_SCOPE,
  defineNetworkProvider,
  NETWORK_VERBS_ALL,
  reachClauses,
  Reason,
  RecordingGuestRunner,
  runNetworkConformance,
  validateNetworkDescribe,
  verifyFromGuest,
  type NetworkDescribe,
  type NetworkInstance,
  type OwnedResource,
} from "../src/index.ts";

function sampleDescribe(instance = "net-1"): NetworkDescribe {
  const carries = { protocols: ["tcp", "https", "ssh"], dns: ["private"] };
  return {
    kind: "sample-net",
    verbs: [...NETWORK_VERBS_ALL],
    class: "evidence_only",
    uses: ["sample-gateway"],
    carries,
    owns: ["sample-route"],
    offers: [
      {
        offer: "sample-net.work-access.v1",
        instance,
        scope: DEFAULT_SCOPE,
        uses: ["sample-gateway"],
        inputs: { guest: "machine", services: "service[]" },
        requires: [
          { type: CONDITION_TYPES.EXEC_V1, arguments: { machine: "$guest" } },
        ],
        establishes: reachClauses(carries.protocols, "private"),
        carries,
        owns: ["sample-route"],
        touches_unowned: [],
        effects: ["establish", "verify", "release"],
      },
    ],
  };
}

function makeInMemoryInstance(opts?: {
  fakeVerifyNoGuest?: boolean;
  deleteUnowned?: boolean;
  seeded?: OwnedResource[];
}): NetworkInstance {
  const desc = sampleDescribe();
  const ledger = new Map<string, OwnedResource[]>();
  for (const r of opts?.seeded ?? []) {
    const list = ledger.get(r.owner_attempt) ?? [];
    list.push(r);
    ledger.set(r.owner_attempt, list);
  }
  return {
    describe: () => desc,
    async inspect() {
      return [...ledger.values()].flat();
    },
    async establish(attemptKey, req) {
      checkCarries(desc.carries, req.services);
      const existing = ledger.get(attemptKey);
      if (existing) return existing;
      const created: OwnedResource[] = [
        {
          id: `route:${attemptKey}:${req.guest}`,
          kind: "sample-route",
          owner_attempt: attemptKey,
          detail: "created in memory",
        },
      ];
      ledger.set(attemptKey, created);
      return created;
    },
    async verify(req, guest) {
      checkCarries(desc.carries, req.services);
      if (opts?.fakeVerifyNoGuest) {
        return req.services.map((s) => ({
          service: s.service,
          protocol: s.protocol,
          dns: s.dns,
          holds: true,
          evidence: "pretended ok without running in guest",
        }));
      }
      return await verifyFromGuest(req.guest, req.services, guest);
    },
    async release(attemptKey) {
      if (opts?.deleteUnowned) {
        const all = [...ledger.values()].flat();
        ledger.clear();
        return all;
      }
      const owned = ledger.get(attemptKey) ?? [];
      ledger.delete(attemptKey);
      return owned;
    },
    async lookup(attemptKey) {
      const owned = ledger.get(attemptKey);
      if (!owned || owned.length === 0) return { state: "absent" };
      return { state: "established", resources: owned };
    },
  };
}

describe("F2 network_role manifest & validation", () => {
  test("builds manifest matching Rust forge_bundle::network_role::NetworkRole::read", () => {
    const desc = sampleDescribe();
    const bundle = buildNetworkManifest({
      kind: "sample-net",
      package: { bundle: "forge-net-sample", version: "0.2.0", publisher: "forge" },
      configSchema: { type: "object", additionalProperties: false, properties: {} },
      describe: desc,
      destinations: [
        {
          kind: "https",
          name: "api",
          base: "https://api.example.com/",
          account: "API_TOKEN",
          credential: { kind: "bearer" },
        },
      ],
      configure: () => makeInMemoryInstance(),
    });
    expect(bundle.digest.startsWith("sha256:")).toBe(true);
    expect(bundle.manifest.bundle).toBe("forge-net-sample");
    expect(bundle.manifest.host_protocol).toEqual({ min: 2, max: 2 });
    const role = bundle.manifest.network_role as Record<string, unknown>;
    expect(role.kind).toBe("sample-net");
    expect(role.class).toBe("evidence_only");
    expect(role.verbs).toEqual([...NETWORK_VERBS_ALL]);
    expect((bundle.manifest.destinations as Array<Record<string, unknown>>)[0]!.base).toBe(
      "https://api.example.com",
    );
  });

  test("rejects unknown condition types and missing verify/release/lookup verbs", () => {
    const badCondition = sampleDescribe();
    badCondition.offers[0]!.requires.push({ type: "made-up.v1", arguments: {} });
    expect(() => validateNetworkDescribe(badCondition)).toThrow(/unknown condition type/);

    const missingRelease = sampleDescribe();
    missingRelease.verbs = ["inspect", "establish", "verify"];
    expect(() => validateNetworkDescribe(missingRelease)).toThrow(/release.*lookup/);

    const missingVerify = sampleDescribe();
    missingVerify.verbs = ["inspect"];
    expect(() => validateNetworkDescribe(missingVerify)).toThrow(/verify/);
  });
});

describe("F2 network conformance runner", () => {
  const services = [
    { service: "gitlab", host: "gitlab.internal", port: 443, protocol: "https", dns: "private" },
  ];

  test("passes all five F2 lines for a compliant network provider", async () => {
    const inst = makeInMemoryInstance({
      seeded: [
        {
          id: "route:other:guest-1",
          kind: "sample-route",
          owner_attempt: "other-attempt",
          detail: "seeded unowned",
        },
      ],
    });
    const report = await runNetworkConformance(inst, {
      guest: "guest-1",
      services,
      runner: RecordingGuestRunner.succeeding(),
      unownedAttempt: "other-attempt",
    });
    expect(report.passed).toBe(true);
    expect(report.lines.length).toBe(5);
    expect(report.failedLines).toEqual([]);
  });

  test("catches fake verifier that never executes inside guest", async () => {
    const inst = makeInMemoryInstance({ fakeVerifyNoGuest: true });
    const report = await runNetworkConformance(inst, {
      guest: "guest-1",
      services,
      runner: RecordingGuestRunner.succeeding(),
    });
    expect(report.passed).toBe(false);
    expect(report.failedLines.map((l) => l.name)).toEqual(["verify_runs_in_guest"]);
  });

  test("catches releaser that deletes unowned resources", async () => {
    const inst = makeInMemoryInstance({
      deleteUnowned: true,
      seeded: [
        {
          id: "route:other:guest-1",
          kind: "sample-route",
          owner_attempt: "other-attempt",
        },
      ],
    });
    const report = await runNetworkConformance(inst, {
      guest: "guest-1",
      services,
      runner: RecordingGuestRunner.succeeding(),
      unownedAttempt: "other-attempt",
    });
    expect(report.passed).toBe(false);
    expect(report.failedLines.map((l) => l.name)).toEqual(["release_keeps_unowned"]);
  });
});

describe("Protocol 2 network_role RPC server", () => {
  test("dispatches hello, probe, instance.configure, establish, verify, lookup, release", async () => {
    const app = defineNetworkProvider({
      kind: "sample-net",
      configSchema: { type: "object", additionalProperties: false, properties: {} },
      describe: sampleDescribe(),
      configure: () => makeInMemoryInstance(),
    });

    const input = new PassThrough();
    const output = new PassThrough();
    const received: Array<Record<string, unknown>> = [];
    let buf = "";
    output.on("data", (chunk: Buffer) => {
      buf += chunk.toString("utf8");
      while (buf.includes("\n")) {
        const idx = buf.indexOf("\n");
        received.push(JSON.parse(buf.slice(0, idx)) as Record<string, unknown>);
        buf = buf.slice(idx + 1);
      }
    });

    const runner = RecordingGuestRunner.succeeding();
    const done = app.serve(input, output, runner);
    const send = (msg: Record<string, unknown>) =>
      input.write(JSON.stringify({ jsonrpc: "2.0", ...msg }) + "\n");
    const waitFor = async (id: number) => {
      for (let i = 0; i < 100; i++) {
        const found = received.find((m) => m.id === id);
        if (found) return found;
        await Bun.sleep(5);
      }
      throw new Error(`timeout waiting for id ${id}`);
    };

    send({ id: 1, method: "hello", params: { protocol: { min: 2, max: 2 } } });
    expect(((await waitFor(1)).result as Record<string, unknown>).role).toBe("network");

    send({ id: 2, method: "probe", params: {} });
    expect((await waitFor(2)).result).toEqual({ ready: true });

    send({ id: 3, method: "instance.configure", params: { instance: "n1", configuration: {} } });
    expect((await waitFor(3)).result).toEqual({});

    send({
      id: 4,
      method: "network.establish",
      params: {
        instance: "n1",
        attempt_key: "att-1",
        request: {
          guest: "g1",
          scope: "default",
          services: [{ service: "git", host: "git.internal", port: 443, protocol: "https", dns: "private" }],
        },
      },
    });
    expect(((await waitFor(4)).result as { resources: OwnedResource[] }).resources.length).toBe(1);

    send({
      id: 5,
      method: "network.verify",
      params: {
        instance: "n1",
        request: {
          guest: "g1",
          services: [{ service: "git", host: "git.internal", port: 443, protocol: "https", dns: "private" }],
        },
      },
    });
    expect(((await waitFor(5)).result as { rows: Array<{ holds: boolean }> }).rows[0]!.holds).toBe(true);
    expect(runner.calls().length).toBe(1);

    send({ id: 6, method: "network.lookup", params: { instance: "n1", attempt_key: "att-1", guest: "g1" } });
    expect(((await waitFor(6)).result as { state: string }).state).toBe("established");

    send({
      id: 7,
      method: "network.release",
      params: { instance: "n1", attempt_key: "att-1", request: { guest: "g1" } },
    });
    expect(((await waitFor(7)).result as { resources: OwnedResource[] }).resources.length).toBe(1);

    send({ id: 8, method: "network.lookup", params: { instance: "n1", attempt_key: "att-1", guest: "g1" } });
    expect(((await waitFor(8)).result as { state: string }).state).toBe("absent");

    // Unsupported protocol returns SW_PROVIDER_ACTION_UNSUPPORTED
    send({
      id: 9,
      method: "network.establish",
      params: {
        instance: "n1",
        attempt_key: "att-bad",
        request: {
          guest: "g1",
          scope: "default",
          services: [{ service: "dns", host: "10.0.0.1", port: 53, protocol: "udp", dns: "private" }],
        },
      },
    });
    const bad = await waitFor(9);
    expect(((bad.error as Record<string, unknown>).data as Record<string, unknown>).reason).toBe(
      Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
    );

    input.end();
    await done;
  });
});

describe("network_role verb gating and manifest CLI", () => {
  test("refuses network.verify when the verify verb is not declared", async () => {
    const app = defineNetworkProvider({
      kind: "sample-net",
      configSchema: { type: "object", additionalProperties: false, properties: {} },
      describe: sampleDescribe(),
      configure: () => makeInMemoryInstance(),
    });
    // Definition refuses a describe without `verify`; the served verb set is read at serve
    // time, so withdraw it afterwards to reach the gate its four sibling verbs already have.
    app.spec.describe.verbs = app.spec.describe.verbs.filter((v) => v !== "verify");

    const input = new PassThrough();
    const output = new PassThrough();
    const received: Array<Record<string, unknown>> = [];
    let buf = "";
    output.on("data", (chunk: Buffer) => {
      buf += chunk.toString("utf8");
      while (buf.includes("\n")) {
        const idx = buf.indexOf("\n");
        received.push(JSON.parse(buf.slice(0, idx)) as Record<string, unknown>);
        buf = buf.slice(idx + 1);
      }
    });
    const runner = RecordingGuestRunner.succeeding();
    const done = app.serve(input, output, runner);
    const send = (msg: Record<string, unknown>) =>
      input.write(JSON.stringify({ jsonrpc: "2.0", ...msg }) + "\n");
    const waitFor = async (id: number) => {
      for (let i = 0; i < 100; i++) {
        const found = received.find((m) => m.id === id);
        if (found) return found;
        await Bun.sleep(5);
      }
      throw new Error(`timeout waiting for id ${id}`);
    };

    send({ id: 1, method: "hello", params: { protocol: { min: 2, max: 2 } } });
    await waitFor(1);
    send({ id: 2, method: "instance.configure", params: { instance: "n1", configuration: {} } });
    await waitFor(2);
    send({
      id: 3,
      method: "network.verify",
      params: {
        instance: "n1",
        request: {
          guest: "g1",
          services: [{ service: "git", host: "git.internal", port: 443, protocol: "https", dns: "private" }],
        },
      },
    });
    const refused = await waitFor(3);
    expect(refused.result).toBeUndefined();
    const data = (refused.error as Record<string, unknown>).data as Record<string, unknown>;
    expect(data.reason).toBe(Reason.SW_PROVIDER_ACTION_UNSUPPORTED);
    expect(data.message).toBe("verify verb not declared");
    expect(runner.calls().length).toBe(0);

    input.end();
    await done;
  });

  test("runMain writes the bundle for `manifest <dir>` and for `--write-manifest <dir>`", async () => {
    const app = defineNetworkProvider({
      kind: "sample-net",
      configSchema: { type: "object", additionalProperties: false, properties: {} },
      describe: sampleDescribe(),
      configure: () => makeInMemoryInstance(),
    });
    const root = mkdtempSync(join(tmpdir(), "sw-net-manifest-cli-"));
    try {
      // `manifest <dir>` is what `sw provider` runs (clients/cli/pkg/cli/provider.go).
      await app.runMain(["manifest", join(root, "positional")]);
      await app.runMain(["--write-manifest", join(root, "flag")]);
      for (const name of ["manifest.json", "schemas.json"]) {
        const positional = readFileSync(join(root, "positional", name), "utf8");
        expect(positional).toBe(readFileSync(join(root, "flag", name), "utf8"));
      }
      const written = JSON.parse(readFileSync(join(root, "positional", "manifest.json"), "utf8"));
      expect(written).toEqual(app.manifest().manifest);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
