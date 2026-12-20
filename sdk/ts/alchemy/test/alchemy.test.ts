import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildMbxRemoteProfileLines,
  createForgeDevBlueprint,
} from "../../../../blueprints/somewhere-dev.env.ts";
import { createStarterBlueprint } from "../../../../blueprints/starter.env.ts";
import { Somewhere, SomewhereClient, registerVpnDriver, Stack } from "../src/index.ts";
import { startMockForged } from "./mock-swd.ts";

describe("@somewhere/alchemy core reconciler", () => {
  test("supports diff -> up -> noop -> update -> orphan prune -> reverse-order down", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-alchemy-core-"));
    const swd = await startMockForged(dir);
    try {
      const client = new SomewhereClient({ socketPath: swd.socketPath });
      const stateDir = join(dir, "state");
      let fileContent = "version=1\n";
      let includeExtraGrant = true;

      const bp = Stack("demo", { state: Somewhere.state({ rootDir: stateDir }) }, async () => {
        const vm = await Somewhere.Machine("vm", {
          name: "dev-box",
          provider: "firecracker",
          memoryMiB: 4096,
        });
        await Somewhere.Grant("git", { machine: vm, service: "gitlab" });
        if (includeExtraGrant) {
          await Somewhere.Grant("extra", { machine: vm, service: "github" });
        }
        await Somewhere.File("cfg", {
          machine: vm,
          path: "/etc/demo.conf",
          content: fileContent,
          removeOnDestroy: true,
        });
        await Somewhere.Exec("setup", {
          machine: vm,
          check: ["test", "-f", "/var/done"],
          run: ["touch", "/var/done"],
        });
        await Somewhere.Service("web", {
          machine: vm,
          cmd: ["node", "server.js"],
          port: 8080,
          healthUrl: "http://127.0.0.1:8080/health",
        });
        return { machine: vm.qualifiedName };
      });

      // 1. Initial diff plans creates without mutating swd.
      const plan1 = await bp.diff({ client });
      expect(plan1.entries.map((e) => [e.id, e.action])).toEqual([
        ["vm", "create"],
        ["git", "create"],
        ["extra", "create"],
        ["cfg", "create"],
        ["setup", "create"],
        ["web", "create"],
      ]);
      expect(swd.intents.length).toBe(0);

      // 2. Up creates every resource in DAG order.
      const up1 = await bp.up({ client });
      expect(up1.outputs.machine).toBe("firecracker/dev-box");
      expect(swd.machines.get("firecracker/dev-box")?.state).toBe("running");
      expect(swd.grants.has("firecracker/dev-box:gitlab")).toBe(true);
      expect(swd.grants.has("firecracker/dev-box:github")).toBe(true);
      expect(swd.files.get("firecracker/dev-box:/etc/demo.conf")).toBe("version=1\n");
      expect(swd.runningServices.has("firecracker/dev-box:web")).toBe(true);

      // 3. Second diff is 100% noop.
      const plan2 = await bp.diff({ client });
      expect(plan2.entries.every((e) => e.action === "noop")).toBe(true);

      // 4. Modify file content and drop `extra` grant -> update + orphan delete!
      fileContent = "version=2\n";
      includeExtraGrant = false;
      const up2 = await bp.up({ client });
      expect(up2.entries.find((e) => e.id === "cfg")?.action).toBe("update");
      expect(up2.entries.find((e) => e.id === "extra")?.action).toBe("delete");
      expect(swd.files.get("firecracker/dev-box:/etc/demo.conf")).toBe("version=2\n");
      expect(swd.grants.has("firecracker/dev-box:github")).toBe(false);
      expect(swd.grants.has("firecracker/dev-box:gitlab")).toBe(true);

      // 5. Down tears down in strict reverse order (web -> setup -> cfg -> git -> vm).
      const down = await bp.down({ client });
      expect(down.entries.map((e) => e.id)).toEqual(["web", "setup", "cfg", "git", "vm"]);
      expect(swd.runningServices.size).toBe(0);
      expect(swd.files.size).toBe(0);
      expect(swd.grants.size).toBe(0);
      expect(swd.machines.size).toBe(0);
    } finally {
      await swd.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Somewhere.Exec skips run when check probe exits 0", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-alchemy-exec-"));
    const swd = await startMockForged(dir);
    try {
      const ranCommands: string[] = [];
      swd.execHandler = (_machine, argv) => {
        ranCommands.push(argv.join(" "));
        // Pretend check already passes!
        return { status: 0, stdout: "present\n", stderr: "" };
      };
      const client = new SomewhereClient({ socketPath: swd.socketPath });
      const bp = Stack("exec-skip", { state: Somewhere.state({ rootDir: join(dir, "s") }) }, async () => {
        const vm = await Somewhere.Machine("vm", { name: "box", provider: "boat" });
        const ex = await Somewhere.Exec("already-there", {
          machine: vm,
          check: ["which", "mise"],
          run: ["install-mise"],
        });
        return { skipped: ex.skipped };
      });
      const res = await bp.up({ client });
      expect(res.outputs.skipped).toBe(true);
      expect(ranCommands).toEqual(["which mise"]);
    } finally {
      await swd.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Somewhere.Vpn delegates to a registered VpnDriver and releases on down", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-alchemy-vpn-driver-"));
    const swd = await startMockForged(dir);
    const events: string[] = [];
    const unregister = registerVpnDriver("boat", () => ({
      describe: () => ({
        kind: "custom-vpn",
        verbs: ["establish", "verify", "release", "lookup", "inspect"],
        class: "evidence_only",
        uses: ["test"],
        carries: { protocols: ["https"], dns: ["private"] },
        owns: ["node"],
        offers: [],
      }),
      async establish(key, req) {
        events.push(`establish:${key}:${req.guest}`);
        return [{ id: "node-1", kind: "node", owner_attempt: key }];
      },
      async verify(req) {
        events.push(`verify:${req.guest}:${req.services.map((s) => s.host).join(",")}`);
        return req.services.map((s) => ({
          service: s.service,
          protocol: s.protocol,
          dns: s.dns,
          holds: true,
          evidence: "ok",
        }));
      },
      async release(key, req) {
        events.push(`release:${key}:${req.guest}`);
        return [];
      },
      async lookup() {
        return { state: "absent" };
      },
      async inspect() {
        return [];
      },
    }));
    try {
      const client = new SomewhereClient({ socketPath: swd.socketPath });
      const bp = Stack("vpn-driver", { state: Somewhere.state({ rootDir: join(dir, "s") }) }, async () => {
        const vm = await Somewhere.Machine("vm", { name: "box", provider: "boat" });
        const vpn = await Somewhere.Vpn("corp", {
          machine: vm,
          profile: "work",
          verifyHosts: ["git.example.test"],
        });
        return { mode: vpn.mode, resource: vpn.tailnetResource };
      });
      const up = await bp.up({ client });
      expect(up.outputs).toEqual({ mode: "custom-vpn", resource: "node-1" });
      await bp.down({ client });
      expect(events).toEqual([
        "establish:alchemy-vpn-corp-box-work:boat/box",
        "verify:boat/box:git.example.test",
        "release:alchemy-vpn-corp-box-work:boat/box",
      ]);
    } finally {
      unregister();
      await swd.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("starter.env.ts and corporate workload blueprints across providers", () => {
  for (const provider of ["firecracker", "apple", "boat", "gcp"] as const) {
    test(`starter.env.ts reconciles cleanly on ${provider}`, async () => {
      const dir = mkdtempSync(join(tmpdir(), `forge-starter-${provider}-`));
      const swd = await startMockForged(dir);
      try {
        const client = new SomewhereClient({ socketPath: swd.socketPath });
        const bp = createStarterBlueprint({
          machineName: `dev-${provider}`,
          provider,
          stateDir: join(dir, "state"),
        });
        const up = await bp.up({ client });
        expect(up.outputs.machine).toBe(`${provider}/dev-${provider}`);
        expect(swd.machines.get(`${provider}/dev-${provider}`)?.state).toBe("running");
        expect(swd.files.get(`${provider}/dev-${provider}:/etc/profile.d/forge-starter.sh`)).toContain(
          "SOMEWHERE_ENV_STACK",
        );

        const diffAfter = await bp.diff({ client });
        expect(diffAfter.entries.every((e) => e.action === "noop")).toBe(true);
      } finally {
        await swd.close();
        rmSync(dir, { recursive: true, force: true });
      }
    });
  }

  test("corporate workload blueprint reconciles VM, corp VPN, brokered grants, configs, toolchains, and services", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-work-bp-"));
    const swd = await startMockForged(dir);
    try {
      const client = new SomewhereClient({ socketPath: swd.socketPath });
      const bp = Stack("work-acme-42", { state: Somewhere.state({ rootDir: join(dir, "state") }) }, async () => {
        const vm = await Somewhere.Machine("vm", {
          name: "acme-42",
          provider: "firecracker",
          memoryMiB: 8192,
        });
        const vpn = await Somewhere.Vpn("corp-vpn", {
          machine: vm,
          profile: "work",
          verifyHosts: ["git.example.test"],
        });
        await Somewhere.Grant("grant-git", { machine: vm, service: "gitlab" });
        await Somewhere.Grant("grant-pkg", { machine: vm, service: "packages" });
        await Somewhere.Grant("grant-issues", { machine: vm, service: "issues" });
        await Somewhere.File("toolchains", {
          machine: vm,
          path: "/etc/forge/toolchains.env",
          content: "MISE_VERSION=2026.1\n",
        });
        await Somewhere.Service("mailpit", {
          machine: vm,
          cmd: ["mailpit"],
          port: 8025,
          healthUrl: "http://127.0.0.1:8025/api/v1/info",
        });
        return {
          machine: vm.qualifiedName,
          vpnProfile: vpn.profile,
          grants: ["gitlab", "packages", "issues"],
          services: ["mailpit"],
        };
      });

      const up = await bp.up({ client });
      expect(up.outputs.machine).toBe("firecracker/acme-42");
      expect(up.outputs.vpnProfile).toBe("work");
      expect(up.outputs.grants).toEqual(["gitlab", "packages", "issues"]);
      expect(up.outputs.services).toEqual(["mailpit"]);

      expect(swd.vpns.has("work")).toBe(true);
      expect(swd.grants.has("firecracker/acme-42:gitlab")).toBe(true);
      expect(swd.grants.has("firecracker/acme-42:packages")).toBe(true);
      expect(swd.grants.has("firecracker/acme-42:issues")).toBe(true);
      expect(swd.files.get("firecracker/acme-42:/etc/forge/toolchains.env")).toContain(
        "MISE_VERSION=",
      );
      expect(swd.runningServices.has("firecracker/acme-42:mailpit")).toBe(true);

      // Verify network.verify.v1 was submitted for git.example.test
      expect(
        swd.intents.some(
          (i) =>
            i.capability === "network.verify.v1" &&
            i.arguments.guest === "firecracker/acme-42" &&
            Array.isArray(i.arguments.services) &&
            (i.arguments.services as Array<{ host?: string }>).some(
              (s) => s.host === "git.example.test",
            ),
        ),
      ).toBe(true);

      // Tear down cleanly in reverse order
      const down = await bp.down({ client });
      expect(down.entries.length).toBe(7);
      expect(swd.machines.size).toBe(0);
      expect(swd.grants.size).toBe(0);
      expect(swd.runningServices.size).toBe(0);
    } finally {
      await swd.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  for (const provider of ["firecracker", "boat", "exe", "daytona"] as const) {
    test(`forge-dev.env.ts reconciles cleanly on ${provider}`, async () => {
      const dir = mkdtempSync(join(tmpdir(), `forge-dev-bp-${provider}-`));
      const swd = await startMockForged(dir);
      try {
        const client = new SomewhereClient({ socketPath: swd.socketPath });
        const bp = createForgeDevBlueprint({
          machineName: `fdev-${provider}`,
          provider,
          stateDir: join(dir, "state"),
        });
        const up = await bp.up({ client });
        expect(up.outputs.machine).toBe(`${provider}/fdev-${provider}`);
        expect(up.outputs.repoDir).toBe("/workspace/somewhere");
        expect(swd.machines.get(`${provider}/fdev-${provider}`)?.state).toBe("running");
        const profile = swd.files.get(`${provider}/fdev-${provider}:/etc/profile.d/forge-dev.sh`);
        expect(profile).toContain("SOMEWHERE_REPO_DIR");
        expect(profile).toContain('export AWS_EC2_METADATA_DISABLED="true"');
        expect(profile).toContain('if [ -f "$_mbx_remote_env" ] && [ -O "$_mbx_remote_env" ]; then');
        expect(profile).toContain('set +x; . "$_mbx_remote_env"; set -x');
        expect(profile).not.toContain("MBX_REMOTE_URL=");

        const diffAfter = await bp.diff({ client });
        expect(diffAfter.entries.every((e) => e.action === "noop")).toBe(true);

        const down = await bp.down({ client });
        expect(down.entries.length).toBe(8);
        expect(swd.machines.size).toBe(0);
      } finally {
        await swd.close();
        rmSync(dir, { recursive: true, force: true });
      }
    });
  }

  test("forge-dev.env.ts emits single-quoted mbxRemote exports and rejects invalid or secret inputs", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-dev-bp-mbx-"));
    const swd = await startMockForged(dir);
    try {
      const client = new SomewhereClient({ socketPath: swd.socketPath });
      const bp = createForgeDevBlueprint({
        machineName: "fdev-mbx",
        provider: "boat",
        stateDir: join(dir, "state"),
        mbxRemote: {
          url: "s3://mbx-cache/prefix",
          s3Endpoint: "https://acct.r2.cloudflarestorage.com",
        },
      });
      await bp.up({ client });
      const profile = swd.files.get("boat/fdev-mbx:/etc/profile.d/forge-dev.sh") ?? "";
      expect(profile).toContain("export MBX_REMOTE_URL='s3://mbx-cache/prefix'");
      expect(profile).toContain("export MBX_REMOTE_NAMESPACE='fairly-certain/somewhere'");
      expect(profile).toContain("export MBX_REMOTE_MODE='read-only'");
      expect(profile).toContain("unset MBX_REMOTE_TRUST_WRITES");
      expect(profile).not.toContain("export MBX_REMOTE_TRUST_WRITES");
      expect(profile).toContain(
        "export MBX_REMOTE_S3_ENDPOINT='https://acct.r2.cloudflarestorage.com'",
      );
      expect(profile).toContain("export MBX_REMOTE_S3_REGION='auto'");
      expect(profile).not.toContain("AWS_ACCESS_KEY_ID");
      expect(profile).not.toContain("AWS_SECRET_ACCESS_KEY");
    } finally {
      await swd.close();
      rmSync(dir, { recursive: true, force: true });
    }

    // Explicit read-only mode + single-quote escaping
    const quoted = buildMbxRemoteProfileLines({
      url: "https://cache.example/team's",
      namespace: "org/repo",
      mode: "read-only",
    });
    expect(quoted).toEqual([
      "export MBX_REMOTE_URL='https://cache.example/team'\\''s'",
      "export MBX_REMOTE_NAMESPACE='org/repo'",
      "export MBX_REMOTE_MODE='read-only'",
      "unset MBX_REMOTE_TRUST_WRITES",
      "unset MBX_REMOTE_S3_ENDPOINT",
      "unset MBX_REMOTE_S3_REGION",
    ]);

    // Explicit read-write + trustWrites opt-in
    const trustedWrite = buildMbxRemoteProfileLines({
      url: "s3://mbx-cache/prefix",
      mode: "read-write",
      trustWrites: true,
      s3Endpoint: "https://acct.r2.cloudflarestorage.com",
      s3Region: "weur",
    });
    expect(trustedWrite).toEqual([
      "export MBX_REMOTE_URL='s3://mbx-cache/prefix'",
      "export MBX_REMOTE_NAMESPACE='fairly-certain/somewhere'",
      "export MBX_REMOTE_MODE='read-write'",
      "export MBX_REMOTE_TRUST_WRITES='true'",
      "export MBX_REMOTE_S3_ENDPOINT='https://acct.r2.cloudflarestorage.com'",
      "export MBX_REMOTE_S3_REGION='weur'",
    ]);

    // read-write without trustWrites explicitly unsets inherited MBX_REMOTE_TRUST_WRITES
    const untrustedWrite = buildMbxRemoteProfileLines({
      url: "s3://mbx-cache/prefix",
      mode: "read-write",
    });
    expect(untrustedWrite).toContain("unset MBX_REMOTE_TRUST_WRITES");
    expect(untrustedWrite).not.toContain("export MBX_REMOTE_TRUST_WRITES='true'");

    // trustWrites rejected when effective mode is read-only (default or explicit)
    expect(() =>
      buildMbxRemoteProfileLines({
        url: "s3://bucket",
        trustWrites: true,
      }),
    ).toThrow(/trustWrites/);
    expect(() =>
      buildMbxRemoteProfileLines({
        url: "s3://bucket",
        mode: "read-only",
        trustWrites: true,
      }),
    ).toThrow(/trustWrites/);

    // S3 region auto default applies strictly to Cloudflare R2 endpoints
    const awsLines = buildMbxRemoteProfileLines({ url: "s3://aws-bucket/prefix" });
    expect(awsLines.some((l) => l.startsWith("export MBX_REMOTE_S3_REGION="))).toBe(false);
    const minioLines = buildMbxRemoteProfileLines({
      url: "s3://minio-bucket/prefix",
      s3Endpoint: "https://minio.internal:9000",
    });
    expect(minioLines.some((l) => l.startsWith("export MBX_REMOTE_S3_REGION="))).toBe(false);
    const loopbackMinioLines = buildMbxRemoteProfileLines({
      url: "s3://minio-bucket/prefix",
      s3Endpoint: "http://127.0.0.1:9000",
    });
    expect(loopbackMinioLines.some((l) => l.startsWith("export MBX_REMOTE_S3_REGION="))).toBe(
      false,
    );
    const r2CaseLines = buildMbxRemoteProfileLines({
      url: "s3://r2-bucket/prefix",
      s3Endpoint: "https://ACCT.R2.CLOUDFLARESTORAGE.COM",
    });
    expect(r2CaseLines).toContain("export MBX_REMOTE_S3_REGION='auto'");

    // Loopback http:// allowed for url
    for (const loopbackUrl of [
      "http://localhost:9000/cache",
      "http://127.0.0.1:9000/cache",
      "http://[::1]:9000/cache",
    ]) {
      expect(buildMbxRemoteProfileLines({ url: loopbackUrl })[0]).toBe(
        `export MBX_REMOTE_URL='${loopbackUrl}'`,
      );
    }

    // Reject credential-bearing, signed, fragment, or non-loopback http:// URLs
    const badUrls = [
      "https://user:pass@cache.example.com/prefix",
      "https://cache.example.com/prefix?X-Amz-Signature=deadbeef",
      "https://cache.example.com/prefix#frag",
      "http://cache.example.com/prefix",
      "ftp://cache.example.com/prefix",
    ];
    for (const badUrl of badUrls) {
      expect(() => buildMbxRemoteProfileLines({ url: badUrl })).toThrow();
    }
    const badEndpoints = [
      "https://user:pass@r2.example.com",
      "https://r2.example.com/?X-Amz-Signature=deadbeef",
      "https://r2.example.com/#frag",
      "http://minio.internal:9000",
      "s3://bucket",
    ];
    for (const badEndpoint of badEndpoints) {
      expect(() =>
        buildMbxRemoteProfileLines({ url: "s3://bucket", s3Endpoint: badEndpoint }),
      ).toThrow();
    }

    // Invalid mode
    expect(() =>
      buildMbxRemoteProfileLines({
        url: "s3://bucket",
        mode: "admin" as "read-write",
      }),
    ).toThrow(/read-write|read-only/);

    // Newline / NUL injection
    expect(() =>
      buildMbxRemoteProfileLines({
        url: "s3://bucket\nexport PWN=1",
      }),
    ).toThrow(/newlines or NUL/);
    expect(() =>
      buildMbxRemoteProfileLines({
        url: "s3://bucket",
        namespace: "ns\0bad",
      }),
    ).toThrow(/newlines or NUL/);

    // Reject secret keys
    expect(() =>
      buildMbxRemoteProfileLines({
        url: "s3://bucket",
        AWS_SECRET_ACCESS_KEY: "super-secret",
      } as Record<string, string>),
    ).toThrow(/secret field/);
  });

  test("ensureMachine respects requested provider when same-named machine exists elsewhere", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-alchemy-prov-"));
    const swd = await startMockForged(dir);
    try {
      swd.machines.set("firecracker/shared-app", {
        machine: "firecracker/shared-app",
        name: "shared-app",
        provider: "firecracker",
        state: "running",
      });
      const client = new SomewhereClient({ socketPath: swd.socketPath });
      const created = await client.ensureMachine({
        name: "shared-app",
        provider: "daytona",
      });
      expect(created.machine).toBe("daytona/shared-app");
      expect(created.provider).toBe("daytona");
      expect(swd.machines.has("firecracker/shared-app")).toBe(true);
      expect(swd.machines.has("daytona/shared-app")).toBe(true);
    } finally {
      await swd.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("deleteMachine with force stops a running machine before retrying delete when refused", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-alchemy-del-"));
    const swd = await startMockForged(dir);
    try {
      const client = new SomewhereClient({ socketPath: swd.socketPath });
      await client.ensureMachine({ name: "live-box", provider: "e2b" });
      let firstDelete = true;
      const origSubmit = client.submitIntent.bind(client);
      const calls: string[] = [];
      client.submitIntent = async (cap, args, opts) => {
        calls.push(cap);
        if (cap === "machine.delete.v1" && firstDelete) {
          firstDelete = false;
          throw new (await import("../src/index.ts")).SomewhereClientError(
            "SW_PROVIDER_ACTION_UNSUPPORTED",
            "live-box is running, and a delete starts from a stopped or broken machine",
          );
        }
        return origSubmit(cap, args, opts);
      };
      await client.deleteMachine("e2b/live-box", { force: true });
      expect(calls).toEqual(["machine.delete.v1", "machine.stop.v1", "machine.delete.v1"]);
      expect(swd.machines.has("e2b/live-box")).toBe(false);
    } finally {
      await swd.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("ensureMachine preserves provider instance qualification when create/start return bare machine names", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-alchemy-qualify-"));
    const swd = await startMockForged(dir);
    try {
      const client = new SomewhereClient({ socketPath: swd.socketPath });
      const origSubmit = client.submitIntent.bind(client);
      const startTargets: string[] = [];
      client.listMachines = async () => [];
      client.submitIntent = async (cap, args, opts) => {
        if (cap === "machine.create.v1") {
          return {
            id: "op_create_bare",
            state: "succeeded",
            capability: cap,
            result: { machine: String(args.machine), state: "stopped" },
          };
        }
        if (cap === "machine.start.v1") {
          startTargets.push(String(args.machine));
          return {
            id: "op_start_bare",
            state: "succeeded",
            capability: cap,
            result: { machine: "snap-box", state: "running" },
          };
        }
        return origSubmit(cap, args, opts);
      };
      const row = await client.ensureMachine({ name: "snap-box", provider: "boat-forge-dev" });
      expect(startTargets).toEqual(["boat-forge-dev/snap-box"]);
      expect(row.machine).toBe("boat-forge-dev/snap-box");

      // Also verify when machines View reports kind-prefixed `boat/snap-box` with `provider_instance: "boat-forge-dev"`.
      client.listMachines = async () => [
        {
          machine: "boat/snap-box",
          name: "snap-box",
          provider: "boat",
          provider_instance: "boat-forge-dev",
          state: "running",
        },
      ];
      const existingRow = await client.ensureMachine({ name: "snap-box", provider: "boat-forge-dev" });
      expect(existingRow.machine).toBe("boat-forge-dev/snap-box");
    } finally {
      await swd.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Service.preview sanitizes name and pidFile identically to create", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-alchemy-svc-preview-"));
    const swd = await startMockForged(dir);
    try {
      const client = new SomewhereClient({ socketPath: swd.socketPath });
      const stateDir = join(dir, "state");
      let previewOut: { name: string; pidFile: string } | undefined;

      const bp = Stack("svc-preview", { state: Somewhere.state({ rootDir: stateDir }) }, async () => {
        const vm = await Somewhere.Machine("vm", { name: "dev-box", provider: "firecracker" });
        const svc = await Somewhere.Service("my/api service", {
          machine: vm,
          cmd: ["node", "server.js"],
          port: 8080,
        });
        previewOut = { name: svc.name, pidFile: svc.pidFile };
        return previewOut;
      });

      await bp.diff({ client });
      expect(previewOut).toEqual({
        name: "my-api-service",
        pidFile: "/tmp/forge-svc-my-api-service.pid",
      });
    } finally {
      await swd.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
