import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildIngressManifest,
  canonicalDigest,
  defineIngressProvider,
  INGRESS_VERBS_ALL,
  type IngressDescribe,
  type IngressInstance,
} from "../src/index.ts";

const DESCRIBE: IngressDescribe = {
  kind: "sample-ingress",
  verbs: [...INGRESS_VERBS_ALL],
  class: "evidence_only",
  scopes: ["tailnet"],
  owns: ["sample_route"],
};

/** Every member `BundleManifest` (core/contract/src/generated.rs) requires, plus `limits`. */
const BUNDLE_MANIFEST_MEMBERS = [
  "bundle",
  "version",
  "configuration",
  "host",
  "host_protocol",
  "publisher",
  "platforms",
  "devices",
  "network",
  "optional",
  "permissions",
  "requires",
  "secrets",
  "limits",
  "provides",
];

function sampleApp() {
  return defineIngressProvider({
    role: "ingress",
    kind: DESCRIBE.kind,
    bundleId: "sw-ingress-sample",
    version: "1.2.3",
    scopes: ["tailnet"],
    owns: ["sample_route"],
    create: () => ({}) as IngressInstance,
  });
}

describe("ingress_role manifest", () => {
  test("emits the full BundleManifest envelope the daemon reads", () => {
    const manifest = buildIngressManifest("sw-ingress-sample", "1.2.3", DESCRIBE);
    expect(Object.keys(manifest).sort()).toEqual([...BUNDLE_MANIFEST_MEMBERS, "ingress_role"].sort());
    expect(manifest).toEqual({
      bundle: "sw-ingress-sample",
      version: "1.2.3",
      publisher: "sw-ingress-sample",
      host_protocol: { min: 2, max: 2 },
      platforms: ["any"],
      host: "subprocess",
      provides: [],
      requires: [],
      optional: [],
      configuration: canonicalDigest({ type: "object" }),
      permissions: [],
      network: [],
      secrets: [],
      devices: [],
      limits: { in_flight: 2 },
      ingress_role: {
        kind: "sample-ingress",
        verbs: ["inspect", "expose", "verify", "revoke", "lookup"],
        class: "evidence_only",
        scopes: ["tailnet"],
        owns: ["sample_route"],
      },
    });
    // The pre-envelope shape named the bundle `id` and carried `protocol`; neither is a member.
    expect(manifest.id).toBeUndefined();
    expect(manifest.protocol).toBeUndefined();
  });

  test("names its publisher from the package, defaulting to the bundle", () => {
    expect(buildIngressManifest("sw-ingress-sample", "1.2.3", DESCRIBE, "acme").publisher).toBe("acme");
    const app = defineIngressProvider({
      role: "ingress",
      kind: DESCRIBE.kind,
      bundleId: "sw-ingress-sample",
      package: { publisher: " acme " },
      scopes: ["tailnet"],
      create: () => ({}) as IngressInstance,
    });
    expect(app.buildManifest().publisher).toBe("acme");
    expect(sampleApp().buildManifest().publisher).toBe("sw-ingress-sample");
  });

  test("runMain writes the bundle for `manifest <dir>` and for `--write-manifest <dir>`", async () => {
    const app = sampleApp();
    const root = mkdtempSync(join(tmpdir(), "sw-ingress-manifest-cli-"));
    try {
      // `manifest <dir>` is what `sw provider` runs (clients/cli/pkg/cli/provider.go).
      await app.runMain(["manifest", join(root, "positional")]);
      await app.runMain(["--write-manifest", join(root, "flag")]);
      for (const name of ["manifest.json", "schemas.json"]) {
        const positional = readFileSync(join(root, "positional", name), "utf8");
        expect(positional).toBe(readFileSync(join(root, "flag", name), "utf8"));
      }
      const manifest = JSON.parse(readFileSync(join(root, "positional", "manifest.json"), "utf8"));
      expect(manifest).toEqual(app.buildManifest());
      // The manifest names its configuration schema by digest; schemas.json must hold it.
      const schemas = JSON.parse(readFileSync(join(root, "positional", "schemas.json"), "utf8"));
      expect(Object.keys(schemas)).toEqual([manifest.configuration]);
      expect(canonicalDigest(schemas[manifest.configuration])).toBe(manifest.configuration);

      await expect(app.runMain(["manifest"])).rejects.toThrow("manifest requires an output directory");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
