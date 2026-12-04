/**
 * Typed Bundle Protocol 2 ingress provider role SDK matching `daemon/bundle/src/ingress_role.rs`
 * and `daemon/bundle/src/ingress_wire.rs`.
 *
 * Implements JSON-RPC stdio framing (`hello`, `probe`, `ingress.inspect`, `ingress.expose`,
 * `ingress.verify`, `ingress.revoke`, `ingress.lookup`) and `manifest <dir>` (or
 * `--write-manifest <dir>`) bundle manifest generation.
 */
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { canonicalDigest, type JsonValue } from "./digest.ts";
import { Refusal, Reason, RPC_FAILED, RPC_METHOD_NOT_FOUND, toRpcError } from "./errors.ts";
import { HOST_PROTOCOL } from "./manifest.ts";
import type { PackageMetadata } from "./types.ts";

export type IngressVerb = "inspect" | "expose" | "verify" | "revoke" | "lookup";
export const INGRESS_VERBS_ALL: readonly IngressVerb[] = [
  "inspect",
  "expose",
  "verify",
  "revoke",
  "lookup",
] as const;

export type IngressScope = "tailnet" | "public";

export interface IngressExposeRequest {
  share_id: string;
  machine: string;
  machine_generation?: string;
  service: string;
  local_target_host: string;
  local_target_port: number;
  scope: IngressScope;
  ttl_seconds: number;
  https_port?: number;
}

export interface IngressExposure {
  share_id: string;
  owner_attempt: string;
  kind: string;
  url: string;
  https_port?: number;
  scope: IngressScope;
  detail?: string;
}

export interface IngressVerifyRequest {
  share_id: string;
  url: string;
}

export interface IngressVerifyResult {
  share_id: string;
  url: string;
  holds: boolean;
  evidence: string;
}

export interface IngressRevokeRequest {
  share_id: string;
  owner_attempt: string;
  https_port?: number;
}

export interface IngressRevokeResult {
  share_id: string;
  revoked: boolean;
  detail?: string;
}

export type IngressLookupResult =
  | { state: "exposed"; exposure: IngressExposure }
  | { state: "revoked" }
  | { state: "absent" };

export interface IngressDescribe {
  kind: string;
  verbs: IngressVerb[];
  class: "evidence_only";
  scopes: IngressScope[];
  owns: string[];
}

export interface IngressInstance {
  inspect(): Promise<IngressExposure[]>;
  expose(attemptKey: string, request: IngressExposeRequest): Promise<IngressExposure>;
  verify(request: IngressVerifyRequest): Promise<IngressVerifyResult>;
  revoke(attemptKey: string, request: IngressRevokeRequest): Promise<IngressRevokeResult>;
  lookup(attemptKey: string, shareId: string): Promise<IngressLookupResult>;
}

export interface IngressProviderSpec {
  role: "ingress";
  kind: string;
  bundleId: string;
  version?: string;
  package?: Partial<PackageMetadata>;
  verbs?: IngressVerb[];
  scopes: IngressScope[];
  owns?: string[];
  create(): IngressInstance | Promise<IngressInstance>;
}

export interface IngressProviderApp {
  describe(): IngressDescribe;
  buildManifest(): Record<string, JsonValue>;
  writeManifest(dir: string): Promise<void>;
  handleRpc(method: string, params: Record<string, unknown>): Promise<Record<string, unknown>>;
  runMain(argv?: string[]): Promise<void>;
}

export function validateIngressDescribe(desc: IngressDescribe): void {
  if (!desc.kind.trim()) {
    throw new Error("ingress kind must not be empty");
  }
  if (desc.verbs.length === 0) {
    throw new Error("ingress role must declare at least one verb");
  }
  const set = new Set(desc.verbs);
  if (set.size !== desc.verbs.length) {
    throw new Error("ingress role declares a duplicate verb");
  }
  if (!set.has("inspect")) {
    throw new Error("ingress role must declare the `inspect` verb");
  }
  if (set.has("expose") && (!set.has("revoke") || !set.has("lookup"))) {
    throw new Error("ingress role with `expose` must also declare `revoke` and `lookup`");
  }
  if (desc.scopes.length === 0) {
    throw new Error("ingress role must declare at least one scope (tailnet or public)");
  }
}

/** An ingress bundle takes no typed configuration; its manifest still names a schema by digest. */
export const INGRESS_CONFIG_SCHEMA: Record<string, JsonValue> = { type: "object" };

/**
 * Builds the full `BundleManifest` JSON (`core/contract/src/generated.rs`) for an ingress
 * bundle, with `ingress_role` as `daemon/bundle/src/ingress_role.rs` reads it.
 */
export function buildIngressManifest(
  bundleId: string,
  version: string,
  desc: IngressDescribe,
  publisher: string = bundleId,
): Record<string, JsonValue> {
  validateIngressDescribe(desc);
  return {
    bundle: bundleId,
    version,
    publisher,
    host_protocol: { min: HOST_PROTOCOL, max: HOST_PROTOCOL },
    platforms: ["any"],
    host: "subprocess",
    provides: [],
    requires: [],
    optional: [],
    configuration: canonicalDigest(INGRESS_CONFIG_SCHEMA),
    permissions: [],
    network: [],
    secrets: [],
    devices: [],
    limits: {
      in_flight: 2,
    },
    ingress_role: {
      kind: desc.kind,
      verbs: [...desc.verbs],
      class: desc.class,
      scopes: [...desc.scopes],
      owns: [...desc.owns],
    },
  };
}

export function defineIngressProvider(spec: IngressProviderSpec): IngressProviderApp {
  const desc: IngressDescribe = {
    kind: spec.kind,
    verbs: spec.verbs ? [...spec.verbs] : [...INGRESS_VERBS_ALL],
    class: "evidence_only",
    scopes: [...spec.scopes],
    owns: spec.owns ? [...spec.owns] : [],
  };
  validateIngressDescribe(desc);

  const version = spec.version ?? "0.1.0";
  const publisher = spec.package?.publisher?.trim() || spec.bundleId;
  let instancePromise: Promise<IngressInstance> | null = null;
  const getInstance = (): Promise<IngressInstance> => {
    if (!instancePromise) {
      instancePromise = Promise.resolve(spec.create());
    }
    return instancePromise;
  };

  const requireVerb = (verb: IngressVerb, _action: string): void => {
    if (!desc.verbs.includes(verb)) {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `bundle ${spec.bundleId} ingress_role does not serve ${verb}`,
      );
    }
  };

  const handleRpc = async (
    method: string,
    params: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    if (method === "hello") {
      return {
        protocol: 2,
        bundle: `ingress:${desc.kind}`,
        capabilities: [],
        ingress_role: {
          kind: desc.kind,
          verbs: desc.verbs,
          scopes: desc.scopes,
        },
      };
    }
    if (method === "probe") {
      return { ready: true };
    }
    const inst = await getInstance();
    switch (method) {
      case "ingress.inspect": {
        requireVerb("inspect", method);
        const exposures = await inst.inspect();
        return { exposures };
      }
      case "ingress.expose": {
        requireVerb("expose", method);
        const attemptKey = String(params.attempt_key ?? "");
        const request = params.request as IngressExposeRequest;
        const exposure = await inst.expose(attemptKey, request);
        return { exposure };
      }
      case "ingress.verify": {
        requireVerb("verify", method);
        const request = params.request as IngressVerifyRequest;
        const result = await inst.verify(request);
        return { result };
      }
      case "ingress.revoke": {
        requireVerb("revoke", method);
        const attemptKey = String(params.attempt_key ?? "");
        const request = params.request as IngressRevokeRequest;
        const result = await inst.revoke(attemptKey, request);
        return { result };
      }
      case "ingress.lookup": {
        requireVerb("lookup", method);
        const attemptKey = String(params.attempt_key ?? "");
        const shareId = String(params.share_id ?? "");
        const result = await inst.lookup(attemptKey, shareId);
        return { result };
      }
      default: {
        const err = new Error(`${method} is not a method the ${spec.bundleId} ingress bundle serves`);
        (err as { rpcCode?: number }).rpcCode = RPC_METHOD_NOT_FOUND;
        throw err;
      }
    }
  };

  const writeManifest = async (dir: string): Promise<void> => {
    await mkdir(dir, { recursive: true });
    const manifest = buildIngressManifest(spec.bundleId, version, desc, publisher);
    const schemas = { [canonicalDigest(INGRESS_CONFIG_SCHEMA)]: INGRESS_CONFIG_SCHEMA };
    await writeFile(join(dir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
    await writeFile(join(dir, "schemas.json"), `${JSON.stringify(schemas, null, 2)}\n`, "utf8");
  };

  const runMain = async (argv: string[] = process.argv.slice(2)): Promise<void> => {
    // `manifest <dir>` is the form `sw provider` and compute bundles use; `--write-manifest` stays.
    const manifestIdx = argv[0] === "manifest" ? 0 : argv.indexOf("--write-manifest");
    if (manifestIdx >= 0) {
      const outDir = argv[manifestIdx + 1];
      if (!outDir) {
        throw new Error(`${argv[manifestIdx]} requires an output directory`);
      }
      await writeManifest(outDir);
      return;
    }

    const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
    for await (const line of rl) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      let id: unknown = null;
      try {
        const frame = JSON.parse(trimmed) as {
          id?: unknown;
          method?: string;
          params?: Record<string, unknown>;
        };
        id = frame.id ?? null;
        if (!frame.method) {
          continue;
        }
        const result = await handleRpc(frame.method, frame.params ?? {});
        if (id !== null && id !== undefined) {
          process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id, result })}\n`);
        }
      } catch (err) {
        if (id !== null && id !== undefined) {
          const rpc =
            typeof (err as { rpcCode?: number })?.rpcCode === "number"
              ? {
                  code: (err as { rpcCode: number }).rpcCode,
                  message: err instanceof Error ? err.message : String(err),
                }
              : err instanceof Refusal
                ? toRpcError(err)
                : {
                    code: RPC_FAILED,
                    message: err instanceof Error ? err.message : String(err),
                  };
          process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id, error: rpc })}\n`);
        }
      }
    }
  };

  return {
    describe: () => ({ ...desc, verbs: [...desc.verbs], scopes: [...desc.scopes], owns: [...desc.owns] }),
    buildManifest: () => buildIngressManifest(spec.bundleId, version, desc, publisher),
    writeManifest,
    handleRpc,
    runMain,
  };
}
