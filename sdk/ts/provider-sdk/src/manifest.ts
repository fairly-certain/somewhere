/**
 * Manifest and schema generation, configuration validation, and constraint narrowing
 * matching `daemon/bundle/src/role.rs` and `sdk/rust/src/manifest.rs`.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { canonicalDigest, resolveJsonPointer, type JsonValue } from "./digest.ts";
import { Reason, Refusal } from "./errors.ts";
import type {
  ComputeInstance,
  ComputeProviderSpec,
  Constraints,
  Credential,
  Destination,
  Narrowing,
  PackageMetadata,
  Verb,
} from "./types.ts";

export { resolveJsonPointer };

export const HOST_PROTOCOL = 2;

const VERB_ORDER: Verb[] = [
  "inventory",
  "allocate",
  "start",
  "stop",
  "run",
  "capture",
  "restore",
  "delete",
];

const VERB_PAIRS: Array<[Verb, Verb]> = [
  ["allocate", "delete"],
  ["start", "stop"],
  ["capture", "restore"],
];

const KIND_PATTERN = /^[a-z0-9._-]{1,64}$/;

export function normalizeVerbs(verbs: Verb[]): Verb[] {
  const set = new Set<Verb>(verbs);
  set.add("inventory");
  for (const [a, b] of VERB_PAIRS) {
    if (set.has(a) !== set.has(b)) {
      throw new Error(`${a} and ${b} are served together or not at all`);
    }
  }
  return VERB_ORDER.filter((v) => set.has(v));
}

function credentialToJson(cred: Credential): JsonValue {
  switch (cred.kind) {
    case "bearer":
      return "bearer";
    case "gcp_bearer":
      return "gcp_bearer";
    case "header":
      return { header: cred.name };
    case "basic":
      return { basic: { user: cred.user } };
  }
}

export function destinationToManifest(dest: Destination): JsonValue | undefined {
  if (dest.kind === "unix") return undefined;
  const out: { [key: string]: JsonValue } = {
    name: dest.name,
    base: dest.base.replace(/\/+$/, ""),
    account: dest.account,
    credential: credentialToJson(dest.credential),
  };
  if (dest.methods && dest.methods.length > 0) {
    out.methods = dest.methods;
  }
  if (dest.paths && dest.paths.length > 0) {
    out.paths = dest.paths;
  }
  if (dest.allowedHosts && dest.allowedHosts.length > 0) {
    out.allowed_hosts = [...dest.allowedHosts];
  }
  if (dest.configurableBase === true) {
    out.configurable_base = true;
  }
  return out;
}

function constraintsToJson(c: Constraints): { [key: string]: JsonValue } {
  const out: { [key: string]: JsonValue } = {
    architectures: [...c.architectures],
    isolation: c.isolation,
    persistence: c.persistence,
    allocation: c.allocation,
  };
  if (c.max_memory_mib !== undefined) {
    out.max_memory_mib = c.max_memory_mib;
  }
  if (c.hosts && c.hosts.length > 0) {
    out.hosts = [...c.hosts];
  }
  if (c.channel) {
    out.channel = true;
  }
  return out;
}

function narrowingToJson(n?: Narrowing): { [key: string]: JsonValue } {
  const out: { [key: string]: JsonValue } = {};
  if (n?.architectures !== undefined) out.architectures = n.architectures;
  if (n?.max_memory_mib !== undefined) out.max_memory_mib = n.max_memory_mib;
  return out;
}

function validatePointer(pointer: string): void {
  if (pointer !== "" && !pointer.startsWith("/")) {
    throw new Error(`${JSON.stringify(pointer)} is not a JSON Pointer`);
  }
}

/** Narrow kind constraints from an instance configuration, refusing any widening. */
export function narrowConstraints(
  base: Constraints,
  narrowing: Narrowing | undefined,
  configuration: unknown,
): Constraints {
  const result: Constraints = {
    ...base,
    architectures: [...base.architectures],
    hosts: base.hosts ? [...base.hosts] : [],
  };
  if (narrowing?.architectures) {
    const arch = resolveJsonPointer(configuration, narrowing.architectures);
    if (arch !== undefined) {
      if (typeof arch !== "string") {
        throw new Error(`its architecture ${JSON.stringify(arch)} is not a name`);
      }
      if (!result.architectures.includes(arch)) {
        throw new Error(`arch ${arch} is not one the kind runs`);
      }
      result.architectures = [arch];
    }
  }
  if (narrowing?.max_memory_mib) {
    const mem = resolveJsonPointer(configuration, narrowing.max_memory_mib);
    if (mem !== undefined) {
      if (typeof mem !== "number" || !Number.isInteger(mem) || mem < 0 || mem > 0xffffffff) {
        throw new Error(`its most memory ${JSON.stringify(mem)} is not a number of MiB`);
      }
      result.max_memory_mib =
        result.max_memory_mib !== undefined ? Math.min(result.max_memory_mib, mem) : mem;
    }
  }
  return result;
}

/**
 * Lightweight inline JSON Schema validator (covering draft 2019-09 configuration schemas:
 * type, properties, required, additionalProperties, enum, const, minimum, maximum,
 * minLength, maxLength, pattern, items).
 */
export function validateConfigSchema(
  schema: Record<string, JsonValue>,
  value: unknown,
  path = "",
): string | undefined {
  const loc = path || "$";
  if (schema.const !== undefined) {
    if (JSON.stringify(value) !== JSON.stringify(schema.const)) {
      return `${loc} must equal ${JSON.stringify(schema.const)}`;
    }
  }
  if (Array.isArray(schema.enum)) {
    const ok = schema.enum.some((entry) => JSON.stringify(entry) === JSON.stringify(value));
    if (!ok) {
      return `${loc} is not one of the allowed values`;
    }
  }
  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? (schema.type as string[]) : [schema.type as string];
    const matches = types.some((t) => {
      if (t === "null") return value === null;
      if (t === "boolean") return typeof value === "boolean";
      if (t === "string") return typeof value === "string";
      if (t === "number") return typeof value === "number" && Number.isFinite(value);
      if (t === "integer") return typeof value === "number" && Number.isInteger(value);
      if (t === "array") return Array.isArray(value);
      if (t === "object") return value !== null && typeof value === "object" && !Array.isArray(value);
      return true;
    });
    if (!matches) {
      return `${loc} must be of type ${types.join(" | ")}`;
    }
  }
  if (typeof value === "string") {
    if (typeof schema.minLength === "number" && value.length < schema.minLength) {
      return `${loc} is shorter than ${schema.minLength}`;
    }
    if (typeof schema.maxLength === "number" && value.length > schema.maxLength) {
      return `${loc} is longer than ${schema.maxLength}`;
    }
    if (typeof schema.pattern === "string" && !new RegExp(schema.pattern).test(value)) {
      return `${loc} does not match pattern ${schema.pattern}`;
    }
  }
  if (typeof value === "number") {
    if (typeof schema.minimum === "number" && value < schema.minimum) {
      return `${loc} is less than ${schema.minimum}`;
    }
    if (typeof schema.maximum === "number" && value > schema.maximum) {
      return `${loc} is greater than ${schema.maximum}`;
    }
  }
  if (Array.isArray(value) && schema.items && typeof schema.items === "object" && !Array.isArray(schema.items)) {
    for (let i = 0; i < value.length; i++) {
      const err = validateConfigSchema(schema.items as Record<string, JsonValue>, value[i], `${path}/${i}`);
      if (err) return err;
    }
  }
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;
    if (Array.isArray(schema.required)) {
      for (const req of schema.required) {
        if (typeof req === "string" && !(req in obj)) {
          return `${loc} is missing required member ${JSON.stringify(req)}`;
        }
      }
    }
    const props =
      schema.properties && typeof schema.properties === "object" && !Array.isArray(schema.properties)
        ? (schema.properties as Record<string, JsonValue>)
        : {};
    for (const [k, v] of Object.entries(obj)) {
      const propSchema = props[k];
      if (propSchema && typeof propSchema === "object" && !Array.isArray(propSchema)) {
        const err = validateConfigSchema(propSchema as Record<string, JsonValue>, v, `${path}/${k}`);
        if (err) return err;
      } else if (schema.additionalProperties === false) {
        return `${loc} has unknown member ${JSON.stringify(k)}`;
      } else if (
        schema.additionalProperties &&
        typeof schema.additionalProperties === "object" &&
        !Array.isArray(schema.additionalProperties)
      ) {
        const err = validateConfigSchema(
          schema.additionalProperties as Record<string, JsonValue>,
          v,
          `${path}/${k}`,
        );
        if (err) return err;
      }
    }
  }
  return undefined;
}

export interface GeneratedBundle {
  manifest: Record<string, JsonValue>;
  schemas: Record<string, JsonValue>;
  digest: string;
  verbs: Verb[];
}

export function resolvePackage<TConfig, TInstance extends ComputeInstance>(
  spec: ComputeProviderSpec<TConfig, TInstance>,
): PackageMetadata {
  const bundle = spec.package?.bundle ?? `sw-kind-${spec.kind}`;
  const version = spec.package?.version ?? "0.1.0";
  const publisher = spec.package?.publisher?.trim() || bundle;
  return { bundle, version, publisher };
}

/** Builds the exact `manifest.json`, `schemas.json`, and RFC 8785 manifest digest. */
export function buildManifest<TConfig, TInstance extends ComputeInstance>(
  spec: ComputeProviderSpec<TConfig, TInstance>,
): GeneratedBundle {
  if (!KIND_PATTERN.test(spec.kind)) {
    throw new Refusal(
      Reason.SW_PROVIDER_CONFIGURATION,
      `invalid provider kind name ${JSON.stringify(spec.kind)}`,
    );
  }
  const verbs = normalizeVerbs(spec.verbs);
  const pkg = resolvePackage(spec);
  const describe = spec.describe;

  if (describe.narrowing?.architectures) validatePointer(describe.narrowing.architectures);
  if (describe.narrowing?.max_memory_mib) validatePointer(describe.narrowing.max_memory_mib);

  const sockets: JsonValue[] = [];
  const destinations: JsonValue[] = [];
  for (const dest of describe.destinations ?? []) {
    if (dest.kind === "unix") {
      validatePointer(dest.pointer);
      const rule: { [key: string]: JsonValue } = { pointer: dest.pointer };
      if (dest.default !== undefined) rule.default = dest.default;
      sockets.push(rule);
    } else {
      const m = destinationToManifest(dest);
      if (m !== undefined) destinations.push(m);
    }
  }

  const sealed = describe.sealed ?? { pointers: [], pattern: "" };
  for (const p of sealed.pointers) validatePointer(p);

  const schemaDigest = canonicalDigest(spec.configSchema);
  const hasResources =
    describe.resources?.memory_mib !== undefined ||
    describe.resources?.cpu_percent !== undefined ||
    describe.resources?.tasks !== undefined;
  let limits: { [key: string]: JsonValue } | undefined;
  if (describe.inFlight !== undefined || hasResources) {
    limits = {
      in_flight: describe.inFlight ?? 64,
    };
    if (describe.resources?.memory_mib !== undefined) {
      limits.memory_mib = describe.resources.memory_mib;
    }
    if (describe.resources?.cpu_percent !== undefined) {
      limits.cpu_percent = describe.resources.cpu_percent;
    }
    if (describe.resources?.tasks !== undefined) {
      limits.tasks = describe.resources.tasks;
    }
  }

  const providerObj: Record<string, JsonValue> = {
    kind: spec.kind,
    verbs,
    constraints: constraintsToJson(describe.constraints),
    class: "evidence_only",
    narrowing: narrowingToJson(describe.narrowing),
    sockets,
    ready: [...(describe.ready ?? [])],
    sealed: {
      pointers: [...sealed.pointers],
      pattern: sealed.pattern,
    },
  };
  if (describe.economics) {
    providerObj.economics = true;
  }
  if (describe.fileTransfer) {
    providerObj.file_transfer = true;
  }

  const manifest: Record<string, JsonValue> = {
    bundle: pkg.bundle,
    version: pkg.version,
    publisher: pkg.publisher ?? pkg.bundle,
    host_protocol: { min: HOST_PROTOCOL, max: HOST_PROTOCOL },
    platforms: describe.platforms && describe.platforms.length > 0 ? [...describe.platforms] : ["any"],
    host: "subprocess",
    provides: [],
    requires: [],
    optional: [],
    configuration: schemaDigest,
    permissions: [],
    network: [],
    secrets: [],
    devices: [],
    provider: providerObj,
  };
  if (limits !== undefined) {
    manifest.limits = limits;
  }
  if (destinations.length > 0) {
    manifest.destinations = destinations;
  }

  const schemas: Record<string, JsonValue> = {
    [schemaDigest]: spec.configSchema,
  };
  const digest = canonicalDigest(manifest);
  return { manifest, schemas, digest, verbs };
}

/** Writes `manifest.json` and `schemas.json` into `dir`, matching `forge_bundle::serve::write_manifest`. */
export function writeManifest<TConfig, TInstance extends ComputeInstance>(
  dir: string,
  spec: ComputeProviderSpec<TConfig, TInstance>,
): GeneratedBundle {
  const generated = buildManifest(spec);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "manifest.json"), JSON.stringify(generated.manifest, null, 2) + "\n", "utf8");
  writeFileSync(join(dir, "schemas.json"), JSON.stringify(generated.schemas, null, 2) + "\n", "utf8");
  return generated;
}
