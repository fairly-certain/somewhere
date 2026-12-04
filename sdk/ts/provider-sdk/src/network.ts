/**
 * Network path role SDK, manifest generator, Protocol 2 server, and F2 conformance harness
 * matching `daemon/bundle/src/network_role.rs`, `sdk/rust/src/network.rs`, and
 * `testing/conformance/src/network.rs`.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Readable, Writable } from "node:stream";
import { Net } from "./broker.ts";
import { canonicalDigest, type JsonValue } from "./digest.ts";
import { protocolError, Reason, Refusal, toRpcError } from "./errors.ts";
import { HOST_PROTOCOL, validateConfigSchema } from "./manifest.ts";
import { MAX_FRAME } from "./transport.ts";
import type { Credential, Destination, PackageMetadata, SetupContext } from "./types.ts";

/** Fixed five verbs of the network path role (facts-and-offers.md, F2). */
export type NetworkVerb = "inspect" | "establish" | "verify" | "release" | "lookup";

export const NETWORK_VERBS_ALL: readonly NetworkVerb[] = [
  "inspect",
  "establish",
  "verify",
  "release",
  "lookup",
];

/** Closed, versioned condition types registered in `core/conditions/src/catalog.rs`. */
export const CONDITION_TYPES = {
  EXEC_V1: "exec.v1",
  IDENTITY_V1: "identity.v1",
  REACH_V1: "reach.v1",
  GATEWAY_REACH_V1: "gateway.reach.v1",
  ACCESS_V1: "access.v1",
  RECIPE_V1: "recipe.v1",
  REPOSITORY_V1: "repository.v1",
  READY_V1: "ready.v1",
  CAPACITY_V1: "capacity.v1",
} as const;

const CONDITION_TYPE_SET = new Set<string>(Object.values(CONDITION_TYPES));

export const DEFAULT_SCOPE = "default";

const KIND_PATTERN = /^[a-z0-9._-]{1,64}$/;

export function isConditionType(name: string): boolean {
  return CONDITION_TYPE_SET.has(name);
}

/** Honest transport and DNS capability bounds declared by a network role offer. */
export interface Carries {
  protocols: string[];
  dns: string[];
}

/** Template or concrete condition clause in an offer's `requires` or `establishes` list. */
export interface ConditionClause {
  type: string;
  arguments: Record<string, string>;
}

/** Role bundle offer declared in a bundle manifest (`core/conditions/src/model.rs`). */
export interface Offer {
  offer: string;
  instance: string;
  scope: string;
  uses: string[];
  inputs: Record<string, string>;
  requires: ConditionClause[];
  establishes: ConditionClause[];
  carries: Carries;
  owns: string[];
  touches_unowned: string[];
  effects: string[];
}

/** Static role description published by a network path bundle (`daemon/bundle/src/network_role.rs`). */
export interface NetworkDescribe {
  kind: string;
  verbs: NetworkVerb[];
  class: "evidence_only";
  uses: string[];
  carries: Carries;
  owns: string[];
  offers: Offer[];
}

/** One target service to establish or verify connectivity for. */
export interface ServiceTarget {
  service: string;
  host: string;
  port: number;
  protocol: string;
  dns: string;
}

/** One resource owned by a network path attempt (recorded in the outside system & state store). */
export interface OwnedResource {
  id: string;
  kind: string;
  owner_attempt: string;
  detail?: string;
}

export interface NetworkEstablishRequest {
  guest: string;
  scope: string;
  services: ServiceTarget[];
  gateway?: string;
}

export interface NetworkVerifyRequest {
  guest: string;
  scope?: string;
  services: ServiceTarget[];
}

/** One checked reachability row produced by `verify` (executed from inside the guest). */
export interface VerifyRow {
  service: string;
  protocol: string;
  dns: string;
  holds: boolean;
  evidence: string;
}

export interface NetworkReleaseRequest {
  guest: string;
  scope?: string;
}

export type NetworkLookupResult =
  | { state: "absent" }
  | { state: "released" }
  | { state: "established"; resources: OwnedResource[] };

export interface GuestRunOutput {
  status: number;
  stdout: string;
  stderr: string;
  truncated?: boolean;
}

/** Executes commands inside a guest machine so `verify` (and guest setup) runs inside the guest. */
export interface GuestRunner {
  runInGuest(guest: string, argv: string[]): Promise<GuestRunOutput>;
}

/** Live configured instance of a network path provider. */
export interface NetworkInstance {
  describe(): NetworkDescribe;
  inspect(guest: string): Promise<OwnedResource[]>;
  establish(
    attemptKey: string,
    request: NetworkEstablishRequest,
    guest: GuestRunner,
  ): Promise<OwnedResource[]>;
  verify(request: NetworkVerifyRequest, guest: GuestRunner): Promise<VerifyRow[]>;
  release(
    attemptKey: string,
    request: NetworkReleaseRequest,
    guest: GuestRunner,
  ): Promise<OwnedResource[]>;
  lookup(attemptKey: string, guest: string): Promise<NetworkLookupResult>;
}

export interface NetworkProviderSpec<
  TConfig = Record<string, unknown>,
  TInstance extends NetworkInstance = NetworkInstance,
> {
  kind: string;
  package?: Partial<PackageMetadata>;
  configSchema: Record<string, JsonValue>;
  describe: NetworkDescribe;
  destinations?: Destination[];
  platforms?: string[];
  inFlight?: number;
  configure(config: TConfig, setup: SetupContext): TInstance | Promise<TInstance>;
}

export interface GeneratedNetworkBundle {
  manifest: Record<string, JsonValue>;
  schemas: Record<string, JsonValue>;
  digest: string;
}

/** Reports whether `carries` covers a requested protocol and DNS scope. */
export function carriesCovers(carries: Carries, protocol?: string, dns?: string): boolean {
  if (
    protocol !== undefined &&
    carries.protocols.length > 0 &&
    !carries.protocols.includes(protocol)
  ) {
    return false;
  }
  if (
    dns !== undefined &&
    carries.dns.length > 0 &&
    dns !== "any" &&
    !carries.dns.some((item) => item === dns || item === "any")
  ) {
    return false;
  }
  return true;
}

/**
 * Refuses any requested service whose protocol or DNS scope falls outside `carries`
 * BEFORE any side effect happens (`SW_PROVIDER_ACTION_UNSUPPORTED`).
 */
export function checkCarries(carries: Carries, services: readonly ServiceTarget[]): void {
  for (const svc of services) {
    if (!carriesCovers(carries, svc.protocol, svc.dns)) {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `service ${JSON.stringify(svc.service)} requires protocol=${svc.protocol} dns=${svc.dns}, outside carries protocols=${JSON.stringify(carries.protocols)} dns=${JSON.stringify(carries.dns)}`,
      );
    }
  }
}

/** Helper building `reach.v1` `establishes` clauses for an offer. */
export function reachClauses(protocols: readonly string[], dns: string): ConditionClause[] {
  return protocols.map((protocol) => ({
    type: CONDITION_TYPES.REACH_V1,
    arguments: {
      from: "$guest",
      service: "$service",
      protocol,
      dns,
    },
  }));
}

/** Validates an offer strictly against `core/conditions/src/model.rs`. */
export function validateOffer(offer: Offer): void {
  if (!offer.offer || offer.offer.trim().length === 0) {
    throw new Error("offer name must not be empty");
  }
  for (const clause of [...offer.requires, ...offer.establishes]) {
    if (!isConditionType(clause.type)) {
      throw new Error(
        `unknown condition type ${JSON.stringify(clause.type)}; offers may name only registered condition types`,
      );
    }
  }
}

/** Validates a `NetworkDescribe` strictly against `daemon/bundle/src/network_role.rs`. */
export function validateNetworkDescribe(describe: NetworkDescribe): void {
  if (!describe.kind || describe.kind.trim().length === 0) {
    throw new Error("network kind must not be empty");
  }
  if (!KIND_PATTERN.test(describe.kind)) {
    throw new Error(`invalid network kind name ${JSON.stringify(describe.kind)}`);
  }
  if (describe.class !== "evidence_only") {
    throw new Error(
      `network role class must be "evidence_only", got ${JSON.stringify(describe.class)}`,
    );
  }
  if (describe.verbs.length === 0) {
    throw new Error("network role must declare at least one verb");
  }
  const set = new Set<NetworkVerb>(describe.verbs);
  if (set.size !== describe.verbs.length) {
    throw new Error("network role declares a duplicate verb");
  }
  if (!set.has("verify")) {
    throw new Error("network role must declare the `verify` verb");
  }
  if (set.has("establish") && (!set.has("release") || !set.has("lookup"))) {
    throw new Error("network role with `establish` must also declare `release` and `lookup`");
  }
  for (const offer of describe.offers) {
    validateOffer(offer);
  }
}

/**
 * Standard guest-side reachability verifier: runs a concrete command inside `guest`
 * via `runner` for each service and returns one `VerifyRow` per service.
 */
export async function verifyFromGuest(
  guest: string,
  services: readonly ServiceTarget[],
  runner: GuestRunner,
): Promise<VerifyRow[]> {
  const rows: VerifyRow[] = [];
  for (const svc of services) {
    const argv = buildGuestProbeArgv(svc);
    const out = await runner.runInGuest(guest, argv);
    const holds = out.status === 0;
    const snippet = (holds ? out.stdout : out.stderr || out.stdout).trim().slice(0, 240);
    rows.push({
      service: svc.service,
      protocol: svc.protocol,
      dns: svc.dns,
      holds,
      evidence: holds
        ? `guest ${guest} reached ${svc.host}:${svc.port} (${svc.protocol}/${svc.dns})${snippet ? `: ${snippet}` : ""}`
        : `guest ${guest} failed to reach ${svc.host}:${svc.port} (exit ${out.status})${snippet ? `: ${snippet}` : ""}`,
    });
  }
  return rows;
}

/** Builds a POSIX-safe guest reachability probe command for one target service. */
export function buildGuestProbeArgv(svc: ServiceTarget): string[] {
  const host = svc.host;
  const port = String(svc.port);
  if (svc.protocol === "https") {
    return [
      "sh",
      "-lc",
      `command -v curl >/dev/null 2>&1 && curl -fsS --connect-timeout 5 -o /dev/null "https://${shellEscapeHost(host)}:${port}/" || nc -z -w 5 "${shellEscapeHost(host)}" "${port}"`,
    ];
  }
  if (svc.protocol === "udp") {
    return ["nc", "-z", "-u", "-w", "5", host, port];
  }
  return ["nc", "-z", "-w", "5", host, port];
}

function shellEscapeHost(host: string): string {
  return host.replace(/[^a-zA-Z0-9._:-]/g, "");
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

function destinationToManifest(dest: Destination): JsonValue | undefined {
  if (dest.kind === "unix") return undefined;
  const out: { [key: string]: JsonValue } = {
    name: dest.name,
    base: dest.base.replace(/\/+$/, ""),
    account: dest.account,
    credential: credentialToJson(dest.credential),
  };
  if (dest.methods && dest.methods.length > 0) out.methods = dest.methods;
  if (dest.paths && dest.paths.length > 0) out.paths = dest.paths;
  return out;
}

function offerToJson(offer: Offer): JsonValue {
  return {
    offer: offer.offer,
    instance: offer.instance,
    scope: offer.scope || DEFAULT_SCOPE,
    uses: [...offer.uses],
    inputs: { ...offer.inputs },
    requires: offer.requires.map((c) => ({
      type: c.type,
      arguments: { ...c.arguments },
    })),
    establishes: offer.establishes.map((c) => ({
      type: c.type,
      arguments: { ...c.arguments },
    })),
    carries: {
      protocols: [...offer.carries.protocols],
      dns: [...offer.carries.dns],
    },
    owns: [...offer.owns],
    touches_unowned: [...offer.touches_unowned],
    effects: [...offer.effects],
  };
}

export function resolveNetworkPackage<TConfig, TInstance extends NetworkInstance>(
  spec: NetworkProviderSpec<TConfig, TInstance>,
): PackageMetadata {
  const bundle = spec.package?.bundle ?? `forge-net-${spec.kind}`;
  const version = spec.package?.version ?? "0.1.0";
  const publisher = spec.package?.publisher?.trim() || bundle;
  return { bundle, version, publisher };
}

/**
 * Builds the exact `BundleManifest` JSON (`manifest.json`), `schemas.json`, and RFC 8785 digest
 * compatible with `forge_bundle::network_role::NetworkRole::read`.
 */
export function buildNetworkManifest<TConfig, TInstance extends NetworkInstance>(
  spec: NetworkProviderSpec<TConfig, TInstance>,
): GeneratedNetworkBundle {
  if (spec.describe.kind !== spec.kind) {
    throw new Refusal(
      Reason.SW_PROVIDER_CONFIGURATION,
      `spec.kind (${spec.kind}) must match spec.describe.kind (${spec.describe.kind})`,
    );
  }
  validateNetworkDescribe(spec.describe);
  const pkg = resolveNetworkPackage(spec);
  const schemaDigest = canonicalDigest(spec.configSchema);

  const destinations: JsonValue[] = [];
  for (const dest of spec.destinations ?? []) {
    const m = destinationToManifest(dest);
    if (m !== undefined) destinations.push(m);
  }

  const manifest: Record<string, JsonValue> = {
    bundle: pkg.bundle,
    version: pkg.version,
    publisher: pkg.publisher ?? pkg.bundle,
    host_protocol: { min: HOST_PROTOCOL, max: HOST_PROTOCOL },
    platforms: spec.platforms && spec.platforms.length > 0 ? [...spec.platforms] : ["any"],
    host: "subprocess",
    provides: [],
    requires: [],
    optional: [],
    configuration: schemaDigest,
    permissions: [],
    network: [],
    secrets: [],
    devices: [],
    limits: {
      in_flight: spec.inFlight ?? 2,
    },
    network_role: {
      kind: spec.describe.kind,
      verbs: [...spec.describe.verbs],
      class: "evidence_only",
      uses: [...spec.describe.uses],
      carries: {
        protocols: [...spec.describe.carries.protocols],
        dns: [...spec.describe.carries.dns],
      },
      owns: [...spec.describe.owns],
      offers: spec.describe.offers.map(offerToJson),
    },
  };
  if (destinations.length > 0) {
    manifest.destinations = destinations;
  }

  const schemas: Record<string, JsonValue> = {
    [schemaDigest]: spec.configSchema,
  };
  const digest = canonicalDigest(manifest);
  return { manifest, schemas, digest };
}

/** Writes `manifest.json` and `schemas.json` for a network role bundle into `dir`. */
export function writeNetworkManifest<TConfig, TInstance extends NetworkInstance>(
  dir: string,
  spec: NetworkProviderSpec<TConfig, TInstance>,
): GeneratedNetworkBundle {
  const generated = buildNetworkManifest(spec);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "manifest.json"), JSON.stringify(generated.manifest, null, 2) + "\n", "utf8");
  writeFileSync(join(dir, "schemas.json"), JSON.stringify(generated.schemas, null, 2) + "\n", "utf8");
  return generated;
}

export interface NetworkProviderApp<
  TConfig = Record<string, unknown>,
  TInstance extends NetworkInstance = NetworkInstance,
> {
  readonly spec: NetworkProviderSpec<TConfig, TInstance>;
  manifest(): GeneratedNetworkBundle;
  writeManifest(dir: string): GeneratedNetworkBundle;
  configure(config: TConfig, setup: SetupContext): Promise<TInstance>;
  serve(input?: Readable, output?: Writable, guestRunner?: GuestRunner): Promise<void>;
  runMain(argv?: string[]): Promise<void>;
}

/**
 * Defines a runnable Forge `network_role` bundle speaking Protocol 2 NDJSON JSON-RPC
 * and emitting manifests compatible with `forge_bundle::network_role::NetworkRole::read`.
 */
export function defineNetworkProvider<
  TConfig = Record<string, unknown>,
  TInstance extends NetworkInstance = NetworkInstance,
>(spec: NetworkProviderSpec<TConfig, TInstance>): NetworkProviderApp<TConfig, TInstance> {
  const generated = buildNetworkManifest(spec);

  const configureInstance = async (config: TConfig, setup: SetupContext): Promise<TInstance> => {
    const schemaErr = validateConfigSchema(spec.configSchema, config);
    if (schemaErr) {
      throw new Refusal(Reason.SW_PROVIDER_CONFIGURATION, `invalid configuration: ${schemaErr}`);
    }
    return await spec.configure(config, setup);
  };

  const serve = async (
    input: Readable = process.stdin,
    output: Writable = process.stdout,
    guestRunner?: GuestRunner,
  ): Promise<void> => {
    let brokerPath: string | undefined;
    let negotiated = false;
    const instances = new Map<string, TInstance>();
    const verbSet = new Set<NetworkVerb>(spec.describe.verbs);

    const activeGuestRunner: GuestRunner = guestRunner ?? {
      async runInGuest(guest: string, argv: string[]): Promise<GuestRunOutput> {
        throw new Refusal(
          Reason.SW_PROVIDER_FAILED,
          `no guest runner attached for guest ${guest} (argv: ${argv.join(" ")})`,
        );
      },
    };

    const getInstance = (name: unknown): TInstance => {
      if (typeof name !== "string" || !name) {
        throw protocolError("missing instance name");
      }
      const inst = instances.get(name);
      if (!inst) {
        throw new Refusal(Reason.SW_PROVIDER_CONFIGURATION, `instance ${JSON.stringify(name)} is not configured`);
      }
      return inst;
    };

    const dispatch = async (
      method: string,
      params: Record<string, unknown>,
    ): Promise<JsonValue> => {
      if (method === "hello") {
        const range = params.protocol as { min?: number; max?: number } | undefined;
        const min = range?.min ?? HOST_PROTOCOL;
        const max = range?.max ?? HOST_PROTOCOL;
        if (HOST_PROTOCOL < min || HOST_PROTOCOL > max) {
          throw protocolError(
            `host protocol ${HOST_PROTOCOL} is outside host range ${min}..=${max}`,
          );
        }
        brokerPath = typeof params.broker === "string" ? params.broker : undefined;
        negotiated = true;
        return {
          protocol: HOST_PROTOCOL,
          bundle: generated.digest,
          role: "network",
          kind: spec.kind,
        };
      }

      if (!negotiated) {
        throw protocolError(`method ${method} called before hello`);
      }

      if (method === "probe") {
        return { ready: true };
      }

      if (method === "network.describe") {
        return spec.describe as unknown as JsonValue;
      }

      if (method === "instance.configure") {
        const instance = params.instance;
        if (typeof instance !== "string" || !instance) {
          throw protocolError("instance.configure requires instance");
        }
        const configuration = params.configuration as TConfig;
        const net = new Net(spec.destinations ?? [], {}, () => brokerPath);
        const inst = await configureInstance(configuration, {
          instance,
          net,
          clock: { now: () => new Date(), isManual: () => false },
        });
        instances.set(instance, inst);
        return {};
      }

      if (method === "network.inspect") {
        if (!verbSet.has("inspect")) {
          throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, "inspect verb not declared");
        }
        const inst = getInstance(params.instance);
        const guest = String(params.guest ?? "");
        const resources = await inst.inspect(guest);
        return { resources: resources as unknown as JsonValue };
      }

      if (method === "network.establish") {
        if (!verbSet.has("establish")) {
          throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, "establish verb not declared");
        }
        const inst = getInstance(params.instance);
        const attemptKey = String(params.attempt_key ?? "");
        if (!attemptKey) throw protocolError("network.establish requires attempt_key");
        const request = params.request as unknown as NetworkEstablishRequest;
        const resources = await inst.establish(attemptKey, request, activeGuestRunner);
        return { resources: resources as unknown as JsonValue };
      }

      if (method === "network.verify") {
        if (!verbSet.has("verify")) {
          throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, "verify verb not declared");
        }
        const inst = getInstance(params.instance);
        const request = params.request as unknown as NetworkVerifyRequest;
        const rows = await inst.verify(request, activeGuestRunner);
        return { rows: rows as unknown as JsonValue };
      }

      if (method === "network.release") {
        if (!verbSet.has("release")) {
          throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, "release verb not declared");
        }
        const inst = getInstance(params.instance);
        const attemptKey = String(params.attempt_key ?? "");
        if (!attemptKey) throw protocolError("network.release requires attempt_key");
        const request = params.request as unknown as NetworkReleaseRequest;
        const resources = await inst.release(attemptKey, request, activeGuestRunner);
        return { resources: resources as unknown as JsonValue };
      }

      if (method === "network.lookup") {
        if (!verbSet.has("lookup")) {
          throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, "lookup verb not declared");
        }
        const inst = getInstance(params.instance);
        const attemptKey = String(params.attempt_key ?? "");
        const guest = String(params.guest ?? "");
        const res = await inst.lookup(attemptKey, guest);
        return res as unknown as JsonValue;
      }

      throw new Refusal(Reason.SW_PROVIDER_ACTION_UNSUPPORTED, `unknown network method ${method}`);
    };

    await runNdjsonRpcLoop(input, output, dispatch);
  };

  const runMain = async (argv: string[] = process.argv.slice(2)): Promise<void> => {
    // `manifest <dir>` is the form `sw provider` and compute bundles use; `--write-manifest` stays.
    const writeIdx = argv[0] === "manifest" ? 0 : argv.indexOf("--write-manifest");
    if (writeIdx !== -1) {
      const dir = argv[writeIdx + 1];
      if (!dir) {
        process.stderr.write(`usage: ${argv[writeIdx]} <dir>\n`);
        process.exitCode = 2;
        return;
      }
      writeNetworkManifest(dir, spec);
      return;
    }
    if (argv.includes("--manifest")) {
      process.stdout.write(JSON.stringify(generated.manifest, null, 2) + "\n");
      return;
    }
    await serve(process.stdin, process.stdout);
  };

  return {
    spec,
    manifest: () => generated,
    writeManifest: (dir: string) => writeNetworkManifest(dir, spec),
    configure: configureInstance,
    serve,
    runMain,
  };
}

async function runNdjsonRpcLoop(
  input: Readable,
  output: Writable,
  dispatch: (method: string, params: Record<string, unknown>) => Promise<JsonValue>,
): Promise<void> {
  let buffer: Buffer = Buffer.alloc(0);
  let closed = false;
  let writeChain: Promise<void> = Promise.resolve();
  const inFlight = new Set<Promise<void>>();

  const sendFrame = (frame: Record<string, unknown>): Promise<void> => {
    if (closed) return Promise.resolve();
    const encoded = JSON.stringify({ jsonrpc: "2.0", ...frame }) + "\n";
    writeChain = writeChain.then(
      () =>
        new Promise<void>((resolve, reject) => {
          let settled = false;
          let waitDrain = false;
          const finish = (err?: Error | null) => {
            if (settled) return;
            settled = true;
            if (err) reject(err);
            else resolve();
          };
          const ok = output.write(encoded, "utf8", (err) => {
            if (err || !waitDrain) finish(err ?? null);
          });
          if (!ok && !settled) {
            waitDrain = true;
            output.once("drain", () => finish(null));
          }
        }),
    );
    return writeChain;
  };

  await new Promise<void>((resolve, reject) => {
    const cleanup = (err?: Error) => {
      if (closed) return;
      closed = true;
      if (err) reject(err);
      else resolve();
    };

    input.on("data", (chunk: Buffer | string) => {
      if (closed) return;
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      buffer = buffer.length === 0 ? buf : Buffer.concat([buffer, buf]);
      while (true) {
        const lf = buffer.indexOf(0x0a);
        if (lf === -1) {
          if (buffer.byteLength > MAX_FRAME) {
            cleanup(new Error(`frame exceeds ${MAX_FRAME} bytes`));
          }
          break;
        }
        if (lf + 1 > MAX_FRAME) {
          cleanup(new Error(`frame exceeds ${MAX_FRAME} bytes`));
          return;
        }
        const line = buffer.subarray(0, lf).toString("utf8");
        buffer = buffer.subarray(lf + 1);
        if (line.length === 0) {
          cleanup(new Error("empty frame"));
          return;
        }
        let msg: { id?: number; method?: string; params?: Record<string, unknown> };
        try {
          msg = JSON.parse(line) as { id?: number; method?: string; params?: Record<string, unknown> };
        } catch (err) {
          cleanup(err instanceof Error ? err : new Error(String(err)));
          return;
        }
        if (typeof msg.method !== "string") continue;
        const reqId = msg.id;
        const p = (async () => {
          try {
            const result = await dispatch(msg.method!, msg.params ?? {});
            if (reqId !== undefined) {
              await sendFrame({ id: reqId, result });
            }
          } catch (err) {
            if (reqId !== undefined) {
              await sendFrame({ id: reqId, error: toRpcError(err) });
            }
          }
        })();
        inFlight.add(p);
        void p.finally(() => inFlight.delete(p));
      }
    });

    input.on("end", () => {
      if (buffer.byteLength > 0) {
        cleanup(new Error("truncated frame at EOF"));
      } else {
        void Promise.allSettled([...inFlight])
          .then(() => writeChain.catch(() => {}))
          .finally(() => cleanup());
      }
    });

    input.on("error", (err) => cleanup(err));
  });
}

// ---------------------------------------------------------------------------
// F2 Network Conformance Harness (1:1 port of testing/conformance/src/network.rs)
// ---------------------------------------------------------------------------

export interface RecordedGuestCall {
  guest: string;
  argv: string[];
}

export type GuestCallHandler = (
  guest: string,
  argv: string[],
) => GuestRunOutput | Promise<GuestRunOutput>;

/** Recording `GuestRunner` used by F2 network conformance to prove `verify` runs in the guest. */
export class RecordingGuestRunner implements GuestRunner {
  private readonly recorded: RecordedGuestCall[] = [];
  private readonly handler: GuestCallHandler;

  constructor(handler?: GuestCallHandler) {
    this.handler =
      handler ??
      (() => ({
        status: 0,
        stdout: "ok\n",
        stderr: "",
        truncated: false,
      }));
  }

  static succeeding(): RecordingGuestRunner {
    return new RecordingGuestRunner();
  }

  calls(): RecordedGuestCall[] {
    return this.recorded.map((c) => ({ guest: c.guest, argv: [...c.argv] }));
  }

  clear(): void {
    this.recorded.length = 0;
  }

  async runInGuest(guest: string, argv: string[]): Promise<GuestRunOutput> {
    this.recorded.push({ guest, argv: [...argv] });
    return await this.handler(guest, argv);
  }
}

export interface NetworkCheckLine {
  name:
    | "offers_valid"
    | "refuses_unsupported_protocol"
    | "establish_idempotent_and_lookup"
    | "verify_runs_in_guest"
    | "release_keeps_unowned";
  passed: boolean;
  detail: string;
}

export interface NetworkConformanceReport {
  kind: string;
  lines: NetworkCheckLine[];
  passed: boolean;
  failedLines: NetworkCheckLine[];
}

export interface NetworkConformanceOptions {
  guest: string;
  services: ServiceTarget[];
  runner: RecordingGuestRunner;
  unownedAttempt?: string;
  gateway?: string;
}

/**
 * Runs all five F2 network conformance lines against a configured `NetworkInstance`:
 * 1. `offers_valid`
 * 2. `refuses_unsupported_protocol`
 * 3. `establish_idempotent_and_lookup`
 * 4. `verify_runs_in_guest`
 * 5. `release_keeps_unowned`
 */
export async function runNetworkConformance(
  instance: NetworkInstance,
  opts: NetworkConformanceOptions,
): Promise<NetworkConformanceReport> {
  const desc = instance.describe();
  const lines: NetworkCheckLine[] = [];

  // Line 1: offers_valid
  try {
    validateNetworkDescribe(desc);
    lines.push({
      name: "offers_valid",
      passed: true,
      detail: `${desc.offers.length} offer(s) validated`,
    });
  } catch (err) {
    lines.push({
      name: "offers_valid",
      passed: false,
      detail: err instanceof Error ? err.message : String(err),
    });
  }

  // Line 2: refuses_unsupported_protocol
  const unsupportedProto = ["udp", "ip", "sctp"].find(
    (p) => !desc.carries.protocols.includes(p),
  );
  if (unsupportedProto) {
    const badAttempt = "conformance-unsupported-proto";
    try {
      await instance.establish(
        badAttempt,
        {
          guest: opts.guest,
          scope: DEFAULT_SCOPE,
          services: [
            {
              service: "unsupported-probe",
              host: "127.0.0.1",
              port: 9999,
              protocol: unsupportedProto,
              dns: "private",
            },
          ],
          gateway: opts.gateway,
        },
        opts.runner,
      );
      lines.push({
        name: "refuses_unsupported_protocol",
        passed: false,
        detail: `expected refusal for unsupported protocol ${unsupportedProto}, but establish succeeded`,
      });
    } catch (err) {
      const lookupAfter = await instance.lookup(badAttempt, opts.guest);
      const clean = lookupAfter.state === "absent";
      const isActionUnsupported =
        err instanceof Refusal && err.reason === Reason.SW_PROVIDER_ACTION_UNSUPPORTED;
      lines.push({
        name: "refuses_unsupported_protocol",
        passed: isActionUnsupported && clean,
        detail:
          isActionUnsupported && clean
            ? `refused unsupported protocol ${unsupportedProto} before any effect`
            : `unexpected refusal or dirty state: reason=${err instanceof Refusal ? err.reason : String(err)} lookup=${lookupAfter.state}`,
      });
    }
  } else {
    lines.push({
      name: "refuses_unsupported_protocol",
      passed: true,
      detail: "kind carries all probed protocols",
    });
  }

  // Line 3: establish_idempotent_and_lookup
  const attemptKey = "conformance-attempt-1";
  const req: NetworkEstablishRequest = {
    guest: opts.guest,
    scope: DEFAULT_SCOPE,
    services: opts.services,
    gateway: opts.gateway,
  };
  try {
    const first = await instance.establish(attemptKey, req, opts.runner);
    const second = await instance.establish(attemptKey, req, opts.runner);
    const sameResources = JSON.stringify(first) === JSON.stringify(second);
    const ownerMatches = first.every((r) => r.owner_attempt === attemptKey);
    const looked = await instance.lookup(attemptKey, opts.guest);
    const lookupOk =
      desc.owns.length === 0
        ? looked.state === "absent"
        : looked.state === "established" &&
          JSON.stringify(looked.resources) === JSON.stringify(first);
    lines.push({
      name: "establish_idempotent_and_lookup",
      passed: sameResources && ownerMatches && lookupOk,
      detail:
        sameResources && ownerMatches && lookupOk
          ? `idempotent establish (${first.length} owned resource(s)); lookup matched`
          : `mismatch: same=${sameResources} ownerMatches=${ownerMatches} lookup=${JSON.stringify(looked)}`,
    });
  } catch (err) {
    lines.push({
      name: "establish_idempotent_and_lookup",
      passed: false,
      detail: err instanceof Error ? err.message : String(err),
    });
  }

  // Line 4: verify_runs_in_guest
  opts.runner.clear();
  try {
    const rows = await instance.verify(
      { guest: opts.guest, scope: DEFAULT_SCOPE, services: opts.services },
      opts.runner,
    );
    const calls = opts.runner.calls();
    const ranInGuest =
      calls.length > 0 && calls.every((c) => c.guest === opts.guest && c.argv.length > 0);
    const coversAll = rows.length === opts.services.length;
    lines.push({
      name: "verify_runs_in_guest",
      passed: ranInGuest && coversAll,
      detail:
        ranInGuest && coversAll
          ? `executed ${calls.length} guest command(s) in ${opts.guest}; returned ${rows.length} row(s)`
          : `verify did not run cleanly inside guest: calls=${calls.length} rows=${rows.length}/${opts.services.length}`,
    });
  } catch (err) {
    lines.push({
      name: "verify_runs_in_guest",
      passed: false,
      detail: err instanceof Error ? err.message : String(err),
    });
  }

  // Line 5: release_keeps_unowned
  try {
    let unownedBefore: OwnedResource[] | undefined;
    if (opts.unownedAttempt) {
      const before = await instance.lookup(opts.unownedAttempt, opts.guest);
      if (before.state === "established") {
        unownedBefore = before.resources;
      }
    }

    const released = await instance.release(
      attemptKey,
      { guest: opts.guest, scope: DEFAULT_SCOPE },
      opts.runner,
    );
    const releasedOwnOnly = released.every((r) => r.owner_attempt === attemptKey);
    const ownAfter = await instance.lookup(attemptKey, opts.guest);
    let unownedIntact = true;
    if (opts.unownedAttempt && unownedBefore) {
      const after = await instance.lookup(opts.unownedAttempt, opts.guest);
      unownedIntact =
        after.state === "established" &&
        JSON.stringify(after.resources) === JSON.stringify(unownedBefore);
    }
    const passed = releasedOwnOnly && ownAfter.state === "absent" && unownedIntact;
    lines.push({
      name: "release_keeps_unowned",
      passed,
      detail: passed
        ? `released ${released.length} owned resource(s); own attempt absent; unowned intact`
        : `release violation: releasedOwnOnly=${releasedOwnOnly} ownAfter=${ownAfter.state} unownedIntact=${unownedIntact}`,
    });
  } catch (err) {
    lines.push({
      name: "release_keeps_unowned",
      passed: false,
      detail: err instanceof Error ? err.message : String(err),
    });
  }

  const failedLines = lines.filter((l) => !l.passed);
  return {
    kind: desc.kind,
    lines,
    passed: failedLines.length === 0,
    failedLines,
  };
}
