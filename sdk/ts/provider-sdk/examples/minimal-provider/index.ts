/**
 * Minimal ~100-line 3rd-party Forge compute provider using ONLY `@somewhere/provider-sdk`.
 * Relies 100% on SDK metadata injection, `account_scope` hashing, and `defaultLookupByAttempt`.
 */
import { spawn } from "node:child_process";
import {
  admitVerb, defineComputeProvider, Ran, Reason, Refusal, State,
  type Resource, type Target, type TransitionReceipt,
} from "../../src/index.ts";

const machines = new Map<string, Resource>();
const ttls = new Map<string, number>();
let seq = 0;
let gen = 0;

const find = (target: string) => machines.get(target) ?? [...machines.values()].find((m) => m.id === target);

function transition(verb: "start" | "stop", target: Target): TransitionReceipt {
  const m = find(target.resource);
  if (!m) throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `no machine ${target.resource}`).withAction(verb).withResource(target.resource);
  if (target.generation !== undefined && m.generation !== target.generation) {
    throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${m.name} generation changed`).withAction(verb).withResource(m.name);
  }
  admitVerb(verb, m.name, { kind: "listed", state: m.state });
  const desired = verb === "start" ? "running" : "stopped";
  if (m.state.kind === desired) return { action: verb, resource: m, changed: false, repeated: true, native: { state: desired } };
  m.state = verb === "start" ? State.running() : State.stopped();
  m.generation = ++gen;
  return { action: verb, resource: m, changed: true, repeated: false, native: { state: desired } };
}

export const minimalProvider = defineComputeProvider<{ account_id?: string }>({
  kind: "minimal",
  package: { bundle: "sw-kind-minimal", version: "0.1.0", publisher: "example" },
  verbs: ["allocate", "delete", "start", "stop", "run"],
  configSchema: { type: "object", additionalProperties: false, properties: { account_id: { type: "string" } } },
  describe: {
    constraints: { architectures: ["amd64", "arm64"], isolation: "container", persistence: "persistent", max_memory_mib: 4096, allocation: "allocate" },
    economics: true,
  },
  configure(config) {
    const accountId = config?.account_id ?? "minimal-demo-account";
    return {
      accountIdentity: async () => ({ kind: "minimal", accountId }),
      economics: async () => ({
        currency: "USD",
        billing_model: "payg",
        source: "provider_default",
        tiers: [{ size: "small", vcpu: 2, memory_mib: 2048, running_usd_per_hour: 0.05 }],
        server_ttl_exempt: false,
      }),
      list: async (_cx, query) => ({
        resources: [...machines.values()].filter((m) => query.names.length === 0 || query.names.includes(m.name)),
        coverage: [{ scope: "inventory", status: "checked", complete: true }],
      }),
      allocate: async (cx, req) => {
        const dup = [...machines.values()].find((m) => m.metadata?.["sw.attempt"] === cx.key);
        if (dup) {
          if (req.name && dup.name !== req.name) throw new Refusal(Reason.SW_PROVIDER_KEY_CONFLICT, `attempt already allocated ${dup.name}`).withAction("create");
          return { action: "create", resource: dup, repeated: true, native: { id: dup.id } };
        }
        const name = req.name ?? `min-${++seq}`;
        const existing = machines.get(name);
        if (existing) admitVerb("allocate", name, { kind: "listed", state: existing.state });
        const resource: Resource = {
          id: `min_${++seq}`, name, generation: ++gen, state: State.stopped(),
          platform: { os: "linux", arch: req.spec.arch ?? "amd64" },
          actions: ["start", "stop"], metadata: { ...cx.metadata },
        };
        machines.set(name, resource);
        if (cx.ttlSeconds !== undefined) ttls.set(resource.id, cx.ttlSeconds);
        return { action: "create", resource, repeated: false, native: { id: resource.id, ttl_seconds: cx.ttlSeconds ?? null } };
      },
      start: async (_cx, target) => transition("start", target),
      stop: async (_cx, target) => transition("stop", target),
      delete: async (_cx, req) => {
        const m = [...machines.values()].find((r) => r.id === req.id);
        if (!m) throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `no resource ${req.id}`).withAction("delete").withResource(req.id);
        if (m.generation !== req.generation) throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, `${m.name} generation changed`).withAction("delete").withResource(m.name);
        admitVerb("delete", m.name, { kind: "listed", state: m.state });
        machines.delete(m.name);
        ttls.delete(m.id);
        return { action: "delete", resource: m, repeated: false, native: { deleted: m.id } };
      },
      run: async (_cx, req, out) => {
        const m = find(req.machine);
        if (!m) throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, `no machine ${req.machine}`).withAction("exec").withResource(req.machine);
        if (m.state.kind !== "running") return Ran.notRunning(m.state);
        const child = spawn(req.argv[0]!, req.argv.slice(1), { stdio: ["pipe", "pipe", "pipe"] });
        const stdout: Buffer[] = [];
        const stderr: Buffer[] = [];
        child.stdout.on("data", (c: Buffer) => stdout.push(c));
        child.stderr.on("data", (c: Buffer) => stderr.push(c));
        child.stdin.end(req.stdin);
        const code = await new Promise<number>((res, rej) => {
          child.on("error", rej);
          child.on("close", (s) => res(s ?? 1));
        });
        if (stdout.length > 0) await out.stdout(Buffer.concat(stdout));
        if (stderr.length > 0) await out.stderr(Buffer.concat(stderr));
        return Ran.exited(code);
      },
    };
  },
});

if (import.meta.main) await minimalProvider.runMain();
