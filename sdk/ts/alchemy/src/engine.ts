/**
 * Declarative Alchemy-style Stack & DAG Reconciler for `@somewhere/alchemy`.
 *
 * Tracks resource state atomically in `ForgeAlchemyStateStore`, computes deterministic
 * RFC 8785 prop digests for `diff`, reconciles `create`/`update`/`noop`/orphan-`delete`
 * during `up`, and tears down resources in strict reverse dependency order during `down`.
 */
import { homedir } from "node:os";
import { join } from "node:path";
import {
  ForgeAlchemyStateStore,
  type AlchemyStateRecord,
} from "../../provider-sdk/src/state.ts";
import {
  canonicalDigest,
  formatEconomicsSummary,
  selectPriceTier,
  SomewhereClient,
  SomewhereClientError,
  type JsonValue,
  type ProviderViewRow,
} from "@somewhere/client";

export type ReconcileAction = "create" | "update" | "noop" | "delete";

export interface EstimatedResourceCost {
  perHourUsd: number;
  currency: string;
  billingModel: string;
  summary: string;
  warnings?: string[];
}

export interface PlanEntry {
  id: string;
  type: string;
  action: ReconcileAction;
  reason?: string;
  estimatedCost?: EstimatedResourceCost;
}

export interface StackCostSummary {
  currency: string;
  estimatedPerHourUsd: number;
  warnings: string[];
}

export interface StackReport<TOutputs = Record<string, unknown>> {
  stack: string;
  action: "diff" | "up" | "down";
  entries: PlanEntry[];
  outputs: TOutputs;
  costSummary?: StackCostSummary;
}

export interface ResourceContext {
  readonly id: string;
  readonly type: string;
  readonly client: SomewhereClient;
  readonly dryRun: boolean;
}

export interface ResourceHandler<
  TProps,
  TOut extends Record<string, JsonValue | undefined>,
> {
  readonly type: string;
  /** Computes a deterministic representation of `props` for change detection. */
  normalizeProps(props: TProps): JsonValue;
  /** Predicts a placeholder output during `diff` when a resource does not yet exist. */
  preview(id: string, props: TProps): TOut;
  /** Creates the resource via `swd`. */
  create(ctx: ResourceContext, props: TProps): Promise<TOut>;
  /** Updates an existing resource when its props digest changes (defaults to `create`). */
  update?(ctx: ResourceContext, props: TProps, prior: TOut): Promise<TOut>;
  /** Optional cost estimation hook used during `diff` and `up` budget checks. */
  estimateCost?(props: TProps, providers: readonly ProviderViewRow[]): EstimatedResourceCost | undefined;
  /** Destroys the resource during `down` or orphan pruning. */
  delete?(ctx: ResourceContext, prior: TOut): Promise<void>;
}

interface StoredResourceMeta {
  type: string;
  propsDigest: string;
  order: number;
  output: Record<string, JsonValue | undefined>;
}

const REGISTRY = new Map<string, ResourceHandler<unknown, Record<string, JsonValue | undefined>>>();

export function registerResourceHandler<
  TProps,
  TOut extends Record<string, JsonValue | undefined>,
>(
  handler: ResourceHandler<TProps, TOut>,
): void {
  REGISTRY.set(
    handler.type,
    handler as unknown as ResourceHandler<unknown, Record<string, JsonValue | undefined>>,
  );
}

export interface CapturedResource {
  id: string;
  type: string;
  props: unknown;
}

export interface CompiledStackCapture<TOutputs = unknown> {
  stack: string;
  state: StateOptions;
  resources: CapturedResource[];
  outputs: TOutputs;
}

export const COMPILE_STACK_SYMBOL = Symbol.for("@somewhere/alchemy/compile-stack");

interface ActiveRun {
  readonly stack: string;
  readonly phase: "diff" | "up" | "compile";
  readonly client: SomewhereClient;
  readonly store?: ForgeAlchemyStateStore;
  providers: ProviderViewRow[];
  providersRefreshed: boolean;
  readonly maxUsdPerHour?: number;
  readonly entries: PlanEntry[];
  readonly seenIds: Set<string>;
  readonly compileResources?: CapturedResource[];
  orderCounter: number;
  accumulatedPerHourUsd: number;
}

let currentRun: ActiveRun | undefined;

export function requireActiveRun(resourceType: string): ActiveRun {
  if (!currentRun) {
    throw new Error(`${resourceType} must be called inside a Stack(...) definition`);
  }
  return currentRun;
}

/** Reconciles one declarative resource inside the currently executing Stack run. */
export async function reconcileResource<
  TProps,
  TOut extends Record<string, JsonValue | undefined>,
>(
  handler: ResourceHandler<TProps, TOut>,
  id: string,
  props: TProps,
): Promise<TOut> {
  registerResourceHandler(handler);
  const run = requireActiveRun(handler.type);
  if (run.seenIds.has(id)) {
    throw new Error(`duplicate resource id ${JSON.stringify(id)} in stack ${run.stack}`);
  }
  run.seenIds.add(id);
  const order = run.orderCounter++;

  if (run.phase === "compile") {
    run.compileResources?.push({ id, type: handler.type, props });
    return handler.preview(id, props);
  }

  const normalized = handler.normalizeProps(props);
  const propsDigest = canonicalDigest(normalized);
  const priorRec = await run.store!.get(id);
  const priorMeta = priorRec?.output as unknown as StoredResourceMeta | undefined;

  const ctx: ResourceContext = {
    id,
    type: handler.type,
    client: run.client,
    dryRun: run.phase === "diff",
  };

  let estimatedCost = handler.estimateCost?.(props, run.providers);
  if (handler.estimateCost && estimatedCost === undefined && !run.providersRefreshed) {
    run.providersRefreshed = true;
    const refreshed = await run.client
      .listProviders({ refresh: true, waitSeconds: 10 })
      .catch(() => undefined);
    if (refreshed && refreshed.length > 0) {
      run.providers = refreshed;
      estimatedCost = handler.estimateCost(props, run.providers);
    }
  }

  // Unchanged resource -> noop
  if (priorMeta && priorMeta.type === handler.type && priorMeta.propsDigest === propsDigest) {
    if (estimatedCost) run.accumulatedPerHourUsd += estimatedCost.perHourUsd;
    run.entries.push({ id, type: handler.type, action: "noop", ...(estimatedCost ? { estimatedCost } : {}) });
    return priorMeta.output as TOut;
  }

  const isUpdate = Boolean(priorMeta && priorMeta.type === handler.type);
  const action: ReconcileAction = isUpdate ? "update" : "create";

  if (estimatedCost) {
    run.accumulatedPerHourUsd += estimatedCost.perHourUsd;
  }

  if (run.phase === "diff") {
    run.entries.push({
      id,
      type: handler.type,
      action,
      reason: isUpdate ? "props changed" : "not in state",
      ...(estimatedCost ? { estimatedCost } : {}),
    });
    return isUpdate ? (priorMeta!.output as TOut) : handler.preview(id, props);
  }

  if (run.maxUsdPerHour !== undefined && run.accumulatedPerHourUsd > run.maxUsdPerHour) {
    throw new Error(
      `SW_BUDGET_EXCEEDED: stack ${run.stack} estimated cost $${run.accumulatedPerHourUsd.toFixed(4)}/h exceeds budget cap $${run.maxUsdPerHour.toFixed(4)}/h before ${action} ${handler.type} ${id}`,
    );
  }

  const output =
    isUpdate && handler.update
      ? await handler.update(ctx, props, priorMeta!.output as TOut)
      : await handler.create(ctx, props);

  const nextMeta: StoredResourceMeta = {
    type: handler.type,
    propsDigest,
    order,
    output,
  };
  await run.store!.set(id, {
    id,
    status: "created",
    output: nextMeta as unknown as Record<string, JsonValue>,
  });
  run.entries.push({ id, type: handler.type, action, ...(estimatedCost ? { estimatedCost } : {}) });
  return output;
}

/** Shared cost estimator helper for Somewhere.Machine props against observed ProviderViewRows. */
export function estimateMachineCost(
  props: { provider?: string; memoryMiB?: number },
  providers: readonly ProviderViewRow[],
): EstimatedResourceCost | undefined {
  if (providers.length === 0) return undefined;
  const wanted = props.provider && props.provider !== "auto" ? props.provider : undefined;
  const match = wanted
    ? (providers.find((p) => p.instance === wanted) ?? providers.find((p) => p.kind === wanted))
    : providers.find((p) => p.primary) ?? providers[0];
  if (!match) return undefined;

  const warnings: string[] = [];
  if (match.economics) {
    const econ = match.economics;
    const tier = selectPriceTier(econ, props.memoryMiB);
    const perHourUsd = tier?.running_usd_per_hour ?? (econ.billing_model === "local_free" ? 0 : match.cost?.per_hour ?? 0);
    if (econ.quotas?.can_start === false) {
      warnings.push(econ.quotas.start_blocked_reason ?? `${match.instance}: new starts are blocked`);
    }
    const walletEmpty = (econ.allowance?.wallet_usd ?? 0) <= 0;
    if (econ.quotas?.saved_snapshots && walletEmpty && econ.quotas.saved_snapshots.used >= econ.quotas.saved_snapshots.limit) {
      warnings.push(`${match.instance}: saved snapshots full (${econ.quotas.saved_snapshots.used}/${econ.quotas.saved_snapshots.limit}) with $0.00 wallet`);
    }
    if (econ.quotas?.starts_hour && econ.quotas.starts_hour.remaining !== undefined && econ.quotas.starts_hour.remaining <= 5) {
      warnings.push(`${match.instance}: low hourly start quota (${econ.quotas.starts_hour.remaining} left of ${econ.quotas.starts_hour.limit})`);
    }
    return {
      perHourUsd,
      currency: econ.currency,
      billingModel: econ.billing_model,
      summary: formatEconomicsSummary(econ, props.memoryMiB),
      ...(warnings.length > 0 ? { warnings } : {}),
    };
  }
  if (match.cost) {
    return {
      perHourUsd: match.cost.per_hour,
      currency: match.cost.currency,
      billingModel: match.cost.per_hour === 0 ? "local_free" : "payg",
      summary: `$${match.cost.per_hour.toFixed(3)}/h`,
    };
  }
  return undefined;
}

export interface StateOptions {
  rootDir?: string;
  context?: string;
}

export function defaultStateRoot(): string {
  if (process.env.SOMEWHERE_ALCHEMY_STATE_DIR?.trim()) {
    return process.env.SOMEWHERE_ALCHEMY_STATE_DIR.trim();
  }
  return join(homedir(), ".local", "state", "somewhere", "alchemy");
}

/**
 * Resolves the state root directory, scoping under `<rootDir>/contexts/<context>/`
 * when a context is configured or passed, and keeping the legacy root path when omitted.
 */
export function resolveStateRoot(state?: StateOptions, runOpts?: StackRunOptions): string {
  const baseRoot = runOpts?.stateDir ?? state?.rootDir ?? defaultStateRoot();
  const rawContext = (runOpts?.context ?? state?.context ?? process.env.SOMEWHERE_CONTEXT)?.trim();
  if (rawContext) {
    const safeContext = rawContext.replace(/[^a-z0-9-]/gi, "-").toLowerCase() || "default";
    return join(baseRoot, "contexts", safeContext);
  }
  return baseRoot;
}

export interface StackOptions {
  state?: StateOptions;
  /** Optional hourly spend ceiling enforced before `up` creates or updates compute resources. */
  budget?: {
    maxUsdPerHour?: number;
  };
}

export interface StackRunOptions {
  client?: SomewhereClient;
  socketPath?: string;
  stateDir?: string;
  context?: string;
  /** Override stack-level hourly spend ceiling for this run. */
  maxUsdPerHour?: number;
}

export interface StackCliOptions {
  client?: SomewhereClient;
  stdout?: Pick<NodeJS.WriteStream, "write">;
  stderr?: Pick<NodeJS.WriteStream, "write">;
}

export interface Blueprint<TOutputs = Record<string, unknown>> {
  readonly name: string;
  diff(opts?: StackRunOptions): Promise<StackReport<TOutputs>>;
  up(opts?: StackRunOptions): Promise<StackReport<TOutputs>>;
  down(opts?: StackRunOptions): Promise<StackReport<Record<string, never>>>;
  runCli(argv?: string[], opts?: StackCliOptions): Promise<StackReport<unknown> | undefined>;
  [COMPILE_STACK_SYMBOL]?: () => Promise<CompiledStackCapture<TOutputs>>;
}

/** Formats a blueprint CLI error cleanly without a raw runtime stack trace. */
export function formatCliError(err: unknown, jsonOut: boolean): string {
  let code = "SW_BLUEPRINT_FAILED";
  let message: string;
  let hint: string | undefined;

  if (err instanceof SomewhereClientError) {
    code = err.code || code;
    message = err.message;
    hint = err.hint;
  } else if (err instanceof Error) {
    const match = err.message.match(/^(SW_[A-Z0-9_]+):\s*(.*)$/s);
    if (match) {
      code = match[1]!;
      message = match[2]!.trim();
    } else {
      message = err.message;
    }
  } else {
    message = String(err);
  }

  if (jsonOut) {
    return (
      JSON.stringify(
        {
          error: {
            code,
            message,
            ...(hint ? { hint } : {}),
          },
        },
        null,
        2,
      ) + "\n"
    );
  }
  const lines = [`error [${code}]: ${message}`];
  if (hint) {
    lines.push(`  hint: ${hint}`);
  }
  return lines.join("\n") + "\n";
}

function enrichDaemonError(err: unknown): SomewhereClientError {
  const defaultHint =
    "Start swd (for example `sw daemon start`) or check SOMEWHERE_SOCKET / --socket.";
  if (err instanceof SomewhereClientError) {
    if (
      !err.hint &&
      (err.code === "SW_DAEMON_NOT_INSTALLED" || err.code === "SW_DAEMON_UNAVAILABLE")
    ) {
      return new SomewhereClientError(err.code, err.message, {
        status: err.status,
        hint: defaultHint,
        cause: err,
      });
    }
    return err;
  }
  return new SomewhereClientError(
    "SW_DAEMON_UNAVAILABLE",
    `swd is unreachable: ${err instanceof Error ? err.message : String(err)}`,
    { hint: defaultHint, cause: err },
  );
}

/**
 * Defines a runnable declarative Forge environment Stack (`forge.env.ts`).
 */
export function Stack<TOutputs = Record<string, unknown>>(
  name: string,
  options: StackOptions,
  define: () => Promise<TOutputs> | TOutputs,
): Blueprint<TOutputs> {
  const openStore = (opts?: StackRunOptions): ForgeAlchemyStateStore =>
    new ForgeAlchemyStateStore({
      rootDir: resolveStateRoot(options.state, opts),
      scope: `stacks/${name}`,
    });

  const openClient = (opts?: StackRunOptions): SomewhereClient =>
    opts?.client ??
    new SomewhereClient({
      socketPath: opts?.socketPath,
      context: opts?.context ?? options.state?.context,
    });

  const loadStoredResources = async (
    store: ForgeAlchemyStateStore,
  ): Promise<Array<{ id: string; meta: StoredResourceMeta; rec: AlchemyStateRecord }>> => {
    const ids = await store.list();
    const list: Array<{ id: string; meta: StoredResourceMeta; rec: AlchemyStateRecord }> = [];
    for (const id of ids) {
      const rec = await store.get(id);
      const meta = rec?.output as unknown as StoredResourceMeta | undefined;
      if (rec && meta?.type && typeof meta.order === "number") {
        list.push({ id, meta, rec });
      }
    }
    return list;
  };

  const loadProviders = async (
    client: SomewhereClient,
  ): Promise<{ providers: ProviderViewRow[]; refreshed: boolean }> => {
    let providers: ProviderViewRow[];
    try {
      providers = await client.listProviders();
    } catch (err) {
      if (err instanceof SomewhereClientError && err.code === "SW_VIEW_UNKNOWN") {
        return { providers: [], refreshed: true };
      }
      throw enrichDaemonError(err);
    }
    if (providers.length === 0) {
      try {
        const refreshed = await client.listProviders({ refresh: true, waitSeconds: 10 });
        return { providers: refreshed, refreshed: true };
      } catch (err) {
        if (err instanceof SomewhereClientError && err.code === "SW_VIEW_UNKNOWN") {
          return { providers: [], refreshed: true };
        }
        throw enrichDaemonError(err);
      }
    }
    return { providers, refreshed: false };
  };

  const execute = async (
    phase: "diff" | "up",
    opts?: StackRunOptions,
  ): Promise<StackReport<TOutputs>> => {
    const store = openStore(opts);
    await store.init();
    const client = openClient(opts);
    const { providers, refreshed } = await loadProviders(client);

    const run: ActiveRun = {
      stack: name,
      phase,
      client,
      store,
      providers,
      providersRefreshed: refreshed,
      maxUsdPerHour: opts?.maxUsdPerHour ?? options.budget?.maxUsdPerHour,
      entries: [],
      seenIds: new Set<string>(),
      orderCounter: 0,
      accumulatedPerHourUsd: 0,
    };

    const prev = currentRun;
    currentRun = run;
    let outputs: TOutputs;
    try {
      outputs = await define();
    } finally {
      currentRun = prev;
    }

    // Detect & delete orphaned resources (in reverse creation order).
    const stored = await loadStoredResources(store);
    const orphans = stored
      .filter((item) => !run.seenIds.has(item.id))
      .sort((a, b) => b.meta.order - a.meta.order);

    for (const orphan of orphans) {
      if (phase === "diff") {
        run.entries.push({
          id: orphan.id,
          type: orphan.meta.type,
          action: "delete",
          reason: "removed from blueprint",
        });
      } else {
        const handler = REGISTRY.get(orphan.meta.type);
        if (handler?.delete) {
          await handler.delete(
            { id: orphan.id, type: orphan.meta.type, client, dryRun: false },
            orphan.meta.output,
          );
        }
        await store.delete(orphan.id);
        run.entries.push({
          id: orphan.id,
          type: orphan.meta.type,
          action: "delete",
          reason: "removed from blueprint",
        });
      }
    }

    const costWarnings = run.entries.flatMap((e) => e.estimatedCost?.warnings ?? []);
    const hasCost = run.entries.some((e) => e.estimatedCost !== undefined);
    const costSummary: StackCostSummary | undefined = hasCost
      ? {
          currency: "USD",
          estimatedPerHourUsd: Number(run.accumulatedPerHourUsd.toFixed(4)),
          warnings: costWarnings,
        }
      : undefined;

    return {
      stack: name,
      action: phase,
      entries: run.entries,
      outputs,
      ...(costSummary ? { costSummary } : {}),
    };
  };

  const down = async (opts?: StackRunOptions): Promise<StackReport<Record<string, never>>> => {
    const store = openStore(opts);
    await store.init();
    const client = openClient(opts);
    const stored = (await loadStoredResources(store)).sort(
      (a, b) => b.meta.order - a.meta.order,
    );
    const entries: PlanEntry[] = [];
    for (const item of stored) {
      const handler = REGISTRY.get(item.meta.type);
      if (handler?.delete) {
        await handler.delete(
          { id: item.id, type: item.meta.type, client, dryRun: false },
          item.meta.output,
        );
      }
      await store.delete(item.id);
      entries.push({ id: item.id, type: item.meta.type, action: "delete" });
    }
    return {
      stack: name,
      action: "down",
      entries,
      outputs: {},
    };
  };

  const runCli = async (
    argv: string[] = process.argv.slice(2),
    cliOpts?: StackCliOptions,
  ): Promise<StackReport<unknown> | undefined> => {
    const stdout = cliOpts?.stdout ?? process.stdout;
    const stderr = cliOpts?.stderr ?? process.stderr;
    const flagValue = (flag: string): string | undefined => {
      const idx = argv.indexOf(flag);
      return idx !== -1 ? argv[idx + 1] : undefined;
    };
    const actionRaw =
      flagValue("--action") ?? process.env.SOMEWHERE_ENV_ACTION ?? "diff";
    const action = actionRaw === "up" || actionRaw === "down" ? actionRaw : "diff";
    const jsonOut =
      argv.includes("--json") || process.env.SOMEWHERE_ENV_FORMAT === "json";
    const socketPath = flagValue("--socket") ?? process.env.SOMEWHERE_SOCKET;
    const stateDir = flagValue("--state-dir") ?? process.env.SOMEWHERE_ALCHEMY_STATE_DIR;
    const context = flagValue("--context") ?? process.env.SOMEWHERE_CONTEXT;

    let report: StackReport<unknown>;
    try {
      const runOpts: StackRunOptions = {
        client: cliOpts?.client,
        socketPath,
        stateDir,
        context,
      };
      report =
        action === "up"
          ? await execute("up", runOpts)
          : action === "down"
            ? await down(runOpts)
            : await execute("diff", runOpts);
    } catch (err) {
      stderr.write(formatCliError(err, jsonOut));
      process.exitCode = 1;
      return undefined;
    }

    if (jsonOut) {
      stdout.write(JSON.stringify(report, null, 2) + "\n");
    } else {
      stdout.write(`Stack: ${report.stack} (${report.action})\n`);
      for (const e of report.entries) {
        const symbol =
          e.action === "create"
            ? "+"
            : e.action === "update"
              ? "~"
              : e.action === "delete"
                ? "-"
                : "=";
        const costTag = e.estimatedCost ? ` — ${e.estimatedCost.summary}` : "";
        stdout.write(
          `  ${symbol} [${e.action}] ${e.type} ${e.id}${e.reason ? ` (${e.reason})` : ""}${costTag}\n`,
        );
      }
      if (report.costSummary) {
        stdout.write(
          `Estimated compute cost: $${report.costSummary.estimatedPerHourUsd.toFixed(3)}/h ${report.costSummary.currency}\n`,
        );
        for (const w of report.costSummary.warnings) {
          stdout.write(`  ! warning: ${w}\n`);
        }
      }
    }
    return report;
  };

  const compileCapture = async (): Promise<CompiledStackCapture<TOutputs>> => {
    const compileResources: CapturedResource[] = [];
    const run: ActiveRun = {
      stack: name,
      phase: "compile",
      client: openClient(),
      providers: [],
      providersRefreshed: true,
      entries: [],
      seenIds: new Set<string>(),
      compileResources,
      orderCounter: 0,
      accumulatedPerHourUsd: 0,
    };
    const prev = currentRun;
    currentRun = run;
    let outputs: TOutputs;
    try {
      outputs = await define();
    } finally {
      currentRun = prev;
    }
    return {
      stack: name,
      state: options.state ?? {},
      resources: compileResources,
      outputs,
    };
  };

  return {
    name,
    diff: (opts) => execute("diff", opts),
    up: (opts) => execute("up", opts),
    down,
    runCli,
    [COMPILE_STACK_SYMBOL]: compileCapture,
  };
}
