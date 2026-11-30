/**
 * TypeScript reference Forge compute provider driving `forge-testcloud` over the
 * Forge broker Unix socket via `@somewhere/provider-sdk`.
 *
 * Implements all eight compute verbs (`inventory`, `allocate`, `delete`, `start`,
 * `stop`, `run`, `capture`, `restore`, plus `retire` and readiness checks) and is
 * compiled to a single pinned binary via `bun build --compile`.
 */
import {
  admitRestoreInto,
  admitVerb,
  defineComputeProvider,
  FoundResult,
  NetError,
  OutcomeUnknown,
  Ran,
  Reason,
  Refusal,
  State,
  verbStartsFrom,
  type Action,
  type AllocateRequest,
  type AllocationReceipt,
  type Attempted,
  type CaptureReceipt,
  type CaptureRef,
  type ComputeInstance,
  type DeleteRequest,
  type EffectContext,
  type Found,
  type HttpResponse,
  type InventoryPage,
  type InventoryQuery,
  type JsonValue,
  type LifecycleAction,
  type LookupContext,
  type MachineState,
  type Net,
  type RanResult,
  type ReadContext,
  type ReadinessReading,
  type Resource,
  type RestoreRequest,
  type RunOutputWriter,
  type RunRequest,
  type Standing,
  type Target,
  type TransitionReceipt,
} from "../../../sdk/ts/provider-sdk/src/index.ts";

const DESTINATION = "testcloud";
const TESTCLOUD_BASE = "https://127.0.0.1:47101";
const INSTANCE_LABEL = "sw.instance";

interface CloudMachine {
  id: string;
  name: string;
  state: string;
  generation: number;
  labels?: Record<string, string>;
  created_at: string;
}

interface CloudCapture {
  id: string;
  machine: string;
  labels?: Record<string, string>;
  created_at: string;
}

interface CloudOperation {
  key: string;
  method: string;
  path: string;
  status: number;
  response: unknown;
  at: string;
}

interface CloudErrorBody {
  error?: string;
  message?: string;
  state?: string;
  revision?: number;
  reason?: string;
}

function mapState(raw: string): MachineState {
  if (raw === "running") return State.running();
  if (raw === "stopped") return State.stopped();
  return State.moving(raw);
}

function toResource(m: CloudMachine): Resource {
  return {
    id: m.id,
    name: m.name,
    external_id: m.id,
    generation: m.generation,
    state: mapState(m.state),
    platform: { os: "linux", arch: "amd64" },
    actions: ["start", "stop"],
  };
}

function parseErrorBody(res: HttpResponse): CloudErrorBody {
  try {
    return res.json<CloudErrorBody>();
  } catch {
    return { message: res.text() || `HTTP ${res.status}` };
  }
}

function isReplayed(res: HttpResponse): boolean {
  return res.header("idempotent-replayed") === "true";
}

class TestcloudInstance implements ComputeInstance {
  constructor(
    private readonly instanceId: string,
    private readonly net: Net,
  ) {}

  private instanceLabelQuery(): string {
    return `label=${encodeURIComponent(`${INSTANCE_LABEL}=${this.instanceId}`)}`;
  }

  private async fetchMachines(signal?: AbortSignal): Promise<{ revision: number; machines: CloudMachine[] }> {
    const res = await this.net.http(DESTINATION, {
      method: "GET",
      path: `/v1/machines?${this.instanceLabelQuery()}`,
      signal,
    });
    if (res.status === 401) {
      throw new Refusal(
        Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
        "testcloud rejected the bearer token (401 unauthorized)",
      ).withAction("inventory");
    }
    if (res.status !== 200) {
      const body = parseErrorBody(res);
      throw new Error(body.message ?? body.error ?? `HTTP ${res.status}`);
    }
    const data = res.json<{ revision: number; machines: CloudMachine[] }>();
    return { revision: data.revision, machines: data.machines ?? [] };
  }

  private async fetchCaptures(signal?: AbortSignal): Promise<{ revision: number; captures: CloudCapture[] }> {
    const res = await this.net.http(DESTINATION, {
      method: "GET",
      path: `/v1/captures?${this.instanceLabelQuery()}`,
      signal,
    });
    if (res.status === 401) {
      throw new Refusal(
        Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
        "testcloud rejected the bearer token (401 unauthorized)",
      );
    }
    if (res.status !== 200) {
      const body = parseErrorBody(res);
      throw new Error(body.message ?? body.error ?? `HTTP ${res.status}`);
    }
    const data = res.json<{ revision: number; captures: CloudCapture[] }>();
    return { revision: data.revision, captures: data.captures ?? [] };
  }

  private async fetchOperation(
    key: string,
    signal?: AbortSignal,
  ): Promise<{ found: true; op: CloudOperation } | { found: false; revision?: number }> {
    const res = await this.net.http(DESTINATION, {
      method: "GET",
      path: `/v1/operations/${encodeURIComponent(key)}`,
      signal,
    });
    if (res.status === 200) {
      return { found: true, op: res.json<CloudOperation>() };
    }
    if (res.status === 404) {
      const body = parseErrorBody(res);
      return { found: false, revision: body.revision };
    }
    if (res.status === 401) {
      throw new Refusal(
        Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
        "testcloud rejected the bearer token (401 unauthorized)",
      );
    }
    const body = parseErrorBody(res);
    throw new Error(body.message ?? body.error ?? `HTTP ${res.status}`);
  }

  private async sendWrite(
    action: Action,
    key: string,
    method: string,
    path: string,
    body?: unknown,
    signal?: AbortSignal,
  ): Promise<HttpResponse> {
    let res: HttpResponse;
    try {
      res = await this.net.http(DESTINATION, {
        method,
        path,
        headers: { "Idempotency-Key": key },
        json: body,
        signal,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new OutcomeUnknown(action, msg);
    }
    if (res.status === 401) {
      throw new Refusal(
        Reason.SW_PROVIDER_CREDENTIALS_EXPIRED,
        "testcloud rejected the bearer token (401 unauthorized)",
      ).withAction(action);
    }
    if (res.status === 403) {
      const errBody = parseErrorBody(res);
      const reason =
        errBody.reason === "SW_ACCESS_NOT_GRANTED" || errBody.reason === "SW_ACCESS_EXPIRED"
          ? Reason.SW_PROVIDER_CREDENTIALS_EXPIRED
          : Reason.SW_PROVIDER_FAILED;
      throw new Refusal(reason, errBody.message ?? `broker refused ${method} ${path} (403)`).withAction(action);
    }
    if (res.status === 422) {
      const errBody = parseErrorBody(res);
      if (errBody.error === "key_conflict") {
        throw new Refusal(
          Reason.SW_PROVIDER_KEY_CONFLICT,
          errBody.message ?? `idempotency key ${key} was already used for another write`,
        ).withAction(action);
      }
    }
    if (res.status >= 500) {
      const errBody = parseErrorBody(res);
      throw new OutcomeUnknown(
        action,
        errBody.message ?? `testcloud answered HTTP ${res.status}`,
      );
    }
    return res;
  }

  async list(cx: ReadContext, query: InventoryQuery): Promise<InventoryPage> {
    try {
      const { machines } = await this.fetchMachines(cx.signal);
      const filtered =
        query.names.length > 0
          ? machines.filter((m) => query.names.includes(m.name))
          : machines;
      return {
        resources: filtered.map(toResource),
        coverage: [
          {
            scope: "inventory",
            status: "checked",
            complete: true,
          },
        ],
      };
    } catch (err) {
      if (err instanceof Refusal && err.reason === Reason.SW_PROVIDER_CREDENTIALS_EXPIRED) {
        throw err;
      }
      const detail = err instanceof Error ? err.message : String(err);
      return {
        resources: [],
        coverage: [
          {
            scope: "inventory",
            status: "unavailable",
            complete: false,
            detail,
          },
        ],
      };
    }
  }

  async allocate(cx: EffectContext, request: AllocateRequest): Promise<AllocationReceipt> {
    const name = request.name ?? `m-${cx.key.slice(0, 12)}`;
    const labels: Record<string, string> = { [INSTANCE_LABEL]: this.instanceId };
    if (request.purpose) {
      labels["forge.purpose"] = request.purpose;
    }
    const res = await this.sendWrite(
      "create",
      cx.key,
      "POST",
      "/v1/machines",
      { name, labels },
      cx.signal,
    );
    if (res.status === 201 || res.status === 200) {
      const machine = res.json<CloudMachine>();
      return {
        action: "create",
        resource: toResource(machine),
        repeated: isReplayed(res),
        native: machine as unknown as JsonValue,
      };
    }
    const errBody = parseErrorBody(res);
    if (res.status === 409 && errBody.error === "name_taken") {
      throw new Refusal(Reason.SW_PROVIDER_RESOURCE_EXISTS, `${name} is already listed`)
        .withAction("create")
        .withResource(name)
        .withConstraint(verbStartsFrom("allocate"));
    }
    throw new Refusal(
      Reason.SW_PROVIDER_FAILED,
      errBody.message ?? `create ${name} failed with HTTP ${res.status}`,
    )
      .withAction("create")
      .withResource(name);
  }

  async delete(cx: EffectContext, request: DeleteRequest): Promise<AllocationReceipt> {
    // Check if this exact attempt already ran (on replay the machine is already gone from inventory).
    try {
      const prev = await this.fetchOperation(cx.key, cx.signal);
      if (prev.found) {
        if (prev.op.method !== "DELETE" || !prev.op.path.startsWith("/v1/machines/")) {
          throw new Refusal(
            Reason.SW_PROVIDER_KEY_CONFLICT,
            `idempotency key ${cx.key} was used for ${prev.op.method} ${prev.op.path}`,
          )
            .withAction("delete")
            .withResource(request.id);
        }
        if (prev.op.status === 200) {
          const machine = prev.op.response as CloudMachine;
          if (machine.id !== request.id) {
            throw new Refusal(
              Reason.SW_PROVIDER_KEY_CONFLICT,
              `idempotency key ${cx.key} deleted ${machine.id}, not ${request.id}`,
            )
              .withAction("delete")
              .withResource(request.id);
          }
          return {
            action: "delete",
            resource: toResource(machine),
            repeated: true,
            native: machine as unknown as JsonValue,
          };
        }
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("delete", err instanceof Error ? err.message : String(err));
    }

    let machines: CloudMachine[];
    try {
      machines = (await this.fetchMachines(cx.signal)).machines;
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("delete", err instanceof Error ? err.message : String(err));
    }
    const target = machines.find((m) => m.id === request.id);
    if (!target) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        `the instance lists no machine with ID ${request.id}`,
      )
        .withAction("delete")
        .withResource(request.id);
    }
    admitVerb("delete", target.name, { kind: "listed", state: mapState(target.state) });
    if (target.generation !== request.generation) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_CHANGED,
        `${target.name} is at generation ${target.generation}, not ${request.generation}`,
      )
        .withAction("delete")
        .withResource(target.name);
    }

    const res = await this.sendWrite(
      "delete",
      cx.key,
      "DELETE",
      `/v1/machines/${encodeURIComponent(target.name)}?generation=${request.generation}`,
      undefined,
      cx.signal,
    );
    if (res.status === 200) {
      const machine = res.json<CloudMachine>();
      return {
        action: "delete",
        resource: toResource(machine),
        repeated: isReplayed(res),
        native: machine as unknown as JsonValue,
      };
    }
    const errBody = parseErrorBody(res);
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, errBody.message ?? `${target.name} is absent`)
        .withAction("delete")
        .withResource(target.name);
    }
    if (res.status === 409 && errBody.error === "generation_changed") {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_CHANGED,
        errBody.message ?? `${target.name} generation changed`,
      )
        .withAction("delete")
        .withResource(target.name);
    }
    if (res.status === 409 && errBody.error === "machine_running") {
      admitVerb("delete", target.name, { kind: "listed", state: State.running() });
    }
    throw new Refusal(
      Reason.SW_PROVIDER_FAILED,
      errBody.message ?? `delete ${target.name} failed with HTTP ${res.status}`,
    )
      .withAction("delete")
      .withResource(target.name);
  }

  private async transition(
    action: LifecycleAction,
    cx: EffectContext,
    target: Target,
  ): Promise<TransitionReceipt> {
    // Check replay before enforcing pre-write state/generation checks.
    try {
      const prev = await this.fetchOperation(cx.key, cx.signal);
      if (prev.found && prev.op.status === 200) {
        const expectedPath = `/v1/machines/${encodeURIComponent(target.resource)}/${action}`;
        if (prev.op.method !== "POST" || prev.op.path !== expectedPath) {
          throw new Refusal(
            Reason.SW_PROVIDER_KEY_CONFLICT,
            `idempotency key ${cx.key} was used for ${prev.op.method} ${prev.op.path}`,
          )
            .withAction(action)
            .withResource(target.resource);
        }
        const payload = prev.op.response as { machine: CloudMachine; changed: boolean };
        return {
          action,
          resource: toResource(payload.machine),
          changed: payload.changed,
          repeated: true,
          native: payload as unknown as JsonValue,
        };
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown(action, err instanceof Error ? err.message : String(err));
    }

    let machines: CloudMachine[];
    try {
      machines = (await this.fetchMachines(cx.signal)).machines;
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown(action, err instanceof Error ? err.message : String(err));
    }
    const found = machines.find((m) => m.name === target.resource);
    const standing: Standing = found
      ? { kind: "listed", state: mapState(found.state) }
      : { kind: "unlisted" };
    admitVerb(action, target.resource, standing);
    if (found && target.generation !== undefined && found.generation !== target.generation) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_CHANGED,
        `${target.resource} is at generation ${found.generation}, not ${target.generation}`,
      )
        .withAction(action)
        .withResource(target.resource);
    }

    const res = await this.sendWrite(
      action,
      cx.key,
      "POST",
      `/v1/machines/${encodeURIComponent(target.resource)}/${action}`,
      undefined,
      cx.signal,
    );
    if (res.status === 200) {
      const payload = res.json<{ machine: CloudMachine; changed: boolean }>();
      return {
        action,
        resource: toResource(payload.machine),
        changed: payload.changed,
        repeated: isReplayed(res),
        native: payload as unknown as JsonValue,
      };
    }
    const errBody = parseErrorBody(res);
    if (res.status === 404) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        errBody.message ?? `the instance lists no machine ${target.resource}`,
      )
        .withAction(action)
        .withResource(target.resource);
    }
    throw new Refusal(
      Reason.SW_PROVIDER_FAILED,
      errBody.message ?? `${action} ${target.resource} failed with HTTP ${res.status}`,
    )
      .withAction(action)
      .withResource(target.resource);
  }

  async start(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    return await this.transition("start", cx, target);
  }

  async stop(cx: EffectContext, target: Target): Promise<TransitionReceipt> {
    return await this.transition("stop", cx, target);
  }

  async run(cx: EffectContext, request: RunRequest, output: RunOutputWriter): Promise<RanResult> {
    let machines: CloudMachine[];
    try {
      machines = (await this.fetchMachines(cx.signal)).machines;
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("exec", err instanceof Error ? err.message : String(err));
    }
    const found = machines.find((m) => m.name === request.machine);
    if (!found) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        `the instance lists no machine ${request.machine}`,
      )
        .withAction("exec")
        .withResource(request.machine);
    }
    const state = mapState(found.state);
    if (state.kind !== "running") {
      return Ran.notRunning(state);
    }

    const dir = request.dir === "home" ? "" : request.dir.under_home;
    const timeoutSeconds = Math.max(1, Math.ceil(request.timeoutMs / 1000));
    const res = await this.sendWrite(
      "exec",
      cx.key,
      "POST",
      `/v1/machines/${encodeURIComponent(request.machine)}/run`,
      { argv: request.argv, dir, timeout_seconds: timeoutSeconds },
      cx.signal,
    );
    if (res.status === 409) {
      const errBody = parseErrorBody(res);
      if (errBody.error === "not_running") {
        return Ran.notRunning(mapState(errBody.state ?? "stopped"));
      }
    }
    if (res.status === 404) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        `the instance lists no machine ${request.machine}`,
      )
        .withAction("exec")
        .withResource(request.machine);
    }
    if (res.status !== 200) {
      const errBody = parseErrorBody(res);
      throw new OutcomeUnknown("exec", errBody.message ?? `run failed with HTTP ${res.status}`);
    }
    const ran = res.json<{ status: number; stdout?: string; stderr?: string }>();
    if (ran.stdout) await output.stdout(ran.stdout);
    if (ran.stderr) await output.stderr(ran.stderr);
    return Ran.exited(ran.status);
  }

  async capture(cx: EffectContext, target: Target): Promise<CaptureReceipt> {
    let machines: CloudMachine[];
    try {
      machines = (await this.fetchMachines(cx.signal)).machines;
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("checkpoint", err instanceof Error ? err.message : String(err));
    }
    const found = machines.find((m) => m.name === target.resource);
    const standing: Standing = found
      ? { kind: "listed", state: mapState(found.state) }
      : { kind: "unlisted" };
    admitVerb("capture", target.resource, standing);
    if (found && target.generation !== undefined && found.generation !== target.generation) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_CHANGED,
        `${target.resource} is at generation ${found.generation}, not ${target.generation}`,
      )
        .withAction("checkpoint")
        .withResource(target.resource);
    }

    const res = await this.sendWrite(
      "checkpoint",
      cx.key,
      "POST",
      `/v1/machines/${encodeURIComponent(target.resource)}/captures`,
      undefined,
      cx.signal,
    );
    if (res.status === 201 || res.status === 200) {
      const cap = res.json<CloudCapture>();
      return {
        action: "checkpoint",
        capture: cap.id,
        resource: toResource(found!),
        repeated: isReplayed(res),
        native: cap as unknown as JsonValue,
      };
    }
    const errBody = parseErrorBody(res);
    if (res.status === 409 && errBody.error === "machine_running") {
      admitVerb("capture", target.resource, { kind: "listed", state: State.running() });
    }
    if (res.status === 404) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        errBody.message ?? `the instance lists no machine ${target.resource}`,
      )
        .withAction("checkpoint")
        .withResource(target.resource);
    }
    throw new Refusal(
      Reason.SW_PROVIDER_FAILED,
      errBody.message ?? `capture ${target.resource} failed with HTTP ${res.status}`,
    )
      .withAction("checkpoint")
      .withResource(target.resource);
  }

  async restore(cx: EffectContext, request: RestoreRequest): Promise<CaptureReceipt> {
    // Check replay first so a retried restore succeeds even if target state already moved.
    try {
      const prev = await this.fetchOperation(cx.key, cx.signal);
      if (prev.found && (prev.op.status === 200 || prev.op.status === 201)) {
        const expectedPath = `/v1/captures/${encodeURIComponent(request.capture)}/restore`;
        if (prev.op.method !== "POST" || prev.op.path !== expectedPath) {
          throw new Refusal(
            Reason.SW_PROVIDER_KEY_CONFLICT,
            `idempotency key ${cx.key} was used for ${prev.op.method} ${prev.op.path}`,
          ).withAction("restore");
        }
        const machine = prev.op.response as CloudMachine;
        return {
          action: "restore",
          capture: request.capture,
          resource: toResource(machine),
          repeated: true,
          native: machine as unknown as JsonValue,
        };
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("restore", err instanceof Error ? err.message : String(err));
    }

    let captures: CloudCapture[];
    let machines: CloudMachine[];
    try {
      captures = (await this.fetchCaptures(cx.signal)).captures;
      machines = (await this.fetchMachines(cx.signal)).machines;
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("restore", err instanceof Error ? err.message : String(err));
    }

    if (!captures.some((c) => c.id === request.capture)) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        `the instance holds no capture ${request.capture}`,
      )
        .withAction("restore")
        .withResource(request.capture);
    }

    if ("new" in request.into) {
      const targetName = request.into.new.name;
      const existing = machines.find((m) => m.name === targetName);
      admitRestoreInto(
        request.into,
        existing ? { kind: "listed", state: mapState(existing.state) } : { kind: "unlisted" },
      );
      const res = await this.sendWrite(
        "restore",
        cx.key,
        "POST",
        `/v1/captures/${encodeURIComponent(request.capture)}/restore`,
        { name: targetName, labels: { [INSTANCE_LABEL]: this.instanceId } },
        cx.signal,
      );
      if (res.status === 201 || res.status === 200) {
        const machine = res.json<CloudMachine>();
        return {
          action: "restore",
          capture: request.capture,
          resource: toResource(machine),
          repeated: isReplayed(res),
          native: machine as unknown as JsonValue,
        };
      }
      const errBody = parseErrorBody(res);
      if (res.status === 409 && errBody.error === "name_taken") {
        throw new Refusal(Reason.SW_PROVIDER_RESOURCE_EXISTS, `${targetName} is already listed`)
          .withAction("restore")
          .withResource(targetName)
          .withConstraint(verbStartsFrom("restore"));
      }
      if (res.status === 404) {
        throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, errBody.message ?? `capture ${request.capture} absent`)
          .withAction("restore")
          .withResource(request.capture);
      }
      throw new Refusal(
        Reason.SW_PROVIDER_FAILED,
        errBody.message ?? `restore ${request.capture} failed with HTTP ${res.status}`,
      ).withAction("restore");
    }

    // Restore in place.
    const { resource: targetName, generation } = request.into.in_place;
    const existing = machines.find((m) => m.name === targetName);
    admitRestoreInto(
      request.into,
      existing ? { kind: "listed", state: mapState(existing.state) } : { kind: "unlisted" },
    );
    if (existing && existing.generation !== generation) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_CHANGED,
        `${targetName} is at generation ${existing.generation}, not ${generation}`,
      )
        .withAction("restore")
        .withResource(targetName);
    }

    const res = await this.sendWrite(
      "restore",
      cx.key,
      "POST",
      `/v1/captures/${encodeURIComponent(request.capture)}/restore`,
      { name: targetName, in_place: true, generation },
      cx.signal,
    );
    if (res.status === 200 || res.status === 201) {
      const machine = res.json<CloudMachine>();
      return {
        action: "restore",
        capture: request.capture,
        resource: toResource(machine),
        repeated: isReplayed(res),
        native: machine as unknown as JsonValue,
      };
    }
    const errBody = parseErrorBody(res);
    if (res.status === 409 && errBody.error === "generation_changed") {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_CHANGED, errBody.message ?? `${targetName} generation changed`)
        .withAction("restore")
        .withResource(targetName);
    }
    if (res.status === 409 && errBody.error === "machine_running") {
      admitRestoreInto(request.into, { kind: "listed", state: State.running() });
    }
    if (res.status === 404) {
      throw new Refusal(Reason.SW_PROVIDER_TARGET_ABSENT, errBody.message ?? "target absent")
        .withAction("restore")
        .withResource(targetName);
    }
    throw new Refusal(
      Reason.SW_PROVIDER_FAILED,
      errBody.message ?? `restore in place failed with HTTP ${res.status}`,
    ).withAction("restore");
  }

  async retire(cx: EffectContext, ref: CaptureRef): Promise<CaptureReceipt> {
    const fallbackResource = async (): Promise<Resource> => {
      try {
        const { machines } = await this.fetchMachines(cx.signal);
        const found = machines.find((m) => m.name === ref.resource);
        if (found) return toResource(found);
      } catch {
        // Machine may already have been deleted; keep synthetic receipt shape.
      }
      return {
        id: ref.resource,
        name: ref.resource,
        generation: 0,
        state: State.stopped(),
        platform: { os: "linux", arch: "amd64" },
        actions: ["start", "stop"],
      };
    };

    try {
      const prev = await this.fetchOperation(cx.key, cx.signal);
      if (prev.found && prev.op.status === 200) {
        const expectedPath = `/v1/captures/${encodeURIComponent(ref.capture)}`;
        if (prev.op.method !== "DELETE" || prev.op.path !== expectedPath) {
          throw new Refusal(
            Reason.SW_PROVIDER_KEY_CONFLICT,
            `idempotency key ${cx.key} was used for ${prev.op.method} ${prev.op.path}`,
          )
            .withAction("retire")
            .withResource(ref.capture);
        }
        const cap = prev.op.response as CloudCapture;
        return {
          action: "retire",
          capture: cap.id,
          resource: await fallbackResource(),
          repeated: true,
          native: cap as unknown as JsonValue,
        };
      }
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("retire", err instanceof Error ? err.message : String(err));
    }

    let captures: CloudCapture[];
    try {
      captures = (await this.fetchCaptures(cx.signal)).captures;
    } catch (err) {
      if (err instanceof Refusal) throw err;
      throw new OutcomeUnknown("retire", err instanceof Error ? err.message : String(err));
    }
    if (!captures.some((c) => c.id === ref.capture)) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        `the instance holds no capture ${ref.capture}`,
      )
        .withAction("retire")
        .withResource(ref.capture);
    }

    const res = await this.sendWrite(
      "retire",
      cx.key,
      "DELETE",
      `/v1/captures/${encodeURIComponent(ref.capture)}`,
      undefined,
      cx.signal,
    );
    if (res.status === 200) {
      const cap = res.json<CloudCapture>();
      return {
        action: "retire",
        capture: cap.id,
        resource: await fallbackResource(),
        repeated: isReplayed(res),
        native: cap as unknown as JsonValue,
      };
    }
    const errBody = parseErrorBody(res);
    if (res.status === 404) {
      throw new Refusal(
        Reason.SW_PROVIDER_TARGET_ABSENT,
        errBody.message ?? `the instance holds no capture ${ref.capture}`,
      )
        .withAction("retire")
        .withResource(ref.capture);
    }
    throw new Refusal(
      Reason.SW_PROVIDER_FAILED,
      errBody.message ?? `retire ${ref.capture} failed with HTTP ${res.status}`,
    )
      .withAction("retire")
      .withResource(ref.capture);
  }

  async lookup(cx: LookupContext, attempted: Attempted): Promise<Found> {
    let result: { found: true; op: CloudOperation } | { found: false; revision?: number };
    try {
      result = await this.fetchOperation(cx.key, cx.signal);
    } catch (err) {
      const why = err instanceof Error ? err.message : String(err);
      return FoundResult.unknown(`could not read testcloud operation ${cx.key}: ${why}`);
    }

    if (!result.found) {
      if (attempted.verb === "run") {
        return FoundResult.unknown(
          `testcloud holds no write under key ${cx.key}; a command is never re-run from lookup`,
        );
      }
      const rev = result.revision ?? 0;
      return FoundResult.absent(
        `testcloud at revision ${rev} holds no write under key ${cx.key}`,
      );
    }

    const op = result.op;
    if (op.status >= 400) {
      if (attempted.verb === "run") {
        return FoundResult.unknown(`testcloud refused run under key ${cx.key} with HTTP ${op.status}`);
      }
      return FoundResult.absent(
        `testcloud refused ${op.method} ${op.path} with HTTP ${op.status} under key ${cx.key}`,
      );
    }

    switch (attempted.verb) {
      case "allocate": {
        const machine = op.response as CloudMachine;
        return FoundResult.completedAllocated({
          action: "create",
          resource: toResource(machine),
          repeated: true,
          native: machine as unknown as JsonValue,
        });
      }
      case "delete": {
        const machine = op.response as CloudMachine;
        return FoundResult.completedAllocated({
          action: "delete",
          resource: toResource(machine),
          repeated: true,
          native: machine as unknown as JsonValue,
        });
      }
      case "start":
      case "stop": {
        const payload = op.response as { machine: CloudMachine; changed: boolean };
        return FoundResult.completedMoved({
          action: attempted.verb,
          resource: toResource(payload.machine),
          changed: payload.changed,
          repeated: true,
          native: payload as unknown as JsonValue,
        });
      }
      case "run": {
        const ran = op.response as { status: number; stdout?: string; stderr?: string };
        return FoundResult.completedReceipt({
          provider: this.instanceId,
          native: ran as unknown as JsonValue,
          output: { status: ran.status },
          summary: `exec ${attempted.request.machine} exited ${ran.status}`,
        });
      }
      case "capture": {
        const cap = op.response as CloudCapture;
        let resource: Resource = {
          id: cap.machine,
          name: cap.machine,
          generation: 0,
          state: State.stopped(),
          platform: { os: "linux", arch: "amd64" },
          actions: ["start", "stop"],
        };
        try {
          const { machines } = await this.fetchMachines(cx.signal);
          const found = machines.find((m) => m.name === cap.machine);
          if (found) resource = toResource(found);
        } catch {
          // Best-effort enrichment of the captured machine.
        }
        return FoundResult.completedCaptured({
          action: "checkpoint",
          capture: cap.id,
          resource,
          repeated: true,
          native: cap as unknown as JsonValue,
        });
      }
      case "restore": {
        const machine = op.response as CloudMachine;
        return FoundResult.completedCaptured({
          action: "restore",
          capture: attempted.request.capture,
          resource: toResource(machine),
          repeated: true,
          native: machine as unknown as JsonValue,
        });
      }
      case "retire": {
        const cap = op.response as CloudCapture;
        return FoundResult.completedCaptured({
          action: "retire",
          capture: cap.id,
          resource: {
            id: attempted.request.resource,
            name: attempted.request.resource,
            generation: 0,
            state: State.stopped(),
            platform: { os: "linux", arch: "amd64" },
            actions: ["start", "stop"],
          },
          repeated: true,
          native: cap as unknown as JsonValue,
        });
      }
    }
  }

  async checkReady(step: string): Promise<ReadinessReading> {
    if (step !== "api") {
      throw new Refusal(
        Reason.SW_PROVIDER_ACTION_UNSUPPORTED,
        `testcloud has no readiness step ${step}`,
      );
    }
    try {
      const { revision } = await this.fetchMachines();
      return {
        holds: true,
        detail: `forge-testcloud answered at revision ${revision}`,
      };
    } catch (err) {
      const detail = err instanceof NetError || err instanceof Error ? err.message : String(err);
      return {
        holds: false,
        detail,
        fix: "Start forge-testcloud and ensure SOMEWHERE_TESTCLOUD_TOKEN is configured for the testcloud account.",
      };
    }
  }
}

const provider = defineComputeProvider({
  kind: "testcloud",
  package: {
    bundle: "sw-kind-testcloud",
    version: "0.1.0",
    publisher: "forge",
  },
  verbs: ["inventory", "allocate", "delete", "start", "stop", "run", "capture", "restore"],
  configSchema: {
    type: "object",
    additionalProperties: false,
    properties: {},
  },
  describe: {
    constraints: {
      architectures: ["amd64"],
      isolation: "container",
      persistence: "persistent",
      allocation: "allocate",
    },
    destinations: [
      {
        kind: "https",
        name: DESTINATION,
        base: TESTCLOUD_BASE,
        account: "SOMEWHERE_TESTCLOUD_TOKEN",
        credential: { kind: "bearer" },
      },
    ],
    ready: ["api"],
    sealed: {
      pointers: ["/id"],
      pattern: "^c-[0-9]+$",
    },
    inFlight: 4,
  },
  configure(_config, setup) {
    return new TestcloudInstance(setup.instance, setup.net);
  },
});

await provider.runMain();
