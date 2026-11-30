/**
 * Compiles any `@somewhere/alchemy` `Stack(...)` blueprint into a canonical
 * `forge_conditions::Recipe` JSON document (`core/conditions/src/model.rs`).
 */
import { dirname } from "node:path";
import type { JsonValue } from "../../provider-sdk/src/index.ts";
import {
  COMPILE_STACK_SYMBOL,
  type Blueprint,
} from "./engine.ts";
import {
  buildServiceCheckArgv,
  buildServiceStartScript,
  shellQuote,
  type ExecProps,
  type FileProps,
  type GrantProps,
  type MachineProps,
  type ServiceProps,
  type VpnProps,
} from "./resources.ts";

export interface RecipeCommand {
  argv: string[];
  stdin?: string;
}

export interface ComputeNeed {
  architecture?: string;
  memory_mib?: number;
  isolation?: string;
  base?: string;
}

export interface ServiceNeed {
  service: string;
  protocols: string[];
  dns: string;
}

export interface RecipeNeeds {
  compute: ComputeNeed;
  services: ServiceNeed[];
  destinations: string[];
}

export interface RecipeStep {
  name: string;
  class: "reconcilable_write" | "idempotent_write" | "non_replayable" | string;
  run: RecipeCommand;
  lookup?: RecipeCommand;
  restart_limit?: number;
  timeout?: string;
}

export interface RecipeReadyCheck {
  name: string;
  run: RecipeCommand;
}

export interface Recipe {
  recipe: string;
  version: 1;
  scope: string;
  capture: boolean;
  inputs: Record<string, JsonValue>;
  needs: RecipeNeeds;
  steps: RecipeStep[];
  ready: RecipeReadyCheck[];
  provides: string[];
}

export interface CompileRecipeOptions {
  /** Override recipe name (defaults to `blueprint.name`). */
  name?: string;
  /** Override `scope` field (defaults to `opts.context`, `state.context`, or `"default"`). */
  scope?: string;
  /** Context name associated with this compilation. */
  context?: string;
  /** Whether the recipe captures a reusable base snapshot. */
  capture?: boolean;
  /** Compute isolation kind (defaults to `"vm"` when a `Somewhere.Machine` is present). */
  isolation?: string;
  /** Additional input schema entries merged into `recipe.inputs`. */
  inputs?: Record<string, JsonValue>;
  /** Capabilities provided by the resulting environment. */
  provides?: string[];
  /** Optional VPN boundary check: `"none"` refuses any `Somewhere.Vpn` resource. */
  vpnMode?: "none" | "external" | "managed";
  /** Optional VPN profile boundary check when `vpnMode` is `"external"` or `"managed"`. */
  vpnProfile?: string;
}

function wrapCommand(
  argv: string[],
  cwd?: string,
  env?: Record<string, string>,
): string[] {
  const hasCwd = Boolean(cwd && cwd.trim().length > 0);
  const envEntries = Object.entries(env ?? {});
  if (!hasCwd && envEntries.length === 0) {
    return [...argv];
  }
  const parts: string[] = [];
  if (hasCwd) {
    parts.push(`cd ${shellQuote(cwd!)}`);
  }
  for (const [k, v] of envEntries) {
    parts.push(`export ${k}=${shellQuote(v)}`);
  }
  parts.push(`exec ${argv.map(shellQuote).join(" ")}`);
  return ["sh", "-lc", parts.join(" && ")];
}

function validateCompiledRecipe(recipe: Recipe): void {
  if (!recipe.recipe.trim() || recipe.version !== 1) {
    throw new Error("invalid recipe: requires a non-empty name and version == 1");
  }
  for (const step of recipe.steps) {
    if (step.class === "reconcilable_write" && !step.lookup) {
      throw new Error(
        `invalid recipe ${JSON.stringify(recipe.recipe)}: reconcilable_write step ${JSON.stringify(step.name)} must declare lookup`,
      );
    }
    if (step.run.argv.length === 0) {
      throw new Error(
        `invalid recipe ${JSON.stringify(recipe.recipe)}: step ${JSON.stringify(step.name)} run.argv must not be empty`,
      );
    }
    if (step.lookup && step.lookup.argv.length === 0) {
      throw new Error(
        `invalid recipe ${JSON.stringify(recipe.recipe)}: step ${JSON.stringify(step.name)} lookup.argv must not be empty`,
      );
    }
  }
  for (const check of recipe.ready) {
    if (check.run.argv.length === 0) {
      throw new Error(
        `invalid recipe ${JSON.stringify(recipe.recipe)}: ready check ${JSON.stringify(check.name)} run.argv must not be empty`,
      );
    }
  }
}

/**
 * Compiles any `Stack(...)` blueprint into a canonical `forge_conditions::Recipe` JSON object
 * without calling `swd` or mutating Alchemy state on disk.
 */
export async function compileRecipe(
  blueprint: Blueprint<unknown>,
  opts?: CompileRecipeOptions,
): Promise<Recipe> {
  const compileHook = blueprint[COMPILE_STACK_SYMBOL];
  if (typeof compileHook !== "function") {
    throw new Error(
      `blueprint ${JSON.stringify(blueprint.name)} was not created by Stack(...) and cannot be compiled into a Recipe`,
    );
  }

  const captured = await compileHook();
  const recipeName = (opts?.name ?? captured.stack).trim();
  const scope =
    (opts?.scope ?? opts?.context ?? captured.state.context)?.trim() || "default";

  const inputs: Record<string, JsonValue> = { ...(opts?.inputs ?? {}) };
  const compute: ComputeNeed = {};
  const services: ServiceNeed[] = [];
  const seenServices = new Set<string>();
  const destinations: string[] = [];
  const seenDestinations = new Set<string>();
  const steps: RecipeStep[] = [];
  const ready: RecipeReadyCheck[] = [];
  const provides = [...(opts?.provides ?? [])];

  for (const res of captured.resources) {
    switch (res.type) {
      case "Somewhere.Machine": {
        const props = res.props as MachineProps;
        compute.architecture = props.arch ?? "amd64";
        compute.memory_mib = props.memoryMiB ?? 4096;
        compute.isolation = opts?.isolation ?? "vm";
        if (props.base?.trim()) {
          compute.base = props.base.trim();
        }
        if (props.name && inputs.machine === undefined) {
          inputs.machine = { type: "string", default: props.name };
        }
        if (props.provider && inputs.provider === undefined) {
          inputs.provider = { type: "string", default: props.provider };
        }
        if (props.offline && inputs.offline === undefined) {
          inputs.offline = { type: "boolean", default: true };
        }
        break;
      }

      case "Somewhere.Vpn": {
        const props = res.props as VpnProps;
        if (opts?.vpnMode === "none") {
          throw new Error(
            `SW_CONTEXT_BOUNDARY_VIOLATION: context ${JSON.stringify(scope)} has vpn.mode=none and cannot compile blueprint ${JSON.stringify(recipeName)} requiring VPN profile ${JSON.stringify(props.profile)}`,
          );
        }
        if (opts?.vpnProfile?.trim() && opts.vpnProfile.trim() !== props.profile) {
          throw new Error(
            `SW_CONTEXT_BOUNDARY_VIOLATION: context ${JSON.stringify(scope)} allows VPN profile ${JSON.stringify(opts.vpnProfile.trim())}, not ${JSON.stringify(props.profile)}`,
          );
        }
        inputs.vpn_profile = { type: "string", default: props.profile };
        for (const host of props.verifyHosts ?? []) {
          if (!seenServices.has(host)) {
            seenServices.add(host);
            services.push({
              service: host,
              protocols: ["https"],
              dns: "private",
            });
          }
        }
        break;
      }

      case "Somewhere.Grant": {
        const props = res.props as GrantProps;
        if (!seenDestinations.has(props.service)) {
          seenDestinations.add(props.service);
          destinations.push(props.service);
        }
        break;
      }

      case "Somewhere.File": {
        const props = res.props as FileProps;
        const mode = props.mode ?? "0644";
        const parent = dirname(props.path);
        const cmd = `mkdir -p ${shellQuote(parent)} && cat > ${shellQuote(props.path)} && chmod ${shellQuote(mode)} ${shellQuote(props.path)}`;
        steps.push({
          name: res.id,
          class: "idempotent_write",
          run: {
            argv: ["sh", "-lc", cmd],
            stdin: props.content,
          },
        });
        break;
      }

      case "Somewhere.Exec": {
        const props = res.props as ExecProps;
        const runArgv = wrapCommand(props.run, props.cwd, props.env);
        if (props.check && props.check.length > 0) {
          steps.push({
            name: res.id,
            class: "reconcilable_write",
            lookup: { argv: wrapCommand(props.check, props.cwd, props.env) },
            run: { argv: runArgv },
          });
        } else {
          steps.push({
            name: res.id,
            class: "idempotent_write",
            run: { argv: runArgv },
          });
        }
        break;
      }

      case "Somewhere.Service": {
        const props = res.props as ServiceProps;
        const { name, startScript } = buildServiceStartScript(res.id, props);
        const checkArgv = buildServiceCheckArgv(props);
        const runArgv = wrapCommand(["sh", "-c", startScript], undefined, props.env);
        if (checkArgv) {
          steps.push({
            name: res.id,
            class: "reconcilable_write",
            lookup: { argv: checkArgv },
            run: { argv: runArgv },
          });
          ready.push({
            name,
            run: { argv: checkArgv },
          });
        } else {
          steps.push({
            name: res.id,
            class: "idempotent_write",
            run: { argv: runArgv },
          });
        }
        break;
      }
    }
  }

  const recipe: Recipe = {
    recipe: recipeName,
    version: 1,
    scope,
    capture: Boolean(opts?.capture),
    inputs,
    needs: {
      compute,
      services,
      destinations,
    },
    steps,
    ready,
    provides,
  };
  validateCompiledRecipe(recipe);
  return recipe;
}
