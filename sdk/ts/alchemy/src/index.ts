/**
 * `@somewhere/alchemy` — Declarative TypeScript environment blueprints (`forge.env.ts`)
 * backed by `swd` Intents and atomic `ForgeAlchemyStateStore`.
 */
export {
  CONTRACT_VERSION,
  canonicalDigest,
  defaultDaemonSocket,
  sleepAbortable,
  SW_API_HEADER,
  SomewhereClient,
  SomewhereClientError,
  type ExecResult,
  type SomewhereClientOptions,
  type SomewhereOperation,
  type JournalSpendEntry,
  type JournalSpendReport,
  type JsonValue,
  type MachineRow,
  type ProviderViewRow,
} from "@somewhere/client";

export {
  defaultStateRoot,
  estimateMachineCost,
  formatCliError,
  reconcileResource,
  registerResourceHandler,
  resolveStateRoot,
  Stack,
  type Blueprint,
  type CapturedResource,
  type CompiledStackCapture,
  type EstimatedResourceCost,
  type PlanEntry,
  type ReconcileAction,
  type ResourceContext,
  type ResourceHandler,
  type StackCliOptions,
  type StackCostSummary,
  type StackOptions,
  type StackReport,
  type StackRunOptions,
  type StateOptions,
} from "./engine.ts";

export {
  compileRecipe,
  type CompileRecipeOptions,
  type ComputeNeed,
  type Recipe,
  type RecipeCommand,
  type RecipeNeeds,
  type RecipeReadyCheck,
  type RecipeStep,
  type ServiceNeed,
} from "./recipe.ts";

export {
  Somewhere,
  registerVpnDriver,
  waitForServiceHealth,
  type ExecOutput,
  type ExecProps,
  type FileOutput,
  type FileProps,
  type GrantOutput,
  type GrantProps,
  type MachineOutput,
  type MachineProps,
  type MachineRef,
  type ServiceOutput,
  type ServiceProps,
  type VpnDriverFactory,
  type VpnOutput,
  type VpnProps,
} from "./resources.ts";
