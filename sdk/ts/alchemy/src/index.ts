/**
 * `@somewhere/alchemy` — Declarative TypeScript environment blueprints (`forge.env.ts`)
 * backed by `swd` Intents and atomic `ForgeAlchemyStateStore`.
 */
export {
  CONTRACT_VERSION,
  defaultDaemonSocket,
  SW_API_HEADER,
  SomewhereClient,
  SomewhereClientError,
  type ExecResult,
  type SomewhereClientOptions,
  type SomewhereOperation,
  type JournalSpendEntry,
  type JournalSpendReport,
  type MachineRow,
  type ProviderViewRow,
} from "@somewhere/client";

export {
  defaultStateRoot,
  estimateMachineCost,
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
