/**
 * Typed role definitions for non-compute Forge provider roles (network, code,
 * tickets, registry). Network path role types and runtime live in `./network.ts`
 * matching `daemon/bundle/src/network_role.rs` and `testing/conformance/src/network.rs`.
 */
import type { JsonValue } from "./digest.ts";
import type { Destination, PackageMetadata, ReadContext, SetupContext } from "./types.ts";

export {
  buildIngressManifest,
  defineIngressProvider,
  INGRESS_VERBS_ALL,
  validateIngressDescribe,
  type IngressDescribe,
  type IngressExposeRequest,
  type IngressExposure,
  type IngressInstance,
  type IngressLookupResult,
  type IngressProviderApp,
  type IngressProviderSpec,
  type IngressRevokeRequest,
  type IngressRevokeResult,
  type IngressScope,
  type IngressVerb,
  type IngressVerifyRequest,
  type IngressVerifyResult,
} from "./ingress.ts";

export {
  buildNetworkManifest,
  carriesCovers,
  checkCarries,
  CONDITION_TYPES,
  DEFAULT_SCOPE,
  defineNetworkProvider,
  isConditionType,
  NETWORK_VERBS_ALL,
  reachClauses,
  RecordingGuestRunner,
  runNetworkConformance,
  validateNetworkDescribe,
  validateOffer,
  verifyFromGuest,
  writeNetworkManifest,
  type Carries,
  type ConditionClause,
  type GeneratedNetworkBundle,
  type GuestCallHandler,
  type GuestRunner,
  type GuestRunOutput,
  type NetworkCheckLine,
  type NetworkConformanceOptions,
  type NetworkConformanceReport,
  type NetworkDescribe,
  type NetworkEstablishRequest,
  type NetworkInstance,
  type NetworkLookupResult,
  type NetworkProviderApp,
  type NetworkProviderSpec,
  type NetworkReleaseRequest,
  type NetworkVerb,
  type NetworkVerifyRequest,
  type Offer,
  type OwnedResource,
  type RecordedGuestCall,
  type ServiceTarget,
  type VerifyRow,
} from "./network.ts";

export interface CodeInstance {
  observe(cx: ReadContext, query: Record<string, JsonValue>): Promise<Record<string, JsonValue>>;
}

export interface CodeProviderSpec<TConfig = Record<string, unknown>> {
  role: "code";
  kind: string;
  package?: Partial<PackageMetadata>;
  configSchema: Record<string, JsonValue>;
  destinations?: Destination[];
  configure(config: TConfig, setup: SetupContext): CodeInstance | Promise<CodeInstance>;
}

export interface TicketInstance {
  resolve(cx: ReadContext, reference: string): Promise<Record<string, JsonValue>>;
}

export interface TicketProviderSpec<TConfig = Record<string, unknown>> {
  role: "tickets";
  kind: string;
  package?: Partial<PackageMetadata>;
  configSchema: Record<string, JsonValue>;
  destinations?: Destination[];
  configure(config: TConfig, setup: SetupContext): TicketInstance | Promise<TicketInstance>;
}

export interface RegistryInstance {
  observe(cx: ReadContext, query: Record<string, JsonValue>): Promise<Record<string, JsonValue>>;
}

export interface RegistryProviderSpec<TConfig = Record<string, unknown>> {
  role: "registry";
  kind: string;
  package?: Partial<PackageMetadata>;
  configSchema: Record<string, JsonValue>;
  destinations?: Destination[];
  configure(config: TConfig, setup: SetupContext): RegistryInstance | Promise<RegistryInstance>;
}

export function defineCodeProvider<TConfig>(spec: CodeProviderSpec<TConfig>): CodeProviderSpec<TConfig> {
  return spec;
}

export function defineTicketProvider<TConfig>(spec: TicketProviderSpec<TConfig>): TicketProviderSpec<TConfig> {
  return spec;
}

export function defineRegistryProvider<TConfig>(spec: RegistryProviderSpec<TConfig>): RegistryProviderSpec<TConfig> {
  return spec;
}
