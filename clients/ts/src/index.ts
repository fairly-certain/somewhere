/**
 * `@somewhere/client`  — Shared typed daemon client, cancel-safe reactive
 * `Effect.Stream` cursor subscriptions, contiguous-prefix watermark tracker, tear-free
 * `Cursor`-aligned multi-View reads, and priority-boosted `Slot.suspend()` concurrency pooling.
 */
export { CONTRACT_VERSION } from "./generated.ts";
export type * from "./generated.ts";

export {
  BundleProtocol2Transport,
  cursorsEqual,
  DEFAULT_CONTEXT,
  defaultDaemonSocket,
  SW_API_HEADER,
  SW_CONTEXT_HEADER,
  SomewhereClientError,
  SomewhereClientError as SwdError,
  formatCursor,
  parseCursor,
  UnixSocketTransport,
  type BundleHostRpcSender,
  type BundleProtocol2TransportOptions,
  type SomewhereTransport,
  type ParsedCursor,
  type RawHttpResult,
  type TransportRequest,
  type TransportSseConnection,
  type TransportSseRequest,
} from "./transport.ts";

export {
  SuspendablePool,
  type ExecutionSlot,
  type PoolRunOptions,
  type SlotPriority,
} from "./slot.ts";

export {
  ContiguousCursorTracker,
  fullJitterBackoffMs,
  parseSseChunk,
  sleepAbortable,
  subscribeEvents,
  subscribeViewFeed,
  type BackoffOptions,
  type ContiguousWatermark,
  type SomewhereStreamEvent,
  type StreamConnectionStatus,
  type RawSseFrame,
  type SubscribeEventsOptions,
} from "./stream.ts";

export {
  canonicalDigest,
  canonicalizeValue,
  formatEconomicsSummary,
  selectPriceTier,
  type BillingModel,
  type DataJurisdiction,
  type DataLocality,
  type DataResidency,
  type EconomicsSource,
  type JsonValue,
  type PriceTier,
  type ProviderAllowance,
  type ProviderEconomics,
  type ProviderQuotas,
  type QuotaWindow,
} from "./digest.ts";

export {
  DEFAULT_HYDRATE_MAX_BYTES,
  SomewhereClient,
  parseOperationIdTimestampMs,
  type AlignedViewSpec,
  type AlignedViewsResult,
  type CallOptions,
  type ConditionRow,
  type DecisionAskRow,
  type EvidenceDocument,
  type ExecResult,
  type GetOperationOptions,
  type SomewhereClientOptions,
  type SomewhereOperation,
  type JournalSpendEntry,
  type JournalSpendReport,
  type MachineRow,
  type ProviderViewRow,
  type ViewPage,
} from "./client.ts";
