/**
 * Cancel-safe reactive `Effect.Stream` cursor subscriptions and Contiguous-Prefix
 * Watermark Tracker (Core Invariant Laws 7 & 8).
 *
 * - Subscribes to `/v1/events?after=<cursor>` and View feeds with full-jitter reconnect
 *   backoff and graceful `Follow::Behind` (`410` / SSE `resnapshot` frame) handling.
 * - `ContiguousCursorTracker` advances the acknowledged watermark strictly through
 *   `min(open_seqs) - 1` (never skipping open or failed sequences across debounced/grouped
 *   windows) and persists checkpoints exclusively through a `swd`-backed callback
 *   (zero local `FileCursorStore` or SQLite files).
 */
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Queue from "effect/Queue";
import * as Stream from "effect/Stream";
import {
  SomewhereClientError,
  formatCursor,
  parseCursor,
  type SomewhereTransport,
  type ParsedCursor,
} from "./transport.ts";

export interface BackoffOptions {
  readonly baseDelayMs?: number;
  readonly maxDelayMs?: number;
  readonly rng?: () => number;
}

/** Full-jitter exponential backoff (`[0, min(maxDelayMs, baseDelayMs * 2^attempt)]`). */
export function fullJitterBackoffMs(attempt: number, opts?: BackoffOptions): number {
  const base = opts?.baseDelayMs ?? 100;
  const max = opts?.maxDelayMs ?? 15_000;
  const rng = opts?.rng ?? Math.random;
  const exp = Math.min(max, base * 2 ** Math.max(0, Math.min(attempt, 30)));
  const r = Math.min(1, Math.max(0, rng()));
  return Math.floor(r * exp);
}

export interface RawSseFrame {
  readonly id?: string;
  readonly event?: string;
  readonly data: string;
}

/** Incremental SSE frame decoder matching `daemon/transport/src/stream.rs`. */
export function parseSseChunk(
  carry: string,
  chunk: string,
): { frames: RawSseFrame[]; rest: string } {
  const normalized = (carry + chunk).replace(/\r\n/g, "\n");
  const blocks = normalized.split("\n\n");
  const rest = blocks.pop() ?? "";
  const frames: RawSseFrame[] = [];

  for (const block of blocks) {
    if (!block.trim()) continue;
    let id: string | undefined;
    let event: string | undefined;
    const dataLines: string[] = [];
    for (const rawLine of block.split("\n")) {
      if (!rawLine || rawLine.startsWith(":")) continue; // comment / keep-alive
      const colon = rawLine.indexOf(":");
      const field = colon === -1 ? rawLine : rawLine.slice(0, colon);
      let value = colon === -1 ? "" : rawLine.slice(colon + 1);
      if (value.startsWith(" ")) value = value.slice(1);
      if (field === "id") id = value;
      else if (field === "event") event = value;
      else if (field === "data") dataLines.push(value);
    }
    if (dataLines.length === 0 && !event && !id) continue;
    frames.push({ id, event, data: dataLines.join("\n") });
  }

  return { frames, rest };
}

export interface ContiguousWatermark {
  readonly seq: number;
  readonly cursor?: string;
  readonly minOpenSeq?: number;
  readonly openCount: number;
  readonly failedCount: number;
}

type TrackedSeqState = "open" | "completed" | "failed";

/**
 * Enforces Law 7: contiguous-prefix late-commit cursor acknowledgement.
 *
 * When events arrive concurrently or inside `debounce` / `groupByKey` windows — including
 * sparse context-filtered or view-filtered SSE streams where global `entries.seq` has gaps
 * (e.g. `10 -> 12 -> 15 -> 20`):
 * - `open(seq)` records a delivered `seq` as in-flight.
 * - `complete(seq)` marks `seq` committed and advances `ackedSeq` through the longest
 *   contiguous prefix of **delivered** completed sequences strictly less than
 *   `min(open_seqs ∪ failed_seqs)` (or the highest delivered completed sequence when
 *   `open_seqs ∪ failed_seqs` is empty), pruning acknowledged entries from memory.
 * - Example: if `ackedSeq = 10`, delivered `[12, 15, 20]` are open, and `complete(15)` and
 *   `complete(20)` fire first, `checkpointWatermark().seq` remains `10` (never skipping open
 *   `12`). Once `complete(12)` commits, `checkpointWatermark().seq` jumps directly to `20`.
 */
export class ContiguousCursorTracker {
  private authority?: string;
  private epoch?: number;
  private ackedSeq: number;
  private lastPersistedSeq: number;
  private readonly tracked = new Map<number, TrackedSeqState>();

  constructor(initial?: string | { authority?: string; epoch?: number; seq?: number }) {
    if (typeof initial === "string") {
      const parsed = parseCursor(initial);
      if (!parsed) {
        throw new SomewhereClientError(
          "SW_CURSOR_INVALID",
          `invalid initial cursor ${JSON.stringify(initial)}; expected authority:epoch:seq`,
        );
      }
      this.authority = parsed.authority;
      this.epoch = parsed.epoch;
      this.ackedSeq = parsed.seq;
      this.lastPersistedSeq = parsed.seq;
    } else {
      this.authority = initial?.authority;
      this.epoch = initial?.epoch;
      this.ackedSeq = initial?.seq ?? 0;
      this.lastPersistedSeq = this.ackedSeq;
    }
  }

  private adoptCursorMeta(cursor?: ParsedCursor | string): void {
    if (!cursor) return;
    const parsed = typeof cursor === "string" ? parseCursor(cursor) : cursor;
    if (!parsed) return;
    if (this.authority === undefined && this.epoch === undefined) {
      this.authority = parsed.authority;
      this.epoch = parsed.epoch;
      return;
    }
    if (this.authority !== parsed.authority || this.epoch !== parsed.epoch) {
      throw new SomewhereClientError(
        "SW_CURSOR_EPOCH_CHANGED",
        `cursor moved from ${this.authority}:${this.epoch} to ${parsed.authority}:${parsed.epoch}; call reset() on resnapshot`,
      );
    }
  }

  /** Number of unacknowledged delivered sequences currently tracked in memory. */
  get pendingCount(): number {
    return this.tracked.size;
  }

  /** Marks `seq` as open (in-flight inside a processing window). */
  open(seq: number, cursor?: ParsedCursor | string): void {
    if (!Number.isSafeInteger(seq) || seq < 0) {
      throw new RangeError(`sequence must be a non-negative safe integer, got ${seq}`);
    }
    this.adoptCursorMeta(cursor);
    if (seq <= this.ackedSeq) return;
    this.tracked.set(seq, "open");
  }

  /** Marks `seq` as durably committed and advances the contiguous delivered watermark if unblocked. */
  complete(seq: number, cursor?: ParsedCursor | string): number {
    if (!Number.isSafeInteger(seq) || seq < 0) {
      throw new RangeError(`sequence must be a non-negative safe integer, got ${seq}`);
    }
    this.adoptCursorMeta(cursor);
    if (seq <= this.ackedSeq) {
      this.tracked.delete(seq);
      return this.ackedSeq;
    }
    this.tracked.set(seq, "completed");
    this.advanceContiguous();
    return this.ackedSeq;
  }

  /**
   * Marks `seq` as failed/uncommitted so the watermark stays pinned strictly below `seq`
   * (`<= seq - 1`) until retried/completed or reset via resnapshot.
   */
  fail(seq: number): number {
    if (!Number.isSafeInteger(seq) || seq < 0) {
      throw new RangeError(`sequence must be a non-negative safe integer, got ${seq}`);
    }
    if (seq <= this.ackedSeq) {
      this.tracked.delete(seq);
      return this.ackedSeq;
    }
    this.tracked.set(seq, "failed");
    return this.ackedSeq;
  }

  /** Resets tracker state after a `Follow::Behind` resnapshot to a new cursor/epoch. */
  reset(cursor: ParsedCursor | string): void {
    const parsed = typeof cursor === "string" ? parseCursor(cursor) : cursor;
    if (!parsed) {
      throw new SomewhereClientError(
        "SW_CURSOR_INVALID",
        `cannot reset tracker to invalid cursor ${JSON.stringify(cursor)}`,
      );
    }
    this.authority = parsed.authority;
    this.epoch = parsed.epoch;
    this.ackedSeq = parsed.seq;
    this.lastPersistedSeq = parsed.seq;
    this.tracked.clear();
  }

  private advanceContiguous(): void {
    const barrier = this.minBlockingSeq();
    let maxAcked = this.ackedSeq;
    for (const [seq, state] of this.tracked) {
      if (state === "completed" && (barrier === undefined || seq < barrier)) {
        if (seq > maxAcked) maxAcked = seq;
        this.tracked.delete(seq);
      }
    }
    this.ackedSeq = maxAcked;
  }

  private minBlockingSeq(): number | undefined {
    let min: number | undefined;
    for (const [seq, state] of this.tracked) {
      if (state === "open" || state === "failed") {
        if (min === undefined || seq < min) min = seq;
      }
    }
    return min;
  }

  /** Returns the current safe contiguous-prefix watermark (`<= min(open_seqs ∪ failed_seqs) - 1`). */
  checkpointWatermark(): ContiguousWatermark {
    let minOpen: number | undefined;
    let openCount = 0;
    let failedCount = 0;
    for (const [seq, state] of this.tracked) {
      if (state === "open") {
        openCount += 1;
        if (minOpen === undefined || seq < minOpen) minOpen = seq;
      } else if (state === "failed") {
        failedCount += 1;
        if (minOpen === undefined || seq < minOpen) minOpen = seq;
      }
    }
    const safeSeq = minOpen !== undefined ? Math.min(this.ackedSeq, minOpen - 1) : this.ackedSeq;
    const cursor =
      this.authority !== undefined && this.epoch !== undefined
        ? formatCursor(this.authority, this.epoch, safeSeq)
        : undefined;
    return {
      seq: safeSeq,
      cursor,
      minOpenSeq: minOpen,
      openCount,
      failedCount,
    };
  }

  /**
   * Persists the contiguous watermark via a `swd`-backed callback ONLY if it strictly
   * advanced past the last persisted sequence.
   */
  async commitCheckpoint(
    persist: (cursor: string, seq: number) => Promise<void>,
  ): Promise<{ persisted: boolean; seq: number; cursor?: string }> {
    const wm = this.checkpointWatermark();
    if (wm.seq <= this.lastPersistedSeq) {
      return { persisted: false, seq: wm.seq, cursor: wm.cursor };
    }
    const cursorText = wm.cursor ?? String(wm.seq);
    await persist(cursorText, wm.seq);
    this.lastPersistedSeq = wm.seq;
    return { persisted: true, seq: wm.seq, cursor: cursorText };
  }
}

export type SomewhereStreamEvent =
  | {
      readonly kind: "entry";
      readonly cursor: string;
      readonly parsedCursor?: ParsedCursor;
      readonly event: string;
      readonly data: unknown;
    }
  | {
      readonly kind: "resnapshot";
      readonly cursor: string;
      readonly parsedCursor?: ParsedCursor;
      readonly view: string;
      readonly budget?: { rows?: number; bytes?: number };
      readonly reason: "frame" | "http_410";
    };

export interface StreamConnectionStatus {
  readonly state: "connected" | "reconnecting" | "disconnected";
  readonly attempt?: number;
  readonly delayMs?: number;
  readonly error?: unknown;
}

export interface SubscribeEventsOptions {
  readonly after?: string;
  readonly view?: string;
  readonly context?: string;
  readonly maxReconnects?: number;
  readonly backoff?: BackoffOptions;
  /** Optional resnapshot callback invoked when `Follow::Behind` (`410` or resnapshot frame) occurs. */
  readonly onResnapshot?: (event: Extract<SomewhereStreamEvent, { kind: "resnapshot" }>) => void | Promise<void>;
  /**
   * Optional connection lifecycle callback for coyote-time UI indicators (`connected`,
   * `reconnecting` with attempt/delay/error, and `disconnected`).
   */
  readonly onStatus?: (status: StreamConnectionStatus) => void;
  /** Stop cleanly when the transport closes with EOF instead of reconnecting (useful in tests / batch replays). */
  readonly stopOnEof?: boolean;
}

export function sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted || ms <= 0) return Promise.resolve();
  return new Promise<void>((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function buildEventsPath(after?: string, view?: string): string {
  const qs = new URLSearchParams();
  if (after) qs.set("after", after);
  if (view) qs.set("view", view);
  const encoded = qs.toString();
  return encoded ? `/v1/events?${encoded}` : "/v1/events";
}

function parseJsonSafe(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

/**
 * Cancel-safe reactive `Effect.Stream` over `swd`'s `/v1/events?after=<cursor>` feed.
 *
 * - Reconnects on transient drops with full-jitter exponential backoff.
 * - Handles `Follow::Behind` (`HTTP 410` or SSE `event: resnapshot`) by emitting a
 *   `resnapshot` event, advancing the resume cursor, and continuing cleanly.
 * - Interrupting the fiber or closing the stream scope immediately aborts the socket.
 */
export function subscribeEvents(
  transport: SomewhereTransport,
  opts?: SubscribeEventsOptions,
): Stream.Stream<SomewhereStreamEvent, SomewhereClientError> {
  const maxReconnects = opts?.maxReconnects ?? Number.POSITIVE_INFINITY;

  return Stream.callback<SomewhereStreamEvent, SomewhereClientError>((queue) =>
    Effect.gen(function* () {
      const ac = new AbortController();
      const signal = ac.signal;
      let activeClose: (() => void) | undefined;
      let disconnectedEmitted = false;
      const emitDisconnected = (extra?: { attempt?: number; error?: unknown }) => {
        if (disconnectedEmitted) return;
        disconnectedEmitted = true;
        opts?.onStatus?.({
          state: "disconnected",
          ...(extra?.attempt !== undefined ? { attempt: extra.attempt } : {}),
          ...(extra?.error !== undefined ? { error: extra.error } : {}),
        });
      };

      yield* Effect.addFinalizer(() =>
        Effect.sync(() => {
          ac.abort();
          activeClose?.();
          activeClose = undefined;
          emitDisconnected();
        }),
      );

      void (async () => {
        let cursor = opts?.after;
        let reconnectAttempt = 0;

        try {
          while (!signal.aborted) {
            const path = buildEventsPath(cursor, opts?.view);
            let conn;
            try {
              conn = await transport.openSseStream({
                path,
                context: opts?.context,
                signal,
              });
            } catch (err) {
              if (signal.aborted) break;
              if (reconnectAttempt >= maxReconnects) {
                const failure =
                  err instanceof SomewhereClientError
                    ? err
                    : new SomewhereClientError("SW_STREAM_FAILED", String(err), { cause: err });
                emitDisconnected({ attempt: reconnectAttempt, error: failure });
                throw failure;
              }
              const delay = fullJitterBackoffMs(reconnectAttempt++, opts?.backoff);
              opts?.onStatus?.({
                state: "reconnecting",
                attempt: reconnectAttempt,
                delayMs: delay,
                error: err,
              });
              await sleepAbortable(delay, signal);
              continue;
            }

            activeClose = () => conn.close();

            if (conn.status === 410) {
              conn.close();
              activeClose = undefined;
              const parsed = conn.bodyText
                ? (parseJsonSafe(conn.bodyText) as Record<string, unknown>)
                : {};
              const nextCursor =
                typeof parsed?.cursor === "string"
                  ? parsed.cursor
                  : (conn.headers["x-sw-cursor"] ?? "");
              const resnapView =
                typeof parsed?.view === "string" ? parsed.view : (opts?.view ?? "fleet");
              const resnapEvent: Extract<SomewhereStreamEvent, { kind: "resnapshot" }> = {
                kind: "resnapshot",
                cursor: nextCursor,
                parsedCursor: parseCursor(nextCursor),
                view: resnapView,
                budget:
                  parsed?.budget && typeof parsed.budget === "object"
                    ? (parsed.budget as { rows?: number; bytes?: number })
                    : undefined,
                reason: "http_410",
              };
              cursor = nextCursor || undefined;
              reconnectAttempt = 0;
              if (opts?.onResnapshot) await opts.onResnapshot(resnapEvent);
              if (signal.aborted) break;
              Queue.offerUnsafe(queue, resnapEvent);
              if (opts?.stopOnEof) break;
              continue;
            }

            if (conn.status !== 200) {
              conn.close();
              activeClose = undefined;
              const httpErr = new SomewhereClientError(
                `SW_STREAM_HTTP_${conn.status}`,
                `swd event stream answered HTTP ${conn.status}: ${(conn.bodyText ?? "").trim()}`,
                { status: conn.status },
              );
              if (reconnectAttempt >= maxReconnects) {
                emitDisconnected({ attempt: reconnectAttempt, error: httpErr });
                throw httpErr;
              }
              const delay = fullJitterBackoffMs(reconnectAttempt++, opts?.backoff);
              opts?.onStatus?.({
                state: "reconnecting",
                attempt: reconnectAttempt,
                delayMs: delay,
                error: httpErr,
              });
              await sleepAbortable(delay, signal);
              continue;
            }

            reconnectAttempt = 0;
            opts?.onStatus?.({ state: "connected" });
            let carry = "";
            let streamErr: unknown;
            try {
              for await (const chunk of conn.chunks) {
                if (signal.aborted) break;
                const { frames, rest } = parseSseChunk(carry, chunk);
                carry = rest;
                for (const frame of frames) {
                  if (signal.aborted) break;
                  const eventName = frame.event ?? "entry";
                  const data = parseJsonSafe(frame.data);
                  if (eventName === "resnapshot") {
                    const obj = (data && typeof data === "object" ? data : {}) as Record<
                      string,
                      unknown
                    >;
                    const nextCursor =
                      typeof obj.cursor === "string" ? obj.cursor : (frame.id ?? "");
                    const resnapEvent: Extract<SomewhereStreamEvent, { kind: "resnapshot" }> = {
                      kind: "resnapshot",
                      cursor: nextCursor,
                      parsedCursor: parseCursor(nextCursor),
                      view: typeof obj.view === "string" ? obj.view : (opts?.view ?? "fleet"),
                      budget:
                        obj.budget && typeof obj.budget === "object"
                          ? (obj.budget as { rows?: number; bytes?: number })
                          : undefined,
                      reason: "frame",
                    };
                    if (nextCursor) cursor = nextCursor;
                    if (opts?.onResnapshot) await opts.onResnapshot(resnapEvent);
                    if (signal.aborted) break;
                    Queue.offerUnsafe(queue, resnapEvent);
                  } else {
                    const frameCursor = frame.id ?? "";
                    if (frameCursor) cursor = frameCursor;
                    Queue.offerUnsafe(queue, {
                      kind: "entry",
                      cursor: frameCursor,
                      parsedCursor: parseCursor(frameCursor),
                      event: eventName,
                      data,
                    });
                  }
                }
              }
            } catch (err) {
              if (signal.aborted) break;
              streamErr = err;
              if (reconnectAttempt >= maxReconnects) {
                const failure =
                  err instanceof SomewhereClientError
                    ? err
                    : new SomewhereClientError("SW_STREAM_DISCONNECTED", String(err), { cause: err });
                emitDisconnected({ attempt: reconnectAttempt, error: failure });
                throw failure;
              }
            } finally {
              conn.close();
              activeClose = undefined;
            }

            if (signal.aborted || opts?.stopOnEof) break;
            if (reconnectAttempt >= maxReconnects) break;
            const delay = fullJitterBackoffMs(reconnectAttempt++, opts?.backoff);
            opts?.onStatus?.({
              state: "reconnecting",
              attempt: reconnectAttempt,
              delayMs: delay,
              ...(streamErr !== undefined ? { error: streamErr } : {}),
            });
            await sleepAbortable(delay, signal);
          }

          emitDisconnected();
          Queue.endUnsafe(queue);
        } catch (err) {
          if (signal.aborted) {
            emitDisconnected();
            Queue.endUnsafe(queue);
          } else {
            const failure =
              err instanceof SomewhereClientError
                ? err
                : new SomewhereClientError("SW_STREAM_FAILED", String(err), { cause: err });
            emitDisconnected({ attempt: reconnectAttempt, error: failure });
            Queue.failCauseUnsafe(queue, Cause.fail(failure));
          }
        }
      })();
    }),
  );
}

/** Subscribes to a named View feed via `/v1/events?view=<view>&after=<cursor>`. */
export function subscribeViewFeed(
  transport: SomewhereTransport,
  view: string,
  opts?: Omit<SubscribeEventsOptions, "view">,
): Stream.Stream<SomewhereStreamEvent, SomewhereClientError> {
  return subscribeEvents(transport, { ...opts, view });
}
