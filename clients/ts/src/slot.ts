/**
 * Priority-boosted `Slot.suspend()` concurrency pool (Core Invariant Law 4).
 *
 * Limits concurrent root tasks to `N`, and when a running parent task awaits a child
 * Operation via `slot.suspend(() => waitChild())`, temporarily yields its execution permit
 * so queued resuming fibers and child tasks can progress without deadlocking the bounded pool.
 * On completion of `waitChild()`, the parent re-acquires a slot with strictly higher priority
 * than newly arriving root tasks.
 */
import * as Effect from "effect/Effect";
import { SomewhereClientError } from "./transport.ts";

export type SlotPriority = "resuming" | "child" | "root";

interface Waiter {
  readonly priority: SlotPriority;
  readonly resolve: () => void;
  readonly reject: (err: Error) => void;
  readonly signal?: AbortSignal;
  readonly onAbort?: () => void;
  settled: boolean;
}

export interface ExecutionSlot {
  /**
   * Temporarily releases this task's concurrency permit while `waitFn` awaits an external
   * or child Operation, then re-acquires a permit with highest (`resuming`) priority.
   */
  suspend<T>(waitFn: () => Promise<T>, signal?: AbortSignal): Promise<T>;
  /** Effect-native variant of `suspend`. */
  suspendEffect<A, E, R>(effect: Effect.Effect<A, E, R>): Effect.Effect<A, E | SomewhereClientError, R>;
  /** Whether this slot currently holds an active permit (false while suspended or released). */
  readonly isHoldingPermit: boolean;
}

export interface PoolRunOptions {
  readonly priority?: Exclude<SlotPriority, "resuming">;
  readonly signal?: AbortSignal;
}

export class SuspendablePool {
  readonly maxConcurrent: number;
  private active = 0;
  private suspended = 0;
  private pendingDeferredReleases = 0;
  private readonly resumingQueue: Waiter[] = [];
  private readonly childQueue: Waiter[] = [];
  private readonly rootQueue: Waiter[] = [];

  constructor(maxConcurrent: number) {
    if (!Number.isInteger(maxConcurrent) || maxConcurrent < 1) {
      throw new RangeError(`SuspendablePool maxConcurrent must be an integer >= 1, got ${maxConcurrent}`);
    }
    this.maxConcurrent = maxConcurrent;
  }

  get activeCount(): number {
    return this.active - this.pendingDeferredReleases;
  }

  get suspendedCount(): number {
    return this.suspended;
  }

  get queuedResumingCount(): number {
    return this.resumingQueue.length;
  }

  get queuedChildCount(): number {
    return this.childQueue.length;
  }

  get queuedRootCount(): number {
    return this.rootQueue.length;
  }

  private queueFor(priority: SlotPriority): Waiter[] {
    switch (priority) {
      case "resuming":
        return this.resumingQueue;
      case "child":
        return this.childQueue;
      case "root":
        return this.rootQueue;
    }
  }

  private acquire(priority: SlotPriority, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) {
      return Promise.reject(
        new SomewhereClientError("SW_POOL_ABORTED", "concurrency pool acquisition was aborted"),
      );
    }
    if (priority !== "root" && this.pendingDeferredReleases > 0) {
      this.pendingDeferredReleases -= 1;
      return Promise.resolve();
    }
    if (this.active < this.maxConcurrent) {
      this.active += 1;
      return Promise.resolve();
    }

    return new Promise<void>((resolve, reject) => {
      const queue = this.queueFor(priority);
      const waiter: Waiter = {
        priority,
        resolve,
        reject,
        signal,
        settled: false,
      };
      if (signal) {
        const onAbort = () => {
          if (waiter.settled) return;
          waiter.settled = true;
          const idx = queue.indexOf(waiter);
          if (idx >= 0) queue.splice(idx, 1);
          reject(
            new SomewhereClientError("SW_POOL_ABORTED", "concurrency pool acquisition was aborted"),
          );
        };
        (waiter as { onAbort?: () => void }).onAbort = onAbort;
        signal.addEventListener("abort", onAbort, { once: true });
      }
      queue.push(waiter);
    });
  }

  private release(): void {
    // Immediate wake for high-priority resuming or child waiters.
    const urgent = this.dequeueFrom([this.resumingQueue, this.childQueue]);
    if (urgent) {
      this.handPermitTo(urgent);
      return;
    }
    // If a parent is suspended and only lower-priority root tasks wait, hold the permit across
    // the current microtask turn so a parent whose awaited child just completed claims it
    // immediately via `acquire("resuming")` ahead of queued root arrivals.
    if (this.suspended > 0 && this.rootQueue.length > 0) {
      this.pendingDeferredReleases += 1;
      setImmediate(() => {
        if (this.pendingDeferredReleases === 0) return;
        this.pendingDeferredReleases -= 1;
        const next = this.dequeueFrom([this.resumingQueue, this.childQueue, this.rootQueue]);
        if (next) {
          this.handPermitTo(next);
        } else {
          this.active = Math.max(0, this.active - 1);
        }
      });
      return;
    }
    const root = this.dequeueFrom([this.rootQueue]);
    if (root) {
      this.handPermitTo(root);
      return;
    }
    this.active = Math.max(0, this.active - 1);
  }

  private handPermitTo(next: Waiter): void {
    next.settled = true;
    if (next.signal && next.onAbort) {
      next.signal.removeEventListener("abort", next.onAbort);
    }
    // Permit transfers directly to `next`, so `active` remains unchanged.
    next.resolve();
  }

  private dequeueFrom(queues: Waiter[][]): Waiter | undefined {
    for (const queue of queues) {
      while (queue.length > 0) {
        const candidate = queue.shift()!;
        if (!candidate.settled) {
          return candidate;
        }
      }
    }
    return undefined;
  }

  /** Runs an async task within the bounded pool, providing a suspendable `ExecutionSlot`. */
  async run<T>(fn: (slot: ExecutionSlot) => Promise<T>, opts?: PoolRunOptions): Promise<T> {
    const priority = opts?.priority ?? "root";
    await this.acquire(priority, opts?.signal);

    let holding = true;
    let released = false;
    const pool = this;

    const slot: ExecutionSlot = {
      get isHoldingPermit(): boolean {
        return holding;
      },
      async suspend<U>(waitFn: () => Promise<U>, signal?: AbortSignal): Promise<U> {
        if (released || !holding) {
          throw new SomewhereClientError(
            "SW_SLOT_INVALID_STATE",
            "cannot suspend a slot that does not currently hold a permit",
          );
        }
        holding = false;
        pool.suspended += 1;
        pool.release();
        let outcome: { ok: true; value: U } | { ok: false; err: unknown };
        try {
          outcome = { ok: true, value: await waitFn() };
        } catch (err) {
          outcome = { ok: false, err };
        } finally {
          pool.suspended = Math.max(0, pool.suspended - 1);
        }
        // Re-acquire with highest (`resuming`) priority before resuming parent execution.
        // If re-acquisition is aborted, keep `holding = false` so outer `finally` does not double-release.
        await pool.acquire("resuming", signal);
        holding = true;
        if (!outcome.ok) {
          throw outcome.err;
        }
        return outcome.value;
      },
      suspendEffect<A, E, R>(
        effect: Effect.Effect<A, E, R>,
      ): Effect.Effect<A, E | SomewhereClientError, R> {
        return Effect.suspend<A, E | SomewhereClientError, R>(() => {
          if (released || !holding) {
            return Effect.fail(
              new SomewhereClientError(
                "SW_SLOT_INVALID_STATE",
                "cannot suspend a slot that does not currently hold a permit",
              ),
            );
          }
          holding = false;
          pool.suspended += 1;
          pool.release();
          return effect.pipe(
            Effect.ensuring(
              Effect.promise(async () => {
                pool.suspended = Math.max(0, pool.suspended - 1);
                await pool.acquire("resuming");
                holding = true;
              }),
            ),
          );
        });
      },
    };

    try {
      return await fn(slot);
    } finally {
      released = true;
      if (holding) {
        holding = false;
        this.release();
      }
    }
  }

  /** Effect-native entry point acquiring a suspendable slot with cancel-safe permit release. */
  runEffect<A, E, R>(
    fn: (slot: ExecutionSlot) => Effect.Effect<A, E, R>,
    opts?: { priority?: Exclude<SlotPriority, "resuming"> },
  ): Effect.Effect<A, E | SomewhereClientError, R> {
    const priority = opts?.priority ?? "root";
    const pool = this;

    return Effect.acquireUseRelease(
      Effect.callback<{ slot: ExecutionSlot; releaseIfHeld: () => void }, SomewhereClientError>(
        (resume) => {
          const ac = new AbortController();
          void pool
            .acquire(priority, ac.signal)
            .then(() => {
              let holding = true;
              let released = false;
              const slot: ExecutionSlot = {
                get isHoldingPermit(): boolean {
                  return holding;
                },
                async suspend<U>(waitFn: () => Promise<U>, signal?: AbortSignal): Promise<U> {
                  if (released || !holding) {
                    throw new SomewhereClientError(
                      "SW_SLOT_INVALID_STATE",
                      "cannot suspend a slot that does not currently hold a permit",
                    );
                  }
                  holding = false;
                  pool.suspended += 1;
                  pool.release();
                  let outcome: { ok: true; value: U } | { ok: false; err: unknown };
                  try {
                    outcome = { ok: true, value: await waitFn() };
                  } catch (err) {
                    outcome = { ok: false, err };
                  } finally {
                    pool.suspended = Math.max(0, pool.suspended - 1);
                  }
                  await pool.acquire("resuming", signal);
                  holding = true;
                  if (!outcome.ok) throw outcome.err;
                  return outcome.value;
                },
                suspendEffect<SA, SE, SR>(
                  effect: Effect.Effect<SA, SE, SR>,
                ): Effect.Effect<SA, SE | SomewhereClientError, SR> {
                  return Effect.suspend<SA, SE | SomewhereClientError, SR>(() => {
                    if (released || !holding) {
                      return Effect.fail(
                        new SomewhereClientError(
                          "SW_SLOT_INVALID_STATE",
                          "cannot suspend a slot that does not currently hold a permit",
                        ),
                      );
                    }
                    holding = false;
                    pool.suspended += 1;
                    pool.release();
                    return effect.pipe(
                      Effect.ensuring(
                        Effect.promise(async () => {
                          pool.suspended = Math.max(0, pool.suspended - 1);
                          await pool.acquire("resuming");
                          holding = true;
                        }),
                      ),
                    );
                  });
                },
              };
              const releaseIfHeld = () => {
                released = true;
                if (holding) {
                  holding = false;
                  pool.release();
                }
              };
              resume(Effect.succeed({ slot, releaseIfHeld }));
            })
            .catch((err) => {
              resume(
                Effect.fail(
                  err instanceof SomewhereClientError
                    ? err
                    : new SomewhereClientError("SW_POOL_FAILED", String(err)),
                ),
              );
            });
          return Effect.sync(() => {
            ac.abort();
          });
        },
      ),
      ({ slot }) => fn(slot),
      ({ releaseIfHeld }) => Effect.sync(releaseIfHeld),
    );
  }
}
