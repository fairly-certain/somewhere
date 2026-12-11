import { choice, expect, host, test } from "@anomaly/tear/mbt";
import type { Found, HttpResponse, Resource } from "../../src/index.ts";
import { OutcomeUnknown } from "../../src/index.ts";

interface Fixture {
  start(): Promise<unknown>;
  reopen(): Promise<void>;
  inventory(): Promise<Resource>;
  reveal(): void;
  lookup(): Promise<Found>;
  observation(): { state: string; writes: number };
  close?(): Promise<void>;
}

type Action = "start" | "reopen" | "inventory" | "lookup" | "reveal";

interface Trial {
  fixture: Fixture;
  before: Resource;
  started: boolean;
  reopened: boolean;
  readStale: boolean;
  lookedUpStale: boolean;
  revealed: boolean;
  completed: boolean;
}

export function lostReplyScenario(
  id: string,
  open: (directory: string) => Promise<Fixture>,
  clock?: "virtual",
) {
  const provider = host<Trial, Action, null, Omit<Trial, "fixture" | "before">>({
    ...(clock ? { clock } : {}),
    async open(ctx) {
      const fixture = await open(ctx.dataDir);
      try {
        const before = await fixture.inventory();
        expect(before.state.kind, "initially-stopped").toEqual("stopped");
        return {
          fixture,
          before,
          started: false,
          reopened: false,
          readStale: false,
          lookedUpStale: false,
          revealed: false,
          completed: false,
        };
      } catch (error) {
        await fixture.close?.();
        throw error;
      }
    },
    async act(trial, action) {
      const { fixture, before } = trial;
      switch (action) {
        case "start": {
          const result = await fixture.start().then(() => "confirmed", (error: unknown) => {
            if (!(error instanceof OutcomeUnknown)) throw error;
            return "unknown";
          });
          expect(result, "lost-start-reply").toEqual("unknown");
          trial.started = true;
          break;
        }
        case "reopen":
          await fixture.reopen();
          trial.reopened = true;
          break;
        case "inventory": {
          const stale = await fixture.inventory();
          expect(stale.state.kind, "inventory-still-stopped").toEqual("stopped");
          expect(stale.generation, "inventory-generation-is-stale").toEqual(before.generation);
          trial.readStale = true;
          break;
        }
        case "lookup": {
          const result = await fixture.lookup();
          if (!trial.revealed) {
            expect(["pending", "unknown"].includes(result.kind), "stale-read-cannot-authorize-a-retry").toEqual(true);
            trial.lookedUpStale = true;
            break;
          }
          expect(result.kind, "authoritative-observation-recovers-start").toEqual("completed");
          if (result.kind === "completed") {
            expect(result.done.kind, "transition-receipt").toEqual("moved");
            if (result.done.kind === "moved") {
              const { receipt } = result.done;
              expect(receipt.resource.id, "same-resource").toEqual(before.id);
              expect(receipt.resource.state.kind, "recovered-running").toEqual("running");
              expect(receipt.resource.generation > before.generation, "newer-generation").toEqual(true);
              expect(receipt.changed, "recovered-write-took-effect").toEqual(true);
            }
          }
          trial.completed = true;
          break;
        }
        case "reveal":
          fixture.reveal();
          trial.revealed = true;
          break;
      }
      return null;
    },
    observe({ fixture: _, before: __, ...progress }) {
      return progress;
    },
    async close({ fixture }) {
      await fixture.close?.();
    },
  });

  return test<Action, undefined, { provider: typeof provider }>({
    id,
    description: "Recover a committed start despite a lost reply, stale reads and a fresh provider instance",
    maxSteps: 6,
    hosts: { provider },
    choices(w) {
      const progress = w.snapshots.provider;
      if (!progress.started) return [choice("start")];
      if (progress.completed) return [];
      if (progress.revealed) return [choice("lookup")];
      const actions: Action[] = [];
      if (!progress.reopened) actions.push("reopen");
      if (!progress.readStale) actions.push("inventory");
      if (progress.reopened && !progress.lookedUpStale) actions.push("lookup");
      return actions.length ? actions.map((action) => choice(action)) : [choice("reveal")];
    },
    act(w, action) {
      w.hosts.provider.send(action);
    },
    check(w) {
      if (!w.snapshots.provider.started) return;
      const { state, writes } = w.apps.provider.fixture.observation();
      expect(state === "running" || state === "started", "upstream-start-committed").toEqual(true);
      expect(writes, "exactly-one-start-write").toEqual(1);
    },
  });
}

export async function toHttpResponse(response: Response): Promise<HttpResponse> {
  const body = new Uint8Array(await response.arrayBuffer());
  const text = () => new TextDecoder().decode(body);
  return {
    status: response.status,
    headers: [...response.headers.entries()],
    body,
    text,
    json: <T>() => JSON.parse(text()) as T,
    header: (name) => response.headers.get(name) ?? undefined,
  };
}
