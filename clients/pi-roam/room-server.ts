// The Compute Room on the server: one feed reads `swd` on a timer and every holder of the room sees it.
import { type FacetHost, invalid, method, type PiRoamPrincipal, str, untilAborted } from "@earendil-works/pi-roam/v1";
import { thingServer } from "@earendil-works/pi-roam/v1/server";
import { collect, type Run } from "./collect.ts";
import { MachineRef, RoomKind } from "./contract.ts";
import { messages } from "./messages.ts";
import { somewherePlugin } from "./plugin.ts";
import type { Snapshot } from "./snapshot.ts";

const Feed = somewherePlugin.local("feed", {
	version: 1,
	params: {},
	members: {
		snapshot: str(),
		refresh: method(),
		wake: method(MachineRef),
		sleep: method(MachineRef),
	},
});

const EVERY_MS = 20_000;

export function serveRoom(host: FacetHost<PiRoamPrincipal>, run: Run): void {
	host.serve(Feed, (_params, self) => {
		const published = self.writable("");
		let last: Snapshot | undefined;
		const read = async () => {
			try {
				last = await collect(run);
			} catch (error) {
				// The last good read stays, saying why it is old.
				const problem = error instanceof Error ? error.message.slice(0, 300) : String(error);
				last = {
					at: 0,
					burnUsdHour: null,
					providers: [],
					machines: [],
					active: [],
					failed: [],
					decisions: [],
					...last,
					problem,
				};
			}
			published.set(JSON.stringify(last));
		};
		let timer: ReturnType<typeof setInterval> | undefined;
		let reading: Promise<void> | undefined;
		/** One read at a time; a caller meanwhile waits for it. */
		const once = () => {
			reading ??= read().finally(() => {
				reading = undefined;
			});
			return reading;
		};
		self.onLive(async (ctx) => {
			timer = setInterval(() => void once().catch(() => {}), EVERY_MS);
			void once().catch(() => {});
			await untilAborted(ctx).finally(() => clearInterval(timer));
		});
		/** Submits `verb` for a machine the last read lists in a state that allows it: nothing else reaches the CLI. */
		const fleet = async (verb: "wake" | "sleep", { machine, host: on }: { machine: string; host: string }) => {
			const listed = last?.machines.find((one) => one.name === machine && one.host === on);
			if (!(verb === "wake" ? listed?.canWake : listed?.canSleep))
				throw invalid("args", `somewhere: ${machine} can't ${verb}`, {
					message: messages.message("cannot"),
				});
			await run(["fleet", verb, machine, "--host", on, "--no-wait", "--non-interactive"]);
			await once();
			return null;
		};
		return {
			snapshot: self.derive([published], ([snapshot]) => snapshot),
			refresh: async () => {
				await once();
				return null;
			},
			wake: (ref) => fleet("wake", ref),
			sleep: (ref) => fleet("sleep", ref),
		};
	});
	thingServer(host, RoomKind, {
		implement: ({ self }) => {
			const feed = self.get(Feed, {});
			return {
				snapshot: () => self.derive([feed.snapshot], ([snapshot]) => snapshot),
				refresh: (ctx) => feed.refresh(ctx),
				wake: (ref, ctx) => feed.wake(ref, ctx),
				sleep: (ref, ctx) => feed.sleep(ref, ctx),
			};
		},
	});
}
