// The Compute Room's tool for agents: reads the room. Waking and sleeping stay with people.
import { type FacetSelf, type IdOf, obj, str, until } from "@earendil-works/pi-roam/v1";
import { chord } from "@earendil-works/pi-roam/v1/worker";
import { answered, defineTool, getThingWith, thingTools } from "@earendil-works/pi-roam/v1/worker/harness";
import { RoomKind } from "./contract.ts";

/** Gives the agents the room's tool. */
export function roomTools(self: FacetSelf): void {
	thingTools(self, RoomKind, {
		description: "The Compute Room: Somewhere (sw) providers, spend, machines and operations.",
		tools: () => [read()],
	});
}

function read() {
	return defineTool({
		name: "read",
		description:
			"Reads the Compute Room (`room` from pi__things__workspace__things): `{ snapshot }`, JSON with providers, " +
			"machines, active and failed operations and pending decisions, at most 20 s old.",
		parameters: obj({ room: str<IdOf<typeof RoomKind>>({ min: 1, max: 200 }) }),
		structuredOutputSchema: obj({ snapshot: str() }),
		execute: async ({ room }, _api, context) =>
			answered({
				snapshot: await chord(async (ctx) => {
					const ref = await getThingWith(RoomKind, room, "read", ctx);
					await until(ref.snapshot!, (value) => value !== "", ctx);
					return ref.snapshot!.value;
				}, context),
			}),
	});
}
