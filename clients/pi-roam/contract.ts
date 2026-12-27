// The plugin's kinds: a Somewhere machine, a place Pi's sessions work, and the Compute Room, a live view of what `swd`
// runs and costs. Data only: every facet imports it.
import { admin, editor, type IdOf, method, obj, str, viewer } from "@earendil-works/pi-roam/v1";
import { Machine } from "@earendil-works/pi-roam/v1/environments";
import { messages } from "./messages.ts";
import { somewherePlugin } from "./plugin.ts";

/** A machine as `sw` names it, `<instance>/<name>`: never an option (`-`), never more than one word. */
export const MachineName = str({
	min: 3,
	max: 200,
	pattern: "^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$",
});

export const SomewhereMachine = somewherePlugin.thing("machine", {
	implements: Machine,
	version: 1,
	make: { atLeast: editor, for: "people" },
	state: {
		/** The machine, as `sw` names it. */
		target: str(),
		/** Why the last connection failed; `""`: it didn't. */
		problem: str(),
	},
	ticks: {},
	input: obj({ target: MachineName }),
});

export type SomewhereMachineId = IdOf<typeof SomewhereMachine>;
export const SomewhereMachineId = str<SomewhereMachineId>({ min: 1, max: 200 });

export const RoomView = somewherePlugin.view("room");

export const MachineRef = obj({ machine: str({ min: 1, max: 200 }), host: str({ max: 200 }) });

export const RoomKind = somewherePlugin.thing("room", {
	version: 1,
	state: {
		/** The `Snapshot` as JSON; `""` before the first read. */
		snapshot: str(),
	},
	methods: {
		refresh: method(),
		/** Starts a stopped machine the snapshot lists. */
		wake: method(MachineRef),
		/** Stops a running machine the snapshot lists. */
		sleep: method(MachineRef),
	},
	ticks: {
		read: { label: messages.message("tickRead"), gives: ["snapshot", "refresh"], atLeast: viewer },
		control: {
			label: messages.message("tickControl"),
			for: "people",
			gives: ["read", "wake", "sleep"],
			atLeast: admin,
		},
	},
	seed: { name: "Compute Room", input: {} },
});
