// The names the plugin's facets share; no other plugin imports them.
import { arr, method, obj, Server, type Static, str, WorkspaceId } from "@earendil-works/pi-roam/v1";
import { SomewhereMachineId } from "./contract.ts";
import { somewherePlugin } from "./plugin.ts";

/** The running machines `sw` lists, for an owner's make form. */
export const Choices = somewherePlugin.remote("choices", {
	version: 1,
	params: {},
	hostAddress: () => Server(),
	admission: obj({}),
	methods: { list: method(undefined, arr(obj({ target: str(), detail: str() }))) },
});

/** Where a machine's bridge answers on this device: its address holds the bridge's secret. */
export const Target = obj({ url: str() });
export type Target = Static<typeof Target>;

/** A session's worker's way to a machine: for the session's agents with Work on it in `workspace`. */
export const Targets = somewherePlugin.remote("targets", {
	version: 1,
	params: { workspace: WorkspaceId, machine: SomewhereMachineId },
	hostAddress: () => Server(),
	admission: obj({}),
	methods: { target: method(undefined, Target) },
});
