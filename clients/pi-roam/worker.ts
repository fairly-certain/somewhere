// Somewhere machines on a session's worker: the agents' tools run over the worker's own connection to the bridge.
import { type Context, contribute, defineFacet, type WorkspaceId } from "@earendil-works/pi-roam/v1";
import {
	Connection,
	type ConnectionFetch,
	chord,
	connectionFetch,
	openProcess,
	RemoteExecutionEnv,
	remoteUploadsDir,
} from "@earendil-works/pi-roam/v1/worker";
import { MachineEnvs } from "@earendil-works/pi-roam/v1/worker/environments";
import { thingHarness } from "@earendil-works/pi-roam/v1/worker/harness";
import { SomewhereMachine, type SomewhereMachineId } from "./contract.ts";
import { Targets } from "./own.ts";
import { somewherePlugin } from "./plugin.ts";
import { roomTools } from "./room-worker.ts";
import { openBridge } from "./transport.ts";

type Kept = { readonly url: string; readonly connection: Connection; readonly http: ConnectionFetch };

/** One connection per machine, replaced when the server answers another address. */
class Connections {
	readonly #kept = new Map<SomewhereMachineId, Kept>();
	#closed = false;

	/** The machine's connection. The server is asked each time: Work taken back refuses the next call. */
	async to(machine: SomewhereMachineId, workspace: WorkspaceId, context: Context): Promise<Kept> {
		const { url } = await chord(async (ctx) => (await ctx.get(Targets, { workspace, machine })).target(ctx), context);
		if (this.#closed) throw new Error("somewhere: the worker's connections closed");
		const kept = this.#kept.get(machine);
		if (kept?.url === url) return kept;
		if (kept !== undefined) end(kept);
		const connection = new Connection({
			transport: (token, events, signal) => openBridge(url, token, events, signal),
		});
		const next = { url, connection, http: connectionFetch(connection) };
		this.#kept.set(machine, next);
		return next;
	}

	close(): void {
		this.#closed = true;
		for (const kept of this.#kept.values()) end(kept);
		this.#kept.clear();
	}
}

function end({ connection, http }: Kept): void {
	http.close();
	void connection.close();
}

export default defineFacet((host, self) => {
	roomTools(self);
	thingHarness(self, SomewhereMachine);
	contribute(host, somewherePlugin.id("envs"), (part) => {
		const connections = part.open(
			async () => new Connections(),
			(opened) => opened.close(),
		);
		const to = (machine: string, workspace: WorkspaceId, context: Context) =>
			connections.value.to(machine as SomewhereMachineId, workspace, context);
		part.contribute(MachineEnvs, [
			{
				kind: SomewhereMachine.name,
				env: async (machine, workspace, location, context) =>
					new RemoteExecutionEnv({
						connection: (await to(machine, workspace, context)).connection,
						id: `${SomewhereMachine.name}:${machine}`,
						cwd: location.folder,
					}),
				process: async (machine, workspace, location, options, context) =>
					openProcess((await to(machine, workspace, context)).connection, { ...options, cwd: location.folder }),
				fetch: async (machine, workspace, input, init, context) =>
					(await to(machine, workspace, context)).http.fetch(input, init),
				uploads: async (machine, workspace, context) =>
					remoteUploadsDir(await (await to(machine, workspace, context)).connection.info(context.abortSignal)),
			},
		]);
	});
});
