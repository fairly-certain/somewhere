// The Somewhere machine's connector on the server: one pi-env connection over the machine's link, its host, its end.
import type { Context } from "@earendil-works/pi-roam/v1";
import {
	Connection,
	connectionFetch,
	placedFolder,
	RemoteExecutionEnv,
	remoteUploadsDir,
} from "@earendil-works/pi-roam/v1/server";
import { keptTerminals, type MachineConnector } from "@earendil-works/pi-roam/v1/server/environments";
import { SomewhereMachine, type SomewhereMachineId } from "./contract.ts";
import type { Target } from "./own.ts";
import { openBridge } from "./transport.ts";

/** What the connector needs of the links: a machine's address, and where its last problem goes (`""`: it works). */
export type Linking = {
	target(args: { machine: SomewhereMachineId }, context: Context): Promise<Target>;
	report(args: { machine: SomewhereMachineId; problem: string }, context: Context): Promise<unknown>;
};

export function somewhereConnector(links: Linking): MachineConnector {
	return {
		kind: SomewhereMachine.name,
		connect: async (id, context) => {
			// The keeper calls a kind's connector only for things of its kind.
			const machine = id as string as SomewhereMachineId;
			const connection = new Connection({
				transport: async (token, events, signal) =>
					openBridge((await links.target({ machine }, context)).url, token, events, signal),
			});
			try {
				const info = await connection.info(context.abortSignal);
				const env = new RemoteExecutionEnv({ connection, id: `${SomewhereMachine.name}:${machine}`, cwd: "/" });
				const home = await placedFolder(env, info.home, context);
				if (!home.ok) throw home.error;
				const http = connectionFetch(connection);
				await links.report({ machine, problem: "" }, context);
				return {
					host: {
						env,
						hidden: [],
						platform: "posix",
						home: home.value,
						uploads: remoteUploadsDir(info),
						terminals: keptTerminals(connection),
						fetch: http.fetch,
					},
					close: () => {
						http.close();
						void connection.close();
					},
				};
			} catch (error) {
				void connection.close();
				const problem = error instanceof Error ? error.message : String(error);
				await links.report({ machine, problem: problem.slice(0, 500) }, context);
				throw error;
			}
		},
	};
}
