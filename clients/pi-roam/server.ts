// The plugin on the server: Somewhere machines (what each is, its link, its connector, the workers' way to it) and the
// Compute Room (`room-server.ts`).
import {
	type Admission,
	allow,
	contribute,
	defineFacet,
	deny,
	type FacetHost,
	forbidden,
	keyed,
	method,
	obj,
	type PiRoamPrincipal,
	str,
	untilAborted,
} from "@earendil-works/pi-roam/v1";
import {
	admitOwner,
	callerKey,
	callerOfPrincipal,
	givesTo,
	OwnerAccess,
	piEnvDaemons,
	thingServer,
} from "@earendil-works/pi-roam/v1/server";
import {
	MachineHosts,
	machineAvailable,
	machineGone,
	machineStatus,
} from "@earendil-works/pi-roam/v1/server/environments";
import { sw } from "./cli.ts";
import { somewhereConnector } from "./connector.ts";
import { SomewhereMachine, SomewhereMachineId } from "./contract.ts";
import { Link, running } from "./link.ts";
import { messages } from "./messages.ts";
import { Choices, Target, Targets } from "./own.ts";
import { somewherePlugin } from "./plugin.ts";
import { serveRoom } from "./room-server.ts";

const Stored = obj({ target: str() });
const Problem = obj({ problem: str() });

/** Each machine's name in Somewhere, by its id in Pi. */
const Names = somewherePlugin.document("names", {
	schema: Stored,
	version: 1,
	keyed: true,
	persist: true,
	initial: () => ({ target: "" }),
	checkpointWhen: () => true,
});

/** Each machine's last connection problem, in memory. */
const Problems = somewherePlugin.document("problems", {
	schema: Problem,
	version: 1,
	keyed: true,
	initial: () => ({ problem: "" }),
});

const Of = obj({ machine: SomewhereMachineId });

/** The machines' names, links and problems: one object, so each machine has one link however many use it. */
const Links = somewherePlugin.local("links", {
	version: 1,
	params: {},
	members: {
		names: keyed(Stored),
		problems: keyed(Problem),
		add: method(obj({ machine: SomewhereMachineId, target: str() })),
		remove: method(Of),
		target: method(Of, Target),
		report: method(obj({ machine: SomewhereMachineId, problem: str() })),
	},
});

function serveLinks(host: FacetHost<PiRoamPrincipal>): void {
	host.serve(Links, (_params, self) => {
		const names = self.document(Names);
		const problems = self.document(Problems);
		const links = new Map<SomewhereMachineId, Link>();
		self.onLive(async (ctx) => {
			await untilAborted(ctx).finally(() => {
				for (const link of links.values()) link.close();
			});
		});
		const linkTo = (machine: SomewhereMachineId, target: string) => {
			let link = links.get(machine);
			if (link === undefined) {
				link = new Link(target, (arch) => piEnvDaemons().for({ platform: "linux", arch }));
				links.set(machine, link);
			}
			return link;
		};
		return {
			names,
			problems,
			add: async ({ machine, target }, ctx) => {
				await names.change(
					machine,
					(draft) => {
						draft.target = target;
					},
					ctx,
				);
				return null;
			},
			remove: async ({ machine }, ctx) => {
				const stored = await names.get(machine, ctx);
				if (stored === undefined) return null;
				const link = linkTo(machine, stored.target);
				links.delete(machine);
				await link.uninstall();
				await names.retire(machine, ctx);
				return null;
			},
			target: async ({ machine }, ctx) => {
				const stored = await names.get(machine, ctx);
				if (stored === undefined) throw new Error(`somewhere: no machine ${machine}`);
				return linkTo(machine, stored.target).target();
			},
			report: async ({ machine, problem }, ctx) => {
				await problems.change(
					machine,
					(draft) => {
						draft.problem = problem;
					},
					ctx,
				);
				return null;
			},
		};
	});
}

const NOT_WORKING: Admission<never> = deny(
	"somewhere: not an agent working on this machine here",
	messages.message("notAgent"),
);
const WORKING: Admission<Record<string, never>> = allow({});

export default defineFacet((host) => {
	serveRoom(host, (args) => sw(args, undefined, 30_000));
	serveLinks(host);
	host.serve(Choices, () => ({ list: () => running() }), { admit: admitOwner });
	host.serve(
		Targets,
		({ machine }, _principal, _admitted, self) => {
			const links = self.get(Links, {});
			return { target: (ctx) => links.target({ machine }, ctx) };
		},
		{
			admit: ({ workspace, machine }, principal, self) => {
				const caller = callerOfPrincipal(principal);
				const answers = givesTo(self, workspace, caller);
				return self.derive([answers], ([given]) => {
					const answer = Object.hasOwn(given, machine) ? given[machine] : undefined;
					const working =
						caller.kind === "agent" && answer?.kind === SomewhereMachine.name && machineAvailable(caller, answer);
					return working ? WORKING : NOT_WORKING;
				});
			},
		},
	);
	thingServer(host, SomewhereMachine, {
		policy: { restrict: {} },
		implement: ({ thing, self }) => {
			const links = self.get(Links, {});
			return {
				status: machineStatus(self, thing),
				target: self.derive([links.names.at(thing)], ([stored]) => stored.target),
				problem: self.derive([links.problems.at(thing)], ([last]) => last.problem),
			};
		},
		making: async ({ thing, input, by }, ctx) => {
			// Whoever adds one gets commands on it as this device's `sw` does: an owner's to hand out.
			if (by.kind === "person") {
				const key = callerKey({ kind: "person", person: by.person, name: "" });
				const { owner } = await ctx.get(OwnerAccess, { callerKey: key });
				if (!owner.value)
					throw forbidden("somewhere: only an owner may add a machine", {
						message: messages.message("ownerOnly"),
					});
			}
			await (await ctx.get(Links, {})).add({ machine: thing, target: input.target }, ctx);
		},
		deleted: async (thing, ctx) => {
			await machineGone(thing, ctx);
			await (await ctx.get(Links, {})).remove({ machine: thing }, ctx);
		},
	});
	contribute(host, somewherePlugin.id("connector"), (self) => {
		self.contribute(MachineHosts, somewhereConnector(self.get(Links, {})));
	});
});
