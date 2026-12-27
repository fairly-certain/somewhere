// Against a real machine, named by SOMEWHERE_TEST_MACHINE (`boat/<name>`): Pi's contract for machines, a session's
// agent working there, and a link that comes back. Skipped without one.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { BACKGROUND_CONTEXT as context } from "@earendil-works/pi-roam/v1";
import { piEnvDaemons } from "@earendil-works/pi-roam/v1/server";
import {
	builtInPlugin,
	machineConnectorCases,
	owner,
	person,
	TEST_MODEL_PROVIDER,
	type TestServer,
	testHarness,
	testServer,
	thingsStore,
} from "@earendil-works/pi-roam/v1/testing";
import { fauxAssistantMessage, fauxText, fauxToolCall } from "@earendil-works/pi-roam/v1/worker";
import { somewhereConnector } from "../connector.ts";
import { SomewhereMachine, type SomewhereMachineId } from "../contract.ts";
import { Link } from "../link.ts";

const TARGET = process.env.SOMEWHERE_TEST_MACHINE;
const ROOT = fileURLToPath(new URL("../", import.meta.url));

describe(
	"a real Somewhere machine",
	{ skip: TARGET === undefined ? "SOMEWHERE_TEST_MACHINE names none" : false },
	() => {
		let server: TestServer;
		let machine: SomewhereMachineId;
		const store = <T>(work: (things: Awaited<ReturnType<typeof thingsStore>>, ctx: never) => Promise<T>) =>
			server.host.root(async (ctx) => work(await thingsStore(server.host, ctx), ctx as never), context);
		const make = (as: Awaited<ReturnType<typeof owner>>) =>
			store((things, ctx) =>
				things.make(
					{
						workspace: things.pi,
						kind: SomewhereMachine.name,
						name: "box",
						input: { target: TARGET! },
						by: { kind: "person", person: as.person },
					} as never,
					ctx,
				),
			) as unknown as Promise<SomewhereMachineId>;
		before(async () => {
			server = await testServer({ plugins: [ROOT, TEST_MODEL_PROVIDER] }, context);
			machine = await make(await owner(server, context));
		});
		after(() => server.close(context));

		describe("its link", () => {
			let link: Link;
			before(() => {
				link = new Link(TARGET!, (arch) => piEnvDaemons().for({ platform: "linux", arch }));
			});
			after(() => link.close());
			const connector = () => somewhereConnector({ target: () => link.target(), report: async () => null });
			machineConnectorCases("Somewhere", async () => ({ connector: connector(), machine }));

			it("comes back after the bridge died, and keeps what a terminal runs", async () => {
				const first = await connector().connect(machine, context);
				const terminal = await first.host.terminals!.open({
					argv: ["sh", "-c", "sleep 300"],
					cwd: first.host.home,
					cols: 80,
					rows: 24,
					keep: { scope: "test", tag: "sleeper" },
					onData: () => {},
				} as never);
				execFileSync("somewhere", [
					...["exec", TARGET!, "--stdin", "none", "-q", "--", "sh", "-c"],
					"pkill -f '^node bridge-'",
				]);
				void terminal;
				first.close();
				// Past the time an answer is believed without asking again.
				await new Promise((resolve) => setTimeout(resolve, 10_500));
				const second = await connector().connect(machine, context);
				const kept = await second.host.terminals!.list("test");
				assert.equal(kept.length, 1);
				await second.host.terminals!.close("test", kept[0]!.id);
				second.close();
			});
		});

		it("refuses a machine from someone who isn't an owner", async () => {
			const things = await store(async (all) => all.pi);
			const ann = await person(server, { name: "Ann", in: [things] }, context);
			await assert.rejects(make(ann as never));
		});

		it("runs an agent's commands on it", async () => {
			const h = await testHarness(
				server,
				{
					plugins: [ROOT, builtInPlugin("environments"), builtInPlugin("tools")],
					location: { machine, folder: "/home/user" } as never,
				},
				context,
			);
			try {
				h.respond([
					fauxAssistantMessage([fauxToolCall("bash", { command: "uname -s; hostname; pwd" })], {
						stopReason: "toolUse",
					}),
					fauxAssistantMessage([fauxText("done")]),
				]);
				await h.ask("where are you?", context);
				const expected = execFileSync("somewhere", ["exec", TARGET!, "--stdin", "none", "-q", "--", "hostname"], {
					encoding: "utf8",
				});
				assert.equal(h.results()[0]?.text.trim(), `Linux\n${expected.trim()}\n/home/user`);
			} finally {
				await h.close(context);
			}
		});
	},
);
