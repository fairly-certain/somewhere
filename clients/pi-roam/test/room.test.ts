// The room on the server with a stand-in `somewhere`: it shows the Views, and only Control wakes a listed machine.
import assert from "node:assert/strict";
import { afterEach, beforeEach, it } from "node:test";
import { fileURLToPath } from "node:url";
import { BACKGROUND_CONTEXT as context, defineFacet, until } from "@earendil-works/pi-roam/v1";
import { type KindServer, kindServer, within } from "@earendil-works/pi-roam/v1/testing";
import { collect } from "../collect.ts";
import { RoomKind } from "../contract.ts";
import { somewherePlugin } from "../plugin.ts";
import { serveRoom } from "../room-server.ts";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const calls: string[] = [];
const machine = { machine: "firecracker/a", host: "box", observed: "stopped", can_wake: true };
const facet = defineFacet((host) =>
	serveRoom(host, async (args) => {
		calls.push(args.join(" "));
		return JSON.stringify({ rows: args[2] === "machines" ? [{ current: machine }] : [] });
	}),
);

let k: KindServer<typeof RoomKind>;
beforeEach(async () => {
	calls.length = 0;
	k = await kindServer({ name: somewherePlugin.name, root: ROOT, server: facet }, RoomKind, context);
});
afterEach(() => k.close());

it("shows the Views to a Viewer, without wake", async () => {
	const ann = await k.person("Ann");
	const room = await k.thingIn(k.pi);
	await k.role(k.pi, room, { kind: "person", person: ann.person }, "viewer");
	await k.holding(ann, k.pi, room, async (ref, ctx) => {
		assert.equal(ref.wake, undefined);
		await until(ref.snapshot!, (value) => value.includes("firecracker/a"), within("the snapshot", ctx));
	});
});

it("wakes a listed machine for Control, and refuses one not listed", async () => {
	const ann = await k.person("Ann");
	const room = await k.thingIn(k.pi);
	await k.role(k.pi, room, { kind: "person", person: ann.person }, "admin");
	await k.holding(ann, k.pi, room, async (ref, ctx) => {
		await until(ref.snapshot!, (value) => value.includes("firecracker/a"), within("the snapshot", ctx));
		await ref.wake!({ machine: "firecracker/a", host: "box" }, ctx);
		await assert.rejects(ref.wake!({ machine: "--all", host: "box" }, ctx));
	});
	assert.deepEqual(
		calls.filter((call) => call.startsWith("fleet")),
		["fleet wake firecracker/a --host box --no-wait --non-interactive"],
	);
});

it("lists a cloud machine two daemons report once, and a faulted Operation as a failure", async () => {
	const one = { machine: "boat/a", host: "mac", observed: "running", external_id: "bx_1" };
	const faulted = { id: "op_1", capability: "ingress.poll.v1", state: "faulted" };
	const rows: Record<string, unknown[]> = {
		machines: [{ current: one }, { current: { ...one, host: "linux" } }],
		operations: [faulted, { ...faulted, id: "op_2" }],
	};
	const snapshot = await collect(async (args) => {
		if (args[0] === "status") throw new Error("no status");
		return JSON.stringify({ rows: rows[args[2]!] ?? [] });
	});
	assert.deepEqual(
		snapshot.machines.map((machine) => machine.host),
		["mac"],
	);
	assert.deepEqual(snapshot.active, []);
	assert.deepEqual(snapshot.failed, [{ capability: "ingress.poll.v1", error: "faulted", count: 2 }]);
	assert.equal(snapshot.burnUsdHour, null);
});
