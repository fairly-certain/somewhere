// What a machine gets, without a machine: the generated bridge is the current one, and it refuses a wrong secret.
import assert from "node:assert/strict";
import { type ChildProcess, spawn } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { BRIDGE } from "../bridge.generated.ts";
import { generated } from "../build-bridge.mjs";
import { openBridge } from "../transport.ts";

it("ships the bridge as bridge.mjs has it", () => {
	assert.ok(generated().includes(JSON.stringify(BRIDGE)));
});

it("streams bytes both ways, whole and in order, for the secret's holder alone", async () => {
	const folder = await mkdtemp(join(tmpdir(), "bridge-"));
	const secret = "a".repeat(64);
	await writeFile(join(folder, "bridge.mjs"), BRIDGE);
	await writeFile(join(folder, "secret"), secret);
	// Stands in for `pi-env serve`: echoes.
	await writeFile(join(folder, "echo"), "#!/bin/sh\nexec cat\n", { mode: 0o755 });
	const port = 40_000 + (process.pid % 20_000);
	const bridge: ChildProcess = spawn(process.execPath, [
		join(folder, "bridge.mjs"),
		String(port),
		join(folder, "echo"),
		join(folder, "secret"),
	]);
	try {
		await new Promise((resolve) => bridge.stdout!.once("data", resolve));
		const { signal } = new AbortController();
		const chunks: Uint8Array[] = [];
		const sent = new Uint8Array(300_000).map((_, i) => i * 31);
		const whole = Promise.withResolvers<void>();
		const events = {
			data: (chunk: Uint8Array) => {
				chunks.push(chunk);
				if (Buffer.concat(chunks).length >= sent.length) whole.resolve();
			},
			log: () => {},
			end: () => {},
		};
		await assert.rejects(
			openBridge(`ws://127.0.0.1:${port}/${"b".repeat(64)}`, "ab", events, signal),
			(error: Error) => assert.ok(!error.message.includes("bbbb")) === undefined,
		);
		const stream = await openBridge(`ws://127.0.0.1:${port}/${secret}`, "ab", events, signal);
		for (const [from, to] of [
			[0, 10],
			[10, 200],
			[200, 70_000],
			[70_000, 300_000],
		])
			stream.write(sent.slice(from, to));
		await whole.promise;
		assert.deepEqual(Buffer.concat(chunks), Buffer.from(sent));
		await stream.close();
	} finally {
		bridge.kill();
		await rm(folder, { recursive: true, force: true });
	}
});
