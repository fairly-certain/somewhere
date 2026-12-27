// A machine's link: pi-env and the bridge on the machine, and a `sw machine forward` from this device to the bridge.
// It never wakes a machine: that costs money, so a person does it.
import { type ChildProcess, spawn } from "node:child_process";
import { createHash, randomBytes, randomInt } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BRIDGE } from "./bridge.generated.ts";
import { command, sw } from "./cli.ts";
import type { Target } from "./own.ts";

/** Where pi-env and the bridge live on a machine, below its user's home, each named by its content. */
const FOLDER = ".local/share/pi/bridge";
const sha = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");

const run = (target: string, script: string) =>
	sw(["exec", target, "--stdin", "none", "--quiet", "--timeout", "60", "--", "sh", "-c", script]);

/** A bridge on a machine: its port there and its secret. */
type Bridge = { readonly port: number; readonly secret: string };

export type Daemons = (architecture: "x64" | "arm64") => string | undefined;

export class Link {
	readonly #target: string;
	readonly #daemons: Daemons;
	#bridge: Bridge | undefined;
	#forward: ChildProcess | undefined;
	#url: string | undefined;
	#checked = 0;
	#opening: Promise<Target> | undefined;
	#closed = false;

	constructor(target: string, daemons: Daemons) {
		this.#target = target;
		this.#daemons = daemons;
	}

	/** The bridge's address, opened when it isn't or no longer answers; callers meanwhile share one opening. */
	target(): Promise<Target> {
		this.#opening ??= this.#current().finally(() => {
			this.#opening = undefined;
		});
		return this.#opening;
	}

	async #current(): Promise<Target> {
		if (this.#url !== undefined && this.#forward?.exitCode === null) {
			if (Date.now() - this.#checked < 10_000 || (await this.#answers(this.#url, 1))) return { url: this.#url };
		}
		this.#drop();
		await this.#stop();
		this.#bridge = await this.#install();
		return { url: await this.#listen(this.#bridge) };
	}

	/** Puts pi-env and the bridge on the machine unless they are there, and starts a bridge of this link's own. */
	async #install(): Promise<Bridge> {
		const [system, architecture] = (await run(this.#target, "uname -sm")).trim().split(/\s+/);
		if (system !== "Linux") throw new Error(`somewhere: ${this.#target} runs ${system}, only Linux works`);
		const local = this.#daemons(architecture === "aarch64" || architecture === "arm64" ? "arm64" : "x64");
		if (local === undefined) throw new Error(`somewhere: this Pi has no pi-env for ${architecture}`);
		const piEnv = `pi-env-${sha(await readFile(local)).slice(0, 16)}`;
		const bridge = `bridge-${sha(BRIDGE).slice(0, 16)}.mjs`;
		const has = await run(this.#target, `cd ~/${FOLDER} 2>/dev/null && ls; true`);
		const files = new Set(has.split("\n"));
		// The copy checks the bytes that arrived; the name says which they are.
		if (!files.has(piEnv))
			await sw(["machine", "cp", local, `${this.#target}:${FOLDER}/${piEnv}`, "--mode", "0755"], undefined, 300_000);
		if (!files.has(bridge)) await this.#write(bridge, BRIDGE, "0644");
		const port = randomInt(41_000, 61_000);
		const secret = randomBytes(32).toString("hex");
		await this.#write(`secret-${port}`, secret, "0600");
		await run(
			this.#target,
			`command -v node >/dev/null || { echo "node isn't installed on the machine" >&2; exit 3; }; cd ~/${FOLDER} && { setsid nohup node ${bridge} ${port} "$PWD/${piEnv}" secret-${port} </dev/null >bridge-${port}.log 2>&1 & echo $! >pid-${port}; }`,
		);
		return { port, secret };
	}

	/** Writes a file through a streamed copy, so its text enters no Operation's record. */
	async #write(name: string, text: string, mode: string): Promise<void> {
		const folder = await mkdtemp(join(tmpdir(), "pi-somewhere-"));
		try {
			const from = join(folder, name);
			await writeFile(from, text, { mode: 0o600 });
			await sw(["fs", "write", this.#target, `${FOLDER}/${name}`, "--stream", "--mode", mode, "--from", from]);
		} finally {
			await rm(folder, { recursive: true, force: true });
		}
	}

	/** Starts the forward and waits until the bridge answers through it. */
	async #listen({ port: there, secret }: Bridge): Promise<string> {
		if (this.#closed) throw new Error("somewhere: the link closed");
		const port = await freePort();
		const args = ["machine", "forward", this.#target, String(there), "--listen-port", String(port)];
		const forward = spawn(command(), args, { stdio: ["ignore", "ignore", "pipe"] });
		this.#forward = forward;
		let said = "";
		forward.stderr.on("data", (chunk) => {
			said = (said + chunk).slice(-300);
		});
		forward.on("error", (error) => {
			said = error.message;
		});
		const url = `ws://127.0.0.1:${port}/${secret}`;
		if (!(await this.#answers(url, 40))) {
			this.#drop();
			throw new Error(
				`somewhere: the bridge on ${this.#target} doesn't answer${said === "" ? "" : `: ${said.trim()}`}`,
			);
		}
		this.#url = url;
		return url;
	}

	/** Whether the bridge at `url` answers within `tries`, a quarter of a second apart. */
	async #answers(url: string, tries: number): Promise<boolean> {
		const health = new URL("/health", url.replace("ws:", "http:"));
		for (let i = 0; i < tries; i++) {
			if (i > 0) await new Promise((resolve) => setTimeout(resolve, 250));
			const ok = await fetch(health, { signal: AbortSignal.timeout(5000) }).then(
				(response) => response.ok,
				() => false,
			);
			if (ok) {
				this.#checked = Date.now();
				return true;
			}
		}
		return false;
	}

	#drop(): void {
		this.#forward?.kill();
		this.#forward = undefined;
		this.#url = undefined;
	}

	close(): void {
		this.#closed = true;
		this.#drop();
	}

	/** Ends this link's bridge, if one runs; a machine asleep or gone has none. */
	async #stop(): Promise<void> {
		const port = this.#bridge?.port;
		this.#bridge = undefined;
		if (port === undefined) return;
		const script = `cd ~/${FOLDER} && grep -aq "bridge-.*${port}" "/proc/$(cat pid-${port})/cmdline" && kill "$(cat pid-${port})"; rm -f pid-${port} bridge-${port}.log`;
		await run(this.#target, script).catch(() => {});
	}

	/** Closes the link for good, its bridge with it. */
	async uninstall(): Promise<void> {
		this.close();
		await this.#stop();
	}
}

/** A free port on this device. `sw machine forward --listen-port 0` binds one too, but reports it as 0. */
function freePort(): Promise<number> {
	return new Promise((resolve, reject) => {
		const probe = createServer();
		probe.once("error", reject);
		probe.listen(0, "127.0.0.1", () => {
			const address = probe.address();
			probe.close(() => (address !== null && typeof address === "object" ? resolve(address.port) : reject()));
		});
	});
}

/** The running Linux machines, once each: every enrolled daemon lists the cloud's. */
export async function running(): Promise<{ target: string; detail: string }[]> {
	type Row = { key?: string; current?: Record<string, unknown> };
	const { rows = [] } = JSON.parse(await sw(["admin", "view", "machines", "-o", "json"])) as { rows?: Row[] };
	const found = new Map<string, { target: string; detail: string }>();
	for (const { current } of rows) {
		if (current?.observed !== "running" || !String(current.platform).startsWith("linux")) continue;
		const target = String(current.machine);
		if (!found.has(target))
			found.set(target, { target, detail: `${Math.round(Number(current.memory_mib ?? 0) / 1024)} GiB` });
	}
	return [...found.values()];
}
