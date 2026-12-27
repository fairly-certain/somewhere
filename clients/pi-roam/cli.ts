// Runs the `somewhere` CLI, the plugin's one way to `swd`.
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const SW = join(homedir(), ".local/bin/somewhere");
/** The installed `somewhere`, else the one on the PATH (an app started from Finder has a short one). */
export const command = () => (existsSync(SW) ? SW : "somewhere");

/** Runs `somewhere` with `args` (no shell), `input` on its standard input; its standard output. */
export function sw(args: readonly string[], input?: string, timeout = 60_000): Promise<string> {
	return new Promise((resolve, reject) => {
		const child = execFile(command(), [...args], { timeout, maxBuffer: 16 * 1024 * 1024 }, (error, stdout, stderr) =>
			error ? reject(new Error(stderr.trim().slice(-400) || error.message)) : resolve(stdout),
		);
		child.stdin?.on("error", () => {});
		child.stdin?.end(input ?? "");
	});
}
