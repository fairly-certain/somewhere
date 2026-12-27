// Reads `swd`'s Views and `somewhere status` into a `Snapshot`.
import type { Decision, Failure, Snapshot } from "./snapshot.ts";

/** Runs `somewhere` with `args` and answers its standard output. */
export type Run = (args: readonly string[]) => Promise<string>;

// The Views' rows are `swd`'s wire JSON, read field by field.
type Row = {
	[key: string]: unknown;
	current?: Row;
	economics?: Row;
	cost?: Row;
	allowance?: Row;
	result?: Row;
	error?: Row;
};

async function view(run: Run, name: string): Promise<Row[]> {
	return (JSON.parse(await run(["admin", "view", name, "-o", "json"])) as { rows?: Row[] }).rows ?? [];
}

/** States an Operation never leaves; `faulted` is one: `swd` gave up resuming it. */
const DONE = new Set(["succeeded", "failed", "faulted", "outcome_unknown", "cancelled", "abandoned", "undone"]);
const FAILED = new Set(["failed", "faulted", "outcome_unknown"]);

type Status = {
	burn_rate_usd_per_hour?: number;
	workspaces?: { machine: string; rate_usd_per_hour?: number }[];
};

/** What it costs; a CLI that can't say leaves the room without prices, not without machines. */
async function status(run: Run): Promise<Status> {
	try {
		return JSON.parse(await run(["status", "-o", "json"])) as Status;
	} catch {
		return {};
	}
}

/** The first row of each `key`: every enrolled daemon lists the cloud's machines and providers, so they come twice. */
function unique<T>(rows: readonly T[], key: (row: T) => string): T[] {
	const kept = new Map<string, T>();
	for (const row of rows) if (!kept.has(key(row))) kept.set(key(row), row);
	return [...kept.values()];
}

/** The newest failures, one row per capability and message. */
function failures(operations: readonly Row[]): Failure[] {
	const grouped = new Map<string, Failure>();
	for (const row of operations.toReversed()) {
		if (!FAILED.has(String(row.state))) continue;
		const capability = String(row.capability);
		const error = String(row.result?.error?.message ?? row.state).slice(0, 300);
		const key = `${capability} ${error}`;
		const known = grouped.get(key);
		if (known === undefined) grouped.set(key, { capability, error, count: 1 });
		else known.count += 1;
	}
	return [...grouped.values()].slice(0, 8);
}

/** A pending ask: what wants to run, and why. */
function decision(row: Row): Decision {
	const current: Row = row.current ?? row;
	return {
		id: String(current.operation ?? current.id ?? row.key ?? ""),
		title: String(current.capability ?? current.action ?? "ask"),
		detail: String(current.summary ?? current.prompt ?? current.owner ?? ""),
	};
}

export async function collect(run: Run): Promise<Snapshot> {
	const [providers, machines, operations, decisions, costs] = await Promise.all([
		view(run, "providers"),
		view(run, "machines"),
		view(run, "operations"),
		view(run, "decisions"),
		status(run),
	]);
	const rates = new Map(costs.workspaces?.map((one) => [one.machine, one.rate_usd_per_hour ?? null]));
	return {
		at: Date.now(),
		problem: "",
		burnUsdHour: costs.burn_rate_usd_per_hour ?? null,
		providers: unique(
			providers.map((row) => {
				const current: Row = row.current ?? {};
				const economics: Row = current.economics ?? {};
				return {
					instance: String(current.instance),
					kind: String(current.kind),
					healthy: current.health === "ok",
					usdHour: (current.cost?.per_hour as number) ?? null,
					billing: (economics.billing_model as string) ?? null,
					remaining: (economics.allowance?.included_remaining_usd as number) ?? null,
					total: (economics.allowance?.included_total_usd as number) ?? null,
				};
			}),
			(one) => `${one.kind}:${one.instance}`,
		),
		machines: unique(machines, (row) => String(row.current?.external_id ?? row.key)).map((row) => {
			const current: Row = row.current ?? {};
			const name = String(current.machine);
			return {
				name,
				host: String(current.host ?? ""),
				state: String(current.observed),
				memGiB: Math.round(Number(current.memory_mib ?? 0) / 1024),
				usdHour: rates.get(name) ?? null,
				canWake: current.can_wake === true,
				canSleep: current.can_sleep === true,
			};
		}),
		active: operations
			.filter((row) => !DONE.has(String(row.state)))
			.slice(-15)
			.map((row) => ({ id: String(row.id), capability: String(row.capability), state: String(row.state) })),
		failed: failures(operations),
		decisions: decisions.slice(0, 10).map(decision),
	};
}
