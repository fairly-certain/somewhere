// What the room shows, read from `swd`'s Views and `somewhere status`.
export type Provider = {
	instance: string;
	kind: string;
	healthy: boolean;
	usdHour: number | null;
	billing: string | null;
	remaining: number | null;
	total: number | null;
};
export type Machine = {
	/** `<instance>/<machine>`, as the CLI takes it. */
	name: string;
	/** The daemon's host that wakes and sleeps it. */
	host: string;
	state: string;
	memGiB: number;
	usdHour: number | null;
	canWake: boolean;
	canSleep: boolean;
};
export type Operation = { id: string; capability: string; state: string };
/** Failures of one capability with one message, newest first. */
export type Failure = { capability: string; error: string; count: number };
export type Decision = { id: string; title: string; detail: string };
export type Snapshot = {
	at: number;
	/** Why the last read failed; `""`: it didn't. */
	problem: string;
	/** What runs now costs this an hour; `null`: `somewhere status` didn't say. */
	burnUsdHour: number | null;
	providers: Provider[];
	machines: Machine[];
	active: Operation[];
	failed: Failure[];
	decisions: Decision[];
};
