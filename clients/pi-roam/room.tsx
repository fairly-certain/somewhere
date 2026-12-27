// The Compute Room's view: what needs a person, machines with wake and sleep, providers with what is left, and failures.
import { Button, Meter, Text } from "@earendil-works/elanor-react";
import { ErrorLine, type ThingViewProps, useAction, useMessages } from "@earendil-works/pi-roam/v1/web";
import { type ReactNode, useState } from "react";
import type { RoomKind } from "./contract.ts";
import { messages } from "./messages.ts";
import styles from "./room.module.css";
import type { Machine, Provider, Snapshot } from "./snapshot.ts";

/** Dollars; small hourly rates keep a third decimal, as $0.018 and $0.02 are not the same price. */
const usd = (amount: number) => `$${amount.toFixed(amount > 0 && amount < 0.1 ? 3 : 2)}`;

/** `vpn.gateway.status.v1` as people read it: `vpn gateway status`. */
const plain = (capability: string) => capability.replace(/\.v\d+$/, "").replaceAll(".", " ");

const running = (machine: Machine) => machine.state === "running";

/** A titled list; nothing at all without rows, unless `empty` says what that means. */
function Section({ title, empty, children }: { title: string; empty?: string; children: ReactNode[] }) {
	if (children.length === 0 && empty === undefined) return null;
	return (
		<section className={styles.section}>
			<h2 className={styles.heading}>{title}</h2>
			{children.length > 0 ? <ul className={styles.list}>{children}</ul> : <Text>{empty}</Text>}
		</section>
	);
}

export function RoomScreen({ held }: ThingViewProps<typeof RoomKind, ["snapshot"]>) {
	const { t } = useMessages(messages);
	const action = useAction(held);
	/** The wake or sleep clicked once, waiting for its confirming click. */
	const [armed, setArmed] = useState("");
	const read = held.can.read;
	const control = held.can.control;
	if (held.data.snapshot === "") return <Text className={styles.loading}>{t("reading")}</Text>;
	const snapshot = JSON.parse(held.data.snapshot) as Snapshot;
	const machines = snapshot.machines.toSorted((a, b) => Number(running(b)) - Number(running(a)));
	const fleet = (verb: "wake" | "sleep", { name: machine, host }: Machine) => {
		const key = `${verb}:${host}:${machine}`;
		return (
			<Button
				data-room-fleet={key}
				density="compact"
				hierarchy={armed === key ? "primary" : "secondary"}
				onBlur={() => setArmed("")}
				onClick={() => {
					if (armed !== key) return setArmed(key);
					setArmed("");
					action.run((ctx) => control![verb]({ machine, host }, ctx));
				}}
				pending={action.pending}
			>
				{armed === key ? t("confirm") : t(verb)}
			</Button>
		);
	};
	const cost = (rate: number | null) => (rate === null ? "" : rate === 0 ? t("free") : t("perHour", usd(rate)));
	const billing = (one: Provider) =>
		one.billing === "included_pool" ? t("included") : one.billing === "payg" ? t("payg") : t("local");
	return (
		<div className={styles.scroller}>
			<div className={styles.room}>
				<header className={styles.summary}>
					<span className={styles.figure}>{t("running", snapshot.machines.filter(running).length)}</span>
					{snapshot.burnUsdHour !== null && <span>{t("burn", usd(snapshot.burnUsdHour))}</span>}
					<span className={styles.end}>{t("readAt", new Date(snapshot.at).toLocaleTimeString())}</span>
					{read !== undefined && (
						<Button
							density="compact"
							hierarchy="tertiary"
							onClick={() => action.run((ctx) => read.refresh(ctx))}
							pending={action.pending}
						>
							{t("refresh")}
						</Button>
					)}
				</header>
				<ErrorLine text={action.error ?? (snapshot.problem || undefined)} />
				<Section title={t("decisions")}>
					{snapshot.decisions.map((one) => (
						<li className={styles.row} data-needs-you="" key={one.id}>
							<span className={styles.name}>{plain(one.title)}</span>
							<span className={styles.detail}>{one.detail}</span>
						</li>
					))}
				</Section>
				<Section empty={t("noMachines")} title={t("machines")}>
					{machines.map((one) => (
						<li className={styles.row} key={`${one.host}:${one.name}`}>
							<span className={styles.dot} data-on={running(one) ? "" : undefined} />
							<span className={styles.name}>{one.name.slice(one.name.indexOf("/") + 1)}</span>
							<span className={styles.detail}>
								{[one.state, one.name.split("/")[0], one.host, `${one.memGiB} GiB`].join(" · ")}
							</span>
							<span className={styles.price}>{running(one) ? cost(one.usdHour) : ""}</span>
							{control !== undefined && (
								<span className={styles.act}>
									{one.canWake && fleet("wake", one)}
									{one.canSleep && fleet("sleep", one)}
								</span>
							)}
						</li>
					))}
				</Section>
				<Section title={t("active")}>
					{snapshot.active.map((one) => (
						<li className={styles.row} key={one.id}>
							<span className={styles.name}>{plain(one.capability)}</span>
							<span className={styles.detail}>{one.state}</span>
						</li>
					))}
				</Section>
				<Section title={t("providers")}>
					{snapshot.providers.map((one) => (
						<li className={styles.row} key={`${one.kind}:${one.instance}`}>
							<span className={styles.dot} data-on={one.healthy ? "" : undefined} />
							<span className={styles.name}>{one.instance}</span>
							<span className={styles.detail}>
								{[
									one.healthy ? undefined : t("down"),
									billing(one),
									one.instance === one.kind ? undefined : one.kind,
								]
									.filter((part) => part !== undefined)
									.join(" · ")}
							</span>
							{one.total !== null && one.remaining !== null && (
								<Meter.Root
									className={styles.meter}
									max={one.total}
									semantic={one.remaining < one.total / 10 ? "warning" : "neutral"}
									value={one.remaining}
								>
									<Meter.Label>{t("left", usd(one.remaining), usd(one.total))}</Meter.Label>
									<Meter.Track>
										<Meter.Indicator />
									</Meter.Track>
								</Meter.Root>
							)}
							<span className={styles.price}>{cost(one.usdHour)}</span>
						</li>
					))}
				</Section>
				<Section title={t("failed")}>
					{snapshot.failed.map((one) => (
						<li className={styles.failure} key={`${one.capability}:${one.error}`}>
							<span className={styles.name}>
								{plain(one.capability)}{" "}
								{one.count > 1 && <span className={styles.count}>{t("times", one.count)}</span>}
							</span>
							<span className={styles.message}>{one.error}</span>
						</li>
					))}
				</Section>
			</div>
		</div>
	);
}
