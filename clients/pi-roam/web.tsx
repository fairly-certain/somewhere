// A Somewhere machine's look: the make form lists what runs now; Settings says which it is and what went wrong last.
import { Stack, Text } from "@earendil-works/elanor-react";
import { defineFacet, Translations } from "@earendil-works/pi-roam/v1";
import {
	BuildIcon,
	ComputerIcon,
	ErrorLine,
	type MakeProps,
	type MakeState,
	type ThingSettingsProps,
	thingPage,
	useAction,
	useHeld,
	useMakeState,
	useMessages,
	useWatch,
} from "@earendil-works/pi-roam/v1/web";
import { MachineSettingsExtras } from "@earendil-works/pi-roam/v1/web/environments";
import { useEffect, useEffectEvent, useState } from "react";
import { RoomKind, RoomView, SomewhereMachine } from "./contract.ts";
import { messages } from "./messages.ts";
import { Choices } from "./own.ts";
import { RoomScreen } from "./room.tsx";

type Input = { readonly target: string };
type Choice = { readonly target: string; readonly detail: string };

export default defineFacet((_host, self) => {
	thingPage(self, SomewhereMachine, {
		title: messages.message("kindTitle"),
		icon: ComputerIcon,
		views: [],
		configuration: true,
		make: { component: Make },
		settings: { component: Settings },
	});
	thingPage(self, RoomKind, {
		title: messages.message("roomTitle"),
		icon: BuildIcon,
		views: [
			{ id: RoomView, title: messages.message("view"), area: "main", component: RoomScreen, read: ["snapshot"] },
		],
	});
	self.contribute(Translations, messages.translations);
});

const NOTHING = [] as const;

function Make({ onState, blocked, prefill }: MakeProps<Input>) {
	const { t } = useMessages(messages);
	const hold = useHeld(Choices, {}, NOTHING);
	const choices = hold.kind === "ready" ? hold.held : undefined;
	const asking = useAction(choices);
	const [listed, setListed] = useState<readonly Choice[] | undefined>(undefined);
	const [target, setTarget] = useState(prefill?.target ?? "");
	const ask = useEffectEvent(() => {
		asking.run(async (ctx) => {
			if (choices !== undefined) setListed(await choices.plain.list(ctx));
		});
	});
	const ready = choices !== undefined;
	useEffect(() => {
		if (ready) ask();
	}, [ready]);
	const name = target.slice(target.indexOf("/") + 1);
	useMakeState(
		onState,
		(): MakeState<Input> =>
			target === "" ? { kind: "missing", line: t("pickOne"), name } : { kind: "ready", input: { target }, name },
		[target, name, t],
	);
	if (hold.kind === "unavailable") return <ErrorLine text={hold.why ?? t("ownerOnly")} />;
	if (hold.kind === "failed") return <ErrorLine text={hold.error} />;
	if (asking.error !== undefined) return <ErrorLine text={asking.error} />;
	if (listed === undefined) return <Text>{t("loading")}</Text>;
	if (listed.length === 0) return <Text>{t("none")}</Text>;
	return (
		<fieldset data-somewhere-choices="" disabled={blocked} style={{ border: 0, margin: 0, padding: 0 }}>
			<legend>{t("choose")}</legend>
			<Stack gap="small">
				{listed.map((one) => (
					<label key={one.target} style={{ display: "flex", gap: "0.5rem", alignItems: "baseline" }}>
						<input
							checked={target === one.target}
							name="somewhere-machine"
							onChange={() => setTarget(one.target)}
							style={{ accentColor: "var(--semantic-color-background-fill-selected)" }}
							type="radio"
							value={one.target}
						/>
						<span>{one.target}</span>
						<span style={{ color: "var(--semantic-color-text-secondary)" }}>{one.detail}</span>
					</label>
				))}
			</Stack>
		</fieldset>
	);
}

function Settings({ workspace, thing, readOnly, held }: ThingSettingsProps<typeof SomewhereMachine>) {
	const { t } = useMessages(messages);
	const target = useWatch(held.plain.target);
	const problem = useWatch(held.plain.problem) ?? "";
	return (
		<>
			<Text>
				{t("runsOn")} {target}
			</Text>
			{problem !== "" && <ErrorLine text={`${t("lastProblem")}: ${problem}`} />}
			<MachineSettingsExtras machine={thing} readOnly={readOnly} workspace={workspace} />
		</>
	);
}
