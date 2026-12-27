// Writes `bridge.generated.ts`: the bridge's text, for the server facet to put on machines. Run after editing `bridge.mjs`.
import { readFileSync, writeFileSync } from "node:fs";

const at = (name) => new URL(name, import.meta.url);
export const generated = () =>
	`// Generated from bridge.mjs by build-bridge.mjs; edit that and run \`npm run build\`.\n// biome-ignore-all lint/suspicious/noTemplateCurlyInString: it is a program's text.\nexport const BRIDGE =\n\t${JSON.stringify(readFileSync(at("bridge.mjs"), "utf8"))};\n`;
if (import.meta.main) writeFileSync(at("bridge.generated.ts"), generated());
