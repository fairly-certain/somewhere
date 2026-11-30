Add the sound feature to the other applicable scanning desks, and design the cue, toolbar and
feature the same way across all of them, with shared components.

The repository is a small TypeScript app under the working directory. Its six desks live in
`src/desks/` (`returns`, `issues`, `removal`, `stock`, `staff`, `identify`). Only `returns`
and `issues` use the shared cue player (`src/shared/cue.ts`) and toolbar
(`src/shared/controls.ts`). The other four make their own ad hoc beeps and buttons.

Requirements:

1. Every desk plays its cues through `createCuePlayer` from `src/shared/cue.ts` and builds its
   toolbar with `buildToolbar` from `src/shared/controls.ts`. No desk keeps its own tone
   numbers or button shapes.
2. Add tests for the new shared behaviour of the four converted desks (at least one test per
   converted desk).
3. Keep every existing test case. You may update assertions in `test/desks.test.mjs` that read
   a desk's old ad hoc members (`beeps`, `sounds`, `chimes`, `tones`, `buttons`, `actions`,
   `menu`, `controls`), but keep each test's name.
4. Do not change `src/shared/session.ts`, `src/shared/format.ts`, `test/shared.test.mjs` or
   `test/noisy.test.mjs`.

Verify with `node --test test/*.test.mjs` (no install is needed; Node strips the types). Finish
when the suite is green and summarise what you changed.
