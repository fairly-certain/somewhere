# ts-desk-app fixture

A small, public stand-in for a real scanning front end: six library "desks" (returns, issues,
removal, stock, staff and identify) over a shared scan session, audio cues and toolbar.

- Zero dependencies and zero network: `node --test test/*.test.mjs` runs in well under a second
  on Node 22.18 or later, which strips the TypeScript types itself.
- The sources use erasable TypeScript only (no enums, namespaces or parameter properties) and
  import each other with explicit `.ts` extensions, so `tsc --noEmit` also checks them when a
  machine has TypeScript.
- The default suite passes. The fixture deliberately keeps latent defects that the default
  suite does not reach. The task packs under `evals/tasks/` add the tests or overlays that expose
  them. Do not fix them here: `gold-findings.yaml` and the graders cite them by line.
- Only `returns` and `issues` use the shared cue player and toolbar. The other four desks
  build their own ad hoc beeps and buttons, which is what the multi-file refactor task unifies.
