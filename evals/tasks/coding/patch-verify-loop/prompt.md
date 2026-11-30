`test/regressions.test.mjs` fails with three regressions, one each in `src/desks/returns.ts`,
`src/desks/stock.ts` and `src/desks/identify.ts`. Each function's comment states the intended
behaviour.

Fix all three in the source, not the tests. When your surface has `workspace.patch.v1`, apply
the fixes as one patch with `verify` set to
`["node", "--test", "test/regressions.test.mjs"]` and `revert_on_verify_failure: true`, so a
wrong fix is rolled back for you. Otherwise edit the files and run that command yourself.

Change no other file. Finish when `node --test test/*.test.mjs` is green.
