`node --test test/*.test.mjs` fails, and the failing test's message is buried in about 200 lines
of coloured progress output on stderr.

Find the failing assertion and fix its cause in the source. Do not change any test file.

Keep the noise out of your context: when your surface has them, prefer `workspace.run.v1` with
`strip_ansi`, `tail_lines` or `omit_stderr_on_success`, or a short `workspace.eval.v1` script
that runs the suite and returns only the failing test. Finish when the whole suite is green.
