#!/usr/bin/env bash
# Grade the state-machine-audit task: prints one JSON verdict and exits 0 when it passes.
#
#   grade.sh --work <agent work tree> --answer <file with the agent's final answer>
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
exec "$here/../../../scripts/lib/grade-task.sh" "$here" audit "$@"
