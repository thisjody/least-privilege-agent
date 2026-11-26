#!/usr/bin/env bash
# Run the suite on specter-lid, never on the laptop (feedback_no_tests_on_laptop).
#   scripts/lid_test.sh [pytest args...]        e.g. scripts/lid_test.sh tests/test_receipts.py -q
# Ships this worktree's tracked + untracked (not ignored) files, so uncommitted work is what gets tested.
# Each worktree gets its own dir on lid (named after the worktree), so parallel builders never collide.
set -euo pipefail
here=$(git rev-parse --show-toplevel); name=$(basename "$here")
LID=${LID_RUN:-$HOME/.dev/specter/scripts/lid_run.sh}
args=$(printf '%q ' "$@")
cd "$here"
git ls-files -co --exclude-standard -z | tar czf - --null -T - | timeout "${LID_TIMEOUT:-900}" bash "$LID" \
  "set -e; d=~/scratch/lpa-test/$name; rm -rf \$d; mkdir -p \$d; tar xzf - -C \$d; cd \$d; \
   timeout ${LID_TIMEOUT:-900} ~/.local/bin/uv run --quiet --extra dev ${LPA_EXTRAS:-} python -m pytest $args"
