#!/usr/bin/env bash
# The five-minute demo on the synthetic org, from nothing. Leaves the dashboard running on http://127.0.0.1:8000.
#   scripts/demo.sh [workdir]          (default ./demo; removed and recreated)
# Uses the local fake org. Nothing leaves this machine unless you set OKTA_* and pass --org okta yourself.
set -euo pipefail
dir=${1:-demo}; today=${LPA_TODAY:-2026-11-26}
rm -rf "$dir"; mkdir -p "$dir"; cd "$dir"
export LPA_DB="sqlite:///$PWD/lpa.db" LPA_KEY="$PWD/lpa_key.pem" LPA_TUPLES="$PWD/policy.tuples"
lpa=(uv run --project "$OLDPWD" lpa)

echo "== 1. seed the org"
"${lpa[@]}" seed --today "$today"
# The agent's own permission set leaves out netsuite, so step 4 has something to refuse.
"${lpa[@]}" policy-init "$LPA_TUPLES" --today "$today" --user admin --withhold netsuite

echo "== 2. the agent proposes (same tools and gate as the Claude agent; --agent to use the model)"
"${lpa[@]}" propose --today "$today" --as-user admin

echo "== 3. decide: replay each class on a year of history, then route it"
"${lpa[@]}" decide --today "$today"

echo "== 4. apply what the templates trust"
"${lpa[@]}" auto --today "$today"

echo "== 5. export the signed record and check it offline"
"${lpa[@]}" export record.jsonl
"${lpa[@]}" verify record.jsonl record.jsonl.pub.pem

[ -n "${LPA_NO_SERVE:-}" ] && exit 0
echo "== dashboard: approve a card, undo an automatic class, see the record (Ctrl-C to stop)"
echo "   sign in as the approver shown on each card, e.g.  LPA_DEV_USER=security.lead"
LPA_DEV_USER=${LPA_DEV_USER:-finance.lead} "${lpa[@]}" serve --today "$today"
