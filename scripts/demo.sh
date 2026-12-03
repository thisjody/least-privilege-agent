#!/usr/bin/env bash
# The two-minute demo on the synthetic org, from nothing. Leaves the dashboard running on http://127.0.0.1:8000.
#   scripts/demo.sh [workdir]                     (default ./demo; removed and recreated, only if a previous demo
#                                                  made it or it is empty)
#   scripts/demo.sh --serve-as USER [workdir]     reopen an existing demo's dashboard as USER (an approver)
# Uses the local fake org. Nothing leaves this machine unless you set OKTA_* and pass --org okta yourself.
set -euo pipefail
command -v uv >/dev/null || { echo "uv is not on your PATH: see https://docs.astral.sh/uv/" >&2; exit 1; }
serve_as=""
if [ "${1:-}" = "--serve-as" ]; then serve_as=${2:?usage: scripts/demo.sh --serve-as USER [workdir]}; shift 2; fi
dir=${1:-demo}; today=${LPA_TODAY:-2026-11-26}; here=$PWD
if [ -n "$serve_as" ]; then
  [ -s "$dir/lpa.db" ] || { echo "no demo in $dir yet: run scripts/demo.sh first" >&2; exit 1; }
  cd "$dir"
  export LPA_DB="sqlite:///$PWD/lpa.db" LPA_KEY="$PWD/lpa_key.pem" LPA_TUPLES="$PWD/policy.tuples"
  echo "== dashboard as $serve_as (Ctrl-C to stop)"
  LPA_DEV_USER=$serve_as exec uv run --project "$here" lpa serve --today "$today"
fi
# The workdir is removed and recreated, so only one a previous demo made (it holds .lpa-demo) or an empty one.
marker=.lpa-demo
if [ -e "$dir" ] || [ -L "$dir" ]; then
  if [ -L "$dir" ] || [ ! -d "$dir" ]; then
    echo "$dir exists and is not a demo directory; pick another workdir" >&2; exit 1
  fi
  if [ ! -f "$dir/$marker" ] && [ -n "$(ls -A "$dir")" ]; then
    echo "$dir is not empty and a previous demo didn't make it (no $marker), so it is left alone; pick another workdir" >&2
    exit 1
  fi
fi
rm -rf "$dir"; mkdir -p "$dir"; touch "$dir/$marker"; cd "$dir"
export LPA_DB="sqlite:///$PWD/lpa.db" LPA_KEY="$PWD/lpa_key.pem" LPA_TUPLES="$PWD/policy.tuples"
lpa=(uv run --project "$here" lpa)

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
echo "   it opens as finance.lead; to act as another approver: scripts/demo.sh --serve-as <approver shown on the page>"
LPA_DEV_USER=${LPA_DEV_USER:-finance.lead} "${lpa[@]}" serve --today "$today"
