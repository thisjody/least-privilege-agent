#!/usr/bin/env bash
# Live check of the Arcade seam: Arcade tools.execute -> our hooks (/access, /pre, /post) -> our tool server.
#   scripts/live_arcade_check.sh [N]        (N allowed calls for the timing, default 50)
# Run it on the machine serving `lpa worker` (port 8002) and `lpa hooks` (port 8100) behind the HTTPS addresses
# your Arcade project points at, with ARCADE_API_KEY set (LPA_SECRETS may name a file to source for it). It stops and
# restarts the hooks process once (check 4) and touches nothing else. LPA_LIVE is the directory holding the live
# lpa.db, key and policy (default ./arcade-live); LPA_PROJECT is this checkout (the default); LPA_TUN_LOG, if set, is
# a cloudflared log to read the hooks address from for the tunnel timing. With OPENFGA_URL and OPENFGA_STORE_ID set, the hooks ask that OpenFGA
# store; otherwise they read the policy.tuples file. LPA_ORG (for example "fake") passes through to the hooks.
set -uo pipefail
N=${1:-50}
[ -n "${LPA_SECRETS:-}" ] && . "$LPA_SECRETS"
: "${ARCADE_API_KEY:?set ARCADE_API_KEY (or LPA_SECRETS to a file that exports it)}"
W=$(realpath "${LPA_LIVE:-arcade-live}"); R=${LPA_PROJECT:-$(cd "$(dirname "$0")/.." && pwd)}; uv=$(command -v uv)
export LPA_DB="sqlite:///$W/lpa.db" LPA_KEY="$W/lpa_key.pem"
if [ -n "${OPENFGA_URL:-}" ] && [ -n "${OPENFGA_STORE_ID:-}" ]; then unset LPA_TUPLES; else export LPA_TUPLES="$W/policy.tuples"; fi
TUN=${LPA_TUN_LOG:-/dev/null}   # a cloudflared log with the hooks tunnel URL, for the tunnel timing (optional)
out=$(mktemp -d); fails=0
( umask 077; printf 'Authorization: Bearer %s\n' "$ARCADE_API_KEY" > "$out/auth" )   # the key stays out of argv

ex() {  # tool app user -> one JSON line: {code, secs, body}
  curl -s -m 30 -o "$out/body" -w '%{http_code} %{time_total}' -X POST https://api.arcade.dev/v1/tools/execute \
    -H @"$out/auth" -H "Content-Type: application/json" \
    -d "{\"tool_name\":\"$1\",\"input\":{\"app\":\"$2\"},\"user_id\":\"$3\"}" > "$out/meta" || echo "000 0" > "$out/meta"
  python3 - "$out/meta" "$out/body" <<'PY'
import json, sys
code, secs = open(sys.argv[1]).read().split()
try: b = json.load(open(sys.argv[2]))
except Exception: b = {}
print(json.dumps({"code": int(code), "secs": float(secs), "body": b}))
PY
}

check() {  # label expect(allowed|refused) tool app user
  local line ok
  line=$(ex "$3" "$4" "$5")
  ok=$(python3 -c '
import json, sys
d = json.loads(sys.argv[1]); b = d["body"] if isinstance(d["body"], dict) else {}
o = b.get("output") or {}
v = o.get("value")
allowed = d["code"] == 200 and b.get("success") is True and isinstance(v, dict) and "denied" not in v and "error" not in v
why = (o.get("error") or {}).get("message") or b.get("message") or (v or {}).get("denied") or ""
print(("allowed" if allowed else "refused") + " | " + str(d["code"]) + " | " + str(why)[:110])' "$line")
  if [ "${ok%% *}" = "$2" ]; then echo "PASS $1 | $ok"; else echo "FAIL $1 | expected $2 | $ok"; fails=$((fails+1)); fi
}

nrec() { python3 -c 'import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute("select count(*) from receipts").fetchone()[0])' "$W/lpa.db" 2>/dev/null || echo "?"; }
hooks_pid() { ss -ltnpH 'sport = :8100' | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2; }   # only the one on 8100
start_hooks() {
  nohup $uv run --quiet --project $R --extra agent lpa hooks --port 8100 >> $W/hooks.log 2>&1 &
  for i in $(seq 40); do curl -s -m 2 -o /dev/null http://127.0.0.1:8100/health && return; sleep 1; done
}
pre_denials() { grep -c 'hook /pre answered CHECK_FAILED' $W/hooks.log; }

echo "== Arcade lists our tools for admin?"
n=$(curl -s -m 20 -H @"$out/auth" "https://api.arcade.dev/v1/tools?toolkit=lpa&user_id=admin" |
    python3 -c 'import sys,json; print(len(json.load(sys.stdin).get("items", [])))' 2>/dev/null || echo 0)
echo "   $n tools"
if [ "$n" = 0 ]; then echo "STOP: Arcade does not list the lpa tools; the dashboard is not pointed at this server yet"; rm -rf "$out"; exit 2; fi

h0=$(wc -l < $W/hooks.log); r0=$(nrec)
echo "== the five seam checks"
check "1 allowed (admin, github)        " allowed Lpa.ListGrants github admin
# a refusal only means something once an allowed call has gone all the way through
if [ "$fails" != 0 ]; then echo "STOP: the allowed call did not go through, so the refusals below would prove nothing"; rm -rf "$out"; exit 1; fi
d0=$(pre_denials)
check "2 policy says no (admin, netsuite)" refused Lpa.ListGrants netsuite admin
if [ "$(pre_denials)" -le "$d0" ]; then echo "FAIL 2 | Arcade refused, but not because our /pre hook said no"; fails=$((fails+1)); fi
check "3 unknown person (mallory)       " refused Lpa.ListGrants github mallory
trap start_hooks EXIT   # whatever happens next, the hooks come back
hp=$(hooks_pid); [ -n "$hp" ] && kill "$hp"
for i in $(seq 20); do curl -s -m 1 -o /dev/null http://127.0.0.1:8100/health || break; sleep 1; done
if curl -s -m 1 -o /dev/null http://127.0.0.1:8100/health; then echo "FAIL 4 | the hooks did not stop"; fails=$((fails+1)); fi
check "4 hooks down (admin, github)     " refused Lpa.ListGrants github admin
start_hooks; trap - EXIT
check "5 hooks back (admin, github)     " allowed Lpa.ListGrants github admin

echo "== timing: $N allowed calls"
h1=$(wc -l < $W/hooks.log)
: > "$out/e2e"
for i in $(seq "$N"); do ex Lpa.ListGrants github admin >> "$out/e2e"; done
T=$(grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' "$TUN" | tail -1)
: > "$out/tun"
[ -n "$T" ] && for i in $(seq 20); do curl -s -m 10 -o /dev/null -w '%{time_total}\n' "$T/health" >> "$out/tun"; done
: > "$out/local"
for i in $(seq 20); do curl -s -m 10 -o /dev/null -w '%{time_total}\n' http://127.0.0.1:8100/health >> "$out/local"; done
tail -n +$((h1+1)) $W/hooks.log | grep -o 'hook /[a-z]* answered [A-Za-z_]* in [0-9.]* ms' > "$out/hooks"
python3 - "$out" "$N" <<'PY'
import json, statistics, sys
d, n = sys.argv[1], int(sys.argv[2])
def pct(xs, q):
    xs = sorted(xs); return xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))] if xs else float("nan")
def line(label, xs, unit="ms"):
    print(f"   {label:38} n={len(xs):3}  p50 {pct(xs, .5):8.1f} {unit}  p95 {pct(xs, .95):8.1f} {unit}")
e2e = [json.loads(l) for l in open(f"{d}/e2e")]
ok = [r for r in e2e if r["code"] == 200 and r["body"].get("success") is True]
print(f"   allowed {len(ok)} of {n}")
line("end to end tools.execute (from lid)", [r["secs"] * 1000 for r in ok])
line("Arcade's own 'duration' field", [float(r["body"]["duration"]) for r in ok if r["body"].get("duration") is not None], "  ")
by = {}
for l in open(f"{d}/hooks"):
    p, ms = l.split()[1], float(l.split()[-2]); by.setdefault(p, []).append(ms)
for p in sorted(by):
    line(f"our {p} handler (hooks.log)", by[p])
line("tunnel round trip lid->Cloudflare->lid", [float(x) * 1000 for x in open(f"{d}/tun")])
line("hooks /health on localhost", [float(x) * 1000 for x in open(f"{d}/local")])
PY

echo "== record"
echo "   receipts $r0 -> $(nrec)"
(cd $W && $uv run --quiet --project $R lpa export rec.jsonl >/dev/null && $uv run --quiet --project $R lpa verify rec.jsonl rec.jsonl.pub.pem) || fails=$((fails+1))
echo "   hook requests since start:"; tail -n +$((h0+1)) $W/hooks.log | grep -o 'hook /[a-z]* answered [A-Za-z_]*' | sort | uniq -c
rm -rf "$out"
[ "$fails" = 0 ] && echo "ALL PASS" || { echo "$fails FAILED"; exit 1; }
