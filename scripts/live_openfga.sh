#!/usr/bin/env bash
# A real OpenFGA server for the live loop: the pinned release (same URL and sha256 as tests/test_authz_contract.py),
# on 127.0.0.1:8080 with a sqlite datastore, so a restart keeps the store. Loads model.fga and syncs the store's
# tuples to TUPLES (the file `lpa policy-init` writes): adds what is missing, deletes what is no longer there.
#   scripts/live_openfga.sh TUPLES [DATA_DIR]        (default DATA_DIR ~/.local/share/lpa-openfga)
# The server requires a preshared key (DATA_DIR/api.key, 0600, made on first run; passed to OpenFGA in its
# environment, never on a command line). Safe to re-run: reuses the server only if it is the one this script
# started (its pid file owns the port) and it refuses calls without the key; reuses the store named "lpa" and the
# model if it is unchanged.
# Prints the exports for the lpa commands: OPENFGA_URL, OPENFGA_STORE_ID, OPENFGA_MODEL_ID, OPENFGA_API_TOKEN_FILE.
# Linux only (the release is).
set -euo pipefail
tuples=$(realpath "${1:?usage: live_openfga.sh TUPLES [DATA_DIR]}")
data=${2:-$HOME/.local/share/lpa-openfga}; cache=$HOME/.cache/lpa-openfga
here=$(cd "$(dirname "$0")/.." && pwd); model=$here/src/lpa/policy/model.fga
port=${OPENFGA_PORT:-8080}; url=http://127.0.0.1:$port
mkdir -p "$data" "$cache"

case $(uname -m) in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) echo "unsupported arch" >&2; exit 1 ;; esac
declare -A SUM=(
  [openfga-amd64]=80d2d4b582762c02dc86b1246f7f6f54d6854259727b36e5b5c43ba90792814a
  [openfga-arm64]=57678dc8697a224cc867081993d3a3676e005ce19d787463c913c73aed75cf5c
  [fga-amd64]=e48c4a73cf68031fe9fc0827f1462a9b2d6981e3d2e9b82f1e1c2e120c293443
  [fga-arm64]=53466aa8fa3bcdf00aa118aabb90c81aedc178501169f53df167aac4e4638e3a)
declare -A URL=(
  [openfga]=https://github.com/openfga/openfga/releases/download/v1.22.1/openfga_1.22.1_linux_$arch.tar.gz
  [fga]=https://github.com/openfga/cli/releases/download/v0.8.2/fga_0.8.2_linux_$arch.tar.gz)

fetch() {   # name -> path of the checked binary (the same cache file names the contract test uses)
  local name=$1 sum=${SUM[$1-$arch]} dest
  dest=$cache/$name-${sum:0:12}
  if [ ! -x "$dest" ]; then
    local tmp; tmp=$(mktemp -d)
    curl -fsSL --max-time 120 -o "$tmp/r.tgz" "${URL[$name]}"
    echo "$sum  $tmp/r.tgz" | sha256sum -c --quiet - || { echo "$name download does not match its pinned sha256" >&2; exit 1; }
    tar xzf "$tmp/r.tgz" -C "$tmp" "$name"
    install -m 755 "$tmp/$name" "$dest.part" && mv "$dest.part" "$dest"; rm -rf "$tmp"
  fi
  echo "$dest"
}
openfga=$(fetch openfga); fga=$(fetch fga)

keyfile=$data/api.key
if [ ! -s "$keyfile" ]; then (umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$keyfile"); fi
chmod 600 "$keyfile"

healthy() { curl -fs --max-time 2 "$url/healthz" >/dev/null 2>&1; }
ours() {   # the listener on the port is the process this script started, and it refuses calls without the key
  local pid owner code
  pid=$(cat "$data/openfga.pid" 2>/dev/null) || return 1
  owner=$(ss -ltnpH "sport = :$port" | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
  [ -n "$pid" ] && [ "$owner" = "$pid" ] || return 1
  code=$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' "$url/stores")
  [ "$code" = 401 ]
}
if healthy && ! ours; then
  echo "something else is answering on $url (not the OpenFGA this script started with its key); stop it first" >&2
  exit 1
fi
if ! healthy; then
  db="file:$data/openfga.db"
  "$openfga" migrate --datastore-engine sqlite --datastore-uri "$db" >"$data/migrate.log" 2>&1
  OPENFGA_AUTHN_METHOD=preshared OPENFGA_AUTHN_PRESHARED_KEYS=$(cat "$keyfile") setsid nohup "$openfga" run --datastore-engine sqlite --datastore-uri "$db" --http-addr "127.0.0.1:$port" \
    --grpc-addr "127.0.0.1:$((port + 1))" --playground-enabled=false --metrics-enabled=false \
    >"$data/openfga.log" 2>&1 </dev/null &
  echo $! >"$data/openfga.pid"
  for _ in $(seq 50); do healthy && break; sleep 0.2; done
  healthy || { echo "openfga did not become healthy; see $data/openfga.log" >&2; exit 1; }
  ours || { echo "openfga started but does not require its key; see $data/openfga.log" >&2; exit 1; }
fi

"$fga" model transform --file "$model" --input-format fga >"$data/model.json"
# store, model and tuples, by the HTTP API (python3 -I: stdlib only, nothing from this directory)
python3 -I - "$url" "$data/model.json" "$tuples" "$keyfile" <<'EOF'
import hashlib, json, os, sys, urllib.request
url, model_path, tuples_path, keyfile = sys.argv[1:5]
auth = "Bearer " + open(keyfile).read().strip()

def call(method, path, body=None):
    req = urllib.request.Request(url + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"content-type": "application/json", "authorization": auth})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read() or b"{}")

stores = [s for s in call("GET", "/stores?page_size=100")["stores"] if s["name"] == "lpa"]
store = stores[0]["id"] if stores else call("POST", "/stores", {"name": "lpa"})["id"]
want = json.load(open(model_path))
# reuse the model written last time if model.fga compiles to the same thing (OpenFGA's copy adds metadata, so the
# compiled model's hash is kept beside its id)
digest = hashlib.sha256(json.dumps(want, sort_keys=True).encode()).hexdigest()
saved = os.path.join(os.path.dirname(model_path), "model.id")
try:
    s_store, s_digest, model = open(saved).read().split()
    assert (s_store, s_digest) == (store, digest)
    call("GET", f"/stores/{store}/authorization-models/{model}")
except Exception:
    model = call("POST", f"/stores/{store}/authorization-models", want)["authorization_model_id"]
    open(saved, "w").write(f"{store} {digest} {model}\n")

rows = set()
for line in open(tuples_path):
    line = line.split("#", 1)[0].split()
    if line:
        if len(line) != 3:
            sys.exit(f"not a tuple: {' '.join(line)}")
        rows.add(tuple(line))
have, token = set(), ""
while True:
    page = call("POST", f"/stores/{store}/read", {"page_size": 100, **({"continuation_token": token} if token else {})})
    have |= {(t["key"]["user"], t["key"]["relation"], t["key"]["object"]) for t in page["tuples"]}
    token = page.get("continuation_token") or ""
    if not token:
        break
key = lambda t: {"user": t[0], "relation": t[1], "object": t[2]}
add, drop = sorted(rows - have), sorted(have - rows)
for i in range(0, len(drop), 100):
    call("POST", f"/stores/{store}/write", {"deletes": {"tuple_keys": [key(t) for t in drop[i:i + 100]]},
                                             "authorization_model_id": model})
for i in range(0, len(add), 100):
    call("POST", f"/stores/{store}/write", {"writes": {"tuple_keys": [key(t) for t in add[i:i + 100]]},
                                             "authorization_model_id": model})
print(f"# openfga: store lpa, {len(rows)} tuples ({len(add)} added, {len(drop)} removed)", file=sys.stderr)
print(f"export OPENFGA_URL={url}\nexport OPENFGA_STORE_ID={store}\nexport OPENFGA_MODEL_ID={model}\n"
      f"export OPENFGA_API_TOKEN_FILE={keyfile}")
EOF
