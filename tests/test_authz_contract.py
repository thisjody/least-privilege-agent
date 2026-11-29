"""One table of cases, run against LocalAuthorizer (the fake) and a real OpenFGA server, for the agent's side; both
get the same person's side (PEOPLE), as the org would answer it.

The real server: OPENFGA_URL if set (it must accept store creation), else the pinned `openfga` release is downloaded
(sha256-checked), run with the in-memory datastore, and the model is compiled from model.fga by the pinned `fga` CLI.
Skipped only if the download fails, and the skip says so.
"""
from __future__ import annotations

import hashlib
import io
import os
import platform
import socket
import subprocess
import tarfile
import time
from pathlib import Path

import httpx
import pytest

from lpa.policy.authz import MODEL_PATH, LocalAuthorizer, OpenFGAAuthorizer

OPENFGA = ("https://github.com/openfga/openfga/releases/download/v1.22.1/openfga_1.22.1_linux_{arch}.tar.gz",
           {"amd64": "80d2d4b582762c02dc86b1246f7f6f54d6854259727b36e5b5c43ba90792814a",
            "arm64": "57678dc8697a224cc867081993d3a3676e005ce19d787463c913c73aed75cf5c"}, "openfga")
FGA_CLI = ("https://github.com/openfga/cli/releases/download/v0.8.2/fga_0.8.2_linux_{arch}.tar.gz",
           {"amd64": "e48c4a73cf68031fe9fc0827f1462a9b2d6981e3d2e9b82f1e1c2e120c293443",
            "arm64": "53466aa8fa3bcdf00aa118aabb90c81aedc178501169f53df167aac4e4638e3a"}, "fga")

TUPLES = [
    ("user:alice", "can_call", "tool:list_grants"), ("agent:lpa-agent", "can_call", "tool:list_grants"),
    ("user:alice", "can_call", "tool:propose_cut"), ("agent:lpa-agent", "can_call", "tool:propose_cut"),
    ("agent:lpa-agent", "reader", "app:crm"), ("agent:lpa-agent", "reader", "app:sales"),
    ("user:bob@example.com", "can_call", "tool:list_grants"),
    ("agent:other", "can_call", "tool:propose_cut"),  # another agent, which alice never allowed
    ("user:carol", "can_call", "tool:apply_cut"), ("agent:lpa-agent", "can_call", "tool:apply_cut"),
]



class People:
    """The person's side, as the org answers it: alice has crm and hr.v2 (not sales), bob has crm."""
    HAS = {("alice", "crm"), ("alice", "hr.v2"), ("bob@example.com", "crm")}

    def may_use(self, user: str, app: str) -> bool:
        return (user, app) in self.HAS


PEOPLE = People()

# (user, agent, tool, resource, allowed)
CASES = [
    ("alice", "lpa-agent", "list_grants", None, True),
    ("alice", "lpa-agent", "list_grants", "crm", True),
    ("alice", "lpa-agent", "propose_cut", "crm", True),
    ("alice", "lpa-agent", "propose_cut", "hr.v2", False),      # agent can't read hr.v2
    ("alice", "lpa-agent", "propose_cut", "sales", False),      # the agent can, but the org says alice can't
    ("alice", "lpa-agent", "usage_summary", "crm", False),      # no tool grant at all
    ("alice", "other", "propose_cut", "crm", False),            # other agent: no reader, alice didn't allow it
    ("bob@example.com", "lpa-agent", "list_grants", "crm", True),
    ("bob@example.com", "lpa-agent", "propose_cut", "crm", False),  # bob never allowed propose_cut
    ("carol", "lpa-agent", "apply_cut", None, True),            # the policy allows it; the agent has no such tool
    ("mallory", "lpa-agent", "list_grants", None, False),
    ("alice", "mallory", "list_grants", None, False),
    ("", "lpa-agent", "list_grants", None, False),              # no named person
    ("*", "lpa-agent", "list_grants", None, False),             # no wildcard
    ("alice#member", "lpa-agent", "list_grants", None, False),  # no userset injection
    ("alice", "lpa-agent", "list_grants", "crm extra", False),
    ("alice\n", "lpa-agent", "list_grants", None, False),          # a trailing newline is not alice
]

BAD_TUPLES = [("user:alice", "reader", "app:crm"),          # a person's app access is never a tuple
              ("user:alice", "reader", "tool:list_grants"), ("app:crm", "can_call", "tool:x"),
              ("user:alice", "owner", "app:crm"), ("user:*", "can_call", "tool:list_grants")]


def _arch() -> str:
    return {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[platform.machine().lower()]


def _fetch(spec: tuple, cache: Path) -> Path:
    url, sums, name = spec
    arch = _arch()
    dest = cache / f"{name}-{sums[arch][:12]}"
    if dest.exists():
        return dest
    raw = httpx.get(url.format(arch=arch), follow_redirects=True, timeout=120).content
    if hashlib.sha256(raw).hexdigest() != sums[arch]:
        raise RuntimeError(f"{name} download does not match its pinned sha256")
    with tarfile.open(fileobj=io.BytesIO(raw)) as t:
        member = t.extractfile(name)
        assert member is not None
        cache.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(".part")
        tmp.write_bytes(member.read())
        tmp.chmod(0o755)
        tmp.replace(dest)
    return dest


def _port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


KEY = os.environ.get("OPENFGA_API_TOKEN") or "contract-test-preshared-key"
AUTH = {"Authorization": f"Bearer {KEY}"}


@pytest.fixture(scope="module")
def fga_url():
    if os.environ.get("OPENFGA_URL"):
        yield os.environ["OPENFGA_URL"]
        return
    cache = Path.home() / ".cache" / "lpa-openfga"
    try:
        binary = _fetch(OPENFGA, cache)
    except Exception as e:  # noqa: BLE001
        pytest.skip(f"could not download the pinned openfga release: {e!r}")
    http, grpc = _port(), _port()
    proc = subprocess.Popen([str(binary), "run", "--datastore-engine", "memory", f"--http-addr=127.0.0.1:{http}",
                             f"--grpc-addr=127.0.0.1:{grpc}", "--playground-enabled=false", "--metrics-enabled=false"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            # the key goes in the environment, never on the command line
                            env={**os.environ, "OPENFGA_AUTHN_METHOD": "preshared",
                                 "OPENFGA_AUTHN_PRESHARED_KEYS": KEY})
    url = f"http://127.0.0.1:{http}"
    try:
        for _ in range(100):
            try:
                if httpx.get(f"{url}/healthz", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        else:
            raise RuntimeError("openfga did not become healthy")
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def _model_json() -> str:
    try:
        cli = _fetch(FGA_CLI, Path.home() / ".cache" / "lpa-openfga")
    except Exception as e:  # noqa: BLE001
        pytest.skip(f"could not download the pinned fga CLI: {e!r}")
    return subprocess.run([str(cli), "model", "transform", "--file", str(MODEL_PATH), "--input-format", "fga"],
                          check=True, capture_output=True, text=True, timeout=60).stdout


def _key(t):
    return {"user": t[0], "relation": t[1], "object": t[2]}


@pytest.fixture(scope="module")
def real(fga_url):
    store_id = httpx.post(f"{fga_url}/stores", json={"name": "lpa-contract"}, headers=AUTH, timeout=10).json()["id"]
    r = httpx.post(f"{fga_url}/stores/{store_id}/authorization-models", content=_model_json(),
                   headers={"content-type": "application/json", **AUTH}, timeout=10)
    r.raise_for_status()
    model_id = r.json()["authorization_model_id"]
    w = httpx.post(f"{fga_url}/stores/{store_id}/write", timeout=10, headers=AUTH,
                   json={"writes": {"tuple_keys": [_key(t) for t in TUPLES]}, "authorization_model_id": model_id})
    w.raise_for_status()
    return fga_url, store_id, model_id


@pytest.mark.parametrize("case", CASES, ids=[f"{c[0]}-{c[1]}-{c[2]}-{c[3]}" for c in CASES])
def test_local(case):
    u, a, t, r, want = case
    assert LocalAuthorizer(TUPLES, PEOPLE).check(u, a, t, r).allowed is want


@pytest.mark.parametrize("case", CASES, ids=[f"{c[0]}-{c[1]}-{c[2]}-{c[3]}" for c in CASES])
def test_openfga(real, case):
    u, a, t, r, want = case
    assert OpenFGAAuthorizer(*real, people=PEOPLE, token=KEY).check(u, a, t, r).allowed is want


def test_openfga_without_its_key_is_a_deny(real):
    """The server needs its preshared key; a call without it (or with a wrong one) is refused, and that's a no."""
    allowed = [c for c in CASES if c[4]]
    assert allowed
    u, a, t, r, _ = allowed[0]
    assert OpenFGAAuthorizer(*real, people=PEOPLE, token=KEY).check(u, a, t, r).allowed is True
    for bad in (None, "wrong-key"):
        assert OpenFGAAuthorizer(*real, people=PEOPLE, token=bad).check(u, a, t, r).allowed is False


def test_the_key_file_must_be_private(tmp_path, monkeypatch):
    from lpa.policy.authz import openfga_token
    f = tmp_path / "k"
    f.write_text("s3cret\n")
    monkeypatch.delenv("OPENFGA_API_TOKEN", raising=False)
    monkeypatch.setenv("OPENFGA_API_TOKEN_FILE", str(f))
    f.chmod(0o644)
    with pytest.raises(RuntimeError, match="owner only"):
        openfga_token()
    f.chmod(0o600)
    assert openfga_token() == "s3cret"


@pytest.mark.parametrize("bad", BAD_TUPLES)
def test_both_refuse_tuples_the_model_does_not_allow(real, bad):
    url, store_id, model_id = real
    with pytest.raises(ValueError):
        LocalAuthorizer([bad])
    w = httpx.post(f"{url}/stores/{store_id}/write", timeout=10, headers=AUTH,
                   json={"writes": {"tuple_keys": [_key(bad)]}, "authorization_model_id": model_id})
    assert w.status_code == 400


def test_revoke_counts_at_once(real):
    url, store_id, model_id = real
    t = ("user:dave", "can_call", "tool:list_grants")
    a = OpenFGAAuthorizer(url, store_id, model_id, token=KEY)
    for body in ({"writes": {"tuple_keys": [_key(t), _key(("agent:lpa-agent2", "can_call", "tool:list_grants"))]}},
                 None, {"deletes": {"tuple_keys": [_key(t)]}}):
        if body is None:
            assert a.check("dave", "lpa-agent2", "list_grants", None).allowed is True
            continue
        httpx.post(f"{url}/stores/{store_id}/write", json={**body, "authorization_model_id": model_id},
                   headers=AUTH, timeout=10).raise_for_status()
    assert a.check("dave", "lpa-agent2", "list_grants", None).allowed is False


def test_openfga_fails_closed(real):
    url, store_id, model_id = real
    assert OpenFGAAuthorizer(url, store_id, "01HXXXXXXXXXXXXXXXXXXXXXXX", token=KEY).check("alice", "lpa-agent", "list_grants",
                                                                               None).allowed is False
    assert OpenFGAAuthorizer(f"http://127.0.0.1:{_port()}", store_id, model_id, token=KEY).check(
        "alice", "lpa-agent", "list_grants", None).allowed is False


def test_from_file(tmp_path):
    p = tmp_path / "t.txt"
    p.write_text("# who may do what\nuser:alice can_call tool:list_grants  # alice\n\nagent:lpa-agent can_call tool:list_grants\n")
    assert LocalAuthorizer.from_file(p).check("alice", "lpa-agent", "list_grants", None).allowed
    p.write_text("user:alice can_call\n")
    with pytest.raises(ValueError):
        LocalAuthorizer.from_file(p)
