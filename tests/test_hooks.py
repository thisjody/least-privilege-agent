"""The Arcade webhook server: auth, fail-closed paths, and responses valid against the pinned Arcade schema."""
from __future__ import annotations

from pathlib import Path

import jsonschema
import pytest
import yaml
from starlette.testclient import TestClient

from lpa import store
from lpa.gateway import hooks
from lpa.gateway.hooks import create_app
from lpa.models import Grant, User
from lpa.policy.authz import LocalAuthorizer
from lpa.receipts import Chain, Signer

SCHEMA = yaml.safe_load((Path(hooks.__file__).parent / "schema" / "schema.yaml").read_text())
TOKEN = "s3cret-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
TUPLES = [("user:alice", "can_call", "tool:list_grants"), ("agent:lpa-agent", "can_call", "tool:list_grants"),
          ("agent:lpa-agent", "reader", "app:crm"),
          ("user:alice", "can_call", "tool:propose_cut"), ("agent:lpa-agent", "can_call", "tool:propose_cut")]


class Org:
    """The person's side: alice has access to crm in the org."""
    def may_use(self, user, app):
        return (user, app) == ("alice", "crm")


ORG = Org()


def valid(name: str, obj) -> None:
    jsonschema.Draft202012Validator({"$ref": f"#/components/schemas/{name}", "components": SCHEMA["components"]}
                                    ).validate(obj)


class Raising:
    def check(self, *a):
        raise RuntimeError("policy down")


class DownChain(Chain):
    def append(self, *a, **kw):
        raise OSError("disk full")


@pytest.fixture
def env(tmp_path):
    eng = store.connect(f"sqlite:///{tmp_path}/x.db")
    chain = Chain(eng, Signer.generate())
    return eng, chain, TestClient(create_app(eng, chain, LocalAuthorizer(TUPLES, ORG), token=TOKEN))


def pre_req(tool="ListGrants", kit="Lpa", user="alice", inputs=None, exec_id="exec_1", agent=None):
    ctx = {"user_id": user}
    if agent:
        ctx["agent"] = agent
    r = {"execution_id": exec_id, "tool": {"name": tool, "toolkit": kit, "version": "0.1.0"},
         "inputs": {"app": "crm"} if inputs is None else inputs, "context": ctx}
    valid("PreHookRequest", r)
    return r


def post_req(exec_id="exec_1", tool="ListGrants", user="alice"):
    r = {"execution_id": exec_id, "tool": {"name": tool, "toolkit": "Lpa", "version": "0.1.0"},
         "inputs": {"app": "crm"}, "success": True, "output": {"permsets": []}, "context": {"user_id": user}}
    valid("PostHookRequest", r)
    return r


def calls(chain):
    return [r["body"] for r in chain.all() if r["body"]["kind"] == "call"]


def test_health(env):
    _, _, c = env
    r = c.get("/health")
    assert r.status_code == 200
    valid("HealthResponse", r.json())


@pytest.mark.parametrize("path", ["/access", "/pre", "/post"])
@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer wrong"}, {"Authorization": TOKEN},
                                     {"Authorization": f"Basic {TOKEN}"}, {"Authorization": "Bearer "}])
def test_auth_required(env, path, headers):
    _, chain, c = env
    r = c.post(path, json=pre_req(), headers=headers)
    assert r.status_code == 401
    valid("ErrorResponse", r.json())
    assert calls(chain) == []


def test_no_token_configured_refuses_everything(tmp_path):
    eng = store.connect(f"sqlite:///{tmp_path}/x.db")
    c = TestClient(create_app(eng, Chain(eng, Signer.generate()), LocalAuthorizer(TUPLES, ORG), token=""))
    assert c.post("/pre", json=pre_req(), headers={"Authorization": "Bearer "}).status_code == 401


def test_pre_allows_and_records_once(env):
    _, chain, c = env
    for _ in range(2):  # Arcade retries: same execution id, same answer, one receipt
        r = c.post("/pre", json=pre_req(), headers=AUTH)
        assert r.status_code == 200 and r.json() == {"code": "OK"}
        valid("PreHookResult", r.json())
    [b] = calls(chain)
    assert b["subject"] == "list_grants" and b["actor"] == {"user": "alice", "agent": "lpa-agent"}
    assert b["data"]["allowed"] is True and b["data"]["resource"] == "crm"


@pytest.mark.parametrize("req", [
    pre_req(user="bob"),                                     # bob allowed nothing
    pre_req(inputs={"app": "hr"}),                           # nobody reads hr
    pre_req(tool="UsageSummary"),                            # no grant for this tool
    pre_req(kit="Okta"),                                     # not our toolkit, even with the same tool name
    pre_req(user="", agent={"id": "agt_1", "issuer": "https://idp", "identifier_value": "bot"}),  # headless agent
    pre_req(inputs={"app": 7}),                              # not an app name
    pre_req(tool="ApplyCut"),
    pre_req(inputs={}),                                      # names no app
])
def test_pre_denies(env, req):
    _, chain, c = env
    r = c.post("/pre", json=req, headers=AUTH)
    assert r.status_code == 200 and r.json()["code"] == "CHECK_FAILED" and r.json()["error_message"]
    valid("PreHookResult", r.json())
    [b] = calls(chain)
    assert b["data"]["allowed"] is False


@pytest.mark.parametrize("body", [b"not json", b"[]", b'{"tool": {}}', b'{"execution_id": 1, "tool": {"name": "x", '
                                  b'"toolkit": "Lpa"}, "inputs": {}, "context": {}}', b"{" * 10, b" " * (1 << 21)])
@pytest.mark.parametrize("path", ["/pre", "/post"])
def test_malformed_is_check_failed(env, body, path):
    _, _, c = env
    r = c.post(path, content=body, headers={**AUTH, "content-type": "application/json"})
    assert r.status_code == 200 and r.json()["code"] == "CHECK_FAILED"
    valid("PreHookResult" if path == "/pre" else "PostHookResult", r.json())


def test_pre_fails_closed_when_policy_raises(tmp_path):
    eng = store.connect(f"sqlite:///{tmp_path}/x.db")
    chain = Chain(eng, Signer.generate())
    c = TestClient(create_app(eng, chain, Raising(), token=TOKEN))
    r = c.post("/pre", json=pre_req(), headers=AUTH)
    assert r.json()["code"] == "CHECK_FAILED"
    valid("PreHookResult", r.json())
    assert calls(chain)[0]["data"]["allowed"] is False


def test_pre_and_post_fail_closed_when_the_record_fails(tmp_path):
    eng = store.connect(f"sqlite:///{tmp_path}/x.db")
    c = TestClient(create_app(eng, DownChain(eng, Signer.generate()), LocalAuthorizer(TUPLES, ORG), token=TOKEN))
    for path, req, name in (("/pre", pre_req(), "PreHookResult"), ("/post", post_req(), "PostHookResult")):
        r = c.post(path, json=req, headers=AUTH)
        assert r.json()["code"] == "CHECK_FAILED"
        valid(name, r.json())


def test_reused_execution_id_for_a_different_call_is_denied(env):
    _, chain, c = env
    assert c.post("/pre", json=pre_req(), headers=AUTH).json()["code"] == "OK"
    r = c.post("/pre", json=pre_req(tool="ProposeCut", inputs={"app": "crm", "permset": "x", "reason": "unused"}),
               headers=AUTH)
    assert r.json()["code"] == "CHECK_FAILED"
    assert [b["data"]["allowed"] for b in calls(chain)] == [True, False]


def test_post_seals_only_an_allowed_call(env):
    _, chain, c = env
    r = c.post("/post", json=post_req(exec_id="never_pre"), headers=AUTH)
    assert r.json()["code"] == "CHECK_FAILED"
    c.post("/pre", json=pre_req(user="bob", exec_id="denied_pre"), headers=AUTH)
    assert c.post("/post", json=post_req(exec_id="denied_pre", user="bob"), headers=AUTH).json()["code"] == "CHECK_FAILED"
    c.post("/pre", json=pre_req(), headers=AUTH)
    assert c.post("/post", json=post_req(user="bob"), headers=AUTH).json()["code"] == "CHECK_FAILED"  # someone else
    r = c.post("/post", json=post_req(), headers=AUTH)
    assert r.json() == {"code": "OK"}
    valid("PostHookResult", r.json())
    seals = [b for b in calls(chain) if b["data"]["phase"] == "post"]
    assert [s["data"]["allowed"] for s in seals] == [False, False, False, True]
    assert c.post("/post", json=post_req(), headers=AUTH).json() == {"code": "OK"}  # a retry: same seal, no new one
    assert len([b for b in calls(chain) if b["data"]["phase"] == "post"]) == 4
    forged = {**post_req(), "output": {"permsets": ["something else"]}}
    assert c.post("/post", json=forged, headers=AUTH).json()["code"] == "CHECK_FAILED"


def test_retry_allowed_on_record_but_now_revoked_is_denied(tmp_path):
    eng = store.connect(f"sqlite:///{tmp_path}/x.db")
    chain = Chain(eng, Signer.generate())
    ok = TestClient(create_app(eng, chain, LocalAuthorizer(TUPLES, ORG), token=TOKEN))
    assert ok.post("/pre", json=pre_req(), headers=AUTH).json()["code"] == "OK"
    revoked = TestClient(create_app(eng, chain, LocalAuthorizer(TUPLES[2:], ORG), token=TOKEN))
    assert revoked.post("/pre", json=pre_req(), headers=AUTH).json()["code"] == "CHECK_FAILED"
    assert [b["data"]["allowed"] for b in calls(chain)] == [True, False]
    assert ok.post("/post", json=post_req(), headers=AUTH).json()["code"] == "CHECK_FAILED"   # no seal after a refusal


def test_access_filters_and_validates(env):
    _, _, c = env
    kits = {"Lpa": {"tools": {"ListGrants": [{"version": "0.1.0"}], "ProposeCut": [{"version": "0.1.0"}],
                              "UsageSummary": [{"version": "0.1.0"}]}},
            "Okta": {"tools": {"ListGrants": [{"version": "2"}]}}}
    req = {"user_id": "alice", "toolkits": kits}
    valid("AccessHookRequest", req)
    r = c.post("/access", json=req, headers=AUTH)
    valid("AccessHookResult", r.json())
    assert r.json() == {"only": {"Lpa": {"tools": {"ListGrants": [{"version": "0.1.0"}],
                                                   "ProposeCut": [{"version": "0.1.0"}]}}}}
    r = c.post("/access", json={"user_id": "bob", "toolkits": kits}, headers=AUTH)
    valid("AccessHookResult", r.json())
    assert r.json() == {"deny": kits}


@pytest.mark.parametrize("body", [b"nope", b'{"user_id": "alice"}', b'{"user_id": "alice", "toolkits": {"Lpa": 3}}'])
def test_access_malformed_is_a_server_error(env, body):
    _, _, c = env
    r = c.post("/access", content=body, headers={**AUTH, "content-type": "application/json"})
    assert r.status_code == 500
    valid("ErrorResponse", r.json())


def test_create_app_from_env(tmp_path, monkeypatch):
    p = tmp_path / "tuples.txt"
    p.write_text("\n".join(" ".join(t) for t in TUPLES))
    monkeypatch.delenv("OPENFGA_URL", raising=False)
    monkeypatch.setenv("LPA_TUPLES", str(p))
    monkeypatch.setenv("LPA_HOOK_TOKEN", TOKEN)
    monkeypatch.delenv("LPA_ORG", raising=False)
    monkeypatch.delenv("OKTA_ORG_URL", raising=False)
    eng = store.connect(f"sqlite:///{tmp_path}/x.db")
    with store.tx(eng) as conn:      # the fake org in the store is the person's side: alice holds crm
        store.put_users(conn, [User("alice", "employee", "it")])
        store.put_grants(conn, [Grant("g1", "alice", "crm", "crm-read", "read")])
    c = TestClient(create_app(eng, Chain(eng, Signer.generate())))
    assert c.post("/pre", json=pre_req(), headers=AUTH).json() == {"code": "OK"}
    monkeypatch.delenv("LPA_TUPLES")
    with pytest.raises(RuntimeError):
        create_app(eng, Chain(eng, Signer.generate()))
