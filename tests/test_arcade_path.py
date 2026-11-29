"""The Arcade path: the tool server answers only Arcade's signed /worker/* routes (#LPA8), and the agent's tools go
Claude -> Arcade tools.execute -> our hooks -> our tool (#LPA7). Arcade is a fake here that does what the real one
does on this path: /pre hook, then the tool for the named user, then /post hook; a refusal comes back as a failed
execution. The live check is scripts/live_arcade_check.sh."""
from __future__ import annotations

import json
from datetime import date

import httpx
import pytest
from starlette.testclient import TestClient

from lpa import store
from lpa.agent import run, tools
from lpa.gateway.hooks import create_app
from lpa.models import Grant, User
from lpa.policy.authz import LocalAuthorizer, StorePeople
from lpa.receipts import Chain, Signer

TODAY = date(2026, 11, 26)
KEY, HOOK = "arc_test_key", "hook-token"
# The agent's side in OpenFGA; the person's own access (admin holds github and netsuite) is asked of the org.
ALLOW = [(s, "can_call", f"tool:{t}") for s in ("user:admin", "agent:lpa-agent") for t in tools.TOOLS] + \
        [("agent:lpa-agent", "reader", "app:github")]


@pytest.fixture
def world(tmp_path):
    eng = store.connect(f"sqlite:///{tmp_path}/x.db")
    with store.tx(eng) as c:
        store.put_users(c, [User("u1", "employee", "eng")])
        store.put_grants(c, [Grant("g1", "u1", "github", "gh-read", "read"), Grant("g2", "u1", "netsuite", "ns-read", "read"),
                             Grant("own-admin-github", "admin", "github", "gh-admin", "admin"),
                             Grant("own-admin-netsuite", "admin", "netsuite", "ns-admin", "admin")])
    return eng, Chain(eng, Signer.generate()), LocalAuthorizer(ALLOW, people=StorePeople(eng))


def fake_arcade(eng, chain, authz, *, hooks_up=True):
    """A stand-in for api.arcade.dev/v1/tools/execute, wired to our real hooks app and our real tool code."""
    hooks = TestClient(create_app(eng, chain, authz, token=HOOK))
    names = {run.arcade_name(t): t for t in tools.TOOLS}
    n = [0]

    def handle(req: httpx.Request) -> httpx.Response:
        if req.headers.get("authorization") != f"Bearer {KEY}":
            return httpx.Response(401, json={"name": "unauthorized", "message": "invalid API key"})
        b = json.loads(req.content)
        tool = names.get(b["tool_name"])
        if tool is None:
            return httpx.Response(404, json={"name": "tool_not_found", "message": f"tool {b['tool_name']} not found"})
        n[0] += 1
        hook = {"execution_id": f"ex{n[0]}", "tool": {"name": b["tool_name"].split(".")[1], "toolkit": "Lpa",
                "version": "0.1.0"}, "inputs": b["input"], "context": {"user_id": b["user_id"]}}
        denied = {"success": False, "status": "failed", "output": {"error": {
            "kind": "TOOL_RUNTIME_FATAL", "can_retry": False, "message": "CONTEXT_DENIED: {}"}}}
        if not hooks_up:   # every hook is fail closed
            return httpx.Response(200, json={**denied, "output": {"error": {**denied["output"]["error"],
                                  "message": "CONTEXT_DENIED: the pre hook could not be reached"}}})
        pre = hooks.post("/pre", json=hook, headers={"Authorization": f"Bearer {HOOK}"}).json()
        if pre["code"] != "OK":
            denied["output"]["error"]["message"] = f"CONTEXT_DENIED: {pre.get('error_message')}"
            return httpx.Response(200, json=denied)
        value = tools.call(tools.Ctx(eng, chain, authz, b["user_id"], TODAY), tool, **b["input"])
        post = hooks.post("/post", json={**hook, "success": True, "output": value},
                          headers={"Authorization": f"Bearer {HOOK}"}).json()
        if post["code"] != "OK":
            denied["output"]["error"]["message"] = f"CONTEXT_DENIED: {post.get('error_message')}"
            return httpx.Response(200, json=denied)
        return httpx.Response(200, json={"success": True, "status": "success", "output": {"value": value}})

    return httpx.Client(transport=httpx.MockTransport(handle), base_url="https://api.arcade.test")


def calls(chain):
    return [r["body"] for r in chain.all() if r["body"]["kind"] == "call"]


# ---- #LPA7: the agent's tools through Arcade ----

def test_allowed_call_goes_through_the_hooks_and_the_tool(world):
    eng, chain, authz = world
    t = run.ArcadeTools(KEY, "admin", client=fake_arcade(eng, chain, authz))
    out = t("list_grants", {"app": "github"})
    assert out == {"app": "github", "permsets": [{"permset": "gh-admin", "privilege": "admin", "grants": 1},
                                                {"permset": "gh-read", "privilege": "read", "grants": 1}]}
    assert run.result(out)["is_error"] is False
    phases = [(c["data"]["phase"], c["data"]["allowed"]) for c in calls(chain)]
    assert phases == [("pre", True), ("pre", True), ("post", True)]   # /pre hook, the tool's own gate, /post seal


def test_refused_call_is_a_tool_error_and_runs_nothing(world):
    eng, chain, authz = world
    t = run.ArcadeTools(KEY, "admin", client=fake_arcade(eng, chain, authz))
    out = t("propose_cut", {"app": "netsuite", "permset": "ns-read", "reason": "unused"})
    assert "error" in out and "CONTEXT_DENIED" in out["error"]
    assert run.result(out)["is_error"] is True
    assert [(c["data"]["phase"], c["data"]["allowed"]) for c in calls(chain)] == [("pre", False)]
    with eng.connect() as c:
        assert store.all_proposals(c) == []


def test_unknown_person_and_unknown_tool_are_errors(world):
    eng, chain, authz = world
    client = fake_arcade(eng, chain, authz)
    assert "error" in run.ArcadeTools(KEY, "mallory", client=client)("list_grants", {"app": "github"})
    assert "tool_not_found" in run.ArcadeTools(KEY, "admin", client=client)("apply_cut", {"app": "github"})["error"]


def test_hooks_down_is_an_error(world):
    eng, chain, authz = world
    out = run.ArcadeTools(KEY, "admin", client=fake_arcade(eng, chain, authz, hooks_up=False))("list_grants", {"app": "github"})
    assert "error" in out and calls(chain) == []


@pytest.mark.parametrize("answer", [
    httpx.ConnectError("down"),                                      # Arcade unreachable
    httpx.Response(503, text="upstream unavailable"),                # not JSON
    httpx.Response(500, json={"message": "internal"}),
    httpx.Response(200, json={"success": True, "status": "success"}),   # "success" with no value
    httpx.Response(200, json={"success": None, "output": {"value": {"app": "github"}}}),
    httpx.Response(200, json=[1, 2]),
])
def test_arcade_failures_are_errors_never_success(answer):
    def handle(req):
        if isinstance(answer, Exception):
            raise answer
        return answer
    t = run.ArcadeTools(KEY, "admin", client=httpx.Client(transport=httpx.MockTransport(handle), base_url="https://x"))
    out = t("list_grants", {"app": "github"})
    assert set(out) == {"error"} and run.result(out)["is_error"] is True


def test_wrong_api_key_is_an_error(world):
    eng, chain, authz = world
    out = run.ArcadeTools("nope", "admin", client=fake_arcade(eng, chain, authz))("list_grants", {"app": "github"})
    assert "401" in out["error"] and calls(chain) == []


def test_run_needs_arcade_or_direct(world, monkeypatch):
    eng, chain, authz = world
    monkeypatch.delenv("ARCADE_API_KEY", raising=False)
    with pytest.raises(run.NotConfigured, match="--direct"):
        run.run(eng, chain, user="admin", today=TODAY)
    monkeypatch.setenv("ARCADE_API_KEY", KEY)
    with pytest.raises(run.NotConfigured, match="policy"):   # a policy here would be ignored on the Arcade path
        run.run(eng, chain, user="admin", today=TODAY, authz=authz)


def test_run_picks_its_path_and_says_so(world, monkeypatch):
    eng, chain, authz = world
    seen = {}

    async def fake_run(caller, user, prompt):   # stands in for the model: one allowed call, one refused
        seen["ok"] = caller("list_grants", {"app": "github"})
        seen["no"] = caller("list_grants", {"app": "netsuite"})
        return "done"
    monkeypatch.setattr(run, "_run", fake_run)
    via, out = run.run(eng, chain, user="admin", today=TODAY, authz=authz, direct=True)
    assert (via, out) == (run.PATHS["direct"], "done")
    assert seen["ok"]["app"] == "github" and "denied" in seen["no"]
    assert [c["data"]["allowed"] for c in calls(chain)] == [True, False]
    monkeypatch.setenv("ARCADE_API_KEY", KEY)
    monkeypatch.setattr(run, "ArcadeTools", lambda key, user: (lambda tool, args: {"via": "arcade", "key": key}))
    via, _ = run.run(eng, chain, user="admin", today=TODAY)
    assert via == run.PATHS["arcade"] and seen["ok"] == {"via": "arcade", "key": KEY}


def test_the_prompt_names_the_apps_to_review(world, monkeypatch):
    """None of the tools lists apps, so the run has to say which ones there are, or the model can't start."""
    eng, chain, authz = world
    seen = {}

    async def fake_run(caller, user, prompt):
        seen["prompt"] = prompt
        return "done"
    monkeypatch.setattr(run, "_run", fake_run)
    run.run(eng, chain, user="admin", today=TODAY, authz=authz, direct=True)
    with eng.connect() as c:
        apps = sorted({r.app for r in c.execute(store.grants.select().where(store.grants.c.present))})
    assert apps and all(a in seen["prompt"] for a in apps)   # every app, including the ones the agent may not read
    from lpa.models import REASONS
    assert all(f"`{r}`" in seen["prompt"] for r in REASONS)  # and the reasons propose_cut takes, or it has to guess


def test_arcade_client_ignores_proxy_env():
    assert run.ArcadeTools(KEY, "admin")._http._trust_env is False


def test_a_failing_log_line_is_still_a_deny(world, monkeypatch):
    eng, chain, authz = world
    from lpa.gateway import hooks as hooks_mod

    def boom(*a, **k):
        raise RuntimeError("log down")
    monkeypatch.setattr(hooks_mod.log, "info", boom)
    c = TestClient(create_app(eng, chain, authz, token=HOOK), raise_server_exceptions=False)
    r = c.post("/pre", headers={"Authorization": f"Bearer {HOOK}"},
               json={"execution_id": "e1", "tool": {"name": "ListGrants", "toolkit": "Lpa", "version": "0.1.0"},
                     "inputs": {"app": "github"}, "context": {"user_id": "admin"}})
    assert r.status_code == 200 and r.json()["code"] == "CHECK_FAILED"


def test_arcade_names():
    assert [run.arcade_name(t) for t in tools.TOOLS] == ["Lpa.ListGrants", "Lpa.UsageSummary", "Lpa.ListGroups",
                                                         "Lpa.ProposeCut"]


# ---- #LPA8: the tool server answers only Arcade's signed routes ----

SECRET = "worker-secret-for-tests-0123456789abcdef"


@pytest.fixture
def worker(monkeypatch, tmp_path):
    pytest.importorskip("arcade_mcp_server")
    monkeypatch.setenv("ARCADE_WORKER_SECRET", SECRET)
    monkeypatch.setenv("LPA_DB", f"sqlite:///{tmp_path}/w.db")
    monkeypatch.setenv("LPA_KEY", str(tmp_path / "k.pem"))
    with TestClient(tools.worker_app()) as c:
        yield c


def signed():
    import jwt
    return {"Authorization": "Bearer " + jwt.encode({"aud": "worker", "ver": "1"}, SECRET, algorithm="HS256")}


@pytest.mark.parametrize("method,path", [("POST", "/mcp"), ("POST", "/mcp/"), ("GET", "/mcp"), ("GET", "/docs"),
                                         ("GET", "/openapi.json"), ("POST", "//mcp"), ("GET", "/")])
def test_plain_mcp_route_is_refused(worker, method, path):
    init = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    r = worker.request(method, path, json=init, headers={"Accept": "application/json, text/event-stream"})
    assert r.status_code == 404
    r = worker.request(method, path, json=init, headers={**signed(), "Accept": "application/json, text/event-stream"})
    assert r.status_code == 404


def test_signed_worker_request_lists_the_tools(worker):
    r = worker.get("/worker/tools", headers=signed())
    assert r.status_code == 200
    text = json.dumps(r.json())
    assert all(n in text for n in ("ListGrants", "UsageSummary", "ListGroups", "ProposeCut"))
    assert worker.get("/worker/health").status_code == 200


def test_unsigned_worker_request_is_refused(worker):
    assert worker.get("/worker/tools").status_code in (401, 403)
    import jwt
    bad = {"Authorization": "Bearer " + jwt.encode({"aud": "worker", "ver": "1"}, "wrong-secret-0123456789abcdef-0123", algorithm="HS256")}
    assert worker.get("/worker/tools", headers=bad).status_code in (401, 403)


def test_worker_will_not_start_without_its_secret(monkeypatch):
    pytest.importorskip("arcade_mcp_server")
    monkeypatch.delenv("ARCADE_WORKER_SECRET", raising=False)
    with pytest.raises(RuntimeError, match="ARCADE_WORKER_SECRET"):
        tools.worker_app()
