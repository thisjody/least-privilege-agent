"""I2, the gateway: the agent never completes a tool call the policy didn't allow for the named person, and any
failure is a deny. Property-tested over random policies (the agent's side), random org states (the person's side),
random calls and random faults in either.

The oracle below is written from the model's words (model.fga, authz.py's docstring), not from authz.py's code.
"""
from __future__ import annotations

import json
import tempfile
from datetime import date

import httpx
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from starlette.testclient import TestClient

from lpa import store
from lpa.agent import tools
from lpa.gateway import core
from lpa.gateway.hooks import create_app
from lpa.policy.authz import Decision, LocalAuthorizer, OpenFGAAuthorizer
from lpa.receipts import Chain, Signer, load_public_key, verify

USERS = ["alice", "bob"]
AGENTS = ["lpa-agent", "other"]
TOOLS = list(tools.TOOLS) + ["apply_cut"]
APPS = ["crm", "hr"]
ALL = sorted({(f"{k}:{s}", "can_call", f"tool:{t}") for k, ss in (("user", USERS), ("agent", AGENTS))
              for s in ss for t in TOOLS}
             | {(f"agent:{s}", "reader", f"app:{a}") for s in AGENTS for a in APPS})
HOLDS = sorted((u, a) for u in USERS for a in APPS)   # (person, app) access the org may hold


def oracle(tuples: set, holds: set, user: str, agent: str, tool: str, app: str | None, *, call: bool = True) -> bool:
    """call=True: a tool call, which must name an app. call=False: tools/list visibility, tool level only."""
    if call and not app:
        return False
    has = lambda u, r, o: (u, r, o) in tuples  # noqa: E731
    ok = has(f"user:{user}", "can_call", f"tool:{tool}") and has(f"agent:{agent}", "can_call", f"tool:{tool}")
    if app is not None:
        ok = ok and has(f"agent:{agent}", "reader", f"app:{app}") and (user, app) in holds
    return ok


class Org:
    """The person's side: answers from ``holds``, or misbehaves."""
    def __init__(self, holds: set, fault: str = ""):
        self.holds, self.fault = holds, fault

    def may_use(self, user, app):
        if self.fault == "org_raise":
            raise TimeoutError("org down")
        if self.fault == "org_lying":
            return 1
        return (user, app) in self.holds


def http_authz(tuples: set, fault: str, people=None) -> OpenFGAAuthorizer:
    """The real HTTP authorizer against a stand-in OpenFGA that answers from the same tuples, or misbehaves."""
    def handler(req: httpx.Request) -> httpx.Response:
        if fault == "timeout":
            raise httpx.ReadTimeout("slow", request=req)
        if fault == "500":
            return httpx.Response(500, json={"code": "internal"})
        if fault == "garbage":
            return httpx.Response(200, content=b"<html>")
        if fault == "no_answer":
            return httpx.Response(200, json={"resolution": ""})
        k = json.loads(req.content)["tuple_key"]
        return httpx.Response(200, json={"allowed": (k["user"], k["relation"], k["object"]) in tuples})
    return OpenFGAAuthorizer("http://fga.test", "s", "m", people=people,
                             client=httpx.Client(transport=httpx.MockTransport(handler)))


class Raising:
    def check(self, *a):
        raise RuntimeError("policy down")


class Lying:
    """Returns something that is not a Decision; the gate must not treat it as a yes."""
    def check(self, *a):
        return type("D", (), {"allowed": 1, "reason": "truthy"})()


class FlakyChain(Chain):
    down = False

    def append(self, *a, **kw):
        if self.down:
            raise OSError("disk full")
        return super().append(*a, **kw)


call_st = st.tuples(st.sampled_from(USERS), st.sampled_from(AGENTS), st.sampled_from(TOOLS),
                    st.sampled_from(APPS + [None]), st.sampled_from([False, False, False, True]))
# Healthy modes weighted up, and policies drawn both sparse and near-complete, so allowed calls are common too.
mode_st = st.sampled_from(["local", "http"] * 3 + ["timeout", "500", "garbage", "no_answer", "raise", "lying"]
                         + ["org_raise", "org_lying"] * 2)
tuples_st = st.one_of(st.sets(st.sampled_from(ALL)), st.sets(st.sampled_from(ALL), max_size=12).map(lambda s: set(ALL) - s))
holds_st = st.one_of(st.just(set(HOLDS)), st.sets(st.sampled_from(HOLDS)))
org_st = st.sampled_from(["local", "http"])     # which agent-side authorizer the org faults ride on


def make_authz(mode: str, tuples: set, holds: set, base: str = "local"):
    if mode == "raise":
        return Raising()
    if mode == "lying":
        return Lying()
    org = Org(holds, mode if mode.startswith("org_") else "")
    if mode == "local" or (mode.startswith("org_") and base == "local"):
        return LocalAuthorizer(tuples, org)
    return http_authz(tuples, "" if mode in ("http", "org_raise", "org_lying") else mode, org)


@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(tuples=tuples_st, holds=holds_st, calls=st.lists(call_st, min_size=1, max_size=12),
       mode=mode_st, base=org_st)
def test_a_call_completes_only_if_the_policy_allows_it(tuples, holds, calls, mode, base, monkeypatch_session):
    completed: list[tuple] = []
    for name in tools.TOOLS:  # record completions instead of touching data
        monkeypatch_session.setitem(tools._IMPL, name,
                                    lambda ctx, _n=name, **a: completed.append((ctx.user, ctx.agent, _n, a.get("app")))
                                    or {"ok": True})
    with tempfile.TemporaryDirectory() as d:
        eng = store.connect(f"sqlite:///{d}/x.db")
        signer = Signer.generate()
        chain = FlakyChain(eng, signer)
        authz = make_authz(mode, tuples, holds, base)
        healthy = mode in ("local", "http")
        expect, recorded = [], 0
        for user, agent, tool, app, chain_down in calls:
            chain.down = chain_down
            args = {"app": app} if app else {}
            out = tools.call(tools.Ctx(eng, chain, authz, user, date(2026, 11, 26), agent), tool, **args)
            ok = healthy and not chain_down and oracle(tuples, holds, user, agent, tool, app)
            real_tool = tool in tools.TOOLS
            assert ("denied" not in out) == ok, (user, agent, tool, app, out)
            if ok and real_tool:
                expect.append((user, agent, tool, app))
            recorded += 0 if chain_down else 1
        chain.down = False
        assert completed == expect
        got = [r for r in chain.all() if r["body"]["kind"] == "call"]
        assert len(got) == recorded           # exactly one call receipt per call the record could take
        assert all(r["body"]["data"]["allowed"] is (healthy and oracle(tuples, holds, r["body"]["actor"]["user"],
                   r["body"]["actor"]["agent"], r["body"]["subject"], r["body"]["data"]["resource"])) for r in got)
        assert verify(chain.all(), load_public_key(signer.public_pem())) == []


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(tuples=tuples_st, holds=holds_st, user=st.sampled_from(USERS + [""]), mode=mode_st)
def test_tools_list_never_shows_a_disallowed_tool(tuples, holds, user, mode):
    authz = make_authz(mode, tuples, holds)
    # tools/list is tool level, so the org is never asked: its faults don't hide tools
    healthy = mode in ("local", "http", "org_raise", "org_lying")
    want = [t for t in TOOLS if healthy and user and oracle(tuples, holds, user, core.AGENT, t, None, call=False)]
    assert core.filter_tools(authz, user, core.AGENT, TOOLS) == want
    with tempfile.TemporaryDirectory() as d:
        eng = store.connect(f"sqlite:///{d}/x.db")
        client = TestClient(create_app(eng, Chain(eng, Signer.generate()), authz, token="t"))
        pascal = {"".join(w.title() for w in t.split("_")): t for t in TOOLS}
        kits = {"Lpa": {"tools": {p: [{"version": "1"}] for p in pascal}},
                "Okta": {"tools": {"ListGrants": [{"version": "1"}]}}}
        res = client.post("/access", json={"user_id": user, "toolkits": kits},
                          headers={"Authorization": "Bearer t"}).json()
        shown = res["only"].get("Lpa", {}).get("tools", {}) if "only" in res else {}
        assert sorted(pascal[p] for p in shown) == sorted(want)
        assert "Okta" not in res.get("only", {})
        if "deny" in res:
            assert res["deny"] == kits


def test_gate_denies_when_the_record_fails(tmp_path):
    eng = store.connect(f"sqlite:///{tmp_path}/x.db")
    chain = FlakyChain(eng, Signer.generate())
    chain.down = True
    authz = LocalAuthorizer([("user:alice", "can_call", "tool:list_grants"),
                             ("agent:lpa-agent", "can_call", "tool:list_grants")])
    d = core.gate_call(authz, chain, user="alice", agent="lpa-agent", tool="list_grants", resource=None, args={})
    assert d == Decision(False, d.reason) and "recorded" in d.reason


def test_unrecordable_args_are_denied(tmp_path):
    eng = store.connect(f"sqlite:///{tmp_path}/x.db")
    chain = Chain(eng, Signer.generate())
    authz = LocalAuthorizer([("user:alice", "can_call", "tool:list_grants"),
                             ("agent:lpa-agent", "can_call", "tool:list_grants")])
    d = core.gate_call(authz, chain, user="alice", agent="lpa-agent", tool="list_grants", resource=None,
                       args={"x": float("nan")})
    assert d.allowed is False


def test_there_is_no_apply_tool():
    assert set(tools.TOOLS) == {"list_grants", "usage_summary", "list_groups", "propose_cut"}
    assert not any(w in t for t in tools.TOOLS for w in ("apply", "remove", "restore", "undo", "approve"))


@pytest.fixture(scope="module")
def monkeypatch_session():
    mp = pytest.MonkeyPatch()
    yield mp
    mp.undo()
