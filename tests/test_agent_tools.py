"""The agent's tools as plain functions, through the gate, on the real store. rules.candidates is the real one, so it is
monkeypatched here with a stand-in that returns fixed evidence."""
from __future__ import annotations

from datetime import date

import pytest
from sqlalchemy.exc import IntegrityError

from lpa import rules, store
from lpa.agent import tools
from lpa.models import Grant, Proposal, User
from lpa.policy.authz import LocalAuthorizer
from lpa.receipts import Chain, Signer

TODAY = date(2026, 11, 26)
ALLOW = [(f"{s}", "can_call", f"tool:{t}") for s in ("user:alice", "agent:lpa-agent") for t in tools.TOOLS] + \
        [("agent:lpa-agent", "reader", "app:crm")]


class Org:
    """The person's side: alice has access to crm in the org."""
    def may_use(self, user, app):
        return (user, app) == ("alice", "crm")


@pytest.fixture
def ctx(tmp_path, monkeypatch):
    eng = store.connect(f"sqlite:///{tmp_path}/x.db")
    with store.tx(eng) as c:
        store.put_users(c, [User("u1", "employee", "eng"), User("u2", "contractor", "eng"), User("u3", "employee", "hr")])
        store.put_grants(c, [Grant("g1", "u1", "crm", "crm-read", "read"), Grant("g2", "u2", "crm", "crm-read", "read"),
                             Grant("g3", "u3", "crm", "crm-admin", "admin"), Grant("g4", "u3", "hr", "hr-read", "read")])
        store.put_usage(c, [("u1", "crm", date(2026, 11, 1)), ("u3", "hr", date(2026, 11, 2))])

    def fake(c, *, today, app=None, permset=None, window_days=90):
        rows = [Proposal("g2", "contractor_ended", {"last_used": None, "window_days": 90, "days_seen": 365,
                                                    "user_kind": "contractor"}),
                Proposal("g3", "unused", {"last_used": "2026-01-03", "window_days": 90, "days_seen": 365,
                                          "user_kind": "employee"}),
                Proposal("g4", "unused", {"last_used": None, "window_days": 90, "days_seen": 365,
                                          "user_kind": "employee"})]
        where = {"g2": ("crm", "crm-read"), "g3": ("crm", "crm-admin"), "g4": ("hr", "hr-read")}
        return [p for p in rows if (app is None or where[p.grant_id][0] == app)
                and (permset is None or where[p.grant_id][1] == permset)]

    monkeypatch.setattr(rules, "candidates", fake)
    return tools.Ctx(eng, Chain(eng, Signer.generate()), LocalAuthorizer(ALLOW, Org()), "alice", TODAY)


def kinds(ctx):
    return [r["body"]["kind"] for r in ctx.chain.all()]


def test_read_tools(ctx):
    assert tools.call(ctx, "list_grants", app="crm")["permsets"] == [
        {"permset": "crm-admin", "privilege": "admin", "grants": 1}, {"permset": "crm-read", "privilege": "read", "grants": 2}]
    u = tools.call(ctx, "usage_summary", app="crm")
    assert (u["holders"], u["used_in_window"]) == (3, 1)
    assert tools.call(ctx, "list_groups", app="crm") == {"app": "crm", "classes": []}
    assert kinds(ctx) == ["call"] * 3


def test_propose_cut_writes_proposals_and_one_receipt(ctx):
    r = tools.call(ctx, "propose_cut", app="crm", permset="crm-read", reason="contractor_ended")
    assert r["grants"] == 1 and r["evidence"]["never_used"] == 1
    again = tools.call(ctx, "propose_cut", app="crm", permset="crm-read", reason="contractor_ended")
    assert again["receipt"] == r["receipt"]                      # same evidence: no second propose receipt
    assert kinds(ctx) == ["call", "propose", "call"]
    prop = ctx.chain.get(r["receipt"])["body"]
    assert prop["subject"] == "crm|crm-read|contractor_ended" and prop["actor"] == {"user": "alice", "agent": "lpa-agent"}
    with ctx.eng.connect() as c:
        assert [(p.grant_id, p.reason) for p in store.all_proposals(c)] == [("g2", "contractor_ended")]
    groups = tools.call(ctx, "list_groups", app="crm")["classes"]
    assert groups == [{"permset": "crm-read", "reason": "contractor_ended", "proposed": 1, "route": None,
                       "state": None, "severity": None}]


def test_denied_calls_touch_nothing(ctx):
    assert "denied" in tools.call(ctx, "propose_cut", app="hr", permset="hr-read", reason="unused")
    assert "error" in tools.call(ctx, "propose_cut", app="crm", permset="crm-read", reason="because")
    with ctx.eng.connect() as c:
        assert store.all_proposals(c) == []
    assert kinds(ctx) == ["call", "call"]


def test_propose_all(ctx):
    out = tools.propose_all(ctx.eng, ctx.chain, user="alice", today=TODAY, authz=ctx.authz)
    assert out == {"classes": 2, "proposed": 2, "denied": 1, "errors": 0}   # hr is not readable
    assert kinds(ctx).count("propose") == 2 and kinds(ctx).count("call") == 3


def test_runner_imports_and_builds_its_tools():
    pytest.importorskip("claude_agent_sdk")
    from lpa.agent import run
    assert run.run.__kwdefaults__["prompt"] and set(run._SCHEMAS) == set(tools.TOOLS)


def test_propose_cut_retries_a_lost_receipt_slot(ctx):
    real, lost = ctx.chain.append, []

    def append(*a, **kw):
        if kw.get("conn") is not None and not lost:
            lost.append(1)
            raise IntegrityError("insert", {}, Exception("seq taken"))
        return real(*a, **kw)

    ctx.chain.append = append
    r = tools.call(ctx, "propose_cut", app="crm", permset="crm-read", reason="contractor_ended")
    assert lost and r["grants"] == 1 and kinds(ctx) == ["call", "propose"]


def test_a_failing_tool_is_an_error_not_an_escape(ctx, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(rules, "candidates", boom)
    assert tools.call(ctx, "propose_cut", app="crm", permset="crm-read", reason="unused") == {
        "error": "the tool failed (RuntimeError)"}


def test_run_checks_every_call_and_a_refusal_is_a_tool_error(ctx, monkeypatch):
    """The model's calls go through the gate: an allowed one returns its value, a refused one runs nothing and comes
    back to the model as an error."""
    from lpa.agent import run
    seen = {}

    async def fake_run(caller, user, prompt):   # stands in for the model: one allowed call, one refused
        seen["ok"] = caller("list_grants", {"app": "crm"})
        seen["no"] = caller("list_grants", {"app": "hr"})
        return "done"
    monkeypatch.setattr(run, "_run", fake_run)
    assert run.run(ctx.eng, ctx.chain, user="alice", today=TODAY, authz=ctx.authz) == "done"
    assert seen["ok"]["app"] == "crm" and "denied" in seen["no"]
    assert run.result(seen["ok"])["is_error"] is False and run.result(seen["no"])["is_error"] is True
    assert run.result({"error": "x"})["is_error"] is True
    assert kinds(ctx) == ["call", "call"]


def test_the_prompt_names_the_apps_and_the_reasons(ctx, monkeypatch):
    """None of the tools lists apps, so the run has to say which ones there are, or the model can't start; and the
    reasons propose_cut takes, or it has to guess."""
    from lpa.agent import run
    from lpa.models import REASONS
    seen = {}

    async def fake_run(caller, user, prompt):
        seen["prompt"] = prompt
        return "done"
    monkeypatch.setattr(run, "_run", fake_run)
    run.run(ctx.eng, ctx.chain, user="alice", today=TODAY, authz=ctx.authz)
    assert all(a in seen["prompt"] for a in ("crm", "hr"))   # every app, including the one the agent may not read
    assert all(f"`{r}`" in seen["prompt"] for r in REASONS)
