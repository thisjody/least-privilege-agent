"""Severity, replay against a hand-computed history, the routing rule, and idempotent decide."""
import json
from datetime import date, timedelta

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st
from sqlalchemy import select

from lpa import decide, rules, store
from lpa.models import SEVERITY_ORDER, ClassKey, Grant, Replay, Template, User
from lpa.receipts import Chain, Signer, verify

TODAY = date(2025, 12, 31)
OLD = date(2020, 1, 1)


def ago(n):
    return TODAY - timedelta(days=n)


@pytest.fixture
def eng(tmp_path):
    return store.connect(f"sqlite:///{tmp_path}/x.db")


def build(eng):
    """Cuts the history allows: 30, 60 and 90 days ago (history starts 200 days ago; a cut needs 90 days before
    it and 30 after it)."""
    with store.tx(eng) as c:
        store.put_users(c, [User("a", "employee", "eng"), User("b", "employee", "eng"), User("c", "employee", "eng"),
                            User("f", "employee", "eng"), User("e", "employee", "eng"), User("d", "employee", "eng", active=False),
                            User("h", "employee", "eng", active=False), User("s", "service", "data")])
        store.put_grants(c, [Grant("ga", "a", "X", "P", "read", granted_on=OLD),
                             Grant("gb", "b", "X", "P", "read", granted_on=OLD),
                             Grant("gc", "c", "X", "P", "read", granted_on=OLD),
                             Grant("gf", "f", "X", "P", "read", granted_on=ago(130)),
                             Grant("ge2", "e", "X", "P", "read", granted_on=OLD),
                             Grant("gd", "d", "X", "P", "read", granted_on=OLD),
                             Grant("gh", "h", "X", "P", "read", granted_on=OLD),
                             Grant("ge", "a", "X", "Q", "write", granted_on=OLD),
                             Grant("gs", "s", "Y", "R", "write", granted_on=OLD)])
        store.put_usage(c, [("b", "X", ago(200)), ("b", "X", ago(75)), ("c", "X", ago(10)), ("e", "X", ago(60)), ("h", "X", ago(50)),
                            ("s", "Y", ago(5))])
        store.put_template(c, Template("P", "pat", auto=True, threshold=0.02, ceiling="MED"))


def test_replay_matches_hand_count(eng):
    build(eng)
    with eng.connect() as c:
        # a: never used -> cut at 90, 60, 30, never broken            n=3 k=0
        # b: used 75 days ago -> cut only at 90, broken by that use     n=1 k=1
        # c: used 10 days ago -> cut at 90, 60, 30; broken at 30         n=3 k=1
        # f: granted 130 days ago -> too young for the cuts at 90 and 60 n=1 k=0
        # e: used exactly on the cut 60 days ago -> cut at 90 and 60 (a cut's own day is after it), broken at 60
        #                                                                n=2 k=1
        # d, h: off accounts are not in the 'unused' population; ge is another permission set
        assert decide.replay(c, ClassKey("X", "P", "unused"), today=TODAY) == Replay(3, 10, 200)
        # d: cut at 90, 60, 30, n=3 k=0; h: cut at 90 and 60, broken at 60 by the use 50 days ago, n=2 k=1
        assert decide.replay(c, ClassKey("X", "P", "inactive_user"), today=TODAY) == Replay(1, 5, 200)
        assert decide.replay(c, ClassKey("X", "P", "contractor_ended"), today=TODAY) == Replay(0, 0, 200)


def test_replay_no_history(eng):
    with eng.connect() as c:
        r = decide.replay(c, ClassKey("X", "P", "unused"), today=TODAY)
    assert r == Replay(0, 0, 0) and r.rate == 1.0


def test_candidates(eng):
    build(eng)
    with eng.connect() as c:
        got = {p.grant_id: p for p in rules.candidates(c, today=TODAY)}
    # b and c used X inside the window, s used Y 5 days ago; h used X 50 days ago but the account is off
    assert set(got) == {"ga", "gf", "gd", "gh", "ge"}
    assert got["gd"].reason == "inactive_user" and got["ga"].reason == "unused"
    assert got["gh"].evidence == {"last_used": ago(50).isoformat(), "window_days": 90, "days_seen": 200,
                                  "user_kind": "employee"}
    assert got["ga"].evidence["last_used"] is None
    with eng.connect() as c:
        assert [p.grant_id for p in rules.candidates(c, today=TODAY, permset="Q")] == ["ge"]
        # a grant 30 days old isn't called unused; an off account's grants are proposed at any age
        young = rules.candidates(c, today=OLD + timedelta(days=30))
        assert {p.grant_id for p in young} == {"gd", "gh"}


def test_severity():
    g = Grant("g", "u", "a", "p", "read")
    assert decide.severity(g) == "LOW"
    assert decide.severity(g, "service") == "MED"
    assert decide.severity(Grant("g", "u", "a", "p", "write"), "break_glass") == "HIGH"
    assert decide.severity(Grant("g", "u", "a", "p", "admin"), "service") == "HIGH"
    assert decide.severity(Grant("g", "u", "a", "p", "admin")) == "HIGH"


sev = st.sampled_from(["LOW", "MED", "HIGH"])
templates = st.none() | st.builds(Template, permset=st.just("p"), approver=st.just("pat"), auto=st.booleans(),
                                  threshold=st.sampled_from([0.0, 0.02, 0.25, 1.0]) | st.floats(0, 1), ceiling=sev)
AUTO = dict(permset="p", approver="pat", auto=True)


@settings(max_examples=400)
@given(t=templates, s=sev, k=st.integers(0, 50), extra=st.integers(0, 50))
@example(t=Template(**AUTO, threshold=1.0, ceiling="HIGH"), s="HIGH", k=0, extra=5)       # HIGH never auto
@example(t=Template(**AUTO, threshold=0.25, ceiling="MED"), s="MED", k=1, extra=3)        # rate == threshold
@example(t=Template(**AUTO, threshold=0.0, ceiling="LOW"), s="LOW", k=0, extra=4)         # 0 of 4 at 0%
@example(t=Template(**AUTO, threshold=1.0, ceiling="MED"), s="LOW", k=0, extra=0)         # no history counts as 100%
@example(t=Template(**AUTO, threshold=1.0, ceiling="LOW"), s="MED", k=0, extra=9)         # over the ceiling
def test_routing_rule(t, s, k, extra):
    r = Replay(k, k + extra, 365)
    route, why = decide.route(t, s, r)
    want = (t is not None and t.auto and SEVERITY_ORDER[s] <= SEVERITY_ORDER[t.ceiling] and s != "HIGH"
            and r.rate <= t.threshold)
    assert route == ("auto" if want else "card")
    assert why and why.endswith(".")


def run(eng, chain):
    with store.tx(eng) as c:
        for p in rules.candidates(c, today=TODAY):
            store.put_proposal(c, p, None)
    return decide.decide(eng, chain, today=TODAY)


def rows(eng):
    with eng.connect() as c:
        return [dict(r) for r in c.execute(select(store.classes).order_by(store.classes.c.id)).mappings()]


def test_decide_writes_rows_and_receipts(eng):
    build(eng)
    chain = Chain(eng, Signer.generate())
    out = {d.key.id(): d for d in run(eng, chain)}
    assert set(out) == {"X|P|unused", "X|P|inactive_user", "X|Q|unused"}
    assert out["X|P|unused"].route == "card"          # 3 of 10 is over 2%
    assert out["X|Q|unused"].route == "card" and "No template" in out["X|Q|unused"].why
    assert out["X|P|unused"].grant_ids == ("ga", "gf")
    decided = [r for r in chain.all() if r["body"]["kind"] == "decide"]
    assert len(decided) == 3 and verify(chain.all(), chain.signer.public_key) == []
    by = {r["id"]: r for r in rows(eng)}
    row = by["X|P|unused"]
    assert (row["replay_k"], row["replay_n"], row["days_seen"], row["state"]) == (3, 10, 200, "pending")
    assert json.loads(row["grant_ids"]) == ["ga", "gf"]
    assert row["evidence_hash"] == decide.evidence_hash(ClassKey("X", "P", "unused"), ("ga", "gf"),
                                                        Replay(3, 10, 200), "LOW")
    rec = chain.get(row["decided_receipt"])
    assert rec["body"]["subject"] == "X|P|unused" and rec["body"]["data"]["evidence_hash"] == row["evidence_hash"]


def test_decide_is_idempotent(eng):
    build(eng)
    chain = Chain(eng, Signer.generate())
    first = run(eng, chain)
    before, n = rows(eng), chain.count()
    with store.tx(eng) as c:     # an approver answered a card; deciding again on the same evidence keeps that
        c.execute(store.classes.update().where(store.classes.c.id == "X|P|unused").values(state="approved"))
    assert run(eng, chain) == first
    after = rows(eng)
    assert chain.count() == n
    assert [dict(r, state=None) for r in after] == [dict(r, state=None) for r in before]
    assert next(r for r in after if r["id"] == "X|P|unused")["state"] == "approved"


def test_new_evidence_makes_a_new_decision(eng):
    build(eng)
    chain = Chain(eng, Signer.generate())
    run(eng, chain)
    old = next(r for r in rows(eng) if r["id"] == "X|P|unused")
    with store.tx(eng) as c:
        store.put_users(c, [User("n", "employee", "eng")])
        store.put_grants(c, [Grant("gn", "n", "X", "P", "read", granted_on=OLD)])
    run(eng, chain)
    new = next(r for r in rows(eng) if r["id"] == "X|P|unused")
    assert new["evidence_hash"] != old["evidence_hash"] and new["decided_receipt"] != old["decided_receipt"]
    assert json.loads(new["grant_ids"]) == ["ga", "gf", "gn"] and new["state"] == "pending"
    assert len([r for r in chain.all() if r["body"]["kind"] == "decide"]) == 4
    with store.tx(eng) as c:     # back to the first evidence: the first decision stands, no new receipt
        c.execute(store.grants.delete().where(store.grants.c.id == "gn"))
        c.execute(store.proposals.delete().where(store.proposals.c.grant_id == "gn"))
    run(eng, chain)
    back = next(r for r in rows(eng) if r["id"] == "X|P|unused")
    assert back["evidence_hash"] == old["evidence_hash"] and back["decided_receipt"] == old["decided_receipt"]
    assert len([r for r in chain.all() if r["body"]["kind"] == "decide"]) == 4
