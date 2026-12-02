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
                            ("s", "Y", ago(5)), ("s", "Y", ago(1))])
        store.put_coverage(c, ["X", "Y"], store.days_between(ago(200), ago(1)))   # read in full, to yesterday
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
                                  "history_through": ago(1).isoformat(), "user_kind": "employee"}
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
@example(t=Template(**AUTO, threshold=0.0, ceiling="LOW"), s="LOW", k=0, extra=4)         # 0 of 4 at 0%: too few cases
@example(t=Template(**AUTO, threshold=1.0, ceiling="MED"), s="LOW", k=0, extra=0)         # no history counts as 100%
@example(t=Template(**AUTO, threshold=1.0, ceiling="LOW"), s="MED", k=0, extra=9)         # over the ceiling
@example(t=Template(**AUTO, threshold=0.0, ceiling="LOW"), s="LOW", k=0, extra=10)        # 0 of 10: enough
@example(t=Template(**AUTO, threshold=0.0, ceiling="LOW"), s="LOW", k=0, extra=9)         # 0 of 9: one short
def test_routing_rule(t, s, k, extra):
    r = Replay(k, k + extra, 365)
    route, why = decide.route(t, s, r)
    want = (t is not None and t.auto and SEVERITY_ORDER[s] <= SEVERITY_ORDER[t.ceiling] and s != "HIGH"
            and r.n >= decide.MIN_N and r.rate <= t.threshold)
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
    assert run(eng, chain) == [d for d in first if d.key.id() != "X|P|unused"]   # answered: final, not redecided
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


# ---- fixes from the desk review: each of these failed on b80b991 -----------------------------------------------

def run_at(eng, chain, today):
    with store.tx(eng) as c:
        for p in rules.candidates(c, today=today):
            store.put_proposal(c, p, None)
    return decide.decide(eng, chain, today=today)


def decide_receipts(chain, cid):
    return [r for r in chain.all() if r["body"]["kind"] == "decide" and r["body"]["subject"] == cid]


def test_answered_class_survives_a_later_day(eng):
    build(eng)
    chain = Chain(eng, Signer.generate())
    run(eng, chain)
    with store.tx(eng) as c:
        c.execute(store.classes.update().where(store.classes.c.id == "X|P|unused").values(state="approved"))
    before = next(r for r in rows(eng) if r["id"] == "X|P|unused")
    out = run_at(eng, chain, TODAY + timedelta(days=1))           # days_seen moves to 201
    assert next(r for r in rows(eng) if r["id"] == "X|P|unused") == before
    assert "X|P|unused" not in {d.key.id() for d in out}
    assert len(decide_receipts(chain, "X|P|unused")) == 1


def test_applied_class_is_final(eng):
    build(eng)
    chain = Chain(eng, Signer.generate())
    run(eng, chain)
    before = next(r for r in rows(eng) if r["id"] == "X|P|unused")
    with store.tx(eng) as c:                     # every grant in the class was removed (still 'pending', as auto is)
        for gid in ("ga", "gf"):
            c.execute(store.changes.insert().values(grant_id=gid, class_id="X|P|unused", intent="i", done="d",
                                                    prior="{}"))
            c.execute(store.grants.update().where(store.grants.c.id == gid).values(present=False))
    run(eng, chain)
    assert next(r for r in rows(eng) if r["id"] == "X|P|unused") == before


def test_stale_proposals_are_dropped_and_empty_classes_withdrawn(eng):
    build(eng)
    chain = Chain(eng, Signer.generate())
    run(eng, chain)
    with store.tx(eng) as c:                     # a starts using X again: ga and ge are no longer candidates
        store.put_usage(c, [("a", "X", ago(1))])
    out = {d.key.id(): d for d in run(eng, chain)}
    assert out["X|P|unused"].grant_ids == ("gf",)
    assert "X|Q|unused" not in out and "X|Q|unused" not in {r["id"] for r in rows(eng)}
    w = decide_receipts(chain, "X|Q|unused")[-1]["body"]["data"]
    assert w["withdrawn"] is True
    n = chain.count()
    run(eng, chain)
    assert chain.count() == n                     # withdrawing again writes nothing


def test_template_change_on_same_evidence_redecides(eng):
    build(eng)
    chain = Chain(eng, Signer.generate())
    run(eng, chain)
    assert next(r for r in rows(eng) if r["id"] == "X|P|unused")["route"] == "card"
    with store.tx(eng) as c:
        store.put_template(c, Template("P", "pat", auto=True, threshold=0.5, ceiling="MED"))
    out = {d.key.id(): d for d in run(eng, chain)}
    row = next(r for r in rows(eng) if r["id"] == "X|P|unused")
    assert out["X|P|unused"].route == "auto" and row["route"] == "auto" and "within" in row["why"]
    assert len(decide_receipts(chain, "X|P|unused")) == 2
    assert row["decided_receipt"] == decide_receipts(chain, "X|P|unused")[-1]["id"]


def test_replay_stops_where_the_history_ends(eng):
    build(eng)                                   # the last day read in full is the day before TODAY
    with eng.connect() as c:
        # two days later (within the collector's lag) the cuts fall 28, 58 and 88 days before TODAY; the one at 28
        # has no full horizon inside the history, so only 58 and 88 count: a n2 k0; b n1 k1 (cut at 88, used at
        # 75); c n2 k0; f too young for both; e n1 k1 (cut at 88, used at 60)
        assert decide.replay(c, ClassKey("X", "P", "unused"), today=TODAY + timedelta(days=2)) == Replay(2, 6, 200)
        # three days later the history no longer reaches today: no past cases at all
        assert decide.replay(c, ClassKey("X", "P", "unused"), today=TODAY + timedelta(days=3)) == Replay(0, 0, 0)


def test_partly_applied_class_drops_grants_that_are_used_again(eng):
    build(eng)
    chain = Chain(eng, Signer.generate())
    run(eng, chain)
    with store.tx(eng) as c:                     # the daily cap let ga through; gf waits for tomorrow
        c.execute(store.changes.insert().values(grant_id="ga", class_id="X|P|unused", intent="i", done="d",
                                                prior="{}"))
        c.execute(store.grants.update().where(store.grants.c.id == "ga").values(present=False))
        store.put_usage(c, [("f", "X", ago(1))])  # then f used the app: gf must not be removed tomorrow
    out = {d.key.id(): d for d in run(eng, chain)}
    row = next(r for r in rows(eng) if r["id"] == "X|P|unused")
    assert json.loads(row["grant_ids"]) == ["ga"] and out["X|P|unused"].grant_ids == ("ga",)
    assert row["state"] == "pending"


def test_new_candidates_after_an_answer_form_a_new_batch(eng):
    """An answered class is final, but access that becomes unused later still gets decided: as batch #2 of the
    same key, holding only the new grants. A rejected grant is never proposed again."""
    build(eng)
    chain = Chain(eng, Signer.generate())
    run(eng, chain)
    first = next(r for r in rows(eng) if r["id"] == "X|P|unused")
    with store.tx(eng) as c:
        c.execute(store.classes.update().where(store.classes.c.id == "X|P|unused").values(state="rejected"))
        store.put_users(c, [User("n", "employee", "eng")])
        store.put_grants(c, [Grant("gn", "n", "X", "P", "read", granted_on=OLD)])
    out = {d.cid: d for d in run(eng, chain)}
    assert "X|P|unused" not in out and "X|P|unused#2" in out
    assert out["X|P|unused#2"].grant_ids == ("gn",)
    assert out["X|P|unused#2"].key == ClassKey("X", "P", "unused")
    assert not set(json.loads(first["grant_ids"])) & set(out["X|P|unused#2"].grant_ids)
    again = {d.cid for d in run(eng, chain)}
    assert "X|P|unused#2" in again and "X|P|unused#3" not in again     # the open batch is reused, not multiplied
    assert verify(chain.all(), chain.signer.public_key) == []


def test_an_undo_part_way_releases_the_grants_it_never_changed(eng):
    """Undoing 500 removals of a 17,000-grant class must not quietly settle the other 16,500: they are proposed
    again (under the template as it is now). The grants the undo put back are answered and never proposed again."""
    build(eng)
    chain = Chain(eng, Signer.generate())
    run(eng, chain)
    with store.tx(eng) as c:                     # ga was removed and put back; gf was never touched
        c.execute(store.changes.insert().values(grant_id="ga", class_id="X|P|unused", intent="i", done="d",
                                                prior="{}", undo_intent="ui", undo_done="ud"))
        c.execute(store.classes.update().where(store.classes.c.id == "X|P|unused").values(state="undone"))
    out = {d.cid: d for d in run(eng, chain)}
    assert "X|P|unused" not in out and out["X|P|unused#2"].grant_ids == ("gf",)


def test_the_replay_counts_only_what_the_rule_would_propose(eng):
    """Access held through a group is never proposed, so it isn't a past case either."""
    build(eng)
    with eng.connect() as c:
        before = decide.replay(c, ClassKey("X", "P", "unused"), today=TODAY)
    with store.tx(eng) as c:
        store.put_users(c, [User(f"g{i}", "employee", "eng") for i in range(5)])
        store.put_grants(c, [Grant(f"gg{i}", f"g{i}", "X", "P", "read", via="GROUP", group="grp", granted_on=OLD)
                             for i in range(5)])
    with eng.connect() as c:
        assert decide.replay(c, ClassKey("X", "P", "unused"), today=TODAY) == before


def test_lpa_auto_decides_again_before_removing(eng, tmp_path, monkeypatch):
    """A grant used again since the last decide is never removed automatically."""
    from click.testing import CliRunner
    from lpa.cli import main
    build(eng)
    with store.tx(eng) as c:
        store.put_template(c, Template("P", "pat", auto=True, threshold=0.5, ceiling="MED"))
    chain = Chain(eng, Signer.load_or_create(tmp_path / "k.pem"))
    run(eng, chain)
    assert next(r for r in rows(eng) if r["id"] == "X|P|unused")["route"] == "auto"
    with store.tx(eng) as c:
        store.put_usage(c, [("a", "X", ago(1))])                # a uses X again after the decide
    monkeypatch.setenv("LPA_DB", str(eng.url))
    monkeypatch.setenv("LPA_KEY", str(tmp_path / "k.pem"))
    r = CliRunner().invoke(main, ["auto", "--org", "fake", "--today", TODAY.isoformat()])
    assert r.exit_code == 0, r.output
    with eng.connect() as c:
        present = dict(c.execute(select(store.grants.c.id, store.grants.c.present)).all())
    assert present["ga"] and not present["gf"]


def test_a_rejection_holds_only_for_its_reason(eng):
    """Blind review of 27fd2bd: rejecting "unused" for a grant keeps it out of later "unused" classes only. When the
    person's account is turned off afterwards, the grant is proposed again for that new reason."""
    build(eng)
    chain = Chain(eng, Signer.generate())
    run(eng, chain)
    first = next(r for r in rows(eng) if r["id"] == "X|P|unused")
    gid = json.loads(first["grant_ids"])[0]
    with eng.connect() as c:
        uid = c.execute(select(store.grants.c.user).where(store.grants.c.id == gid)).scalar_one()
    with store.tx(eng) as c:
        c.execute(store.classes.update().where(store.classes.c.id == "X|P|unused").values(state="rejected"))
        c.execute(store.users.update().where(store.users.c.id == uid).values(active=False))
    out = {d.cid: d for d in run(eng, chain)}
    off = [d for d in out.values() if d.key.reason == "inactive_user" and gid in d.grant_ids]
    assert off, f"{gid} (rejected as unused) was not proposed once its account was off: {sorted(out)}"
    assert not any(gid in d.grant_ids for d in out.values() if d.key.reason == "unused")


def test_a_grant_removed_and_put_back_is_not_proposed_for_a_new_reason(eng):
    """Blind review of cab52cd: a grant an undo put back keeps its change row, and the apply engine holds one change
    per grant, so a new-reason class could never remove it (approved, yet nothing removed). Such a grant stays
    answered for every reason; only an answer that changed nothing (a rejection) holds for its reason alone."""
    build(eng)
    chain = Chain(eng, Signer.generate())
    run(eng, chain)
    with store.tx(eng) as c:                     # ga was removed under X|P|unused and put back by its undo
        c.execute(store.changes.insert().values(grant_id="ga", class_id="X|P|unused", intent="i", done="d",
                                                prior="{}", undo_intent="ui", undo_done="ud"))
        c.execute(store.classes.update().where(store.classes.c.id == "X|P|unused").values(state="undone"))
        c.execute(store.users.update().where(store.users.c.id == "a").values(active=False))
    out = {d.cid: d for d in run(eng, chain)}
    assert not any("ga" in d.grant_ids for d in out.values()), sorted((d.cid, d.grant_ids) for d in out.values())
