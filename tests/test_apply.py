"""apply: run_auto, approve, undo, reconcile, one behaviour per test."""
from __future__ import annotations

import json
from datetime import date

import pytest
from sqlalchemy import select

from apply_world import TEMPLATES, build, by_kind, class_row, present, set_hash
from lpa import apply, store
from lpa.adapters.base import AdapterError, Crash
from lpa.adapters.fake import FakeOrg
from lpa.models import Grant, Template

D0, D1 = date(2026, 11, 26), date(2026, 11, 27)
A1, B2, H3, C2, D2 = ("app1|P1|unused", "app2|P1|inactive_user", "app3|P1|unused", "app1|P2|unused",
                      "app2|P1|contractor_ended")


@pytest.fixture
def w(tmp_path):
    w = build(tmp_path)
    yield w
    w.eng.dispose()


def changes(w) -> dict[str, dict]:
    with w.eng.connect() as c:
        return {r["grant_id"]: dict(r) for r in c.execute(select(store.changes)).mappings()}


def test_run_auto_respects_the_daily_cap_and_holds_what_does_not_clear(w):
    out = apply.run_auto(w.eng, w.chain, w.org, today=D0)
    gone = {g for g, p in present(w.eng).items() if not p}
    assert gone == {"a1", "a2", "a3"} and out["applied"] == 3          # P1's cap is 3 a day
    caps = [r for r in by_kind(w.chain, "denied") if "limit" in r["body"]["data"]["reason"]]
    assert caps and caps[0]["body"]["data"]["waiting"] == 1
    held = [r for r in by_kind(w.chain, "denied") if r["body"]["subject"] == H3]
    assert held and "HIGH" in held[0]["body"]["data"]["reason"]        # routed auto, but HIGH never goes
    assert present(w.eng)["h1"] and present(w.eng)["c1"]               # cards are not touched
    apply.run_auto(w.eng, w.chain, w.org, today=D0)                    # same day: still capped
    assert len(by_kind(w.chain, "apply_done")) == 3
    apply.run_auto(w.eng, w.chain, w.org, today=D1)
    assert {g for g, p in present(w.eng).items() if not p} == {"a1", "a2", "a3", "a4", "b1", "b2"}
    assert class_row(w.eng, A1)["state"] == "applied" and class_row(w.eng, B2)["state"] == "applied"


def test_one_transaction_per_step(w):
    apply.run_auto(w.eng, w.chain, w.org, today=D0)
    ch = changes(w)
    for r in by_kind(w.chain, "apply_done"):
        g = r["body"]["subject"]
        assert ch[g]["done"] == r["id"] and ch[g]["intent"] == r["body"]["data"]["intent"]
        assert json.loads(ch[g]["prior"]) == {"present": True}


@pytest.mark.parametrize("who,hash_ok,why", [("eve", True, "approver"), ("ann", True, "approver"),
                                              ("bob", False, "evidence changed")])
def test_approve_refuses_wrong_person_or_stale_card(w, who, hash_ok, why):
    h = class_row(w.eng, C2)["evidence_hash"] if hash_ok else "old"
    res = apply.approve(w.eng, w.chain, w.org, class_id=C2, approver=who, evidence_hash=h, answer="approved")
    assert not res["ok"] and why in res["reason"]
    d = by_kind(w.chain, "denied")[-1]["body"]
    assert d["actor"] == {"user": who, "agent": "dashboard"} and d["subject"] == C2
    assert class_row(w.eng, C2)["state"] == "pending" and all(present(w.eng).values())
    assert w.org.calls["remove"] == 0


def test_approval_binds_to_the_hash_it_saw(w):
    shown = class_row(w.eng, C2)["evidence_hash"]
    set_hash(w.eng, C2, "new-evidence")
    res = apply.approve(w.eng, w.chain, w.org, class_id=C2, approver="bob", evidence_hash=shown, answer="approved")
    assert not res["ok"]
    res = apply.approve(w.eng, w.chain, w.org, class_id=C2, approver="bob", evidence_hash="new-evidence",
                        answer="approved")
    assert res["ok"] and res["applied"] == 3
    again = apply.approve(w.eng, w.chain, w.org, class_id=C2, approver="bob", evidence_hash="new-evidence",
                          answer="approved")
    assert not again["ok"]                                              # answered once
    assert len(by_kind(w.chain, "approve")) == 1 and len(by_kind(w.chain, "apply_done")) == 3


def test_approve_except_keeps_the_ticked_grants(w):
    h = class_row(w.eng, C2)["evidence_hash"]
    res = apply.approve(w.eng, w.chain, w.org, class_id=C2, approver="bob", evidence_hash=h,
                        answer="approved_except", except_ids=["c2"])
    assert res["ok"]
    p = present(w.eng)
    assert not p["c1"] and p["c2"] and not p["c3"]
    assert class_row(w.eng, C2)["state"] == "approved_except"


def test_rejected_changes_nothing(w):
    h = class_row(w.eng, D2)["evidence_hash"]
    assert apply.approve(w.eng, w.chain, w.org, class_id=D2, approver="ann", evidence_hash=h, answer="rejected")["ok"]
    assert all(present(w.eng).values()) and class_row(w.eng, D2)["state"] == "rejected"
    assert not apply.undo(w.eng, w.chain, w.org, class_id=D2, by="ann")["ok"]


def test_undo_of_an_auto_class_restores_and_turns_auto_off(w):
    apply.run_auto(w.eng, w.chain, w.org, today=D0)
    res = apply.undo(w.eng, w.chain, w.org, class_id=A1, by="ann")
    assert res["ok"] and res["template_off"] and res["restored"] == 3
    assert all(present(w.eng).values())
    with w.eng.connect() as c:
        assert store.get_template(c, "P1").auto is False
    te = by_kind(w.chain, "template_edit")
    assert len(te) == 1 and te[0]["body"]["data"]["changed"] == {"auto": [True, False]}
    apply.run_auto(w.eng, w.chain, w.org, today=D1)                     # P1 now asks first: B2 is held
    assert present(w.eng)["b1"] and present(w.eng)["a4"]
    assert not apply.undo(w.eng, w.chain, w.org, class_id=B2, by="ann")["ok"]


def test_undo_of_a_card_leaves_the_template_alone(w):
    h = class_row(w.eng, C2)["evidence_hash"]
    apply.approve(w.eng, w.chain, w.org, class_id=C2, approver="bob", evidence_hash=h, answer="approved")
    res = apply.undo(w.eng, w.chain, w.org, class_id=C2, by="bob")
    assert res["ok"] and not res["template_off"] and all(present(w.eng).values())
    assert by_kind(w.chain, "template_edit") == []
    ch = changes(w)
    for r in by_kind(w.chain, "undo_done"):
        assert ch[r["body"]["subject"]]["undo_done"] == r["id"]


def test_lost_response_records_the_change_once(w):
    w.org.lose_response = 1
    apply.run_auto(w.eng, w.chain, w.org, today=D0)
    assert len(by_kind(w.chain, "apply_done")) == 3
    assert sum(w.org.effective.values()) == 3 and w.org.calls["remove"] == 3
    w.org.lose_response = 1
    apply.undo(w.eng, w.chain, w.org, class_id=A1, by="ann")
    assert all(present(w.eng).values()) and len(by_kind(w.chain, "undo_done")) == 3


@pytest.mark.parametrize("point", ["crash_before", "crash_after"])
def test_crash_in_apply_is_finished_by_reconcile(w, point):
    setattr(w.org, point, 2)
    with pytest.raises(Crash):
        apply.run_auto(w.eng, w.chain, w.org, today=D0)
    assert len(by_kind(w.chain, "apply_intent")) == 2 and len(by_kind(w.chain, "apply_done")) == 1
    out = apply.reconcile(w.eng, w.chain, w.org)
    assert out["apply_applied"] == 1
    assert apply.reconcile(w.eng, w.chain, w.org) == {}                # nothing left: safe to repeat
    assert w.org.effective[("remove", "a2")] == 1
    assert len(by_kind(w.chain, "apply_done")) == 2 and all(c["done"] for c in changes(w).values())


def test_crash_after_approve_is_rolled_forward(w):
    h = class_row(w.eng, C2)["evidence_hash"]
    w.org.crash_before = 2
    with pytest.raises(Crash):
        apply.approve(w.eng, w.chain, w.org, class_id=C2, approver="bob", evidence_hash=h, answer="approved")
    apply.reconcile(w.eng, w.chain, w.org)
    assert not any(present(w.eng)[g] for g in ("c1", "c2", "c3"))
    assert len(by_kind(w.chain, "apply_done")) == 3 and len(by_kind(w.chain, "approve")) == 1


@pytest.mark.parametrize("point", ["crash_before", "crash_after"])
def test_crash_in_undo_is_finished_by_reconcile(w, point):
    apply.run_auto(w.eng, w.chain, w.org, today=D0)
    setattr(w.org, point, 1)
    with pytest.raises(Crash):
        apply.undo(w.eng, w.chain, w.org, class_id=A1, by="ann")
    apply.reconcile(w.eng, w.chain, w.org)
    assert all(present(w.eng).values())
    assert len(by_kind(w.chain, "undo_done")) == 3 and w.org.effective[("restore", "a1")] == 1


def test_a_record_that_fails_to_commit_leaves_the_change_in_flight(w, monkeypatch):
    real = w.chain.append

    def failing(kind, **kw):
        if kind == "apply_done":
            raise RuntimeError("disk full")
        return real(kind, **kw)
    monkeypatch.setattr(w.chain, "append", failing)
    with pytest.raises(RuntimeError):
        apply.run_auto(w.eng, w.chain, w.org, today=D0)
    monkeypatch.undo()
    assert changes(w)["a1"]["done"] is None and by_kind(w.chain, "apply_done") == []
    apply.reconcile(w.eng, w.chain, w.org)
    assert changes(w)["a1"]["done"] and w.org.effective[("remove", "a1")] == 1


def test_a_grant_already_gone_is_not_claimed(w):
    w.org.remove(Grant("a1", "u-a1", "app1", "P1", "read"))
    w.org.effective.clear()
    apply.run_auto(w.eng, w.chain, w.org, today=D0)
    assert "a1" not in changes(w)
    assert any(r["body"]["subject"] == "a1" for r in by_kind(w.chain, "denied"))


def test_fake_org_semantics(w):
    g = Grant("a1", "u-a1", "app1", "P1", "read")
    assert w.org.remove(g) == {"present": True}
    assert w.org.remove(g) == {"present": False, "already": True}
    w.org.restore(g, {"present": True})
    w.org.restore(g, {"present": True})
    assert w.org.exists(g) and w.org.effective[("restore", "a1")] == 1
    w.org.lose_response = 1
    with pytest.raises(AdapterError):
        w.org.remove(g)
    assert not w.org.exists(g)                                          # committed, though the caller heard an error
    w.org.crash_before = lambda op, gr: op == "restore"
    with pytest.raises(Crash):
        w.org.restore(g, {"present": True})
    assert not w.org.exists(g)
    with pytest.raises(AdapterError):
        w.org.exists(Grant("nope", "u", "a", "p", "read"))


class Brittle(FakeOrg):
    """Raises a plain ValueError (not AdapterError) for chosen grants, as a malformed id does in Okta."""
    bad_snapshot: set = set()
    bad_remove: set = set()

    def snapshot(self, grant):
        if grant.id in self.bad_snapshot:
            raise ValueError("not an id")
        return super().snapshot(grant)

    def remove(self, grant):
        if grant.id in self.bad_remove:
            raise ValueError("boom")
        return super().remove(grant)


def test_one_bad_grant_never_stops_the_rest(w):
    org = Brittle(w.eng)
    org.bad_snapshot, org.bad_remove = {"a1"}, {"a2"}
    out = apply.run_auto(w.eng, w.chain, org, today=D0)
    assert out["error"] == 1 and out["in_flight"] == 1 and out["applied"] == 2   # a3, a4 still went
    assert apply.reconcile(w.eng, w.chain, org) == {"apply_in_flight": 1}         # no exception, nothing lost
    org.bad_remove = set()
    apply.reconcile(w.eng, w.chain, org)
    assert changes(w)["a2"]["done"] and not present(w.eng)["a2"]


def test_a_template_switched_off_mid_run_stops_the_rest_of_the_class(w):
    """Authority is re-checked inside each intent's transaction, not only once per run."""
    def switch_off(op, grant):
        with store.tx(w.eng) as c:
            t = store.get_template(c, "P1")
            store.put_template(c, t.__class__(**{**t.__dict__, "auto": False}))
        return False
    w.org.crash_before = switch_off
    apply.run_auto(w.eng, w.chain, w.org, today=D0)
    assert len(by_kind(w.chain, "apply_intent")) == 1                 # a1 only; a2.. were refused


def test_undo_settles_an_in_flight_apply_itself(w):
    w.org.crash_after = 1
    with pytest.raises(Crash):
        apply.run_auto(w.eng, w.chain, w.org, today=D0)
    assert not present(w.eng)["a1"] and changes(w)["a1"]["done"] is None
    res = apply.undo(w.eng, w.chain, w.org, class_id=A1, by="ann")
    assert res["ok"] and res["restored"] == 1 and present(w.eng)["a1"]


class Blind(FakeOrg):
    """Cannot see chosen grants (e.g. a user assigned through a group): snapshot says absent, the store says present."""
    hidden: set = set()

    def snapshot(self, grant):
        return {"present": False} if grant.id in self.hidden else super().snapshot(grant)


def test_a_class_with_an_unseen_grant_still_settles(w):
    org = Blind(w.eng)
    org.hidden = {"a1"}
    apply.run_auto(w.eng, w.chain, org, today=D0)
    apply.run_auto(w.eng, w.chain, org, today=D1)
    assert present(w.eng)["a1"] and "a1" not in changes(w)            # never claimed, never marked removed
    assert class_row(w.eng, A1)["state"] == "applied"


GROUP_TEMPLATES = dict(TEMPLATES, P2=Template("P2", approver="group:iam-approvers", auto=False, threshold=0.0,
                                               ceiling="LOW", daily_cap=500))


@pytest.mark.parametrize("groups,ok", [(("iam-approvers",), True), (("eng", "iam-approvers"), True), ((), False),
                                       (("IAM-Approvers",), False), (("iam-approvers-x",), False)])
def test_a_group_approver_is_anyone_whose_sign_in_names_that_group(tmp_path, groups, ok):
    w = build(tmp_path, templates=GROUP_TEMPLATES)
    h = class_row(w.eng, C2)["evidence_hash"]
    res = apply.approve(w.eng, w.chain, w.org, class_id=C2, approver="dana", evidence_hash=h, answer="approved",
                        groups=groups)
    assert res["ok"] is ok
    if ok:
        a = by_kind(w.chain, "approve")[-1]["body"]
        assert a["actor"]["user"] == "dana" and a["data"]["as_member_of"] == "iam-approvers"
        assert not present(w.eng)["c1"]
    else:
        assert "approver" in res["reason"] and present(w.eng)["c1"] and w.org.calls["remove"] == 0


def test_the_group_name_itself_is_not_a_login(tmp_path):
    """Someone whose login happens to be the template's literal text gets nothing from it."""
    w = build(tmp_path, templates=GROUP_TEMPLATES)
    h = class_row(w.eng, C2)["evidence_hash"]
    res = apply.approve(w.eng, w.chain, w.org, class_id=C2, approver="group:iam-approvers", evidence_hash=h,
                        answer="approved")
    assert not res["ok"]


# ---- fixes from the blind review of 915fe6f ---------------------------------------------------------------------

class Refuses(FakeOrg):
    """remove fails without taking effect (a 503) for the chosen grants, until they are cleared."""
    refuse: set = set()

    def remove(self, grant):
        if grant.id in self.refuse:
            self.calls["remove"] += 1
            raise AdapterError("503: nothing changed")
        return super().remove(grant)


def test_undo_never_makes_a_removal_that_had_not_happened(w):
    """A removal left in flight (the org refused it) is held by undo, not made and then put back: on an app with
    provisioning, making it could delete the account undo exists to protect."""
    from lpa.receipts import verify
    org = Refuses(w.eng)
    org.refuse = {"c1"}
    h = class_row(w.eng, C2)["evidence_hash"]
    apply.approve(w.eng, w.chain, org, class_id=C2, approver="bob", evidence_hash=h, answer="approved")
    assert changes(w)["c1"]["done"] is None and present(w.eng)["c1"]
    org.refuse = set()                                    # the org would accept it now
    res = apply.undo(w.eng, w.chain, org, class_id=C2, by="bob")
    assert res["ok"] and res.get("held") == 1 and res["restored"] == 2
    assert org.effective[("remove", "c1")] == 0 and present(w.eng)["c1"]
    assert changes(w)["c1"]["done"] is None                 # the row stays: a late removal would still be undone
    assert any(r["body"]["data"].get("intent") for r in by_kind(w.chain, "denied"))
    apply.reconcile(w.eng, w.chain, org)
    assert org.effective[("remove", "c1")] == 0 and present(w.eng)["c1"]
    assert verify(w.chain.all(), w.chain.signer.public_key) == []


def test_reconcile_holds_an_automatic_removal_whose_template_was_switched_off(w):
    org = Refuses(w.eng)
    org.refuse = {"a2"}
    apply.run_auto(w.eng, w.chain, org, today=D0)
    assert changes(w)["a2"]["done"] is None
    with store.tx(w.eng) as c:
        store.put_template(c, Template(**{**TEMPLATES["P1"].__dict__, "auto": False}))
    org.refuse = set()
    assert apply.reconcile(w.eng, w.chain, org).get("apply_held") == 1
    assert org.effective[("remove", "a2")] == 0 and present(w.eng)["a2"]
    with store.tx(w.eng) as c:                              # switched back on: the same authority, so it finishes
        store.put_template(c, TEMPLATES["P1"])
    assert apply.reconcile(w.eng, w.chain, org).get("apply_applied") == 1 and not present(w.eng)["a2"]
    assert len([r for r in by_kind(w.chain, "apply_intent") if r["body"]["subject"] == "a2"]) == 1


def test_a_removal_that_lands_after_an_undo_is_still_put_back(w):
    """The undo runs while a removal is on its way to the org (it lands after the undo looked). The removal is
    recorded against the change row, which the undo left in place, and reconcile puts it back."""
    class Racy(FakeOrg):
        fired = False

        def remove(self, grant):
            if grant.id == "a2" and not self.fired:
                self.fired = True
                apply.undo(w.eng, w.chain, self, class_id=A1, by="ann")
            return super().remove(grant)
    org = Racy(w.eng)
    apply.run_auto(w.eng, w.chain, org, today=D0)
    assert changes(w)["a2"]["done"]                         # it landed, and it is on the record
    apply.reconcile(w.eng, w.chain, org)
    assert present(w.eng)["a2"] and changes(w)["a2"]["undo_done"]


def test_a_held_template_removal_is_not_finished_by_a_later_approval(w):
    """A class whose automatic removal is held, then re-routed to a card and approved, doesn't finish the old intent
    under the approval: the record would name the wrong authority."""
    org = Refuses(w.eng)
    org.refuse = {"a2"}
    apply.run_auto(w.eng, w.chain, org, today=D0)
    org.refuse = set()
    with store.tx(w.eng) as c:
        c.execute(store.classes.update().where(store.classes.c.id == A1).values(route="card"))
        store.put_template(c, Template(**{**TEMPLATES["P1"].__dict__, "auto": False}))
    h = class_row(w.eng, A1)["evidence_hash"]
    apply.approve(w.eng, w.chain, org, class_id=A1, approver="ann", evidence_hash=h, answer="approved")
    apply.reconcile(w.eng, w.chain, org)
    assert present(w.eng)["a2"] and org.effective[("remove", "a2")] == 0


def test_reconcile_still_finishes_a_removal_that_is_still_allowed(w):
    org = Refuses(w.eng)
    org.refuse = {"a2"}
    apply.run_auto(w.eng, w.chain, org, today=D0)
    org.refuse = set()
    assert apply.reconcile(w.eng, w.chain, org).get("apply_applied") == 1 and not present(w.eng)["a2"]


def test_undo_turns_auto_off_for_a_class_that_went_auto_and_was_then_re_routed(w):
    """Whether a class went automatically comes from its record, not from its route today."""
    apply.run_auto(w.eng, w.chain, w.org, today=D0)       # a1..a3 removed by the template (cap 3)
    with store.tx(w.eng) as c:                            # new evidence re-routes the open class to a card
        c.execute(store.classes.update().where(store.classes.c.id == A1).values(route="card"))
    res = apply.undo(w.eng, w.chain, w.org, class_id=A1, by="ann")
    assert res["ok"] and res["template_off"] and res["restored"] == 3
    with w.eng.connect() as c:
        assert store.get_template(c, "P1").auto is False


def test_an_app_that_turns_provisioning_on_is_never_changed_automatically(w):
    """Provisioning is read again at apply time, not only when the class was decided."""
    with store.tx(w.eng) as c:
        store.put_app(c, "app1", provisioning=True)
    out = apply.run_auto(w.eng, w.chain, w.org, today=D0)
    assert all(present(w.eng)[g] for g in ("a1", "a2", "a3", "a4"))
    assert not present(w.eng)["b1"]                       # other apps still go
    held = [r for r in by_kind(w.chain, "denied") if r["body"]["subject"] == A1]
    assert held and "provisioning" in held[0]["body"]["data"]["reason"] and out.get("held")
    with w.eng.connect() as c:
        assert apply._authority(c, A1) is None            # so reconcile and every other path refuse it too


def test_an_approved_card_is_held_if_provisioning_turned_on_after_it_was_shown(w):
    h = class_row(w.eng, C2)["evidence_hash"]
    with store.tx(w.eng) as c:
        store.put_app(c, "app1", provisioning=True)          # after the card was decided without the warning
    apply.approve(w.eng, w.chain, w.org, class_id=C2, approver="bob", evidence_hash=h, answer="approved")
    assert all(present(w.eng)[g] for g in ("c1", "c2", "c3"))


def test_the_provisioning_check_reads_the_app_from_an_escaped_class_id():
    """Blind review of 27fd2bd: the apply engine reads the app out of a class id the same way the rest of lpa does,
    so the provisioning re-check before a removal matches an app id containing |, % or #."""
    from lpa import apply as apply_mod
    from lpa.models import ClassKey
    cid = ClassKey("pay|roll%", "P", "unused").id()
    assert apply_mod._app(cid) == "pay|roll%"


def test_approve_records_who_was_signed_in(w):
    h = class_row(w.eng, C2)["evidence_hash"]
    res = apply.approve(w.eng, w.chain, w.org, class_id=C2, approver="bob", evidence_hash=h, answer="rejected",
                        signed_in={"user": "Bob", "sub": "00u9"})
    assert res["ok"]
    a = by_kind(w.chain, "approve")[-1]["body"]
    assert a["actor"]["user"] == "bob" and a["data"]["signed_in"] == {"user": "Bob", "sub": "00u9"}
