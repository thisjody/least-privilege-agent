"""I1 and I3 for apply/undo, as a stateful property test.

The model below is written from DESIGN's contract, not from apply.py: it knows which classes are allowed to change
(an auto class that clears its template now, a card answered yes by its approver on the hash it was shown), and
after every step it checks the world (FakeOrg), the record (receipts) and the change counts agree with that.
"""
from __future__ import annotations

import shutil
import tempfile
from collections import Counter
from datetime import date
from pathlib import Path

import pytest
from hypothesis import settings, strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, precondition, rule

from apply_world import SPECS, TEMPLATES, build, class_row, present, set_hash
from lpa import apply
from lpa.adapters.base import Crash
from lpa.receipts import verify

DAYS = [date(2026, 11, 26), date(2026, 11, 27)]
SPEC = {s.cid: s for s in SPECS}
CARDS = [s.cid for s in SPECS if s.route == "card"]
AUTOS = [s.cid for s in SPECS if s.route == "auto"]
RANK = {"LOW": 0, "MED": 1, "HIGH": 2}


class ApplyMachine(RuleBasedStateMachine):
    def __init__(self) -> None:
        super().__init__()
        self.dir = tempfile.mkdtemp()
        w = build(Path(self.dir))
        self.eng, self.chain, self.org = w.eng, w.chain, w.org
        # ---- the model, from the contract ----
        self.auto_on = {p: t.auto for p, t in TEMPLATES.items()}
        self.state = {cid: "pending" for cid in SPEC}          # pending | approved | approved_except | rejected | undone
        self.hash = {cid: f"h0-{cid}" for cid in SPEC}
        self.approved_hash: dict[str, str] = {}
        self.keep: dict[str, set[str]] = {cid: set() for cid in SPEC}
        self.frozen: dict[str, set[str]] = {cid: set() for cid in SPEC}   # intents a class may have once not allowed
        self.refreshes = 0
        self.removes_at_undo: dict[str, int] = {}   # removals the org had made in a class when it was undone

    def teardown(self) -> None:
        self.eng.dispose()
        shutil.rmtree(self.dir, ignore_errors=True)

    # ---- model helpers ----
    def clears(self, cid: str) -> bool:
        s, t = SPEC[cid], TEMPLATES[cid.split("|")[1]]
        rate = s.k / s.n if s.n else 1.0
        return (self.auto_on[t.permset] and s.severity != "HIGH" and RANK[s.severity] <= RANK[t.ceiling]
                and rate <= t.threshold)

    def allowed_now(self, cid: str) -> bool:
        if SPEC[cid].route == "auto":
            return self.state[cid] == "pending" and self.clears(cid)
        return self.state[cid] in ("approved", "approved_except")

    def intents_of(self, cid: str) -> set[str]:
        return {r["body"]["subject"] for r in self.chain.all()
                if r["body"]["kind"] == "apply_intent" and r["body"]["data"]["class_id"] == cid}

    def freeze_lost(self, before: set[str]) -> None:
        for cid in before:
            if not self.allowed_now(cid):
                self.frozen[cid] = self.intents_of(cid)

    def removes(self, cid: str) -> int:
        return sum(self.org.effective[("remove", g)] for g in SPEC[cid].gids)

    def authorized(self) -> set[str]:
        return {cid for cid in SPEC if self.allowed_now(cid)}

    # ---- rules ----
    @rule(day=st.sampled_from(DAYS))
    def run_auto(self, day):
        try:
            apply.run_auto(self.eng, self.chain, self.org, today=day)
        except Crash:
            pass

    @rule(cid=st.sampled_from(CARDS), who=st.sampled_from(["ann", "bob", "eve"]), fresh=st.booleans(),
          answer=st.sampled_from(apply.ANSWERS), keep=st.sets(st.sampled_from(["c1", "c2", "d1", "x9"]), max_size=2))
    def approve(self, cid, who, fresh, answer, keep):
        h = self.hash[cid] if fresh else "stale-" + self.hash[cid]
        real_keep = keep & set(SPEC[cid].gids)
        ok = (self.state[cid] == "pending" and who == TEMPLATES[cid.split("|")[1]].approver and fresh
              and (answer == "approved_except") == bool(real_keep))
        n_before = self.chain.count()
        try:
            res = apply.approve(self.eng, self.chain, self.org, class_id=cid, approver=who, evidence_hash=h,
                                answer=answer, except_ids=sorted(keep))
            assert res["ok"] == ok, (res, ok)
        except Crash:
            assert ok, "a refused approval must never reach the adapter"
        if ok:
            self.state[cid] = answer
            self.approved_hash[cid] = h
            self.keep[cid] = real_keep
        else:
            last = self.chain.all()[n_before]
            assert last["body"]["kind"] == "denied" and last["body"]["actor"]["user"] == who
            assert self.chain.count() == n_before + 1
            assert class_row(self.eng, cid)["state"] == self.state[cid]

    @rule(cid=st.sampled_from(CARDS))
    def new_evidence(self, cid):
        """decide re-ran and the card's evidence changed while it waited."""
        if self.state[cid] != "pending":
            return
        self.refreshes += 1
        self.hash[cid] = f"h{self.refreshes}-{cid}"
        set_hash(self.eng, cid, self.hash[cid])

    @rule(cid=st.sampled_from(list(SPEC)), by=st.sampled_from(["ann", "bob"]))
    def undo(self, cid, by):
        ok = self.state[cid] in ("pending", "approved", "approved_except", "undone") and bool(self.intents_of(cid))
        before = self.authorized()
        removed_before = self.removes(cid)
        try:
            res = apply.undo(self.eng, self.chain, self.org, class_id=cid, by=by)
            assert res["ok"] == ok, (res, ok)
        except Crash:
            assert ok, "a refused undo must never reach the adapter"
        if ok:
            if SPEC[cid].route == "auto" and self.state[cid] != "undone":
                self.auto_on[cid.split("|")[1]] = False      # the drift guard
            if self.state[cid] != "undone":
                self.removes_at_undo[cid] = removed_before
            self.state[cid] = "undone"
        self.freeze_lost(before)

    @rule(kind=st.sampled_from(["crash_before", "crash_after", "lose_response"]), n=st.integers(1, 4))
    def arm(self, kind, n):
        setattr(self.org, kind, n)

    @rule()
    def reconcile(self):
        self.org.disarm()
        apply.reconcile(self.eng, self.chain, self.org)
        apply.reconcile(self.eng, self.chain, self.org)   # safe to run any number of times
        self.check_settled()

    # ---- checks ----
    def record(self):
        rs = self.chain.all()
        per: dict[str, Counter] = {}
        for r in rs:
            b = r["body"]
            if b["kind"] in ("apply_intent", "apply_done", "undo_intent", "undo_done"):
                per.setdefault(b["subject"], Counter())[b["kind"]] += 1
            elif b["kind"] == "denied" and b["data"].get("intent"):   # an intent closed with nothing removed
                per.setdefault(b["subject"], Counter())["held"] += 1
        return rs, per

    @invariant()
    def chain_verifies(self):
        assert verify(self.chain.all(), self.chain.signer.public_key) == []

    @invariant()
    def grants_match_the_record(self):
        _, per = self.record()
        world = present(self.eng)
        eff = self.org.effective
        for g, here in world.items():
            n = per.get(g, Counter())
            ai, ad, ui, ud = n["apply_intent"], n["apply_done"], n["undo_intent"], n["undo_done"]
            assert ai <= 1 and ad <= ai and ui <= ad and ud <= ui, (g, n)
            apply_open, undo_open = ai == 1 and ad == 0, ui == 1 and ud == 0
            if not here:
                assert (ad == 1 and ud == 0) or apply_open or undo_open, (g, n)
            else:
                assert ai == 0 or apply_open or ud == 1 or undo_open, (g, n)
            # never double-applied, and the record never claims a change that didn't happen
            assert eff[("remove", g)] <= 1 and eff[("restore", g)] <= 1, (g, eff)
            assert eff[("remove", g)] <= ai and eff[("restore", g)] <= ui
            assert ad <= eff[("remove", g)] and ud <= eff[("restore", g)]
            if ud:
                assert here, f"{g} was undone but is not back"

    @invariant()
    def only_authorized_changes(self):
        rs, _ = self.record()
        approves = {r["id"]: r for r in rs if r["body"]["kind"] == "approve"}
        for cid, s in SPEC.items():
            got = self.intents_of(cid)
            allowed = (set(s.gids) - self.keep[cid]) if self.allowed_now(cid) else self.frozen[cid]
            assert got <= allowed, (cid, got, allowed, self.state[cid])
            assert not (got & self.keep[cid])
        for r in rs:
            b = r["body"]
            if b["kind"] != "apply_intent":
                continue
            cid = b["data"]["class_id"]
            if SPEC[cid].route == "card":
                a = approves[b["data"]["approve"]]["body"]
                assert a["actor"]["user"] == TEMPLATES[cid.split("|")[1]].approver
                assert a["data"]["evidence_hash"] == self.approved_hash[cid] == b["data"]["evidence_hash"]
            else:
                assert b["data"]["basis"] == "template"

    @invariant()
    def undo_never_removes(self):
        """Once a class is undone, the org never removes another of its grants: a removal still in flight is
        held, never made just to be put back."""
        for cid, n in self.removes_at_undo.items():
            assert self.removes(cid) == n, (cid, n, self.removes(cid))

    @invariant()
    def daily_cap_holds(self):
        n = Counter()
        for r in self.chain.all():
            b = r["body"]
            if b["kind"] == "apply_done" and b["data"].get("basis") == "template":
                n[(b["data"]["permset"], b["data"]["day"])] += 1
        for (ps, _), k in n.items():
            assert k <= TEMPLATES[ps].daily_cap

    def check_settled(self):
        rs, per = self.record()
        world = present(self.eng)
        for g, n in per.items():
            held_open = n["held"] and n["apply_done"] == 0 and world[g]   # held: never made, and still there
            assert n["apply_intent"] == n["apply_done"] or held_open, (g, n)
            assert n["undo_intent"] == n["undo_done"], (g, n)
        assert sum(v for (op, _), v in self.org.effective.items() if op == "remove") == \
            sum(n["apply_done"] for n in per.values())
        assert sum(v for (op, _), v in self.org.effective.items() if op == "restore") == \
            sum(n["undo_done"] for n in per.values())
        for cid, s in SPEC.items():
            if self.state[cid] == "undone":
                assert all(world[g] for g in s.gids), f"undo of {cid} did not restore everything"
            elif self.state[cid] in ("approved", "approved_except"):
                assert all(not world[g] for g in set(s.gids) - self.keep[cid]), f"{cid} approved but not applied"
                assert all(world[g] for g in self.keep[cid])
            elif self.state[cid] == "rejected" or (s.route == "card" and self.state[cid] == "pending"):
                assert all(world[g] for g in s.gids)


ApplyMachine.TestCase.settings = settings(max_examples=150, stateful_step_count=30, deadline=None)
TestApplyInvariants = ApplyMachine.TestCase

# This module's one test takes about a minute on an idle box; the suite-wide pytest-timeout is 120s. If a loaded box
# pushes it past that, pytest-timeout raises inside a running example and Hypothesis counts it as a failure. That
# interrupted example then stops drawing at a different point than another example that began the same way, and
# Hypothesis reports "Inconsistent data generation" (FlakyStrategyDefinition), with the timeout itself only further up
# the output. Squeezed onto one busy core, it fails with the old error and steps (mechanism inferred). Its own limit:
pytestmark = pytest.mark.timeout(600)
