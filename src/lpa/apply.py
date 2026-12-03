"""Apply and undo, one grant at a time, keyed by receipt id.

Per grant (DESIGN, Part A):
  1. read the prior from the adapter; in ONE transaction write the ``apply_intent`` receipt (idem
     ``apply:{class}:{grant}``) and the ``changes`` row (``done`` null, ``prior``), re-checking authority inside it (on SQLite, with one writing
     process at a time: its reads aren't isolated from another process's commit);
  2. ``adapter.remove``;
  3. in ONE transaction write ``apply_done`` (idem ``done:{intent}``), set ``changes.done`` and ``grants.present``.
Undo mirrors it (idems ``undo:{apply_done}`` and ``undone:{undo_intent}``). A crash anywhere leaves at most an
intent without its done receipt; ``reconcile`` asks the adapter and finishes it. Any exception from an adapter
(other than a simulated ``Crash``) is treated as "outcome unknown", so one bad grant never stops the rest. The prior is the one read before
the change, so a lost response never costs undo what it needs.

Authority (I1) lives in one place, ``_authority``: an auto class must still clear its template now, and a card
must carry an ``approve`` receipt from the approver on the class's current ``evidence_hash``.
"""
from __future__ import annotations

import json
from dataclasses import replace
from datetime import date
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.engine import Connection, Engine

from lpa import store
from lpa.adapters.base import Adapter
from lpa.models import SEVERITY_ORDER, ClassKey, Template, approver_group, in_group
from lpa.receipts import Chain

SYSTEM = {"user": "system", "agent": "lpa"}
ANSWERS = ("approved", "approved_except", "rejected")
APPLIED = ("applied", "approved", "approved_except")
C, G, R = store.classes.c, store.grants.c, store.receipts.c
CH = store.changes.c


# ---- reads ---------------------------------------------------------------------------------------------------

def _row(c: Connection, cid: str) -> dict | None:
    r = c.execute(select(store.classes).where(C.id == cid)).mappings().first()
    return dict(r) if r else None


def _by_idem(c: Connection, idem: str) -> dict | None:
    d = c.execute(select(R.doc).where(R.idem == idem)).scalar()
    return json.loads(d) if d else None


def _changes(c: Connection, cid: str) -> list[dict]:
    return [dict(r) for r in c.execute(select(store.changes).where(CH.class_id == cid)
                                       .order_by(CH.grant_id)).mappings()]


def _app(cid: str) -> str:
    return ClassKey.parse(cid).app


def _permset(cid: str) -> str:
    return ClassKey.parse(cid).permset


def clears(t: Template | None, row: dict) -> str | None:
    """None if this auto class clears its template now; otherwise the plain reason it doesn't."""
    if t is None:
        return "this permission set has no template"
    if not t.auto:
        return "this permission set asks its approver first"
    sev = row["severity"]
    if sev == "HIGH" or SEVERITY_ORDER[sev] > SEVERITY_ORDER[t.ceiling]:
        return f"{sev} risk is above what this permission set allows automatically"
    rate = row["replay_k"] / row["replay_n"] if row["replay_n"] else 1.0
    if rate > t.threshold:
        return f"history shows {row['replay_k']} of {row['replay_n']} would have broken, above the limit"
    return None


def _authority(c: Connection, cid: str) -> dict | None:
    """What lets this class's grants be removed right now, or None."""
    row = _row(c, cid)
    if row is None:
        return None
    if row["route"] == "auto" and row["state"] == "pending":
        if _app(cid) in store.provisioning_apps(c):
            return None   # provisioning turned on since decide: never automatic
        if clears(store.get_template(c, _permset(cid)), row) is None:
            return {"basis": "template", "evidence_hash": row["evidence_hash"], "except": [], "row": row}
        return None
    if row["route"] == "card" and row["state"] in ("approved", "approved_except"):
        if _app(cid) in store.provisioning_apps(c) and not row.get("provisioning"):
            return None   # provisioning turned on after the card was shown without its warning: decide again first
        a = _by_idem(c, f"approve:{cid}:{row['evidence_hash']}")
        if a and a["body"]["data"].get("answer") == row["state"]:
            return {"basis": "approval", "evidence_hash": row["evidence_hash"], "approve": a["id"],
                    "except": list(a["body"]["data"].get("except_ids", [])), "row": row}
    return None


# ---- one grant: apply ----------------------------------------------------------------------------------------

def _apply_one(eng: Engine, chain: Chain, adapter: Adapter, cid: str, gid: str, actor: dict,
               extra: dict) -> str:
    """'applied' | 'in_flight' | 'skipped' | 'gone' | 'error'."""
    with eng.connect() as c:
        if c.execute(select(CH.grant_id).where(CH.grant_id == gid)).first():
            return "skipped"
        grant = store.get_grant(c, gid)
    if grant is None:
        return "skipped"
    try:
        prior = adapter.snapshot(grant)
    except Exception:   # any adapter failure: the outcome is unknown, ask again later
        return "error"
    with store.tx(eng) as c:
        auth = _authority(c, cid)
        if auth is None or gid in auth["except"] or c.execute(select(CH.grant_id).where(CH.grant_id == gid)).first():
            return "skipped"
        if not prior.get("present"):
            chain.append("denied", actor=actor, subject=gid, idem=f"gone:{cid}:{gid}", conn=c,
                         data={"class_id": cid, "reason": "not found as a direct grant; nothing to remove"})
            return "gone"
        data = {"class_id": cid, "permset": grant.permset, "basis": auth["basis"],
                "evidence_hash": auth["evidence_hash"], **extra}
        if "approve" in auth:
            data["approve"] = auth["approve"]
        intent = chain.append("apply_intent", actor=actor, subject=gid, data=data, idem=f"apply:{cid}:{gid}", conn=c)
        c.execute(store.changes.insert().values(grant_id=gid, class_id=cid, intent=intent["id"], done=None,
                                                prior=json.dumps(prior, sort_keys=True)))
    return _finish_apply(eng, chain, adapter, gid, intent, actor)


def _finish_apply(eng: Engine, chain: Chain, adapter: Adapter, gid: str, intent: dict, actor: dict) -> str:
    with eng.connect() as c:
        grant = store.get_grant(c, gid)
    try:
        adapter.remove(grant)
    except Exception:   # any adapter failure: the outcome is unknown, ask again later
        try:
            if adapter.exists(grant):
                return "in_flight"   # it didn't happen; reconcile runs it again
        except Exception:   # any adapter failure: the outcome is unknown, ask again later
            return "in_flight"
    d = intent["body"]["data"]
    with store.tx(eng) as c:
        done = chain.append("apply_done", actor=actor, subject=gid, idem=f"done:{intent['id']}", conn=c,
                            data={"intent": intent["id"], "class_id": d["class_id"], "permset": d["permset"],
                                  "basis": d["basis"], **({"day": d["day"]} if "day" in d else {})})
        c.execute(update(store.changes).where(CH.grant_id == gid, CH.done.is_(None)).values(done=done["id"]))
        c.execute(update(store.grants).where(G.id == gid).values(present=False))
    return "applied"


def _settle_apply(eng: Engine, chain: Chain, adapter: Adapter, ch: dict) -> str:
    """Finish an apply whose done receipt is missing."""
    intent = chain.get(ch["intent"])
    with eng.connect() as c:
        grant = store.get_grant(c, ch["grant_id"])
    try:
        still_there = adapter.exists(grant)
    except Exception:   # any adapter failure: the outcome is unknown, ask again later
        return "in_flight"
    if still_there:
        # nothing was removed yet: finish only if the same authority still allows it (an undo, a template switched
        # off, provisioning turned on, or a re-route to a card withdraws it). Otherwise hold it: the change row
        # stays, so a removal that was already on its way and lands later is recorded and then undone, never lost
        d = intent["body"]["data"]
        with store.tx(eng) as c:
            auth = _authority(c, ch["class_id"])
            same = (auth is not None and ch["grant_id"] not in auth["except"] and auth["basis"] == d.get("basis")
                    and auth.get("approve") == d.get("approve"))
            if not same:
                chain.append("denied", actor=SYSTEM, subject=ch["grant_id"], idem=f"held:{intent['id']}", conn=c,
                             data={"action": "apply", "intent": intent["id"], "class_id": ch["class_id"],
                                   "reason": "what allowed this removal no longer does, so it is not being made"})
                return "held"
        return _finish_apply(eng, chain, adapter, ch["grant_id"], intent, SYSTEM)
    # the change happened and its record didn't: remove is idempotent, so this only writes the record
    with store.tx(eng) as c:
        d = intent["body"]["data"]
        done = chain.append("apply_done", actor=SYSTEM, subject=ch["grant_id"], idem=f"done:{intent['id']}", conn=c,
                            data={"intent": intent["id"], "class_id": d["class_id"], "permset": d["permset"],
                                  "basis": d["basis"], **({"day": d["day"]} if "day" in d else {})})
        c.execute(update(store.changes).where(CH.grant_id == ch["grant_id"], CH.done.is_(None))
                  .values(done=done["id"]))
        c.execute(update(store.grants).where(G.id == ch["grant_id"]).values(present=False))
    return "applied"


# ---- one grant: undo -----------------------------------------------------------------------------------------

def _undo_one(eng: Engine, chain: Chain, adapter: Adapter, ch: dict, actor: dict) -> str:
    """'restored' | 'held' | 'in_flight' | 'skipped'."""
    if ch["undo_done"]:
        return "skipped"
    if ch["done"] is None:
        res = _settle_apply(eng, chain, adapter, ch)   # the class is undone by now, so a removal not yet made is
        if res != "applied":                           # held, never made just to be put back
            return res
        with eng.connect() as c:
            ch = dict(c.execute(select(store.changes).where(CH.grant_id == ch["grant_id"])).mappings().one())
    if ch["undo_intent"] is None:
        with store.tx(eng) as c:
            ui = chain.append("undo_intent", actor=actor, subject=ch["grant_id"], idem=f"undo:{ch['done']}", conn=c,
                              data={"class_id": ch["class_id"], "apply_done": ch["done"]})
            c.execute(update(store.changes).where(CH.grant_id == ch["grant_id"], CH.undo_intent.is_(None))
                      .values(undo_intent=ui["id"]))
        ch = {**ch, "undo_intent": ui["id"]}
    return _finish_undo(eng, chain, adapter, ch, actor, call=True)


def _finish_undo(eng: Engine, chain: Chain, adapter: Adapter, ch: dict, actor: dict, *, call: bool) -> str:
    prior = json.loads(ch["prior"])
    with eng.connect() as c:
        grant = store.get_grant(c, ch["grant_id"])
    try:
        if call:
            adapter.restore(grant, prior)
        elif not adapter.exists(grant):
            adapter.restore(grant, prior)
    except Exception:   # any adapter failure: the outcome is unknown, ask again later
        try:
            if not adapter.exists(grant):
                return "in_flight"
        except Exception:   # any adapter failure: the outcome is unknown, ask again later
            return "in_flight"
    with store.tx(eng) as c:
        ud = chain.append("undo_done", actor=actor, subject=ch["grant_id"], idem=f"undone:{ch['undo_intent']}",
                          conn=c, data={"undo_intent": ch["undo_intent"], "class_id": ch["class_id"]})
        c.execute(update(store.changes).where(CH.grant_id == ch["grant_id"], CH.undo_done.is_(None))
                  .values(undo_done=ud["id"]))
        c.execute(update(store.grants).where(G.id == ch["grant_id"]).values(present=bool(prior.get("present"))))
    return "restored"


# ---- class level ---------------------------------------------------------------------------------------------

def _tally(out: dict, res: str) -> None:
    out[res] = out.get(res, 0) + 1


def _apply_class(eng: Engine, chain: Chain, adapter: Adapter, cid: str, actor: dict, out: dict,
                 extra: dict | None = None, budget: list[int] | None = None) -> None:
    with eng.connect() as c:
        auth = _authority(c, cid)
        if auth is None:
            return
        taken = {r[0] for r in c.execute(select(CH.grant_id).where(CH.class_id == cid))}
    todo = [g for g in json.loads(auth["row"]["grant_ids"]) if g not in taken and g not in auth["except"]]
    for gid in todo:
        if budget is not None and budget[0] <= 0:
            break
        res = _apply_one(eng, chain, adapter, cid, gid, actor, extra or {})
        _tally(out, res)
        if budget is not None and res in ("applied", "in_flight"):
            budget[0] -= 1
    _settle_class(eng, cid)


def _settle_class(eng: Engine, cid: str) -> None:
    """An auto class becomes 'applied' once every grant in it is removed (or was found already gone)."""
    with store.tx(eng) as c:
        row = _row(c, cid)
        if not row or row["route"] != "auto" or row["state"] != "pending":
            return
        gids = json.loads(row["grant_ids"])
        changed = _changed(c, cid)
        done = {r[0] for r in c.execute(select(CH.grant_id).where(CH.class_id == cid, CH.done.is_not(None)))}
        # a grant the adapter could not find was never ours to remove: settled by its 'gone' denial, not by present
        gone = {g for g in gids if g not in changed and _by_idem(c, f"gone:{cid}:{g}")}
        if all(g in done or g in gone for g in gids):
            c.execute(update(store.classes).where(C.id == cid, C.state == "pending").values(state="applied"))


def _changed(c: Connection, cid: str) -> set[str]:
    return {r[0] for r in c.execute(select(CH.grant_id).where(CH.class_id == cid))}


def _cap_used(eng: Engine, permset: str, day: str) -> int:
    """Automatic removals already started today for this permission set (every intent becomes an apply_done)."""
    n = 0
    with eng.connect() as c:
        for d in c.execute(select(R.doc).where(R.kind == "apply_intent")).scalars():
            data = json.loads(d)["body"]["data"]
            if data.get("basis") == "template" and data.get("permset") == permset and data.get("day") == day:
                n += 1
    return n


PROVISIONING_NOW = ("this app has provisioning on now, so removing access could delete the account in it; "
                    "it never goes automatically")


def run_auto(eng: Engine, chain: Chain, adapter: Adapter, *, today: date) -> dict:
    day = today.isoformat()
    out: dict[str, Any] = {"classes": 0}
    with eng.connect() as c:
        rows = [dict(r) for r in c.execute(select(store.classes).where(C.route == "auto", C.state == "pending")
                                           .order_by(C.id)).mappings()]
    budgets: dict[str, list[int]] = {}
    for row in rows:
        cid, ps = row["id"], _permset(row["id"])
        with eng.connect() as c:
            t = store.get_template(c, ps)
            pushes = _app(cid) in store.provisioning_apps(c)
        why = PROVISIONING_NOW if pushes else clears(t, row)
        if why is not None:
            chain.append("denied", actor=SYSTEM, subject=cid, idem=f"held:{cid}:{row['evidence_hash']}:{day}",
                         data={"action": "apply", "reason": why})
            _tally(out, "held")
            continue
        if ps not in budgets:
            budgets[ps] = [t.daily_cap - _cap_used(eng, ps, day)]
        out["classes"] += 1
        _apply_class(eng, chain, adapter, cid, SYSTEM, out, {"day": day}, budgets[ps])
        with eng.connect() as c:
            left = len(set(json.loads(row["grant_ids"])) - _changed(c, cid))
            state = _row(c, cid)["state"]
        if budgets[ps][0] <= 0 and left and state == "pending":
            chain.append("denied", actor=SYSTEM, subject=cid, idem=f"cap:{cid}:{day}",
                         data={"action": "apply", "waiting": left,
                               "reason": f"today's limit of {t.daily_cap} automatic removals for {ps} is reached"})
            _tally(out, "over_cap")
    return out


def _may_answer(t: Template | None, approver: str, groups: tuple[str, ...]) -> bool:
    """The template names this person exactly, or names a group this person's sign-in says they are in."""
    if t is None or not approver:
        return False
    return in_group(t.approver, groups) if approver_group(t.approver) else approver == t.approver


def approve(eng: Engine, chain: Chain, adapter: Adapter, *, class_id: str, approver: str, evidence_hash: str,
            answer: str, except_ids: tuple[str, ...] | list[str] = (), groups: tuple[str, ...] | list[str] = (),
            signed_in: dict[str, str] | None = None) -> dict:
    """``groups`` is the signed-in person's Okta groups; it matters only when the template names a group.
    ``signed_in`` (the dashboard's signed-in user, and their Okta user id) is written into the approve or denied
    record beside the actor."""
    groups = tuple(groups)
    who = {"signed_in": dict(signed_in)} if signed_in else {}
    actor = {"user": approver, "agent": "dashboard"}
    with store.tx(eng) as c:
        row = _row(c, class_id)
        t = store.get_template(c, _permset(class_id)) if row else None
        except_ids = sorted(set(except_ids) & set(json.loads(row["grant_ids"]))) if row else []
        why = None
        if row is None:
            why = "there is no such group of changes"
        elif answer not in ANSWERS:
            why = f"the answer must be one of {', '.join(ANSWERS)}"
        elif row["route"] != "card" or row["state"] != "pending":
            why = "this card is not waiting for an answer"
        elif not _may_answer(t, approver, groups):
            why = "only this permission set's approver can answer this card"
        elif evidence_hash != row["evidence_hash"]:
            why = "the evidence changed since this card was shown; reload it and look again"
        elif (answer == "approved_except") != bool(except_ids):
            why = "approve-except needs at least one grant to keep, and only approve-except takes them"
        if why:
            chain.append("denied", actor=actor, subject=class_id, conn=c,
                         data={"action": "approve", "answer": answer, "evidence_hash": evidence_hash, "reason": why,
                               **who})
            return {"ok": False, "reason": why}
        a = chain.append("approve", actor=actor, subject=class_id, idem=f"approve:{class_id}:{evidence_hash}", conn=c,
                         data={"answer": answer, "evidence_hash": evidence_hash, "except_ids": except_ids, **who,
                               **({"as_member_of": approver_group(t.approver)} if approver_group(t.approver) else {})})
        c.execute(update(store.classes).where(C.id == class_id, C.state == "pending",
                                              C.evidence_hash == evidence_hash).values(state=answer))
    out: dict[str, Any] = {"ok": True, "receipt": a["id"]}
    if answer != "rejected":
        _apply_class(eng, chain, adapter, class_id, actor, out)
    return out


def undo(eng: Engine, chain: Chain, adapter: Adapter, *, class_id: str, by: str) -> dict:
    actor = {"user": by, "agent": "dashboard"}
    with store.tx(eng) as c:
        row = _row(c, class_id)
        if row is None or not _changes(c, class_id) or row["state"] not in APPLIED + ("pending", "undone"):
            why = "nothing in this group was changed, so there is nothing to undo"
            chain.append("denied", actor=actor, subject=class_id, conn=c, data={"action": "undo", "reason": why})
            return {"ok": False, "reason": why}
        c.execute(update(store.classes).where(C.id == class_id).values(state="undone"))
        template_off = False
        t = store.get_template(c, _permset(class_id))
        if _went_auto(c, class_id) and row["state"] != "undone" and t is not None and t.auto:
            store.put_template(c, replace(t, auto=False))
            chain.append("template_edit", actor=actor, subject=t.permset, idem=f"drift:{class_id}", conn=c,
                         data={"permset": t.permset, "changed": {"auto": [True, False]}, "class_id": class_id,
                               "reason": "an automatic change was undone, so this permission set asks first now"})
            template_off = True
    out: dict[str, Any] = {"ok": True, "template_off": template_off}
    _undo_class(eng, chain, adapter, class_id, actor, out)
    return out


def _went_auto(c: Connection, cid: str) -> bool:
    """Whether any grant in this class was removed automatically (by its template), whatever its route is now."""
    for ch in _changes(c, cid):
        intent = c.execute(select(R.doc).where(R.id == ch["intent"])).scalar()
        if intent and json.loads(intent)["body"]["data"].get("basis") == "template":
            return True
    return False


def _undo_class(eng: Engine, chain: Chain, adapter: Adapter, cid: str, actor: dict, out: dict) -> None:
    with eng.connect() as c:
        chs = _changes(c, cid)
    for ch in chs:
        _tally(out, _undo_one(eng, chain, adapter, ch, actor))


def reconcile(eng: Engine, chain: Chain, adapter: Adapter) -> dict:
    """Finish every in-flight apply and undo, then roll forward approved and undone classes. Safe to repeat."""
    out: dict[str, Any] = {}
    with eng.connect() as c:
        open_applies = [dict(r) for r in c.execute(select(store.changes).where(CH.done.is_(None))).mappings()]
        open_undos = [dict(r) for r in c.execute(select(store.changes).where(
            CH.undo_intent.is_not(None), CH.undo_done.is_(None))).mappings()]
        approved = [r[0] for r in c.execute(select(C.id).where(C.state.in_(("approved", "approved_except"))))]
        undone = [r[0] for r in c.execute(select(C.id).where(C.state == "undone"))]
        auto = [r[0] for r in c.execute(select(C.id).where(C.route == "auto", C.state == "pending"))]
    for ch in open_applies:
        _tally(out, "apply_" + _settle_apply(eng, chain, adapter, ch))
    for ch in open_undos:
        _tally(out, "undo_" + _finish_undo(eng, chain, adapter, ch, SYSTEM, call=False))
    for cid in approved:
        with eng.connect() as c:
            a = _authority(c, cid)
        if a:
            _apply_class(eng, chain, adapter, cid, SYSTEM, out)
    for cid in undone:
        _undo_class(eng, chain, adapter, cid, SYSTEM, out)
    for cid in auto:
        _settle_class(eng, cid)
    return out
