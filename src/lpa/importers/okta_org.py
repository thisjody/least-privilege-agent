"""A live Okta org -> users and grants: who is assigned to each watched app now, and who those people are.

- **Read first, write once.** Every app user of every app in OKTA_APPS, with the person behind each one embedded in
  the same pages (``OktaAdapter.assignments``, 500 a page), and only a person a page left out read on their own
  (``OktaAdapter.people``). Only when every read succeeded does one transaction write the
  rows and one ``import`` receipt. Any API error raises before anything is written.
- **Keys** are the adapter's: a person is their Okta user id and an app its Okta app id, so the usage from
  ``import-okta-log`` / ``collect-okta-log`` (actor id, AppInstance id) joins to them. A direct assignment is
  ``okta:<app>:<user>``; one held only through a group is ``okta:<app>:<user>:group`` with via GROUP, which the
  adapter never changes.
- **People** (``okta.person``): kind from ``profile.userType`` (Employee, Contractor, Service, Break glass; anything
  else is an employee), ``profile.department``, ``profile.managerId``, and the account off when Okta's status is
  SUSPENDED or DEPROVISIONED. Okta has no contract end date: a contractor counts as ended when their account is off.
- **Re-running is safe.** A row is written only when it is new or differs. A stored grant to a watched app that
  Okta no longer has is marked not present, never deleted, and one Okta has again is marked present. A grant whose
  apply or undo is in flight is left alone (``lpa reconcile`` owns it). A run that changes nothing writes nothing,
  not even a receipt.
- **An undo keeps the grant's age.** A grant's age counts from when it was first given. An undo puts the same grant
  back, but Okta dates the restored assignment the day of the undo, so for a grant our record shows restored, a date
  from Okta that falls between the undo's intent and done receipts (a day either side, for clock skew) is the undo's
  own and the stored date is kept. An assignment made again later, outside the undo, takes Okta's date.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import date, timedelta
from typing import Any

from sqlalchemy import or_, select, update
from sqlalchemy.engine import Engine

from lpa import store
from lpa.models import Grant, User
from lpa.receipts import Chain, canonical

SYSTEM = {"user": "system", "agent": "lpa"}
SUBJECT = "okta-org:import"
_CHUNK = 500


def _restored(c, gids: list[str]) -> dict[str, tuple[date, date]]:
    """For each grant an undo put back: the days of its undo_intent and undo_done receipts."""
    CH, R = store.changes.c, store.receipts.c
    rows = []
    for cond in _in(CH.grant_id, gids):
        rows += c.execute(select(CH.grant_id, CH.undo_intent, CH.undo_done)
                          .where(cond, CH.undo_done.isnot(None))).all()
    ids = [i for _, ui, ud in rows for i in (ui, ud)]
    at: dict[str, date] = {}
    for cond in _in(R.id, ids):
        for rid, doc in c.execute(select(R.id, R.doc).where(cond)):
            at[rid] = date.fromisoformat(json.loads(doc)["body"]["at"][:10])
    return {gid: (at[ui], at[ud]) for gid, ui, ud in rows if ui in at and ud in at}


def _kept_date(stored: date | None, okta: date | None, undo: tuple[date, date] | None) -> date | None:
    """The grant's date: Okta's, unless Okta's is the undo's own restore of a grant we already dated."""
    if undo is None or stored is None or okta is None:
        return okta
    lo, hi = undo[0] - timedelta(days=1), undo[1] + timedelta(days=1)
    return stored if lo <= okta <= hi and stored < okta else okta


class ImportFailed(Exception):
    """Nothing to import (no watched apps). Nothing was written."""


def _in(col, values: list[str]):
    for i in range(0, len(values), _CHUNK):
        yield col.in_(values[i:i + _CHUNK])


def import_org(eng: Engine, chain: Chain, adapter: Any) -> dict[str, Any]:
    apps = sorted(adapter.apps)
    if not apps:
        raise ImportFailed("no watched apps: set OKTA_APPS (a comma list of app ids)")
    found: dict[str, User] = {}
    grants: list[Grant] = adapter.assignments(found)
    people: list[User] = sorted([*found.values(), *adapter.people({g.user for g in grants} - found.keys())],
                                key=lambda p: p.id)
    by_id = {g.id: g for g in grants}
    stats: Counter = Counter()
    with store.tx(eng) as c:
        U, G, CH = store.users.c, store.grants.c, store.changes.c
        have_u: dict[str, dict] = {}
        for cond in _in(U.id, [p.id for p in people]):
            have_u.update({r["id"]: dict(r) for r in c.execute(select(store.users).where(cond)).mappings()})
        for p in people:
            row = dict(id=p.id, kind=p.kind, department=p.department, active=p.active, manager=p.manager)
            if p.id not in have_u:
                c.execute(store.users.insert().values(**row))
                stats["people_added"] += 1
            elif {k: have_u[p.id][k] for k in row} != row:
                c.execute(update(store.users).where(U.id == p.id).values(**row))
                stats["people_changed"] += 1
        have_g = {r["id"]: dict(r) for r in c.execute(
            select(store.grants).where(G.app.in_(apps), G.id.like("okta:%"))).mappings()}
        busy = set(c.execute(select(CH.grant_id).where(or_(
            CH.done.is_(None), CH.undo_intent.isnot(None) & CH.undo_done.is_(None)))).scalars())
        undone = _restored(c, sorted(by_id))
        for gid in sorted(set(by_id) | set(have_g)):
            if gid in busy:
                stats["left_in_flight"] += 1
                continue
            g, cur = by_id.get(gid), have_g.get(gid)
            if g is None:
                if cur["present"]:
                    c.execute(update(store.grants).where(G.id == gid).values(present=False))
                    stats["grants_gone"] += 1
                continue
            on = _kept_date(cur["granted_on"] if cur else None, g.granted_on, undone.get(gid))
            row = dict(user=g.user, app=g.app, permset=g.permset, privilege=g.privilege, via=g.via, grp=g.group,
                       granted_on=on, present=True)
            if cur is None:
                c.execute(store.grants.insert().values(id=gid, **row))
                stats["grants_added"] += 1
            elif {k: cur[k] for k in row} != row:
                c.execute(update(store.grants).where(G.id == gid).values(**row))
                stats["grants_back" if not cur["present"] else "grants_changed"] += 1
        out: dict[str, Any] = {
            "apps": apps, "assignments": len(grants), "direct": sum(g.via == "DIRECT" for g in grants),
            "by_group": sum(g.via == "GROUP" for g in grants), "people": len(people),
            "accounts_off": sum(not p.active for p in people),
            "kinds": dict(sorted(Counter(p.kind for p in people).items())),
            **{k: stats[k] for k in ("people_added", "people_changed", "grants_added", "grants_changed",
                                     "grants_back", "grants_gone", "left_in_flight")}}
        if not any(stats[k] for k in stats if k != "left_in_flight"):
            return {**out, "receipt": None, "unchanged": True}
        prev = c.execute(select(store.receipts.c.id).where(store.receipts.c.kind == "import",
                                                           store.receipts.c.subject == SUBJECT)
                         .order_by(store.receipts.c.seq.desc()).limit(1)).scalar()
        idem = "okta-org:" + hashlib.sha256(canonical({"prev": prev, **out})).hexdigest()
        rec = chain.append("import", actor=SYSTEM, subject=SUBJECT, idem=idem, conn=c, data=out)
    return {**out, "receipt": rec["id"], "unchanged": False}
