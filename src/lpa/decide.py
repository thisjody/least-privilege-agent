"""Severity, replay and routing. Groups the stored proposals into classes and writes one row + one signed
``decide`` receipt per class. Running it again on the same evidence changes nothing."""
from __future__ import annotations

import hashlib
import json
from bisect import bisect_left
from collections import defaultdict
from datetime import date, timedelta

from sqlalchemy import select
from sqlalchemy.engine import Connection, Engine

from lpa import rules, store
from lpa.models import SEVERITY_ORDER, ClassKey, DecidedClass, Grant, Replay, Severity, Template
from lpa.receipts import Chain, canonical

SYSTEM = {"user": "system", "agent": "lpa"}
_BY_PRIVILEGE: dict[str, Severity] = {"read": "LOW", "write": "MED", "admin": "HIGH"}
_LEVELS: tuple[Severity, ...] = ("LOW", "MED", "HIGH")
CUT_STEP_DAYS = 30


def severity(grant: Grant, user_kind: str = "employee") -> Severity:
    """Privilege sets the level; a break-glass or service account raises it one (HIGH stays HIGH)."""
    level = SEVERITY_ORDER[_BY_PRIVILEGE[grant.privilege]]
    if user_kind in ("break_glass", "service"):
        level = min(level + 1, 2)
    return _LEVELS[level]


def replay(c: Connection, key: ClassKey, *, today: date, window_days: int = 90, horizon_days: int = 30) -> Replay:
    """Apply the class's rule at every monthly cut date the history allows (a full window before it, a full horizon
    after it, before today). n counts the grants it would have cut; k those whose user used the app within
    ``horizon_days`` after the cut. The population is the users the rule looks at today (active users for
    ``unused``, off accounts for the other reasons): an account's past on/off state isn't recorded."""
    lo, _ = store.history_span(c)
    days_seen = rules.history_days(c, today)
    if lo is None:
        return Replay(0, 0, 0)
    g, u = store.grants, store.users
    rows = c.execute(select(g.c.user, g.c.granted_on, u.c.kind, u.c.active).join(u, u.c.id == g.c.user)
                     .where(g.c.app == key.app, g.c.permset == key.permset)).all()
    members = [(user, rules._as_date(gon)) for user, gon, kind, active in rows
               if rules.in_population(key.reason, kind, bool(active))]
    days: dict[str, list[int]] = defaultdict(list)
    for user, day in c.execute(select(store.usage.c.user, store.usage.c.day)
                               .where(store.usage.c.app == key.app, store.usage.c.day < today)):
        days[user].append(rules._as_date(day).toordinal())  # type: ignore[union-attr]
    for v in days.values():
        v.sort()
    k = n = 0
    m = 1
    while True:
        cut = today - timedelta(days=CUT_STEP_DAYS * m)
        if cut - timedelta(days=window_days) < lo:
            break
        m += 1
        if cut + timedelta(days=horizon_days) > today:
            continue
        t, w, h = cut.toordinal(), window_days, horizon_days
        for user, gon in members:
            if rules.too_young(gon, cut, w):
                continue
            ds = days.get(user, [])
            if _any_in(ds, t - w, t):
                continue
            n += 1
            k += _any_in(ds, t, t + h)
    return Replay(k, n, days_seen)


def _any_in(sorted_days: list[int], lo: int, hi: int) -> bool:
    i = bisect_left(sorted_days, lo)
    return i < len(sorted_days) and sorted_days[i] < hi


def route(t: Template | None, sev: Severity, r: Replay) -> tuple[str, str]:
    """auto iff the template exists, allows auto, severity is within its ceiling and not HIGH, and the replay's
    break rate is within its threshold. Returns (route, one plain sentence why)."""
    line = f"{r.k} of {r.n} past removals would have broken"
    if t is None:
        return "card", "No template for this permission set, so it needs a person."
    who = f"Needs {t.approver}:"
    if not t.auto:
        return "card", f"{who} the template does not allow automatic removal. {line}."
    if sev == "HIGH":
        return "card", f"{who} high-risk access never goes automatically. {line}."
    if SEVERITY_ORDER[sev] > SEVERITY_ORDER[t.ceiling]:
        return "card", f"{who} risk {sev} is above the template's automatic limit of {t.ceiling}. {line}."
    if r.rate > t.threshold:
        return "card", f"{who} {line} ({_pct(r.rate)}), over the template's limit of {_pct(t.threshold)}."
    return "auto", f"Goes automatically: {line}, within the template's limit of {_pct(t.threshold)}."


def _pct(x: float) -> str:
    return f"{round(x * 100, 1):g}%"


def evidence_hash(key: ClassKey, grant_ids: tuple[str, ...], r: Replay, sev: Severity) -> str:
    doc = {"key": key.id(), "grant_ids": list(grant_ids), "replay": {"k": r.k, "n": r.n, "days_seen": r.days_seen},
           "severity": sev}
    return hashlib.sha256(canonical(doc)).hexdigest()


def decide(eng: Engine, chain: Chain, *, today: date) -> list[DecidedClass]:
    """Group proposals by class, decide each, and write the classes rows and decide receipts. Riskiest first.
    Same evidence twice is a no-op; new evidence for a class replaces its row and puts it back to pending."""
    with eng.connect() as c:
        props = store.all_proposals(c)
        groups: dict[ClassKey, list[str]] = defaultdict(list)
        kinds = dict(c.execute(select(store.users.c.id, store.users.c.kind)).all())
        grants = {r["id"]: store.row_to_grant(r) for r in c.execute(select(store.grants)).mappings()}
        sev_of: dict[str, Severity] = {}
        for p in props:
            gr = grants.get(p.grant_id)
            if gr is None:
                continue
            groups[ClassKey(gr.app, gr.permset, p.reason)].append(gr.id)
            sev_of[gr.id] = severity(gr, kinds.get(gr.user, "employee"))
        out = []
        for key in sorted(groups, key=ClassKey.id):
            ids = tuple(sorted(groups[key]))
            sev = max((sev_of[i] for i in ids), key=SEVERITY_ORDER.__getitem__)
            r = replay(c, key, today=today)
            rt, why = route(store.get_template(c, key.permset), sev, r)
            out.append(DecidedClass(key, sev, ids, r, rt, why))  # type: ignore[arg-type]
    for d in out:
        _write(eng, chain, d)
    return sorted(out, key=lambda d: (-SEVERITY_ORDER[d.severity], d.route != "card", d.key.id()))


def _write(eng: Engine, chain: Chain, d: DecidedClass) -> None:
    cid, h = d.key.id(), evidence_hash(d.key, d.grant_ids, d.replay, d.severity)
    cl = store.classes
    with eng.begin() as c:
        cur = c.execute(select(cl.c.evidence_hash).where(cl.c.id == cid)).scalar()
        if cur == h:
            return
        rec = chain.append("decide", actor=SYSTEM, subject=cid, idem=f"decide:{cid}:{h}", conn=c,
                           data={"route": d.route, "severity": d.severity, "grants": len(d.grant_ids),
                                 "k": d.replay.k, "n": d.replay.n, "days_seen": d.replay.days_seen,
                                 "evidence_hash": h, "why": d.why})
        row = dict(severity=d.severity, grant_ids=json.dumps(list(d.grant_ids)), replay_k=d.replay.k,
                   replay_n=d.replay.n, days_seen=d.replay.days_seen, route=d.route, why=d.why, state="pending",
                   evidence_hash=h, decided_receipt=rec["id"])
        if cur is None:
            c.execute(cl.insert().values(id=cid, **row))
        else:
            c.execute(cl.update().where(cl.c.id == cid).values(**row))
