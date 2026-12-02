"""Severity, replay and routing. Groups the stored proposals into classes and writes one row + one signed
``decide`` receipt per class. Running it again on the same evidence changes nothing.

A class whose app pushes deprovisioning (``store.apps.provisioning``; Okta provisioning on, or unknown) is always a
card, whatever its template says: unassigning can delete the account and its data in the app, and undo can't
bring those back. Its row and receipt carry ``provisioning: true`` and the warning the card shows."""
from __future__ import annotations

import hashlib
import json
from bisect import bisect_left
from collections import defaultdict
from datetime import date, timedelta

from sqlalchemy import select
from sqlalchemy.engine import Connection, Engine

from lpa import rules, store
from lpa.models import SEVERITY_ORDER, ClassKey, DecidedClass, Grant, Replay, Severity, Template, approver_group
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
    """Apply the class's rule at every monthly cut date this app's history allows: a full window before it and a
    full horizon after it, all inside the app's unbroken run of fully read days (``rules.history``). n counts the
    grants it would have cut; k those whose user used the app within ``horizon_days`` after the cut. The population
    is the users the rule looks at today (active users for ``unused``, off accounts for the other reasons): an
    account's past on/off state isn't recorded. An app with no run reaching today has no past cases."""
    h = rules.history(c, key.app, today)
    if isinstance(h, str):
        return Replay(0, 0, 0)
    lo, end = h[0], h[1] + timedelta(days=1)   # outside the run, silence is not evidence of non-use
    days_seen = (end - lo).days
    g, u = store.grants, store.users
    rows = c.execute(select(g.c.user, g.c.granted_on, u.c.kind, u.c.active).join(u, u.c.id == g.c.user)
                     .where(g.c.app == key.app, g.c.permset == key.permset, g.c.via == "DIRECT")).all()
    # the same population the rule proposes from: access held through a group is never proposed, so it isn't a
    # past case either (grants removed since still count: they were there at the past cuts)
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
        if cut + timedelta(days=horizon_days) > end:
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


# Fewer past cases than this is too little history to trust, at any break rate (0 of 3 proves nothing).
MIN_N = 10

PROVISIONING_WARNING = "Removing this may delete the account in the app; undo can't restore its data."


def route(t: Template | None, sev: Severity, r: Replay, *, provisioning: bool = False,
          history: str | None = None) -> tuple[str, str]:
    """auto iff the app does not push deprovisioning, its sign-in history reaches today (``history`` is None; else it
    is ``rules.history``'s reason), the template exists, allows auto, severity is within its ceiling and not HIGH,
    the replay's break rate is within its threshold, and there are at least MIN_N past cases.
    Returns (route, one plain sentence why)."""
    line = f"{r.k} of {r.n} past cases would have broken"
    if t is None:
        return "card", "No template for this permission set, so it needs a person."
    g = approver_group(t.approver)
    who = f"Needs a member of {g}:" if g else f"Needs {t.approver}:"
    if provisioning:
        return "card", f"{who} removing access to this app may delete the account in it, so it never goes " \
                       f"automatically. {line}."
    if history is not None:
        return "card", f"{who} this app's sign-in history {history}, so it never goes automatically. {line}."
    if not t.auto:
        return "card", f"{who} the template does not allow automatic removal. {line}."
    if sev == "HIGH":
        return "card", f"{who} high-risk access never goes automatically. {line}."
    if SEVERITY_ORDER[sev] > SEVERITY_ORDER[t.ceiling]:
        return "card", f"{who} risk {sev} is above the template's automatic limit of {t.ceiling}. {line}."
    if r.rate > t.threshold:
        return "card", f"{who} {line} ({_pct(r.rate)}), over the template's limit of {_pct(t.threshold)}."
    if r.n < MIN_N:
        return "card", f"{who} only {r.n} past cases to check against, fewer than the {MIN_N} needed to trust it."
    return "auto", f"Goes automatically: {line}, within the template's limit of {_pct(t.threshold)}."


def _pct(x: float) -> str:
    return f"{round(x * 100, 1):g}%"


def evidence_hash(key: ClassKey, grant_ids: tuple[str, ...], r: Replay, sev: Severity,
                  provisioning: bool = False) -> str:
    doc = {"key": key.id(), "grant_ids": list(grant_ids), "replay": {"k": r.k, "n": r.n, "days_seen": r.days_seen},
           "severity": sev}
    if provisioning:   # only when on, so every other class keeps the hash it had
        doc["provisioning"] = True
    return hashlib.sha256(canonical(doc)).hexdigest()


def decide(eng: Engine, chain: Chain, *, today: date) -> list[DecidedClass]:
    """Group proposals by class, decide each, and write the classes rows and decide receipts. Riskiest first.

    A proposal counts only while its grant is still a candidate for the same reason today (present, still unused),
    so a stale proposal never reaches a class. Same evidence and decision twice is a no-op. New evidence for an open
    (pending) class replaces its row. An open class keeps the grants already removed under it (so a class part-way
    through its daily cap keeps its record) and is withdrawn only when it has no grants left at all. An answered
    class (any state but pending) is final and left alone, and is not in the result; its grants are never proposed
    again for that reason (a rejection sticks; for a grant nothing was removed from, a new reason, such as the account turned
    off, is decided afresh; a grant with a removal on record, even one an undo put back, is never proposed again), except that an undone class releases the grants it never changed. Grants that become candidates later form a new batch of the same key, ``<key>#N``."""
    with eng.connect() as c:
        live = {(p.grant_id, p.reason) for p in rules.candidates(c, today=today)}
        props = [p for p in store.all_proposals(c) if (p.grant_id, p.reason) in live]
        rows = c.execute(select(store.classes.c.id, store.classes.c.state, store.classes.c.grant_ids)).all()
        states = {cid: st for cid, st, _ in rows}
        final = {cid for cid, st in states.items() if st != "pending"}
        applied: dict[str, set[str]] = defaultdict(set)
        for gid, cid in c.execute(select(store.changes.c.grant_id, store.changes.c.class_id)):
            applied[cid].add(gid)
        # an answer is final for its grants; an undo answers only the grants it put back, so a class undone
        # part-way through leaves its untouched grants free to be proposed again (under the template as it is now)
        # an answer holds for its reason only: rejecting "unused" doesn't stop "account off" later
        answered = {(g, ClassKey.parse(cid).reason) for cid, st, gids in rows if st != "pending"
                    for g in (applied[cid] if st == "undone" else json.loads(gids))}
        # ...except a grant with a change on record: the apply engine holds one change per grant, so a class for a
        # new reason could never remove it again; it stays answered for every reason
        changed = {g for cid in final for g in applied[cid]}
        open_row = {ClassKey.parse(cid): cid for cid, st in states.items() if st == "pending"}
        batches: dict[ClassKey, int] = defaultdict(int)
        for cid in states:
            batches[ClassKey.parse(cid)] += 1
        groups: dict[ClassKey, set[str]] = defaultdict(set)
        kinds = dict(c.execute(select(store.users.c.id, store.users.c.kind)).all())
        grants = {r["id"]: store.row_to_grant(r) for r in c.execute(select(store.grants)).mappings()}
        sev_of: dict[str, Severity] = {}
        pushes = store.provisioning_apps(c)
        recorded = set(c.execute(select(store.apps.c.id)).scalars())
        pairs = [(g, ClassKey.parse(cid)) for cid, gids in applied.items() if cid not in final for g in gids]
        for p in props:
            if p.grant_id in grants and p.grant_id not in changed and (p.grant_id, p.reason) not in answered:
                gr = grants[p.grant_id]
                pairs.append((gr.id, ClassKey(gr.app, gr.permset, p.reason)))
        for gid, key in pairs:
            if gid in grants:
                groups[key].add(gid)
                sev_of[gid] = severity(grants[gid], kinds.get(grants[gid].user, "employee"))
        out = []
        for key in sorted(groups, key=ClassKey.id):
            cid = open_row.get(key) or (key.id() if not batches[key] else f"{key.id()}#{batches[key] + 1}")
            ids = tuple(sorted(groups[key]))
            sev = max((sev_of[i] for i in ids), key=SEVERITY_ORDER.__getitem__)
            r = replay(c, key, today=today)
            # an Okta grant (okta:<app>:<user>) whose app was never read (store_apps) is unknown, so on
            prov = key.app in pushes or (key.app not in recorded and any(i.startswith("okta:") for i in ids))
            h = rules.history(c, key.app, today)
            rt, why = route(store.get_template(c, key.permset), sev, r, provisioning=prov,
                            history=h if isinstance(h, str) else None)
            out.append(DecidedClass(key, sev, ids, r, rt, why, cid, prov))  # type: ignore[arg-type]
    for d in out:
        _write(eng, chain, d)
    for cid in sorted(set(states) - final):
        if ClassKey.parse(cid) not in groups or open_row.get(ClassKey.parse(cid)) != cid:
            _withdraw(eng, chain, cid)
    return sorted(out, key=lambda d: (-SEVERITY_ORDER[d.severity], d.route != "card", d.cid))


def _write(eng: Engine, chain: Chain, d: DecidedClass) -> None:
    cid, h = d.cid or d.key.id(), evidence_hash(d.key, d.grant_ids, d.replay, d.severity, d.provisioning)
    cl = store.classes
    with eng.begin() as c:
        prior = c.execute(select(cl.c.evidence_hash, cl.c.state, cl.c.route, cl.c.why)
                          .where(cl.c.id == cid)).first()
        if prior is not None and (prior[1] != "pending" or tuple(prior) == (h, "pending", d.route, d.why)):
            return
        data = {"route": d.route, "severity": d.severity, "grants": len(d.grant_ids), "k": d.replay.k,
                "n": d.replay.n, "days_seen": d.replay.days_seen, "evidence_hash": h, "why": d.why}
        if d.provisioning:
            data.update(provisioning=True, warning=PROVISIONING_WARNING)
        # one receipt per (class, evidence, decision): a template change on the same evidence is a new decision
        idem = "decide:" + hashlib.sha256(canonical({"class": cid, **data})).hexdigest()
        rec = chain.append("decide", actor=SYSTEM, subject=cid, idem=idem, conn=c, data=data)
        row = dict(severity=d.severity, grant_ids=json.dumps(list(d.grant_ids)), replay_k=d.replay.k,
                   replay_n=d.replay.n, days_seen=d.replay.days_seen, route=d.route, why=d.why, state="pending",
                   evidence_hash=h, decided_receipt=rec["id"], provisioning=d.provisioning,
                   warning=PROVISIONING_WARNING if d.provisioning else None)
        if prior is None:
            c.execute(cl.insert().values(id=cid, **row))
        else:
            c.execute(cl.update().where(cl.c.id == cid).values(**row))


def _withdraw(eng: Engine, chain: Chain, cid: str) -> None:
    cl = store.classes
    with eng.begin() as c:
        row = c.execute(select(cl.c.evidence_hash, cl.c.state).where(cl.c.id == cid)).first()
        if row is None or row[1] != "pending" or c.execute(
                select(store.changes.c.grant_id).where(store.changes.c.class_id == cid).limit(1)).first():
            return
        chain.append("decide", actor=SYSTEM, subject=cid, idem=f"withdraw:{cid}:{row[0]}", conn=c,
                     data={"withdrawn": True, "evidence_hash": row[0],
                           "why": "No grant in this class is still a candidate, so the class was withdrawn."})
        c.execute(cl.delete().where(cl.c.id == cid))
