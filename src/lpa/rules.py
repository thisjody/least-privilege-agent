"""The deterministic evidence behind propose_cut: which present grants nobody needs, and why.

One reason per grant, first match wins:
- ``contractor_ended``: the user is a contractor whose account is off (their end date passed);
- ``inactive_user``: any other user whose account is off (departed);
- ``unused``: an active user who has not used the grant's app in the last ``window_days`` days.

Usage is recorded per (user, app, day), so "used" means used the app, through any permission set.
A grant younger than the window is never called unused: there hasn't been time to use it.
"""
from __future__ import annotations

from datetime import date, timedelta

from sqlalchemy import func, select
from sqlalchemy.engine import Connection

from lpa import store
from lpa.models import Proposal


def reason_for(kind: str, active: bool) -> str | None:
    """The reason that applies to a user before looking at usage; None means 'only if unused'."""
    if not active:
        return "contractor_ended" if kind == "contractor" else "inactive_user"
    return None


def in_population(reason: str, kind: str, active: bool) -> bool:
    """Whether a user belongs to the population a reason's rule looks at (replay uses the same split)."""
    return reason_for(kind, active) == (None if reason == "unused" else reason)


def too_young(granted_on: date | None, cut: date, window_days: int) -> bool:
    return granted_on is not None and granted_on > cut - timedelta(days=window_days)


def history_days(c: Connection, today: date) -> int:
    lo, _ = store.history_span(c)
    return max(0, (today - lo).days) if lo else 0


def candidates(c: Connection, *, today: date, app: str | None = None, permset: str | None = None,
               window_days: int = 90) -> list[Proposal]:
    g, u = store.grants, store.users
    q = (select(g.c.id, g.c.user, g.c.app, g.c.granted_on, u.c.kind, u.c.active)
         .join(u, u.c.id == g.c.user).where(g.c.present.is_(True), g.c.via == "DIRECT").order_by(g.c.id))
    # access held through a group isn't removed by unassigning the person, so it is never proposed
    if app is not None:
        q = q.where(g.c.app == app)
    if permset is not None:
        q = q.where(g.c.permset == permset)
    rows = c.execute(q).all()
    lq = select(store.usage.c.user, store.usage.c.app, func.max(store.usage.c.day)).where(
        store.usage.c.day < today).group_by(store.usage.c.user, store.usage.c.app)
    if app is not None:
        lq = lq.where(store.usage.c.app == app)
    last = {(r[0], r[1]): _as_date(r[2]) for r in c.execute(lq)}
    seen = history_days(c, today)
    since = today - timedelta(days=window_days)
    out: list[Proposal] = []
    for gid, user, gapp, granted_on, kind, active in rows:
        lu = last.get((user, gapp))
        reason = reason_for(kind, bool(active))
        if reason is None:
            if (lu is not None and lu >= since) or too_young(_as_date(granted_on), today, window_days):
                continue
            reason = "unused"
        out.append(Proposal(gid, reason, {"last_used": lu.isoformat() if lu else None, "window_days": window_days,
                                          "days_seen": seen, "user_kind": kind}))
    return out


def _as_date(v: object) -> date | None:
    if v is None or isinstance(v, date):
        return v  # type: ignore[return-value]
    return date.fromisoformat(str(v))
