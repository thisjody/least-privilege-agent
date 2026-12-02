"""The deterministic evidence behind propose_cut: which present grants nobody needs, and why.

One reason per grant, first match wins:
- ``contractor_ended``: the user is a contractor whose account is off (their end date passed);
- ``inactive_user``: any other user whose account is off (departed);
- ``unused``: an active user who has not used the grant's app in the ``window_days`` days up to where that app's
  history ends.

Usage is recorded per (user, app, day), so "used" means used the app, through any permission set.
A grant younger than the window is never called unused: there hasn't been time to use it.

"Not used" is only evidence over days whose sign-ins for that app were read in full (``store.coverage``). So
``history`` gives, per app, the unbroken run of covered days that reaches today (allowing ``TAIL_LAG_DAYS`` for the
collector's normal lag), and ``unused`` is measured over the window ending where that run ends. An app whose run
doesn't reach today, or is shorter than the window, gets no ``unused`` proposal at all: an app nobody read, or a
collector that stopped, is never read as nobody using it.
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


# How far an app's history may end before yesterday and still count as reaching today: the collector writes whole
# days once a day, so yesterday may not be in yet, and one missed run is not a hole.
TAIL_LAG_DAYS = 2


def history(c: Connection, app: str, today: date) -> tuple[date, date] | str:
    """(first, last): the unbroken run of days before today whose sign-ins for ``app`` are known complete, ending
    at the last such day. Or, when there is no run that reaches today, the reason in plain words."""
    days = store.covered_days(c, app, today)
    if not days:
        return "has no days recorded as read in full"
    last = days[-1]
    tail = (today - timedelta(days=1) - last).days
    if tail > TAIL_LAG_DAYS:
        return f"stops at {last.isoformat()}, {(today - last).days} days before today"
    i = len(days) - 1
    while i > 0 and (days[i] - days[i - 1]).days == 1:
        i -= 1
    return days[i], last


def tail_gap(c: Connection, app: str, today: date) -> int | None:
    """Days between where ``app``'s history ends and yesterday (0: it reaches yesterday); None: no history."""
    days = store.covered_days(c, app, today)
    return (today - timedelta(days=1) - days[-1]).days if days else None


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
    hist = {a: history(c, a, today) for a in sorted({r[2] for r in rows})}
    out: list[Proposal] = []
    for gid, user, gapp, granted_on, kind, active in rows:
        lu, h = last.get((user, gapp)), hist[gapp]
        reason = reason_for(kind, bool(active))
        if reason is None:
            if isinstance(h, str):
                continue                                   # nothing known up to today: never "unused"
            end = h[1] + timedelta(days=1)                 # the window ends where this app's history ends
            since = end - timedelta(days=window_days)
            if h[0] > since or (lu is not None and lu >= since) or too_young(_as_date(granted_on), end, window_days):
                continue
            reason = "unused"
        out.append(Proposal(gid, reason, {"last_used": lu.isoformat() if lu else None, "window_days": window_days,
                                          "days_seen": 0 if isinstance(h, str) else (h[1] - h[0]).days + 1,
                                          "history_through": None if isinstance(h, str) else h[1].isoformat(),
                                          "user_kind": kind}))
    return out


def _as_date(v: object) -> date | None:
    if v is None or isinstance(v, date):
        return v  # type: ignore[return-value]
    return date.fromisoformat(str(v))
