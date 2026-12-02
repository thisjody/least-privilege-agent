"""A synthetic org with the real mess, deterministic for a given seed.

Usage covers the ``days`` days before ``today``. Most grants are dormant, as in a real org that never cleans up.
The mess:
- **departed** employees (account off) whose grants linger;
- **contractors**: some still working, some past their end date (account off, grants linger);
- **seasonal** access: a tax-prep tool used one quarter a year, idle now, needed again next season;
- **quarterly jobs**: service accounts that run every ~90-100 days, so a 90-day window often misses them;
- **break-glass** admin accounts, used once or twice a year.

Seasonal and quarterly access is why replay matters: both look unused today, and both would have broken before.
"""
from __future__ import annotations

import random
from datetime import date, timedelta

from sqlalchemy.engine import Engine

from lpa import store
from lpa.models import Grant, Template, User

DEPARTMENTS = ("eng", "sales", "finance", "ops", "support", "marketing")
# (app, permset, privilege, share of employees holding it, share of those grants that are dormant)
EMPLOYEE_APPS = (("slack", "slack-member", "read", 1.0, 0.60),
                 ("jira", "jira-user", "write", 0.7, 0.92),
                 ("github", "github-read", "read", 0.4, 0.92),
                 ("salesforce", "sf-read", "read", 0.3, 0.92),
                 ("confluence", "wiki-read", "read", 0.5, 0.92))
# Apps the identity provider pushes deprovisioning into (unassigning can delete the account there).
PROVISIONING = ("salesforce",)
RETURNER = 0.004   # share of employee grants idle for months, then used again (the honest noise in replay)


def templates() -> list[Template]:
    auto = dict(auto=True, threshold=0.02, ceiling="MED")
    return [Template("slack-member", "it.lead", **auto),
            Template("jira-user", "eng.lead", **auto),
            Template("github-read", "eng.lead", **auto),
            Template("sf-read", "sales.ops", **auto),
            Template("wiki-read", "it.lead", **auto),
            Template("taxprep-user", "finance.lead", **auto),
            Template("dw-loader", "data.lead", **auto),
            Template("github-admin", "security.lead", **auto),   # trusted, but HIGH never goes automatically
            Template("netsuite-ap", "finance.lead"),              # manual: always a card
            Template("aws-admin", "security.lead")]               # manual: always a card


def seed(eng: Engine, *, seed: int = 7, today: date, n_grants: int = 12000, days: int = 365) -> dict:
    rng = random.Random(seed)
    users: list[User] = []
    grants: list[Grant] = []
    used: set[tuple[str, str, date]] = set()

    def day(off: int) -> date:
        return today - timedelta(days=off)

    def use(user: str, app: str, start: int, end: int, q: float) -> None:
        """Use the app on each day from ``start`` to ``end`` days ago (start > end, end exclusive), with prob q."""
        for off in range(min(start, days), max(end, 0), -1):
            if rng.random() < q:
                used.add((user, app, day(off)))

    def grant(user: str, app: str, permset: str, privilege: str) -> None:
        grants.append(Grant(f"g{len(grants) + 1:06d}", user, app, permset, privilege,  # type: ignore[arg-type]
                            granted_on=day(days + rng.randint(10, 900))))

    def person(prefix: str, kind: str, i: int, active: bool = True, dept: str | None = None) -> str:
        uid = f"{prefix}-{i:05d}"
        users.append(User(uid, kind, dept or rng.choice(DEPARTMENTS), active))  # type: ignore[arg-type]
        return uid

    def n(share: float, floor: int = 2) -> int:
        return max(floor, round(n_grants * share))

    # Employees: the bulk. Each grant is active (used all year), dormant (never used), or a returner.
    employees = [person("emp", "employee", i) for i in range(n(0.2837))]
    for uid in employees:
        for app, ps, priv, share, dormant in EMPLOYEE_APPS:
            if rng.random() >= share:
                continue
            grant(uid, app, ps, priv)
            r = rng.random()
            if r < RETURNER:
                use(uid, app, rng.randint(100, 300), 0, 0.2)
            elif r >= dormant:
                use(uid, app, days, 0, 0.2)
    finance = [u.id for u in users if u.department == "finance"][:n(0.01)]
    for uid in finance:
        grant(uid, "netsuite", "netsuite-ap", "write")
        if rng.random() >= 0.4:
            use(uid, "netsuite", days, 0, 0.2)
    # Seasonal: tax prep, used from 268 to 178 days ago (one quarter), idle since, needed again next season.
    for uid in rng.sample(employees, n(0.012)):
        grant(uid, "taxprep", "taxprep-user", "read")
        use(uid, "taxprep", 268, 178, 0.3)
    # GitHub admins who are still here use it constantly.
    for i in range(n(0.0017)):
        uid = person("adm", "employee", i, dept="eng")
        grant(uid, "github", "github-admin", "admin")
        use(uid, "github", days, 0, 0.6)

    # Departed employees: used things until they left; the account is off, the grants are still there.
    for i in range(n(0.05)):
        uid, left = person("left", "employee", i, active=False), rng.randint(20, 360)
        grant(uid, "slack", "slack-member", "read")
        use(uid, "slack", days, left, 0.2)
        if rng.random() < 0.8:
            grant(uid, "jira", "jira-user", "write")
            if rng.random() < 0.6:
                use(uid, "jira", days, left, 0.2)
        if i < n(0.00125):
            grant(uid, "github", "github-admin", "admin")
            use(uid, "github", days, left, 0.4)

    # Contractors: some still working, some past their end date (account turned off on the end date).
    for i in range(n(0.035)):
        ended = i % 7 < 3
        uid = person("ctr", "contractor", i, active=not ended)
        end = rng.randint(20, 360) if ended else 0
        for app, ps in (("slack", "slack-member"), ("github", "github-read")):
            if ps == "github-read" and rng.random() >= 0.7:
                continue
            grant(uid, app, ps, "read")
            if ended or rng.random() >= 0.3:
                use(uid, app, days, end, 0.2)

    # Service accounts on the warehouse: daily loaders, and quarterly jobs last run 92-110 days ago.
    for i in range(n(0.0008)):
        uid = person("svc-daily", "service", i, dept="data")
        grant(uid, "warehouse", "dw-loader", "read")
        use(uid, "warehouse", days, 0, 0.9)
    for i in range(n(0.0025)):
        uid = person("svc-qtr", "service", i, dept="data")
        grant(uid, "warehouse", "dw-loader", "read")
        off, period = rng.randint(92, 110), rng.randint(91, 100)
        while off <= days:
            used.add((uid, "warehouse", day(off)))
            off += period

    # Break-glass: cloud admin, used once or twice a year, last use months ago.
    for i in range(n(0.0005)):
        uid = person("breakglass", "break_glass", i, dept="security")
        grant(uid, "aws", "aws-admin", "admin")
        span = range(min(120, days // 2), days)
        for off in rng.sample(span, min(len(span), rng.randint(1, 2))):
            used.add((uid, "aws", day(off)))

    tpls = templates()
    with store.tx(eng) as c:
        store.put_users(c, users)
        store.put_grants(c, grants)
        store.put_usage(c, sorted(used))
        if days > 0:   # the seed's history is complete for every app over the days it covers
            store.put_coverage(c, {g.app for g in grants}, store.days_between(day(days), day(1)))
        for t in tpls:
            store.put_template(c, t)
        for app in sorted({g.app for g in grants}):   # salesforce pushes deprovisioning: always a card
            store.put_app(c, app, provisioning=app in PROVISIONING)
    return {"users": len(users), "grants": len(grants), "usage_days": len(used), "templates": len(tpls),
            "departed": sum(1 for u in users if not u.active and u.kind == "employee"),
            "contractors_ended": sum(1 for u in users if not u.active and u.kind == "contractor"),
            "service": sum(1 for u in users if u.kind == "service"),
            "break_glass": sum(1 for u in users if u.kind == "break_glass")}
