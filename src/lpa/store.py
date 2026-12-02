"""Storage. SQLite by default (zero setup), Postgres by URL. SQLAlchemy Core, no ORM.

Every table the parts share is defined here, so a part never invents its own copy of shared state.
"""
from __future__ import annotations

import json
import os
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import date
from typing import Any

from sqlalchemy import (Boolean, Column, Date, Float, Integer, MetaData, String, Table, Text, UniqueConstraint,
                        create_engine, event, insert, select, text)
from sqlalchemy.engine import Connection, Engine, make_url

from lpa.models import Grant, Proposal, Template, User

meta = MetaData()

users = Table("users", meta,
              Column("id", String, primary_key=True),
              Column("kind", String, nullable=False),
              Column("department", String, nullable=False),
              Column("active", Boolean, nullable=False, default=True),
              Column("manager", String))

grants = Table("grants", meta,
               Column("id", String, primary_key=True),
               Column("user", String, nullable=False, index=True),
               Column("app", String, nullable=False, index=True),
               Column("permset", String, nullable=False, index=True),
               Column("privilege", String, nullable=False),
               Column("via", String, nullable=False),
               Column("grp", String),
               Column("granted_on", Date),
               # present = the grant exists now; removed by an applied change; restored by its undo
               Column("present", Boolean, nullable=False, default=True))

# One row per (user, app, day) the user used the app. Live Okta keeps 90 days; the nightly snapshot builds the year.
usage = Table("usage", meta,
              Column("user", String, nullable=False),
              Column("app", String, nullable=False),
              Column("day", Date, nullable=False),
              UniqueConstraint("user", "app", "day", name="usage_once"))

# One row per (app, day) whose sign-ins were read in full: the collector's window for each app it watched, the days an
# archive holds events for, a seed's span. A day without a row is unknown, never "nobody used it" (rules.history).
coverage = Table("coverage", meta,
                 Column("app", String, nullable=False),
                 Column("day", Date, nullable=False),
                 UniqueConstraint("app", "day", name="coverage_once"))

templates = Table("templates", meta,
                  Column("permset", String, primary_key=True),
                  Column("approver", String, nullable=False),
                  Column("auto", Boolean, nullable=False),
                  Column("threshold", Float, nullable=False),
                  Column("ceiling", String, nullable=False),
                  Column("daily_cap", Integer, nullable=False))

proposals = Table("proposals", meta,
                  Column("grant_id", String, primary_key=True),
                  Column("reason", String, nullable=False),
                  Column("evidence", Text, nullable=False),   # JSON
                  Column("receipt", String))                  # the propose receipt id

# A decided class: auto or card. state: pending -> applied (auto, fully done) | approved | approved_except |
# rejected; an undo moves it to undone.
classes = Table("classes", meta,
                Column("id", String, primary_key=True),       # ClassKey.id()
                Column("severity", String, nullable=False),
                Column("grant_ids", Text, nullable=False),    # JSON list
                Column("replay_k", Integer, nullable=False),
                Column("replay_n", Integer, nullable=False),
                Column("days_seen", Integer, nullable=False),
                Column("route", String, nullable=False),
                Column("why", Text, nullable=False),
                Column("state", String, nullable=False, default="pending"),
                Column("evidence_hash", String, nullable=False),  # what the approver saw; approval binds to it
                Column("decided_receipt", String),
                # the app pushes deprovisioning: removing may delete the account there (always a card)
                Column("provisioning", Boolean, nullable=False, default=False),
                Column("warning", Text))                      # plain words shown on the card, or null

# Per app: does the source system push deprovisioning into it (Okta provisioning on)? The Okta adapter's store_apps
# writes a row for every app, unknown as on. No row: off for sources that can't push (the seed, CloudTrail), on for
# Okta grants (decide).
apps = Table("apps", meta,
             Column("id", String, primary_key=True),
             Column("provisioning", Boolean, nullable=False))

receipts = Table("receipts", meta,
                 Column("seq", Integer, primary_key=True, autoincrement=False),
                 Column("id", String, nullable=False, unique=True),
                 Column("idem", String, unique=True),         # idempotency key; one receipt per key, ever
                 Column("kind", String, nullable=False, index=True),
                 Column("subject", String, index=True),
                 Column("doc", Text, nullable=False))         # the full signed receipt, canonical JSON

# Change state per grant: which receipt removed it, which restored it. Apply/undo are keyed by receipt id.
changes = Table("changes", meta,
                Column("grant_id", String, primary_key=True),
                Column("class_id", String, nullable=False),
                Column("intent", String, nullable=False),     # the apply_intent receipt id
                Column("done", String),                       # the apply_done receipt id (null = in flight)
                Column("undo_intent", String),
                Column("undo_done", String),
                Column("prior", Text, nullable=False))        # JSON: exactly what undo restores


def default_url() -> str:
    return os.environ.get("LPA_DB", "sqlite:///lpa.db")


def _private_sqlite_file(url: str) -> None:
    """The SQLite file holds every person's access and sign-in history: create it readable by its owner only (SQLite
    gives its -wal and -shm files the same mode). An existing file we own loses any access for other users (a group
    the owner shared it with keeps its access); a file someone else owns is left as it is."""
    path = make_url(url).database
    if not path or path == ":memory:" or path.startswith("file:"):
        return
    try:
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        pass
    for p in (path, f"{path}-wal", f"{path}-shm"):
        try:
            st = os.stat(p)
        except FileNotFoundError:
            continue
        if st.st_uid == os.geteuid() and st.st_mode & 0o007:
            os.chmod(p, st.st_mode & 0o770)


def connect(url: str | None = None) -> Engine:
    url = url or default_url()
    if url.startswith("sqlite"):
        _private_sqlite_file(url)
    eng = create_engine(url, future=True)
    if url.startswith("sqlite"):
        @event.listens_for(eng, "connect")
        def _pragmas(dbapi_conn, _rec):  # noqa: ANN001
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA synchronous=FULL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()
    meta.create_all(eng)
    _add_new_columns(eng)
    return eng


def _add_new_columns(eng: Engine) -> None:
    """create_all makes missing tables, not missing columns. A database made before a nullable or defaulted column
    was added gets it here, so an older lpa.db keeps working. Never drops or changes a column."""
    from sqlalchemy import inspect
    have = inspect(eng)
    with eng.begin() as c:
        for t in meta.sorted_tables:
            cols = {col["name"] for col in have.get_columns(t.name)}
            for col in t.columns:
                if col.name not in cols:
                    if not col.nullable and col.default is None:
                        raise RuntimeError(f"{t.name}.{col.name} is new and required; this database needs a rebuild")
                    c.exec_driver_sql(_add_column_sql(t, col, eng.dialect))


def _add_column_sql(t: Table, col: Column, dialect: Any) -> str:
    """The ALTER for one new column. Its default is rendered as a literal of the column's own type, so a boolean
    gets ``DEFAULT false`` on Postgres (which refuses an integer default there) and ``DEFAULT 0`` on SQLite."""
    from sqlalchemy import literal
    from sqlalchemy.schema import CreateColumn
    ddl = CreateColumn(col).compile(dialect=dialect)
    dflt = ""
    if col.server_default is None and col.default is not None and col.default.is_scalar:
        lit = literal(col.default.arg, type_=col.type).compile(dialect=dialect, compile_kwargs={"literal_binds": True})
        dflt = f" DEFAULT {lit}"
    return f"ALTER TABLE {t.name} ADD COLUMN {ddl}{dflt}"


@contextmanager
def tx(eng: Engine) -> Iterator[Connection]:
    """One transaction. Its writes commit together or not at all. On SQLite its reads are not isolated from another
    process's commit (the driver starts the transaction at the first write), so run one writing process at a time
    there; see VERIFICATION.md."""
    with eng.begin() as c:
        yield c


# ---- small typed helpers shared by the parts -------------------------------------------------------------------

def put_users(c: Connection, rows: Iterable[User]) -> None:
    rows = [dict(id=u.id, kind=u.kind, department=u.department, active=u.active, manager=u.manager) for u in rows]
    if rows:
        c.execute(insert(users), rows)


def put_grants(c: Connection, rows: Iterable[Grant]) -> None:
    rows = [dict(id=g.id, user=g.user, app=g.app, permset=g.permset, privilege=g.privilege, via=g.via, grp=g.group,
                 granted_on=g.granted_on, present=True) for g in rows]
    if rows:
        c.execute(insert(grants), rows)


def put_usage(c: Connection, rows: Iterable[tuple[str, str, date]]) -> None:
    rows = [dict(user=u, app=a, day=d) for u, a, d in rows]
    if rows:
        c.execute(insert(usage), rows)


def insert_new(c: Connection, table: Table, rows: list[dict[str, Any]], keys: list[str]) -> None:
    """Insert the rows whose ``keys`` aren't there yet (SQLite and Postgres)."""
    if not rows:
        return
    if c.dialect.name == "sqlite":
        from sqlalchemy.dialects.sqlite import insert as ins
    elif c.dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert as ins
    else:
        raise RuntimeError(f"supports SQLite and Postgres, not {c.dialect.name}")
    stmt = ins(table).on_conflict_do_nothing(index_elements=keys)
    for i in range(0, len(rows), 5000):
        c.execute(stmt, rows[i:i + 5000])


def put_coverage(c: Connection, apps: Iterable[str], days: Iterable[date]) -> None:
    """Record that every listed app's sign-ins were read in full on every listed day (idempotent)."""
    days = sorted(set(days))
    insert_new(c, coverage, [dict(app=a, day=d) for a in sorted(set(apps)) for d in days], ["app", "day"])


def days_between(first: date, last: date) -> list[date]:
    """first .. last, both included."""
    return [date.fromordinal(n) for n in range(first.toordinal(), last.toordinal() + 1)]


def covered_days(c: Connection, app: str, before: date) -> list[date]:
    """The days before ``before`` whose sign-ins for ``app`` were read in full, oldest first."""
    q = select(coverage.c.day).where(coverage.c.app == app, coverage.c.day < before).order_by(coverage.c.day)
    return [d if isinstance(d, date) else date.fromisoformat(str(d)) for d in c.execute(q).scalars()]


def put_app(c: Connection, app: str, *, provisioning: bool) -> None:
    c.execute(apps.delete().where(apps.c.id == app))
    c.execute(insert(apps), [dict(id=app, provisioning=provisioning)])


def provisioning_apps(c: Connection) -> set[str]:
    return {r[0] for r in c.execute(select(apps.c.id).where(apps.c.provisioning.is_(True)))}


def put_template(c: Connection, t: Template) -> None:
    c.execute(templates.delete().where(templates.c.permset == t.permset))
    c.execute(insert(templates), [dict(permset=t.permset, approver=t.approver, auto=t.auto, threshold=t.threshold,
                                       ceiling=t.ceiling, daily_cap=t.daily_cap)])


def get_template(c: Connection, permset: str) -> Template | None:
    r = c.execute(select(templates).where(templates.c.permset == permset)).mappings().first()
    return Template(**dict(r)) if r else None


def all_templates(c: Connection) -> list[Template]:
    return [Template(**dict(r)) for r in c.execute(select(templates).order_by(templates.c.permset)).mappings()]


def row_to_grant(r: Any) -> Grant:
    return Grant(id=r["id"], user=r["user"], app=r["app"], permset=r["permset"], privilege=r["privilege"],
                 via=r["via"], group=r["grp"], granted_on=r["granted_on"])


def get_grant(c: Connection, gid: str) -> Grant | None:
    r = c.execute(select(grants).where(grants.c.id == gid)).mappings().first()
    return row_to_grant(r) if r else None


def put_proposal(c: Connection, p: Proposal, receipt_id: str | None) -> None:
    c.execute(proposals.delete().where(proposals.c.grant_id == p.grant_id))
    c.execute(insert(proposals), [dict(grant_id=p.grant_id, reason=p.reason,
                                       evidence=json.dumps(p.evidence, sort_keys=True), receipt=receipt_id)])


def all_proposals(c: Connection) -> list[Proposal]:
    return [Proposal(r["grant_id"], r["reason"], json.loads(r["evidence"]))
            for r in c.execute(select(proposals).order_by(proposals.c.grant_id)).mappings()]


def history_span(c: Connection) -> tuple[date | None, date | None]:
    r = c.execute(text("SELECT MIN(day), MAX(day) FROM usage")).first()
    lo, hi = r if r else (None, None)
    if isinstance(lo, str):
        lo, hi = date.fromisoformat(lo), date.fromisoformat(hi)
    return lo, hi
