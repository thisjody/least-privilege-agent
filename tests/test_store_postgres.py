"""The store against a real Postgres (the review's finding 9: an older Postgres store must open after an upgrade).

Runs when a Postgres is at hand: ``LPA_TEST_PG_URL`` (a database it may create databases in), or ``LPA_PG_BIN`` (a
directory holding ``initdb`` and ``pg_ctl``; a throwaway cluster is started on a Unix socket), or ``initdb`` on
PATH. Otherwise skipped, and says so."""
import os
import shutil
import subprocess
import tempfile
import uuid
from datetime import date, timedelta
from pathlib import Path

import pytest
from sqlalchemy import Boolean, Column, Integer, MetaData, String, Table, Text, create_engine, inspect, select, text
from sqlalchemy.dialects import postgresql, sqlite

from lpa import rules, store
from lpa.importers.okta_syslog import import_files
from lpa.receipts import Chain, Signer

psycopg = pytest.importorskip("psycopg", reason="Postgres tests need the postgres extra (psycopg)")


@pytest.fixture(scope="module")
def server():
    url = os.environ.get("LPA_TEST_PG_URL")
    if url:
        yield url
        return
    bindir = os.environ.get("LPA_PG_BIN") or os.path.dirname(shutil.which("initdb") or "")
    if not bindir or not os.path.exists(os.path.join(bindir, "initdb")):
        pytest.skip("no Postgres: set LPA_TEST_PG_URL or LPA_PG_BIN")
    root = Path(tempfile.mkdtemp(prefix="lpapg"))          # short: a Unix socket path has a length limit
    data, log = root / "data", root / "log"
    subprocess.run([f"{bindir}/initdb", "-D", str(data), "-U", "postgres", "--auth=trust", "--no-sync", "-E", "UTF8"],
                   check=True, capture_output=True)
    subprocess.run([f"{bindir}/pg_ctl", "-D", str(data), "-l", str(log), "-w", "-o",
                    f"-k {root} -c listen_addresses='' -c fsync=off", "start"], check=True, capture_output=True)
    try:
        yield f"postgresql+psycopg://postgres@/postgres?host={root}"
    finally:
        subprocess.run([f"{bindir}/pg_ctl", "-D", str(data), "-m", "immediate", "stop"], capture_output=True)
        shutil.rmtree(root, ignore_errors=True)


@pytest.fixture
def pg(server):
    """A fresh database on the server, for one test."""
    name = "lpa_" + uuid.uuid4().hex[:12]
    admin = create_engine(server, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'CREATE DATABASE "{name}"'))
    head, _, query = server.partition("?")
    yield f"{head.rsplit('/', 1)[0]}/{name}" + (f"?{query}" if query else "")
    with admin.connect() as c:
        c.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
    admin.dispose()


def old_classes(meta: MetaData) -> Table:
    """The classes table as a store made before provisioning and warning were added had it."""
    return Table("classes", meta, Column("id", String, primary_key=True), Column("severity", String, nullable=False),
                 Column("grant_ids", Text, nullable=False), Column("replay_k", Integer, nullable=False),
                 Column("replay_n", Integer, nullable=False), Column("days_seen", Integer, nullable=False),
                 Column("route", String, nullable=False), Column("why", Text, nullable=False),
                 Column("state", String, nullable=False), Column("evidence_hash", String, nullable=False),
                 Column("decided_receipt", String))


def test_an_older_postgres_store_opens_after_the_upgrade(pg):
    old = create_engine(pg)
    meta = MetaData()
    old_classes(meta)
    meta.create_all(old)
    with old.begin() as c:
        c.execute(text("INSERT INTO classes VALUES ('X|P|unused','LOW','[]',0,12,200,'auto','w','pending','h',NULL)"))
    old.dispose()
    eng = store.connect(pg)                                   # adds provisioning and warning to the old table
    cols = {col["name"]: col for col in inspect(eng).get_columns("classes")}
    assert isinstance(cols["provisioning"]["type"], Boolean) and not cols["provisioning"]["nullable"]
    with eng.connect() as c:
        assert c.execute(select(store.classes.c.provisioning, store.classes.c.warning)).one() == (False, None)
    store.connect(pg).dispose()                               # twice: nothing left to add
    eng.dispose()


def test_import_and_candidates_on_postgres(pg, tmp_path):
    """The Postgres insert paths for usage and coverage, and the per-app history read back."""
    from lpa.models import Grant, User
    today = date(2026, 11, 28)
    eng = store.connect(pg)
    chain = Chain(eng, Signer.generate())
    with store.tx(eng) as c:
        store.put_users(c, [User("00u1", "employee", "eng"), User("00u2", "employee", "eng")])
        store.put_grants(c, [Grant(f"okta:0oa1:{u}", u, "0oa1", "editor", "read", granted_on=date(2024, 1, 1))
                             for u in ("00u1", "00u2")])
    f = tmp_path / "a.jsonl"
    f.write_text("".join(
        '{"eventType":"user.authentication.sso","published":"%sT10:00:00Z","actor":{"id":"00u1"},'
        '"outcome":{"result":"SUCCESS"},"target":[{"id":"0oa1","type":"AppInstance"}]}\n'
        % (today - timedelta(days=d)) for d in range(200, 0, -1)))
    for _ in range(2):                                        # the second run inserts nothing new
        got = import_files(eng, chain, f, apps=["0oa1"], today=today)
    assert got["rows_written"] == 0 and got["apps"]["0oa1"]["tail_gap_days"] == 0
    with eng.connect() as c:
        assert rules.history(c, "0oa1", today) == (today - timedelta(days=200), today - timedelta(days=1))
        assert [p.grant_id for p in rules.candidates(c, today=today)] == ["okta:0oa1:00u2"]
    eng.dispose()


def test_the_added_column_default_is_portable():
    """Without a server: the ALTER the upgrade emits for a boolean column, per dialect."""
    col = store.classes.c.provisioning
    assert store._add_column_sql(store.classes, col, postgresql.dialect()).endswith("DEFAULT false")
    assert store._add_column_sql(store.classes, col, sqlite.dialect()).endswith("DEFAULT 0")
