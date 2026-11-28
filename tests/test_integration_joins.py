"""Joins between parts: decide reads app provisioning from the org first; the card shows the warning; an older
database gains new columns."""
from __future__ import annotations

import json

from click.testing import CliRunner
from sqlalchemy import create_engine, inspect, insert

from lpa import cli, store


def test_decide_with_okta_records_provisioning_before_routing(tmp_path, monkeypatch):
    order = []

    class Org:
        def store_apps(self, c):
            order.append("store_apps")
            store.put_app(c, "salesforce", provisioning=True)
    monkeypatch.setenv("LPA_DB", f"sqlite:///{tmp_path}/d.db")
    monkeypatch.setenv("LPA_KEY", str(tmp_path / "k.pem"))
    monkeypatch.setattr(cli, "_adapter", lambda eng, which: Org())
    import lpa.decide as d
    real = d.decide
    monkeypatch.setattr(d, "decide", lambda *a, **k: (order.append("decide"), real(*a, **k))[1])
    r = CliRunner().invoke(cli.main, ["decide", "--org", "okta", "--today", "2026-11-26"])
    assert r.exit_code == 0, r.output
    assert order == ["store_apps", "decide"]
    with store.connect(f"sqlite:///{tmp_path}/d.db").connect() as c:
        assert store.provisioning_apps(c) == {"salesforce"}


def test_an_older_database_gains_the_new_columns(tmp_path):
    url = f"sqlite:///{tmp_path}/old.db"
    store.connect(url).dispose()
    raw = create_engine(url)
    with raw.begin() as c:
        c.exec_driver_sql("ALTER TABLE classes DROP COLUMN warning")
        c.exec_driver_sql("ALTER TABLE classes DROP COLUMN provisioning")
    assert "provisioning" not in {x["name"] for x in inspect(raw).get_columns("classes")}
    raw.dispose()
    eng = store.connect(url)
    assert {"provisioning", "warning"} <= {x["name"] for x in inspect(eng).get_columns("classes")}
    with store.tx(eng) as c:     # an old-style insert still works: the new column has its default
        c.execute(insert(store.classes), [dict(id="a|p|unused", severity="LOW", grant_ids=json.dumps([]), replay_k=0,
                                               replay_n=0, days_seen=0, route="card", why="x", state="pending",
                                               evidence_hash="h")])
        assert c.execute(store.classes.select()).mappings().one()["provisioning"] in (False, 0)
