"""#LPA6: a class whose app pushes deprovisioning (Okta provisioning on) never goes automatically.

Removing the assignment can delete the person's account and data in that app, and undo can't bring them back."""
import json
from datetime import date, timedelta

import pytest
from sqlalchemy import select

from lpa import decide, rules, seed, store
from lpa.models import Grant, Template, User
from lpa.receipts import Chain, Signer

TODAY = date(2025, 12, 31)
OLD = date(2020, 1, 1)


@pytest.fixture
def eng(tmp_path):
    return store.connect(f"sqlite:///{tmp_path}/x.db")


def world(eng, *, provisioning: bool | None):
    """12 never-used read grants on app Z, 200 days of history, a template that trusts the class: replay 0 of 36."""
    with store.tx(eng) as c:
        store.put_users(c, [User(f"u{i}", "employee", "eng") for i in range(12)] + [User("busy", "employee", "eng")])
        store.put_grants(c, [Grant(f"g{i}", f"u{i}", "Z", "P", "read", granted_on=OLD) for i in range(12)])
        store.put_usage(c, [("busy", "Z", TODAY - timedelta(days=200)), ("busy", "Z", TODAY - timedelta(days=1))])
        store.put_coverage(c, ["Z"], store.days_between(TODAY - timedelta(days=200), TODAY - timedelta(days=1)))
        store.put_template(c, Template("P", "pat", auto=True, threshold=0.5, ceiling="MED"))
        if provisioning is not None:
            store.put_app(c, "Z", provisioning=provisioning)
        for p in rules.candidates(c, today=TODAY):
            store.put_proposal(c, p, None)


def decide_z(eng, chain=None):
    chain = chain or Chain(eng, Signer.generate())
    out = {d.key.id(): d for d in decide.decide(eng, chain, today=TODAY)}
    with eng.connect() as c:
        row = c.execute(select(store.classes).where(store.classes.c.id == "Z|P|unused")).mappings().first()
    return out["Z|P|unused"], dict(row), chain


def test_without_provisioning_the_trusted_class_goes_automatically(eng):
    world(eng, provisioning=False)
    d, row, _ = decide_z(eng)
    assert d.replay.k == 0 and d.replay.n >= decide.MIN_N
    assert d.route == "auto" and not d.provisioning and not row["provisioning"] and row["warning"] is None


def test_provisioning_on_routes_to_a_card_whatever_the_template_says(eng):
    world(eng, provisioning=True)
    d, row, chain = decide_z(eng)
    assert d.replay.k == 0 and d.replay.n >= decide.MIN_N          # a perfect replay, and the template trusts it
    assert d.route == "card" and row["route"] == "card" and d.provisioning
    assert row["provisioning"] is True and row["warning"] == decide.PROVISIONING_WARNING
    assert decide.PROVISIONING_WARNING == "Removing this may delete the account in the app; undo can't restore its data."
    data = [r for r in chain.all() if r["body"]["kind"] == "decide"][-1]["body"]["data"]
    assert data["provisioning"] is True and data["warning"] == decide.PROVISIONING_WARNING
    assert "pat" in row["why"]


def test_turning_provisioning_on_redecides_an_open_auto_class_and_changes_its_evidence(eng):
    world(eng, provisioning=False)
    d0, row0, chain = decide_z(eng)
    with store.tx(eng) as c:
        store.put_app(c, "Z", provisioning=True)
    d1, row1, _ = decide_z(eng, chain)
    assert d0.route == "auto" and d1.route == "card"
    assert row1["evidence_hash"] != row0["evidence_hash"]          # an approval of the old evidence can't carry over


def test_an_app_with_no_provisioning_record_is_off(eng):
    """A non-Okta app with no row (CloudTrail, a hand-built world) is off; an Okta app with no row is on (below)."""
    world(eng, provisioning=None)
    assert decide_z(eng)[0].route == "auto"


def test_route_rule_directly():
    from lpa.models import Replay
    t = Template("P", "pat", auto=True, threshold=1.0, ceiling="MED")
    assert decide.route(t, "LOW", Replay(0, 100, 365))[0] == "auto"
    rt, why = decide.route(t, "LOW", Replay(0, 100, 365), provisioning=True)
    assert rt == "card" and "pat" in why and "delete" in why
    assert decide.route(None, "LOW", Replay(0, 100, 365), provisioning=True)[0] == "card"


def test_the_seeded_world_has_one_provisioning_app_and_it_shows_as_a_card(tmp_path):
    eng = store.connect(f"sqlite:///{tmp_path}/s.db")
    seed.seed(eng, today=date(2026, 11, 2), n_grants=3000)
    with store.tx(eng) as c:
        assert store.provisioning_apps(c) == {"salesforce"}
        for p in rules.candidates(c, today=date(2026, 11, 2)):
            store.put_proposal(c, p, None)
    out = decide.decide(eng, Chain(eng, Signer.generate()), today=date(2026, 11, 2))
    sf = [d for d in out if d.key.app == "salesforce"]
    assert sf and all(d.route == "card" and d.provisioning for d in sf)
    assert not any(d.provisioning for d in out if d.key.app != "salesforce")
    with eng.connect() as c:
        rows = c.execute(select(store.classes.c.id, store.classes.c.warning)
                         .where(store.classes.c.provisioning.is_(True))).all()
    assert rows and all(w == decide.PROVISIONING_WARNING for _, w in rows)
    assert json.dumps(sorted(r[0] for r in rows))


def test_an_okta_app_with_no_provisioning_record_is_on(eng):
    """Grants read from Okta (ids okta:<app>:<user>) for an app nobody ran store_apps on: unknown, so on."""
    with store.tx(eng) as c:
        store.put_users(c, [User(f"u{i}", "employee", "eng") for i in range(12)] + [User("busy", "employee", "eng")])
        store.put_grants(c, [Grant(f"okta:0oaZ:u{i}", f"u{i}", "0oaZ", "P", "read", granted_on=OLD) for i in range(12)])
        store.put_usage(c, [("busy", "0oaZ", TODAY - timedelta(days=200)), ("busy", "0oaZ", TODAY - timedelta(days=1))])
        store.put_coverage(c, ["0oaZ"], store.days_between(TODAY - timedelta(days=200), TODAY - timedelta(days=1)))
        store.put_template(c, Template("P", "pat", auto=True, threshold=0.5, ceiling="MED"))
        for p in rules.candidates(c, today=TODAY):
            store.put_proposal(c, p, None)
    [d] = decide.decide(eng, Chain(eng, Signer.generate()), today=TODAY)
    assert d.replay.n >= decide.MIN_N and d.route == "card" and d.provisioning
    with store.tx(eng) as c:
        store.put_app(c, "0oaZ", provisioning=False)                  # read and known off: it may go
    [d] = decide.decide(eng, Chain(eng, Signer.generate()), today=TODAY)
    assert d.route == "auto"
