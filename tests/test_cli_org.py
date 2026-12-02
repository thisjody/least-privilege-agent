"""A command that changes access never quietly acts on the fake org when the database came from Okta or an Okta org is
configured: the fake would write signed apply_done / undo_done records for changes Okta never saw."""
from datetime import date

import pytest
from click.testing import CliRunner
from sqlalchemy import func, select

from lpa import cli, store
from lpa.models import Grant, User

# Every command that takes --org; each would build an adapter, or (policy-init) write fake grants.
COMMANDS = [["auto"], ["reconcile"], ["serve"], ["decide"], ["policy-init", "tuples.txt"]]


@pytest.fixture
def env(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path}/d.db"
    monkeypatch.setenv("LPA_DB", url)
    monkeypatch.setenv("LPA_KEY", str(tmp_path / "k.pem"))
    monkeypatch.delenv("OKTA_ORG_URL", raising=False)
    monkeypatch.delenv("LPA_ORG", raising=False)
    monkeypatch.chdir(tmp_path)
    built = []
    import lpa.adapters.fake as fake
    real = fake.FakeOrg

    class Watched(real):
        def __init__(self, eng):
            built.append("fake")
            super().__init__(eng)
    monkeypatch.setattr(fake, "FakeOrg", Watched)
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: built.append("served"))
    return store.connect(url), built


def okta_store(eng):
    with store.tx(eng) as c:
        store.put_users(c, [User("00u1", "employee", "eng")])
        store.put_grants(c, [Grant("okta:0oa1:00u1", "00u1", "0oa1", "Admin", "read", granted_on=date(2020, 1, 1))])


def seeded_store(eng):
    with store.tx(eng) as c:
        store.put_users(c, [User("u1", "employee", "eng")])
        store.put_grants(c, [Grant("g1", "u1", "X", "P", "read", granted_on=date(2020, 1, 1))])


def nreceipts(eng):
    with eng.connect() as c:
        return c.execute(select(func.count()).select_from(store.receipts)).scalar()


def invoke(args):
    return CliRunner().invoke(cli.main, args)


@pytest.mark.parametrize("cmd", COMMANDS, ids=lambda c: c[0])
def test_an_okta_database_never_defaults_to_the_fake(env, cmd):
    eng, built = env
    okta_store(eng)
    before = nreceipts(eng)
    r = invoke(cmd)
    assert r.exit_code != 0 and "--org okta" in r.output, r.output
    assert built == [] and nreceipts(eng) == before


@pytest.mark.parametrize("cmd", COMMANDS, ids=lambda c: c[0])
def test_an_okta_database_refuses_the_fake_even_when_named(env, cmd):
    eng, built = env
    okta_store(eng)
    r = invoke(cmd + ["--org", "fake"])
    assert r.exit_code != 0 and "--org okta" in r.output, r.output
    assert built == []


@pytest.mark.parametrize("cmd", COMMANDS, ids=lambda c: c[0])
def test_okta_org_url_set_means_name_the_org(env, monkeypatch, cmd):
    eng, built = env
    seeded_store(eng)
    monkeypatch.setenv("OKTA_ORG_URL", "https://example.okta.com")
    r = invoke(cmd)
    assert r.exit_code != 0 and "OKTA_ORG_URL" in r.output, r.output
    assert built == []


def test_the_fake_still_runs_when_named_or_when_nothing_says_okta(env, monkeypatch):
    eng, built = env
    seeded_store(eng)
    assert invoke(["reconcile"]).exit_code == 0                       # nothing points at Okta: the fake, as before
    monkeypatch.setenv("OKTA_ORG_URL", "https://example.okta.com")
    assert invoke(["reconcile", "--org", "fake"]).exit_code == 0      # named
    monkeypatch.setenv("LPA_ORG", "fake")
    assert invoke(["reconcile"]).exit_code == 0                       # named once for the gate and the commands
    assert built == ["fake"] * 3


def test_okta_is_used_when_named(env, monkeypatch):
    eng, built = env
    okta_store(eng)
    asked = []

    class Org:
        def store_apps(self, c):
            asked.append("store_apps")
    monkeypatch.setattr(cli, "_adapter", lambda eng, which: (asked.append(which), Org())[1])
    import lpa.apply as apply
    monkeypatch.setattr(apply, "reconcile", lambda eng, chain, adapter: {"adapter": type(adapter).__name__})
    r = invoke(["reconcile", "--org", "okta"])
    assert r.exit_code == 0, r.output
    monkeypatch.setenv("LPA_ORG", "okta")
    assert invoke(["reconcile"]).exit_code == 0
    assert asked == ["okta", "store_apps"] * 2 and built == []
