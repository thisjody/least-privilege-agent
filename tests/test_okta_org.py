"""Loading a live Okta org's people and app assignments (lpa import-okta) against the HTTP-level fake, and what the
rules then see. A live run against a real org is at the bottom (marked live)."""
from __future__ import annotations

import json
import os
from datetime import date, datetime, timezone

import pytest
import requests
from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import select

from okta_fake import FakeClock, OktaFake
from lpa import apply, cli, rules, store
from lpa.adapters.base import AdapterError
from lpa.adapters.okta import SCOPES, OktaAdapter, OktaError, ServiceApp, person
from lpa.importers import okta_org, okta_syslog
from lpa.importers.okta_org import import_org
from lpa.models import Grant, Template
from lpa.receipts import Chain, Signer, load_public_key, verify

TODAY = date(2026, 11, 28)
NOW = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
BASE, TOKEN = "https://fake.okta.test", "fake-token-for-tests"
A1, A2 = "0oa1", "0oa2"
OLD = "2025-01-15T09:30:00.000Z"


@pytest.fixture
def eng(tmp_path):
    return store.connect(f"sqlite:///{tmp_path}/x.db")


@pytest.fixture
def chain(eng):
    return Chain(eng, Signer.generate())


def world(page_size: int = 2):
    """Two apps, eight people: the mix a real org has."""
    clock = FakeClock()
    fake = OktaFake(token=TOKEN, clock=clock, base_url=BASE, page_size=page_size, max_limit=page_size)
    people = {
        "00u1": ("ACTIVE", {"userType": "Employee", "department": "Eng", "managerId": "00u9"}),   # uses A1
        "00u2": ("ACTIVE", {}),                                                                   # never signs in
        "00u3": ("SUSPENDED", {"userType": "Contractor", "department": "Ops"}),                   # contract over
        "00u4": ("DEPROVISIONED", {"userType": "Employee", "manager": "boss@example.test"}),      # left
        "00u5": ("ACTIVE", {"userType": "Employee"}),                                             # assigned this month
        "00u6": ("STAGED", {"userType": "contractor"}),                                           # not started yet
        "00u7": ("ACTIVE", {"userType": "Vendor"}),                                               # A1 through a group
        "00u8": ("LOCKED_OUT", {"userType": "Break Glass"}),                                      # break-glass admin
    }
    for uid, (status, prof) in people.items():
        fake.seed_user(uid, status, prof)
    for uid in ("00u1", "00u2", "00u3", "00u4", "00u6"):
        fake.seed_app_user(A1, uid, {"role": "editor", "privilege": "write"}, created=OLD)
    fake.seed_app_user(A1, "00u5", {"role": "editor", "privilege": "write"}, created="2026-11-10T08:00:00.000Z")
    fake.seed_app_user(A1, "00u7", {"role": "viewer", "privilege": "read"}, scope="GROUP", created=OLD)
    fake.seed_app_user(A2, "00u8", {"role": "owner"}, created=OLD)                 # no privilege: admin
    fake.seed_app_user(A2, "00u1", {"privilege": "read"}, created=OLD)             # no role: "assigned"
    fake.sso("00u1", A1, "2026-11-20T10:00:00.000Z")
    clock.sleep(60)
    return fake, clock


def adapter(fake, clock, apps=(A1, A2), **kw) -> OktaAdapter:
    s = requests.Session()
    s.mount(BASE, fake)
    return OktaAdapter(BASE, TOKEN, apps=list(apps), session=s, sleep=clock.sleep, now=clock.now, **kw)


def grants(eng):
    with eng.connect() as c:
        return {r["id"]: dict(r) for r in c.execute(select(store.grants)).mappings()}


def users(eng):
    with eng.connect() as c:
        return {r["id"]: dict(r) for r in c.execute(select(store.users)).mappings()}


def tables(eng):
    with eng.connect() as c:
        return {t.name: sorted(tuple(r) for r in c.execute(select(t))) for t in store.meta.sorted_tables}


def org_receipts(chain):
    return [r for r in chain.all() if r["body"]["subject"] == okta_org.SUBJECT]


# ---- what gets loaded ------------------------------------------------------------------------------------------

def test_loads_people_and_every_assignment_direct_and_by_group(eng, chain):
    fake, clock = world()
    got = import_org(eng, chain, adapter(fake, clock))
    assert (got["assignments"], got["direct"], got["by_group"], got["people"]) == (9, 8, 1, 8)
    assert got["accounts_off"] == 2 and got["grants_added"] == 9 and got["people_added"] == 8
    assert got["kinds"] == {"break_glass": 1, "contractor": 2, "employee": 5}
    gs = grants(eng)
    assert set(gs) == {f"okta:{A1}:00u{i}" for i in (1, 2, 3, 4, 5, 6)} | {f"okta:{A1}:00u7:group",
                                                                         f"okta:{A2}:00u8", f"okta:{A2}:00u1"}
    g7 = gs[f"okta:{A1}:00u7:group"]
    assert (g7["user"], g7["app"], g7["via"], g7["grp"], g7["permset"], g7["privilege"]) == \
        ("00u7", A1, "GROUP", None, "viewer", "read")
    assert all(g["via"] == "DIRECT" for k, g in gs.items() if not k.endswith(":group"))
    assert (gs[f"okta:{A2}:00u8"]["permset"], gs[f"okta:{A2}:00u8"]["privilege"]) == ("owner", "admin")
    assert gs[f"okta:{A2}:00u1"]["permset"] == "assigned"
    assert gs[f"okta:{A1}:00u5"]["granted_on"] == date(2026, 11, 10)
    assert gs[f"okta:{A1}:00u1"]["granted_on"] == date(2025, 1, 15) and all(g["present"] for g in gs.values())
    us = users(eng)
    assert us["00u1"] == {"id": "00u1", "kind": "employee", "department": "Eng", "active": True, "manager": "00u9"}
    assert (us["00u3"]["kind"], us["00u3"]["active"]) == ("contractor", False)
    assert (us["00u4"]["kind"], us["00u4"]["active"], us["00u4"]["manager"]) == ("employee", False,
                                                                                 "boss@example.test")
    assert (us["00u6"]["kind"], us["00u6"]["active"]) == ("contractor", True)     # STAGED is not off
    assert (us["00u7"]["kind"], us["00u8"]["kind"], us["00u8"]["active"]) == ("employee", "break_glass", True)
    assert us["00u2"] == {"id": "00u2", "kind": "employee", "department": "", "active": True, "manager": None}
    [rec] = org_receipts(chain)
    assert rec["body"]["kind"] == "import" and rec["body"]["data"]["grants_added"] == 9
    assert verify(chain.all(), load_public_key(chain.signer.public_pem())) == []


def test_pages_are_followed(eng, chain):
    fake, clock = world(page_size=2)
    import_org(eng, chain, adapter(fake, clock))
    pages = [p for m, p in fake.requests if p.startswith(f"/api/v1/apps/{A1}/users")]
    assert len(pages) == 4 and sum("after=" in p for p in pages) == 3
    assert len([g for g in grants(eng) if g.startswith(f"okta:{A1}:")]) == 7


def test_usage_from_the_log_joins_and_the_rules_see_each_reason(eng, chain):
    fake, clock = world()
    a = adapter(fake, clock)
    import_org(eng, chain, a)
    okta_syslog.collect(eng, chain, a, now=NOW)
    with store.tx(eng) as c:     # the live log's 89 days are short of the window: the archive's days, read in full
        store.put_coverage(c, [A1, A2], store.days_between(date(2026, 5, 1), date(2026, 8, 31)))
    with eng.connect() as c:
        got = {p.grant_id: p.reason for p in rules.candidates(c, today=TODAY)}
    assert got == {
        f"okta:{A1}:00u2": "unused",               # active, never signed in
        f"okta:{A1}:00u3": "contractor_ended",     # contractor, account suspended
        f"okta:{A1}:00u4": "inactive_user",        # deactivated
        f"okta:{A1}:00u6": "unused",               # staged: on, so only if unused
        f"okta:{A2}:00u8": "unused",
        f"okta:{A2}:00u1": "unused",               # used A1, not A2
    }                                              # 00u1 on A1 used it; 00u5's grant is younger than the window;
    #                                                00u7 holds A1 only through a group, so it is never proposed


# ---- requests per import (a limit VERIFICATION once listed) -------------------------------------------------------

def without_embedded_user(fake, uid):
    """Okta always embeds the user it was asked to; this strips one, to drive the importer's fallback."""
    h = fake._h_app_users

    def strip(req, rl, q, body, app):
        r = h(req, rl, q, body, app)
        page = r.json() if r.status_code == 200 else None
        if isinstance(page, list):
            for it in page:
                if it.get("id") == uid:
                    it.pop("_embedded", None)
            r._content = json.dumps(page).encode()
        return r
    fake._h_app_users = strip


def test_people_come_embedded_in_the_assignment_pages_not_one_request_each(eng, chain):
    fake, clock = world()
    got = import_org(eng, chain, adapter(fake, clock))
    assert got["people"] == 8 and users(eng)["00u3"]["active"] is False
    assert not [p for m, p in fake.requests if p.startswith("/api/v1/users/")]      # no request per person
    pages = [p for m, p in fake.requests if p.startswith("/api/v1/apps/")]
    assert pages and all("expand=user" in p for p in pages)


def test_a_large_org_costs_pages_not_people(eng, chain):
    clock = FakeClock()
    fake = OktaFake(token=TOKEN, clock=clock, base_url=BASE, family_limits={"GET apps": 50, "GET users": 600})
    for i in range(3000):
        fake.seed_user(f"00u{i}", "SUSPENDED" if i % 50 == 0 else "ACTIVE", {"userType": "Employee"})
        fake.seed_app_user(A1, f"00u{i}", {"role": "editor", "privilege": "write"}, created=OLD)
        if i % 3 == 0:
            fake.seed_app_user(A2, f"00u{i}", {"role": "viewer", "privilege": "read"}, created=OLD)
    got = import_org(eng, chain, adapter(fake, clock))
    assert (got["assignments"], got["people"], got["accounts_off"]) == (4000, 3000, 60)
    assert len(fake.requests) == 6 + 2           # 3000 / 500 pages for one app, 1000 / 500 for the other


def test_an_app_user_without_its_user_falls_back_to_reading_the_person(eng, chain):
    fake, clock = world()
    without_embedded_user(fake, "00u8")
    assert import_org(eng, chain, adapter(fake, clock))["people"] == 8
    assert [p for m, p in fake.requests if p.startswith("/api/v1/users/")] == ["/api/v1/users/00u8"]
    assert users(eng)["00u8"]["kind"] == "break_glass"


def test_an_embedded_user_naming_someone_else_is_an_error(eng, chain):
    fake, clock = world()
    h = fake._user
    fake._user = lambda uid: {**h(uid), "id": "00u2"} if uid == "00u1" else h(uid)
    with pytest.raises(OktaError):
        import_org(eng, chain, adapter(fake, clock))
    assert tables(eng)["grants"] == [] and chain.count() == 0


# ---- re-running ------------------------------------------------------------------------------------------------

def test_running_again_writes_nothing(eng, chain):
    fake, clock = world()
    a = adapter(fake, clock)
    first = import_org(eng, chain, a)
    before, n = tables(eng), chain.count()
    again = import_org(eng, chain, a)
    assert tables(eng) == before and chain.count() == n
    assert again["unchanged"] is True and again["receipt"] is None and first["unchanged"] is False
    assert again["assignments"] == first["assignments"]


def test_a_removed_assignment_is_marked_not_present_never_deleted_and_comes_back(eng, chain):
    fake, clock = world()
    a = adapter(fake, clock)
    import_org(eng, chain, a)
    gid = f"okta:{A1}:00u2"
    del fake.app_users[A1]["00u2"]
    fake.app_users[A2]["00u8"]["profile"]["role"] = "auditor"      # a profile change is an update, not a new grant
    got = import_org(eng, chain, a)
    gs = grants(eng)
    assert gid in gs and gs[gid]["present"] is False and got["grants_gone"] == 1
    assert gs[f"okta:{A2}:00u8"]["permset"] == "auditor" and got["grants_changed"] == 1 and len(gs) == 9
    assert import_org(eng, chain, a)["unchanged"] is True              # gone stays gone, and is written once
    fake.seed_app_user(A1, "00u2", {"role": "editor", "privilege": "write"}, created=OLD)
    got = import_org(eng, chain, a)
    assert grants(eng)[gid]["present"] is True and got["grants_back"] == 1
    assert len(org_receipts(chain)) == 3 and len(grants(eng)) == 9


def test_direct_becoming_group_only_is_two_grants(eng, chain):
    """A direct assignment removed while a group still grants the app: the direct grant is gone, the group one new."""
    fake, clock = world()
    a = adapter(fake, clock)
    import_org(eng, chain, a)
    fake.app_users[A1]["00u2"]["scope"] = "GROUP"
    got = import_org(eng, chain, a)
    gs = grants(eng)
    assert gs[f"okta:{A1}:00u2"]["present"] is False and gs[f"okta:{A1}:00u2:group"]["via"] == "GROUP"
    assert (got["grants_gone"], got["grants_added"]) == (1, 1)


def test_a_grant_with_a_change_in_flight_is_left_alone(eng, chain):
    fake, clock = world()
    a = adapter(fake, clock)
    import_org(eng, chain, a)
    gid = f"okta:{A1}:00u3"
    with store.tx(eng) as c:   # apply wrote its intent, then the process died before the done receipt
        c.execute(store.changes.insert().values(grant_id=gid, class_id="x", intent="r1", done=None,
                                                prior=json.dumps({"present": True})))
    del fake.app_users[A1]["00u3"]
    got = import_org(eng, chain, a)
    assert grants(eng)[gid]["present"] is True and got["left_in_flight"] == 1 and got["unchanged"] is True


def _remove_then_undo(eng, fake, clock, gid, *, days_between=2):
    """Remove one Okta grant through the apply engine (an automatic class), wait, then undo it. The receipts' clock
    is the fake org's, so the undo's dates and the restored assignment's Okta date agree as they would live."""
    clock.t = NOW.timestamp()
    ch = Chain(eng, Signer.generate(), clock=lambda: datetime.fromtimestamp(clock.now(), timezone.utc)
               .strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
    a = adapter(fake, clock)
    import_org(eng, ch, a)
    cid = f"{A1}|editor|unused"
    with store.tx(eng) as c:
        store.put_template(c, Template("editor", "ann", auto=True, threshold=0.1, ceiling="MED"))
        store.put_app(c, A1, provisioning=False)
        c.execute(store.classes.insert().values(id=cid, severity="MED", grant_ids=json.dumps([gid]), replay_k=0,
                                                replay_n=10, days_seen=365, route="auto", why="test",
                                                state="pending", evidence_hash="h"))
    apply.run_auto(eng, ch, a, today=TODAY)
    assert grants(eng)[gid]["present"] is False
    clock.sleep(days_between * 86400)
    assert apply.undo(eng, ch, a, class_id=cid, by="ann")["restored"] == 1
    return ch, a


def test_an_undo_keeps_the_grants_original_date(eng):
    """The undo puts the same grant back. Okta dates the restored assignment the day of the undo; the import keeps
    the date the grant was first given, so the grant's age (and the replay's past cases) don't start over."""
    fake, clock = world()
    gid = f"okta:{A1}:00u2"
    ch, a = _remove_then_undo(eng, fake, clock, gid)
    assert fake.created[(A1, "00u2")].startswith("2026-11-30")      # Okta's view: a new assignment
    got = import_org(eng, ch, a)
    g = grants(eng)[gid]
    assert g["present"] is True and g["granted_on"] == date(2025, 1, 15), g
    assert not rules.too_young(g["granted_on"], date(2026, 12, 1), 90)
    assert got["unchanged"] is True                                   # nothing differs from what we hold
    assert import_org(eng, ch, a)["unchanged"] is True


def test_a_later_reassignment_by_someone_else_takes_oktas_date(eng):
    """Only the assignment our undo made keeps the old date. One made again later, outside the undo, is new."""
    fake, clock = world()
    gid = f"okta:{A1}:00u2"
    ch, a = _remove_then_undo(eng, fake, clock, gid)
    import_org(eng, ch, a)
    del fake.app_users[A1]["00u2"]
    import_org(eng, ch, a)
    fake.seed_app_user(A1, "00u2", {"role": "editor", "privilege": "write"}, created="2026-12-20T08:00:00.000Z")
    got = import_org(eng, ch, a)
    assert grants(eng)[gid]["granted_on"] == date(2026, 12, 20) and got["grants_back"] == 1


def test_other_sources_grants_are_never_touched(eng, chain):
    fake, clock = world()
    with store.tx(eng) as c:
        store.put_grants(c, [Grant("seed-1", "u1", A1, "editor", "write"), Grant("okta:0oa9:00u1", "00u1", "0oa9",
                                                                                 "editor", "write")])
    import_org(eng, chain, adapter(fake, clock))
    gs = grants(eng)
    assert gs["seed-1"]["present"] and gs["okta:0oa9:00u1"]["present"]   # not a watched app, not an Okta id


# ---- failure writes nothing ------------------------------------------------------------------------------------

def test_an_api_error_reading_people_writes_nothing(eng, chain):
    fake, clock = world()
    without_embedded_user(fake, "00u8")   # so 00u8 is read on its own
    for _ in range(4):   # every retry times out
        fake.timeout("GET", "/api/v1/users/00u8", committed=False)
    before = tables(eng)
    with pytest.raises(AdapterError):
        import_org(eng, chain, adapter(fake, clock, max_retries=3))
    assert tables(eng) == before and chain.count() == 0


def test_an_error_on_a_later_app_or_page_leaves_the_last_import_as_it_was(eng, chain):
    fake, clock = world()
    import_org(eng, chain, adapter(fake, clock))
    before, n = tables(eng), chain.count()
    del fake.app_users[A1]["00u2"]                       # a real change the failed run must not half-write
    with pytest.raises(OktaError):                       # the second app's id is wrong: 404, not "no one assigned"
        import_org(eng, chain, adapter(fake, clock, apps=(A1, "0oa404")))
    assert tables(eng) == before and chain.count() == n
    fake.next_link_host = "attacker.example"             # a page link off the org: refused, nothing written
    with pytest.raises(OktaError):
        import_org(eng, chain, adapter(fake, clock))
    assert tables(eng) == before and chain.count() == n


def test_a_person_read_that_names_someone_else_is_an_error():
    with pytest.raises(OktaError):
        person({"id": "00u2", "status": "ACTIVE", "profile": {}}, "00u1")
    with pytest.raises(OktaError):
        person([], "00u1")


# ---- the adapter still never changes a group grant ---------------------------------------------------------------

def test_a_group_grant_is_never_changed_through_okta(eng, chain):
    fake, clock = world()
    a = adapter(fake, clock)
    import_org(eng, chain, a)
    with eng.connect() as c:
        gr = store.get_grant(c, f"okta:{A1}:00u7:group")
    n = len(fake.requests)
    assert a.snapshot(gr) == {"present": False, "app_user": None} and a.exists(gr) is False
    assert len(fake.requests) == n                       # no request at all
    with pytest.raises(ValueError):
        a.remove(gr)
    with pytest.raises(ValueError):
        a.restore(gr, {"present": True, "app_user": {"scope": "USER", "profile": {}}})
    assert fake.events == [] and "00u7" in fake.app_users[A1]


# ---- OAuth service app, and the command ----------------------------------------------------------------------

def oauth(fake, clock, scopes):
    key = ec.generate_private_key(ec.SECP256R1())
    fake.register_client("0oaservice1", key.public_key(), set(scopes))
    s = requests.Session()
    s.mount(BASE, fake)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    return OktaAdapter(BASE, service_app=ServiceApp("0oaservice1", pem, scopes=tuple(scopes)), apps=[A1, A2],
                       session=s, sleep=clock.sleep, now=clock.now)


def test_the_oauth_service_app_scopes_are_enough_and_users_read_is_needed_only_for_the_fallback(eng, chain):
    fake, clock = world()
    assert import_org(eng, chain, oauth(fake, clock, SCOPES))["people"] == 8
    no_users = [s for s in SCOPES if s != "okta.users.read"]
    e2 = store.connect(f"sqlite:///{eng.url.database}.2")
    assert import_org(e2, Chain(e2, Signer.generate()), oauth(fake, clock, no_users))["people"] == 8
    without_embedded_user(fake, "00u8")
    e3 = store.connect(f"sqlite:///{eng.url.database}.3")
    c3 = Chain(e3, Signer.generate())
    with pytest.raises(OktaError) as e:
        import_org(e3, c3, oauth(fake, clock, no_users))
    assert e.value.status == 403 and tables(e3)["grants"] == [] and c3.count() == 0


def test_cli_import_okta(eng, tmp_path, monkeypatch):
    fake, clock = world()
    monkeypatch.setattr(OktaAdapter, "from_env", classmethod(lambda cls, env=None: adapter(fake, clock)))
    monkeypatch.setenv("LPA_KEY", str(tmp_path / "k.pem"))
    url = f"sqlite:///{tmp_path}/cli.db"
    r = CliRunner().invoke(cli.main, ["import-okta", "--db", url])
    assert r.exit_code == 0, r.output
    assert json.loads(r.output)["grants_added"] == 9
    assert json.loads(CliRunner().invoke(cli.main, ["import-okta", "--db", url]).output)["unchanged"] is True
    fake.timeout("GET", f"/api/v1/apps/{A1}/users", committed=False)
    monkeypatch.setattr(OktaAdapter, "from_env",
                        classmethod(lambda cls, env=None: adapter(fake, clock, max_retries=0)))
    del fake.app_users[A1]["00u2"]
    r = CliRunner().invoke(cli.main, ["import-okta", "--db", url])
    assert r.exit_code == 1 and "nothing was written" in r.output
    assert grants(store.connect(url))[f"okta:{A1}:00u2"]["present"] is True


# ---- live: a real Okta org, read-only --------------------------------------------------------------------------
_cred = bool(os.environ.get("OKTA_SERVICE_CLIENT_ID") and os.environ.get("OKTA_PRIVATE_KEY")) or \
    bool(os.environ.get("OKTA_API_TOKEN"))


@pytest.mark.live
@pytest.mark.skipif(not (os.environ.get("OKTA_ORG_URL") and _cred and os.environ.get("OKTA_APPS")),
                    reason="needs OKTA_ORG_URL, OKTA_APPS and the service app or OKTA_API_TOKEN")
def test_live_import(eng, chain):
    a = OktaAdapter.from_env()
    first = import_org(eng, chain, a)
    print("live import:", json.dumps(first))
    assert first["assignments"] == len(grants(eng)) and first["people"] == len(users(eng))
    assert import_org(eng, chain, a)["unchanged"] is True
