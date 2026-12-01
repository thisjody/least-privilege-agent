"""The person's side of every call is asked of the org, live, on every call (never copied into the policy).

The motivating case: the org takes a person's access away, and the very next call the agent makes for them on that
app is denied, with no policy change. Before this, policy-init copied "person may see this app" into the tuples once,
so the copy kept saying yes.
"""
from __future__ import annotations

import json
import os
import time
from datetime import date

import httpx
import pytest
from sqlalchemy import select

from lpa import cli, rules, store
from lpa.adapters.fake import FakeOrg
from lpa.gateway import core
from lpa.models import Grant, User
from lpa.policy import authz as az
from lpa.policy.authz import Decision, LocalAuthorizer, OktaPeople, OpenFGAAuthorizer, StorePeople
from lpa.receipts import Chain, Signer

TODAY = date(2026, 11, 26)


def tuples(rows: list[str]) -> list[tuple[str, str, str]]:
    return [tuple(r.split()) for r in rows]   # type: ignore[misc]


def fga_stub(ts: set) -> httpx.Client:
    """A stand-in OpenFGA answering Check from the same tuples."""
    def handler(req: httpx.Request) -> httpx.Response:
        k = json.loads(req.content)["tuple_key"]
        return httpx.Response(200, json={"allowed": (k["user"], k["relation"], k["object"]) in ts})
    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.fixture
def world(tmp_path):
    eng = store.connect(f"sqlite:///{tmp_path}/x.db")
    with store.tx(eng) as c:
        store.put_users(c, [User("alice", "employee", "it"), User("u1", "employee", "eng")])
        store.put_grants(c, [Grant("ga", "alice", "crm", "crm-read", "read"),
                             Grant("g1", "u1", "crm", "crm-read", "read"), Grant("g2", "u1", "hr", "hr-read", "read")])
    return eng


@pytest.mark.parametrize("kind", ["local", "openfga"])
def test_removed_from_the_app_in_the_org_is_denied_on_the_next_call(world, kind):
    eng = world
    ts = set(tuples(cli.policy_tuples(eng, user="alice")))
    people = StorePeople(eng)
    authz = LocalAuthorizer(ts, people) if kind == "local" else \
        OpenFGAAuthorizer("http://fga.test", "s", "m", people=people, client=fga_stub(ts))
    chain = Chain(eng, Signer.generate())
    call = dict(user="alice", agent="lpa-agent", tool="list_grants", resource="crm", args={"app": "crm"})
    assert core.gate_call(authz, chain, **call).allowed is True

    FakeOrg(eng).remove(Grant("ga", "alice", "crm", "crm-read", "read"))   # the org takes alice's access away

    d = core.gate_call(authz, chain, **call)          # same policy, same authorizer object, next call
    assert d == Decision(False, "alice does not have access to crm in the org")
    assert [r["body"]["data"]["allowed"] for r in chain.all()] == [True, False]

    FakeOrg(eng).restore(Grant("ga", "alice", "crm", "crm-read", "read"), {"present": True})
    assert core.gate_call(authz, chain, **call).allowed is True


def test_policy_init_writes_only_the_agents_side(world):
    rows = tuples(cli.policy_tuples(world, user="alice", withhold=("hr",)))
    assert rows and all(not (u.startswith("user:") and r == "reader") for u, r, _ in rows)
    assert ("agent:lpa-agent", "reader", "app:crm") in rows and ("agent:lpa-agent", "reader", "app:hr") not in rows
    LocalAuthorizer(rows)   # every row is a shape the model allows


def test_give_person_access_is_idempotent_and_never_proposed(world):
    eng = world
    assert cli.give_person_access(eng, user="admin", today=TODAY) == 2      # crm, hr
    assert cli.give_person_access(eng, user="admin", today=TODAY) == 0
    people = StorePeople(eng)
    assert people.may_use("admin", "crm") and people.may_use("admin", "hr") and not people.may_use("admin", "x")
    with eng.connect() as c:
        mine = set(c.execute(select(store.grants.c.id).where(store.grants.c.user == "admin")).scalars())
        for later in (TODAY, date(2027, 11, 26)):          # not today, and not a year on with no use either
            assert not mine & {p.grant_id for p in rules.candidates(c, today=later)}


# ---- order and reasons -----------------------------------------------------------------------------------------

class Recorder:
    def __init__(self, answer=True):
        self.asked: list[tuple[str, str]] = []
        self.answer = answer

    def may_use(self, user, app):
        self.asked.append((user, app))
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


FULL = [("user:alice", "can_call", "tool:list_grants"), ("agent:lpa-agent", "can_call", "tool:list_grants"),
        ("agent:lpa-agent", "reader", "app:crm")]


@pytest.mark.parametrize("missing,reason", [
    (0, "user:alice may not use tool:list_grants"),
    (1, "agent:lpa-agent may not use tool:list_grants"),
    (2, "agent:lpa-agent may not read app:crm"),
])
def test_the_agents_side_refuses_first_and_the_org_is_not_asked(missing, reason):
    p = Recorder()
    d = LocalAuthorizer([t for i, t in enumerate(FULL) if i != missing], p).check("alice", "lpa-agent", "list_grants",
                                                                                   "crm")
    assert d == Decision(False, reason) and p.asked == []


def test_the_order_of_the_four_checks():
    seen: list[tuple] = []
    a = LocalAuthorizer(FULL, Recorder())
    a._t = type("T", (set,), {"__contains__": lambda s, k: seen.append(k) or True})(FULL)   # record the order
    a._people = type("P", (), {"may_use": lambda s, u, app: seen.append(("org", u, app)) or True})()
    assert a.check("alice", "lpa-agent", "list_grants", "crm").allowed
    assert seen == [*FULL, ("org", "alice", "crm")]


def test_a_tool_level_check_does_not_ask_the_org():
    p = Recorder(False)
    assert LocalAuthorizer(FULL, p).check("alice", "lpa-agent", "list_grants", None).allowed and p.asked == []


@pytest.mark.parametrize("answer", [RuntimeError("down"), TimeoutError("slow"), 1, "yes", None, False])
def test_anything_but_a_yes_from_the_org_is_a_deny(answer):
    for authz in (LocalAuthorizer(FULL, Recorder(answer)),
                  OpenFGAAuthorizer("http://fga.test", "s", "m", people=Recorder(answer), client=fga_stub(set(FULL)))):
        d = authz.check("alice", "lpa-agent", "list_grants", "crm")
        assert d.allowed is False
        if isinstance(answer, BaseException):
            assert d.reason == (f"the org could not be asked whether alice has access to crm "
                                f"({type(answer).__name__}), so the call is denied")
        else:
            assert d.reason == "alice does not have access to crm in the org"


def test_no_person_source_means_no_app_call():
    d = LocalAuthorizer(FULL).check("alice", "lpa-agent", "list_grants", "crm")
    assert d.allowed is False and "nothing is set up" in d.reason


def test_openfga_checks_share_one_deadline():
    timeouts = []

    def handler(req):
        timeouts.append(req.extensions["timeout"]["read"])
        time.sleep(0.07)
        return httpx.Response(200, json={"allowed": True})
    a = OpenFGAAuthorizer("http://fga.test", "s", "m", people=Recorder(), timeout=0.12,
                          client=httpx.Client(transport=httpx.MockTransport(handler)))
    d = a.check("alice", "lpa-agent", "list_grants", "crm")
    assert d.allowed is False and "TimeoutError" in d.reason      # the third check found no time left
    assert len(timeouts) == 2
    assert timeouts[0] <= 0.12 and timeouts[1] <= timeouts[0] - 0.05   # the second got only what was left


# ---- the Okta source -------------------------------------------------------------------------------------------

ORG = "https://lpa.okta.test"
APP, UID = "0oaAPP1", "00uUSER1"


def okta(routes: dict, seen: list | None = None, **kw) -> OktaPeople:
    def handler(req: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(req)
        if req.headers.get("authorization") != "SSWS tok":
            return httpx.Response(401, json={"errorCode": "E0000011"})
        out = routes.get(req.url.path)
        if out is None:
            return httpx.Response(404, json={"errorCode": "E0000007", "errorSummary": "Not found: x (AppInstance)"})
        if isinstance(out, Exception):
            raise out
        return out
    return OktaPeople(ORG, "tok", client=httpx.Client(transport=httpx.MockTransport(handler)), **kw)


def not_assigned() -> httpx.Response:
    return httpx.Response(404, json={"errorCode": "E0000007",
                                     "errorSummary": f"Not found: Resource not found: {UID} (AppUser)"})


def test_okta_assigned_directly_or_through_a_group():
    seen: list = []
    for scope in ("USER", "GROUP"):
        p = okta({f"/api/v1/apps/{APP}/users/{UID}": httpx.Response(200, json={"id": UID, "scope": scope})}, seen)
        assert p.may_use(UID, APP) is True
    assert [r.method for r in seen] == ["GET", "GET"]


def test_okta_not_assigned_is_a_no():
    assert okta({f"/api/v1/apps/{APP}/users/{UID}": not_assigned()}).may_use(UID, APP) is False


def test_okta_login_is_looked_up_first():
    seen: list = []
    p = okta({"/api/v1/users/alice@example.com": httpx.Response(200, json={"id": UID}),
              f"/api/v1/apps/{APP}/users/{UID}": httpx.Response(200, json={"id": UID, "scope": "USER"})}, seen)
    assert p.may_use("alice@example.com", APP) is True
    assert [r.url.path for r in seen] == ["/api/v1/users/alice@example.com", f"/api/v1/apps/{APP}/users/{UID}"]
    gone = httpx.Response(404, json={"errorCode": "E0000007", "errorSummary": "Not found: nobody (User)"})
    assert okta({"/api/v1/users/nobody@example.com": gone}).may_use("nobody@example.com", APP) is False


@pytest.mark.parametrize("routes", [
    {},                                                                                       # unknown app: not a "no"
    {f"/api/v1/apps/{APP}/users/{UID}": httpx.Response(429, json={"errorCode": "E0000047"})},  # no waiting
    {f"/api/v1/apps/{APP}/users/{UID}": httpx.Response(500)},
    {f"/api/v1/apps/{APP}/users/{UID}": httpx.Response(302, headers={"location": "https://evil.test/"})},
    {f"/api/v1/apps/{APP}/users/{UID}": httpx.Response(200, content=b"<html>")},
    {f"/api/v1/apps/{APP}/users/{UID}": httpx.Response(200, json={"id": "00uSOMEONEELSE"})},
    {f"/api/v1/apps/{APP}/users/{UID}": httpx.ReadTimeout("slow")},
])
def test_okta_anything_unclear_raises(routes):
    with pytest.raises(Exception):
        okta(routes).may_use(UID, APP)


@pytest.mark.parametrize("user,app", [("../users", APP), (UID, "0oa/../x"), ("a b", APP), (UID, ""), ("x@y/z", APP),
                                      (UID, "crm.v2")])
def test_okta_refuses_names_that_are_not_okta_ids(user, app):
    seen: list = []
    with pytest.raises(ValueError):
        okta({}, seen).may_use(user, app)
    assert seen == []        # nothing was sent


def test_okta_uses_one_deadline_and_never_retries():
    seen: list = []
    p = okta({f"/api/v1/apps/{APP}/users/{UID}": httpx.Response(503)}, seen, timeout=0.5)
    with pytest.raises(RuntimeError):
        p.may_use(UID, APP)
    assert len(seen) == 1 and seen[0].extensions["timeout"]["read"] <= 0.5


def test_okta_a_token_fetch_spends_from_the_same_budget():
    seen: list = []

    def slow_headers(left):
        time.sleep(0.15)                                              # a token fetch that used up the budget
        return {"Authorization": "SSWS tok", "Accept": "application/json"}
    p = okta({f"/api/v1/apps/{APP}/users/{UID}": httpx.Response(200, json={"id": UID})}, seen, timeout=0.1)
    p._auth = slow_headers
    with pytest.raises(TimeoutError):
        p.may_use(UID, APP)
    assert seen == []                                                 # no GET once the budget is gone


def test_okta_url_must_be_a_bare_https_origin():
    for bad in ("http://lpa.okta.test", "https://lpa.okta.test/api", "https://u:p@lpa.okta.test"):
        with pytest.raises(ValueError):
            OktaPeople(bad, "tok")
    assert "tok" not in repr(OktaPeople(ORG, "tok"))


def test_people_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("LPA_ORG", "okta")
    monkeypatch.setenv("OKTA_ORG_URL", ORG)
    monkeypatch.setenv("OKTA_API_TOKEN", "tok")
    assert isinstance(az.people_from_env(), OktaPeople)
    monkeypatch.setenv("LPA_ORG", "fake")
    assert isinstance(az.people_from_env(store.connect(f"sqlite:///{tmp_path}/y.db")), StorePeople)
    monkeypatch.setenv("LPA_ORG", "ldap")
    with pytest.raises(RuntimeError):
        az.people_from_env()
    monkeypatch.delenv("LPA_ORG")                 # an Okta org is configured: the fake org is never a silent default
    with pytest.raises(RuntimeError):
        az.people_from_env()
    monkeypatch.delenv("OKTA_ORG_URL")
    assert isinstance(az.people_from_env(store.connect(f"sqlite:///{tmp_path}/y.db")), StorePeople)


# ---- live: a real Okta org (lpa-test-* fixtures from scripts/okta_fixtures.py) ---------------------------------

live = pytest.mark.skipif(not all(os.environ.get(k) for k in ("OKTA_ORG_URL", "OKTA_API_TOKEN", "OKTA_APPS")),
                          reason="needs OKTA_ORG_URL, OKTA_API_TOKEN and OKTA_APPS")


@pytest.mark.live
@live
def test_live_okta_removal_counts_on_the_next_call():
    """Someone directly assigned to lpa-test-crm (the second app in OKTA_APPS; not the adapter tests' wiki app) is
    unassigned in Okta, the next call for them is checked, then the assignment is put back with its profile."""
    org, token = os.environ["OKTA_ORG_URL"].rstrip("/"), os.environ["OKTA_API_TOKEN"]
    crm, billing = os.environ["OKTA_APPS"].split(",")[1:3]
    h = {"Authorization": f"SSWS {token}", "Accept": "application/json"}
    people = OktaPeople.from_env()
    holders = httpx.get(f"{org}/api/v1/apps/{crm}/users", headers=h, timeout=20, trust_env=False).json()
    uid = next(u["id"] for u in holders if u.get("scope") == "USER" and not people.may_use(u["id"], billing))
    authz = LocalAuthorizer([(f"user:{uid}", "can_call", "tool:list_grants"), ("agent:a", "can_call", "tool:list_grants"),
                             ("agent:a", "reader", f"app:{crm}")], people)
    assert people.may_use(uid, crm) is True and people.may_use(uid, billing) is False
    assert authz.check(uid, "a", "list_grants", crm).allowed is True
    with httpx.Client(trust_env=False, timeout=20) as s:
        before = s.get(f"{org}/api/v1/apps/{crm}/users/{uid}", headers=h)
        before.raise_for_status()
        s.delete(f"{org}/api/v1/apps/{crm}/users/{uid}", headers=h).raise_for_status()
        try:
            t0 = time.monotonic()
            d = authz.check(uid, "a", "list_grants", crm)       # the very next call, same policy
            took = time.monotonic() - t0
            assert d == Decision(False, f"{uid} does not have access to {crm} in the org")
            assert took < az.ORG_TIMEOUT
        finally:
            s.post(f"{org}/api/v1/apps/{crm}/users", headers=h, json={
                "id": uid, "scope": "USER", "profile": before.json().get("profile") or {}}).raise_for_status()
    assert authz.check(uid, "a", "list_grants", crm).allowed is True


def test_okta_person_check_can_use_the_oauth_service_app():
    """With a service app, every person check carries its access token, never an API token."""
    calls = {"n": 0}

    def headers(left):
        assert 0 < left <= az.ORG_TIMEOUT                             # told what is left of the check's budget
        calls["n"] += 1
        return {"Authorization": "Bearer at-1", "Accept": "application/json"}

    seen = []

    def handler(req):
        seen.append(req.headers.get("authorization"))
        return httpx.Response(200, json={"id": UID, "scope": "USER"})
    p = OktaPeople(ORG, auth=headers, client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert p.may_use(UID, APP) is True and seen == ["Bearer at-1"] and calls["n"] == 1
    with pytest.raises(ValueError):
        OktaPeople(ORG, "tok", auth=headers)
    with pytest.raises(ValueError):
        OktaPeople(ORG)


def test_okta_people_from_env_prefers_the_service_app(monkeypatch):
    from lpa.adapters import okta as okta_mod
    built = []

    class FakeAdapter:
        def auth_headers(self, budget=None):
            return {"Authorization": "Bearer from-adapter"}

        @classmethod
        def from_env(cls, env=None):
            built.append(env)
            return cls()
    monkeypatch.setattr(okta_mod, "OktaAdapter", FakeAdapter)
    env = {"OKTA_ORG_URL": ORG, "OKTA_SERVICE_CLIENT_ID": "0oa-svc", "OKTA_PRIVATE_KEY": "pem", "OKTA_APPS": APP,
           "OKTA_API_TOKEN": "tok"}
    p = OktaPeople.from_env(env)
    assert built and p._auth(2.0) == {"Authorization": "Bearer from-adapter"}
