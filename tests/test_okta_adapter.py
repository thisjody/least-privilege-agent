"""The Okta adapter against the HTTP-level fake: 429/backoff, pagination, lost responses, ids, the System Log.
Live checks at the bottom run only with OKTA_ORG_URL and a credential (the OAuth service app, or OKTA_API_TOKEN)."""
from __future__ import annotations

import json
import os
import time
from datetime import date, datetime, timedelta, timezone

import pytest
import requests
from sqlalchemy import update

from apply_world import Spec, build, present
from okta_fake import FakeClock, OktaFake
from lpa import apply, store
from lpa.adapters.base import AdapterError
from lpa.adapters.okta import OktaAdapter, OktaError
from lpa.models import Grant, Template

BASE = "https://fake.okta.test"
TOKEN = "fake-token-for-tests"   # not a credential: the fake accepts whatever it is built with


def org(n: int = 7, page_size: int = 2, rate_limit: int = 100):
    clock = FakeClock()
    fake = OktaFake(token=TOKEN, clock=clock, base_url=BASE, page_size=page_size, max_limit=page_size,
                    rate_limit=rate_limit)
    for i in range(n):
        fake.seed_app_user("0oa1", f"00u{i}", {"role": "editor", "privilege": "write", "seat": i})
    fake.seed_app_user("0oa1", "00u90", {"role": "viewer"}, scope="GROUP")   # via a group: not a direct grant
    clock.sleep(60)
    return fake, clock


def adapter(fake, clock, **kw) -> OktaAdapter:
    s = requests.Session()
    s.mount(BASE, fake)
    return OktaAdapter(BASE, TOKEN, apps=["0oa1"], session=s, sleep=clock.sleep, now=clock.now, **kw)


def g(i: int) -> Grant:
    return Grant(id=f"g{i}", user=f"00u{i}", app="0oa1", permset="editor", privilege="write")


def removes(fake):
    return [e for e in fake.events if e["eventType"] == "application.user_membership.remove"]


def test_lists_direct_grants_across_pages():
    fake, clock = org()
    gs = adapter(fake, clock).list_grants()
    assert [x.user for x in gs] == sorted(f"00u{i}" for i in range(7))
    assert {(x.permset, x.privilege, x.via) for x in gs} == {("editor", "write", "DIRECT")}
    pages = [p for m, p in fake.requests if p.startswith("/api/v1/apps/0oa1/users")]
    assert len(pages) == 4 and any("after=" in p for p in pages)


def test_page_limit_is_kept_outside_the_import():
    fake, clock = org(page_size=500)
    adapter(fake, clock, page_limit=3).list_grants()
    assert all("limit=3" in p for m, p in fake.requests)


def test_person_now_reads_the_account_and_every_group_page():
    """What the dashboard asks before each change: the account on or off (as import reads it), and all groups."""
    fake, clock = org(page_size=2)
    fake.seed_user("00u1", "ACTIVE")
    fake.groups["00u1"] = ["Everyone", "eng", "iam-approvers"]          # two pages
    fake.seed_user("00u2", "SUSPENDED")
    a = adapter(fake, clock)
    assert a.person_now("00u1") == (True, ("eng", "iam-approvers"))   # Everyone is BUILT_IN, not an Okta group
    assert a.person_now("00u2")[0] is False
    with pytest.raises(OktaError):
        a.person_now("00u404")                                           # no such person is an error, not a no
    with pytest.raises(ValueError):
        a.person_now("../apps")


def test_person_now_counts_only_groups_made_in_okta():
    """An approver group is matched by name, so only groups made in Okta count: a group imported from AD or LDAP
    (APP_GROUP) is named by that directory, and could carry the approver group's name."""
    fake, clock = org()
    fake.seed_user("00u1", "ACTIVE")
    fake.groups["00u1"] = [("iam-approvers", "APP_GROUP"), ("eng", "OKTA_GROUP"), ("Everyone", "BUILT_IN")]
    fake.seed_user("00u2", "ACTIVE")
    fake.groups["00u2"] = [("iam-approvers", "OKTA_GROUP")]
    a = adapter(fake, clock)
    assert a.person_now("00u1") == (True, ("eng",))
    assert a.person_now("00u2") == (True, ("iam-approvers",))


def test_unknown_privilege_is_treated_as_admin():
    fake, clock = org(n=0)
    fake.seed_app_user("0oa1", "00u5", {"role": "ops"})
    assert adapter(fake, clock).list_grants()[0].privilege == "admin"


def test_refuses_a_next_link_to_another_host():
    fake, clock = org()
    fake.next_link_host = "attacker.example"
    with pytest.raises(OktaError) as e:
        adapter(fake, clock).list_grants()
    assert "next link" in str(e.value)
    assert set(fake.seen_auth_hosts) == {"fake.okta.test"}            # the token never left the org


def test_retries_429_after_reset():
    fake, clock = org()
    fake.throttle_next(3)
    t0 = clock.now()
    a = adapter(fake, clock)
    assert len(a.list_grants()) == 7
    assert clock.now() >= (int(t0) // 60 + 1) * 60 and a.stats["throttled"] == 3


def test_gives_up_after_bounded_429s():
    fake, clock = org()
    fake.throttle_next(100)
    with pytest.raises(OktaError) as e:
        adapter(fake, clock, max_retries=4).list_grants()
    assert e.value.status == 429 and e.value.code == "E0000047"
    assert isinstance(e.value, AdapterError)


def test_waits_when_remaining_is_zero_instead_of_spending_a_429():
    fake, clock = org(page_size=1, rate_limit=3)
    a = adapter(fake, clock)
    assert len(a.list_grants()) == 7 and a.stats["throttled"] == 0


def test_dropped_delete_response_counts_as_our_removal():
    fake, clock = org()
    fake.drop_response("DELETE", "/api/v1/apps/0oa1/users/00u3")
    prior = adapter(fake, clock).remove(g(3))
    assert prior == {"present": True, "app_user": {"scope": "USER",
                                                   "profile": {"role": "editor", "privilege": "write", "seat": 3},
                                                   "credentials": {"userName": "00u3@example.test"}}}
    assert len(removes(fake)) == 1 and "00u3" not in fake.app_users["0oa1"]


def test_timeout_after_commit_counts_as_our_removal():
    fake, clock = org()
    fake.timeout("DELETE", "/api/v1/apps/0oa1/users/00u2", committed=True)
    prior = adapter(fake, clock).remove(g(2))
    assert "already" not in prior and len(removes(fake)) == 1


def test_remove_of_an_absent_grant_is_already():
    fake, clock = org()
    assert adapter(fake, clock).remove(g(42)) == {"present": False, "app_user": None, "already": True}
    assert fake.events == []


def test_a_group_assignment_is_not_a_direct_grant():
    fake, clock = org()
    a = adapter(fake, clock)
    assert a.exists(g(90)) is False
    assert a.remove(g(90))["already"] and "00u90" in fake.app_users["0oa1"]


def test_dropped_restore_response_restores_once_exactly():
    fake, clock = org()
    a = adapter(fake, clock)
    prior = a.remove(g(4))
    fake.drop_response("POST", "/api/v1/apps/0oa1/users")
    a.restore(g(4), prior)
    a.restore(g(4), prior)
    adds = [e for e in fake.events if e["eventType"] == "application.user_membership.add"]
    assert len(adds) == 1
    assert fake.app_users["0oa1"]["00u4"] == {"scope": "USER",
                                              "profile": {"role": "editor", "privilege": "write", "seat": 4}}


def test_restore_puts_back_an_overridden_user_name():
    """An app user whose name in the app (SAML NameID, SWA username) was set by hand, not by the app's template:
    after remove and restore the person maps to the same account in the app, not the template's."""
    fake, clock = org()
    fake.seed_app_user("0oa1", "00u5", {"role": "editor", "privilege": "write"}, user_name="jsmith-legacy")
    a = adapter(fake, clock)
    prior = a.remove(g(5))
    a.restore(g(5), prior)
    assert fake.creds[("0oa1", "00u5")] == {"userName": "jsmith-legacy"}
    assert a.snapshot(g(5)) == prior


def test_snapshot_never_keeps_a_password_and_restore_never_sends_one():
    fake, clock = org()
    fake.seed_app_user("0oa1", "00u5", {"role": "editor"}, user_name="swa-user")
    fake.creds[("0oa1", "00u5")]["password"] = "not-a-real-secret"          # set earlier by an admin (SWA)
    a = adapter(fake, clock)
    prior = a.remove(g(5))
    assert prior["app_user"]["credentials"] == {"userName": "swa-user"}
    sent: list = []
    orig = fake._h_assign
    fake._h_assign = lambda req, rl, q, body, app: (sent.append(body), orig(req, rl, q, body, app))[1]
    a.restore(g(5), {**prior, "app_user": {**prior["app_user"],
                                            "credentials": {"userName": "swa-user", "password": {"value": "x"}}}})
    assert sent and all("password" not in (b.get("credentials") or {}) for b in sent)


def test_restore_of_a_prior_without_credentials_still_works():
    """A prior written before credentials were kept: restored as before (the app's template names the user)."""
    fake, clock = org()
    a = adapter(fake, clock)
    a.remove(g(3))
    a.restore(g(3), {"present": True, "app_user": {"scope": "USER", "profile": {"role": "editor"}}})
    assert fake.creds[("0oa1", "00u3")] == {"userName": "00u3@example.test"}


def test_no_response_at_all_is_an_adapter_error():
    fake, clock = org()
    for _ in range(3):
        fake.drop_response("DELETE", "/api/v1/apps/0oa1/users/00u1")
    a = adapter(fake, clock, max_retries=0)
    with pytest.raises(AdapterError):
        a.remove(g(1))
    assert a.exists(g(1)) is False                                    # it committed; exists() tells the caller


@pytest.mark.parametrize("bad", ["../users", "00u1/../../x", "a b", "", "00u1?x=1", "user@example.test"])
def test_rejects_ids_that_are_not_okta_ids(bad):
    fake, clock = org()
    a = adapter(fake, clock)
    with pytest.raises(ValueError):
        a.remove(Grant(id="x", user=bad, app="0oa1", permset="r", privilege="read"))
    with pytest.raises(ValueError):
        a.restore(Grant(id="x", user="00u1", app=bad, permset="r", privilege="read"), {"present": True})
    assert fake.requests == []


def test_refuses_group_grants_plain_http_and_empty_token():
    fake, clock = org()
    with pytest.raises(ValueError):
        adapter(fake, clock).remove(Grant("x", "00u1", "0oa1", "r", "read", via="GROUP", group="00g1"))
    with pytest.raises(ValueError):
        OktaAdapter("http://fake.okta.test", "t")
    with pytest.raises(ValueError):
        OktaAdapter("https://fake.okta.test/api", "t")
    with pytest.raises(ValueError):
        OktaAdapter(BASE, "")


def test_errors_are_data_and_the_token_is_not_in_repr():
    fake, clock = org()
    s = requests.Session()
    s.mount(BASE, fake)
    bad = OktaAdapter(BASE, "wrong", apps=["0oa1"], session=s, sleep=clock.sleep, now=clock.now)
    with pytest.raises(OktaError) as e:
        bad.list_grants()
    assert e.value.status == 401 and e.value.code == "E0000011"
    assert "wrong" not in repr(bad) and TOKEN not in repr(adapter(fake, clock))


def test_from_env():
    a = OktaAdapter.from_env({"OKTA_ORG_URL": BASE, "OKTA_API_TOKEN": "t", "OKTA_APPS": "0oa1, 0oa2"})
    assert "0oa2" in repr(a)
    with pytest.raises(ValueError) as e:
        OktaAdapter.from_env({"OKTA_ORG_URL": BASE, "OKTA_APPS": ""})
    assert "OKTA_API_TOKEN" in str(e.value) and "OKTA_APPS" in str(e.value)


def test_usage_reads_sign_ons_from_the_system_log_across_pages():
    fake, clock = org()
    for i, day in enumerate(["2026-11-01", "2026-11-01", "2026-11-03", "2026-11-09"]):
        fake.sso(f"00u{i % 2}", "0oa1", f"{day}T10:00:0{i}.000Z")
    fake.sso("00u1", "0oa9", "2026-11-02T10:00:00.000Z")              # an app we don't watch
    a = adapter(fake, clock)
    got = a.usage(datetime(2026, 11, 1, tzinfo=timezone.utc), datetime(2026, 11, 5, tzinfo=timezone.utc))
    assert got == [("00u0", "0oa1", date(2026, 11, 1)), ("00u0", "0oa1", date(2026, 11, 3)),
                   ("00u1", "0oa1", date(2026, 11, 1))]
    assert sum(1 for _, p in fake.requests if p.startswith("/api/v1/logs")) == 2


def test_usage_counts_only_successful_sign_ons():
    fake, clock = org()
    fake.sso("00u1", "0oa1", "2026-11-02T10:00:00.000Z")
    for result in ("FAILURE", "DENY", "CHALLENGE", "UNKNOWN"):
        fake.sso("00u2", "0oa1", "2026-11-03T10:00:00.000Z", result=result)
    fake.sso("00u3", "0oa1", "2026-11-03T11:00:00.000Z")
    del fake.log[-1]["outcome"]                                       # no outcome at all: not evidence of use
    got = adapter(fake, clock).usage(datetime(2026, 11, 1, tzinfo=timezone.utc),
                                     datetime(2026, 11, 5, tzinfo=timezone.utc))
    assert got == [("00u1", "0oa1", date(2026, 11, 2))]


def test_a_missing_app_is_an_error_not_an_absent_grant():
    fake, clock = org()
    with pytest.raises(OktaError):
        adapter(fake, clock).snapshot(Grant("x", "00u1", "0oa404", "editor", "write"))


def test_usage_skips_malformed_targets_and_needs_a_timezone():
    fake, clock = org()
    fake.sso("00u1", "0oa1", "2026-11-02T10:00:00.000Z")
    fake.log[0]["target"].insert(0, "not-a-dict")
    a = adapter(fake, clock)
    got = a.usage(datetime(2026, 11, 1, tzinfo=timezone.utc), datetime(2026, 11, 5, tzinfo=timezone.utc))
    assert got == [("00u1", "0oa1", date(2026, 11, 2))]
    with pytest.raises(ValueError):
        a.usage(datetime(2026, 11, 1), datetime(2026, 11, 5))


def test_apply_and_undo_through_okta_with_a_storm_and_a_lost_response(tmp_path):
    """One removal event and one apply_done per grant; undo puts the exact profile back."""
    fake, clock = org(n=3)
    spec = Spec("0oa1|editor|unused", "LOW", ("00u0", "00u1", "00u2"), 0, 10, "auto")
    w = build(tmp_path, {"editor": Template("editor", "ann", auto=True, threshold=0.1, ceiling="LOW")}, [spec])
    with w.eng.begin() as c:   # the grants' users are the Okta user ids
        for gid in spec.gids:
            c.execute(update(store.grants).where(store.grants.c.id == gid).values(user=gid))
    before = json.loads(json.dumps(fake.app_users))
    fake.throttle_next(2)
    fake.drop_response("DELETE", "/api/v1/apps/0oa1/users/00u1")
    a = adapter(fake, clock)
    apply.run_auto(w.eng, w.chain, a, today=date(2026, 11, 26))
    assert len(removes(fake)) == 3 and not any(present(w.eng).values())
    assert sum(1 for r in w.chain.all() if r["body"]["kind"] == "apply_done") == 3
    apply.undo(w.eng, w.chain, a, class_id=spec.cid, by="ann")
    assert fake.app_users == before


@pytest.mark.parametrize("features,on", [
    ([], False),
    (["IMPORT_NEW_USERS", "IMPORT_PROFILE_UPDATES"], False),          # reads from the app; never pushes
    (["PUSH_NEW_USERS"], True),
    (["IMPORT_NEW_USERS", "PUSH_USER_DEACTIVATION"], True),
    (["REACTIVATE_USERS"], True),
    (["SOMETHING_NEW"], True),                                        # a feature we don't know: treated as on
    (None, True),                                                     # no features field at all: unknown, on
])
def test_provisioning_is_read_from_the_app_features(features, on):
    fake, clock = org()
    fake.set_features("0oa1", features)
    assert adapter(fake, clock).app_provisioning() == {"0oa1": on}


def test_provisioning_that_cannot_be_read_is_on():
    fake, clock = org()
    a = OktaAdapter(BASE, TOKEN, apps=["0oa1", "0oa404"], session=adapter(fake, clock)._s, sleep=clock.sleep,
                    now=clock.now, max_retries=1)
    fake.set_features("0oa1", [])
    assert a.app_provisioning() == {"0oa1": False, "0oa404": True}   # a 404 on the app is unknown, so on
    fake.throttle_next(10)
    assert a.app_provisioning() == {"0oa1": True, "0oa404": True}    # rate limited past retries: on


def test_store_apps_writes_every_configured_app(tmp_path):
    fake, clock = org()
    fake.set_features("0oa1", ["PUSH_USER_DEACTIVATION"])
    eng = store.connect(f"sqlite:///{tmp_path}/x.db")
    with store.tx(eng) as c:
        adapter(fake, clock).store_apps(c)
        assert store.provisioning_apps(c) == {"0oa1"}


# ---- OAuth service app (client credentials, private_key_jwt) ------------------------------------------------
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from lpa.adapters.okta import SCOPES, ServiceApp

CLIENT = "0oaservice1"


def pem(key) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def oauth_adapter(fake, clock, key=None, scopes=SCOPES, apps=("0oa1",), **kw):
    key = key or ec.generate_private_key(ec.SECP256R1())
    fake.register_client(CLIENT, key.public_key(), set(scopes))
    s = requests.Session()
    s.mount(BASE, fake)
    s.mount("https://attacker.example", fake)
    return OktaAdapter(BASE, service_app=ServiceApp(CLIENT, pem(key)), apps=list(apps), session=s,
                       sleep=clock.sleep, now=clock.now, **kw)


@pytest.mark.parametrize("key", [ec.generate_private_key(ec.SECP256R1()), rsa.generate_private_key(65537, 2048)],
                         ids=["ES256", "RS256"])
def test_oauth_assertion_contents(key):
    fake, clock = org()
    a = oauth_adapter(fake, clock, key=key)
    assert len(a.list_grants()) == 7
    [t] = fake.token_requests
    c, h = t["claims"], t["header"]
    assert c["iss"] == c["sub"] == CLIENT and c["aud"] == f"{BASE}/oauth2/v1/token"
    assert c["iat"] == int(clock.now()) and 0 < c["exp"] - c["iat"] <= 300 and len(c["jti"]) >= 16
    assert h["alg"] == ("ES256" if isinstance(key, ec.EllipticCurvePrivateKey) else "RS256") and h["kid"]
    assert set(t["scope"].split()) == set(SCOPES)
    assert not any(p.startswith("/api") and "SSWS" in p for _, p in fake.requests)


def test_oauth_token_is_cached_until_shortly_before_expiry():
    fake, clock = org()
    a = oauth_adapter(fake, clock)
    a.list_grants()
    a.list_grants()
    assert len(fake.token_requests) == 1
    clock.sleep(fake.token_ttl - 61)
    a.list_grants()
    assert len(fake.token_requests) == 1
    clock.sleep(30)                                                   # inside the last minute: fetch a new one
    a.list_grants()
    assert len(fake.token_requests) == 2
    assert len({t["claims"]["jti"] for t in fake.token_requests}) == 2


def test_oauth_refreshes_once_on_401_and_carries_on():
    fake, clock = org()
    a = oauth_adapter(fake, clock)
    a.list_grants()
    fake.revoke_tokens()                                              # e.g. revoked, or the org's clock disagrees
    assert len(a.list_grants()) == 7 and len(fake.token_requests) == 2


def test_oauth_401_after_a_fresh_token_is_an_error_not_a_loop():
    fake, clock = org()
    a = oauth_adapter(fake, clock)
    issue = fake._token
    fake._token = lambda req: (r := issue(req), fake.revoke_tokens(), r)[-1]   # every token is dead on arrival
    with pytest.raises(OktaError) as e:
        a.list_grants()
    assert e.value.status == 401 and len(fake.token_requests) == 2


def test_oauth_scope_not_granted_is_an_error():
    fake, clock = org()
    a = oauth_adapter(fake, clock, scopes={"okta.apps.read"})         # the server granted less than we ask for
    with pytest.raises(OktaError) as e:
        a.list_grants()
    assert e.value.code == "invalid_scope"


def test_oauth_token_and_assertion_never_leave_the_org():
    fake, clock = org()
    fake.next_link_host = "attacker.example"
    a = oauth_adapter(fake, clock)
    with pytest.raises(OktaError):
        a.list_grants()
    assert set(fake.seen_auth_hosts) == {"fake.okta.test"}
    fake2, clock2 = org()
    fake2.token_redirect = "https://attacker.example/oauth2/v1/token"
    b = oauth_adapter(fake2, clock2)
    with pytest.raises(OktaError) as e:
        b.list_grants()
    assert e.value.status == 302
    assert set(fake2.hosts) == {"fake.okta.test"}                    # the redirect was not followed
    assert [p for m, p in fake2.requests if m == "POST"] == ["/oauth2/v1/token"]   # posted once, to the org only


@pytest.mark.parametrize("ttl", [0, -5, float("nan"), float("inf")])
def test_oauth_refuses_a_token_with_an_unusable_lifetime(ttl):
    fake, clock = org()
    fake.token_ttl = ttl
    with pytest.raises(OktaError) as e:
        oauth_adapter(fake, clock).list_grants()
    assert "expires_in" in e.value.summary


def test_oauth_removes_and_restores_with_the_manage_scope():
    fake, clock = org()
    a = oauth_adapter(fake, clock)
    prior = a.remove(g(1))
    assert prior["present"] and "00u1" not in fake.app_users["0oa1"]
    a.restore(g(1), prior)
    assert fake.app_users["0oa1"]["00u1"]["profile"]["seat"] == 1


def test_oauth_secrets_not_in_repr_and_from_env_prefers_oauth(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    a = OktaAdapter.from_env({"OKTA_ORG_URL": BASE, "OKTA_SERVICE_CLIENT_ID": CLIENT, "OKTA_PRIVATE_KEY": pem(key),
                              "OKTA_API_TOKEN": "ssws-should-not-be-used", "OKTA_APPS": "0oa1"})
    assert a._service_app is not None and "SSWS" not in str(a._auth)
    assert "PRIVATE" not in repr(a) and "ssws-should-not-be-used" not in repr(a)
    f = tmp_path / "k.pem"
    f.write_text(pem(key))
    b = OktaAdapter.from_env({"OKTA_ORG_URL": BASE, "OKTA_SERVICE_CLIENT_ID": CLIENT, "OKTA_PRIVATE_KEY": str(f),
                              "OKTA_APPS": "0oa1"})
    assert b._service_app is not None
    c = OktaAdapter.from_env({"OKTA_ORG_URL": BASE, "OKTA_API_TOKEN": "t", "OKTA_APPS": "0oa1"})
    assert c._service_app is None
    with pytest.raises(ValueError) as e:
        OktaAdapter.from_env({"OKTA_ORG_URL": BASE, "OKTA_SERVICE_CLIENT_ID": CLIENT, "OKTA_APPS": "0oa1"})
    assert "OKTA_PRIVATE_KEY" in str(e.value)
    d = OktaAdapter.from_env({"OKTA_ORG_URL": BASE, "OKTA_CLIENT_ID": "0oadashboard", "OKTA_API_TOKEN": "t",
                              "OKTA_APPS": "0oa1"})                    # the dashboard's sign-in app is not ours
    assert d._service_app is None
    with pytest.raises(ValueError):
        OktaAdapter(BASE, "t", service_app=ServiceApp(CLIENT, pem(key)))   # one credential, not two


# ---- the person check's 2 s budget across a token refresh (a limit VERIFICATION once listed) ----------------------
def person_check(a: OktaAdapter, used: list):
    """OktaPeople on the adapter's tokens; the API side is a mock that is assigned whoever asks with a live token."""
    import httpx
    from lpa.policy.authz import OktaPeople
    fake = a._s.get_adapter(BASE)

    def handler(req):
        tok = req.headers.get("authorization", "").removeprefix("Bearer ")
        used.append(tok)
        live = tok in fake.tokens and fake.tokens[tok][0] > fake.clock.now()
        return httpx.Response(200, json={"id": "00u1", "scope": "USER"}) if live else httpx.Response(401)
    return OktaPeople(BASE, auth=a.auth_headers, client=httpx.Client(transport=httpx.MockTransport(handler)))


def token_posts(fake):
    return [i for i, (m, p) in enumerate(fake.requests) if (m, p) == ("POST", "/oauth2/v1/token")]


def test_person_check_with_no_usable_token_tries_once_within_its_budget():
    fake, clock = org()
    a = oauth_adapter(fake, clock)
    fake.timeout("POST", "/oauth2/v1/token", committed=False)          # a token endpoint too slow to answer
    p = person_check(a, [])
    t0 = time.monotonic()
    with pytest.raises(OktaError):
        p.may_use("00u1", "0oa1")                                     # no token at all: a no, and a fast one
    assert len(token_posts(fake)) == 1 and clock.now() == 1_800_000_060.0   # one try, no backoff sleeps
    [i] = token_posts(fake)
    connect, read = fake.timeouts[i]
    assert connect + read <= 2.0 and time.monotonic() - t0 < 2.0     # bounded by the check's budget, not 15 s
    assert p.may_use("00u1", "0oa1") is True                           # the endpoint answers: the next call is a yes


def test_person_check_renews_the_token_early_and_a_failed_renewal_keeps_the_old_one():
    fake, clock = org()
    a = oauth_adapter(fake, clock)
    used: list = []
    p = person_check(a, used)
    assert p.may_use("00u1", "0oa1") is True and len(token_posts(fake)) == 1
    first = used[-1]
    clock.sleep(fake.token_ttl - 299)                                 # under 5 minutes left: renew ahead of time
    fake.timeout("POST", "/oauth2/v1/token", committed=False)
    assert p.may_use("00u1", "0oa1") is True and used[-1] == first    # the renewal failed: still a yes, old token
    [_, i] = token_posts(fake)
    connect, read = fake.timeouts[i]
    assert connect + read <= 1.0                                      # a renewal gets half the budget at most
    clock.sleep(59)
    assert p.may_use("00u1", "0oa1") is True and used[-1] == first    # no new try for a minute after a failed one
    assert len(token_posts(fake)) == 2
    clock.sleep(1)
    assert p.may_use("00u1", "0oa1") is True and used[-1] != first    # then renewed
    clock.sleep(240)                                                  # the old token is dead; the new one is not
    assert p.may_use("00u1", "0oa1") is True and len(token_posts(fake)) == 3


# ---- live: a real Okta org, read-only unless a test app and user are named ------------------------------------
# Credentials: OKTA_SERVICE_CLIENT_ID + OKTA_PRIVATE_KEY (the OAuth service app; preferred) or OKTA_API_TOKEN.
_cred = bool(os.environ.get("OKTA_SERVICE_CLIENT_ID") and os.environ.get("OKTA_PRIVATE_KEY")) or \
    bool(os.environ.get("OKTA_API_TOKEN"))
live = pytest.mark.skipif(not (os.environ.get("OKTA_ORG_URL") and _cred),
                          reason="needs OKTA_ORG_URL and OKTA_SERVICE_CLIENT_ID + OKTA_PRIVATE_KEY, or OKTA_API_TOKEN")


def live_adapter(apps: str) -> OktaAdapter:
    a = OktaAdapter.from_env({**os.environ, "OKTA_APPS": apps})
    print("live auth:", repr(a))
    return a


@pytest.mark.live
@live
def test_live_reads():
    apps = os.environ.get("OKTA_APPS") or os.environ.get("OKTA_TEST_APP_ID") or ""
    if not apps:
        pytest.skip("needs OKTA_APPS or OKTA_TEST_APP_ID")
    a = live_adapter(apps)
    assert isinstance(a.list_grants(), list)
    now = datetime.now(timezone.utc)
    assert isinstance(a.usage(now.replace(hour=0, minute=0, second=0, microsecond=0), now), list)
    prov = a.app_provisioning()
    print("live provisioning:", prov)
    assert set(prov) == set(apps.split(","))


@pytest.mark.live
@live
@pytest.mark.skipif(not (os.environ.get("OKTA_TEST_APP_ID") and os.environ.get("OKTA_TEST_USER_ID")),
                    reason="needs OKTA_TEST_APP_ID and OKTA_TEST_USER_ID (a direct assignment it may remove)")
def test_live_remove_and_restore_round_trip():
    a = live_adapter(os.environ["OKTA_TEST_APP_ID"])
    gr = Grant("live", os.environ["OKTA_TEST_USER_ID"], os.environ["OKTA_TEST_APP_ID"], "assigned", "read")
    prior = a.snapshot(gr)
    assert prior["present"], "the test user must hold a direct assignment to the test app"
    try:
        assert a.remove(gr) == prior and not a.exists(gr)
        assert a.remove(gr)["already"]
    finally:
        a.restore(gr, prior)
    assert a.snapshot(gr) == prior


@pytest.mark.live
@live
@pytest.mark.skipif(not (os.environ.get("OKTA_TEST_APP_ID") and os.environ.get("OKTA_TEST_USER_ID")),
                    reason="needs OKTA_TEST_APP_ID and OKTA_TEST_USER_ID (a direct assignment it may change)")
def test_live_restore_keeps_an_overridden_user_name():
    """The test user's name in the test app set by hand (not the template's), then removed and restored: Okta has
    the same user name afterwards. The assignment is put back as it was found, whatever happens."""
    a = live_adapter(os.environ["OKTA_TEST_APP_ID"])
    app, uid = os.environ["OKTA_TEST_APP_ID"], os.environ["OKTA_TEST_USER_ID"]
    gr = Grant("live", uid, app, "assigned", "read")
    found = a.snapshot(gr)
    assert found["present"], "the test user must hold a direct assignment to the test app"
    custom = f"lpa-test-override-{int(time.time())}@example.com"
    try:
        a._request("POST", f"{a._origin}/api/v1/apps/{app}/users/{uid}",
                   json={"credentials": {"userName": custom}})
        prior = a.snapshot(gr)
        print("live user name before:", found["app_user"].get("credentials"), "set:", prior["app_user"].get("credentials"))
        assert prior["app_user"]["credentials"] == {"userName": custom}
        assert a.remove(gr) == prior and not a.exists(gr)
        a.restore(gr, prior)
        after = a.snapshot(gr)
        print("live user name after restore:", after["app_user"].get("credentials"))
        assert after == prior
    finally:
        if not a.exists(gr):
            a.restore(gr, found)
        a._request("POST", f"{a._origin}/api/v1/apps/{app}/users/{uid}",
                   json={k: v for k, v in found["app_user"].items() if k in ("credentials", "profile")})
    assert a.snapshot(gr) == found


@pytest.mark.live
@live
@pytest.mark.skipif(not os.environ.get("OKTA_TEST_SIGNINS"),
                    reason="needs OKTA_TEST_SIGNINS (from scripts/okta_fixtures.py --signins)")
def test_live_signins_show_up_as_usage():
    """Real user.authentication.sso events (made by --signins in the last two days) come back as usage rows."""
    import time
    want = {tuple(p.split(":")) for p in os.environ["OKTA_TEST_SIGNINS"].split(",")}
    a = live_adapter(",".join(sorted({app for _, app in want})))
    now = datetime.now(timezone.utc)
    for _ in range(12):                                               # the System Log can lag a minute or two
        rows = a.usage(now - timedelta(days=2), datetime.now(timezone.utc))
        if want <= {(u, app) for u, app, _ in rows}:
            break
        time.sleep(15)
    print("live usage rows:", len(rows), "for", len(want), "sign-ins")
    assert want <= {(u, app) for u, app, _ in rows}
    assert all(now.date() - timedelta(days=2) <= d <= datetime.now(timezone.utc).date() for _, _, d in rows)
