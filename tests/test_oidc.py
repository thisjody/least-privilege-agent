"""Okta sign-in against a local fake issuer: the good path signs in; a bad issuer, audience, nonce, signature or
state is refused and leaves nobody signed in."""
import base64
import hashlib
import json
import threading
import time
from datetime import date
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from starlette.testclient import TestClient

from lpa import store
from lpa.receipts import Chain, Signer
from lpa.web import oidc

ISS = "https://fake-okta.test"
CLIENT_ID = "client-abc"


class FakeIssuer:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.sign_with = self.key
        self.override: dict = {}
        self.nonce = None
        self.token_requests: list = []
        jwk = json.loads(RSAAlgorithm.to_jwk(self.key.public_key()))
        self.jwks = {"keys": [dict(jwk, kid="k1", alg="RS256", use="sig")]}

    def __call__(self, req: httpx.Request) -> httpx.Response:
        if req.url.path == "/.well-known/openid-configuration":
            return httpx.Response(200, json={"issuer": ISS, "authorization_endpoint": f"{ISS}/oauth2/v1/authorize",
                                             "token_endpoint": f"{ISS}/oauth2/v1/token",
                                             "jwks_uri": f"{ISS}/oauth2/v1/keys"})
        if req.url.path == "/oauth2/v1/keys":
            return httpx.Response(200, json=self.jwks)
        if req.url.path == "/oauth2/v1/token":
            self.token_requests.append((parse_qs(req.content.decode()), req.headers.get("authorization", "")))
            now = int(time.time())
            claims = {"iss": ISS, "aud": CLIENT_ID, "sub": "00u1", "preferred_username": "alice@example.com",
                      "iat": now, "exp": now + 300, "nonce": self.nonce, **self.override}
            tok = jwt.encode(claims, self.sign_with, algorithm="RS256", headers={"kid": "k1"})
            return httpx.Response(200, json={"id_token": tok, "token_type": "Bearer"})
        return httpx.Response(404)


@pytest.fixture
def fake(monkeypatch):
    f = FakeIssuer()
    monkeypatch.setattr(oidc, "TRANSPORT", httpx.MockTransport(f))
    return f


@pytest.fixture
def okta_env(monkeypatch):
    monkeypatch.delenv("LPA_DEV_USER", raising=False)
    monkeypatch.setenv("OKTA_ORG_URL", ISS)
    monkeypatch.setenv("OKTA_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("OKTA_CLIENT_SECRET", "s3cret")
    monkeypatch.setenv("LPA_BASE_URL", "http://testserver")
    monkeypatch.setenv("LPA_SESSION_SECRET", "x" * 40)


class OrgNow:
    """Stands in for OktaAdapter.person_now: whether the person is on in Okta, and their groups, read now."""
    def __init__(self):
        self.on, self.groups, self.fail, self.asked = True, ("iam-approvers",), False, []

    def person_now(self, uid):
        import asyncio
        try:
            asyncio.get_running_loop()
            self.on_loop = True                  # a blocking Okta call here would stall every request
        except RuntimeError:
            self.on_loop = False
        self.asked.append(uid)
        if self.fail:
            raise RuntimeError("Okta did not answer\n2026-12-01 approve done for okta|admin|unused")
        return self.on, self.groups


@pytest.fixture
def org():
    return OrgNow()


@pytest.fixture
def client(tmp_path, fake, okta_env, org):
    from lpa.web.app import create_app
    eng = store.connect(f"sqlite:///{tmp_path}/o.db")
    return TestClient(create_app(eng, Chain(eng, Signer.generate()), adapter=org, today=date(2026, 11, 26)))


def begin(client, fake) -> dict:
    r = client.get("/login", follow_redirects=False)
    assert r.status_code == 303
    loc = urlparse(r.headers["location"])
    assert f"{loc.scheme}://{loc.netloc}{loc.path}" == f"{ISS}/oauth2/v1/authorize"
    q = {k: v[0] for k, v in parse_qs(loc.query).items()}
    fake.nonce = q["nonce"]
    return q


def signed_in(client) -> bool:
    return client.get("/cards", follow_redirects=False).status_code == 200


def test_signs_in_with_pkce(client, fake):
    assert client.get("/cards", follow_redirects=False).headers["location"] == "/login"
    q = begin(client, fake)
    assert q["client_id"] == CLIENT_ID and q["code_challenge_method"] == "S256"
    assert q["redirect_uri"] == "http://testserver/callback" and "openid" in q["scope"].split()
    r = client.get("/callback", params={"code": "c1", "state": q["state"]}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/cards"
    form, auth = fake.token_requests[0]
    verifier = form["code_verifier"][0]
    assert base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode() \
        == q["code_challenge"]
    assert auth == "Basic " + base64.b64encode(f"{CLIENT_ID}:s3cret".encode()).decode()
    page = client.get("/cards")
    assert page.status_code == 200 and "alice@example.com" in page.text and "Sign out" in page.text


@pytest.mark.parametrize("bad", ["issuer", "audience", "nonce", "signature", "expired"])
def test_bad_id_token_is_refused(client, fake, bad):
    q = begin(client, fake)
    if bad == "issuer":
        fake.override = {"iss": "https://evil.test"}
    elif bad == "audience":
        fake.override = {"aud": "some-other-app"}
    elif bad == "nonce":
        fake.override = {"nonce": "a-replayed-nonce"}
    elif bad == "signature":
        fake.sign_with = rsa.generate_private_key(public_exponent=65537, key_size=2048)   # same kid, wrong key
    elif bad == "expired":
        fake.override = {"iat": int(time.time()) - 7200, "exp": int(time.time()) - 3600}
    r = client.get("/callback", params={"code": "c1", "state": q["state"]}, follow_redirects=False)
    assert r.status_code == 403 and "Sign-in was refused" in r.text
    assert not signed_in(client)


def test_wrong_state_is_refused_before_the_code_is_used(client, fake):
    begin(client, fake)
    r = client.get("/callback", params={"code": "c1", "state": "not-mine"}, follow_redirects=False)
    assert r.status_code == 403 and fake.token_requests == [] and not signed_in(client)


def test_malformed_token_reply_is_refused_not_a_crash(client, fake, monkeypatch):
    q = begin(client, fake)
    real = fake.__call__
    monkeypatch.setattr(FakeIssuer, "__call__", lambda self, req: httpx.Response(200, json=["not", "an", "object"])
                        if req.url.path == "/oauth2/v1/token" else real(req))
    r = client.get("/callback", params={"code": "c1", "state": q["state"]}, follow_redirects=False)
    assert r.status_code == 403 and not signed_in(client)


def test_verify_id_token_refuses_an_unpublished_key(fake):
    now = int(time.time())
    tok = jwt.encode({"iss": ISS, "aud": CLIENT_ID, "sub": "x", "iat": now, "exp": now + 60, "nonce": "n"},
                     fake.key, algorithm="RS256", headers={"kid": "k9"})
    with pytest.raises(oidc.SignInError):
        oidc.verify_id_token(tok, issuer=ISS, audience=CLIENT_ID, nonce="n", jwks=fake.jwks)
    hs = jwt.encode({"iss": ISS, "aud": CLIENT_ID, "sub": "x", "iat": now, "exp": now + 60, "nonce": "n"},
                    "a-shared-secret-of-enough-length-000", algorithm="HS256", headers={"kid": "k1"})
    with pytest.raises(oidc.SignInError):
        oidc.verify_id_token(hs, issuer=ISS, audience=CLIENT_ID, nonce="n", jwks=fake.jwks)


def test_refuses_to_start_without_a_session_secret(tmp_path, okta_env, monkeypatch):
    from lpa.web.app import create_app
    eng = store.connect(f"sqlite:///{tmp_path}/s.db")
    monkeypatch.delenv("LPA_SESSION_SECRET")
    with pytest.raises(RuntimeError, match="LPA_SESSION_SECRET"):
        create_app(eng, Chain(eng, Signer.generate()), None, today=date(2026, 11, 26))
    monkeypatch.setenv("LPA_SESSION_SECRET", "x" * 40)
    monkeypatch.setenv("LPA_DEV_USER", "alice")          # dev and Okta at once is ambiguous: refuse
    with pytest.raises(RuntimeError, match="not both"):
        create_app(eng, Chain(eng, Signer.generate()), None, today=date(2026, 11, 26))


def test_groups_claim_is_kept_for_approver_checks(tmp_path, fake, okta_env):
    """The ID token's groups claim decides group approvers; a missing or odd claim means no groups."""
    from lpa.models import Template
    from lpa.web.app import create_app
    eng = store.connect(f"sqlite:///{tmp_path}/g.db")
    with store.tx(eng) as c:
        store.put_template(c, Template("admin", "group:iam-approvers"))
        store.put_template(c, Template("viewer", "someone-else"))
    for claim, can in ((["eng", "iam-approvers"], True), (["eng"], False), ("iam-approvers", False), (None, False)):
        cl = TestClient(create_app(eng, Chain(eng, Signer.generate()), adapter=OrgNow(), today=date(2026, 11, 26)))
        fake.override = {} if claim is None else {"groups": claim}
        q = begin(cl, fake)
        assert "groups" in q["scope"].split()
        cl.get("/callback", params={"code": "c1", "state": q["state"]}, follow_redirects=False)
        page = cl.get("/templates").text
        assert ('name="permset" value="admin"' in page) is can          # the edit form shows only to members
        assert 'name="permset" value="viewer"' not in page


def _sign_in(client, fake):
    q = begin(client, fake)
    r = client.get("/callback", params={"code": "c1", "state": q["state"]}, follow_redirects=False)
    assert r.status_code == 303 and signed_in(client)


def test_a_sign_in_lasts_an_hour_however_active(client, fake, monkeypatch):
    """Activity doesn't extend it: after an hour the person signs in again, so Okta is asked again (a removed or
    deactivated approver is out within the hour, and their groups are re-read)."""
    from lpa.web import app as app_mod
    clock = [2_000_000.0]
    monkeypatch.setattr(app_mod, "_now", lambda: clock[0])
    _sign_in(client, fake)
    for _ in range(6):                                       # busy all hour
        clock[0] += 590
        assert signed_in(client)
    clock[0] += 70
    assert client.get("/cards", follow_redirects=False).headers["location"] == "/login"
    assert not signed_in(client)                             # the old session is gone, not just refused once


def test_a_session_with_no_sign_in_time_is_not_signed_in(client, fake, monkeypatch):
    from lpa.web import app as app_mod
    _sign_in(client, fake)
    monkeypatch.setattr(app_mod, "_now", lambda: -1.0)       # a sign-in time in the future is refused too
    assert not signed_in(client)


def test_a_stray_callback_leaves_a_signed_in_session_alone(client, fake):
    """Cross-site links to /callback, or to /login and then /callback, must not sign anyone out (sign-out needs the
    form's CSRF token)."""
    _sign_in(client, fake)
    r = client.get("/callback", params={"error": "x"}, follow_redirects=False)
    assert r.status_code == 303 and signed_in(client)
    assert client.get("/login", follow_redirects=False).headers["location"] == "/cards"   # no new sign-in started
    client.get("/callback", params={"code": "c1", "state": "not-mine"}, follow_redirects=False)
    assert signed_in(client)


def test_a_sign_in_time_may_be_a_little_ahead_of_this_server(client, fake, monkeypatch):
    """A small step back of this server's clock (an NTP correction) doesn't sign everyone out."""
    from lpa.web import app as app_mod
    clock = [3_000_000.0]
    monkeypatch.setattr(app_mod, "_now", lambda: clock[0])
    _sign_in(client, fake)
    clock[0] -= 30                                           # this server's clock 30 s behind the signer's: still in
    assert signed_in(client)
    clock[0] -= 61                                           # but a sign-in time 91 s in the future is refused
    assert not signed_in(client)


def test_the_callback_error_cannot_forge_log_lines(client, fake, caplog):
    begin(client, fake)
    with caplog.at_level("WARNING", logger="lpa.web"):
        client.get("/callback", params={"error": "x\n2026-11-29 approve done for okta|admin|unused\r"},
                   follow_redirects=False)
    msgs = [r.getMessage() for r in caplog.records if r.name == "lpa.web"]
    assert msgs and all("\n" not in m and "\r" not in m for m in msgs)


def test_okta_mode_answers_only_on_its_own_address(client, fake):
    assert client.get("/login", follow_redirects=False).status_code == 303
    assert client.get("http://evil.test/login", follow_redirects=False).status_code == 400


# ---- a sign-in can't outlast its revocation for a change, and a copied cookie ends with its sign-in ----------------

@pytest.fixture
def approvers(tmp_path, fake, okta_env, org):
    """A dashboard with one template whose approver is the Okta group iam-approvers, and a client signed in as a
    member of it (by the ID token's groups claim)."""
    from lpa.models import Template
    from lpa.web.app import create_app
    eng = store.connect(f"sqlite:///{tmp_path}/r.db")
    with store.tx(eng) as c:
        store.put_template(c, Template("admin", "group:iam-approvers"))
    cl = TestClient(create_app(eng, Chain(eng, Signer.generate()), adapter=org, today=date(2026, 11, 26)))
    fake.override = {"groups": ["iam-approvers"]}
    _sign_in(cl, fake)
    return eng, cl


def _csrf(cl) -> str:
    import re
    return re.search(r'name="csrf" value="([^"]+)"', cl.get("/cards").text).group(1)


def _save(cl, cap: int):
    return cl.post("/templates/save", follow_redirects=False, data={
        "csrf": _csrf(cl), "permset": "admin", "approver": "group:iam-approvers", "threshold": "0",
        "daily_cap": str(cap), "ceiling": "LOW", "do": "save"})


def _cap(eng) -> int:
    with eng.connect() as c:
        return store.get_template(c, "admin").daily_cap


def test_every_change_asks_okta_about_the_person_first(approvers, org):
    """Okta is asked on each change, so taking someone out of the approver group (or turning their account off) stops
    their next change, not their next sign-in an hour later."""
    eng, cl = approvers
    assert _save(cl, 7).status_code == 303 and _cap(eng) == 7 and org.asked == ["00u1"]
    org.groups = ("eng",)                                   # removed from the approver group in Okta
    assert _save(cl, 8).status_code == 403 and _cap(eng) == 7
    org.groups = ("iam-approvers",)
    org.on = False                                          # account turned off in Okta
    assert _save(cl, 9).status_code == 403 and _cap(eng) == 7
    assert not signed_in(cl)                                # and that sign-in is over


@pytest.mark.parametrize("path", ["/cards/answer", "/applied/undo", "/templates/save"])
def test_an_account_turned_off_in_okta_can_change_nothing(approvers, org, path):
    _, cl = approvers
    token = _csrf(cl)
    org.on = False
    r = cl.post(path, data={"csrf": token, "class_id": "x|admin|unused", "answer": "rejected", "permset": "admin"},
                follow_redirects=False)
    assert r.status_code == 403 and org.asked == ["00u1"]


def test_okta_not_answering_changes_nothing(approvers, org, caplog):
    eng, cl = approvers
    org.fail = True
    with caplog.at_level("WARNING", logger="lpa.web"):
        assert _save(cl, 7).status_code == 503 and _cap(eng) != 7
    assert signed_in(cl)                                    # an outage isn't a sign-out
    recs = [r for r in caplog.records if r.name == "lpa.web"]
    assert recs and all("\n" not in r.getMessage() and not r.exc_info for r in recs)   # one safe line


def test_okta_is_asked_when_the_change_can_start_not_before_waiting(approvers, org, monkeypatch):
    """Changes run one at a time. A change waiting behind a long one asks Okta about the person when its turn comes,
    so someone turned off in Okta during the wait changes nothing."""
    eng, cl = approvers
    started, release, calls = threading.Event(), threading.Event(), []
    put = store.put_template

    def slow_put(c, t):
        calls.append(t.daily_cap)
        if len(calls) == 1:
            started.set()
            release.wait(30)
        return put(c, t)
    monkeypatch.setattr(store, "put_template", slow_put)
    with cl:
        token = _csrf(cl)
        form = {"permset": "admin", "approver": "group:iam-approvers", "threshold": "0", "ceiling": "LOW",
                "csrf": token, "do": "save"}
        out: dict = {}
        first = threading.Thread(target=lambda: out.update(a=cl.post(
            "/templates/save", data={**form, "daily_cap": "7"}, follow_redirects=False)))
        first.start()
        try:
            assert started.wait(10)
            second = threading.Thread(target=lambda: out.update(b=cl.post(
                "/templates/save", data={**form, "daily_cap": "8"}, follow_redirects=False)))
            second.start()
            time.sleep(0.5)                                     # the second change is now waiting its turn
            org.on = False                                      # and its person is turned off in Okta meanwhile
        finally:
            release.set()
            first.join(30)
        second.join(30)
    assert out["a"].status_code == 303 and out["b"].status_code == 403 and _cap(eng) == 7 and calls == [7]


def test_okta_is_asked_off_the_event_loop(approvers, org):
    _, cl = approvers
    assert _save(cl, 7).status_code == 303 and org.on_loop is False


@pytest.mark.parametrize("path", ["/cards/answer", "/applied/undo", "/templates/save"])
def test_a_post_without_the_form_token_asks_okta_nothing_and_signs_nobody_out(approvers, org, path):
    _, cl = approvers
    org.on = False
    r = cl.post(path, data={"csrf": "forged", "class_id": "x|admin|unused", "answer": "rejected"},
                follow_redirects=False)
    assert r.status_code == 403 and org.asked == [] and signed_in(cl)


def test_a_copied_cookie_ends_when_its_sign_in_does(tmp_path, fake, okta_env, org):
    """The cookie names a sign-in this server keeps. Sign-out ends it for every copy; so does a restart."""
    from lpa.web.app import create_app
    eng = store.connect(f"sqlite:///{tmp_path}/c.db")
    chain = Chain(eng, Signer.generate())
    app = create_app(eng, chain, adapter=org, today=date(2026, 11, 26))
    cl = TestClient(app)
    _sign_in(cl, fake)
    copy = TestClient(app, cookies={"lpa_session": cl.cookies["lpa_session"]})
    assert signed_in(copy)
    assert cl.post("/logout", data={"csrf": _csrf(cl)}).status_code == 200
    assert not signed_in(copy)                              # the copy is signed out too
    _sign_in(cl, fake)
    restarted = TestClient(create_app(eng, chain, adapter=org, today=date(2026, 11, 26)),
                           cookies={"lpa_session": cl.cookies["lpa_session"]})
    assert not signed_in(restarted)


def test_okta_sign_in_needs_an_org_it_can_ask(tmp_path, okta_env):
    from lpa.web.app import create_app
    eng = store.connect(f"sqlite:///{tmp_path}/n.db")
    with pytest.raises(RuntimeError, match="--org okta"):
        create_app(eng, Chain(eng, Signer.generate()), adapter=object(), today=date(2026, 11, 26))


def _anonymous_with_a_token(client, fake) -> str:
    """A session that was never signed in but holds a CSRF token (a refused sign-in renders a page, which issues one)."""
    import base64
    import json
    begin(client, fake)
    client.get("/callback?error=access_denied&state=nope")
    payload = client.cookies["lpa_session"].split(".")[0]
    return json.loads(base64.b64decode(payload + "=" * (-len(payload) % 4)))["csrf"]


def test_a_change_from_a_session_never_signed_in_goes_to_sign_in_unread(client, fake, monkeypatch):
    """Blind review of a73d66a: a change route checks the sign-in before it reads a body, so an anonymous session
    holding a CSRF token can't make the dashboard parse a large form."""
    from starlette.requests import Request
    tok = _anonymous_with_a_token(client, fake)
    parsed, orig = [], Request.form
    monkeypatch.setattr(Request, "form", lambda self, *a, **k: parsed.append(1) or orig(self, *a, **k))
    r = client.post("/cards/answer", data={"csrf": tok, "pad": "a" * 1000}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login" and not parsed


def test_sign_out_reads_only_a_small_form(client, fake):
    """Blind review of a73d66a: /logout needs only its token, so its body is capped small (anyone may post it)."""
    tok = _anonymous_with_a_token(client, fake)
    body = f"csrf={tok}&pad=".encode() + b"a" * (128 * 1024)
    r = client.post("/logout", content=body, headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413


def test_signed_out_pages_name_no_apps(client, fake):
    """Security scan of 8a6153d, F3: the history header (each app and its dates) shows only to someone signed in."""
    begin(client, fake)
    r = client.get("/callback?error=access_denied&state=nope")
    assert r.status_code == 403
    assert 'class="history' not in r.text


def test_an_answer_records_the_signed_in_person_and_okta_sub(approvers):
    """The approve record names the person signed in to the dashboard (and their Okta user id), not only the
    template's approver."""
    import json
    from sqlalchemy import insert
    eng, cl = approvers
    with store.tx(eng) as c:
        c.execute(insert(store.classes), [dict(id="x|admin|unused", severity="LOW", grant_ids=json.dumps(["g1"]),
                                               replay_k=0, replay_n=20, days_seen=365, route="card", why="test",
                                               state="pending", evidence_hash="h1")])
    r = cl.post("/cards/answer", data={"csrf": _csrf(cl), "class_id": "x|admin|unused", "evidence_hash": "h1",
                                       "answer": "rejected"}, follow_redirects=False)
    assert r.status_code == 303
    chain = Chain(eng, Signer.generate())
    [a] = [r["body"] for r in chain.all() if r["body"]["kind"] == "approve"]
    assert a["data"]["signed_in"] == {"user": "alice@example.com", "sub": "00u1"}
