"""Okta sign-in against a local fake issuer: the good path signs in; a bad issuer, audience, nonce, signature or
state is refused and leaves nobody signed in."""
import base64
import hashlib
import json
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


@pytest.fixture
def client(tmp_path, fake, okta_env):
    from lpa.web.app import create_app
    eng = store.connect(f"sqlite:///{tmp_path}/o.db")
    return TestClient(create_app(eng, Chain(eng, Signer.generate()), adapter=object(), today=date(2026, 11, 26)))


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
        cl = TestClient(create_app(eng, Chain(eng, Signer.generate()), adapter=object(), today=date(2026, 11, 26)))
        fake.override = {} if claim is None else {"groups": claim}
        q = begin(cl, fake)
        assert "groups" in q["scope"].split()
        cl.get("/callback", params={"code": "c1", "state": q["state"]}, follow_redirects=False)
        page = cl.get("/templates").text
        assert ('name="permset" value="admin"' in page) is can          # the edit form shows only to members
        assert 'name="permset" value="viewer"' not in page
