"""Create (or find) a small test world in an Okta org, for the live checks and a live demo.

    OKTA_ORG_URL=... OKTA_API_TOKEN=... python scripts/okta_fixtures.py > okta_fixtures.env

Idempotent: everything is named lpa-test-*, found by name before it is created. Users are created STAGED
(activate=false), so Okta sends no email. Each app gets two custom app-user attributes, role and privilege, which
the adapter reads as the grant's permission set and privilege. Prints shell exports: OKTA_APPS, OKTA_TEST_APP_ID,
OKTA_TEST_USER_ID. Remove everything with --teardown.

    OKTA_PRIVATE_KEY=<path to a PEM key> python scripts/okta_fixtures.py --service-app

creates (or updates) the OAuth API service app lpa-service: client credentials with private_key_jwt, the key's
public JWK registered (kid = its RFC 7638 thumbprint), exactly the adapter's SCOPES granted, and the admin role
APP_ADMIN scoped to the lpa-test-* apps only (it can change only those apps; Okta still lets it read other apps).
Prints export OKTA_SERVICE_CLIENT_ID=... . The SSWS token is the bootstrap here only. --teardown removes the service app too.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from lpa.adapters.okta import SCOPES, public_jwk, jwk_thumbprint  # noqa: E402

BASE = os.environ["OKTA_ORG_URL"].rstrip("/")
S = requests.Session()
S.headers.update({"Authorization": f"SSWS {os.environ['OKTA_API_TOKEN']}", "Accept": "application/json",
                  "Content-Type": "application/json"})

APPS = {"lpa-test-wiki": "https://wiki.example.com", "lpa-test-crm": "https://crm.example.com",
        "lpa-test-billing": "https://billing.example.com"}
USERS = [f"lpa-test-{i}" for i in range(1, 7)]
# (user index, app, role, privilege): who holds what
ASSIGN = [(1, "lpa-test-wiki", "viewer", "read"), (2, "lpa-test-wiki", "viewer", "read"),
          (3, "lpa-test-wiki", "editor", "write"), (1, "lpa-test-crm", "rep", "write"),
          (4, "lpa-test-crm", "rep", "write"), (5, "lpa-test-billing", "billing-admin", "admin"),
          (6, "lpa-test-billing", "viewer", "read")]


def call(method: str, path: str, **kw) -> requests.Response:
    r = S.request(method, BASE + path, timeout=20, **kw)
    if r.status_code >= 400:
        raise SystemExit(f"{method} {path} -> {r.status_code} {r.text[:300]}")
    return r


def app_id(label: str, *, kind: str | None = None) -> str | None:
    for a in call("GET", "/api/v1/apps", params={"q": label, "limit": 50}).json():
        if a.get("label") == label and a.get("status") != "DELETED":
            if kind and a.get("signOnMode") != kind:
                drop(a["id"])          # an earlier run's app of another kind
                continue
            return a["id"]
    return None


def drop(aid: str) -> None:
    call("POST", f"/api/v1/apps/{aid}/lifecycle/deactivate")
    call("DELETE", f"/api/v1/apps/{aid}")


def user_id(login: str) -> str | None:
    r = S.get(f"{BASE}/api/v1/users/{login}@example.com", timeout=20)
    return r.json()["id"] if r.status_code == 200 else None


def setup() -> None:
    apps: dict[str, str] = {}
    for label, url in APPS.items():
        # a custom sign-on (SWA) app: unlike a bookmark app, it has an app-user profile we can add fields to
        aid = app_id(label, kind="AUTO_LOGIN") or call("POST", "/api/v1/apps", json={
            "label": label, "signOnMode": "AUTO_LOGIN",
            "visibility": {"autoSubmitToolbar": False, "hide": {"iOS": True, "web": True}},
            "settings": {"signOn": {"redirectUrl": url, "loginUrl": url}}}).json()["id"]
        apps[label] = aid
        call("POST", f"/api/v1/meta/schemas/apps/{aid}/default", json={"definitions": {"custom": {
            "id": "#custom", "type": "object", "properties": {
                "role": {"title": "Role", "type": "string", "scope": "NONE"},
                "privilege": {"title": "Privilege", "type": "string", "scope": "NONE"}}}}})
    users: dict[str, str] = {}
    for u in USERS:
        users[u] = user_id(u) or call("POST", "/api/v1/users", params={"activate": "false"}, json={"profile": {
            "firstName": "Test", "lastName": u, "email": f"{u}@example.com", "login": f"{u}@example.com"}}).json()["id"]
    for i, label, role, priv in ASSIGN:
        call("POST", f"/api/v1/apps/{apps[label]}/users", json={
            "id": users[f"lpa-test-{i}"], "scope": "USER", "profile": {"role": role, "privilege": priv}})
    print(f"export OKTA_APPS={','.join(apps.values())}")
    print(f"export OKTA_TEST_APP_ID={apps['lpa-test-wiki']}")
    print(f"export OKTA_TEST_USER_ID={users['lpa-test-2']}")


SERVICE = "lpa-service"


def service_app() -> None:
    from cryptography.hazmat.primitives import serialization
    key = serialization.load_pem_private_key(Path(os.environ["OKTA_PRIVATE_KEY"]).read_bytes(), password=None)
    jwk = public_jwk(key.public_key())
    jwk.update(kid=jwk_thumbprint(jwk), use="sig", alg="ES256" if jwk["kty"] == "EC" else "RS256")
    oauth = {"application_type": "service", "grant_types": ["client_credentials"], "response_types": ["token"],
             "jwks": {"keys": [jwk]}, "dpop_bound_access_tokens": False}
    body = {"name": "oidc_client", "label": SERVICE, "signOnMode": "OPENID_CONNECT",
            "credentials": {"oauthClient": {"token_endpoint_auth_method": "private_key_jwt"}},
            "settings": {"oauthClient": oauth}}
    aid = app_id(SERVICE, kind="OPENID_CONNECT")
    if aid:
        cur = call("GET", f"/api/v1/apps/{aid}").json()
        cur["settings"]["oauthClient"].update(oauth)
        cur["credentials"]["oauthClient"]["token_endpoint_auth_method"] = "private_key_jwt"
        call("PUT", f"/api/v1/apps/{aid}", json={k: cur[k] for k in ("name", "label", "signOnMode",
                                                                       "credentials", "settings")})
    else:
        aid = call("POST", "/api/v1/apps", json=body).json()["id"]
    cid = call("GET", f"/api/v1/apps/{aid}").json()["credentials"]["oauthClient"]["client_id"]
    have = {g["scopeId"] for g in call("GET", f"/api/v1/apps/{aid}/grants").json()}
    for sc in SCOPES:
        if sc not in have:
            call("POST", f"/api/v1/apps/{aid}/grants", json={"scopeId": sc, "issuer": BASE})
    for g in call("GET", f"/api/v1/apps/{aid}/grants").json():
        if g["scopeId"] not in SCOPES:
            call("DELETE", f"/api/v1/apps/{aid}/grants/{g['id']}")
    roles = call("GET", f"/oauth2/v1/clients/{cid}/roles").json()
    role = next((r for r in roles if r.get("type") == "APP_ADMIN"), None) or \
        call("POST", f"/oauth2/v1/clients/{cid}/roles", json={"type": "APP_ADMIN"}).json()
    for label in APPS:
        a = call("GET", f"/api/v1/apps/{app_id(label)}").json()
        call("PUT", f"/oauth2/v1/clients/{cid}/roles/{role['id']}/targets/catalog/apps/{a['name']}/{a['id']}")
    print(f"export OKTA_SERVICE_CLIENT_ID={cid}")


def teardown() -> None:
    aid = app_id(SERVICE)
    if aid:
        drop(aid)
    for label in APPS:
        aid = app_id(label)
        if aid:
            drop(aid)
    for u in USERS:
        uid = user_id(u)
        if uid:
            call("DELETE", f"/api/v1/users/{uid}")    # first DELETE deactivates
            call("DELETE", f"/api/v1/users/{uid}")    # second deletes
    print("removed", file=sys.stderr)


if __name__ == "__main__":
    if "--teardown" in sys.argv:
        teardown()
    elif "--service-app" in sys.argv:
        service_app()
    else:
        setup()
