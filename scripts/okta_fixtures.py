"""Create (or find) a small test world in an Okta org, for the live checks and a live demo.

    OKTA_ORG_URL=... OKTA_API_TOKEN=... python scripts/okta_fixtures.py > okta_fixtures.env

Idempotent: everything is named lpa-test-*, found by name before it is created. Users are created STAGED
(activate=false), so Okta sends no email. Each app gets two custom app-user attributes, role and privilege, which
the adapter reads as the grant's permission set and privilege. Prints shell exports: OKTA_APPS, OKTA_TEST_APP_ID,
OKTA_TEST_USER_ID. It also assigns lpa-test-crm to the group lpa-test-group (two members), so one person
holds an app only through a group. Remove everything with --teardown.

    OKTA_PRIVATE_KEY=<path to a PEM key> python scripts/okta_fixtures.py --service-app

creates (or updates) the OAuth API service app lpa-service: client credentials with private_key_jwt, the key's
public JWK registered (kid = its RFC 7638 thumbprint), exactly the adapter's SCOPES granted, and the admin role
APP_ADMIN scoped to the lpa-test-* apps only (it can change only those apps; Okta still lets it read other apps).
Prints export OKTA_SERVICE_CLIENT_ID=... . The SSWS token is the bootstrap here only. --teardown removes the service app too.

    python scripts/okta_fixtures.py --signins

makes real single sign-ons, so the System Log has user.authentication.sso events the adapter reads as usage. For
each pair in SIGNINS it activates the user without email, sets a random password (held in memory only, new each
run), signs in through /api/v1/authn and follows /login/sessionCookieRedirect to the app's embed link. The org's
default app policy asks for two factors, so the apps in SIGNINS are moved to their own app sign-in policy,
lpa-test-signin: password only, and only for members of the lpa-test-signin group (everyone else is denied).
Prints export OKTA_TEST_SIGNINS=<user>:<app>,... . --teardown removes the policy and the group.

    LPA_BASE_URL=http://localhost:8765 python scripts/okta_fixtures.py --dashboard > okta_dashboard.env

creates the dashboard's sign-in app, lpa-test-dashboard: an OIDC web app (authorization code with PKCE, client secret)
whose only redirect is $LPA_BASE_URL/callback, under the lpa-test-signin policy and assigned to that group, with
lpa-test-1 in the group. An earlier one is deleted first, so its secret is never read back. Prints exports for
OKTA_CLIENT_ID, OKTA_CLIENT_SECRET (keep the file private), LPA_BASE_URL and OKTA_TEST_DASHBOARD_USER (the login that
signs in; tests/test_web_live.py gives it a fresh password each run). --teardown removes it too.
"""
from __future__ import annotations

import os
import secrets
import sys
import time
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
# a group assigned to an app: its members hold the app through the group (scope GROUP), which import-okta loads as
# "by group" and never proposes. lpa-test-1 also holds crm directly; lpa-test-6 only through the group.
GROUP, GROUP_APP, GROUP_MEMBERS = "lpa-test-group", ("lpa-test-crm", "rep", "write"), [1, 6]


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
        # a custom SAML app: it has an app-user profile we can add fields to, and Okta signs a person in to it
        # server-side (an SWA app needs the browser plugin), so --signins leaves real SSO events in the System Log.
        # The ACS URL is never contacted: nothing posts the SAML response on.
        aid = app_id(label, kind="SAML_2_0") or call("POST", "/api/v1/apps", json={
            "label": label, "signOnMode": "SAML_2_0",
            "visibility": {"autoSubmitToolbar": False, "hide": {"iOS": True, "web": True}},
            "settings": {"signOn": {
                "ssoAcsUrl": f"{url}/saml/acs", "recipient": f"{url}/saml/acs", "destination": f"{url}/saml/acs",
                "audience": url, "subjectNameIdTemplate": "${user.userName}",
                "subjectNameIdFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
                "responseSigned": True, "assertionSigned": True, "signatureAlgorithm": "RSA_SHA256",
                "digestAlgorithm": "SHA256", "honorForceAuthn": True,
                "authnContextClassRef": "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"}}}
        ).json()["id"]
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
    gid = group_id(GROUP) or call("POST", "/api/v1/groups", json={"profile": {
        "name": GROUP, "description": "lpa test: holds an app through a group"}}).json()["id"]
    label, role, priv = GROUP_APP
    call("PUT", f"/api/v1/apps/{apps[label]}/groups/{gid}", json={"profile": {"role": role, "privilege": priv}})
    for i in GROUP_MEMBERS:
        call("PUT", f"/api/v1/groups/{gid}/users/{users[f'lpa-test-{i}']}")
    print(f"export OKTA_APPS={','.join(apps.values())}")
    print(f"export OKTA_TEST_APP_ID={apps['lpa-test-wiki']}")
    print(f"export OKTA_TEST_USER_ID={users['lpa-test-2']}")


SERVICE = "lpa-service"
SIGNIN = "lpa-test-signin"                      # the group and the app sign-in policy
SIGNINS = [(1, "lpa-test-wiki"), (3, "lpa-test-wiki"), (4, "lpa-test-crm")]


def group_id(name: str) -> str | None:
    return next((g["id"] for g in call("GET", "/api/v1/groups", params={"q": name}).json()
                 if g["profile"]["name"] == name), None)


def policy_id(name: str) -> str | None:
    return next((p["id"] for p in call("GET", "/api/v1/policies", params={"type": "ACCESS_POLICY"}).json()
                 if p["name"] == name), None)


def signin_policy() -> tuple[str, str]:
    """The lpa-test-signin group and app sign-in policy (password only, for that group; everyone else denied)."""
    gid = group_id(SIGNIN) or call("POST", "/api/v1/groups", json={"profile": {
        "name": SIGNIN, "description": "lpa test users that may sign in with a password only"}}).json()["id"]
    pid = policy_id(SIGNIN) or call("POST", "/api/v1/policies", json={
        "type": "ACCESS_POLICY", "name": SIGNIN, "description": "lpa-test apps only"}).json()["id"]
    rules = call("GET", f"/api/v1/policies/{pid}/rules").json()
    for r in rules:   # the catch-all: anyone not in the group is denied
        if r.get("system") and r["actions"]["appSignOn"]["access"] != "DENY":
            r["actions"]["appSignOn"]["access"] = "DENY"
            r["actions"]["appSignOn"].pop("verificationMethod", None)
            call("PUT", f"/api/v1/policies/{pid}/rules/{r['id']}", json=r)
    if not any(r["name"] == SIGNIN for r in rules):
        call("POST", f"/api/v1/policies/{pid}/rules", json={
            "name": SIGNIN, "type": "ACCESS_POLICY", "priority": 0,
            "conditions": {"people": {"groups": {"include": [gid]}}},
            "actions": {"appSignOn": {"access": "ALLOW", "verificationMethod": {
                "type": "ASSURANCE", "factorMode": "1FA", "reauthenticateIn": "PT2H",
                "constraints": [{"knowledge": {"types": ["password"]}}]}}}})
    return gid, pid


def signins() -> None:
    gid, pid = signin_policy()
    out = []
    for i, label in SIGNINS:
        login = f"lpa-test-{i}@example.com"
        uid, aid = user_id(f"lpa-test-{i}"), app_id(label)
        if not uid or not aid:
            raise SystemExit("run the setup first (no --signins)")
        call("PUT", f"/api/v1/apps/{aid}/policies/{pid}")
        call("PUT", f"/api/v1/groups/{gid}/users/{uid}")
        pw = secrets.token_urlsafe(18) + "Aa1!"
        call("POST", f"/api/v1/users/{uid}", json={"credentials": {"password": {"value": pw}}})
        if call("GET", f"/api/v1/users/{uid}").json()["status"] != "ACTIVE":
            call("POST", f"/api/v1/users/{uid}/lifecycle/activate", params={"sendEmail": "false"})
        r = requests.post(f"{BASE}/api/v1/authn", json={"username": login, "password": pw}, timeout=20,
                          headers={"Accept": "application/json"})
        st = r.json() if r.ok else {}
        if st.get("status") != "SUCCESS":
            raise SystemExit(f"sign-in for {login} -> {r.status_code} {st.get('status') or r.text[:200]}")
        link = call("GET", f"/api/v1/apps/{aid}").json()["_links"]["appLinks"][0]["href"]
        if not link.startswith(BASE + "/"):
            raise SystemExit("the app's embed link is not on the org")
        browser = requests.Session()   # a fresh cookie jar per person, like a browser
        browser.get(f"{BASE}/login/sessionCookieRedirect", params={"token": st["sessionToken"], "redirectUrl": link},
                    timeout=30)
        out.append(f"{uid}:{aid}")
        time.sleep(1)
    print(f"export OKTA_TEST_SIGNINS={','.join(out)}")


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
    try:
        for label in APPS:
            a = call("GET", f"/api/v1/apps/{app_id(label)}").json()
            call("PUT", f"/oauth2/v1/clients/{cid}/roles/{role['id']}/targets/catalog/apps/{a['name']}/{a['id']}")
    except SystemExit:
        call("DELETE", f"/oauth2/v1/clients/{cid}/roles/{role['id']}")   # never leave an untargeted APP_ADMIN
        raise
    print(f"export OKTA_SERVICE_CLIENT_ID={cid}")


DASHBOARD, DASHBOARD_USER = "lpa-test-dashboard", 1


def dashboard() -> None:
    base = os.environ.get("LPA_BASE_URL", "http://localhost:8765").rstrip("/")
    gid, pid = signin_policy()
    old = app_id(DASHBOARD)
    if old:
        drop(old)
    app = call("POST", "/api/v1/apps", json={
        "name": "oidc_client", "label": DASHBOARD, "signOnMode": "OPENID_CONNECT",
        "credentials": {"oauthClient": {"token_endpoint_auth_method": "client_secret_basic",
                                        "pkce_required": True}},
        "settings": {"oauthClient": {"application_type": "web", "grant_types": ["authorization_code"],
                                     "response_types": ["code"], "redirect_uris": [f"{base}/callback"],
                                     "consent_method": "TRUSTED"}}}).json()
    aid, cred = app["id"], app["credentials"]["oauthClient"]
    call("PUT", f"/api/v1/apps/{aid}/policies/{pid}")
    call("PUT", f"/api/v1/apps/{aid}/groups/{gid}", json={})
    login = f"lpa-test-{DASHBOARD_USER}@example.com"
    uid = user_id(f"lpa-test-{DASHBOARD_USER}")
    if not uid:
        raise SystemExit("run the setup first (no --dashboard)")
    call("PUT", f"/api/v1/groups/{gid}/users/{uid}")
    print(f"export OKTA_CLIENT_ID={cred['client_id']}")
    print(f"export OKTA_CLIENT_SECRET={cred['client_secret']}")
    print(f"export LPA_BASE_URL={base}")
    print(f"export OKTA_TEST_DASHBOARD_USER={login}")


def teardown() -> None:
    for label in (SERVICE, DASHBOARD):
        aid = app_id(label)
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
    pid = policy_id(SIGNIN)                           # after the apps: a policy in use can't be deleted
    if pid:
        call("DELETE", f"/api/v1/policies/{pid}")
    for name in (SIGNIN, GROUP):
        gid = group_id(name)
        if gid:
            call("DELETE", f"/api/v1/groups/{gid}")
    print("removed", file=sys.stderr)


if __name__ == "__main__":
    if "--teardown" in sys.argv:
        teardown()
    elif "--service-app" in sys.argv:
        service_app()
    elif "--signins" in sys.argv:
        signins()
    elif "--dashboard" in sys.argv:
        dashboard()
    else:
        setup()
