"""Faithful fake of the parts of the Okta Management API the okta adapter uses (ported from ok2, cut to app
assignments, users and the System Log). Mount it on a ``requests.Session`` for the fake org's base URL.

Modelled, because the real service does it and a client must survive it:
- Auth: ``Authorization: SSWS <token>`` (every scope), or ``Bearer <access token>`` from the org authorization
  server's token endpoint (``POST /oauth2/v1/token``, client credentials with a ``private_key_jwt`` client
  assertion: signature checked against the registered public key, iss = sub = client id, aud = the token URL,
  exp in the future and at most 5 minutes after iat, jti never reused). A Bearer token works until it expires
  (``token_ttl``) or ``revoke_tokens()``, and only for the scopes granted to its client (else 403 E0000006); as in
  Okta, a ``.manage`` scope also allows the matching reads.
  Anything else is 401 E0000011. ``token_redirect`` makes the token endpoint answer 302 to another host.
- Rate limits: a per-endpoint-family budget per 60 s window, with ``X-Rate-Limit-*`` headers. Over budget: 429
  E0000047. ``throttle_next(n)`` forces the next n requests to 429. ``family_limits`` ({"GET users": 600, ...})
  gives a family its own budget, as Okta does per endpoint
  (https://developer.okta.com/docs/reference/rl-global-mgmt/).
- Pagination: ``limit`` (capped at ``max_limit``) and an opaque ``after`` cursor announced in a ``Link`` header.
- Error bodies ``{errorCode, errorSummary, ...}``; unassigning an absent app user is 404 E0000007.
- Lost responses: ``drop_response(method, path)`` commits server-side, then drops the connection.
  ``timeout(method, path, committed)`` raises ReadTimeout before or after the server acted (the token endpoint too:
  ``timeout("POST", "/oauth2/v1/token", False)`` is a token endpoint too slow to answer). ``timeouts`` records the
  timeout each request was sent with.
- System Log: ``sso(user, app, published)`` adds a sign-on event; ``events`` records every effective change.
- Users: ``GET /api/v1/users/{id}`` (``okta.users.read``) returns the user object: ``status`` and ``profile``, set
  with ``seed_user``; a user only seeded as an app user is ACTIVE with a bare profile. Unknown id: 404 E0000007.
- App users carry ``scope`` (USER direct, GROUP through a group) and ``created``. Listing them with
  ``expand=user`` embeds each one's user object in ``_embedded.user``, needing only ``okta.apps.read``
  (https://developer.okta.com/docs/api/openapi/okta-management/management/tags/applicationusers/other/listapplicationusers;
  checked live 12/1: the embedded user equals ``GET /api/v1/users/{id}``'s, and comes without ``okta.users.read``).
- App user credentials and externalId
  (https://developer.okta.com/docs/api/openapi/okta-management/management/tags/applicationusers/other/assignusertoapplication):
  the assign body takes ``id``, ``scope``, ``credentials`` and ``profile``; every other field (``externalId``,
  ``status``, ``syncState``, ``created``, ...) is read-only and ignored. ``credentials.userName`` is the name the app
  sees (the SAML NameID, the SWA username); an assignment created without one gets the app's user name template,
  here the person's login (Okta's default, ``${source.login}``); a re-assign without one keeps the current one.
  ``credentials.password`` is write-only: kept, never returned (``"password": {}`` when one is set, as in the
  update example). ``externalId`` is set only by provisioning or import (``seed_app_user(external_id=...)``) and is
  null on an assignment the API created.
- A user's groups (``GET /api/v1/users/{id}/groups``) carry ``type``: ``OKTA_GROUP`` (made in Okta), ``APP_GROUP``
  (imported from an app, such as AD or LDAP, named by that app) or ``BUILT_IN`` (Everyone)
  (https://developer.okta.com/docs/api/openapi/okta-management/management/tags/group). ``groups[uid]`` holds a name
  (OKTA_GROUP; "Everyone" is BUILT_IN) or a ``(name, type)`` pair.
- App objects: ``GET /api/v1/apps/{id}`` carries ``features``, the app's enabled provisioning features
  (``set_features(app, [...])``; ``None`` leaves the field out, as an unreadable answer).
"""
from __future__ import annotations

import base64
import copy
import json
import re
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

import requests
from requests.adapters import BaseAdapter
from requests.structures import CaseInsensitiveDict


class FakeClock:
    def __init__(self, t: float = 1_800_000_000.0) -> None:
        self.t = t

    def now(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        if s < 0:
            raise ValueError("negative sleep")
        self.t += s


_ERR = {
    "E0000001": "Api validation failed: {}",
    "E0000007": "Not found: Resource not found: {}",
    "E0000006": "You do not have permission to perform the requested action",
    "E0000011": "Invalid token provided",
    "E0000022": "The endpoint does not support the provided HTTP method",
    "E0000047": "API call exceeded rate limit due to too many requests.",
}
_ID = r"([A-Za-z0-9]+)"
_ROUTES = [
    ("GET", re.compile(rf"^/api/v1/apps/{_ID}/users$"), "app_users"),
    ("POST", re.compile(rf"^/api/v1/apps/{_ID}/users$"), "assign"),
    ("GET", re.compile(rf"^/api/v1/apps/{_ID}/users/{_ID}$"), "get_app_user"),
    ("DELETE", re.compile(rf"^/api/v1/apps/{_ID}/users/{_ID}$"), "unassign"),
    ("GET", re.compile(r"^/api/v1/logs$"), "logs"),
    ("GET", re.compile(rf"^/api/v1/apps/{_ID}$"), "get_app"),
    ("GET", re.compile(rf"^/api/v1/users/{_ID}$"), "get_user"),
    ("GET", re.compile(rf"^/api/v1/users/{_ID}/groups$"), "user_groups"),
]
_SCOPE = {"app_users": "okta.apps.read", "get_app_user": "okta.apps.read", "get_app": "okta.apps.read",
          "assign": "okta.apps.manage", "unassign": "okta.apps.manage", "logs": "okta.logs.read",
          "get_user": "okta.users.read", "user_groups": "okta.users.read"}


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class OktaFake(BaseAdapter):
    def __init__(self, *, token: str, clock: FakeClock, base_url: str = "https://fake.okta.test",
                 rate_limit: int = 100, page_size: int = 200, max_limit: int = 500,
                 family_limits: dict[str, int] | None = None) -> None:
        super().__init__()
        self.token, self.clock, self.base_url = token, clock, base_url.rstrip("/")
        self.rate_limit, self.page_size, self.max_limit = rate_limit, page_size, max_limit
        self.family_limits = dict(family_limits or {})
        self.users: set[str] = set()
        self.people: dict[str, dict] = {}                 # uid -> {"status", "profile"} (seed_user)
        self.groups: dict[str, list] = {}                 # uid -> their groups: a name, or (name, type)
        self.created: dict[tuple[str, str], str] = {}     # (app, uid) -> when the app user was created
        self.creds: dict[tuple[str, str], dict] = {}      # (app, uid) -> {"userName", "password"?}
        self.external: dict[tuple[str, str], str] = {}    # (app, uid) -> externalId (provisioning/import only)
        self.app_users: dict[str, dict[str, dict]] = {}
        self.features: dict[str, list[str] | None] = {}   # app -> its enabled provisioning features (None: absent)
        self.log: list[dict] = []
        self._windows: dict[str, tuple[int, int]] = {}
        self._throttle = 0
        self._drops: list[tuple[str, str]] = []
        self._timeouts: list[tuple[str, str, bool]] = []
        self.next_link_host: str | None = None      # serve a hostile next link (a test of the client)
        self.events: list[dict] = []
        self.requests: list[tuple[str, str]] = []
        self.seen_auth_hosts: list[str] = []
        self.hosts: list[str] = []                                 # the host of every request received
        self.timeouts: list[object] = []                           # the client's timeout on every request
        self._seq = 0
        self.clients: dict[str, tuple[object, set[str]]] = {}    # client id -> (public key, granted scopes)
        self.tokens: dict[str, tuple[float, set[str]]] = {}      # access token -> (expires at, scopes)
        self.token_ttl = 3600
        self.token_requests: list[dict] = []                     # each assertion's header and claims
        self.token_redirect: str | None = None
        self._jtis: set[str] = set()

    def register_client(self, client_id: str, public_key, scopes: set[str]) -> None:
        self.clients[client_id] = (public_key, set(scopes))

    def revoke_tokens(self) -> None:
        self.tokens.clear()

    # ---- seeding ----
    def seed_app_user(self, app: str, uid: str, profile: dict | None = None, scope: str = "USER",
                      created: str = "2025-01-15T09:30:00.000Z", user_name: str | None = None,
                      external_id: str | None = None) -> None:
        self.users.add(uid)
        self.app_users.setdefault(app, {})[uid] = {"scope": scope, "profile": copy.deepcopy(profile or {})}
        self.created[(app, uid)] = created
        self.creds[(app, uid)] = {"userName": user_name or self._login(uid)}
        if external_id:
            self.external[(app, uid)] = external_id

    def seed_user(self, uid: str, status: str = "ACTIVE", profile: dict | None = None) -> None:
        self.users.add(uid)
        self.people[uid] = {"status": status, "profile": copy.deepcopy(profile or {})}

    def set_features(self, app: str, features: list[str] | None) -> None:
        self.app_users.setdefault(app, {})
        self.features[app] = features

    def sso(self, uid: str, app: str, published: str, result: str = "SUCCESS") -> None:
        self._seq += 1
        self.log.append({"uuid": f"ev{self._seq:06d}", "eventType": "user.authentication.sso",
                         "published": published, "actor": {"id": uid, "type": "User"},
                         "outcome": {"result": result, "reason": None if result == "SUCCESS" else "denied"},
                         "target": [{"id": app, "type": "AppInstance"}]})

    # ---- faults ----
    def throttle_next(self, n: int) -> None:
        self._throttle += n

    def drop_response(self, method: str, path: str) -> None:
        self._drops.append((method.upper(), path))

    def timeout(self, method: str, path: str, committed: bool) -> None:
        self._timeouts.append((method.upper(), path, committed))

    # ---- responses ----
    def _resp(self, req, status: int, body=None, headers: dict | None = None) -> requests.Response:
        r = requests.Response()
        r.status_code = status
        h = CaseInsensitiveDict({"Content-Type": "application/json", "Okta-Request-Id": f"req{self._seq}"})
        h.update(headers or {})
        r.headers = h
        r._content = b"" if body is None else json.dumps(body).encode()
        r.url, r.request, r.encoding = req.url, req, "utf-8"
        return r

    def _err(self, req, status: int, code: str, arg: str = "", rl: dict | None = None) -> requests.Response:
        self._seq += 1
        body = {"errorCode": code, "errorSummary": _ERR[code].format(arg), "errorLink": code,
                "errorId": f"oae{self._seq:010d}", "errorCauses": []}
        return self._resp(req, status, body, rl)

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
        self._seq += 1
        u = urlsplit(request.url)
        path = u.path
        self.requests.append((request.method, path + (f"?{u.query}" if u.query else "")))
        self.hosts.append(u.netloc)
        self.timeouts.append(timeout)
        if request.headers.get("Authorization"):
            self.seen_auth_hosts.append(u.netloc)
        if f"{u.scheme}://{u.netloc}" != self.base_url:
            raise requests.exceptions.ConnectionError(f"fake: unknown host {u.netloc}")
        if request.method == "POST" and path == "/oauth2/v1/token":
            if ("POST", path, False) in self._timeouts:
                self._timeouts.remove(("POST", path, False))
                raise requests.exceptions.ReadTimeout("fake: the token endpoint did not answer in time")
            return self._token(request)
        auth = request.headers.get("Authorization", "")
        scopes: set[str] | None = None                        # None: SSWS, every scope
        if auth.startswith("Bearer ") and auth[7:] in self.tokens and self.tokens[auth[7:]][0] > self.clock.now():
            scopes = self.tokens[auth[7:]][1]
        elif auth != f"SSWS {self.token}":
            return self._err(request, 401, "E0000011")
        route = next(((name, mt.groups()) for m, rx, name in _ROUTES
                      if (mt := rx.match(path)) and m == request.method), None)
        need = _SCOPE[route[0]] if route else ""
        if route is not None and scopes is not None and not ({need, need.replace(".read", ".manage")} & scopes):
            return self._err(request, 403, "E0000006")
        if route is None:
            if any(rx.match(path) for _, rx, _ in _ROUTES):
                return self._err(request, 405, "E0000022")
            return self._err(request, 404, "E0000007", path)
        family = f"{request.method} {path.split('/')[3]}"
        now = int(self.clock.now())
        start = now - now % 60
        ws, used = self._windows.get(family, (start, 0))
        if ws != start:
            ws, used = start, 0
        reset = ws + 60
        limit = self.family_limits.get(family, self.rate_limit)
        if self._throttle > 0 or used >= limit:
            self._throttle = max(0, self._throttle - 1)
            return self._err(request, 429, "E0000047", rl={
                "X-Rate-Limit-Limit": str(limit), "X-Rate-Limit-Remaining": "0",
                "X-Rate-Limit-Reset": str(reset)})
        used += 1
        self._windows[family] = (ws, used)
        rl = {"X-Rate-Limit-Limit": str(limit),
              "X-Rate-Limit-Remaining": str(max(0, limit - used)), "X-Rate-Limit-Reset": str(reset)}
        q = {k: v[-1] for k, v in parse_qs(u.query).items()}
        body = json.loads(request.body) if request.body else None
        if (request.method, path, False) in self._timeouts:
            self._timeouts.remove((request.method, path, False))
            raise requests.exceptions.ReadTimeout("fake: read timed out (server never acted)")
        resp = getattr(self, f"_h_{route[0]}")(request, rl, q, body, *route[1])
        if (request.method, path, True) in self._timeouts:
            self._timeouts.remove((request.method, path, True))
            raise requests.exceptions.ReadTimeout("fake: read timed out (after the server committed)")
        if (request.method, path) in self._drops:
            self._drops.remove((request.method, path))
            raise requests.exceptions.ConnectionError("fake: connection reset after the server committed")
        return resp

    def close(self) -> None:
        pass

    # ---- the org authorization server's token endpoint ----
    def _oauth_err(self, req, error: str, desc: str) -> requests.Response:
        return self._resp(req, 400 if error != "invalid_client" else 401,
                          {"error": error, "error_description": desc})

    def _token(self, req) -> requests.Response:
        if self.token_redirect:
            return self._resp(req, 302, None, {"Location": self.token_redirect})
        body = req.body.decode() if isinstance(req.body, bytes) else (req.body or "")
        f = {k: v[-1] for k, v in parse_qs(body).items()}
        if f.get("grant_type") != "client_credentials":
            return self._oauth_err(req, "unsupported_grant_type", "grant_type")
        if f.get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer":
            return self._oauth_err(req, "invalid_client", "client_assertion_type")
        try:
            h64, c64, s64 = f.get("client_assertion", "").split(".")
            head, claims, sig = json.loads(_b64d(h64)), json.loads(_b64d(c64)), _b64d(s64)
        except ValueError:
            return self._oauth_err(req, "invalid_client", "malformed client_assertion")
        self.token_requests.append({"header": head, "claims": claims, "scope": f.get("scope", "")})
        cid = claims.get("iss")
        if cid not in self.clients or claims.get("sub") != cid:
            return self._oauth_err(req, "invalid_client", "unknown client")
        key, granted = self.clients[cid]
        signed = f"{h64}.{c64}".encode()
        try:
            if head.get("alg") == "RS256" and isinstance(key, rsa.RSAPublicKey):
                key.verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
            elif head.get("alg") == "ES256" and isinstance(key, ec.EllipticCurvePublicKey) and len(sig) == 64:
                key.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
                           signed, ec.ECDSA(hashes.SHA256()))
            else:
                raise InvalidSignature()
        except InvalidSignature:
            return self._oauth_err(req, "invalid_client", "bad signature")
        now = self.clock.now()
        exp, iat, jti = claims.get("exp"), claims.get("iat"), claims.get("jti")
        if claims.get("aud") != f"{self.base_url}/oauth2/v1/token":
            return self._oauth_err(req, "invalid_client", "aud")
        if not isinstance(exp, (int, float)) or not isinstance(iat, (int, float)) or exp <= now or exp - iat > 300:
            return self._oauth_err(req, "invalid_client", "exp")
        if not isinstance(jti, str) or not jti or jti in self._jtis:
            return self._oauth_err(req, "invalid_client", "jti reused")
        self._jtis.add(jti)
        want = set(f.get("scope", "").split())
        if not want or not want <= granted:
            return self._oauth_err(req, "invalid_scope", "scope not granted")
        tok = f"at{self._seq:06d}"
        self.tokens[tok] = (now + self.token_ttl, want)
        return self._resp(req, 200, {"token_type": "Bearer", "expires_in": self.token_ttl, "access_token": tok,
                                     "scope": " ".join(sorted(want))})

    def _page(self, req, rl, q, items: list[dict], key: str = "id") -> requests.Response:
        try:
            limit = int(q.get("limit", self.page_size))
        except ValueError:
            return self._err(req, 400, "E0000001", "limit must be an integer", rl)
        limit = min(max(limit, 1), self.max_limit)
        start = 0
        if "after" in q:
            ids = [it[key] for it in items]
            if q["after"] not in ids:
                return self._err(req, 400, "E0000001", "invalid after cursor", rl)
            start = ids.index(q["after"]) + 1
        page = items[start:start + limit]
        u = urlsplit(req.url)
        keep = {k: v for k, v in q.items() if k not in ("after", "limit")}
        links = [f'<{self.base_url}{u.path}?{urlencode({**keep, "limit": limit})}>; rel="self"']
        if start + limit < len(items):
            host = f"https://{self.next_link_host}" if self.next_link_host else self.base_url
            nq = urlencode({**keep, "after": page[-1][key], "limit": limit})
            links.append(f'<{host}{u.path}?{nq}>; rel="next"')
        return self._resp(req, 200, page, dict(rl, Link=", ".join(links)))

    # ---- handlers ----
    def _obj(self, app: str, uid: str, a: dict) -> dict:
        cr = self.creds.get((app, uid), {"userName": self._login(uid)})
        creds = {"userName": cr["userName"], **({"password": {}} if "password" in cr else {})}
        return {"id": uid, "scope": a["scope"], "status": "PROVISIONED", "created": self.created.get((app, uid)),
                "externalId": self.external.get((app, uid)), "credentials": creds,
                "profile": copy.deepcopy(a["profile"]), "_links": {"user": {"href": f"/api/v1/users/{uid}"}}}

    def _h_app_users(self, req, rl, q, body, app):
        if app not in self.app_users:
            return self._err(req, 404, "E0000007", f"{app} (App)", rl)
        items = [self._obj(app, uid, a) for uid, a in sorted(self.app_users.get(app, {}).items())]
        if q.get("expand") == "user":
            for it in items:
                it["_embedded"] = {"user": self._user(it["id"])}
        return self._page(req, rl, q, items)

    def _h_get_app_user(self, req, rl, q, body, app, uid):
        if app not in self.app_users:
            return self._err(req, 404, "E0000007", f"{app} (App)", rl)
        a = self.app_users.get(app, {}).get(uid)
        if a is None:
            return self._err(req, 404, "E0000007", f"{uid} (AppUser)", rl)
        return self._resp(req, 200, self._obj(app, uid, a), rl)

    def _h_assign(self, req, rl, q, body, app):
        if not isinstance(body, dict) or not isinstance(body.get("id"), str):
            return self._err(req, 400, "E0000001", "id: The field cannot be left blank", rl)
        uid = body["id"]
        if uid not in self.users:
            return self._err(req, 404, "E0000007", f"{uid} (User)", rl)
        new = {"scope": body.get("scope", "USER"), "profile": copy.deepcopy(body.get("profile") or {})}
        cur = self.app_users.setdefault(app, {}).get(uid)
        bc = body.get("credentials") if isinstance(body.get("credentials"), dict) else {}
        cr = dict(self.creds.get((app, uid), {})) if cur is not None else {}
        if isinstance(bc.get("userName"), str):
            cr["userName"] = bc["userName"]
        cr.setdefault("userName", self._login(uid))                 # the app's user name template
        if isinstance(bc.get("password"), dict) and "value" in bc["password"]:
            cr["password"] = bc["password"]["value"]
        self.created.setdefault((app, uid), datetime.fromtimestamp(self.clock.now(), timezone.utc)
                                .strftime("%Y-%m-%dT%H:%M:%S.000Z"))
        if cur != new or self.creds.get((app, uid)) != cr:
            self.app_users[app][uid] = new
            self.creds[(app, uid)] = cr
            self.events.append({"eventType": "application.user_membership.add", "app": app, "user": uid})
        return self._resp(req, 200, self._obj(app, uid, new), rl)

    def _h_unassign(self, req, rl, q, body, app, uid):
        if uid not in self.app_users.get(app, {}):
            return self._err(req, 404, "E0000007", f"{uid} (AppUser)", rl)
        del self.app_users[app][uid]
        self.created.pop((app, uid), None)
        self.creds.pop((app, uid), None)
        self.external.pop((app, uid), None)
        self.events.append({"eventType": "application.user_membership.remove", "app": app, "user": uid})
        return self._resp(req, 204, None, rl)

    def _login(self, uid: str) -> str:
        return str(self._user(uid)["profile"]["login"])

    def _user(self, uid: str) -> dict:
        p = self.people.get(uid, {"status": "ACTIVE", "profile": {}})
        return {"id": uid, "status": p["status"], "created": "2024-06-01T00:00:00.000Z",
                "profile": {"login": f"{uid}@example.test", **copy.deepcopy(p["profile"])}}

    def _h_get_user(self, req, rl, q, body, uid):
        if uid not in self.users:
            return self._err(req, 404, "E0000007", f"{uid} (User)", rl)
        return self._resp(req, 200, self._user(uid), rl)

    def _h_user_groups(self, req, rl, q, body, uid):
        if uid not in self.users:
            return self._err(req, 404, "E0000007", f"{uid} (User)", rl)
        out = []
        for i, n in enumerate(self.groups.get(uid, ["Everyone"])):
            name, kind = n if isinstance(n, tuple) else (n, "BUILT_IN" if n == "Everyone" else "OKTA_GROUP")
            out.append({"id": f"00g{i}", "type": kind, "profile": {"name": name}})
        return self._page(req, rl, q, out)

    def _h_get_app(self, req, rl, q, body, app):
        if app not in self.app_users:
            return self._err(req, 404, "E0000007", f"{app} (App)", rl)
        obj = {"id": app, "status": "ACTIVE", "signOnMode": "AUTO_LOGIN"}
        f = self.features.get(app, [])
        if f is not None:
            obj["features"] = list(f)
        return self._resp(req, 200, obj, rl)

    def _h_logs(self, req, rl, q, body):
        if q.get("filter") != 'eventType eq "user.authentication.sso"':
            return self._err(req, 400, "E0000001", "only the sso filter is modelled", rl)
        lo, hi = q.get("since", ""), q.get("until", "~")
        items = [e for e in self.log if lo <= e["published"] < hi]
        return self._page(req, rl, q, items, key="uuid")
