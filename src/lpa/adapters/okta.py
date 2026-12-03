"""Adapter over the public Okta Management API: app assignments and people, plus sign-ins from the System Log.

- Auth: an OAuth 2.0 service app (client credentials, ``private_key_jwt``) with only ``SCOPES``, or an SSWS API
  token as a fallback (an SSWS token carries every right of the admin who made it). The client assertion is a
  short-lived RS256/ES256 JWT (aud = the org's token URL, a fresh jti each time). The access token is kept until a
  minute before it expires; a 401 gets one fresh token and one retry. The token request and every API call go only
  to the org's origin and never follow a redirect. ``auth_headers(budget)`` (the gate's person check) renews ahead
  of time and within its budget instead: see there.

- A grant this adapter changes is a direct assignment (``GET /api/v1/apps/{app}/users``, ``scope == "USER"``). Its permission set is
  the app user profile's ``role``; its privilege is the profile's ``privilege`` and, when that is missing or
  unknown, ``admin`` (an unknown privilege is treated as the riskiest, so it never goes automatically).
- ``assignments`` also reads app users held only through a group (via GROUP) and, given a dict, the person behind
  each one from the same pages (``expand=user``), so ``importers/okta_org.py`` loads the org in one request per 500
  assignments; ``people`` reads a person on their own, for any page entry that came without one. remove unassigns the app user; restore re-assigns it with
  every field Okta lets a client set on an assignment and also returns: ``scope``, ``profile`` and ``credentials.userName`` (the name
  the app sees: an overridden SAML NameID or SWA username). Never a password: Okta never returns one, so none is
  kept or sent; an app whose password was set per assignment needs it set again. ``externalId`` (the account's id in
  the app) is read-only, written by Okta's provisioning or import, and is not restored; nor are the read-only
  ``status``, ``syncState`` or ``created``. Group grants are never changed here (removing a membership removes every app the group grants):
  ``snapshot`` reports one as not a direct grant, without a request, and remove and restore refuse it.
- 429: waits until ``X-Rate-Limit-Reset`` and retries (bounded); when ``X-Rate-Limit-Remaining`` reaches 0 it waits
  for the reset instead of spending a 429. 5xx and dropped connections: bounded exponential backoff. Every call
  is safe to repeat (DELETE is idempotent, the assignment POST has set semantics).
- Lost response: a DELETE that committed but whose connection dropped comes back 404 E0000007 on the retry; that
  is reported as our removal, and a first-try 404 as ``already``. A 404 that names the app rather than the app user
  (wrong or deleted app id) is an error, never "absent".
- Restore re-assigns the app user with its prior profile and user name. Downstream provisioning (an account the app deleted on
  unassign) is the app's, and is not restored here. So ``app_provisioning`` reads each app's enabled ``features``
  and reports provisioning on for any feature that pushes changes into the app, an unknown feature, a missing
  field, or an app it can't read; decide routes such apps' classes to a card.
- Pagination follows ``Link: rel="next"`` only to the same origin and path (the token is never sent elsewhere)
  refuses a repeated cursor, and stops on an empty page.
Error bodies are surfaced as data in ``OktaError``, never acted on.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import time
from collections.abc import Callable, Iterable
from datetime import date, datetime
from urllib.parse import urlsplit

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from lpa.adapters.base import AdapterError
from lpa.models import Grant, User

_OKTA_ID = re.compile(r"^[A-Za-z0-9]{1,64}$")
_PRIVILEGES = ("read", "write", "admin")
SSO = 'eventType eq "user.authentication.sso"'
# App features that only read from the app (imports). Any other enabled feature (PUSH_NEW_USERS,
# PUSH_USER_DEACTIVATION, REACTIVATE_USERS, PUSH_PROFILE_UPDATES, GROUP_PUSH, or one we don't know) counts as
# provisioning on: Okta may deactivate or delete the account in the app when the assignment is removed.
_READ_ONLY_FEATURES = frozenset({"IMPORT_NEW_USERS", "IMPORT_PROFILE_UPDATES", "IMPORT_USER_SCHEMA",
                                 "PROFILE_MASTERING"})


# The fewest scopes: okta.apps.manage (assign/unassign app users; it also covers reading apps and app users, and the
# people embedded in those pages, checked live against an Okta org), okta.logs.read (the System Log), and okta.users.read
# (the gate's person check looks a login up to its Okta id; import reads a person on their own only as a fallback). The service app's admin role limits which apps it may change.
SCOPES = ("okta.apps.manage", "okta.logs.read", "okta.users.read")


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class ServiceApp:
    """An Okta API service app's credentials: its client id and private key (PEM text). Signs client assertions."""

    def __init__(self, client_id: str, private_key_pem: str, scopes: tuple[str, ...] = SCOPES) -> None:
        if not client_id or not private_key_pem:
            raise ValueError("a client id and a private key are required")
        key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
        if isinstance(key, rsa.RSAPrivateKey):
            self._alg = "RS256"
        elif isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1):
            self._alg = "ES256"
        else:
            raise ValueError("the private key must be RSA or EC P-256")
        self.client_id, self.scopes, self._key = client_id, tuple(scopes), key
        self.kid = jwk_thumbprint(public_jwk(key.public_key()))

    def __repr__(self) -> str:
        return f"ServiceApp(client_id={self.client_id!r}, kid={self.kid!r})"

    def assertion(self, aud: str, now: float) -> str:
        head = {"alg": self._alg, "typ": "JWT", "kid": self.kid}
        iat = int(now)
        claims = {"iss": self.client_id, "sub": self.client_id, "aud": aud, "iat": iat, "exp": iat + 300,
                  "jti": secrets.token_urlsafe(24)}
        signed = f"{_b64(json.dumps(head).encode())}.{_b64(json.dumps(claims).encode())}".encode()
        if self._alg == "RS256":
            sig = self._key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
        else:
            r, s_ = decode_dss_signature(self._key.sign(signed, ec.ECDSA(hashes.SHA256())))
            sig = r.to_bytes(32, "big") + s_.to_bytes(32, "big")
        return f"{signed.decode()}.{_b64(sig)}"


def public_jwk(pub) -> dict:
    """The public JWK to register on the service app (``scripts/okta_fixtures.py`` does it)."""
    n = pub.public_numbers()
    if isinstance(pub, rsa.RSAPublicKey):
        jwk = {"kty": "RSA", "e": _b64(n.e.to_bytes((n.e.bit_length() + 7) // 8, "big")),
               "n": _b64(n.n.to_bytes((n.n.bit_length() + 7) // 8, "big"))}
    else:
        jwk = {"kty": "EC", "crv": "P-256", "x": _b64(n.x.to_bytes(32, "big")), "y": _b64(n.y.to_bytes(32, "big"))}
    return jwk


def jwk_thumbprint(jwk: dict) -> str:
    """RFC 7638: the key's id, so the org can match the assertion to the registered key."""
    req = ("e", "kty", "n") if jwk["kty"] == "RSA" else ("crv", "kty", "x", "y")
    return _b64(hashlib.sha256(json.dumps({k: jwk[k] for k in req}, separators=(",", ":")).encode()).digest())


class OktaError(AdapterError):
    def __init__(self, status: int, code: str, summary: str, request_id: str = "") -> None:
        self.status = status
        self.code = code
        self.summary = summary[:300]
        self.request_id = request_id
        self.after_lost = False   # an earlier attempt of the same call lost its response (it may have committed)
        super().__init__(f"okta {status} {code}: {self.summary}")


def _id(v: object, what: str) -> str:
    if not isinstance(v, str) or not _OKTA_ID.match(v):
        raise ValueError(f"{what} is not an Okta id: {v!r}")
    return v


# Okta user statuses that mean the account is off: an admin suspended it, or it was deactivated. Every other status
# (ACTIVE, STAGED, PROVISIONED, RECOVERY, PASSWORD_EXPIRED, LOCKED_OUT, or one we don't know) is on, so the person's
# grants are proposed only if unused, never for being off.
_OFF = frozenset({"SUSPENDED", "DEPROVISIONED"})
# The base profile's userType is free text ("Employee", "Contractor", ...). Recognised values map to a kind; anything
# else, or none, is an employee.
_KINDS = {"employee": "employee", "contractor": "contractor", "service": "service", "service_account": "service",
          "break_glass": "break_glass"}


def person(u: dict, uid: str) -> User:
    """An Okta user object as a store user: id, kind from ``profile.userType``, ``profile.department``, on or off
    from ``status``, and ``profile.managerId`` (else ``profile.manager``) as the manager."""
    if not isinstance(u, dict) or u.get("id") != uid:
        raise OktaError(200, "", f"the user read for {uid} came back as another or no user")
    prof = u.get("profile") if isinstance(u.get("profile"), dict) else {}
    t = str(prof.get("userType") or "").strip().lower().replace("-", "_").replace(" ", "_")
    mgr = prof.get("managerId") or prof.get("manager")
    return User(id=uid, kind=_KINDS.get(t, "employee"), department=str(prof.get("department") or ""),  # type: ignore[arg-type]
                active=u.get("status") not in _OFF, manager=str(mgr) if mgr else None)


class OktaAdapter:
    def __init__(self, base_url: str, token: str | None = None, *, service_app: ServiceApp | None = None,
                 apps: Iterable[str] = (), session: requests.Session | None = None,
                 sleep: Callable[[float], None] = time.sleep, now: Callable[[], float] = time.time,
                 max_retries: int = 6, page_limit: int = 200, timeout_s: float = 15.0) -> None:
        u = urlsplit(base_url)
        if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment \
                or u.path not in ("", "/"):
            raise ValueError("base_url must be a bare https origin, e.g. https://example.okta.com")
        if bool(token) == bool(service_app):
            raise ValueError("give an OAuth service app or an Okta API token (one, not both)")
        self._origin = f"https://{u.netloc}"
        self._service_app = service_app
        self._auth = {"Authorization": f"SSWS {token}"} if token else {}
        self._access: tuple[str, float, float] | None = None   # (access token, expires at, renew from)
        self._apps = [_id(a, "app id") for a in apps]
        self._s = session or requests.Session()
        self._sleep = sleep
        self._now = now
        self._max = max_retries
        self._limit = page_limit
        self._timeout = timeout_s
        self._rl: dict[str, tuple[int, float]] = {}
        self.stats = {"requests": 0, "throttled": 0, "retried": 0}

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None, **kw) -> "OktaAdapter":
        """Build from OKTA_ORG_URL, OKTA_APPS (a comma list of app ids) and either OKTA_SERVICE_CLIENT_ID +
        OKTA_PRIVATE_KEY (an OAuth service app; the key is PEM text or a path to it; preferred) or OKTA_API_TOKEN.
        Not OKTA_CLIENT_ID: that is the dashboard's sign-in app, a different Okta app."""
        env = os.environ if env is None else env
        val = {n: (env.get(n) or "").strip() for n in
               ("OKTA_ORG_URL", "OKTA_APPS", "OKTA_SERVICE_CLIENT_ID", "OKTA_PRIVATE_KEY", "OKTA_API_TOKEN")}
        oauth = bool(val["OKTA_SERVICE_CLIENT_ID"] or val["OKTA_PRIVATE_KEY"])
        cred = ("OKTA_SERVICE_CLIENT_ID", "OKTA_PRIVATE_KEY") if oauth else ("OKTA_API_TOKEN",)
        missing = [n for n in ("OKTA_ORG_URL", *cred, "OKTA_APPS") if not val[n]]
        if missing:
            raise ValueError(f"set {', '.join(missing)} to connect to Okta")
        apps = [a.strip() for a in val["OKTA_APPS"].split(",") if a.strip()]
        if not oauth:
            return cls(val["OKTA_ORG_URL"], val["OKTA_API_TOKEN"], apps=apps, **kw)
        key = val["OKTA_PRIVATE_KEY"]
        if "-----BEGIN" not in key:
            with open(key) as f:
                key = f.read()
        return cls(val["OKTA_ORG_URL"], service_app=ServiceApp(val["OKTA_SERVICE_CLIENT_ID"], key), apps=apps, **kw)

    def __repr__(self) -> str:
        how = "oauth" if self._service_app else "ssws"
        return f"OktaAdapter(origin={self._origin!r}, auth={how}, apps={self._apps!r})"

    # ---- auth -----------------------------------------------------------------------------------------------
    def auth_headers(self, budget: float | None = None) -> dict[str, str]:
        """The headers every request to the org carries (a cached OAuth access token, or the API token).

        With ``budget`` (seconds, the person check's time left) a token is never fetched at more than that cost: in
        a token's last five minutes (or last half, if it is short-lived) one try with half the budget renews it, and
        if that try is slow or fails the token still held is used and the next try waits a minute; only with no token usable for another minute is
        there one try with the whole budget, and its failure raises (the check is a no). No retries, no waiting."""
        if budget is None or not self._service_app:
            return self._headers()
        now = self._now()
        if self._access is None or now >= self._access[1] - 60:
            self._access = self._fetch_token(budget)
        elif now >= self._access[2]:
            try:
                self._access = self._fetch_token(budget / 2)
            except OktaError:   # keep the token we have; try again in a minute, so an outage costs one check a minute
                self._access = (self._access[0], self._access[1], now + 60)
        return {"Authorization": f"Bearer {self._access[0]}", "Accept": "application/json"}

    def _headers(self) -> dict[str, str]:
        if not self._service_app:
            return {**self._auth, "Accept": "application/json"}
        if self._access is None or self._now() >= self._access[1] - 60:
            self._access = self._fetch_token()
        return {"Authorization": f"Bearer {self._access[0]}", "Accept": "application/json"}

    def _fetch_token(self, budget: float | None = None) -> tuple[str, float, float]:
        """A new access token. With ``budget``, one try whose connect and read timeouts together fit the budget."""
        sa, url = self._service_app, f"{self._origin}/oauth2/v1/token"
        assert sa is not None
        form = {"grant_type": "client_credentials", "scope": " ".join(sa.scopes),
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": sa.assertion(url, self._now())}
        if budget is None:
            r = self._request("POST", url, authed=False, data=form)
        else:
            self.stats["requests"] += 1
            try:
                r = self._s.request("POST", url, data=form, headers={"Accept": "application/json"},
                                    timeout=(budget / 2, budget / 2), allow_redirects=False)
            except requests.RequestException as e:
                raise OktaError(0, "", f"no token within {budget:.2f} s: {type(e).__name__}") from e
            if r.status_code != 200:
                raise self._error(r)
        try:
            b = r.json()
            tok, ttl, kind = b["access_token"], float(b["expires_in"]), b.get("token_type", "Bearer")
        except (ValueError, KeyError, TypeError) as e:
            raise OktaError(r.status_code, "", "the token endpoint's answer had no access token") from e
        if not 0 < ttl <= 86400:   # refuses NaN, inf, zero and negative: a token we would never refresh
            raise OktaError(r.status_code, "", "the token endpoint's answer had no usable expires_in")
        if not isinstance(tok, str) or not tok or kind != "Bearer":
            raise OktaError(r.status_code, "", f"unsupported token type {str(kind)[:20]!r} (is DPoP required?)")
        exp = self._now() + ttl
        return tok, exp, exp - min(300.0, ttl / 2)

    # ---- HTTP -----------------------------------------------------------------------------------------------
    @staticmethod
    def _family(method: str, path: str) -> str:
        parts = path.split("/")
        return f"{method} {parts[3] if len(parts) > 3 else ''}"

    def _wait_budget(self, family: str) -> None:
        remaining, reset = self._rl.get(family, (1, 0.0))
        if remaining <= 0:
            self._sleep(min(120.0, max(1.0, reset - self._now())))   # a reset already past (clock skew) still waits
            self._rl[family] = (1, 0.0)   # waited once; the next response's headers say what is left

    def _note_rl(self, family: str, r: requests.Response) -> None:
        try:
            reset = float(r.headers["X-Rate-Limit-Reset"])
        except (KeyError, ValueError):
            return
        try:
            remaining = int(r.headers["X-Rate-Limit-Remaining"])
        except (KeyError, ValueError):
            remaining = 1
        if r.status_code == 429:
            remaining = 0   # a 429 means the budget is spent, whatever Remaining says
        self._rl[family] = (remaining, reset)

    @staticmethod
    def _error(r: requests.Response) -> OktaError:
        try:
            b = r.json()
            code = str(b.get("errorCode") or b.get("error") or "")
            summary = str(b.get("errorSummary") or b.get("error_description") or "")
        except (ValueError, AttributeError):
            code, summary = "", r.text[:300]
        return OktaError(r.status_code, code, summary, r.headers.get("Okta-Request-Id", ""))

    def _backoff(self, attempt: int) -> None:
        self.stats["retried"] += 1
        self._sleep(min(30.0, 0.5 * 2 ** (attempt - 1)))

    def _request(self, method: str, url: str, *, json: dict | None = None, params: dict | None = None,
                 data: dict | None = None, authed: bool = True) -> requests.Response:
        family = self._family(method, urlsplit(url).path)
        lost = False
        attempt = 0
        refreshed = False
        while True:
            headers = self._headers() if authed else {"Accept": "application/json"}
            self._wait_budget(family)
            self.stats["requests"] += 1
            try:
                r = self._s.request(method, url, json=json, params=params, data=data, headers=headers,
                                    timeout=self._timeout, allow_redirects=False)
            except (requests.ConnectionError, requests.Timeout) as e:
                lost = True
                attempt += 1
                if attempt > self._max:
                    err = OktaError(0, "", f"no response after {attempt} attempts: {type(e).__name__}")
                    err.after_lost = True
                    raise err from e
                self._backoff(attempt)
                continue
            self._note_rl(family, r)
            if r.status_code == 429:
                attempt += 1
                self.stats["throttled"] += 1
                if attempt > self._max:
                    raise self._error(r)
                if "X-Rate-Limit-Reset" not in r.headers:
                    self._sleep(min(60.0, 2.0 ** attempt))   # with a reset, _wait_budget waits for it
                continue
            if r.status_code >= 500:
                attempt += 1
                if attempt > self._max:
                    raise self._error(r)
                self._backoff(attempt)
                continue
            if r.status_code == 401 and authed and self._service_app and not refreshed:
                refreshed, self._access = True, None   # revoked or expired early: one fresh token, one retry
                continue
            if r.status_code >= 300:
                err = self._error(r)
                err.after_lost = lost
                raise err
            return r

    def _get_all(self, path: str, params: dict | None = None) -> list[dict]:
        url, q = f"{self._origin}{path}", {"limit": self._limit, **(params or {})}
        out: list[dict] = []
        seen: set[str] = set()
        while True:
            r = self._request("GET", url, params=q)
            page = r.json()
            if not isinstance(page, list):
                raise OktaError(r.status_code, "", "expected a list page")
            out.extend(page)
            nxt = r.links.get("next", {}).get("url")
            if not nxt or not page:
                return out
            n = urlsplit(nxt)
            if f"{n.scheme}://{n.netloc}" != self._origin or n.path != path:
                raise OktaError(r.status_code, "", f"refusing a next link off the org or endpoint: {nxt[:200]}")
            if nxt in seen:
                raise OktaError(r.status_code, "", "pagination cursor repeated")
            seen.add(nxt)
            url, q = nxt, None

    # ---- reads ----------------------------------------------------------------------------------------------
    @property
    def apps(self) -> list[str]:
        return list(self._apps)

    def assignments(self, people: dict[str, User] | None = None) -> list[Grant]:
        """Every app user of every configured app: a direct assignment (``scope == "USER"``) is ``okta:<app>:<user>``
        with via DIRECT; one held only through a group (``scope == "GROUP"``) is ``okta:<app>:<user>:group`` with
        via GROUP and no group named (Okta's app user does not say which group, and reading groups needs another
        scope). A user both assigned and in a group is USER in Okta. ``granted_on`` is the day the app user was
        created. Any API error raises; an entry that is not an app user object, has another scope, or has no Okta
        user id is skipped. With ``people``, each page also carries the app user's user object (``expand=user``),
        mapped by ``person`` into ``people[user id]``; an entry without one is left out of ``people``."""
        out: list[Grant] = []
        q = {"limit": 500, "expand": "user"} if people is not None else None   # 500: the documented maximum
        for app in self._apps:
            for au in self._get_all(f"/api/v1/apps/{app}/users", q):
                if not isinstance(au, dict):
                    continue
                uid, scope = au.get("id"), au.get("scope")
                if scope not in ("USER", "GROUP") or not isinstance(uid, str) or not _OKTA_ID.match(uid):
                    continue
                prof = au.get("profile") or {}
                priv = prof.get("privilege") if prof.get("privilege") in _PRIVILEGES else "admin"
                try:
                    on = date.fromisoformat(str(au.get("created") or "")[:10])
                except ValueError:
                    on = None
                direct = scope == "USER"
                emb = (au.get("_embedded") or {}).get("user") if isinstance(au.get("_embedded"), dict) else None
                if people is not None and emb is not None:
                    people[uid] = person(emb, uid)
                out.append(Grant(id=f"okta:{app}:{uid}" + ("" if direct else ":group"), user=uid, app=app,
                                 permset=str(prof.get("role") or "assigned"), privilege=priv,
                                 via="DIRECT" if direct else "GROUP", granted_on=on))
        return sorted(out, key=lambda g: g.id)

    def list_grants(self) -> list[Grant]:
        """The direct assignments only: the grants this adapter can change."""
        return [g for g in self.assignments() if g.via == "DIRECT"]

    def people(self, ids: Iterable[str]) -> list[User]:
        """One ``GET /api/v1/users/{id}`` per person, mapped by ``person``. Any API error raises."""
        return [person(self._request("GET", f"{self._origin}/api/v1/users/{_id(u, 'user id')}").json(), u)
                for u in sorted(set(ids))]

    def person_now(self, uid: str) -> tuple[bool, tuple[str, ...]]:
        """Whether this person's account is on (as ``person`` reads it) and the names of their groups made in Okta
        (``type == "OKTA_GROUP"``), read now. The dashboard asks before every change a signed-in person makes. An
        approver group is matched by name, so a group imported from an app (``APP_GROUP``: AD, LDAP, ..., named by
        that directory) or built in (Everyone) never counts, whatever its name. Any API error raises."""
        uid = _id(uid, "user id")
        on = person(self._request("GET", f"{self._origin}/api/v1/users/{uid}").json(), uid).active
        names = [g["profile"].get("name") for g in self._get_all(f"/api/v1/users/{uid}/groups")
                 if isinstance(g, dict) and g.get("type") == "OKTA_GROUP" and isinstance(g.get("profile"), dict)]
        return on, tuple(n for n in names if isinstance(n, str))

    def usage(self, since: datetime, until: datetime) -> list[tuple[str, str, date]]:
        """(user, app, day) for every successful single sign-on to a configured app in the System Log window. A
        failed, denied or challenged sign-on (``outcome.result`` other than SUCCESS) is not use."""
        if since.tzinfo is None or until.tzinfo is None:
            raise ValueError("since and until must carry a timezone")
        events = self._get_all("/api/v1/logs", {"since": since.isoformat(), "until": until.isoformat(),
                                                "filter": SSO})
        seen: set[tuple[str, str, date]] = set()
        for e in events:
            if not isinstance(e, dict) or (e.get("outcome") or {}).get("result") != "SUCCESS":
                continue
            uid = (e.get("actor") or {}).get("id")
            try:
                day = date.fromisoformat(str(e.get("published", ""))[:10])
            except ValueError:
                continue
            if not isinstance(uid, str) or not _OKTA_ID.match(uid):
                continue
            for t in e.get("target") or []:
                if not isinstance(t, dict):
                    continue
                aid = t.get("id")
                if t.get("type") == "AppInstance" and isinstance(aid, str) and _OKTA_ID.match(aid) \
                        and (not self._apps or aid in self._apps):
                    seen.add((uid, aid, day))
        return sorted(seen)

    def app_provisioning(self) -> dict[str, bool]:
        """Per configured app: does Okta push lifecycle changes into it? Unknown or unreadable is True."""
        out: dict[str, bool] = {}
        for app in self._apps:
            try:
                feats = self._request("GET", f"{self._origin}/api/v1/apps/{app}").json().get("features")
            except (OktaError, ValueError, AttributeError):
                feats = None
            out[app] = not (isinstance(feats, list) and all(isinstance(f, str) and f in _READ_ONLY_FEATURES
                                                             for f in feats))
        return out

    def store_apps(self, c) -> None:
        """Write ``app_provisioning`` into ``store.apps``, which decide reads. Run it before decide."""
        from lpa import store
        for app, on in self.app_provisioning().items():
            store.put_app(c, app, provisioning=on)

    # ---- one grant ------------------------------------------------------------------------------------------
    @staticmethod
    def _ids(g: Grant) -> tuple[str, str]:
        if g.via != "DIRECT":
            raise ValueError("only direct app assignments are changed through Okta here")
        return _id(g.app, "app id"), _id(g.user, "user id")

    def snapshot(self, grant: Grant) -> dict:
        if grant.via != "DIRECT":
            return {"present": False, "app_user": None}   # held through a group: never a direct grant to remove
        app, uid = self._ids(grant)
        try:
            b = self._request("GET", f"{self._origin}/api/v1/apps/{app}/users/{uid}").json()
        except OktaError as e:
            if e.status == 404 and "(AppUser)" in e.summary:
                return {"present": False, "app_user": None}
            raise
        if b.get("scope", "USER") != "USER":
            return {"present": False, "app_user": None}   # assigned through a group: not a direct grant
        au: dict = {"scope": "USER", "profile": b.get("profile") or {}}
        name = (b.get("credentials") or {}).get("userName") if isinstance(b.get("credentials"), dict) else None
        if isinstance(name, str):
            au["credentials"] = {"userName": name}   # never the password: Okta doesn't return it, and we never keep one
        return {"present": True, "app_user": au}

    def exists(self, grant: Grant) -> bool:
        return self.snapshot(grant)["present"]

    def remove(self, grant: Grant) -> dict:
        app, uid = self._ids(grant)
        prior = self.snapshot(grant)
        if not prior["present"]:
            return {**prior, "already": True}
        try:
            self._request("DELETE", f"{self._origin}/api/v1/apps/{app}/users/{uid}")
        except OktaError as e:
            if e.status == 404 and e.code == "E0000007":
                # gone: ours if an earlier attempt of this DELETE lost its response, otherwise someone else's
                return prior if e.after_lost else {"present": False, "app_user": None, "already": True}
            raise
        return prior

    def restore(self, grant: Grant, prior: dict) -> None:
        app, uid = self._ids(grant)
        au = prior.get("app_user") if prior.get("present") else None
        if not au:
            return
        body: dict = {"id": uid, "scope": "USER", "profile": au.get("profile") or {}}
        name = (au.get("credentials") or {}).get("userName")
        if isinstance(name, str):   # only the user name; a prior from before credentials were kept has none
            body["credentials"] = {"userName": name}
        self._request("POST", f"{self._origin}/api/v1/apps/{app}/users", json=body)
