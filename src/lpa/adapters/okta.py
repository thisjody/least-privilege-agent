"""Adapter over the public Okta Management API: direct app assignments, plus sign-ins from the System Log.

- A grant is a direct assignment (``GET /api/v1/apps/{app}/users``, ``scope == "USER"``). Its permission set is
  the app user profile's ``role``; its privilege is the profile's ``privilege`` and, when that is missing or
  unknown, ``admin`` (an unknown privilege is treated as the riskiest, so it never goes automatically).
- remove unassigns the app user; restore re-assigns it with the exact prior profile. Group grants are not changed
  here (removing a membership removes every app the group grants).
- 429: waits until ``X-Rate-Limit-Reset`` and retries (bounded); when ``X-Rate-Limit-Remaining`` reaches 0 it waits
  for the reset instead of spending a 429. 5xx and dropped connections: bounded exponential backoff. Every call
  is safe to repeat (DELETE is idempotent, the assignment POST has set semantics).
- Lost response: a DELETE that committed but whose connection dropped comes back 404 E0000007 on the retry; that
  is reported as our removal, and a first-try 404 as ``already``. A 404 that names the app rather than the app user
  (wrong or deleted app id) is an error, never "absent".
- Restore re-assigns the app user with its prior profile. Downstream provisioning (an account the app deleted on
  unassign) is the app's, and is not restored here. So ``app_provisioning`` reads each app's enabled ``features``
  and reports provisioning on for any feature that pushes changes into the app, an unknown feature, a missing
  field, or an app it can't read; decide routes such apps' classes to a card.
- Pagination follows ``Link: rel="next"`` only to the same origin and path (the token is never sent elsewhere)
  refuses a repeated cursor, and stops on an empty page.
Error bodies are surfaced as data in ``OktaError``, never acted on.
"""
from __future__ import annotations

import os
import re
import time
from collections.abc import Callable, Iterable
from datetime import date, datetime
from urllib.parse import urlsplit

import requests

from lpa.adapters.base import AdapterError
from lpa.models import Grant

_OKTA_ID = re.compile(r"^[A-Za-z0-9]{1,64}$")
_PRIVILEGES = ("read", "write", "admin")
SSO = 'eventType eq "user.authentication.sso"'
# App features that only read from the app (imports). Any other enabled feature (PUSH_NEW_USERS,
# PUSH_USER_DEACTIVATION, REACTIVATE_USERS, PUSH_PROFILE_UPDATES, GROUP_PUSH, or one we don't know) counts as
# provisioning on: Okta may deactivate or delete the account in the app when the assignment is removed.
_READ_ONLY_FEATURES = frozenset({"IMPORT_NEW_USERS", "IMPORT_PROFILE_UPDATES", "IMPORT_USER_SCHEMA",
                                 "PROFILE_MASTERING"})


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


class OktaAdapter:
    def __init__(self, base_url: str, token: str, *, apps: Iterable[str] = (), session: requests.Session | None = None,
                 sleep: Callable[[float], None] = time.sleep, now: Callable[[], float] = time.time,
                 max_retries: int = 6, page_limit: int = 200, timeout_s: float = 15.0) -> None:
        u = urlsplit(base_url)
        if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment \
                or u.path not in ("", "/"):
            raise ValueError("base_url must be a bare https origin, e.g. https://example.okta.com")
        if not token:
            raise ValueError("an Okta API token is required")
        self._origin = f"https://{u.netloc}"
        self._auth = {"Authorization": f"SSWS {token}", "Accept": "application/json"}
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
        """Build from OKTA_ORG_URL, OKTA_API_TOKEN and OKTA_APPS (a comma list of app ids)."""
        env = os.environ if env is None else env
        names = ("OKTA_ORG_URL", "OKTA_API_TOKEN", "OKTA_APPS")
        missing = [n for n in names if not (env.get(n) or "").strip()]
        if missing:
            raise ValueError(f"set {', '.join(missing)} to connect to Okta")
        apps = [a.strip() for a in env["OKTA_APPS"].split(",") if a.strip()]
        return cls(env["OKTA_ORG_URL"].strip(), env["OKTA_API_TOKEN"].strip(), apps=apps, **kw)

    def __repr__(self) -> str:
        return f"OktaAdapter(origin={self._origin!r}, apps={self._apps!r})"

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
            code, summary = str(b.get("errorCode", "")), str(b.get("errorSummary", ""))
        except (ValueError, AttributeError):
            code, summary = "", r.text[:300]
        return OktaError(r.status_code, code, summary, r.headers.get("Okta-Request-Id", ""))

    def _backoff(self, attempt: int) -> None:
        self.stats["retried"] += 1
        self._sleep(min(30.0, 0.5 * 2 ** (attempt - 1)))

    def _request(self, method: str, url: str, *, json: dict | None = None,
                 params: dict | None = None) -> requests.Response:
        family = self._family(method, urlsplit(url).path)
        lost = False
        attempt = 0
        while True:
            self._wait_budget(family)
            self.stats["requests"] += 1
            try:
                r = self._s.request(method, url, json=json, params=params, headers=self._auth,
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
    def list_grants(self) -> list[Grant]:
        out: list[Grant] = []
        for app in self._apps:
            for au in self._get_all(f"/api/v1/apps/{app}/users"):
                uid = au.get("id")
                if au.get("scope") != "USER" or not isinstance(uid, str) or not _OKTA_ID.match(uid):
                    continue
                prof = au.get("profile") or {}
                priv = prof.get("privilege") if prof.get("privilege") in _PRIVILEGES else "admin"
                out.append(Grant(id=f"okta:{app}:{uid}", user=uid, app=app,
                                 permset=str(prof.get("role") or "assigned"), privilege=priv))
        return sorted(out, key=lambda g: g.id)

    def usage(self, since: datetime, until: datetime) -> list[tuple[str, str, date]]:
        """(user, app, day) for every single sign-on to a configured app in the System Log window."""
        if since.tzinfo is None or until.tzinfo is None:
            raise ValueError("since and until must carry a timezone")
        events = self._get_all("/api/v1/logs", {"since": since.isoformat(), "until": until.isoformat(),
                                                "filter": SSO})
        seen: set[tuple[str, str, date]] = set()
        for e in events:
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
        app, uid = self._ids(grant)
        try:
            b = self._request("GET", f"{self._origin}/api/v1/apps/{app}/users/{uid}").json()
        except OktaError as e:
            if e.status == 404 and "(AppUser)" in e.summary:
                return {"present": False, "app_user": None}
            raise
        if b.get("scope", "USER") != "USER":
            return {"present": False, "app_user": None}   # assigned through a group: not a direct grant
        return {"present": True, "app_user": {"scope": "USER", "profile": b.get("profile") or {}}}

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
        body = {"id": uid, "scope": "USER", "profile": au.get("profile") or {}}
        self._request("POST", f"{self._origin}/api/v1/apps/{app}/users", json=body)
