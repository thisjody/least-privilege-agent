"""Faithful fake of the parts of the Okta Management API the okta adapter uses (ported from ok2, cut to direct app
assignments and the System Log). Mount it on a ``requests.Session`` for the fake org's base URL.

Modelled, because the real service does it and a client must survive it:
- Auth: ``Authorization: SSWS <token>``; anything else is 401 E0000011.
- Rate limits: a per-endpoint-family budget per 60 s window, with ``X-Rate-Limit-*`` headers. Over budget: 429
  E0000047. ``throttle_next(n)`` forces the next n requests to 429.
- Pagination: ``limit`` (capped at ``max_limit``) and an opaque ``after`` cursor announced in a ``Link`` header.
- Error bodies ``{errorCode, errorSummary, ...}``; unassigning an absent app user is 404 E0000007.
- Lost responses: ``drop_response(method, path)`` commits server-side, then drops the connection.
  ``timeout(method, path, committed)`` raises ReadTimeout before or after the server acted.
- System Log: ``sso(user, app, published)`` adds a sign-on event; ``events`` records every effective change.
- App objects: ``GET /api/v1/apps/{id}`` carries ``features``, the app's enabled provisioning features
  (``set_features(app, [...])``; ``None`` leaves the field out, as an unreadable answer).
"""
from __future__ import annotations

import copy
import json
import re
from urllib.parse import parse_qs, urlencode, urlsplit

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
]


class OktaFake(BaseAdapter):
    def __init__(self, *, token: str, clock: FakeClock, base_url: str = "https://fake.okta.test",
                 rate_limit: int = 100, page_size: int = 200, max_limit: int = 500) -> None:
        super().__init__()
        self.token, self.clock, self.base_url = token, clock, base_url.rstrip("/")
        self.rate_limit, self.page_size, self.max_limit = rate_limit, page_size, max_limit
        self.users: set[str] = set()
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
        self._seq = 0

    # ---- seeding ----
    def seed_app_user(self, app: str, uid: str, profile: dict | None = None, scope: str = "USER") -> None:
        self.users.add(uid)
        self.app_users.setdefault(app, {})[uid] = {"scope": scope, "profile": copy.deepcopy(profile or {})}

    def set_features(self, app: str, features: list[str] | None) -> None:
        self.app_users.setdefault(app, {})
        self.features[app] = features

    def sso(self, uid: str, app: str, published: str) -> None:
        self._seq += 1
        self.log.append({"uuid": f"ev{self._seq:06d}", "eventType": "user.authentication.sso",
                         "published": published, "actor": {"id": uid, "type": "User"},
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
        if request.headers.get("Authorization"):
            self.seen_auth_hosts.append(u.netloc)
        if f"{u.scheme}://{u.netloc}" != self.base_url:
            raise requests.exceptions.ConnectionError(f"fake: unknown host {u.netloc}")
        if request.headers.get("Authorization") != f"SSWS {self.token}":
            return self._err(request, 401, "E0000011")
        route = next(((name, mt.groups()) for m, rx, name in _ROUTES
                      if (mt := rx.match(path)) and m == request.method), None)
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
        if self._throttle > 0 or used >= self.rate_limit:
            self._throttle = max(0, self._throttle - 1)
            return self._err(request, 429, "E0000047", rl={
                "X-Rate-Limit-Limit": str(self.rate_limit), "X-Rate-Limit-Remaining": "0",
                "X-Rate-Limit-Reset": str(reset)})
        used += 1
        self._windows[family] = (ws, used)
        rl = {"X-Rate-Limit-Limit": str(self.rate_limit),
              "X-Rate-Limit-Remaining": str(max(0, self.rate_limit - used)), "X-Rate-Limit-Reset": str(reset)}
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
    @staticmethod
    def _obj(uid: str, a: dict) -> dict:
        return {"id": uid, "scope": a["scope"], "status": "PROVISIONED", "profile": copy.deepcopy(a["profile"])}

    def _h_app_users(self, req, rl, q, body, app):
        items = [self._obj(uid, a) for uid, a in sorted(self.app_users.get(app, {}).items())]
        return self._page(req, rl, q, items)

    def _h_get_app_user(self, req, rl, q, body, app, uid):
        if app not in self.app_users:
            return self._err(req, 404, "E0000007", f"{app} (App)", rl)
        a = self.app_users.get(app, {}).get(uid)
        if a is None:
            return self._err(req, 404, "E0000007", f"{uid} (AppUser)", rl)
        return self._resp(req, 200, self._obj(uid, a), rl)

    def _h_assign(self, req, rl, q, body, app):
        if not isinstance(body, dict) or not isinstance(body.get("id"), str):
            return self._err(req, 400, "E0000001", "id: The field cannot be left blank", rl)
        uid = body["id"]
        if uid not in self.users:
            return self._err(req, 404, "E0000007", f"{uid} (User)", rl)
        new = {"scope": body.get("scope", "USER"), "profile": copy.deepcopy(body.get("profile") or {})}
        cur = self.app_users.setdefault(app, {}).get(uid)
        if cur != new:
            self.app_users[app][uid] = new
            self.events.append({"eventType": "application.user_membership.add", "app": app, "user": uid})
        return self._resp(req, 200, self._obj(uid, new), rl)

    def _h_unassign(self, req, rl, q, body, app, uid):
        if uid not in self.app_users.get(app, {}):
            return self._err(req, 404, "E0000007", f"{uid} (AppUser)", rl)
        del self.app_users[app][uid]
        self.events.append({"eventType": "application.user_membership.remove", "app": app, "user": uid})
        return self._resp(req, 204, None, rl)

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
