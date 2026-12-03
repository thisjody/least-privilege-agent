"""Who may have the agent call which tool, on which app. Any failure is a deny.

A call by ``agent`` for ``user`` to ``tool`` on app ``resource`` is allowed only if all of these hold, asked in order:

1. ``user:<user> can_call tool:<tool>`` (OpenFGA): the person lets the agent call this tool for them;
2. ``agent:<agent> can_call tool:<tool>`` (OpenFGA): the agent's own permission set;

and, when the call touches an app:

3. ``agent:<agent> reader app:<resource>`` (OpenFGA): the agent's own permission set covers that app;
4. the person has access to the app right now, asked live of the org that holds it (a ``PersonSource``: Okta, or
   the fake org), on every call. It is never copied into OpenFGA: a copy would still say yes after the org took the
   access away.

OpenFGA holds only the agent's side. The delegation (1) stays there: it is the leash the person puts on the agent,
which no other system records, so it describes the agent, not the person's own access. The org is asked last, so a
call the agent's side refuses never spends a request to the org.
"""
from __future__ import annotations

import os
import re
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from urllib.parse import quote, urlsplit

import httpx
from sqlalchemy import select
from sqlalchemy.engine import Engine

from lpa import store

MODEL_PATH = Path(__file__).with_name("model.fga")

# Ids we will ask about. No ':', '#', '*' or spaces, so a name can never turn into a userset, a wildcard or another type.
_ID = re.compile(r"[A-Za-z0-9_.@/-]{1,128}")

# (subject type, relation, object type) that model.fga allows. LocalAuthorizer refuses any other tuple, as OpenFGA's
# write does.
SHAPES = frozenset({("user", "can_call", "tool"), ("agent", "can_call", "tool"), ("agent", "reader", "app")})

# Each side's time budget, in seconds, for one call: no request starts once it is spent, and each request's timeouts
# (httpx's connect, read, write and pool, each) are set to what is left of it. Not a hard wall clock: sized so a
# normal check takes milliseconds, and a slow one fails closed.
POLICY_TIMEOUT = 2.0
ORG_TIMEOUT = 2.0

Tuple3 = tuple[str, str, str]


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


class Authorizer(Protocol):
    def check(self, user: str, agent: str, tool: str, resource: str | None) -> Decision: ...


class PersonSource(Protocol):
    def may_use(self, user: str, app: str) -> bool:
        """Whether the person has access to the app right now, per the system of record. Raises on any error."""
        ...


def _questions(user: object, agent: object, tool: object, resource: object) -> list[Tuple3] | str:
    """The OpenFGA checks the call needs, or the reason it can't be asked about at all."""
    for label, v in (("person", user), ("agent", agent), ("tool", tool)):
        if not isinstance(v, str) or not _ID.fullmatch(v):
            return f"no valid {label} was named"
    if resource is not None and (not isinstance(resource, str) or not _ID.fullmatch(resource)):
        return "the app name is not valid"
    q = [(f"user:{user}", "can_call", f"tool:{tool}"), (f"agent:{agent}", "can_call", f"tool:{tool}")]
    if resource is not None:
        q.append((f"agent:{agent}", "reader", f"app:{resource}"))
    return q


_WORDS = {"can_call": "may not use", "reader": "may not read"}


def _decide(user: str, agent: str, tool: str, resource: str | None, ask: Callable[[str, str, str], bool],
            people: PersonSource | None) -> Decision:
    qs = _questions(user, agent, tool, resource)
    if isinstance(qs, str):
        return Decision(False, qs)
    for u, r, o in qs:
        if ask(u, r, o) is not True:
            return Decision(False, f"{u} {_WORDS[r]} {o}")
    if resource is None:
        return Decision(True, "allowed by policy")
    if people is None:
        return Decision(False, f"nothing is set up to say whether {user} has access to {resource}, so the call is denied")
    try:
        yes = people.may_use(user, resource)
    except Exception as e:  # noqa: BLE001 - fail closed on anything
        return Decision(False, f"the org could not be asked whether {user} has access to {resource} "
                               f"({type(e).__name__}), so the call is denied")
    if yes is not True:
        return Decision(False, f"{user} does not have access to {resource} in the org")
    return Decision(True, "allowed by policy")


class LocalAuthorizer:
    """The agent's side of the model evaluated in-process: the faithful fake of OpenFGA (tests/test_authz_contract.py).
    The person's side comes from ``people``, exactly as for OpenFGAAuthorizer."""

    def __init__(self, tuples: Iterable[Tuple3], people: PersonSource | None = None):
        self._t: set[Tuple3] = set()
        for u, r, o in tuples:
            ut, _, uid = u.partition(":")
            ot, _, oid = o.partition(":")
            if (ut, r, ot) not in SHAPES or not _ID.fullmatch(uid) or not _ID.fullmatch(oid):
                raise ValueError(f"the policy model does not allow the tuple {u} {r} {o}")
            self._t.add((u, r, o))
        self._people = people

    @classmethod
    def from_file(cls, path: str | os.PathLike, people: PersonSource | None = None) -> "LocalAuthorizer":
        """One tuple per line, ``user:alice can_call tool:list_grants``; blank lines and ``#`` comments skipped."""
        rows = []
        for line in Path(path).read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                parts = line.split()
                if len(parts) != 3:
                    raise ValueError(f"not a tuple: {line!r}")
                rows.append((parts[0], parts[1], parts[2]))
        return cls(rows, people)

    def check(self, user: str, agent: str, tool: str, resource: str | None) -> Decision:
        return _decide(user, agent, tool, resource, lambda u, r, o: (u, r, o) in self._t, self._people)


class OpenFGAAuthorizer:
    """HTTP Check against an OpenFGA store for the agent's side; ``people`` for the person's. Any error, timeout or
    odd answer is a deny. All of one call's checks share one ``timeout`` budget."""

    def __init__(self, url: str, store_id: str, model_id: str, *, people: PersonSource | None = None,
                 token: str | None = None, timeout: float = POLICY_TIMEOUT, client: httpx.Client | None = None):
        self._url = f"{url.rstrip('/')}/stores/{store_id}/check"
        self._model = model_id
        self._auth = {"Authorization": f"Bearer {token}"} if token else {}   # OpenFGA's preshared key
        self._people = people
        self._timeout = timeout
        self._http = client or httpx.Client(trust_env=False)   # no proxy from the environment

    def _ask(self, u: str, r: str, o: str, deadline: float) -> bool:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("no time left to ask OpenFGA")
        resp = self._http.post(self._url, timeout=left, headers=self._auth,
                               json={"tuple_key": {"user": u, "relation": r, "object": o},
                                     "authorization_model_id": self._model,
                                     "consistency": "HIGHER_CONSISTENCY"})   # a revoke counts at once
        resp.raise_for_status()
        allowed = resp.json().get("allowed")
        if not isinstance(allowed, bool):
            raise ValueError("OpenFGA answered without a yes or no")
        return allowed

    def check(self, user: str, agent: str, tool: str, resource: str | None) -> Decision:
        deadline = time.monotonic() + self._timeout
        try:
            return _decide(user, agent, tool, resource, lambda u, r, o: self._ask(u, r, o, deadline), self._people)
        except Exception as e:  # noqa: BLE001 - fail closed on anything
            return Decision(False, f"the policy service could not be asked ({type(e).__name__}), so the call is denied")


# ---- where the person's side comes from -----------------------------------------------------------------------

class StorePeople:
    """The fake org: the person has access to an app while they hold a present grant on it (``grants.present``,
    which FakeOrg's remove and restore change). Read fresh on every call."""

    def __init__(self, eng: Engine):
        self._eng = eng

    def may_use(self, user: str, app: str) -> bool:
        g = store.grants
        with self._eng.connect() as c:
            row = c.execute(select(g.c.id).where(g.c.user == user, g.c.app == app, g.c.present.is_(True))
                            .limit(1)).first()
        return row is not None


_OKTA_ID = re.compile(r"[A-Za-z0-9]{1,64}")
_LOGIN = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}")


class OktaPeople:
    """Okta, live: is the person assigned to the app now, directly or through a group.

    One GET of the app user (``/api/v1/apps/{app}/users/{user}``; a 404 naming the AppUser is a no). A login (an
    email) is first looked up to its Okta id. Both requests share one time budget, with no retries and no waiting on a
    rate limit: anything but a clear yes or no raises, and the gate denies. Its own small client rather than
    OktaAdapter's, because the adapter's retries and rate-limit waits (seconds to minutes) can't fit the check's 2 s
    budget.
    """

    def __init__(self, org_url: str, token: str | None = None, *, auth: Callable[[], dict[str, str]] | None = None,
                 timeout: float = ORG_TIMEOUT, client: httpx.Client | None = None):
        """``token`` is an Okta API token; ``auth`` instead returns the headers of an OAuth service app, given the
        seconds left in the check's budget (preferred: ``OktaAdapter.auth_headers``, which caches its access token,
        renews it ahead of expiry, and never spends more than that budget getting one)."""
        u = urlsplit(org_url)
        if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment \
                or u.path not in ("", "/"):
            raise ValueError("the Okta org URL must be a bare https origin, e.g. https://example.okta.com")
        if bool(token) == bool(auth):
            raise ValueError("give an Okta API token or a service app's headers (one, not both)")
        self._origin = f"https://{u.netloc}"
        self._auth = auth or (lambda _left: {"Authorization": f"SSWS {token}", "Accept": "application/json"})
        self._timeout = timeout
        self._http = client or httpx.Client(trust_env=False, follow_redirects=False)

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "OktaPeople":
        env = os.environ if env is None else env
        url, token = (env.get("OKTA_ORG_URL") or "").strip(), (env.get("OKTA_API_TOKEN") or "").strip()
        if url and (env.get("OKTA_SERVICE_CLIENT_ID") or "").strip():   # the OAuth service app, preferred
            from lpa.adapters.okta import OktaAdapter
            return cls(url, auth=OktaAdapter.from_env(env).auth_headers)
        if not url or not token:
            raise RuntimeError("LPA_ORG=okta needs OKTA_ORG_URL and either OKTA_SERVICE_CLIENT_ID + OKTA_PRIVATE_KEY "
                               "or OKTA_API_TOKEN")
        return cls(url, token)

    def __repr__(self) -> str:
        return f"OktaPeople(origin={self._origin!r})"

    def _get(self, path: str, deadline: float) -> httpx.Response:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("no time left to ask Okta")
        headers = self._auth(left)      # a token fetch, if one is due, spends from the same budget
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("no time left to ask Okta")
        return self._http.get(self._origin + path, headers=headers, timeout=left)

    @staticmethod
    def _summary(r: httpx.Response) -> str:
        try:
            b = r.json()
        except ValueError:
            return ""
        return str(b.get("errorSummary", "")) if isinstance(b, dict) else ""

    def may_use(self, user: str, app: str) -> bool:
        if not isinstance(app, str) or not _OKTA_ID.fullmatch(app):
            raise ValueError("the app is not an Okta app id")
        if not isinstance(user, str):
            raise ValueError("the person is not an Okta user id or login")
        deadline = time.monotonic() + self._timeout
        uid = user
        if not _OKTA_ID.fullmatch(user):
            if not _LOGIN.fullmatch(user):
                raise ValueError("the person is not an Okta user id or login")
            r = self._get(f"/api/v1/users/{quote(user, safe='')}", deadline)
            if r.status_code == 404:
                return False   # no such person in the org
            if r.status_code != 200:
                raise RuntimeError(f"Okta answered {r.status_code} looking up the person")
            body = r.json()
            uid = body.get("id") if isinstance(body, dict) else None
            if not isinstance(uid, str) or not _OKTA_ID.fullmatch(uid):
                raise RuntimeError("Okta's answer named no user id")
        r = self._get(f"/api/v1/apps/{app}/users/{uid}", deadline)
        if r.status_code == 404:
            if "(AppUser)" in self._summary(r):
                return False   # not assigned
            raise LookupError("Okta does not know that app")
        if r.status_code != 200:
            raise RuntimeError(f"Okta answered {r.status_code}")
        body = r.json()
        if not isinstance(body, dict) or body.get("id") != uid:
            raise RuntimeError("Okta's answer was not this person's assignment")
        return True


def people_from_env(eng: Engine | None = None) -> PersonSource:
    """LPA_ORG=okta asks Okta (OKTA_ORG_URL, OKTA_API_TOKEN); LPA_ORG=fake asks the fake org in the store. Unset means
    fake, unless OKTA_ORG_URL is set: then LPA_ORG must say which, so an Okta deployment never quietly asks a copy."""
    org = os.environ.get("LPA_ORG")
    if org is None:
        if os.environ.get("OKTA_ORG_URL"):
            raise RuntimeError("OKTA_ORG_URL is set, so set LPA_ORG=okta (or LPA_ORG=fake for the local fake org)")
        org = "fake"
    if org == "okta":
        return OktaPeople.from_env()
    if org == "fake":
        return StorePeople(eng if eng is not None else store.connect())
    raise RuntimeError("LPA_ORG must be fake or okta")


def openfga_token() -> str | None:
    """OpenFGA's preshared key: OPENFGA_API_TOKEN, or the file OPENFGA_API_TOKEN_FILE names (which must be readable
    by its owner only, like the signing key)."""
    tok = os.environ.get("OPENFGA_API_TOKEN", "").strip()
    path = os.environ.get("OPENFGA_API_TOKEN_FILE", "").strip()
    if tok or not path:
        return tok or None
    if os.stat(path).st_mode & 0o077:
        raise RuntimeError(f"{path} must be readable by its owner only (chmod 600)")
    with open(path) as f:
        return f.read().strip() or None


def from_env(eng: Engine | None = None) -> Authorizer:
    """The agent's side from OPENFGA_URL + OPENFGA_STORE_ID + OPENFGA_MODEL_ID (+ its key, ``openfga_token``), or a tuples file at LPA_TUPLES (neither
    is an error); the person's side from ``people_from_env``."""
    url = os.environ.get("OPENFGA_URL")
    if url:
        store_id, model_id = os.environ.get("OPENFGA_STORE_ID"), os.environ.get("OPENFGA_MODEL_ID")
        if not store_id or not model_id:
            raise RuntimeError("OPENFGA_URL is set, so OPENFGA_STORE_ID and OPENFGA_MODEL_ID must be too")
        return OpenFGAAuthorizer(url, store_id, model_id, people=people_from_env(eng), token=openfga_token())
    path = os.environ.get("LPA_TUPLES")
    if path:
        return LocalAuthorizer.from_file(path, people_from_env(eng))
    raise RuntimeError("no policy configured: set OPENFGA_URL (with store and model ids) or LPA_TUPLES")
