"""Who may have the agent call which tool, on which app. OpenFGA decides (model.fga); any failure is a deny.

A call by ``agent`` for ``user`` to ``tool`` on app ``resource`` is allowed only if all of these hold:
``user:<user> can_call tool:<tool>``, ``agent:<agent> can_call tool:<tool>``, and, when the call touches an app,
``user:<user> reader app:<resource>`` and ``agent:<agent> reader app:<resource>``.
"""
from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import httpx

MODEL_PATH = Path(__file__).with_name("model.fga")

# Ids we will ask about. No ':', '#', '*' or spaces, so a name can never turn into a userset, a wildcard or another type.
_ID = re.compile(r"[A-Za-z0-9_.@/-]{1,128}")

# (subject type, relation, object type) that model.fga allows. LocalAuthorizer refuses any other tuple, as OpenFGA's
# write does.
SHAPES = frozenset({("user", "can_call", "tool"), ("agent", "can_call", "tool"),
                    ("user", "reader", "app"), ("agent", "reader", "app")})

Tuple3 = tuple[str, str, str]


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


class Authorizer(Protocol):
    def check(self, user: str, agent: str, tool: str, resource: str | None) -> Decision: ...


def _questions(user: object, agent: object, tool: object, resource: object) -> list[Tuple3] | str:
    """Every check the call needs, or the reason it can't be asked about at all."""
    for label, v in (("person", user), ("agent", agent), ("tool", tool)):
        if not isinstance(v, str) or not _ID.fullmatch(v):
            return f"no valid {label} was named"
    if resource is not None and (not isinstance(resource, str) or not _ID.fullmatch(resource)):
        return "the app name is not valid"
    q = [(f"user:{user}", "can_call", f"tool:{tool}"), (f"agent:{agent}", "can_call", f"tool:{tool}")]
    if resource is not None:
        q += [(f"user:{user}", "reader", f"app:{resource}"), (f"agent:{agent}", "reader", f"app:{resource}")]
    return q


_WORDS = {"can_call": "may not use", "reader": "may not read"}


def _decide(qs: list[Tuple3] | str, ask: Callable[[str, str, str], bool]) -> Decision:
    if isinstance(qs, str):
        return Decision(False, qs)
    for u, r, o in qs:
        if ask(u, r, o) is not True:
            return Decision(False, f"{u} {_WORDS[r]} {o}")
    return Decision(True, "allowed by policy")


class LocalAuthorizer:
    """The same model evaluated in-process: the faithful fake of OpenFGA (tests/test_authz_contract.py)."""

    def __init__(self, tuples: Iterable[Tuple3]):
        self._t: set[Tuple3] = set()
        for u, r, o in tuples:
            ut, _, uid = u.partition(":")
            ot, _, oid = o.partition(":")
            if (ut, r, ot) not in SHAPES or not _ID.fullmatch(uid) or not _ID.fullmatch(oid):
                raise ValueError(f"the policy model does not allow the tuple {u} {r} {o}")
            self._t.add((u, r, o))

    @classmethod
    def from_file(cls, path: str | os.PathLike) -> "LocalAuthorizer":
        """One tuple per line, ``user:alice can_call tool:list_grants``; blank lines and ``#`` comments skipped."""
        rows = []
        for line in Path(path).read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                parts = line.split()
                if len(parts) != 3:
                    raise ValueError(f"not a tuple: {line!r}")
                rows.append((parts[0], parts[1], parts[2]))
        return cls(rows)

    def check(self, user: str, agent: str, tool: str, resource: str | None) -> Decision:
        return _decide(_questions(user, agent, tool, resource), lambda u, r, o: (u, r, o) in self._t)


class OpenFGAAuthorizer:
    """HTTP Check against an OpenFGA store. Any error, timeout or odd answer is a deny."""

    def __init__(self, url: str, store_id: str, model_id: str, *, timeout: float = 2.0,
                 client: httpx.Client | None = None):
        self._url = f"{url.rstrip('/')}/stores/{store_id}/check"
        self._model = model_id
        self._http = client or httpx.Client(timeout=timeout, trust_env=False)   # no proxy from the environment

    def _ask(self, u: str, r: str, o: str) -> bool:
        resp = self._http.post(self._url, json={"tuple_key": {"user": u, "relation": r, "object": o},
                                                "authorization_model_id": self._model,
                                                "consistency": "HIGHER_CONSISTENCY"})   # a revoke counts at once
        resp.raise_for_status()
        allowed = resp.json().get("allowed")
        if not isinstance(allowed, bool):
            raise ValueError("OpenFGA answered without a yes or no")
        return allowed

    def check(self, user: str, agent: str, tool: str, resource: str | None) -> Decision:
        try:
            return _decide(_questions(user, agent, tool, resource), self._ask)
        except Exception as e:  # noqa: BLE001 - fail closed on anything
            return Decision(False, f"the policy service could not be asked ({type(e).__name__}), so the call is denied")


def from_env() -> Authorizer:
    """OPENFGA_URL + OPENFGA_STORE_ID + OPENFGA_MODEL_ID, or a tuples file at LPA_TUPLES. Neither is an error."""
    url = os.environ.get("OPENFGA_URL")
    if url:
        store_id, model_id = os.environ.get("OPENFGA_STORE_ID"), os.environ.get("OPENFGA_MODEL_ID")
        if not store_id or not model_id:
            raise RuntimeError("OPENFGA_URL is set, so OPENFGA_STORE_ID and OPENFGA_MODEL_ID must be too")
        return OpenFGAAuthorizer(url, store_id, model_id)
    path = os.environ.get("LPA_TUPLES")
    if path:
        return LocalAuthorizer.from_file(path)
    raise RuntimeError("no policy configured: set OPENFGA_URL (with store and model ids) or LPA_TUPLES")
