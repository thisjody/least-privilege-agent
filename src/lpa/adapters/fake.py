"""FakeOrg: a faithful fake of the parts of Okta's semantics apply depends on, over ``grants.present``.

- remove and restore are idempotent (removing an absent grant is not an error, re-adding a present one is a no-op);
- a lost response: the change commits, then the caller gets an error and never hears that it worked.

Fault hooks, each ``None``, an int n (fire on the n-th call from now, once), or ``callable(op, grant) -> bool``:
- ``crash_before``: the process dies before the change (raises ``Crash``; nothing committed);
- ``lose_response``: the change commits, then the caller gets ``AdapterError``;
- ``crash_after``: the change commits, then the process dies (raises ``Crash``).
``op`` is ``"remove"`` or ``"restore"``. ``effective`` counts changes that really happened, per (op, grant id).
"""
from __future__ import annotations

from collections import Counter
from typing import Callable, Union

from sqlalchemy import select, update
from sqlalchemy.engine import Connection, Engine

from lpa import store
from lpa.adapters.base import AdapterError, Crash
from lpa.models import Grant

Hook = Union[None, int, Callable[[str, Grant], bool]]


class FakeOrg:
    def __init__(self, eng: Engine) -> None:
        self.eng = eng
        self.crash_before: Hook = None
        self.lose_response: Hook = None
        self.crash_after: Hook = None
        self.calls: Counter = Counter()        # op -> calls made
        self.effective: Counter = Counter()    # (op, grant id) -> changes that really happened

    def disarm(self) -> None:
        self.crash_before = self.lose_response = self.crash_after = None

    def _fire(self, name: str, op: str, grant: Grant) -> bool:
        h = getattr(self, name)
        if h is None:
            return False
        if callable(h):
            return bool(h(op, grant))
        if h <= 1:
            setattr(self, name, None)
            return True
        setattr(self, name, h - 1)
        return False

    @staticmethod
    def _present(c: Connection, gid: str) -> bool:
        p = c.execute(select(store.grants.c.present).where(store.grants.c.id == gid)).scalar()
        if p is None:
            raise AdapterError(f"no grant {gid} in this org")
        return bool(p)

    def snapshot(self, grant: Grant) -> dict:
        with self.eng.connect() as c:
            return {"present": self._present(c, grant.id)}

    def exists(self, grant: Grant) -> bool:
        return self.snapshot(grant)["present"]

    def remove(self, grant: Grant) -> dict:
        return self._set(grant, "remove", False)

    def restore(self, grant: Grant, prior: dict) -> None:
        if prior.get("present"):
            self._set(grant, "restore", True)

    def _set(self, grant: Grant, op: str, to: bool) -> dict:
        self.calls[op] += 1
        if self._fire("crash_before", op, grant):
            raise Crash(f"crash before {op} {grant.id}")
        with self.eng.begin() as c:
            was = self._present(c, grant.id)
            if was != to:
                c.execute(update(store.grants).where(store.grants.c.id == grant.id).values(present=to))
        if was != to:
            self.effective[(op, grant.id)] += 1
        if self._fire("lose_response", op, grant):
            raise AdapterError(f"lost the response to {op} {grant.id} (the change was made)")
        if self._fire("crash_after", op, grant):
            raise Crash(f"crash after {op} {grant.id}")
        return {"present": was} if was != to else {"present": was, "already": True}
