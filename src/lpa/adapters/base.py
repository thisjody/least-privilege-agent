"""What apply needs from a system that holds grants: look, remove one, restore one, ask whether one exists.

Every prior dict carries ``present: bool`` (did the grant exist when it was read), plus whatever else the adapter
needs to put it back exactly. apply stores the prior it read BEFORE the change, so a lost response or a crash
between the change and its record never costs undo the information it needs.
"""
from __future__ import annotations

from typing import Protocol, runtime_checkable

from lpa.models import Grant


class Crash(BaseException):
    """A simulated process death at a named point (tests only). A BaseException, so no handler swallows it."""


class AdapterError(Exception):
    """The call failed and the change may or may not have happened. Ask ``exists`` to find out."""


@runtime_checkable
class Adapter(Protocol):
    def snapshot(self, grant: Grant) -> dict:
        """The grant as it is now, in the shape ``restore`` takes. Changes nothing."""
        ...

    def remove(self, grant: Grant) -> dict:
        """Remove the grant and return its prior. Idempotent: an absent grant returns the same shape with
        ``present: False, already: True``."""
        ...

    def restore(self, grant: Grant, prior: dict) -> None:
        """Put back exactly what ``prior`` describes. Idempotent; a no-op when ``prior["present"]`` is false."""
        ...

    def exists(self, grant: Grant) -> bool:
        ...
