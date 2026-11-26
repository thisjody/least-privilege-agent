"""STUB (part G). Part D owns this module; drop this file at integration. Signature per DESIGN.md."""
from __future__ import annotations

from datetime import date

from sqlalchemy.engine import Connection

from lpa.models import Proposal


def candidates(c: Connection, *, today: date, app: str | None = None, permset: str | None = None,
               window_days: int = 90) -> list[Proposal]:
    raise NotImplementedError("rules.candidates is part D's; this is part G's stub")
