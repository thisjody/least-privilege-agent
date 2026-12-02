"""The nouns. Plain frozen dataclasses; storage maps them to rows (store.py)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import date
from collections.abc import Iterable
from typing import Any, Literal

Severity = Literal["LOW", "MED", "HIGH"]
SEVERITY_ORDER: dict[str, int] = {"LOW": 0, "MED": 1, "HIGH": 2}
UserKind = Literal["employee", "contractor", "service", "break_glass"]
Via = Literal["DIRECT", "GROUP"]
Privilege = Literal["read", "write", "admin"]

# Why a grant is proposed for removal. One reason per proposal; the class key carries it.
REASONS = ("unused", "inactive_user", "contractor_ended")


@dataclass(frozen=True)
class User:
    id: str
    kind: UserKind
    department: str
    active: bool = True
    manager: str | None = None


@dataclass(frozen=True)
class Grant:
    """One user's access to one app through one permission set."""
    id: str
    user: str
    app: str
    permset: str
    privilege: Privilege
    via: Via = "DIRECT"
    group: str | None = None
    granted_on: date | None = None


@dataclass(frozen=True)
class Proposal:
    """The agent's suggestion to remove one grant, with the evidence it cites."""
    grant_id: str
    reason: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ClassKey:
    app: str
    permset: str
    reason: str

    def id(self) -> str:
        return f"{self.app}|{self.permset}|{self.reason}"

    @classmethod
    def parse(cls, s: str) -> "ClassKey":
        """A class row id is the key's id, plus ``#N`` for the Nth batch of the same key (a later batch holds grants
        that became candidates after an earlier batch was answered)."""
        a, p, r = s.split("#", 1)[0].split("|")
        return cls(a, p, r)


# A template's approver is one person (their Okta login) or an Okta group, written ``group:<name>``.
GROUP = "group:"


def approver_group(approver: str) -> str | None:
    """The Okta group a template names as its approver, or None if it names one person."""
    a = approver.strip()
    return a[len(GROUP):] or None if a.startswith(GROUP) else None


def in_group(approver: str, groups: Iterable[str]) -> bool:
    """Whether the person's groups include the group this approver names. Group names match exactly, so ``groups``
    must hold only groups made in Okta: with Okta sign-in, before every change the dashboard takes them from
    Okta, keeping only ``OKTA_GROUP`` (``OktaAdapter.person_now``); the sign-in's ``groups`` claim only decides which
    buttons show. With ``LPA_DEV_USER`` they are ``LPA_DEV_GROUPS``."""
    g = approver_group(approver)
    return g is not None and any(isinstance(x, str) and x == g for x in groups)


@dataclass(frozen=True)
class Template:
    """Per permission set: who approves, and when a class may go without asking. ``approver`` is a person's Okta
    login, or ``group:<name>`` for anyone in that Okta group."""
    permset: str
    approver: str
    auto: bool = False
    threshold: float = 0.0          # max replay break rate (k/n) a class may have and still go automatically
    ceiling: Severity = "LOW"       # max severity that may go automatically (HIGH never does)
    daily_cap: int = 500            # max grants removed automatically per day for this permission set


@dataclass(frozen=True)
class Replay:
    """'k of n past cases would have broken'. A past case is one grant at one past monthly cut where the same rule
    would have removed it (a grant can be a case at several cuts); k of them were used again within the horizon."""
    k: int
    n: int
    days_seen: int                  # how many days of history the replay could see

    @property
    def rate(self) -> float:
        return self.k / self.n if self.n else 1.0   # no history is never evidence of safety


@dataclass(frozen=True)
class DecidedClass:
    key: ClassKey
    severity: Severity
    grant_ids: tuple[str, ...]
    replay: Replay
    route: Literal["auto", "card"]
    why: str                        # one plain sentence: why it routed where it did
    cid: str = ""                   # the classes row id (key id, or key id + "#N" for a later batch)
    provisioning: bool = False      # the app pushes deprovisioning: always a card, with a warning


def to_dict(obj: Any) -> dict[str, Any]:
    d = asdict(obj)
    for k, v in list(d.items()):
        if isinstance(v, date):
            d[k] = v.isoformat()
    return d
