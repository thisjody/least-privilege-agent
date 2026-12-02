"""flaws.cloud CloudTrail -> users, grants and usage. Slimmed from the ok2 importer (same mapping rules).

Input: every ``*.json.gz`` under ``raw_dir`` (recursive, sorted), each a gzipped ``{"Records": [...]}`` chunk.
- **Kept:** records with no ``errorCode`` whose ``userIdentity.type`` is IAMUser, AssumedRole or Root. The rest
  are dropped and counted by reason.
- **User:** ``userIdentity.arn``; an AssumedRole's session name is stripped (``.../assumed-role/<role>``).
  Root -> break_glass, AssumedRole -> service, IAMUser -> employee. Everyone is active; no department is mapped.
- **Grant:** one per (principal, eventSource, eventName): app = eventSource, permset = eventName, granted on the
  first day it was seen. Privilege by action: IAM/STS/Organizations/KMS and destructive actions -> admin,
  changing actions -> write, everything else -> read.
- **Usage:** one row per (principal, eventSource, UTC day of eventTime).
"""
from __future__ import annotations

import gzip
import hashlib
import json
import re
import zlib
from collections import Counter
from datetime import date, datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from sqlalchemy.engine import Engine

from lpa import store
from lpa.models import Grant, User

KIND_OF_TYPE = {"Root": "break_glass", "AssumedRole": "service", "IAMUser": "employee"}
SERVICE_ADMIN = ("iam.*", "sts.*", "organizations.*", "kms.*")
ADMIN_ACTIONS = ("Delete*", "Attach*", "Detach*", "Put*Policy", "Disable*", "Stop*", "Terminate*")
WRITE_ACTIONS = ("Create*", "Put*", "Update*", "Modify*", "Tag*", "Untag*", "Start*", "Run*")
# Identity types named in skip reasons as themselves; anything else counts as "other" (the value is data).
_KNOWN_DROPPED_TYPES = frozenset({"AWSService", "AWSAccount", "Anonymous", "anonymous", "Unknown", "FederatedUser",
                                  "SAMLUser", "WebIdentityUser", "IdentityCenterUser", "Directory"})
_ASSUMED = re.compile(r"^(arn:aws[a-z-]*:sts::\d{12}:assumed-role/[^/]+)/[^/]+$")
_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")


class ImportFailed(Exception):
    """The raw data can't be imported as described above. Never caught and ignored."""


def privilege(event_source: str, event_name: str) -> str:
    if any(fnmatchcase(event_source, p) for p in SERVICE_ADMIN) or any(fnmatchcase(event_name, p)
                                                                      for p in ADMIN_ACTIONS):
        return "admin"
    return "write" if any(fnmatchcase(event_name, p) for p in WRITE_ACTIONS) else "read"


def event_day(value: Any) -> date | None:
    if not isinstance(value, str) or not _TIME.match(value):
        return None
    try:
        return datetime.strptime(value[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).date()
    except ValueError:
        return None


def principal_of(identity: Any) -> tuple[str, str] | str:
    """``(principal id, user kind)`` for a kept identity, else the skip reason."""
    if not isinstance(identity, dict) or not isinstance(identity.get("type"), str) or not identity["type"]:
        return "identity_missing"
    t = identity["type"]
    if t not in KIND_OF_TYPE:
        return f"identity_type:{t if t in _KNOWN_DROPPED_TYPES else 'other'}"
    arn = identity.get("arn")
    if not isinstance(arn, str) or not arn:
        return "arn_missing"
    if t == "AssumedRole":
        m = _ASSUMED.match(arn)
        if m is None:
            return "arn_malformed"
        arn = m.group(1)
    elif not arn.startswith("arn:aws"):
        return "arn_malformed"
    return arn, KIND_OF_TYPE[t]


def parse_record(rec: Any) -> tuple[str, str, str, str, date] | str:
    """``(principal, kind, eventSource, eventName, day)`` for a kept record, else the skip reason."""
    if not isinstance(rec, dict):
        return "not_a_record"
    day = event_day(rec.get("eventTime"))
    if day is None:
        return "event_time_bad"
    if rec.get("errorCode") is not None:
        return "error_code"
    p = principal_of(rec.get("userIdentity"))
    if isinstance(p, str):
        return p
    src, name = rec.get("eventSource"), rec.get("eventName")
    if not isinstance(src, str) or not src:
        return "event_source_missing"
    if not isinstance(name, str) or not name:
        return "event_name_missing"
    return p[0], p[1], src, name, day


def _records(f: Path, raw: Path) -> list[Any]:
    try:
        with gzip.open(f, "rt", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, EOFError, zlib.error, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ImportFailed(f"{f.relative_to(raw)}: not a gzipped CloudTrail chunk ({e})") from e
    if not isinstance(doc, dict) or set(doc) != {"Records"} or not isinstance(doc["Records"], list):
        raise ImportFailed(f"{f.relative_to(raw)}: a chunk must be exactly {{\"Records\": [...]}}")
    return doc["Records"]


def import_into(eng: Engine, raw_dir: str | Path) -> dict[str, Any]:
    """Read every chunk under ``raw_dir`` and write users, grants and usage in one transaction. Returns counts."""
    raw = Path(raw_dir)
    files = sorted(p for p in raw.rglob("*.json.gz") if p.is_file())
    if not files:
        raise ImportFailed(f"no *.json.gz CloudTrail chunks under {raw}")
    kinds: dict[str, str] = {}
    first_seen: dict[tuple[str, str, str], date] = {}
    used: set[tuple[str, str, date]] = set()
    skipped: Counter = Counter()
    total = 0
    for f in files:
        for rec in _records(f, raw):
            total += 1
            r = parse_record(rec)
            if isinstance(r, str):
                skipped[r] += 1
                continue
            pid, kind, src, name, day = r
            if kinds.setdefault(pid, kind) != kind:
                raise ImportFailed(f"principal {pid!r} appears as both {kinds[pid]} and {kind}")
            k = (pid, src, name)
            first_seen[k] = min(first_seen.get(k, day), day)
            used.add((pid, src, day))
    users = [User(pid, kind, "unmapped", True) for pid, kind in sorted(kinds.items())]  # type: ignore[arg-type]
    grants = [Grant("ct-" + hashlib.sha256("|".join(k).encode()).hexdigest()[:16], k[0], k[1], k[2],
                    privilege(k[1], k[2]), granted_on=d)  # type: ignore[arg-type]
              for k, d in sorted(first_seen.items())]
    with store.tx(eng) as c:
        store.put_users(c, users)
        store.put_grants(c, grants)
        store.put_usage(c, sorted(used))
        # CloudTrail logs every call: a day the chunks hold records for was read in full, for every service seen
        store.put_coverage(c, {g.app for g in grants}, {d for _, _, d in used})
    return {"files": len(files), "records": total, "kept": total - sum(skipped.values()),
            "skipped": sum(skipped.values()), "skipped_by_reason": dict(sorted(skipped.items())),
            "users": len(users), "grants": len(grants), "usage_days": len(used)}
