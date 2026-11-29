"""Okta System Log -> usage rows, from the customer's own archive and from a daily read of the live log.

Okta keeps about 90 days of System Log. The replay needs a year, so the year comes from where the customer already
keeps it: log streaming or a SIEM export (S3, Splunk, Datadog, ...). Those store each System Log event as the same
JSON LogEvent that ``GET /api/v1/logs`` returns.

**import_files** reads such exports: JSON Lines (one event per line), a JSON array file, or either gzipped.
- **Kept:** ``eventType == "user.authentication.sso"`` with ``outcome.result == "SUCCESS"``, a ``published`` day
  before today (today is not over yet, so it is never written as a whole day), an actor with an Okta id, and a ``target[]`` entry of type ``AppInstance`` whose id
  is one of the watched apps. Everything else is counted by reason and skipped; a malformed line never stops the
  import, and an event's text is only ever read as data.
- **Mapping** is the Okta adapter's: person = ``actor.id``, app = the AppInstance id, day = the date part of
  ``published`` (Okta writes it in UTC). So imported rows join the grants the adapter reads (``okta:<app>:<person>``).
- **Idempotent:** rows that already exist are left alone, so re-importing a file, or files that overlap, changes
  nothing. One ``import`` receipt records the counts and each file's sha256 (the same files again: same receipt).
- **Gaps:** the replay reads a day with no sign-ins as a day nobody used the app, so a hole in the history looks
  like disuse. Both commands report ``longest_gap_days``: the longest run of days inside the stored history (every
  source, every app) with no usage row at all. Check it before trusting a replay; a hole between an archive and
  the live log shows up here.

**collect** reads the live log since the stored cursor (first run: the whole days of the 90 Okta keeps) up to
00:00 UTC today, through ``OktaAdapter.usage``, so only whole days are written. It maps the same way; which
events count is the adapter's ``usage`` rule. The rows and the receipt that holds the new cursor commit in one
transaction, so a run killed midway leaves the old cursor and the next run reads that span again; re-reading is
free because rows are idempotent. Each run re-reads the day before the cursor, for events Okta indexes late.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import re
import zlib
from collections import Counter
from collections.abc import Iterable, Iterator
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.engine import Connection, Engine

from lpa import store
from lpa.receipts import Chain, canonical

SYSTEM = {"user": "system", "agent": "lpa"}
SSO = "user.authentication.sso"
IMPORT_SUBJECT = "okta-syslog:import"
COLLECT_SUBJECT = "okta-syslog:collect"
LIVE_DAYS = 90                      # what Okta's System Log keeps
OVERLAP = timedelta(days=1)         # re-read before the cursor: Okta can index an event after its published time
_OKTA_ID = re.compile(r"^[A-Za-z0-9]{1,64}$")   # the adapter's id rule
_SUFFIXES = (".json", ".jsonl", ".ndjson", ".json.gz", ".jsonl.gz", ".ndjson.gz")


class ImportFailed(Exception):
    """Nothing importable was given (no files, no watched apps). Never caught and ignored."""


def parse_event(ev: Any, apps: frozenset[str], today: date) -> list[tuple[str, str, date]] | str:
    """The (person, app, day) rows one event counts as, else the skip reason."""
    if not isinstance(ev, dict):
        return "not_an_event"
    if ev.get("eventType") != SSO:
        return "other_event_type"
    outcome = ev.get("outcome")
    if not isinstance(outcome, dict) or outcome.get("result") != "SUCCESS":
        return "not_success"
    pub = ev.get("published")
    try:
        day = date.fromisoformat(pub[:10]) if isinstance(pub, str) else None
    except ValueError:
        day = None
    if day is None:
        return "published_bad"
    if day >= today:
        return "not_a_whole_day"
    actor = ev.get("actor")
    uid = actor.get("id") if isinstance(actor, dict) else None
    if not isinstance(uid, str) or not _OKTA_ID.match(uid):
        return "actor_bad"
    targets = ev.get("target")
    rows = sorted({(uid, t["id"], day) for t in (targets if isinstance(targets, list) else [])
                   if isinstance(t, dict) and t.get("type") == "AppInstance" and isinstance(t.get("id"), str)
                   and t["id"] in apps})
    return rows or "app_not_watched"


def _files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    return sorted(p for p in path.rglob("*") if p.is_file() and p.name.lower().endswith(_SUFFIXES))


def _sha256(f: Path) -> str:
    h = hashlib.sha256()
    with f.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _open(f: Path):
    opener = gzip.open if f.name.lower().endswith(".gz") else open
    return opener(f, "rt", encoding="utf-8-sig")     # utf-8-sig: a byte-order mark is not part of the data


def _events(f: Path, skipped: Counter) -> Iterator[Any]:
    """Every event in one file: a whole-file JSON array, else one JSON value per line (an array on a line is a
    batch of events). A bad line is one ``not_json``; a file that can't be read (or a gzip cut short) is counted
    once and its readable part kept."""
    try:
        with _open(f) as fh:
            head = fh.read(4096).lstrip()
        if head.startswith("["):
            try:
                with _open(f) as fh:
                    doc = json.load(fh)
                yield from doc
                return
            except json.JSONDecodeError:
                pass                                         # not one array: arrays per line, read below
        with _open(f) as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    doc = json.loads(line)
                except json.JSONDecodeError:
                    skipped["not_json"] += 1
                    continue
                if isinstance(doc, list):
                    yield from doc
                else:
                    yield doc
    except (OSError, EOFError, zlib.error, UnicodeDecodeError):
        skipped["file_unreadable"] += 1


def _insert_new(c: Connection, rows: Iterable[tuple[str, str, date]]) -> int:
    """Insert the rows that aren't there yet; returns how many were new."""
    rows = [dict(user=u, app=a, day=d) for u, a, d in rows]
    if not rows:
        return 0
    if c.dialect.name == "sqlite":
        from sqlalchemy.dialects.sqlite import insert
    elif c.dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    else:
        raise ImportFailed(f"usage import supports SQLite and Postgres, not {c.dialect.name}")
    before = c.execute(select(func.count()).select_from(store.usage)).scalar() or 0
    stmt = insert(store.usage).on_conflict_do_nothing(index_elements=["user", "app", "day"])
    for i in range(0, len(rows), 5000):
        c.execute(stmt, rows[i:i + 5000])
    return (c.execute(select(func.count()).select_from(store.usage)).scalar() or 0) - before


def longest_gap(c: Connection) -> int:
    """The longest run of days inside the stored history with no usage row at all (any app, any source)."""
    s = sorted({d if isinstance(d, date) else date.fromisoformat(str(d))
                for d in c.execute(select(store.usage.c.day).distinct()).scalars()})
    return max(((b - a).days - 1 for a, b in zip(s, s[1:])), default=0)


def _apps(apps: Iterable[str]) -> frozenset[str]:
    out = frozenset(a.strip() for a in apps if a.strip())
    if not out:
        raise ImportFailed("no watched apps: set OKTA_APPS (a comma list of app ids)")
    bad = sorted(a for a in out if not _OKTA_ID.match(a))
    if bad:
        raise ImportFailed(f"not Okta app ids: {bad}")
    return out


def import_files(eng: Engine, chain: Chain, path: str | Path, *, apps: Iterable[str],
                 today: date | None = None) -> dict[str, Any]:
    """Import every System Log export at ``path`` (a file, or every .json/.jsonl/.ndjson[.gz] under a directory)."""
    root, watched = Path(path), _apps(apps)
    today = today or datetime.now(timezone.utc).date()
    files = _files(root)
    if not files:
        raise ImportFailed(f"no System Log export files at {root}")
    skipped: Counter = Counter()
    read = kept = 0
    days: set[date] = set()
    shas = []
    with store.tx(eng) as c:
        written = 0
        for f in files:
            shas.append({"file": f.name if f == root else str(f.relative_to(root)), "sha256": _sha256(f)})
            rows: set[tuple[str, str, date]] = set()
            for ev in _events(f, skipped):
                read += 1
                r = parse_event(ev, watched, today)
                if isinstance(r, str):
                    skipped[r] += 1
                    continue
                kept += 1
                rows.update(r)
            days.update(d for _, _, d in rows)
            written += _insert_new(c, sorted(rows))
        stats = {"files": len(files), "events_read": read, "kept": kept, "rows_written": written,
                 "earliest_day": min(days).isoformat() if days else None,
                 "latest_day": max(days).isoformat() if days else None,
                 "longest_gap_days": longest_gap(c),
                 "skipped": sum(skipped.values()), "skipped_by_reason": dict(sorted(skipped.items()))}
        # the same files with nothing new written: the same receipt. New rows (say, a day that was still partial the
        # first time) get their own receipt, for that day's run.
        base = "okta-import:" + hashlib.sha256(canonical({"files": sorted(s["sha256"] for s in shas),
                                                          "apps": sorted(watched)})).hexdigest()
        R = store.receipts.c
        prior = c.execute(select(R.doc).where(R.idem.like(base + "%")).order_by(R.seq.desc()).limit(1)).scalar()
        if not written and prior is not None:
            rec = json.loads(prior)
        else:
            rec = chain.append("import", actor=SYSTEM, subject=IMPORT_SUBJECT, conn=c,
                               idem=base + (f":{today.isoformat()}:{written}" if prior is not None else ""),
                               data={**stats, "apps": sorted(watched), "file_sha256": shas})
    return {**stats, "receipt": rec["id"]}


def cursor(c: Connection) -> datetime | None:
    """Where the last committed collect run read up to, or None before the first run."""
    doc = c.execute(select(store.receipts.c.doc).where(store.receipts.c.kind == "import",
                                                       store.receipts.c.subject == COLLECT_SUBJECT)
                    .order_by(store.receipts.c.seq.desc()).limit(1)).scalar()
    return datetime.fromisoformat(json.loads(doc)["body"]["data"]["until"]) if doc else None


def collect(eng: Engine, chain: Chain, adapter: Any, *, now: datetime | None = None) -> dict[str, Any]:
    """Read the live System Log since the cursor through ``adapter.usage`` and write the rows, then the cursor."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("now must carry a timezone")
    def midnight(d: date) -> datetime:
        return datetime(d.year, d.month, d.day, tzinfo=timezone.utc)
    until = midnight(now.astimezone(timezone.utc).date())            # whole days only
    oldest = midnight((now - timedelta(days=LIVE_DAYS)).astimezone(timezone.utc).date() + timedelta(days=1))
    with eng.connect() as c:
        last = cursor(c)
    since = oldest if last is None else max(oldest, last - OVERLAP)
    rows = adapter.usage(since, until) if since < until else []
    days = {d for _, _, d in rows}
    with store.tx(eng) as c:
        written = _insert_new(c, rows)
        stats = {"since": since.isoformat(), "until": until.isoformat(), "rows_seen": len(rows),
                 "rows_written": written, "earliest_day": min(days).isoformat() if days else None,
                 "latest_day": max(days).isoformat() if days else None, "longest_gap_days": longest_gap(c)}
        rec = chain.append("import", actor=SYSTEM, subject=COLLECT_SUBJECT, idem=f"collect:{now.isoformat()}",
                           conn=c, data=stats)
    return {**stats, "receipt": rec["id"]}
