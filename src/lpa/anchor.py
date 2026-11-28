"""Anchors: copies of the record's head, kept where the key holder can add but not change or remove.

A signature proves who wrote the record and that nobody else changed it. It can't stop the key holder from
rewriting the whole chain and signing it again. An anchor closes that: from time to time the latest receipt's
``seq`` and ``id`` are written to storage the key holder doesn't control. A rewritten or shortened history no
longer matches its anchors, and ``check`` says where.

Targets:
- a directory: one file per anchor, created with O_EXCL and never overwritten (put write-once storage there);
- ``gs://bucket/prefix``: one object per anchor, created only if absent (``ifGenerationMatch=0``). Give the writer
  ``roles/storage.objectCreator`` and nothing more (it can't overwrite or delete), and give the bucket a retention
  policy. The bucket should belong to whoever checks the record (an auditor, the customer), not to us.

An anchor is named by its seq. Writing the same head twice is a no-op; a different id at an anchored seq is
refused with ``AnchorConflict``, which is itself evidence that the history changed.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from lpa.receipts import Chain, canonical

_GS = re.compile(r"gs://([a-z0-9][a-z0-9._-]{1,220})(?:/(.*))?")
_NAME = re.compile(r"(\d{12})\.json")


class AnchorConflict(Exception):
    pass


def head(chain: Chain) -> dict[str, Any] | None:
    """The latest receipt as an anchor: ``{seq, id, kid, at}``, or None for an empty record."""
    rs = chain.all()
    if not rs:
        return None
    r = rs[-1]
    return {"seq": r["body"]["seq"], "id": r["id"], "kid": r["kid"], "at": r["body"]["at"]}


def _name(seq: int) -> str:
    return f"{seq:012d}.json"


def _same(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return all(a.get(k) == b.get(k) for k in ("seq", "id", "kid"))


def write(target: str, anchor: dict[str, Any], *, token: str | None = None,
          client: httpx.Client | None = None) -> str:
    """Write one anchor to ``target``. Returns where it went. Raises AnchorConflict if that seq is already anchored
    to a different id."""
    doc = canonical(anchor)
    m = _GS.fullmatch(target)
    if m is None:
        d = Path(target)
        d.mkdir(parents=True, exist_ok=True)
        p = d / _name(anchor["seq"])
        try:
            fd = os.open(os.fspath(p), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileExistsError:
            if not _same(json.loads(p.read_bytes()), anchor):
                raise AnchorConflict(f"seq {anchor['seq']} is already anchored to a different receipt") from None
            return str(p)
        with os.fdopen(fd, "wb") as f:
            f.write(doc)
            f.flush()
            os.fsync(f.fileno())
        return str(p)
    if not token:
        raise RuntimeError("writing to gs:// needs an access token (LPA_ANCHOR_TOKEN)")
    bucket, prefix = m.group(1), (m.group(2) or "").strip("/")
    name = f"{prefix}/{_name(anchor['seq'])}" if prefix else _name(anchor["seq"])
    h = client or httpx.Client(timeout=10.0, trust_env=False)
    auth = {"Authorization": f"Bearer {token}"}
    r = h.post(f"https://storage.googleapis.com/upload/storage/v1/b/{bucket}/o",
               params={"uploadType": "media", "name": name, "ifGenerationMatch": "0"},
               content=doc, headers={**auth, "Content-Type": "application/json"})
    if r.status_code == 412:   # already there: fine if it's the same head, evidence of a rewrite if not
        g = h.get(f"https://storage.googleapis.com/storage/v1/b/{bucket}/o/{quote(name, safe='')}",
                  params={"alt": "media"}, headers=auth)
        g.raise_for_status()
        if not _same(g.json(), anchor):
            raise AnchorConflict(f"seq {anchor['seq']} is already anchored to a different receipt")
    else:
        r.raise_for_status()
    return f"gs://{bucket}/{name}"


def load_dir(path: str | os.PathLike) -> list[dict[str, Any]]:
    """Every anchor in a directory (for example one downloaded from the bucket), in seq order."""
    out = []
    for p in sorted(Path(path).iterdir()):
        if _NAME.fullmatch(p.name):
            a = json.loads(p.read_bytes())
            if not isinstance(a, dict) or a.get("seq") != int(p.name[:12]):
                raise ValueError(f"{p.name} is not an anchor for its own seq")
            out.append(a)
    return out


def check(receipts: list[dict[str, Any]], anchors: list[dict[str, Any]]) -> list[str]:
    """Every way the record disagrees with its anchors. Empty means each anchored receipt is still there,
    unchanged, signed by the same key."""
    problems = []
    for a in anchors:
        seq = a.get("seq")
        if not isinstance(seq, int) or seq < 0:
            problems.append(f"an anchor has no valid seq: {a!r}")
        elif seq >= len(receipts):
            problems.append(f"anchor for #{seq}: the record ends at #{len(receipts) - 1}, so receipts were removed")
        elif receipts[seq].get("id") != a.get("id"):
            problems.append(f"#{seq}: differs from its anchor of {a.get('at')}, so the history was rewritten")
        elif receipts[seq].get("kid") != a.get("kid"):
            problems.append(f"#{seq}: signed by key {receipts[seq].get('kid')}, but anchored under {a.get('kid')}")
    return problems
