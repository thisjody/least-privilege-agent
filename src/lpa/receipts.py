"""Signed, hash-chained receipts. Plain JSON + Ed25519; verifiable offline with only the public key.

A receipt is ``{"body": {...}, "id": <hex sha256 of canonical(body)>, "sig": <b64 Ed25519 over the id bytes>,
"kid": <hex key id>}``. ``body`` holds ``v, seq, prev, at, kind, actor, subject, data``; ``prev`` is the previous
receipt's id (``None`` for seq 0), so changing, dropping or reordering any receipt breaks every later one.

Appends are serialized by the database: ``seq`` is the primary key and the next value is read and written in one
transaction, so two writers can't both take the same slot. ``idem`` makes an append idempotent: a second append
with the same key returns the first receipt instead of writing a new one (this is how apply-by-receipt-id is safe
to retry after a crash).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from sqlalchemy import func, insert, select
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import IntegrityError

from lpa import store

KINDS = (
    "call",            # one tool call through the gateway: allowed or denied, by whom, on whose behalf
    "propose",         # the agent proposed removing a grant, citing evidence
    "decide",          # a class routed auto or card, with its replay line
    "approve",         # an approver's answer on a card (approved / approved_except / rejected) bound to evidence
    "apply_intent",    # about to remove a grant (written BEFORE the change)
    "apply_done",      # the change happened (or was already so)
    "undo_intent",
    "undo_done",
    "template_edit",   # a template changed (including auto switched off by an undo)
    "denied",          # something the system refused to do (e.g. over a daily cap, no evidence match)
    "import",          # usage history loaded (an archive import or a daily System Log read): counts, file hashes
)


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def key_id(pk: Ed25519PublicKey) -> str:
    raw = pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


class Signer:
    def __init__(self, sk: Ed25519PrivateKey):
        if not isinstance(sk, Ed25519PrivateKey):
            raise ValueError("receipts are signed with Ed25519 only")
        self._sk = sk
        self.public_key = sk.public_key()
        self.kid = key_id(self.public_key)

    @classmethod
    def generate(cls) -> "Signer":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_file(cls, path: str | os.PathLike) -> "Signer":
        p = Path(path)
        if os.name == "posix" and stat.S_IMODE(os.stat(p).st_mode) & 0o077:
            raise PermissionError(f"key file {p} is readable by group/others; chmod 600 it")
        sk = serialization.load_pem_private_key(p.read_bytes(), password=None)
        return cls(sk)  # type: ignore[arg-type]

    @classmethod
    def load_or_create(cls, path: str | os.PathLike) -> "Signer":
        p = Path(path)
        if p.exists():
            return cls.from_file(p)
        s = cls.generate()
        data = s._sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption())
        fd = os.open(os.fspath(p), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        return s

    def public_pem(self) -> bytes:
        return self.public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def sign(self, body: dict[str, Any]) -> dict[str, Any]:
        rid = hashlib.sha256(canonical(body)).hexdigest()
        sig = base64.b64encode(self._sk.sign(bytes.fromhex(rid))).decode()
        return {"body": body, "id": rid, "sig": sig, "kid": self.kid}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass
class Chain:
    eng: Engine
    signer: Signer
    clock: Callable[[], str] = _now

    def append(self, kind: str, *, actor: dict[str, str], subject: str, data: dict[str, Any],
               idem: str | None = None, conn: Connection | None = None) -> dict[str, Any]:
        """Write one receipt. With ``conn``, it joins the caller's transaction (so the receipt and the state change
        it records commit together or not at all)."""
        if kind not in KINDS:
            raise ValueError(f"unknown receipt kind {kind!r}")
        if conn is not None:
            return self._append(conn, kind, actor, subject, data, idem)
        for _ in range(20):
            try:
                with store.tx(self.eng) as c:   # the last seq is read under the write lock
                    return self._append(c, kind, actor, subject, data, idem)
            except IntegrityError:
                continue   # lost the seq race to another writer, or the idem key just landed; retry reads it
        raise RuntimeError("could not append a receipt after 20 attempts")

    def _append(self, c: Connection, kind: str, actor: dict[str, str], subject: str, data: dict[str, Any],
                idem: str | None) -> dict[str, Any]:
        if idem is not None:
            prior = c.execute(select(store.receipts.c.doc).where(store.receipts.c.idem == idem)).scalar()
            if prior is not None:
                return json.loads(prior)
        last = c.execute(select(store.receipts.c.seq, store.receipts.c.id)
                         .order_by(store.receipts.c.seq.desc()).limit(1)).first()
        seq, prev = (last[0] + 1, last[1]) if last else (0, None)
        body = {"v": 1, "seq": seq, "prev": prev, "at": self.clock(), "kind": kind, "actor": dict(actor),
                "subject": subject, "data": data}
        r = self.signer.sign(body)
        c.execute(insert(store.receipts), [dict(seq=seq, id=r["id"], idem=idem, kind=kind, subject=subject,
                                                doc=canonical(r).decode())])
        return r

    def get(self, rid: str, conn: Connection | None = None) -> dict[str, Any] | None:
        q = select(store.receipts.c.doc).where(store.receipts.c.id == rid)
        if conn is not None:
            d = conn.execute(q).scalar()
        else:
            with self.eng.connect() as c:
                d = c.execute(q).scalar()
        return json.loads(d) if d else None

    def all(self) -> list[dict[str, Any]]:
        with self.eng.connect() as c:
            return [json.loads(d) for d in c.execute(select(store.receipts.c.doc).order_by(store.receipts.c.seq)).scalars()]

    def since(self, seq: int) -> list[dict[str, Any]]:
        """The receipts from ``seq`` on, in order."""
        with self.eng.connect() as c:
            return [json.loads(d) for d in c.execute(select(store.receipts.c.doc).where(store.receipts.c.seq >= seq)
                                                     .order_by(store.receipts.c.seq)).scalars()]

    def latest(self, n: int) -> list[dict[str, Any]]:
        """The last ``n`` receipts, newest first."""
        with self.eng.connect() as c:
            return [json.loads(d) for d in c.execute(select(store.receipts.c.doc)
                                                     .order_by(store.receipts.c.seq.desc()).limit(n)).scalars()]

    def count(self) -> int:
        with self.eng.connect() as c:
            return c.execute(select(func.count()).select_from(store.receipts)).scalar() or 0


def load_public_key(pem: bytes) -> Ed25519PublicKey:
    pk = serialization.load_pem_public_key(pem)
    if not isinstance(pk, Ed25519PublicKey):
        raise ValueError("not an Ed25519 public key")
    return pk


def verify(receipts: list[dict[str, Any]], pk: Ed25519PublicKey, *, start: int = 0,
           prev: str | None = None) -> list[str]:
    """Every problem with a chain, in order. Empty means it verifies: ids match bodies, every signature is good,
    seq runs 0..n-1 with no gap, and each prev is the id before it. With ``start`` and ``prev`` it checks a later
    stretch of the chain: the receipts from seq ``start`` on, the first linking to ``prev``."""
    problems: list[str] = []
    kid = key_id(pk)
    for i, r in enumerate(receipts, start):
        body = r.get("body")
        if not isinstance(body, dict):
            problems.append(f"#{i}: no body")
            prev = r.get("id")
            continue
        want = hashlib.sha256(canonical(body)).hexdigest()
        if r.get("id") != want:
            problems.append(f"#{i}: id does not match its body")
        if r.get("kid") != kid:
            problems.append(f"#{i}: signed by key {r.get('kid')}, not {kid}")
        try:
            pk.verify(base64.b64decode(r.get("sig", "")), bytes.fromhex(want))
        except (InvalidSignature, ValueError, TypeError):
            problems.append(f"#{i}: bad signature")
        if body.get("seq") != i:
            problems.append(f"#{i}: seq is {body.get('seq')}, expected {i}")
        if body.get("prev") != prev:
            problems.append(f"#{i}: prev does not match the receipt before it")
        prev = want
    return problems
