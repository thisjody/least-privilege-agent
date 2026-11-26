"""A small org for the apply tests: grants, two templates and five decided classes, written straight into the
store tables (part D's decide is not needed to test apply)."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import update

from lpa import store
from lpa.adapters.fake import FakeOrg
from lpa.models import Grant, Template
from lpa.receipts import Chain, Signer

TEMPLATES = {
    "P1": Template("P1", approver="ann", auto=True, threshold=0.05, ceiling="MED", daily_cap=3),
    "P2": Template("P2", approver="bob", auto=False, threshold=0.0, ceiling="LOW", daily_cap=500),
}


@dataclass(frozen=True)
class Spec:
    cid: str
    severity: str
    gids: tuple[str, ...]
    k: int
    n: int
    route: str


SPECS = [
    Spec("app1|P1|unused", "LOW", ("a1", "a2", "a3", "a4"), 0, 20, "auto"),
    Spec("app2|P1|inactive_user", "MED", ("b1", "b2"), 0, 10, "auto"),
    Spec("app3|P1|unused", "HIGH", ("h1", "h2"), 0, 10, "auto"),      # routed auto once, but HIGH never goes
    Spec("app1|P2|unused", "MED", ("c1", "c2", "c3"), 1, 10, "card"),
    Spec("app2|P1|contractor_ended", "LOW", ("d1", "d2"), 2, 10, "card"),
]
PRIV = {"LOW": "read", "MED": "write", "HIGH": "admin"}


@dataclass
class World:
    eng: object
    chain: Chain
    org: FakeOrg


def build(tmp_path: Path, templates: dict[str, Template] = TEMPLATES, specs: list[Spec] = SPECS) -> World:
    eng = store.connect(f"sqlite:///{tmp_path}/x.db")
    chain = Chain(eng, Signer.generate())
    with store.tx(eng) as c:
        for t in templates.values():
            store.put_template(c, t)
        for s in specs:
            app, ps, _ = s.cid.split("|")
            store.put_grants(c, [Grant(id=g, user=f"u-{g}", app=app, permset=ps, privilege=PRIV[s.severity])
                                 for g in s.gids])
            c.execute(store.classes.insert().values(
                id=s.cid, severity=s.severity, grant_ids=json.dumps(list(s.gids)), replay_k=s.k, replay_n=s.n,
                days_seen=365, route=s.route, why="test", state="pending", evidence_hash=f"h0-{s.cid}"))
    return World(eng, chain, FakeOrg(eng))


def set_hash(eng, cid: str, h: str) -> None:
    with store.tx(eng) as c:
        c.execute(update(store.classes).where(store.classes.c.id == cid).values(evidence_hash=h))


def class_row(eng, cid: str) -> dict:
    with eng.connect() as c:
        return dict(c.execute(store.classes.select().where(store.classes.c.id == cid)).mappings().one())


def present(eng) -> dict[str, bool]:
    with eng.connect() as c:
        return {r.id: bool(r.present) for r in c.execute(store.grants.select())}


def by_kind(chain: Chain, kind: str) -> list[dict]:
    return [r for r in chain.all() if r["body"]["kind"] == kind]
