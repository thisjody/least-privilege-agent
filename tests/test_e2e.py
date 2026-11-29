"""The demo path, end to end, with every real part and no stand-ins except the fake org:
seed -> agent proposes through the gate -> decide -> auto applies -> an approver answers a card in the dashboard ->
undo an auto class (its template's auto turns off) -> the agent is refused outside its own permission set ->
the exported record verifies offline."""
import json
import re
from datetime import date

import pytest
from click.testing import CliRunner
from sqlalchemy import select
from starlette.testclient import TestClient

from lpa import apply, cli, decide, receipts, seed, store
from lpa.adapters.fake import FakeOrg
from lpa.agent import tools
from lpa.policy.authz import LocalAuthorizer, StorePeople

TODAY = date(2026, 11, 26)


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    d = tmp_path_factory.mktemp("e2e")
    eng = store.connect(f"sqlite:///{d}/e2e.db")
    chain = receipts.Chain(eng, receipts.Signer.generate())
    counts = seed.seed(eng, seed=7, today=TODAY, n_grants=12000)
    rows = [r.split() for r in cli.policy_tuples(eng, user="admin", withhold=("netsuite",))]
    cli.give_person_access(eng, user="admin", today=TODAY)     # admin's own access, in the fake org
    authz = LocalAuthorizer([tuple(r) for r in rows], StorePeople(eng))
    return dict(eng=eng, chain=chain, authz=authz, org=FakeOrg(eng), counts=counts, dir=d)


def classes(eng):
    with eng.connect() as c:
        return {r["id"]: dict(r) for r in c.execute(select(store.classes)).mappings()}


def test_demo_path(world, monkeypatch):
    eng, chain, authz, org = world["eng"], world["chain"], world["authz"], world["org"]

    # 1. the agent proposes, every call through the gate
    p = tools.propose_all(eng, chain, user="admin", today=TODAY, authz=authz)
    assert p["errors"] == 0 and p["classes"] >= 10 and p["proposed"] > 5000
    assert p["denied"] >= 1      # netsuite is outside the agent's own permission set

    # 2. decide: some classes go automatically, the rest are cards across severities
    out = decide.decide(eng, chain, today=TODAY)
    autos = [d for d in out if d.route == "auto"]
    cards = [d for d in out if d.route == "card"]
    assert autos and cards and len({d.severity for d in cards}) >= 2

    # 3. auto applies what the templates trust; nothing from a card is touched
    before = {g for g, in eng.connect().execute(select(store.grants.c.id).where(store.grants.c.present == False))}  # noqa: E712
    assert not before
    r = apply.run_auto(eng, chain, org, today=TODAY)
    st = classes(eng)
    removed = {g for g, in eng.connect().execute(select(store.grants.c.id).where(store.grants.c.present == False))}  # noqa: E712
    card_grants = {g for d in cards for g in d.grant_ids}
    assert removed and not (removed & card_grants)

    # 4. the approver answers one card in the dashboard (the real apply module behind it)
    card = next(d for d in cards if d.severity != "HIGH")
    with eng.connect() as c:
        approver = store.get_template(c, card.key.permset).approver
    monkeypatch.setenv("LPA_DEV_USER", approver)
    from lpa.web.app import create_app
    web = TestClient(create_app(eng, chain, org, today=TODAY), base_url="http://localhost")
    page = web.get("/cards")
    assert page.status_code == 200 and "History:" in page.text
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    h = classes(eng)[card.key.id()]["evidence_hash"]
    resp = web.post("/cards/answer", data={"csrf": csrf, "class_id": card.key.id(), "answer": "approved",
                                           "evidence_hash": h}, follow_redirects=False)
    assert resp.status_code == 303
    assert classes(eng)[card.key.id()]["state"] == "approved"
    with eng.connect() as c:
        gone = {g for g, in c.execute(select(store.grants.c.id).where(store.grants.c.present == False))}  # noqa: E712
    assert set(card.grant_ids) <= gone

    # 5. undo an auto class: everything comes back, and its template stops going automatically
    a = next(d for d in autos if classes(eng)[d.key.id()]["state"] == "applied")
    u = apply.undo(eng, chain, org, class_id=a.key.id(), by="it.lead")
    assert u.get("ok", True) is not False
    with eng.connect() as c:
        back = c.execute(select(store.grants.c.present).where(store.grants.c.id.in_(a.grant_ids))).scalars().all()
        assert all(back)
        assert store.get_template(c, a.key.permset).auto is False

    # 6. the agent tries an app outside its own permission set: refused, and the refusal is on the record
    with eng.connect() as c:
        payroll = c.execute(select(store.grants.c.permset).where(store.grants.c.app == "netsuite")).scalar()
    assert payroll, "the seed has a netsuite app"
    n0 = chain.count()
    ctx = tools.Ctx(eng, chain, authz, "admin", TODAY)
    res = tools.call(ctx, "propose_cut", app="netsuite", permset=payroll, reason="unused")
    assert "denied" in res
    last = chain.all()[-1]["body"]
    assert chain.count() == n0 + 1 and last["kind"] == "call" and last["data"].get("allowed") is False

    # 7. export the record and verify it offline with only the public key
    rec = world["dir"] / "record.jsonl"
    with open(rec, "w") as f:
        for x in chain.all():
            f.write(receipts.canonical(x).decode() + "\n")
    (world["dir"] / "pub.pem").write_bytes(chain.signer.public_pem())
    res = CliRunner().invoke(cli.main, ["verify", str(rec), str(world["dir"] / "pub.pem")])
    assert res.exit_code == 0, res.output
    kinds = {json.loads(line)["body"]["kind"] for line in open(rec)}
    assert {"call", "propose", "decide", "apply_intent", "apply_done", "approve", "undo_intent", "undo_done",
            "template_edit"} <= kinds
