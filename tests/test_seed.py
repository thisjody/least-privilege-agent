"""The synthetic org lands near the demo shape, is deterministic, and carries the mess that makes replay matter."""
import hashlib
from collections import Counter
from datetime import date

import pytest
from sqlalchemy import select

from lpa import decide, rules, seed, store
from lpa.receipts import Chain, Signer

TODAY = date(2026, 11, 2)


def propose_all(eng, today):
    with store.tx(eng) as c:
        props = rules.candidates(c, today=today)
        for p in props:
            store.put_proposal(c, p, None)
    return props


@pytest.fixture(scope="module")
def org(tmp_path_factory):
    eng = store.connect(f"sqlite:///{tmp_path_factory.mktemp('seed')}/x.db")
    counts = seed.seed(eng, today=TODAY)
    props = propose_all(eng, TODAY)
    decided = decide.decide(eng, Chain(eng, Signer.generate()), today=TODAY)
    return eng, counts, props, {d.key.id(): d for d in decided}


def test_demo_shape(org):
    _, counts, props, decided = org
    assert 11_000 <= counts["grants"] <= 13_000
    assert 9_000 <= len(props) <= 10_500
    assert 12 <= len(decided) <= 16
    auto = [d for d in decided.values() if d.route == "auto"]
    cards = [d for d in decided.values() if d.route == "card"]
    assert 7 <= len(auto) <= 11 and 4 <= len(cards) <= 7
    assert {d.severity for d in cards} == {"LOW", "MED", "HIGH"}


def test_the_mess_is_there(org):
    eng, counts, props, _ = org
    assert counts["departed"] > 0 and counts["contractors_ended"] > 0
    assert counts["service"] > 0 and counts["break_glass"] > 0
    with eng.connect() as c:
        active_ctr = c.execute(select(store.users.c.id).where(store.users.c.kind == "contractor",
                                                              store.users.c.active.is_(True))).all()
    assert active_ctr, "some contractors are still working"
    reasons = Counter(p.reason for p in props)
    assert set(reasons) == {"unused", "inactive_user", "contractor_ended"}


def test_replay_matters_for_seasonal_and_quarterly(org):
    _, _, _, decided = org
    for cid in ("taxprep|taxprep-user|unused", "warehouse|dw-loader|unused"):
        d = decided[cid]
        assert d.replay.k > 0, f"{cid} should show it would have broken"
        assert d.route == "card"
        assert "would have broken" in d.why and "over the template's limit" in d.why
    assert decided["aws|aws-admin|unused"].severity == "HIGH"
    assert decided["aws|aws-admin|unused"].route == "card"


def test_auto_classes_have_evidence(org):
    _, _, _, decided = org
    for d in decided.values():
        if d.route == "auto":
            assert d.replay.n > 0 and d.replay.rate <= 0.02 and d.severity != "HIGH"
            assert d.replay.days_seen == 365


def _fingerprint(eng):
    h = hashlib.sha256()
    with eng.connect() as c:
        for t in (store.users, store.grants, store.usage, store.templates):
            for r in c.execute(select(t).order_by(*t.c)):
                h.update(repr(tuple(r)).encode())
    return h.hexdigest()


def test_deterministic(tmp_path):
    a, b, other = (store.connect(f"sqlite:///{tmp_path}/{n}.db") for n in "abc")
    kw = dict(today=TODAY, n_grants=1500)
    assert seed.seed(a, **kw) == seed.seed(b, **kw)
    seed.seed(other, seed=8, **kw)
    assert _fingerprint(a) == _fingerprint(b) != _fingerprint(other)


def test_short_history_does_not_crash(tmp_path):
    eng = store.connect(f"sqlite:///{tmp_path}/s.db")
    counts = seed.seed(eng, today=TODAY, n_grants=300, days=100)
    assert counts["break_glass"] >= 2
