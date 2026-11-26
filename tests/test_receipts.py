"""Receipts: signed, chained, idempotent, and verify catches every kind of tampering."""
import copy
import threading

import pytest

from lpa import receipts, store
from lpa.receipts import Chain, Signer, verify

ACTOR = {"user": "u1", "agent": "lpa"}


@pytest.fixture
def chain(tmp_path):
    eng = store.connect(f"sqlite:///{tmp_path}/r.db")
    return Chain(eng, Signer.generate())


def test_chain_verifies(chain):
    for i in range(5):
        chain.append("call", actor=ACTOR, subject=f"t{i}", data={"i": i})
    assert verify(chain.all(), chain.signer.public_key) == []


def test_idempotent_by_key(chain):
    a = chain.append("apply_intent", actor=ACTOR, subject="g1", data={}, idem="apply:g1")
    b = chain.append("apply_intent", actor=ACTOR, subject="g1", data={"other": 1}, idem="apply:g1")
    assert a == b and chain.count() == 1


@pytest.mark.parametrize("tamper", ["body", "drop", "swap", "sig", "key"])
def test_verify_catches_tampering(chain, tamper):
    for i in range(4):
        chain.append("call", actor=ACTOR, subject=f"t{i}", data={"i": i})
    rs = copy.deepcopy(chain.all())
    pk = chain.signer.public_key
    if tamper == "body":
        rs[1]["body"]["data"]["i"] = 99
    elif tamper == "drop":
        del rs[2]
    elif tamper == "swap":
        rs[1], rs[2] = rs[2], rs[1]
    elif tamper == "sig":
        other = Signer.generate().sign(rs[1]["body"])
        rs[1]["sig"] = other["sig"]
    elif tamper == "key":
        pk = Signer.generate().public_key
    assert verify(rs, pk) != []


def test_unknown_kind_refused(chain):
    with pytest.raises(ValueError):
        chain.append("whatever", actor=ACTOR, subject="x", data={})


def test_concurrent_appends_keep_one_chain(tmp_path):
    eng = store.connect(f"sqlite:///{tmp_path}/c.db")
    ch = Chain(eng, Signer.generate())
    errs = []

    def w(n):
        try:
            for i in range(10):
                ch.append("call", actor=ACTOR, subject=f"{n}-{i}", data={})
        except Exception as e:  # noqa: BLE001
            errs.append(e)

    ts = [threading.Thread(target=w, args=(n,)) for n in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errs
    assert ch.count() == 40 and verify(ch.all(), ch.signer.public_key) == []


def test_key_file_mode(tmp_path):
    p = tmp_path / "k.pem"
    s = Signer.load_or_create(p)
    assert Signer.load_or_create(p).kid == s.kid
    p.chmod(0o644)
    with pytest.raises(PermissionError):
        Signer.from_file(p)


def test_canonical_is_stable():
    assert receipts.canonical({"b": 1, "a": [1, 2]}) == b'{"a":[1,2],"b":1}'
