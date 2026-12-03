"""Anchors: a key holder who rewrites the whole chain and signs it again passes `verify`, but not its anchors."""
from __future__ import annotations

import json

import httpx
import pytest
from click.testing import CliRunner

from lpa import anchor, receipts, store
from lpa.cli import main
from lpa.receipts import Chain, Signer

ACTOR = {"user": "system", "agent": "lpa"}


def chain_of(tmp_path, name, signer, subjects):
    eng = store.connect(f"sqlite:///{tmp_path}/{name}.db")
    ch = Chain(eng, signer)
    for s in subjects:
        ch.append("decide", actor=ACTOR, subject=s, data={})
    return ch


def test_the_key_holder_rewrite_passes_verify_but_not_the_anchors(tmp_path):
    key = Signer.generate()
    honest = chain_of(tmp_path, "a", key, ["c1", "c2", "c3"])
    anchor.write(str(tmp_path / "anchors"), anchor.head(honest))
    forged = chain_of(tmp_path, "b", key, ["c1", "c2-quietly-changed", "c3"])   # same key, history rewritten
    assert receipts.verify(forged.all(), key.public_key) == []                    # the signature check can't see it
    found = anchor.load_dir(tmp_path / "anchors")
    assert anchor.check(honest.all(), found) == []
    problems = anchor.check(forged.all(), found)
    assert problems and "rewritten" in problems[0]


def test_dropping_the_tail_is_caught(tmp_path):
    key = Signer.generate()
    ch = chain_of(tmp_path, "a", key, ["c1", "c2", "c3"])
    anchor.write(str(tmp_path / "an"), anchor.head(ch))
    short = ch.all()[:2]
    assert receipts.verify(short, key.public_key) == []                           # a shorter chain still verifies
    assert "removed" in anchor.check(short, anchor.load_dir(tmp_path / "an"))[0]


def test_a_different_key_is_caught(tmp_path):
    ch = chain_of(tmp_path, "a", Signer.generate(), ["c1"])
    anchor.write(str(tmp_path / "an"), anchor.head(ch))
    other = chain_of(tmp_path, "b", Signer.generate(), ["c1"])
    assert anchor.check(other.all(), anchor.load_dir(tmp_path / "an"))             # either id or key differs


def test_writing_is_once_per_seq(tmp_path):
    key = Signer.generate()
    ch = chain_of(tmp_path, "a", key, ["c1", "c2"])
    d = str(tmp_path / "an")
    anchor.write(d, anchor.head(ch))
    anchor.write(d, anchor.head(ch))                                               # same head again: a no-op
    forged = chain_of(tmp_path, "b", key, ["c1", "other"])
    with pytest.raises(anchor.AnchorConflict):
        anchor.write(d, anchor.head(forged))
    assert anchor.load_dir(d)[0]["id"] == ch.all()[-1]["id"]                       # the first one stands


def test_gcs_is_create_only_and_a_conflict_is_refused(tmp_path):
    objects: dict[str, bytes] = {}
    seen: list[httpx.Request] = []

    def gcs(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        if req.method == "POST":
            name = req.url.params["name"]
            assert req.url.params["ifGenerationMatch"] == "0" and req.headers["authorization"] == "Bearer t"
            if name in objects:
                return httpx.Response(412)
            objects[name] = req.content
            return httpx.Response(200, json={"name": name})
        name = req.url.path.rsplit("/o/", 1)[1].replace("%2F", "/")
        return httpx.Response(200, content=objects[name])

    client = httpx.Client(transport=httpx.MockTransport(gcs))
    key = Signer.generate()
    ch = chain_of(tmp_path, "a", key, ["c1", "c2"])
    where = anchor.write("gs://example-anchors/org1", anchor.head(ch), token="t", client=client)
    assert where == "gs://example-anchors/org1/000000000001.json"
    anchor.write("gs://example-anchors/org1", anchor.head(ch), token="t", client=client)   # same: fine
    forged = chain_of(tmp_path, "b", key, ["c1", "other"])
    with pytest.raises(anchor.AnchorConflict):
        anchor.write("gs://example-anchors/org1", anchor.head(forged), token="t", client=client)
    assert json.loads(objects["org1/000000000001.json"])["id"] == ch.all()[-1]["id"]
    with pytest.raises(RuntimeError):
        anchor.write("gs://example-anchors/org1", anchor.head(ch))                       # no token: refused


def test_cli_anchor_then_verify(tmp_path, monkeypatch):
    monkeypatch.setenv("LPA_DB", f"sqlite:///{tmp_path}/r.db")
    monkeypatch.setenv("LPA_KEY", str(tmp_path / "k.pem"))
    run = CliRunner()
    eng = store.connect(f"sqlite:///{tmp_path}/r.db")
    ch = Chain(eng, Signer.load_or_create(tmp_path / "k.pem"))
    ch.append("decide", actor=ACTOR, subject="c1", data={})
    assert run.invoke(main, ["anchor", str(tmp_path / "an")]).exit_code == 0
    assert run.invoke(main, ["export", str(tmp_path / "rec.jsonl")]).exit_code == 0
    ok = run.invoke(main, ["verify", str(tmp_path / "rec.jsonl"), str(tmp_path / "rec.jsonl.pub.pem"),
                           "--anchors", str(tmp_path / "an")])
    assert ok.exit_code == 0 and "matching every anchor" in ok.output
    lines = (tmp_path / "rec.jsonl").read_text().splitlines()
    (tmp_path / "short.jsonl").write_text("")                                      # the whole record dropped
    bad = run.invoke(main, ["verify", str(tmp_path / "short.jsonl"), str(tmp_path / "rec.jsonl.pub.pem"),
                            "--anchors", str(tmp_path / "an")])
    assert bad.exit_code == 1 and lines
