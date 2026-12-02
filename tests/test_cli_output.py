"""Security scan of 27fd2bd (F4, F6, F7): what lpa prints to a terminal comes from records and Okta, so it is printed
without control characters; and an exported record is readable by its owner only."""
import os
import stat
from types import SimpleNamespace

from click.testing import CliRunner

from lpa import receipts, store
from lpa.cli import main
from lpa.receipts import Chain, Signer

ACTOR = {"kind": "system", "name": "test"}


def _record(tmp_path, monkeypatch):
    monkeypatch.setenv("LPA_DB", f"sqlite:///{tmp_path}/r.db")
    monkeypatch.setenv("LPA_KEY", str(tmp_path / "k.pem"))
    eng = store.connect(f"sqlite:///{tmp_path}/r.db")
    Chain(eng, Signer.load_or_create(tmp_path / "k.pem")).append("decide", actor=ACTOR, subject="c1", data={})


def test_verify_prints_no_control_characters(tmp_path, monkeypatch):
    _record(tmp_path, monkeypatch)
    run = CliRunner()
    assert run.invoke(main, ["export", str(tmp_path / "rec.jsonl")]).exit_code == 0
    monkeypatch.setattr(receipts, "verify", lambda rs, key: ["#0: signed by key \x1b[2K\rok: 1 records, all signed"])
    out = run.invoke(main, ["verify", str(tmp_path / "rec.jsonl"), str(tmp_path / "rec.jsonl.pub.pem")])
    assert out.exit_code == 1 and "\x1b" not in out.output and "\r" not in out.output


def test_decide_prints_no_control_characters(tmp_path, monkeypatch):
    _record(tmp_path, monkeypatch)
    import lpa.decide as decide_mod
    row = SimpleNamespace(route="card", severity="LOW", replay=SimpleNamespace(k=0, n=1),
                          key=SimpleNamespace(id=lambda: "app|role\x1b[31mred|unused"), why="why\x07")
    monkeypatch.setattr(decide_mod, "decide", lambda eng, chain, today: [row])
    out = CliRunner().invoke(main, ["decide", "--org", "fake"])
    assert out.exit_code == 0, out.output
    assert "\x1b" not in out.output and "\x07" not in out.output and "app|role" in out.output


def test_an_exported_record_is_readable_by_its_owner_only(tmp_path, monkeypatch):
    _record(tmp_path, monkeypatch)
    old = os.umask(0o022)
    try:
        assert CliRunner().invoke(main, ["export", str(tmp_path / "rec.jsonl")]).exit_code == 0
    finally:
        os.umask(old)
    assert stat.S_IMODE(os.stat(tmp_path / "rec.jsonl").st_mode) == 0o600
