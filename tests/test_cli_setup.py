"""Setup mistakes the CLI refuses with one clear line: a missing signing key next to a record that already has
receipts (a new key would fork the chain, so `lpa verify` could never pass again), and `propose` with no policy."""
import os

import pytest
from click.testing import CliRunner

from lpa import store
from lpa.cli import main
from lpa.receipts import Chain, Signer


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("LPA_DB", f"sqlite:///{tmp_path}/r.db")
    monkeypatch.setenv("LPA_KEY", str(tmp_path / "k.pem"))
    for v in ("OPENFGA_URL", "LPA_TUPLES", "OKTA_ORG_URL", "LPA_ORG"):
        monkeypatch.delenv(v, raising=False)
    return tmp_path


def test_a_missing_key_is_not_created_when_the_record_has_receipts(env):
    eng = store.connect(f"sqlite:///{env}/r.db")
    Chain(eng, Signer.load_or_create(env / "signed-with.pem")).append(
        "decide", actor={"user": "system", "agent": "lpa"}, subject="c1", data={})
    out = CliRunner().invoke(main, ["export", str(env / "rec.jsonl")])
    assert out.exit_code != 0 and "LPA_KEY" in out.output
    assert not isinstance(out.exception, AssertionError) and not (env / "k.pem").exists()
    assert not (env / "rec.jsonl").exists()


def test_a_key_is_created_for_an_empty_record(env):
    out = CliRunner().invoke(main, ["export", str(env / "rec.jsonl")])
    assert out.exit_code == 0, out.output
    assert (env / "k.pem").exists() and os.stat(env / "k.pem").st_mode & 0o077 == 0


def test_propose_without_a_policy_names_lpa_tuples_in_one_line(env):
    out = CliRunner().invoke(main, ["propose", "--today", "2026-11-26"])
    assert out.exit_code == 1 and isinstance(out.exception, SystemExit), out.exception
    assert "LPA_TUPLES" in out.output and "Traceback" not in out.output
    assert len(out.output.strip().splitlines()) == 1
