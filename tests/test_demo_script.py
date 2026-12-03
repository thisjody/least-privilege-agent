"""scripts/demo.sh recreates its working directory, so it refuses one that a previous demo didn't make."""
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run(tmp_path, *args):
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    stub = bin_ / "uv"                       # stands in for uv: the demo's own steps aren't under test here
    stub.write_text("#!/bin/sh\nexit 0\n")
    stub.chmod(0o755)
    env = dict(os.environ, PATH=f"{bin_}:{os.environ['PATH']}", LPA_NO_SERVE="1")
    return subprocess.run(["bash", str(ROOT / "scripts" / "demo.sh"), *args], cwd=tmp_path, env=env,
                          capture_output=True, text=True, timeout=60)


def test_refuses_a_directory_it_did_not_make(tmp_path):
    mine = tmp_path / "mine"
    mine.mkdir()
    (mine / "keep.txt").write_text("not a demo")
    r = _run(tmp_path, str(mine))
    assert r.returncode != 0 and "demo" in r.stderr
    assert (mine / "keep.txt").read_text() == "not a demo"


def test_recreates_its_own_directory(tmp_path):
    first = _run(tmp_path, "demo")
    assert first.returncode == 0, first.stderr
    (tmp_path / "demo" / "old.txt").write_text("from the last run")
    again = _run(tmp_path, "demo")
    assert again.returncode == 0, again.stderr
    assert not (tmp_path / "demo" / "old.txt").exists()
