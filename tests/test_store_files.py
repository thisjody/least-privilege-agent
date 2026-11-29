"""The SQLite file holds every person's access and sign-in history, so only its owner may read it."""
import os
import stat

from lpa import store


def mode(p):
    return stat.S_IMODE(os.stat(p).st_mode)


def test_a_new_database_is_owner_only(tmp_path):
    old = os.umask(0o022)
    try:
        eng = store.connect(f"sqlite:///{tmp_path}/new.db")
        with store.tx(eng) as c:
            store.put_app(c, "github", provisioning=False)
    finally:
        os.umask(old)
    for p in tmp_path.iterdir():                     # the db and its -wal / -shm files
        assert mode(p) == 0o600, p.name


def test_an_existing_readable_database_is_tightened(tmp_path):
    p = tmp_path / "old.db"
    p.touch()
    p.chmod(0o644)
    store.connect(f"sqlite:///{p}")
    assert mode(p) == 0o600


def test_memory_databases_are_left_alone():
    store.connect("sqlite://")
    store.connect("sqlite:///:memory:")
