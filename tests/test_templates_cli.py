"""A real org starts with no templates, so `lpa template` creates them (into the record), and only direct grants
are ever proposed (unassigning a person doesn't remove access held through a group)."""
from datetime import date

from click.testing import CliRunner

from lpa import rules, store
from lpa.cli import main
from lpa.models import Grant, Template, User
from lpa.receipts import verify, Chain, Signer


def test_template_creates_then_changes_one_and_records_both(tmp_path, monkeypatch):
    monkeypatch.setenv("LPA_DB", f"sqlite:///{tmp_path}/t.db")
    monkeypatch.setenv("LPA_KEY", str(tmp_path / "k.pem"))
    run = CliRunner()
    r = run.invoke(main, ["template", "rep", "--approver", "group:sales-ops"])
    assert r.exit_code == 0 and "created" in r.output, r.output
    r = run.invoke(main, ["template", "rep", "--approver", "group:sales-ops", "--auto", "--threshold", "2",
                          "--ceiling", "MED", "--daily-cap", "50"])
    assert r.exit_code == 0 and "changed" in r.output
    assert "unchanged" in run.invoke(main, ["template", "rep", "--approver", "group:sales-ops", "--auto",
                                            "--threshold", "2", "--ceiling", "MED", "--daily-cap", "50"]).output
    eng = store.connect(f"sqlite:///{tmp_path}/t.db")
    with eng.connect() as c:
        assert store.get_template(c, "rep") == Template("rep", "group:sales-ops", True, 0.02, "MED", 50)
    chain = Chain(eng, Signer.load_or_create(tmp_path / "k.pem"))
    edits = [x for x in chain.all() if x["body"]["kind"] == "template_edit"]
    assert len(edits) == 2 and edits[0]["body"]["data"]["before"] is None
    assert edits[1]["body"]["data"]["after"]["auto"] is True
    assert verify(chain.all(), chain.signer.public_key) == []
    for bad in (["--approver", "group:"], ["--approver", " "], ["--approver", "x", "--ceiling", "HIGH"],
                ["--approver", "x", "--threshold", "101"]):
        assert run.invoke(main, ["template", "rep", *bad]).exit_code != 0


def test_only_direct_grants_are_proposed(tmp_path):
    eng = store.connect(f"sqlite:///{tmp_path}/g.db")
    with store.tx(eng) as c:
        store.put_users(c, [User("u1", "employee", "eng")])
        store.put_grants(c, [Grant("d", "u1", "app", "rep", "read", granted_on=date(2020, 1, 1)),
                             Grant("g", "u1", "app", "rep", "read", via="GROUP", group="grp",
                                   granted_on=date(2020, 1, 1))])
        store.put_coverage(c, ["app"], store.days_between(date(2026, 1, 1), date(2026, 11, 25)))
        assert [p.grant_id for p in rules.candidates(c, today=date(2026, 11, 26))] == ["d"]
