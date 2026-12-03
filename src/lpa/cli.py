"""lpa: the command line. Every command works on LPA_DB (default sqlite:///lpa.db) and LPA_KEY (default lpa_key.pem)."""
from __future__ import annotations

import json
import os
import sys
from datetime import date

import click

from lpa import receipts, store


def _safe(text: object) -> str:
    """Text from a record or from Okta, printed without control characters (no terminal escapes)."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(text))

SYSTEM = {"user": "system", "agent": "lpa"}


def _today(s: str | None) -> date:
    return date.fromisoformat(s) if s else date.today()


def _ctx(db: str | None):
    eng = store.connect(db)
    key = os.environ.get("LPA_KEY", "lpa_key.pem")
    if not os.path.exists(key) and _has_receipts(eng):
        # A new key here would sign the next records under a different key: the chain forks and `lpa verify` can
        # never pass again. A key is created only for an empty record.
        raise click.ClickException(f"no signing key at {os.path.abspath(key)}, but this database already holds signed "
                                   "records: set LPA_KEY to the key that signed them (nothing was written)")
    signer = receipts.Signer.load_or_create(key)
    return eng, receipts.Chain(eng, signer)


def _has_receipts(eng) -> bool:
    from sqlalchemy import select
    with eng.connect() as c:
        return c.execute(select(store.receipts.c.seq).limit(1)).first() is not None


def _adapter(eng, which: str):
    if which == "okta":
        from lpa.adapters.okta import OktaAdapter
        return OktaAdapter.from_env()
    if which != "fake":
        raise click.ClickException(f"unknown org {which!r}: fake or okta")
    from lpa.adapters.fake import FakeOrg
    return FakeOrg(eng)


def _holds_okta(eng) -> bool:
    """Whether this database holds access imported from Okta (``import-okta`` grant ids start ``okta:``)."""
    from sqlalchemy import select
    g = store.grants
    with eng.connect() as c:
        return c.execute(select(g.c.id).where(g.c.id.like("okta:%")).limit(1)).first() is not None


def _org(eng, org: str | None) -> str:
    """Which org a command changes. The fake org changes only this database and writes the same signed records as a
    real change, so it is never picked silently: with OKTA_ORG_URL set, the org must be named; on a database
    imported from Okta, only okta is allowed (the fake would record removals and undos Okta never saw)."""
    okta_data = _holds_okta(eng)
    if org == "fake" and okta_data:
        raise click.ClickException("this database holds access imported from Okta, and the fake org would record "
                                   "changes Okta never made: use --org okta (or LPA_ORG=okta)")
    if org is None:
        if okta_data:
            raise click.ClickException("this database holds access imported from Okta: name the org with --org okta "
                                       "(or LPA_ORG=okta)")
        if os.environ.get("OKTA_ORG_URL"):
            raise click.ClickException("OKTA_ORG_URL is set, so name the org: --org okta, or --org fake for the local "
                                       "fake org (or set LPA_ORG)")
        return "fake"
    return org


db_opt = click.option("--db", default=None, help="Database URL (default LPA_DB or sqlite:///lpa.db).")
today_opt = click.option("--today", default=None, help="Pretend today is this ISO date (for the demo).")
adapter_opt = click.option("--org", type=click.Choice(["fake", "okta"]), default=None, envvar="LPA_ORG",
                           help="Where changes go: the local fake org, or the Okta org in OKTA_ORG_URL (default "
                                "LPA_ORG). Must be named when OKTA_ORG_URL is set; only okta on a database imported "
                                "from Okta.")


@click.group()
def main() -> None:
    """Propose, decide, apply and undo access removals; every step is a signed record."""


@main.command()
@db_opt
@today_opt
@click.option("--seed", "seed_", default=7, show_default=True)
@click.option("--grants", default=12000, show_default=True)
def seed(db, today, seed_, grants):
    """Create the synthetic org: users, grants, a year of usage, templates."""
    from lpa import seed as seed_mod
    eng, _ = _ctx(db)
    click.echo(json.dumps(seed_mod.seed(eng, seed=seed_, today=_today(today), n_grants=grants)))


@main.command("import-cloudtrail")
@db_opt
@click.argument("raw_dir", type=click.Path(exists=True, file_okay=False))
def import_cloudtrail(db, raw_dir):
    """Load a real org from CloudTrail logs (flaws.cloud layout)."""
    from lpa.importers import cloudtrail
    eng, _ = _ctx(db)
    click.echo(json.dumps(cloudtrail.import_into(eng, raw_dir)))


@main.command("import-okta")
@db_opt
def import_okta(db):
    """Load the live Okta org (OKTA_ORG_URL, OKTA_APPS, and the service app or API token): every user assigned to
    each app, directly or through a group, and who they are. Run it before propose, and again whenever you like: a
    grant Okta no longer has is marked removed, never deleted, and a run that changes nothing writes nothing."""
    from lpa.adapters.base import AdapterError
    from lpa.adapters.okta import OktaAdapter
    from lpa.importers import okta_org
    eng, chain = _ctx(db)
    try:
        click.echo(json.dumps(okta_org.import_org(eng, chain, OktaAdapter.from_env())))
    except (ValueError, AdapterError, okta_org.ImportFailed) as e:
        raise click.ClickException(f"{e} (nothing was written)") from e


@main.command("import-okta-log")
@db_opt
@click.argument("path", type=click.Path(exists=True))
@click.option("--apps", default=None, help="Comma list of Okta app ids to keep (default OKTA_APPS).")
def import_okta_log(db, path, apps):
    """Load sign-in history from Okta System Log exports (JSON lines or a JSON array, optionally .gz): the
    year your log streaming or SIEM kept. Safe to run again on the same or overlapping files."""
    from lpa.importers import okta_syslog
    eng, chain = _ctx(db)
    watched = (apps if apps is not None else os.environ.get("OKTA_APPS", "")).split(",")
    try:
        click.echo(json.dumps(okta_syslog.import_files(eng, chain, path, apps=watched)))
    except okta_syslog.ImportFailed as e:
        raise click.ClickException(str(e)) from e


@main.command("collect-okta-log")
@db_opt
def collect_okta_log(db):
    """Read new sign-ins from the live Okta System Log (OKTA_ORG_URL, OKTA_APPS, and the service app or API token) since the last
    run; the first run reads the 90 days Okta keeps. Run it daily so history grows past 90 days."""
    from lpa.adapters.okta import OktaAdapter
    from lpa.importers import okta_syslog
    from lpa.adapters.base import AdapterError
    eng, chain = _ctx(db)
    try:
        click.echo(json.dumps(okta_syslog.collect(eng, chain, OktaAdapter.from_env())))
    except (ValueError, AdapterError) as e:
        raise click.ClickException(f"{e} (nothing was written; the next run reads the same span)") from e


def policy_tuples(eng, *, user: str, agent: str = "lpa-agent", withhold: tuple[str, ...] = ()) -> list[str]:
    """The demo policy, the agent's side only: USER lets the agent use every tool, and the agent's own permission set
    reads every app except those in WITHHOLD (so a call there is refused, and that refusal is on the record).
    The person's own app access is not here: the gate asks the org for it on every call."""
    from sqlalchemy import select
    from lpa.agent.tools import TOOLS
    with eng.connect() as c:
        apps = sorted(set(c.execute(select(store.grants.c.app)).scalars()))
    rows = [f"user:{user} can_call tool:{t}" for t in TOOLS] + [f"agent:{agent} can_call tool:{t}" for t in TOOLS]
    rows += [f"agent:{agent} reader app:{a}" for a in apps if a not in withhold]
    return rows


def give_person_access(eng, *, user: str, today: date) -> int:
    """In the fake org only: give USER (the person the agent acts for) their own read access to every app, the way an
    admin holds it in a real org. USER is not one of the org's reviewed people (no users row), so these grants are
    never proposed or replayed. An app where USER already has a grant row, present or removed, is left as it is:
    re-running never undoes a removal the org made. Returns grants added."""
    from sqlalchemy import select
    from lpa.models import Grant
    g = store.grants
    with store.tx(eng) as c:
        apps = sorted(set(c.execute(select(g.c.app)).scalars()))
        held = set(c.execute(select(g.c.app).where(g.c.user == user)).scalars())
        new = [Grant(f"own-{user}-{a}", user, a, "reviewer", "read", granted_on=today) for a in apps if a not in held]
        store.put_grants(c, new)
    return len(new)


@main.command("policy-init")
@db_opt
@today_opt
@adapter_opt
@click.argument("out", type=click.Path(dir_okay=False))
@click.option("--user", default="admin", show_default=True, help="The person the agent acts for.")
@click.option("--withhold", multiple=True, help="An app left out of the agent's own permission set.")
def policy_init(db, today, org, out, user, withhold):
    """Write the agent's side of the policy (for LPA_TUPLES, or to load into OpenFGA) for the current org.
    With the fake org, also give USER their own access to every app there (with Okta, Okta already holds it)."""
    eng, _ = _ctx(db)
    org = _org(eng, org)
    rows = policy_tuples(eng, user=user, withhold=tuple(withhold))
    with open(out, "w") as f:
        f.write("\n".join(rows) + "\n")
    click.echo(f"wrote {len(rows)} tuples to {out}")
    if org == "fake":
        n = give_person_access(eng, user=user, today=_today(today))
        click.echo(f"gave {user} access to {n} more apps in the fake org")


@main.command()
@db_opt
@today_opt
@click.option("--agent/--no-agent", default=False, help="Let the Claude agent choose classes (needs the agent extra).")
@click.option("--as-user", default="admin", show_default=True, help="The person the agent acts for.")
def propose(db, today, agent, as_user):
    """Propose removals. Without --agent, proposes every class the rules find (same tool, no model).
    With --agent, each tool call the model makes is checked against the policy and recorded first."""
    from lpa.policy.authz import from_env
    eng, chain = _ctx(db)
    try:
        authz = from_env(eng)
    except (RuntimeError, OSError, ValueError) as e:
        hint = " (lpa policy-init writes a tuples file; export LPA_TUPLES=<that file>)" \
            if "no policy configured" in str(e) else ""
        raise click.ClickException(f"{e}{hint}") from None
    if agent:
        from lpa.agent import run
        click.echo(run.run(eng, chain, user=as_user, today=_today(today), authz=authz))
        return
    from lpa.agent import tools
    click.echo(json.dumps(tools.propose_all(eng, chain, user=as_user, today=_today(today), authz=authz)))


def _fresh_adapter(eng, org):
    """The adapter, after re-reading each Okta app's provisioning (the fake org has none). ``org`` is resolved by
    ``_org`` first."""
    adapter = _adapter(eng, org)
    if org == "okta":
        with store.tx(eng) as c:
            adapter.store_apps(c)
    return adapter


@main.command()
@db_opt
@today_opt
@adapter_opt
def decide(db, today, org):
    """Group proposals into classes, replay each on history, route auto or card. With --org okta it first reads
    which apps have provisioning on (those never go automatically)."""
    from lpa import decide as decide_mod
    eng, chain = _ctx(db)
    if _org(eng, org) == "okta":
        _fresh_adapter(eng, "okta")
    out = decide_mod.decide(eng, chain, today=_today(today))
    for d in out:
        click.echo(_safe(f"{d.route:5} {d.severity:4} {d.replay.k:>4} of {d.replay.n:<5} {d.key.id()}  {d.why}"))


@main.command()
@db_opt
@today_opt
@adapter_opt
def auto(db, today, org):
    """Apply every class its template trusts (up to each daily cap). It first decides again on today's evidence, so a
    grant that was used again, or whose risk went up, since the last decide is never removed automatically; with
    --org okta it also re-reads which apps have provisioning on."""
    from lpa import apply
    from lpa import decide as decide_mod
    eng, chain = _ctx(db)
    adapter = _fresh_adapter(eng, _org(eng, org))
    decide_mod.decide(eng, chain, today=_today(today))
    click.echo(json.dumps(apply.run_auto(eng, chain, adapter, today=_today(today))))


@main.command()
@db_opt
@adapter_opt
def reconcile(db, org):
    """Finish any change a crash left half done. Safe to run any number of times."""
    from lpa import apply
    eng, chain = _ctx(db)
    click.echo(json.dumps(apply.reconcile(eng, chain, _fresh_adapter(eng, _org(eng, org)))))


@main.command()
@db_opt
@today_opt
@adapter_opt
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8000, show_default=True)
def serve(db, today, org, host, port):
    """Run the dashboard. With LPA_DEV_USER (no sign-in) it serves only this machine."""
    import uvicorn
    from lpa.web.app import create_app
    if os.environ.get("LPA_DEV_USER", "").strip() and host not in ("127.0.0.1", "localhost"):
        raise click.ClickException("LPA_DEV_USER skips sign-in, so the dashboard serves only 127.0.0.1 or localhost.")
    eng, chain = _ctx(db)
    uvicorn.run(create_app(eng, chain, _fresh_adapter(eng, _org(eng, org)), today=_today(today)), host=host, port=port)


@main.command()
@db_opt
@click.argument("permset")
@click.option("--approver", required=True, help="An Okta login, or group:<name> for anyone in that Okta group.")
@click.option("--auto/--ask-first", default=False, show_default=True,
              help="Whether a class may go without asking when its history allows.")
@click.option("--threshold", type=click.FloatRange(0, 100), default=0.0, show_default=True,
              help="At most this percent of past cases may have broken for a class to go automatically.")
@click.option("--ceiling", type=click.Choice(["LOW", "MED"]), default="LOW", show_default=True,
              help="The highest risk that may go automatically (HIGH never does).")
@click.option("--daily-cap", type=click.IntRange(0), default=500, show_default=True,
              help="At most this many automatic removals a day for this permission set.")
def template(db, permset, approver, auto, threshold, ceiling, daily_cap):
    """Create or change one permission set's template (who approves, and when a class may go without asking).
    Written to the record like a change made in the dashboard."""
    from lpa.models import Template, to_dict
    approver = approver.strip()
    if not permset.strip() or not approver or approver == "group:":
        raise click.ClickException("name the permission set and its approver")
    eng, chain = _ctx(db)
    new = Template(permset=permset, approver=approver, auto=auto, threshold=round(threshold / 100, 6),
                   ceiling=ceiling, daily_cap=daily_cap)
    with store.tx(eng) as c:
        old = store.get_template(c, permset)
        if old == new:
            click.echo(f"{permset}: unchanged")
            return
        store.put_template(c, new)
        chain.append("template_edit", actor={"user": os.environ.get("USER", "cli"), "agent": "cli"}, subject=permset,
                     data={"before": to_dict(old) if old else None, "after": to_dict(new)}, conn=c)
    click.echo(f"{permset}: {'changed' if old else 'created'}; the change is in the record")


@main.command("export")
@db_opt
@click.argument("out", type=click.Path(dir_okay=False))
def export(db, out):
    """Write the signed record to OUT (JSON lines) and the public key to OUT.pub.pem, for offline checking."""
    eng, chain = _ctx(db)
    rs = chain.all()
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)                       # owner only, whatever the umask or an existing file's mode
    with os.fdopen(fd, "w") as f:
        for r in rs:
            f.write(receipts.canonical(r).decode() + "\n")
    with open(out + ".pub.pem", "wb") as f:
        f.write(chain.signer.public_pem())
    click.echo(f"wrote {len(rs)} records to {out} and the key to {out}.pub.pem")


@main.command()
@db_opt
@click.argument("target")
def anchor(db, target):
    """Write the record's latest id to TARGET (a directory or gs://bucket/prefix) that the key holder can add to but
    not change. Run it on a schedule; `lpa verify --anchors` then catches a rewritten history."""
    from lpa import anchor as anchors
    eng, chain = _ctx(db)
    h = anchors.head(chain)
    if h is None:
        click.echo("nothing to anchor: the record is empty")
        return
    try:
        where = anchors.write(target, h, token=os.environ.get("LPA_ANCHOR_TOKEN"))
    except anchors.AnchorConflict as e:
        click.echo(f"refused: {e}. The record no longer matches what was anchored.", err=True)
        sys.exit(1)
    click.echo(f"anchored #{h['seq']} {h['id'][:16]} at {where}")


@main.command()
@click.argument("record", type=click.File("r"))
@click.argument("public_key", type=click.File("rb"))
@click.option("--anchors", "anchor_dir", type=click.Path(file_okay=False, exists=True),
              help="A directory of anchors (e.g. downloaded from the bucket) the record must still match.")
def verify(record, public_key, anchor_dir):
    """Check a signed record offline: every signature, and that nothing was changed, dropped or reordered. With
    --anchors, also that it still matches every anchor written outside the key holder's reach."""
    rs = [json.loads(line) for line in record if line.strip()]
    problems = receipts.verify(rs, receipts.load_public_key(public_key.read()))
    if anchor_dir:
        from lpa import anchor as anchors
        found = anchors.load_dir(anchor_dir)
        problems += anchors.check(rs, found)
        if not found:
            problems.append("no anchors found in that directory")
    if problems:
        for p in problems:
            click.echo(_safe(p), err=True)
        sys.exit(1)
    click.echo(f"ok: {len(rs)} records, all signed, chain intact" + (" and matching every anchor" if anchor_dir else ""))


if __name__ == "__main__":
    main()
