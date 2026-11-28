"""lpa: the command line. Every command works on LPA_DB (default sqlite:///lpa.db) and LPA_KEY (default lpa_key.pem)."""
from __future__ import annotations

import json
import os
import sys
from datetime import date

import click

from lpa import receipts, store

SYSTEM = {"user": "system", "agent": "lpa"}


def _today(s: str | None) -> date:
    return date.fromisoformat(s) if s else date.today()


def _ctx(db: str | None):
    eng = store.connect(db)
    signer = receipts.Signer.load_or_create(os.environ.get("LPA_KEY", "lpa_key.pem"))
    return eng, receipts.Chain(eng, signer)


def _adapter(eng, which: str):
    if which == "okta":
        from lpa.adapters.okta import OktaAdapter
        return OktaAdapter.from_env()
    from lpa.adapters.fake import FakeOrg
    return FakeOrg(eng)


db_opt = click.option("--db", default=None, help="Database URL (default LPA_DB or sqlite:///lpa.db).")
today_opt = click.option("--today", default=None, help="Pretend today is this ISO date (for the demo).")
adapter_opt = click.option("--org", type=click.Choice(["fake", "okta"]), default="fake",
                           help="Where changes go: the local fake org, or the Okta org in OKTA_ORG_URL.")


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


def policy_tuples(eng, *, user: str, agent: str = "lpa-agent", withhold: tuple[str, ...] = ()) -> list[str]:
    """The demo policy: USER lets the agent use every tool, both can read every app, except that the agent's own
    permission set leaves out the apps in WITHHOLD (so a call there is refused, and that refusal is on the record)."""
    from sqlalchemy import select
    from lpa.agent.tools import TOOLS
    with eng.connect() as c:
        apps = sorted(set(c.execute(select(store.grants.c.app)).scalars()))
    rows = [f"user:{user} can_call tool:{t}" for t in TOOLS] + [f"agent:{agent} can_call tool:{t}" for t in TOOLS]
    rows += [f"user:{user} reader app:{a}" for a in apps]
    rows += [f"agent:{agent} reader app:{a}" for a in apps if a not in withhold]
    return rows


@main.command("policy-init")
@db_opt
@click.argument("out", type=click.Path(dir_okay=False))
@click.option("--user", default="admin", show_default=True, help="The person the agent acts for.")
@click.option("--withhold", multiple=True, help="An app left out of the agent's own permission set.")
def policy_init(db, out, user, withhold):
    """Write a policy tuples file (for LPA_TUPLES, or to load into OpenFGA) for the current org."""
    eng, _ = _ctx(db)
    rows = policy_tuples(eng, user=user, withhold=tuple(withhold))
    with open(out, "w") as f:
        f.write("\n".join(rows) + "\n")
    click.echo(f"wrote {len(rows)} tuples to {out}")


@main.command()
@db_opt
@today_opt
@click.option("--agent/--no-agent", default=False, help="Let the Claude agent choose classes (needs the agent extra).")
@click.option("--as-user", default="admin", show_default=True, help="The person the agent acts for.")
def propose(db, today, agent, as_user):
    """Propose removals. Without --agent, proposes every class the rules find (same tool, no model)."""
    eng, chain = _ctx(db)
    if agent:
        from lpa.agent import run
        click.echo(run.run(eng, chain, user=as_user, today=_today(today)))
        return
    from lpa.agent import tools
    click.echo(json.dumps(tools.propose_all(eng, chain, user=as_user, today=_today(today))))


@main.command()
@db_opt
@today_opt
def decide(db, today):
    """Group proposals into classes, replay each on history, route auto or card."""
    from lpa import decide as decide_mod
    eng, chain = _ctx(db)
    out = decide_mod.decide(eng, chain, today=_today(today))
    for d in out:
        click.echo(f"{d.route:5} {d.severity:4} {d.replay.k:>4} of {d.replay.n:<5} {d.key.id()}  {d.why}")


@main.command()
@db_opt
@today_opt
@adapter_opt
def auto(db, today, org):
    """Apply every class its template trusts (up to each daily cap)."""
    from lpa import apply
    eng, chain = _ctx(db)
    click.echo(json.dumps(apply.run_auto(eng, chain, _adapter(eng, org), today=_today(today))))


@main.command()
@db_opt
@adapter_opt
def reconcile(db, org):
    """Finish any change a crash left half done. Safe to run any number of times."""
    from lpa import apply
    eng, chain = _ctx(db)
    click.echo(json.dumps(apply.reconcile(eng, chain, _adapter(eng, org))))


@main.command()
@db_opt
@today_opt
@adapter_opt
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8000, show_default=True)
def serve(db, today, org, host, port):
    """Run the dashboard."""
    import uvicorn
    from lpa.web.app import create_app
    eng, chain = _ctx(db)
    uvicorn.run(create_app(eng, chain, _adapter(eng, org), today=_today(today)), host=host, port=port)


@main.command()
@db_opt
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8100, show_default=True)
def hooks(db, host, port):
    """Run the Arcade Contextual Access webhook server (needs LPA_HOOK_TOKEN)."""
    import uvicorn
    from lpa.gateway.hooks import create_app
    eng, chain = _ctx(db)
    uvicorn.run(create_app(eng, chain), host=host, port=port)


@main.command("export")
@db_opt
@click.argument("out", type=click.Path(dir_okay=False))
def export(db, out):
    """Write the signed record to OUT (JSON lines) and the public key to OUT.pub.pem, for offline checking."""
    eng, chain = _ctx(db)
    rs = chain.all()
    with open(out, "w") as f:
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
            click.echo(p, err=True)
        sys.exit(1)
    click.echo(f"ok: {len(rs)} records, all signed, chain intact" + (" and matching every anchor" if anchor_dir else ""))


if __name__ == "__main__":
    main()
