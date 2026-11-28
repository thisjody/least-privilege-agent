"""The agent's four tools. Three read summaries (counts, never per-person rows); propose_cut writes proposals.

There is NO apply tool. Removing access happens only in lpa.apply, after a template or a named approver clears it.
Every tool call goes through ``gateway.core.gate_call`` first (policy check + signed receipt), whether it comes from
the runner with --direct (agent/run.py), ``propose_all``, or the tool server Arcade calls (``lpa worker``, below), where
Arcade has already asked our hooks. ``python -m lpa.agent.tools`` serves the same tools over stdio, for local use.
"""
import hashlib
import json
import os
from collections import Counter
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Annotated, Any

from sqlalchemy import func, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

from lpa import rules, store
from lpa.gateway.core import AGENT, gate_call
from lpa.models import REASONS, ClassKey, Proposal
from lpa.policy.authz import Authorizer, from_env
from lpa.receipts import Chain

WINDOW_DAYS = 90


@dataclass(frozen=True)
class Ctx:
    eng: Engine
    chain: Chain
    authz: Authorizer
    user: str          # the named person the agent acts for
    today: date
    agent: str = AGENT


def list_grants(ctx: Ctx, *, app: str) -> dict[str, Any]:
    """Grants that exist now for one app, counted by permission set and privilege."""
    g = store.grants
    with ctx.eng.connect() as c:
        rows = c.execute(select(g.c.permset, g.c.privilege, func.count()).where(g.c.app == app, g.c.present.is_(True))
                         .group_by(g.c.permset, g.c.privilege).order_by(g.c.permset, g.c.privilege)).all()
    return {"app": app, "permsets": [{"permset": p, "privilege": pr, "grants": n} for p, pr, n in rows]}


def usage_summary(ctx: Ctx, *, app: str) -> dict[str, Any]:
    """For one app: how many people hold access, how many of them used it in the last 90 days, and the history span."""
    g, u = store.grants, store.usage
    since = ctx.today - timedelta(days=WINDOW_DAYS)
    with ctx.eng.connect() as c:
        holders = select(g.c.user).where(g.c.app == app, g.c.present.is_(True)).distinct()
        recent = select(u.c.user).where(u.c.app == app, u.c.day > since, u.c.day <= ctx.today)
        n_hold = c.execute(select(func.count()).select_from(holders.subquery())).scalar() or 0
        n_used = c.execute(select(func.count()).select_from(holders.where(g.c.user.in_(recent)).subquery())).scalar() or 0
        lo, hi = c.execute(select(func.min(u.c.day), func.max(u.c.day)).where(u.c.app == app)).first() or (None, None)
    return {"app": app, "holders": n_hold, "used_in_window": n_used, "window_days": WINDOW_DAYS,
            "history_from": str(lo) if lo else None, "history_to": str(hi) if hi else None}


def list_groups(ctx: Ctx, *, app: str) -> dict[str, Any]:
    """Proposals for one app grouped by class (permission set, reason), with each class's route and state if decided."""
    g, p, k = store.grants, store.proposals, store.classes
    with ctx.eng.connect() as c:
        rows = c.execute(select(g.c.permset, p.c.reason, func.count()).join(g, g.c.id == p.c.grant_id)
                         .where(g.c.app == app).group_by(g.c.permset, p.c.reason)
                         .order_by(g.c.permset, p.c.reason)).all()
        ids = [ClassKey(app, permset, reason).id() for permset, reason, _ in rows]
        decided = {r.id: r for r in c.execute(select(k.c.id, k.c.route, k.c.state, k.c.severity)
                                              .where(k.c.id.in_(ids)))} if ids else {}
    out = []
    for permset, reason, n in rows:
        d = decided.get(ClassKey(app, permset, reason).id())
        out.append({"permset": permset, "reason": reason, "proposed": n, "route": d.route if d else None,
                    "state": d.state if d else None, "severity": d.severity if d else None})
    return {"app": app, "classes": out}


def _summary(props: list[Proposal]) -> dict[str, Any]:
    used = [p.evidence.get("last_used") for p in props]
    return {"user_kinds": dict(sorted(Counter(str(p.evidence.get("user_kind")) for p in props).items())),
            "never_used": sum(1 for x in used if x is None),
            "latest_use": max((str(x) for x in used if x is not None), default=None),
            "window_days": props[0].evidence.get("window_days")}


def propose_cut(ctx: Ctx, *, app: str, permset: str, reason: str) -> dict[str, Any]:
    """Propose removing every grant in one class (app, permission set, reason) that the rules find, with evidence.
    One ``propose`` receipt per class and evidence; proposing the same evidence again changes nothing."""
    if not all(isinstance(v, str) and v for v in (app, permset, reason)):
        raise ValueError("app, permset and reason must all be named")
    if reason not in REASONS:
        raise ValueError(f"reason must be one of {', '.join(REASONS)}")
    for attempt in range(20):
        try:
            return _propose(ctx, ClassKey(app, permset, reason))
        except IntegrityError:   # another writer took the next receipt slot; redo the whole transaction
            if attempt == 19:
                raise
    raise AssertionError("unreachable")


def _propose(ctx: Ctx, key: ClassKey) -> dict[str, Any]:
    app, permset, reason = key.app, key.permset, key.reason
    g = store.grants
    with store.tx(ctx.eng) as c:
        mine = set(c.execute(select(g.c.id).where(g.c.app == app, g.c.permset == permset)).scalars())
        props = [x for x in rules.candidates(c, today=ctx.today, app=app, permset=permset)
                 if x.reason == reason and x.grant_id in mine]
        if not props:
            return {"class": key.id(), "grants": 0}
        props.sort(key=lambda x: x.grant_id)
        ev = _summary(props)
        digest = hashlib.sha256(json.dumps([[x.grant_id, x.evidence] for x in props], sort_keys=True,
                                           default=str).encode()).hexdigest()
        r = ctx.chain.append("propose", actor={"user": ctx.user, "agent": ctx.agent}, subject=key.id(),
                             data={"grants": len(props), "evidence": ev, "digest": digest},
                             idem=f"propose:{key.id()}:{digest}", conn=c)
        for x in props:
            store.put_proposal(c, x, r["id"])
    return {"class": key.id(), "grants": len(props), "evidence": ev, "receipt": r["id"]}


_IMPL = {"list_grants": list_grants, "usage_summary": usage_summary, "list_groups": list_groups,
         "propose_cut": propose_cut}
TOOLS = tuple(_IMPL)


def call(ctx: Ctx, tool: str, **args: Any) -> dict[str, Any]:
    """Run one tool for ctx.user: the gate first (policy + receipt), then the tool only if it allowed the call."""
    d = gate_call(ctx.authz, ctx.chain, user=ctx.user, agent=ctx.agent, tool=tool, resource=args.get("app") or "",
                  args=args)   # every tool works on one app; naming none is a deny
    if not d.allowed:
        return {"denied": d.reason}
    fn = _IMPL.get(tool)
    if fn is None:
        return {"error": f"there is no tool called {tool}"}
    try:
        return fn(ctx, **args)
    except (TypeError, ValueError) as e:
        return {"error": str(e)}
    except Exception as e:  # noqa: BLE001 - a failed tool is an error result, never an escape
        return {"error": f"the tool failed ({type(e).__name__})"}


def propose_all(eng: Engine, chain: Chain, *, user: str, today: date,
                authz: Authorizer | None = None) -> dict[str, int]:
    """propose_cut for every class the rules find, through the same gate, with no model. Returns counts."""
    ctx = Ctx(eng, chain, authz if authz is not None else from_env(eng), user, today)
    g = store.grants
    with eng.connect() as c:
        props = rules.candidates(c, today=today)
        where = {r.id: (r.app, r.permset) for r in c.execute(select(g.c.id, g.c.app, g.c.permset))}
    keys = sorted({(*where[p.grant_id], p.reason) for p in props if p.grant_id in where})
    out = {"classes": 0, "proposed": 0, "denied": 0, "errors": 0}
    for app, permset, reason in keys:
        r = call(ctx, "propose_cut", app=app, permset=permset, reason=reason)
        if "denied" in r:
            out["denied"] += 1
        elif "error" in r:
            out["errors"] += 1
        else:
            out["classes"] += 1
            out["proposed"] += r["grants"]
    return out


# ---- arcade-mcp server (the `agent` extra). Configured from env: LPA_DB, LPA_KEY, and the policy (from_env). ----

_live: dict[str, Any] = {}


def _env_ctx(user: str) -> Ctx:
    if not _live:
        from lpa.receipts import Signer
        eng = store.connect()
        _live.update(eng=eng, chain=Chain(eng, Signer.load_or_create(os.environ.get("LPA_KEY", "lpa_key.pem"))),
                     authz=from_env(eng))
    return Ctx(_live["eng"], _live["chain"], _live["authz"], user, date.today())


def build_mcp_app():  # noqa: ANN201 - arcade_mcp_server is optional
    from arcade_mcp_server import Context, MCPApp

    mcp = MCPApp(name="lpa", version="0.1.0",
                 instructions="Read access summaries and propose removing access nobody uses. Nothing here removes access.")
    App = Annotated[str, "The app, by name"]

    @mcp.tool
    def list_grants(context: Context, app: App) -> dict:
        """Grants that exist now for one app, counted by permission set and privilege."""
        return call(_env_ctx(context.user_id or ""), "list_grants", app=app)

    @mcp.tool
    def usage_summary(context: Context, app: App) -> dict:
        """How many people hold access to one app and how many used it in the last 90 days."""
        return call(_env_ctx(context.user_id or ""), "usage_summary", app=app)

    @mcp.tool
    def list_groups(context: Context, app: App) -> dict:
        """Proposals for one app grouped by permission set and reason, with their route and state."""
        return call(_env_ctx(context.user_id or ""), "list_groups", app=app)

    @mcp.tool
    def propose_cut(context: Context, app: App, permset: Annotated[str, "The permission set"],
                    reason: Annotated[str, "unused, inactive_user or contractor_ended"]) -> dict:
        """Propose removing one class of unused access, with its evidence. A person still decides."""
        return call(_env_ctx(context.user_id or ""), "propose_cut", app=app, permset=permset, reason=reason)

    return mcp


def worker_app():  # noqa: ANN201
    """The tool server Arcade calls (``lpa worker``): only the ``/worker/*`` routes, which check the JWT Arcade signs
    with ARCADE_WORKER_SECRET. arcade-mcp-server 1.34.0 always mounts a plain ``/mcp`` route beside them with no
    sign-in (and ``/docs``); it has no setting to turn that off, so every path outside ``/worker/`` answers 404 here."""
    from arcade_mcp_server.worker import create_arcade_mcp

    if not os.environ.get("ARCADE_WORKER_SECRET"):
        raise RuntimeError("ARCADE_WORKER_SECRET is not set; without it the tool server would answer anyone")
    mcp = build_mcp_app()
    inner = create_arcade_mcp(catalog=mcp._catalog, mcp_settings=mcp._mcp_settings)   # what mcp.run(http) builds
    if not any(getattr(r, "path", "").startswith("/worker/") for r in inner.routes):
        raise RuntimeError("the worker routes did not load, so the tool server will not start")

    async def only_worker(scope, receive, send):  # noqa: ANN001, ANN202
        if scope["type"] == "lifespan" or (scope["type"] == "http" and scope["path"].startswith("/worker/")):
            return await inner(scope, receive, send)
        if scope["type"] == "http":
            from starlette.responses import JSONResponse
            return await JSONResponse({"error": "not found"}, status_code=404)(scope, receive, send)
        # anything else (a websocket) is closed unanswered
        await send({"type": "websocket.close", "code": 1008})

    return only_worker


if __name__ == "__main__":
    build_mcp_app().run()
