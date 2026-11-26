"""The one gate every agent tool call passes: ask the policy, write a signed ``call`` receipt, then answer.

Both the Arcade hooks (hooks.py) and the in-repo tool path (agent/tools.py) call ``gate_call``. A call is allowed
only if the policy said yes AND its receipt is written; anything else is a deny.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import select

from lpa import store
from lpa.policy.authz import Authorizer, Decision
from lpa.receipts import Chain

AGENT = "lpa-agent"


def _ask(authz: Authorizer, user: Any, agent: Any, tool: Any, resource: Any) -> Decision:
    try:
        d = authz.check(user, agent, tool, resource)
    except Exception as e:  # noqa: BLE001 - fail closed on anything
        return Decision(False, f"the policy check failed ({type(e).__name__}), so the call is denied")
    if not isinstance(d, Decision) or d.allowed is not True:
        return Decision(False, getattr(d, "reason", None) or "the policy gave no decision, so the call is denied")
    return d


def recorded(chain: Chain, idem: str) -> dict[str, Any] | None:
    with chain.eng.connect() as c:
        doc = c.execute(select(store.receipts.c.doc).where(store.receipts.c.idem == idem)).scalar()
    return json.loads(doc) if doc else None


def gate_call(authz: Authorizer, chain: Chain, *, user: str, agent: str, tool: str, resource: str | None,
              args: dict[str, Any], call_id: str | None = None) -> Decision:
    """Allow or deny one call, with exactly one ``call`` receipt for it.

    ``call_id`` (Arcade's execution id) makes a retried request reuse its receipt: allowed again only if both the
    record and the policy now say yes; a deny on record stays a deny. A retry the policy now refuses, or the same id
    on a different call, is denied and recorded on its own.
    """
    d = _ask(authz, user, agent, tool, resource)
    actor = {"user": str(user), "agent": str(agent)}
    data = {"phase": "pre", "resource": resource, "args": args, "allowed": d.allowed, "reason": d.reason}
    idem = f"call:{call_id}" if call_id is not None else None
    try:
        r = chain.append("call", actor=actor, subject=str(tool), data=data, idem=idem)
    except Exception as e:  # noqa: BLE001 - no record, no call
        return Decision(False, f"the call could not be recorded ({type(e).__name__}), so it is denied")
    b = r["body"]
    if idem is None or b["data"] == data:
        return d
    same = (b["actor"] == actor and b["subject"] == str(tool) and b["data"].get("phase") == "pre"
            and b["data"].get("resource") == resource and b["data"].get("args") == args)
    if same and b["data"].get("allowed") is True and d.allowed:
        return d   # a retry of an allowed request that the policy still allows: no second receipt
    if same and b["data"].get("allowed") is not True:
        return Decision(False, str(b["data"].get("reason")))   # a denied call stays denied for its id
    deny = d if same else Decision(False, "this call id was already used for a different call, so it is denied")
    try:
        chain.append("call", actor=actor, subject=str(tool), idem=f"refused:{call_id}",   # seal_call checks this
                     data={**data, "allowed": False, "reason": deny.reason, "retry_of": call_id})
    except Exception:  # noqa: BLE001
        pass
    return deny


def seal_call(chain: Chain, *, call_id: str, user: str, agent: str, tool: str, success: bool,
              output: Any) -> Decision:
    """After a tool ran: pass its result on only if an allowed call for the same person and tool is on record.
    Writes one ``call`` receipt (phase ``post``) naming the receipt it seals. Only an allowed seal takes the call id,
    so a mismatched result for someone else's id can't block the honest one."""
    actor = {"user": str(user), "agent": str(agent)}
    try:
        pre = recorded(chain, f"call:{call_id}")
        ok = (pre is not None and pre["body"]["data"].get("allowed") is True and pre["body"]["actor"] == actor
              and pre["body"]["subject"] == str(tool) and recorded(chain, f"refused:{call_id}") is None)
        d = Decision(True, "sealed") if ok else Decision(False, "no allowed call is on record for this result")
        out = hashlib.sha256(json.dumps(output, sort_keys=True, default=str).encode()).hexdigest()
        r = chain.append("call", actor=actor, subject=str(tool), idem=f"post:{call_id}" if ok else None,
                         data={"phase": "post", "of": pre["id"] if pre else None, "success": bool(success),
                               "output_sha256": out, "allowed": d.allowed, "reason": d.reason})
    except Exception as e:  # noqa: BLE001
        return Decision(False, f"the result could not be recorded ({type(e).__name__}), so it is withheld")
    if r["body"]["data"].get("output_sha256") != out:   # a replay of the id with a different result
        return Decision(False, "a different result was already sealed for this call, so this one is withheld")
    return Decision(r["body"]["data"].get("allowed") is True, str(r["body"]["data"].get("reason")))


def filter_tools(authz: Authorizer, user: str, agent: str, tools: list[str]) -> list[str]:
    """The tools this person's agent may see: those the policy allows at tool level (backs tools/list)."""
    return [t for t in tools if _ask(authz, user, agent, t, None).allowed]
