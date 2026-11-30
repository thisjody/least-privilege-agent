"""The one gate every agent tool call passes: ask the policy, write a signed ``call`` receipt, then answer.

Every agent tool call (agent/tools.py) goes through ``gate_call``. A call is allowed only if the policy said yes AND
its receipt is written; anything else is a deny.
"""
from __future__ import annotations

from typing import Any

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


def gate_call(authz: Authorizer, chain: Chain, *, user: str, agent: str, tool: str, resource: str | None,
              args: dict[str, Any]) -> Decision:
    """Allow or deny one call, with exactly one ``call`` receipt for it."""
    d = _ask(authz, user, agent, tool, resource)
    try:
        chain.append("call", actor={"user": str(user), "agent": str(agent)}, subject=str(tool),
                     data={"phase": "pre", "resource": resource, "args": args, "allowed": d.allowed, "reason": d.reason})
    except Exception as e:  # noqa: BLE001 - no record, no call
        return Decision(False, f"the call could not be recorded ({type(e).__name__}), so it is denied")
    return d
