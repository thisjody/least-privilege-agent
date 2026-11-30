"""Run the agent: Claude (Agent SDK) with only the four lpa tools, no built-in tools, acting for one named person.

The tools run in this process through ``tools.call``, so every call the model makes passes ``gate_call`` (the
policy check and a signed receipt) first. A refusal comes back to the model as a tool error.

The model comes from LPA_MODEL (default claude-sonnet-5-5).
"""
from __future__ import annotations

import json
import os
from datetime import date
from typing import Any, Callable

from sqlalchemy.engine import Engine

from lpa.agent import tools as lpa_tools
from lpa import store
from lpa.agent.tools import TOOLS, Ctx, call
from lpa.models import REASONS
from lpa.policy.authz import Authorizer, from_env
from lpa.receipts import Chain

PROMPT = ("Find access nobody uses. For each app, read its grants, usage and proposal groups, then propose a cut for "
          "each class whose evidence is clear. You cannot remove access; people decide. Finish with a short summary.\n"
          "The apps: {apps}.\n"
          "A class is an app, a permission set from list_grants, and a reason, one of: {reasons}. propose_cut proposes "
          "only the grants the rules find for that class, so a class with none changes nothing.")
SYSTEM = ("You review access for {user}. Use only the lpa tools. Propose; never claim anything was removed. "
          "If a tool says a call was denied or refused, do not retry it.")
_SCHEMAS = {"list_grants": {"app": str}, "usage_summary": {"app": str}, "list_groups": {"app": str},
            "propose_cut": {"app": str, "permset": str, "reason": str}}
def result(out: dict[str, Any]) -> dict[str, Any]:
    """A tool's answer as the SDK's tool result: a refusal or error is ``is_error``, so the model sees it as one."""
    return {"content": [{"type": "text", "text": json.dumps(out, default=str)}], "is_error": "denied" in out or "error" in out}


def run(eng: Engine, chain: Chain, *, user: str, today: date, authz: Authorizer | None = None,
        prompt: str = PROMPT) -> str:
    """Run the agent for USER and return the model's summary."""
    import anyio
    ctx = Ctx(eng, chain, authz if authz is not None else from_env(eng), user, today)
    caller: Callable[[str, dict[str, Any]], dict[str, Any]] = lambda tool, args: call(ctx, tool, **args)  # noqa: E731
    return anyio.run(_run, caller, user, prompt.format(
        apps=", ".join(apps(eng)), reasons=", ".join(f"`{r}`" for r in REASONS)))


def apps(eng: Engine) -> list[str]:
    """Every app with a current grant. The tools take an app but none lists them, so the prompt names them all;
    the policy, not the list, decides which ones the agent may read."""
    with eng.connect() as c:
        return sorted({r.app for r in c.execute(store.grants.select().where(store.grants.c.present))})


async def _run(caller: Callable[[str, dict[str, Any]], dict[str, Any]], user: str, prompt: str) -> str:
    import anyio
    from claude_agent_sdk import ClaudeAgentOptions, ResultMessage, create_sdk_mcp_server, query, tool

    def wrap(name: str):  # noqa: ANN202
        @tool(name, (getattr(lpa_tools, name).__doc__ or name).split("\n")[0], _SCHEMAS[name])
        async def t(args: dict[str, Any]) -> dict[str, Any]:
            return result(await anyio.to_thread.run_sync(lambda: caller(name, dict(args))))
        return t

    server = create_sdk_mcp_server("lpa", tools=[wrap(n) for n in TOOLS])
    opts = ClaudeAgentOptions(model=os.environ.get("LPA_MODEL", "claude-sonnet-5-5"),
                              system_prompt=SYSTEM.format(user=user), mcp_servers={"lpa": server},
                              tools=[], allowed_tools=[f"mcp__lpa__{n}" for n in TOOLS], max_turns=60,
                              # no built-in tools, no settings, hooks or MCP servers from disk: only the four lpa tools
                              setting_sources=[], strict_mcp_config=True)
    out = ""
    async for msg in query(prompt=prompt, options=opts):
        if isinstance(msg, ResultMessage):
            out = msg.result or ""
    return out
