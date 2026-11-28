"""Run the agent: Claude (Agent SDK) with only the four lpa tools, no built-in tools, acting for one named person.

The model comes from LPA_MODEL (default claude-sonnet-5-5). Tools run in-process through ``tools.call``, so every
call passes ``gate_call``. Not exercised by the tests (they call the tools directly, with no model).
"""
from __future__ import annotations

import json
import os
from datetime import date
from typing import Any

from sqlalchemy.engine import Engine

from lpa.agent import tools as lpa_tools
from lpa.agent.tools import TOOLS, Ctx, call
from lpa.policy.authz import Authorizer, from_env
from lpa.receipts import Chain

PROMPT = ("Find access nobody uses. For each app, read its grants, usage and proposal groups, then propose a cut for "
          "each class whose evidence is clear. You cannot remove access; people decide. Finish with a short summary.")
SYSTEM = ("You review access for {user}. Use only the lpa tools. Propose; never claim anything was removed. "
          "If a tool says a call was denied, do not retry it.")
_SCHEMAS = {"list_grants": {"app": str}, "usage_summary": {"app": str}, "list_groups": {"app": str},
            "propose_cut": {"app": str, "permset": str, "reason": str}}


def run(eng: Engine, chain: Chain, *, user: str, today: date, authz: Authorizer | None = None,
        prompt: str = PROMPT) -> str:
    import anyio
    ctx = Ctx(eng, chain, authz if authz is not None else from_env(eng), user, today)
    return anyio.run(_run, ctx, prompt)


async def _run(ctx: Ctx, prompt: str) -> str:
    import anyio
    from claude_agent_sdk import ClaudeAgentOptions, ResultMessage, create_sdk_mcp_server, query, tool

    def wrap(name: str):  # noqa: ANN202
        @tool(name, (getattr(lpa_tools, name).__doc__ or name).split("\n")[0], _SCHEMAS[name])
        async def t(args: dict[str, Any]) -> dict[str, Any]:
            out = await anyio.to_thread.run_sync(lambda: call(ctx, name, **args))
            return {"content": [{"type": "text", "text": json.dumps(out, default=str)}], "is_error": "denied" in out or "error" in out}
        return t

    server = create_sdk_mcp_server("lpa", tools=[wrap(n) for n in TOOLS])
    opts = ClaudeAgentOptions(model=os.environ.get("LPA_MODEL", "claude-sonnet-5-5"),
                              system_prompt=SYSTEM.format(user=ctx.user), mcp_servers={"lpa": server},
                              tools=[], allowed_tools=[f"mcp__lpa__{n}" for n in TOOLS], max_turns=60,
                              # no built-in tools, no settings, hooks or MCP servers from disk: only the four lpa tools
                              setting_sources=[], strict_mcp_config=True)
    result = ""
    async for msg in query(prompt=prompt, options=opts):
        if isinstance(msg, ResultMessage):
            result = msg.result or ""
    return result

