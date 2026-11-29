"""Run the agent: Claude (Agent SDK) with only the four lpa tools, no built-in tools, acting for one named person.

Two paths, and the run says which one it took:
- ``arcade`` (the default; needs ARCADE_API_KEY): each tool the model calls is ``POST /v1/tools/execute`` for
  ``Lpa.<Tool>`` with ``user_id`` = the person. Arcade runs its Contextual Access hooks (our ``lpa hooks``) and then
  our tool server (``lpa worker``), so every model-driven call passes Arcade and our check. Arcade's refusals come
  back to the model as tool errors; Arcade being unreachable is an error, never an empty success.
- ``direct`` (``--direct``): the tools run in this process through ``tools.call``, so each call still passes
  ``gate_call``, but Arcade is not involved.

The model comes from LPA_MODEL (default claude-sonnet-5-5).
"""
from __future__ import annotations

import json
import os
from datetime import date
from typing import Any, Callable

import httpx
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
ARCADE_URL = "https://api.arcade.dev"
PATHS = {"arcade": "through Arcade: Arcade checks each tool call with our policy hooks, then runs it on our tool server",
         "direct": "in this process (--direct): each tool call is checked against our policy here; Arcade is not used"}


class NotConfigured(RuntimeError):
    """The run can't start as asked (no Arcade key, or a policy passed for the Arcade path)."""


def arcade_name(tool: str) -> str:
    """list_grants -> Lpa.ListGrants (the name Arcade gives our tool server's tools)."""
    return "Lpa." + "".join(w.capitalize() for w in tool.split("_"))


class ArcadeTools:
    """Calls our tools through Arcade's ``tools.execute`` for one person. Returns the tool's value, or
    ``{"error": ...}`` for anything else: a refusal, an unknown tool, a failed tool, or Arcade not answering."""

    def __init__(self, api_key: str, user: str, *, client: httpx.Client | None = None):
        if not api_key or not user:
            raise ValueError("an Arcade API key and a named person are both needed")
        self.user = user
        # trust_env=False: a proxy variable must not be able to send the key and every call somewhere else
        self._http = client or httpx.Client(base_url=ARCADE_URL, timeout=60, trust_env=False)
        self._auth = {"Authorization": f"Bearer {api_key}"}

    def __call__(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        try:
            r = self._http.post("/v1/tools/execute", headers=self._auth,
                                json={"tool_name": arcade_name(tool), "input": args, "user_id": self.user})
        except httpx.HTTPError as e:
            return {"error": f"Arcade could not be reached ({type(e).__name__}), so the call did not run"}
        try:
            body = r.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return {"error": f"Arcade answered {r.status_code} with no readable result, so the call did not run"}
        if r.status_code != 200:
            why = ": ".join(str(x) for x in (body.get("name"), body.get("message") or body.get("error")) if x)
            return {"error": f"Arcade refused the call ({r.status_code}): {why or 'no reason given'}"}
        out = body.get("output") if isinstance(body.get("output"), dict) else {}
        err = out.get("error")
        if body.get("success") is not True or err:
            msg = err.get("message") if isinstance(err, dict) else None
            return {"error": f"Arcade refused or failed the call: {msg or body.get('status') or 'no reason given'}"}
        value = out.get("value")
        if not isinstance(value, dict):
            return {"error": "Arcade said the call succeeded but returned no result, so it is treated as failed"}
        return value


def result(out: dict[str, Any]) -> dict[str, Any]:
    """A tool's answer as the SDK's tool result: a refusal or error is ``is_error``, so the model sees it as one."""
    return {"content": [{"type": "text", "text": json.dumps(out, default=str)}], "is_error": "denied" in out or "error" in out}


def run(eng: Engine, chain: Chain, *, user: str, today: date, authz: Authorizer | None = None,
        prompt: str = PROMPT, direct: bool = False) -> tuple[str, str]:
    """Run the agent for USER. Returns (the path it took, the model's summary).

    On the Arcade path the policy and the record live with ``lpa hooks`` and ``lpa worker`` (their LPA_DB and
    LPA_TUPLES), not with ENG/CHAIN here, so passing ``authz`` without ``direct`` is refused rather than ignored."""
    import anyio
    if not direct and authz is not None:
        raise NotConfigured("a policy can only be passed with --direct; through Arcade, the hooks hold the policy")
    if direct:
        ctx = Ctx(eng, chain, authz if authz is not None else from_env(eng), user, today)
        caller: Callable[[str, dict[str, Any]], dict[str, Any]] = lambda tool, args: call(ctx, tool, **args)  # noqa: E731
        via = "direct"
    else:
        key = os.environ.get("ARCADE_API_KEY", "")
        if not key:
            raise NotConfigured("ARCADE_API_KEY is not set: set it to run the tools through Arcade, or pass --direct")
        caller, via = ArcadeTools(key, user), "arcade"
    return PATHS[via], anyio.run(_run, caller, user, prompt.format(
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
