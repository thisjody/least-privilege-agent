"""Arcade Contextual Access webhooks (Logic Extensions, schema pinned in gateway/schema/schema.yaml).

- ``POST /access``: which tools the person's agent may see (filtered by policy).
- ``POST /pre``: allow or deny one call, through ``gate_call``.
- ``POST /post``: pass the result on only if an allowed call is on record, and seal it with a receipt.
- ``GET /health``.

Every POST needs ``Authorization: Bearer $LPA_HOOK_TOKEN`` (compared in constant time; no token set means every
request is refused). Every lpa tool works on one app, so a call that names no app is denied. Any error in /pre or /post answers ``CHECK_FAILED``; any error in /access answers 500, which a
fail-closed hook treats as a block. Only tools in the ``lpa`` toolkit can ever be allowed.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import re
import time
from typing import Any, Callable

from sqlalchemy.engine import Engine
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from lpa.gateway.core import AGENT, filter_tools, gate_call, seal_call
from lpa.policy.authz import Authorizer, Decision, from_env
from lpa.receipts import Chain

TOOLKIT = "lpa"
MAX_BODY = 1 << 20
log = logging.getLogger("lpa.hooks")


class _Refuse:
    def __init__(self, reason: str):
        self.reason = reason

    def check(self, user: str, agent: str, tool: str, resource: str | None) -> Decision:
        return Decision(False, self.reason)


def _tool_id(tool: Any) -> tuple[str, bool]:
    """Arcade's ToolInfo -> (our tool id, is it in the lpa toolkit). 'ProposeCut' and 'propose_cut' both map to
    'propose_cut'."""
    name, kit = tool["name"], tool["toolkit"]
    if not isinstance(name, str) or not isinstance(kit, str):
        raise ValueError("tool name and toolkit must be text")
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower(), kit.lower() == TOOLKIT


def _user(ctx: Any) -> str:
    """The named person. Empty when a headless agent calls with no person; the policy then denies."""
    u = ctx.get("user_id") if isinstance(ctx, dict) else None
    return u if isinstance(u, str) else ""


def create_app(eng: Engine, chain: Chain, authz: Authorizer | None = None, *, token: str | None = None) -> Starlette:
    authz = authz if authz is not None else from_env(eng)
    secret = (token if token is not None else os.environ.get("LPA_HOOK_TOKEN", "")).encode()

    def authed(req: Request) -> bool:
        scheme, _, got = req.headers.get("authorization", "").partition(" ")
        return bool(secret) and scheme.lower() == "bearer" and hmac.compare_digest(got.strip().encode(), secret)

    async def body(req: Request) -> dict[str, Any]:
        buf = b""
        async for chunk in req.stream():
            buf += chunk
            if len(buf) > MAX_BODY:
                raise ValueError("request too large")
        payload = json.loads(buf)
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        return payload

    def pre(p: dict[str, Any]) -> dict[str, Any]:
        tool, inputs, ctx, exec_id = p["tool"], p["inputs"], p["context"], p["execution_id"]
        if not isinstance(inputs, dict) or not isinstance(exec_id, str):
            raise ValueError("inputs must be an object and execution_id text")
        name, ours = _tool_id(tool)
        d = gate_call(authz if ours else _Refuse("that tool is not in the lpa toolkit"), chain, user=_user(ctx),
                      agent=AGENT, tool=name, resource=inputs.get("app") or "", args=inputs, call_id=f"arcade:{exec_id}")
        return {"code": "OK"} if d.allowed else {"code": "CHECK_FAILED", "error_message": d.reason}

    def post(p: dict[str, Any]) -> dict[str, Any]:
        exec_id = p["execution_id"]
        if not isinstance(exec_id, str):
            raise ValueError("execution_id must be text")
        name, _ = _tool_id(p["tool"])
        d = seal_call(chain, call_id=f"arcade:{exec_id}", user=_user(p["context"]), agent=AGENT, tool=name,
                      success=p.get("success") is True, output=p.get("output"))
        return {"code": "OK"} if d.allowed else {"code": "CHECK_FAILED", "error_message": d.reason}

    def access(p: dict[str, Any]) -> dict[str, Any]:
        user, kits = p.get("user_id"), p["toolkits"]
        user = user if isinstance(user, str) else ""
        if not isinstance(kits, dict):
            raise ValueError("toolkits must be an object")
        only: dict[str, Any] = {}
        for kit, info in kits.items():
            tools = info["tools"] if isinstance(info, dict) else None
            if not isinstance(tools, dict):
                raise ValueError("each toolkit must list its tools")
            if not isinstance(kit, str) or kit.lower() != TOOLKIT:
                continue
            ids = {n: _tool_id({"name": n, "toolkit": kit})[0] for n in tools}
            keep = set(filter_tools(authz, user, AGENT, sorted(set(ids.values()))))
            allowed = {n: v for n, v in tools.items() if ids[n] in keep}
            if allowed:
                only[kit] = {"tools": allowed}
        # 'only' hides everything not listed. With nothing allowed, name every tool in 'deny' instead, so an empty
        # 'only' can never be read as "no change".
        return {"only": only} if only else {"deny": kits}

    def hook(fn: Callable[[dict[str, Any]], dict[str, Any]], fail: Callable[[str], JSONResponse]):
        async def handle(req: Request) -> JSONResponse:
            t0 = time.perf_counter()
            if not authed(req):
                return JSONResponse({"error": "not authorized", "code": "CHECK_FAILED"}, status_code=401)
            try:
                out = await run_in_threadpool(fn, await body(req))
                resp = JSONResponse(out)
                log.info("hook %s answered %s in %.2f ms", req.url.path, out.get("code") or next(iter(out), "-"),
                         (time.perf_counter() - t0) * 1000)
            except Exception as e:  # noqa: BLE001 - any error is a deny
                log.warning("hook %s denied on error after %.2f ms: %r", req.url.path,
                            (time.perf_counter() - t0) * 1000, e)
                return fail(f"the request could not be checked ({type(e).__name__}), so it is denied")
            return resp
        return handle

    def check_failed(msg: str) -> JSONResponse:
        return JSONResponse({"code": "CHECK_FAILED", "error_message": msg})

    def server_error(msg: str) -> JSONResponse:
        return JSONResponse({"error": msg, "code": "CHECK_FAILED"}, status_code=500)

    async def health(_req: Request) -> JSONResponse:
        try:
            await run_in_threadpool(chain.count)
            return JSONResponse({"status": "healthy"})
        except Exception:  # noqa: BLE001
            return JSONResponse({"status": "unhealthy"}, status_code=503)

    return Starlette(routes=[
        Route("/access", hook(access, server_error), methods=["POST"]),
        Route("/pre", hook(pre, check_failed), methods=["POST"]),
        Route("/post", hook(post, check_failed), methods=["POST"]),
        Route("/health", health, methods=["GET"]),
    ])
