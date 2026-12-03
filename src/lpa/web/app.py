"""The dashboard an IAM admin uses: cards riskiest first, applied changes with undo, templates, and the signed record.

Server-rendered (Starlette + Jinja2). Every POST carries a CSRF token. Only a template's approver may answer its
cards, undo its changes or edit it; everyone else sees read-only pages. Changes go through ``lpa.apply`` (imported
when used), so the dashboard itself never touches a grant. Changes run one at a time: each, in its turn, checks the
form's CSRF token, asks Okta about the person (with Okta sign-in), checks the card, then runs in a worker thread, so
every other request is still served meanwhile.
"""
from __future__ import annotations

import asyncio
import hmac
import importlib
import json
import logging
import os
import secrets
import threading
import time
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import case, func, select
from sqlalchemy.exc import IntegrityError
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from lpa import receipts, rules, store
from lpa.decide import MIN_N
from lpa.models import SEVERITY_ORDER, ClassKey, Replay, Template, approver_group, in_group, to_dict

log = logging.getLogger("lpa.web")
HERE = Path(__file__).parent
SAMPLE = 8            # grants shown per card before "show all"
RECORD_LIMIT = 50     # latest records shown
SIGN_IN_FOR = 3600    # seconds a sign-in lasts, however active; Okta is also asked about the person before each change
FULL_CHECK_EVERY = 60  # seconds between full checks of the record; new receipts are checked on every visit
SMALL_FORM = 4 * 1024  # bytes: a form that carries only its token (sign-out), which anyone may post
FORM_LIMIT = 16 * 1024 * 1024  # bytes: the largest form body read (a card answered with "Show all" costs about
                               # 110 bytes an account, so about 140,000 accounts fit)
LOCAL_HOSTS = ["localhost", "127.0.0.1"]
CLOCK_SKEW = 60       # seconds a sign-in time may be ahead of this server's clock (after a small step back)
ANSWERS = ("approved", "approved_except", "rejected")
NO_ANSWER = "none"    # what a form's hidden default button sends when Enter submits it: never a change
RISK = {"HIGH": "High risk", "MED": "Medium risk", "LOW": "Low risk"}
REASON = {"unused": "haven't used it in {w} days",
          "inactive_user": "belong to people who are no longer active",
          "contractor_ended": "belong to contractors whose contract has ended"}
KIND = {"call": "Agent call", "propose": "Proposed", "decide": "Routed", "approve": "Approver's answer",
        "apply_intent": "Removal started", "apply_done": "Removed", "undo_intent": "Restore started",
        "undo_done": "Restored", "template_edit": "Template changed", "denied": "Refused"}
STATE = {"approved": "Approved", "approved_except": "Approved with exceptions", "rejected": "Rejected",
         "pending": "Waiting", "applied": "Applied automatically", "undone": "Undone"}
HEADERS = [(b"content-security-policy", b"default-src 'self'; frame-ancestors 'none'; form-action 'self'"),
           (b"x-frame-options", b"DENY"), (b"x-content-type-options", b"nosniff"),
           (b"referrer-policy", b"same-origin"), (b"cache-control", b"no-store")]


def _now() -> float:
    """Wall-clock time, for the sign-in time kept in the session cookie."""
    return time.time()


def _mono() -> float:
    """A clock that never steps back, for when the next full check of the record is due."""
    return time.monotonic()


def _one_line(text: str, limit: int = 200) -> str:
    """Text from outside (a query parameter in an error) made safe for one log line."""
    return "".join(ch if ch.isprintable() else "?" for ch in text)[:limit]


class _SecurityHeaders:
    def __init__(self, app: Any):
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        async def send_with(msg: dict) -> None:
            if msg["type"] == "http.response.start":
                msg["headers"] = list(msg.get("headers", [])) + HEADERS
            await send(msg)
        await self.app(scope, receive, send_with)


def _identity() -> tuple[str | None, Any, str, bool]:
    """(dev user, Okta client, session secret, https-only cookie). Refuses to start on an unsafe setup."""
    dev = os.environ.get("LPA_DEV_USER", "").strip()
    org = os.environ.get("OKTA_ORG_URL", "").strip()
    secret = os.environ.get("LPA_SESSION_SECRET", "")
    if dev and org:
        raise RuntimeError("Set LPA_DEV_USER (local use) or OKTA_ORG_URL (Okta sign-in), not both.")
    if dev:
        return dev, None, secret or secrets.token_urlsafe(32), False
    if not org:
        raise RuntimeError("Set LPA_DEV_USER for local use, or OKTA_ORG_URL, OKTA_CLIENT_ID, OKTA_CLIENT_SECRET "
                           "and LPA_BASE_URL for Okta sign-in.")
    if len(secret) < 32:
        raise RuntimeError("LPA_SESSION_SECRET must be set (32 or more characters) to sign session cookies.")
    from lpa.web.oidc import OktaOIDC
    base = os.environ.get("LPA_BASE_URL", "").strip()
    oidc = OktaOIDC(org, os.environ.get("OKTA_CLIENT_ID", ""), os.environ.get("OKTA_CLIENT_SECRET", ""), base)
    return None, oidc, secret, base.startswith("https://")


def history_header(c: Any, today: date) -> dict[str, str]:
    """The header's history pill. Unused is measured on each app's own unbroken run of fully read days that reaches
    today (``rules.history``), so the pill gives the shortest and longest of those runs, flags each app whose run
    doesn't reach today, and names every app's run in its title."""
    present = select(store.grants.c.app).where(store.grants.c.present.is_(True)).distinct()
    apps = sorted(set(c.execute(select(store.coverage.c.app).distinct()).scalars()) | set(c.execute(present).scalars()))
    runs, stale, lines = [], 0, []
    for a in apps:
        h = rules.history(c, a, today)
        if isinstance(h, str):
            stale += 1
            lines.append(f"{a}: {h}")
        else:
            runs.append((h[1] - h[0]).days + 1)
            lines.append(f"{a}: {_plural(runs[-1], 'day')}, {h[0].isoformat()} to {h[1].isoformat()}")
    lo, hi = min(runs, default=0), max(runs, default=0)
    text = "History: " + (f"{hi} days" if lo == hi else f"{lo}–{hi} days")
    if stale:
        text += f" · {_plural(stale, 'app')} not current"
    title = "Unbroken days of fully read sign-ins per app, up to today:\n" + "\n".join(lines) if lines \
        else "No app's sign-ins have been read yet"
    return {"text": text, "title": title, "warn": "warn" if stale else ""}


def _plural(n: int, word: str) -> str:
    return f"{n:,} {word}" + ("" if n == 1 else "s")


def _span(days: int) -> str:
    return "the last year" if days >= 360 else f"the last {_plural(days, 'day')}"


def replay_line(rp: Replay) -> tuple[str, bool]:
    """The one sentence that says whether history backs this removal, and whether it reads as safe."""
    if rp.n == 0:
        return (f"No past cases like this in {_span(rp.days_seen)} of history, "
                "so there is no evidence yet that it is safe."), False
    pct = f" ({rp.k / rp.n:.0%})" if rp.k else ""
    return f"{rp.k:,} of {rp.n:,} past cases would have broken in {_span(rp.days_seen)}{pct}.", rp.k == 0


def risk_order(cl: dict) -> tuple:
    rp = cl["replay"]
    return (-SEVERITY_ORDER[cl["severity"]], -rp.rate, -len(cl["grant_ids"]), cl["id"])


def _load_classes(c: Any, *where: Any) -> list[dict]:
    out = []
    for r in c.execute(select(store.classes).where(*where)).mappings():
        key = ClassKey.parse(r["id"])
        out.append(dict(r, key=key, replay=Replay(r["replay_k"], r["replay_n"], r["days_seen"]),
                        grant_ids=json.loads(r["grant_ids"]), template=store.get_template(c, key.permset)))
    return out


def _grant_rows(c: Any, ids: list[str]) -> list[dict]:
    if not ids:
        return []
    g, u, p = store.grants, store.users, store.proposals
    q = (select(g.c.id, g.c.user, g.c.privilege, g.c.via, g.c.present, u.c.kind, p.c.evidence)
         .select_from(g.outerjoin(u, u.c.id == g.c.user).outerjoin(p, p.c.grant_id == g.c.id))
         .where(g.c.id.in_(ids)).order_by(g.c.id))
    rows = []
    for r in c.execute(q).mappings():
        ev = json.loads(r["evidence"]) if r["evidence"] else {}
        rows.append(dict(r, last_used=ev.get("last_used") or "Never", window=ev.get("window_days")))
    return rows


def template_apps(c: Any) -> tuple[dict[str, set[str]], set[str]]:
    """For the Templates page: the apps each permission set has present grants on, and which of those apps push
    deprovisioning, read the way ``decide`` reads it (``store.apps.provisioning``, or an Okta app never read, which
    counts as on). Display only: ``decide`` is what routes."""
    g = store.grants.c
    by_permset: dict[str, set[str]] = {}
    okta_apps: set[str] = set()
    for permset, app, gid in c.execute(select(g.permset, g.app, g.id).where(g.present.is_(True))):
        by_permset.setdefault(permset, set()).add(app)
        if gid.startswith("okta:"):
            okta_apps.add(app)
    recorded = set(c.execute(select(store.apps.c.id)).scalars())
    return by_permset, store.provisioning_apps(c) | (okta_apps - recorded)


def is_approver(t: Template | None, user: str, groups: tuple[str, ...] = ()) -> bool:
    """The template names this person (Okta logins are case-insensitive, so the match is too), or names an Okta
    group the person's sign-in says they are in (``group:<name>``, exact)."""
    if not t or not user:
        return False
    if approver_group(t.approver):
        return in_group(t.approver, groups)
    return hmac.compare_digest(t.approver.strip().casefold().encode(), user.strip().casefold().encode())


MAX_GROUPS = 200   # kept from the groups claim at sign-in, or Okta's answer before a change; the cookie stays small


def _card(c: Any, cl: dict, user: str, groups: tuple[str, ...], show_all: bool) -> dict:
    ch = store.changes.c
    # a class that went automatically before it became a card keeps those removals; they aren't the approver's
    # to answer (Undo on Applied puts them back), so the card lists only the accounts still open
    removed = set(c.execute(select(ch.grant_id).where(ch.class_id == cl["id"], ch.done.is_not(None))).scalars())
    ids = [i for i in cl["grant_ids"] if i not in removed]
    shown = _grant_rows(c, ids if show_all else ids[:SAMPLE])
    key, t = cl["key"], cl["template"]
    window = next((r["window"] for r in shown if r["window"]), 90)
    reason = REASON.get(key.reason, "are proposed for removal ({r})").format(w=window, r=key.reason)
    safety, safe = replay_line(cl["replay"])
    return dict(cl, risk=RISK[cl["severity"]], safety=safety, safe=safe, shown=shown, more=len(ids) > len(shown),
                already_removed=len(removed), open_ids=ids,
                sentence=f"Remove {key.permset} access to {key.app} from {_plural(len(ids), 'account')} "
                         f"that {reason}.",
                approver=t.approver if t else None, can_act=is_approver(t, user, groups))


def create_app(eng: Any, chain: receipts.Chain, adapter: Any, *, today: date) -> Starlette:
    dev_user, oidc, secret, https_only = _identity()
    dev_groups = tuple(g.strip() for g in os.environ.get("LPA_DEV_GROUPS", "").split(",") if g.strip()) \
        if dev_user else ()
    jenv = Environment(loader=FileSystemLoader(HERE / "templates"), autoescape=select_autoescape(default=True))
    jenv.filters["plural"] = _plural

    if oidc is not None and not callable(getattr(adapter, "person_now", None)):
        raise RuntimeError("Okta sign-in asks Okta about the person before every change: serve with --org okta.")
    # The sign-ins this process made: session id -> sign-in time. A cookie counts only while its id is here, so
    # sign-out (or a restart) ends every copy of it. Held in memory: the dashboard runs as one process.
    live: dict[str, int] = {}
    live_lock = threading.Lock()
    # Changes (answer, undo, template edit) run one at a time, as they did when they ran on the event loop: each
    # change request holds this lock from its Okta check, through its own checks of the card, to the change itself,
    # so the person and the card are read when its turn comes, not before it waited. The lock is awaited, so waiting
    # holds no thread; the change itself runs in a worker thread (an approve or undo of a large class makes Okta
    # requests per grant and may wait out a rate limit), so every other request is still served.
    change_lock = asyncio.Lock()

    def one_at_a_time(handler: Any) -> Any:
        async def serial(request: Request) -> Response:
            who(request)                  # signed in first: a session never signed in gets no body read
            await checked_form(request)   # read and check the body before queuing: a slow upload holds up only itself
            async with change_lock:
                return await handler(request)
        return serial

    async def one_change(fn: Any, *a: Any, **kw: Any) -> Any:
        return await run_in_threadpool(fn, *a, **kw)

    if oidc is not None:
        host = urlsplit(os.environ.get("LPA_BASE_URL", "").strip()).hostname
        if not host:
            raise RuntimeError("LPA_BASE_URL must be set to the dashboard's address for Okta sign-in.")
        hosts = [host]
    else:
        hosts = LOCAL_HOSTS   # dev mode answers only on this machine's own names (no DNS rebinding)

    def who(request: Request) -> str:
        if dev_user:
            return dev_user
        u, at, sid = request.session.get("user"), request.session.get("at"), request.session.get("sid")
        with live_lock:
            known = isinstance(sid, str) and sid in live
        if u and known and isinstance(at, int) and -CLOCK_SKEW <= _now() - at <= SIGN_IN_FOR:
            return u
        if u:   # expired or ended: sign in again, which asks Okta (and re-reads the groups)
            end(request)
        raise HTTPException(303, headers={"Location": "/login"})

    def end(request: Request) -> None:
        with live_lock:
            live.pop(request.session.get("sid"), None)
        request.session.clear()

    async def confirmed(request: Request) -> Any:
        """For a change, after the form's CSRF check: ask Okta now whether the signed-in person's account is on, and
        take their groups from that answer. Revoking someone in Okta stops their next change, not their next sign-in.
        Returns the checked form. The Okta call runs off the event loop, so a slow Okta stalls only this request."""
        who(request)
        form = await checked_form(request)
        if dev_user:
            return form
        try:
            on, member_of = await run_in_threadpool(adapter.person_now, request.session.get("sub"))
        except Exception as e:  # noqa: BLE001 - fail closed
            log.warning("could not confirm the signed-in person with Okta: %s", _one_line(f"{type(e).__name__}: {e}"))
            raise HTTPException(503, "Okta could not confirm your sign-in just now. Nothing was changed.") from None
        if not on:
            end(request)
            raise HTTPException(403, "Your Okta account is off. Nothing was changed.")
        request.session["groups"] = list(member_of[:MAX_GROUPS])
        return form

    def who_signed_in(request: Request, user: str) -> dict[str, str]:
        """Who is signed in, for the record: the dashboard's user, and their Okta user id when Okta signed them in."""
        sub = None if dev_user else request.session.get("sub")
        return {"user": user, **({"sub": sub} if isinstance(sub, str) and sub else {})}

    def groups(request: Request) -> tuple[str, ...]:
        """The signed-in person's Okta groups: from the ID token at sign-in, then from Okta before each change."""
        if dev_user:
            return dev_groups
        g = request.session.get("groups")
        return tuple(x for x in g if isinstance(x, str)) if isinstance(g, list) else ()

    def csrf(request: Request) -> str:
        tok = request.session.get("csrf")
        if not tok:
            tok = request.session["csrf"] = secrets.token_urlsafe(32)
        return tok

    async def checked_form(request: Request, limit: int = FORM_LIMIT) -> Any:
        """The posted form, once its CSRF token matches the session's. A POST from a session that was never issued
        a token is refused before its body is read, and a body over FORM_LIMIT (or of unstated length) unread."""
        want = request.session.get("csrf")
        if not want:
            raise HTTPException(403, "This form has expired. Reload the page and try again.")
        n = request.headers.get("content-length", "")
        if not n.isdigit():
            raise HTTPException(411, "A form needs its length stated.")
        if int(n) > limit:
            raise HTTPException(413, "That form is too large.")
        form = await request.form(max_fields=max(16, limit // 16))   # "Show all" sends two fields an account
        got = form.get("csrf")
        if not (want and isinstance(got, str) and hmac.compare_digest(want.encode(), got.encode())):
            raise HTTPException(403, "This form has expired. Reload the page and try again.")
        return form

    def field(form: Any, name: str) -> str:
        v = form.get(name)
        return v if isinstance(v, str) else ""

    def fields(form: Any, name: str) -> list[str]:
        return [v for v in form.getlist(name) if isinstance(v, str)]

    def flash(request: Request, text: str, kind: str = "ok") -> None:
        request.session["flash"] = {"text": text, "kind": kind}

    def render(request: Request, name: str, status: int = 200, **ctx: Any) -> HTMLResponse:
        with eng.connect() as c:
            hist = history_header(c, today)
        ctx.setdefault("user", dev_user or request.session.get("user"))
        ctx.update(csrf=csrf(request), history=hist, flash=request.session.pop("flash", None),
                   page=name.removesuffix(".html"), can_sign_out=oidc is not None, today=today)
        return HTMLResponse(jenv.get_template(name).render(**ctx), status_code=status)

    def back(path: str) -> RedirectResponse:
        return RedirectResponse(path, status_code=303)

    def home(request: Request) -> Response:
        return back("/cards")

    def cards(request: Request) -> HTMLResponse:
        user = who(request)
        show = request.query_params.get("all")
        with eng.connect() as c:
            pending = sorted(_load_classes(c, store.classes.c.route == "card", store.classes.c.state == "pending"),
                             key=risk_order)
            items = [_card(c, cl, user, groups(request), cl["id"] == show) for cl in pending]
        return render(request, "cards.html", cards=items, mine=sum(1 for i in items if i["can_act"]))

    async def answer(request: Request) -> Response:
        user = who(request)
        form = await confirmed(request)
        cid, ans = field(form, "class_id"), field(form, "answer")
        if ans == NO_ANSWER:   # Enter in the form (its default button): nothing is answered, nothing recorded
            flash(request, "Nothing was changed. To answer a card, press one of its buttons.", "warn")
            return back("/cards")
        if ans not in ANSWERS:
            raise HTTPException(400, "Unknown answer.")
        ev = field(form, "evidence_hash")
        if not (0 < len(ev) <= 128 and ev.isascii() and ev.isprintable()):   # it goes into a signed receipt
            raise HTTPException(400, "This card's evidence isn't recognised. Reload the page and try again.")
        with eng.connect() as c:
            row = c.execute(select(store.classes).where(store.classes.c.id == cid)).mappings().first()
            t = store.get_template(c, ClassKey.parse(cid).permset) if row else None
        if not row or row["route"] != "card":
            raise HTTPException(404, "No such card.")
        if not is_approver(t, user, groups(request)):
            raise HTTPException(403, "Only this permission set's approver can answer this card.")
        if row["state"] != "pending":
            flash(request, "This card was already answered. Nothing was changed.", "warn")
            return back("/cards")
        except_ids: tuple[str, ...] = ()
        if ans in ("approved", "approved_except"):
            with eng.connect() as c:   # accounts already removed automatically aren't the approver's to answer
                done = set(c.execute(select(store.changes.c.grant_id)
                                     .where(store.changes.c.class_id == cid)).scalars())
            in_class = [g for g in json.loads(row["grant_ids"]) if g not in done]
            shown = fields(form, "shown")
        if ans == "approved":
            # The boxes start checked, and an unchecked account is meant to keep its access: "Approve all" sent with
            # one unchecked (an account shown and not kept, or keep fields short of the card) is refused, not applied.
            keep = set(fields(form, "keep"))
            seen = (set(shown) or (set(in_class) if keep else set())) & set(in_class)
            if seen - keep:
                raise HTTPException(400, 'Some accounts are unchecked, and "Approve: remove all" would remove them '
                                         'too. Nothing was changed. To keep them, show all accounts and use '
                                         '"Remove N checked, keep M".')
        if ans == "approved_except":
            if not set(in_class) <= set(shown):          # never remove an account the approver didn't see
                raise HTTPException(400, "Show all accounts before approving only the checked ones.")
            keep = set(fields(form, "keep"))
            except_ids = tuple(g for g in in_class if g not in keep)
            # apply.approve refuses approve-except with nothing kept, and with nothing removed it would be a rejection
            # recorded as an approval: both are refused here, before apply, so nothing is recorded
            if not except_ids:
                raise HTTPException(400, 'Every account is checked, so nothing would be kept. Nothing was changed. '
                                         'To remove them all, use "Approve: remove all".')
            if len(except_ids) == len(in_class):
                raise HTTPException(400, 'Nothing is checked, so nothing would be removed. Nothing was changed. To '
                                         'keep every account, use "Reject: keep all".')
        apply = importlib.import_module("lpa.apply")
        failed = False
        # A named approver: the template's own spelling, which apply compares exactly. A group: the person, and the
        # groups Okta just gave for them, which apply checks against the template again.
        extra = {"groups": groups(request)} if approver_group(t.approver) else {}
        try:
            await one_change(apply.approve, eng, chain, adapter, class_id=cid, approver=user if extra else t.approver,
                             evidence_hash=field(form, "evidence_hash"), answer=ans, except_ids=except_ids,
                             signed_in=who_signed_in(request, user), **extra)
        except Exception:  # noqa: BLE001 - the admin gets a plain message; the detail goes to the log
            log.exception("approve failed for %s", cid)
            failed = True
        with eng.connect() as c:
            state = c.execute(select(store.classes.c.state).where(store.classes.c.id == cid)).scalar()
        if failed and state != "pending":
            flash(request, "Not done: it failed partway. Check Applied and the record before trying again.", "warn")
        elif failed or state != ans:
            flash(request, "Not done. The card may have changed since you opened it. Reload and look again.", "warn")
        elif ans == "rejected":
            flash(request, f"Rejected. Nothing was removed from {ClassKey.parse(cid).app}.")
        else:
            kept = f", keeping {_plural(len(except_ids), 'account')}" if except_ids else ""
            flash(request, f"Approved{kept}. See Applied to undo.")
        return back("/cards")

    def applied(request: Request) -> HTMLResponse:
        user = who(request)
        ch = store.changes
        q = (select(ch.c.class_id, func.count().label("n"),
                    func.sum(case((ch.c.undo_done.is_not(None), 1), else_=0)).label("undone"))
             .where(ch.c.done.is_not(None)).group_by(ch.c.class_id))
        with eng.connect() as c:
            counts = {r["class_id"]: r for r in c.execute(q).mappings()}
            rows = sorted(_load_classes(c, store.classes.c.id.in_(list(counts))), key=risk_order) if counts else []
        for r in rows:
            n, undone = counts[r["id"]]["n"], counts[r["id"]]["undone"] or 0
            t = r["template"]
            r.update(removed=n - undone, undone=undone, how="Automatic" if r["route"] == "auto" else
                     STATE.get(r["state"], r["state"]),
                     can_act=is_approver(t, user, groups(request)))
        return render(request, "applied.html", rows=rows)

    async def undo(request: Request) -> Response:
        user = who(request)
        form = await confirmed(request)
        cid = field(form, "class_id")
        with eng.connect() as c:
            exists = c.execute(select(store.classes.c.id).where(store.classes.c.id == cid)).scalar()
            t = store.get_template(c, ClassKey.parse(cid).permset) if exists else None
        if not exists:
            raise HTTPException(404, "No such change.")
        if not is_approver(t, user, groups(request)):
            raise HTTPException(403, "Only this permission set's approver can undo this change.")
        ch = store.changes

        def still_removed() -> int:   # includes removals still in flight: their access may already be gone
            with eng.connect() as c:
                return c.execute(select(func.count()).select_from(ch).where(
                    ch.c.class_id == cid, ch.c.undo_done.is_(None))).scalar() or 0
        if not still_removed():
            flash(request, "Nothing to undo: no access from this group is removed right now.", "warn")
            return back("/applied")
        apply = importlib.import_module("lpa.apply")
        result: dict = {}
        try:
            result = await one_change(apply.undo, eng, chain, adapter, class_id=cid, by=user) or {}
        except Exception:  # noqa: BLE001
            log.exception("undo failed for %s", cid)
        # held: this undo found the access still in the org and stopped the removal before it was made. Taken from
        # what this call reported, never from older records: anything else not restored (made, or its outcome
        # unknown because the org didn't answer) may still be removed.
        held = result.get("held", 0) if isinstance(result, dict) else 0
        left = max(still_removed() - held, 0)
        if left:
            flash(request, f"Not fully undone: {_plural(left, 'account')} still removed. Try again.", "warn")
        elif held:
            stopped = "1 removal was stopped before it was made" if held == 1 else \
                f"{held} removals were stopped before they were made"
            flash(request, f"Undone. Access is restored; {stopped}. If one lands anyway, the next lpa reconcile "
                           "puts it back.")
        else:
            flash(request, "Undone. Access is restored.")
        return back("/applied")

    def templates_page(request: Request) -> HTMLResponse:
        user = who(request)
        with eng.connect() as c:
            ts = store.all_templates(c)
            apps, pushes = template_apps(c)
        rows = []
        for t in ts:
            on = sorted(apps.get(t.permset, ()))
            deprov = [a for a in on if a in pushes]
            rows.append(dict(to_dict(t), can_act=is_approver(t, user, groups(request)), apps=on, deprov=deprov,
                             never=bool(on) and len(deprov) == len(on), min_n=MIN_N))
        return render(request, "templates.html", rows=rows)

    async def save_template(request: Request) -> Response:
        user = who(request)
        form = await confirmed(request)
        if field(form, "do") == NO_ANSWER:   # Enter in a field (the form's default button): nothing is saved
            flash(request, "Not saved. To save a template, press Save.", "warn")
            return back("/templates")
        if field(form, "do") != "save":      # only the Save button saves
            raise HTTPException(400, "Not saved: this form wasn't sent by its Save button.")
        permset = field(form, "permset")
        try:
            pct = float(field(form, "threshold"))
            cap = int(field(form, "daily_cap"))
        except ValueError:
            pct, cap = -1.0, -1
        approver, ceiling = field(form, "approver").strip(), field(form, "ceiling")
        if not approver or approver == "group:" or not 0 <= pct <= 100 or cap < 0 or ceiling not in ("LOW", "MED"):
            flash(request, "Not saved. Check the approver, the break rate (0 to 100), the risk level and the daily "
                           "limit.", "warn")
            return back("/templates")
        member_of = groups(request)

        def save() -> bool:
            for _ in range(5):   # the record append joins this transaction, so a lost race retries the whole save
                try:
                    with store.tx(eng) as c:
                        old = store.get_template(c, permset)
                        if old is None:
                            raise HTTPException(404, "No such template.")
                        if not is_approver(old, user, member_of):
                            raise HTTPException(403, "Only this template's approver can change it.")
                        new = Template(permset=permset, approver=approver, auto=field(form, "auto") == "on",
                                       threshold=round(pct / 100, 6), ceiling=ceiling, daily_cap=cap)
                        store.put_template(c, new)
                        chain.append("template_edit", actor={"user": user, "agent": "dashboard"}, subject=permset,
                                     data={"before": to_dict(old), "after": to_dict(new)}, conn=c)
                    return True
                except IntegrityError:
                    continue
            return False
        if not await one_change(save):
            flash(request, "Not saved: the record was busy. Try again.", "warn")
            return back("/templates")
        flash(request, f"Saved {permset}. The change is in the record.")
        return back("/templates")

    checked: dict[str, Any] = {"full_at": None, "n": 0, "prev": None, "problems": []}
    check_lock = threading.Lock()

    def check_record() -> tuple[int, list[str]]:
        """The whole record is checked at most once a minute; in between, only the receipts added since. One check
        runs at a time, so many visits cost no more than one."""
        pk = chain.signer.public_key
        with check_lock:
            now = _mono()
            if checked["full_at"] is None or now - checked["full_at"] >= FULL_CHECK_EVERY:
                rs = chain.all()
                checked.update(full_at=now, n=len(rs), prev=rs[-1]["id"] if rs else None,
                               problems=receipts.verify(rs, pk))
            else:
                new = chain.since(checked["n"])
                if new:
                    checked["problems"] = checked["problems"] + receipts.verify(new, pk, start=checked["n"],
                                                                                prev=checked["prev"])
                    checked.update(n=checked["n"] + len(new), prev=new[-1]["id"])
            return checked["n"], list(checked["problems"])

    def record(request: Request) -> HTMLResponse:
        who(request)
        shown = chain.latest(RECORD_LIMIT)       # read first, so every row shown is covered by the check below
        total, problems = check_record()
        latest = [dict(seq=r["body"]["seq"], at=r["body"]["at"], kind=KIND.get(r["body"]["kind"], r["body"]["kind"]),
                       actor=r["body"]["actor"], subject=r["body"]["subject"], id=r["id"], prev=r["body"]["prev"],
                       data=json.dumps(r["body"]["data"], sort_keys=True)[:160])
                  for r in shown]
        return render(request, "record.html", latest=latest, total=total, problems=problems)

    def signed_in(request: Request) -> bool:
        try:
            who(request)
            return True
        except HTTPException:
            return False

    def login(request: Request) -> Response:
        if dev_user or signed_in(request):   # a link to /login can't start a sign-in over a live one
            return back("/cards")
        from lpa.web.oidc import SignInError
        try:
            return back(oidc.start(request.session))
        except SignInError as e:
            log.warning("sign-in start failed: %s", _one_line(str(e)))
            return render(request, "signed_out.html", 502, message="Okta could not be reached. Try again shortly.")

    def callback(request: Request) -> Response:
        from lpa.web.oidc import SignInError
        if dev_user or "oidc" not in request.session:
            return back("/cards")   # no sign-in in progress: leave the session as it is
        try:
            user, member_of, sub = oidc.finish(request.session, dict(request.query_params))
        except SignInError as e:
            log.warning("sign-in refused: %s", _one_line(str(e)))
            return render(request, "signed_out.html", 403, message="Sign-in was refused. Try again.")
        end(request)
        now, sid = int(_now()), secrets.token_urlsafe(32)
        with live_lock:
            for old in [k for k, t in live.items() if now - t > SIGN_IN_FOR + CLOCK_SKEW]:
                del live[old]
            live[sid] = now
        request.session.update(user=user, sub=sub, groups=list(member_of[:MAX_GROUPS]), at=now, sid=sid)
        return back("/cards")

    async def logout(request: Request) -> Response:
        await checked_form(request, limit=SMALL_FORM)
        end(request)
        return render(request, "signed_out.html", user=None, message="You're signed out.")

    routes = [Route("/", home), Route("/cards", cards),
              Route("/cards/answer", one_at_a_time(answer), methods=["POST"]),
              Route("/applied", applied), Route("/applied/undo", one_at_a_time(undo), methods=["POST"]),
              Route("/templates", templates_page),
              Route("/templates/save", one_at_a_time(save_template), methods=["POST"]),
              Route("/record", record), Route("/login", login), Route("/callback", callback),
              Route("/logout", logout, methods=["POST"]),
              Mount("/static", StaticFiles(directory=HERE / "static"), name="static")]
    mw = [Middleware(TrustedHostMiddleware, allowed_hosts=hosts), Middleware(_SecurityHeaders),
          Middleware(SessionMiddleware, secret_key=secret, session_cookie="lpa_session", max_age=8 * 3600,
                     same_site="lax", https_only=https_only)]
    return Starlette(routes=routes, middleware=mw)
