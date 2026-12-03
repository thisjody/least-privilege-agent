"""The dashboard: pages, ordering, the exact evidence an approval binds to, who may act, CSRF, template edits."""
import base64
import json
import re
import sys
import threading
import types
from datetime import date, timedelta

import pytest
from sqlalchemy import insert, select, update
from starlette.testclient import TestClient

from lpa import receipts, store
from lpa.models import Grant, Proposal, Template, User
from lpa.receipts import Chain, Signer

TODAY = date(2026, 11, 26)
PAGES = ["/cards", "/applied", "/templates", "/record"]
# id, severity, k, n, route, approver of the permission set
CLASSES = [
    ("slack|member|unused", "LOW", 0, 340, "card", "alice"),
    ("github|admin|unused", "HIGH", 2, 40, "card", "alice"),
    ("jira|write|inactive_user", "MED", 1, 50, "card", "alice"),
    ("aws|billing|contractor_ended", "MED", 0, 12, "card", "bob"),
    ("zoom|basic|unused", "LOW", 0, 500, "auto", "alice"),
]
RISKIEST_FIRST = ["github", "jira", "aws", "slack"]   # HIGH, then MED by break rate, then LOW
PER_CLASS = 12                                         # more than the sample, so "show all" matters


def _seed(eng, chain):
    with store.tx(eng) as c:
        store.put_users(c, [User(f"u{i}", "contractor" if i % 4 == 0 else "employee", "eng") for i in range(PER_CLASS)])
        store.put_usage(c, [("u1", "slack", TODAY - timedelta(days=d)) for d in range(365)])
        store.put_coverage(c, [cid.split("|")[0] for cid, *_ in CLASSES],
                           store.days_between(TODAY - timedelta(days=365), TODAY - timedelta(days=1)))
        for cid, sev, k, n, route, approver in CLASSES:
            app, permset, reason = cid.split("|")
            ids = [f"{app}-{i:02d}" for i in range(PER_CLASS)]
            store.put_grants(c, [Grant(g, f"u{i}", app, permset, "admin" if sev == "HIGH" else "read")
                                 for i, g in enumerate(ids)])
            for g in ids:
                store.put_proposal(c, Proposal(g, reason, {"last_used": None, "window_days": 90, "days_seen": 365,
                                                           "user_kind": "employee"}), None)
            store.put_template(c, Template(permset, approver, auto=route == "auto", threshold=0.0))
            c.execute(insert(store.classes), [dict(
                id=cid, severity=sev, grant_ids=json.dumps(ids), replay_k=k, replay_n=n, days_seen=365, route=route,
                why=f"{'Goes automatically' if route == 'auto' else 'Needs an approver'}: test class.",
                state="pending", evidence_hash=f"hash-{app}-v1")])
            if route == "auto":
                c.execute(insert(store.changes), [dict(grant_id=g, class_id=cid, intent=f"i-{g}", done=f"d-{g}",
                                                       prior="{}") for g in ids[:3]])
    chain.append("decide", actor={"user": "system", "agent": "lpa"}, subject="slack|member|unused", data={})


@pytest.fixture
def world(tmp_path):
    eng = store.connect(f"sqlite:///{tmp_path}/w.db")
    chain = Chain(eng, Signer.generate())
    _seed(eng, chain)
    return eng, chain


@pytest.fixture
def fake_apply(monkeypatch):
    """Stands in for lpa.apply with the exact DESIGN signatures. Like the real one, approve only takes
    effect when the evidence hash matches the class row's current hash, and refuses approve-except without an
    account to keep (or any other answer with one)."""
    mod = types.ModuleType("lpa.apply")
    mod.calls = []

    def approve(eng, chain, adapter, *, class_id, approver, evidence_hash, answer, except_ids=(), **kw):
        mod.calls.append(("approve", dict(class_id=class_id, approver=approver, evidence_hash=evidence_hash,
                                          answer=answer, except_ids=except_ids, **kw)))
        if (answer == "approved_except") != bool(except_ids):   # apply.approve's rule: it records a denial
            return {"ok": False, "reason": "approve-except needs at least one grant to keep"}
        with store.tx(eng) as c:
            c.execute(update(store.classes).where(store.classes.c.id == class_id,
                                                  store.classes.c.evidence_hash == evidence_hash).values(state=answer))
        return {"class_id": class_id}

    def undo(eng, chain, adapter, *, class_id, by):
        mod.calls.append(("undo", dict(class_id=class_id, by=by)))
        with store.tx(eng) as c:
            c.execute(update(store.changes).where(store.changes.c.class_id == class_id).values(undo_done="u"))
        return {"class_id": class_id}

    mod.approve, mod.undo = approve, undo
    monkeypatch.setitem(sys.modules, "lpa.apply", mod)
    return mod


@pytest.fixture
def as_user(world, monkeypatch):
    def make(user):
        from lpa.web.app import create_app
        monkeypatch.setenv("LPA_DEV_USER", user)
        for v in ("OKTA_ORG_URL", "LPA_SESSION_SECRET"):
            monkeypatch.delenv(v, raising=False)
        eng, chain = world
        return TestClient(create_app(eng, chain, adapter=object(), today=TODAY), base_url="http://localhost")
    return make


def csrf_of(html):
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def session_csrf(client):
    """The CSRF token from the signed session cookie (for a person whose pages carry no form)."""
    payload = client.cookies["lpa_session"].split(".")[0]
    return json.loads(base64.b64decode(payload + "=" * (-len(payload) % 4)))["csrf"]


def card_html(html, app):
    """The <article> for one card."""
    for part in html.split("<article")[1:]:
        if re.search(rf"<h2>{app} ", part):
            return part.split("</article>")[0]
    raise AssertionError(f"no card for {app}")


def class_row(eng, cid):
    with eng.connect() as c:
        return c.execute(select(store.classes).where(store.classes.c.id == cid)).mappings().first()


def test_every_page_renders(as_user, fake_apply):
    cl = as_user("alice")
    for p in PAGES:
        r = cl.get(p)
        assert r.status_code == 200, p
        assert "<h1>" in r.text and "Traceback" not in r.text
        assert r.headers["x-frame-options"] == "DENY"
    cards = cl.get("/cards").text
    assert "Remove member access to slack from 12 accounts that haven&#39;t used it in 90 days." in cards
    assert "0 of 340 past cases would have broken in the last year." in cards
    assert "2 of 40 past cases would have broken in the last year (5%)." in cards
    assert "zoom" not in cards.split("<main")[1]        # auto classes never become cards (the header names every app)
    assert "zoom" in cl.get("/applied").text
    assert "all 1 records are signed and in order" in cl.get("/record").text
    assert cl.get("/", follow_redirects=False).headers["location"] == "/cards"


def test_header_shows_history_days(as_user, fake_apply):
    cl = as_user("alice")
    for p in PAGES:
        assert "History: 365 days" in cl.get(p).text, p


def _header(html):
    """The header's history pill: (its title, its text)."""
    m = re.search(r'<span class="history[^"]*" title="([^"]*)">([^<]*)</span>', html)
    return m.group(1), m.group(2)


def test_header_history_is_per_app(world, as_user, fake_apply):
    """History is read per app, so the header gives the range of each app's unbroken run that reaches today, names
    each app's run in its title, and flags an app whose history stops before today."""
    eng, _ = world
    with store.tx(eng) as c:
        c.execute(store.coverage.delete().where(store.coverage.c.app.in_(["github", "jira"])))
        store.put_coverage(c, ["github"], store.days_between(TODAY - timedelta(days=30), TODAY - timedelta(days=1)))
        store.put_coverage(c, ["jira"], store.days_between(TODAY - timedelta(days=200), TODAY - timedelta(days=40)))
    cl = as_user("alice")
    for p in PAGES:
        title, text = _header(cl.get(p).text)
        assert "History: 30\u2013365 days" in text and "1 app not current" in text, (p, text)
        assert "github: 30 days" in title and "slack: 365 days" in title, title
        assert "jira: stops at 2026-10-17" in title, title


def test_header_flags_an_app_with_no_history(world, as_user, fake_apply):
    eng, _ = world
    with store.tx(eng) as c:
        c.execute(store.coverage.delete().where(store.coverage.c.app == "aws"))
    title, text = _header(as_user("alice").get("/cards").text)
    assert "History: 365 days" in text and "1 app not current" in text, text
    assert "aws: has no days recorded as read in full" in title, title


def test_rejected_flash_names_the_app_decoded(world, as_user, fake_apply):
    """A class id percent-encodes %, | and # in each part; the flash names the app as it is, not as encoded."""
    from lpa.models import ClassKey
    eng, _ = world
    cid = ClassKey("pay|roll%", "member", "unused").id()
    with store.tx(eng) as c:
        c.execute(insert(store.classes), [dict(
            id=cid, severity="LOW", grant_ids="[]", replay_k=0, replay_n=0, days_seen=365, route="card",
            why="Needs an approver: test class.", state="pending", evidence_hash="hash-payroll-v1")])
    cl = as_user("alice")
    r = cl.post("/cards/answer", data={"csrf": csrf_of(cl.get("/cards").text), "class_id": cid,
                                       "evidence_hash": "hash-payroll-v1", "answer": "rejected"},
                follow_redirects=False)
    payload = r.cookies["lpa_session"].split(".")[0]
    text = json.loads(base64.b64decode(payload + "=" * (-len(payload) % 4)))["flash"]["text"]
    assert text == "Rejected. Nothing was removed from pay|roll%.", text


def test_cards_riskiest_first(as_user, fake_apply):
    html = as_user("alice").get("/cards").text
    order = re.findall(r"<h2>(\w+) <span", html)
    assert order == RISKIEST_FIRST


def test_sample_then_show_all(as_user, fake_apply):
    cl = as_user("alice")
    card = card_html(cl.get("/cards").text, "github")
    assert card.count('name="keep"') == 8 and "Show all" in card
    card = card_html(cl.get("/cards", params={"all": "github|admin|unused"}).text, "github")
    assert card.count('name="keep"') == PER_CLASS and "Show all" not in card


def test_approve_posts_the_exact_evidence_hash(world, as_user, fake_apply):
    eng, _ = world
    cl = as_user("alice")
    card = card_html(cl.get("/cards").text, "github")
    shown_hash = re.search(r'name="evidence_hash" value="([^"]+)"', card).group(1)
    assert shown_hash == class_row(eng, "github|admin|unused")["evidence_hash"]
    r = cl.post("/cards/answer", data={"csrf": csrf_of(card), "class_id": "github|admin|unused",
                                       "evidence_hash": shown_hash, "answer": "approved"})
    assert r.status_code == 200 and "Approved." in r.text
    assert fake_apply.calls == [("approve", dict(class_id="github|admin|unused", approver="alice",
                                                 evidence_hash="hash-github-v1", answer="approved", except_ids=(),
                                                 signed_in={"user": "alice"}))]
    assert "<h2>github " not in r.text                  # answered, so no longer waiting


def test_stale_card_is_reported_not_done(world, as_user, fake_apply):
    eng, _ = world
    cl = as_user("alice")
    page = cl.get("/cards").text
    with store.tx(eng) as c:                             # the evidence changed after the page was shown
        c.execute(update(store.classes).where(store.classes.c.id == "slack|member|unused").values(evidence_hash="v2"))
    r = cl.post("/cards/answer", data={"csrf": csrf_of(page), "class_id": "slack|member|unused",
                                       "evidence_hash": "hash-slack-v1", "answer": "approved"})
    assert fake_apply.calls[0][1]["evidence_hash"] == "hash-slack-v1"
    assert "Not done" in r.text and class_row(eng, "slack|member|unused")["state"] == "pending"


def test_approve_except_passes_the_unchecked_ids(as_user, fake_apply):
    cl = as_user("alice")
    card = card_html(cl.get("/cards", params={"all": "jira|write|inactive_user"}).text, "jira")
    shown = re.findall(r'name="shown" value="([^"]+)"', card)
    assert len(shown) == PER_CLASS
    unchecked = [shown[2], shown[9]]
    keep = [g for g in shown if g not in unchecked]
    r = cl.post("/cards/answer", data={"csrf": csrf_of(card), "class_id": "jira|write|inactive_user",
                                       "evidence_hash": "hash-jira-v1", "answer": "approved_except",
                                       "shown": shown + ["github-00"], "keep": keep})   # a foreign id is ignored
    kind, call = fake_apply.calls[0]
    assert kind == "approve" and call["answer"] == "approved_except"
    assert call["except_ids"] == tuple(unchecked)
    assert "keeping 2 accounts" in r.text


def test_approve_except_needs_every_account_on_screen(as_user, fake_apply):
    """With only a sample shown, "approve checked only" would remove accounts the approver never saw."""
    cl = as_user("alice")
    card = card_html(cl.get("/cards").text, "jira")
    assert 'value="approved_except"' not in card and "Show all" in card
    shown = re.findall(r'name="shown" value="([^"]+)"', card)
    r = cl.post("/cards/answer", data={"csrf": csrf_of(card), "class_id": "jira|write|inactive_user",
                                       "evidence_hash": "hash-jira-v1", "answer": "approved_except",
                                       "shown": shown, "keep": shown[1:]})
    assert r.status_code == 400 and fake_apply.calls == []


def test_answering_an_answered_card_is_refused(world, as_user, fake_apply):
    eng, _ = world
    cl = as_user("alice")
    page = cl.get("/cards").text
    with store.tx(eng) as c:                             # answered in another tab
        c.execute(update(store.classes).where(store.classes.c.id == "slack|member|unused").values(state="approved"))
    r = cl.post("/cards/answer", data={"csrf": csrf_of(page), "class_id": "slack|member|unused",
                                       "evidence_hash": "hash-slack-v1", "answer": "rejected"})
    assert fake_apply.calls == [] and "already answered" in r.text and "Rejected." not in r.text


def test_failed_approve_is_reported_not_done(world, as_user, fake_apply, monkeypatch):
    eng, _ = world

    def half(eng_, chain, adapter, *, class_id, approver, evidence_hash, answer, except_ids=(), signed_in=None):
        with store.tx(eng_) as c:                        # state moved, then the change failed partway
            c.execute(update(store.classes).where(store.classes.c.id == class_id).values(state=answer))
        raise RuntimeError("adapter down")
    monkeypatch.setattr(fake_apply, "approve", half)
    cl = as_user("alice")
    page = cl.get("/cards").text
    r = cl.post("/cards/answer", data={"csrf": csrf_of(page), "class_id": "slack|member|unused",
                                       "evidence_hash": "hash-slack-v1", "answer": "approved"})
    assert "failed partway" in r.text and "Approved." not in r.text


def test_undo_with_nothing_removed_says_so(as_user, fake_apply):
    cl = as_user("alice")
    page = cl.get("/applied").text
    r = cl.post("/applied/undo", data={"csrf": csrf_of(page), "class_id": "slack|member|unused"})
    assert fake_apply.calls == [] and "Nothing to undo" in r.text


def test_approver_match_ignores_case(world, as_user, fake_apply):
    eng, _ = world
    with store.tx(eng) as c:
        store.put_template(c, Template("admin", "Alice"))
    cl = as_user("alice")
    card = card_html(cl.get("/cards").text, "github")
    assert 'value="approved"' in card
    cl.post("/cards/answer", data={"csrf": csrf_of(card), "class_id": "github|admin|unused",
                                   "evidence_hash": "hash-github-v1", "answer": "approved"})
    assert fake_apply.calls[0][1]["approver"] == "Alice"     # apply compares the template's spelling exactly


def test_undo_reaches_a_removal_still_in_flight(world, as_user, fake_apply):
    """A removal whose response was lost has no done receipt yet, but the access may already be gone."""
    eng, _ = world
    with store.tx(eng) as c:
        c.execute(insert(store.changes), [dict(grant_id="slack-00", class_id="slack|member|unused", intent="i-x",
                                               done=None, prior="{}")])
    cl = as_user("alice")
    page = cl.get("/applied").text
    r = cl.post("/applied/undo", data={"csrf": csrf_of(page), "class_id": "slack|member|unused"})
    assert fake_apply.calls == [("undo", dict(class_id="slack|member|unused", by="alice"))]
    assert "Undone" in r.text


@pytest.mark.parametrize("held", [True, False])
def test_undo_says_when_a_removal_was_stopped_rather_than_restored(world, as_user, fake_apply, monkeypatch, held):
    """A removal still on its way when undo runs is held, not made (a "held" record), so its access is still there:
    the page says it was stopped and that a late one is put back by the next reconcile. With no held record the
    outcome is unknown (the org didn't answer), so it still counts as removed, even with an older held record."""
    eng, _ = world
    with store.tx(eng) as c:
        c.execute(insert(store.changes), [dict(grant_id="slack-00", class_id="slack|member|unused", intent="i-x",
                                               done=None, prior="{}"),
                                          dict(grant_id="slack-01", class_id="slack|member|unused", intent="i-y",
                                               done="d-y", prior="{}")])

    def undo(eng_, chain, adapter, *, class_id, by):   # like the real one: the made removal restored, the other held
        fake_apply.calls.append(("undo", dict(class_id=class_id, by=by)))
        with store.tx(eng_) as c:
            c.execute(update(store.changes).where(store.changes.c.class_id == class_id,
                                                  store.changes.c.done.is_not(None)).values(undo_done="u"))
        # a held record exists either way (in the second case from an earlier reconcile, the removal since landed and
        # the org didn't answer this undo): only what this undo reports counts
        chain.append("denied", actor={"user": "system"}, subject="slack-00", idem="held:i-x",
                     data={"action": "apply", "intent": "i-x", "reason": "held"})
        return {"ok": True, "restored": 1, **({"held": 1} if held else {"in_flight": 1})}
    monkeypatch.setattr(fake_apply, "undo", undo)
    cl = as_user("alice")
    page = cl.get("/applied").text
    r = cl.post("/applied/undo", data={"csrf": csrf_of(page), "class_id": "slack|member|unused"})
    if held:
        assert "still removed" not in r.text and "Try again" not in r.text
        assert "1 removal was stopped before it was made" in r.text and "lpa reconcile" in r.text
    else:
        assert "1 account still removed. Try again." in r.text and "stopped" not in r.text


def test_non_approver_cannot_act(world, as_user, fake_apply):
    eng, chain = world
    alice = as_user("alice")
    page = alice.get("/cards").text
    aws = card_html(page, "aws")                         # bob's card: alice sees it read-only
    assert "Only bob can answer this card." in aws and 'name="answer"' not in aws
    r = alice.post("/cards/answer", data={"csrf": csrf_of(page), "class_id": "aws|billing|contractor_ended",
                                          "evidence_hash": "hash-aws-v1", "answer": "approved"})
    assert r.status_code == 403

    mallory = as_user("mallory")
    page = mallory.get("/cards").text
    assert 'name="answer"' not in page and 'name="keep"' not in page
    token = session_csrf(mallory)                        # mallory's own valid token
    assert mallory.post("/cards/answer", data={"csrf": token, "class_id": "github|admin|unused",
                                               "evidence_hash": "hash-github-v1", "answer": "approved"}).status_code == 403
    assert "Undo</button>" not in mallory.get("/applied").text
    assert mallory.post("/applied/undo", data={"csrf": token, "class_id": "zoom|basic|unused"}).status_code == 403
    assert 'action="/templates/save"' not in mallory.get("/templates").text
    before = chain.count()
    r = mallory.post("/templates/save", data={"csrf": token, "permset": "admin", "approver": "mallory",
                                              "auto": "on", "threshold": "100", "ceiling": "MED", "daily_cap": "9",
                                              "do": "save"})
    assert r.status_code == 403 and chain.count() == before
    with eng.connect() as c:
        assert store.get_template(c, "admin").approver == "alice"
    assert fake_apply.calls == []


@pytest.mark.parametrize("token", [None, "", "wrong-token"])
def test_post_without_the_right_csrf_token_is_refused(as_user, fake_apply, world, token):
    eng, chain = world
    cl = as_user("alice")
    cl.get("/cards")                                     # the session has a token; the form doesn't carry it
    extra = {} if token is None else {"csrf": token}
    before = chain.count()
    posts = [("/cards/answer", {"class_id": "github|admin|unused", "evidence_hash": "hash-github-v1",
                                "answer": "approved"}),
             ("/applied/undo", {"class_id": "zoom|basic|unused"}),
             ("/templates/save", {"permset": "admin", "approver": "alice", "threshold": "1", "ceiling": "LOW",
                                  "daily_cap": "5"})]
    for path, data in posts:
        assert cl.post(path, data={**data, **extra}).status_code == 403, path
    assert fake_apply.calls == [] and chain.count() == before


def test_undo_calls_apply_with_the_signed_in_person(as_user, fake_apply):
    cl = as_user("alice")
    page = cl.get("/applied").text
    r = cl.post("/applied/undo", data={"csrf": csrf_of(page), "class_id": "zoom|basic|unused"})
    assert fake_apply.calls == [("undo", dict(class_id="zoom|basic|unused", by="alice"))]
    assert "Undone. Access is restored." in r.text


def test_template_edit_writes_a_signed_record_with_before_and_after(world, as_user, fake_apply):
    eng, chain = world
    cl = as_user("alice")
    page = cl.get("/templates").text
    r = cl.post("/templates/save", data={"csrf": csrf_of(page), "permset": "admin", "approver": "carol",
                                         "auto": "on", "threshold": "2.5", "ceiling": "MED", "daily_cap": "40",
                                         "do": "save"})
    assert r.status_code == 200 and "Saved admin" in r.text
    with eng.connect() as c:
        t = store.get_template(c, "admin")
    assert t == Template("admin", "carol", auto=True, threshold=0.025, ceiling="MED", daily_cap=40)
    last = chain.all()[-1]["body"]
    assert last["kind"] == "template_edit" and last["subject"] == "admin"
    assert last["actor"] == {"user": "alice", "agent": "dashboard"}
    assert last["data"]["before"] == {"permset": "admin", "approver": "alice", "auto": False, "threshold": 0.0,
                                      "ceiling": "LOW", "daily_cap": 500}
    assert last["data"]["after"] == {"permset": "admin", "approver": "carol", "auto": True, "threshold": 0.025,
                                     "ceiling": "MED", "daily_cap": 40}
    assert receipts.verify(chain.all(), chain.signer.public_key) == []

    before = chain.count()                               # a bad value saves nothing and records nothing
    bad = cl.post("/templates/save", data={"csrf": csrf_of(page), "permset": "write", "approver": "alice",
                                           "threshold": "250", "ceiling": "LOW", "daily_cap": "5", "do": "save"})
    assert "Not saved" in bad.text and chain.count() == before


def test_a_group_template_lets_its_members_act_and_nobody_else(world, as_user, fake_apply, monkeypatch):
    eng, _ = world
    with store.tx(eng) as c:
        store.put_template(c, Template("admin", "group:iam-approvers"))
    monkeypatch.setenv("LPA_DEV_GROUPS", "eng")
    assert 'value="approved"' not in card_html(as_user("carol").get("/cards").text, "github")
    monkeypatch.setenv("LPA_DEV_GROUPS", "eng,iam-approvers")
    cl = as_user("carol")
    card = card_html(cl.get("/cards").text, "github")
    assert 'value="approved"' in card
    cl.post("/cards/answer", data={"csrf": csrf_of(card), "class_id": "github|admin|unused",
                                   "evidence_hash": "hash-github-v1", "answer": "approved"})
    call = fake_apply.calls[0][1]
    assert call["approver"] == "carol" and call["groups"] == ("eng", "iam-approvers")   # apply checks it again


def test_a_provisioning_card_warns_that_undo_cant_restore_the_account(world, as_user):
    eng, _ = world
    with store.tx(eng) as c:
        c.execute(update(store.classes).where(store.classes.c.id == "github|admin|unused").values(
            provisioning=True, warning="Removing this may delete the account in the app; undo can't restore its data."))
    cards = as_user("alice").get("/cards").text
    assert "undo can&#39;t restore its data" in card_html(cards, "github")
    assert "undo can&#39;t restore" not in card_html(cards, "jira")


def test_dev_mode_answers_only_on_this_machines_names(as_user, fake_apply):
    """With no sign-in, a page on another host name that resolves here (DNS rebinding) must not reach the dashboard."""
    cl = as_user("alice")
    assert cl.get("/cards").status_code == 200
    assert cl.get("http://127.0.0.1/cards").status_code == 200
    assert cl.get("http://evil.test/cards").status_code == 400


def test_dev_mode_refuses_to_serve_beyond_this_machine(monkeypatch):
    from click.testing import CliRunner
    from lpa.cli import main
    monkeypatch.setenv("LPA_DEV_USER", "alice")
    r = CliRunner().invoke(main, ["serve", "--host", "0.0.0.0"])
    assert r.exit_code != 0 and "only 127.0.0.1" in r.output


def _tamper(eng, seq):
    with eng.begin() as c:
        doc = json.loads(c.execute(select(store.receipts.c.doc).where(store.receipts.c.seq == seq)).scalar())
        doc["body"]["subject"] = "quietly-changed"
        c.execute(update(store.receipts).where(store.receipts.c.seq == seq).values(doc=json.dumps(doc)))


def _record_client(world, as_user, monkeypatch):
    from lpa.web import app as app_mod
    clock = [1_000_000.0]
    monkeypatch.setattr(app_mod, "_mono", lambda: clock[0])
    full = []
    real_all = Chain.all
    monkeypatch.setattr(Chain, "all", lambda self: full.append(1) or real_all(self))
    return as_user("alice"), clock, full


def _add(chain, k):
    for i in range(k):
        chain.append("decide", actor={"user": "system", "agent": "lpa"}, subject=f"c{i}", data={})


def test_the_record_page_reads_only_new_receipts_between_full_checks(world, as_user, fake_apply, monkeypatch):
    """One signed-in user reloading /record must not re-check the whole record each time, yet every new receipt is
    checked on the next visit: a changed one is caught at once."""
    eng, chain = world
    cl, clock, full = _record_client(world, as_user, monkeypatch)
    assert "are signed and in order" in cl.get("/record").text and len(full) == 1
    _add(chain, 3)
    for _ in range(5):
        assert f"all {chain.count()} records are signed and in order" in cl.get("/record").text
    assert len(full) == 1                                   # only the new receipts were read
    _add(chain, 2)
    _tamper(eng, chain.count() - 1)                         # changed before any visit checked it
    assert "Check failed" in cl.get("/record").text and len(full) == 1


def test_the_whole_record_is_checked_again_each_minute(world, as_user, fake_apply, monkeypatch):
    """A receipt changed after it was checked is caught by the next full check, at most a minute later."""
    eng, chain = world
    cl, clock, full = _record_client(world, as_user, monkeypatch)
    _add(chain, 3)
    assert "are signed and in order" in cl.get("/record").text
    _tamper(eng, 1)
    clock[0] += 61
    assert "Check failed" in cl.get("/record").text and len(full) == 2


def test_a_clock_step_back_does_not_stop_the_full_check(world, as_user, fake_apply, monkeypatch):
    """The minute is measured on a clock that never steps back; the wall clock can (NTP, a VM resume)."""
    from lpa.web import app as app_mod
    eng, chain = world
    cl, clock, full = _record_client(world, as_user, monkeypatch)
    monkeypatch.setattr(app_mod, "_now", lambda: 0.0)        # the wall clock jumps back years
    _add(chain, 2)
    assert "are signed and in order" in cl.get("/record").text
    _tamper(eng, 0)
    clock[0] += 61
    assert "Check failed" in cl.get("/record").text


def test_a_card_lists_only_accounts_still_open(world, as_user, fake_apply):
    """A class that went automatically before it became a card keeps those removals; the card doesn't offer them
    as if the approver's answer could keep them."""
    eng, chain = world
    with store.tx(eng) as c:
        c.execute(insert(store.changes), [dict(grant_id=f"jira-{i:02d}", class_id="jira|write|inactive_user",
                                               intent=f"i{i}", done=f"d{i}", prior="{}") for i in range(2)])
    page = as_user("alice").get("/cards?all=jira|write|inactive_user").text
    assert "2 accounts in this group were already removed automatically" in page
    assert "jira-00" not in page and "jira-02" in page
    assert "from 10 accounts" in page


def test_approve_except_works_on_a_card_that_went_automatic_part_way(world, as_user, monkeypatch):
    """The accounts already removed aren't on the card, so they can't be required to be shown."""
    eng, chain = world
    import lpa.apply as real_apply
    calls = []
    monkeypatch.setattr(real_apply, "approve", lambda *a, **k: calls.append(k) or {"ok": True})
    with store.tx(eng) as c:
        c.execute(insert(store.changes), [dict(grant_id=f"jira-{i:02d}", class_id="jira|write|inactive_user",
                                               intent=f"i{i}", done=f"d{i}", prior="{}") for i in range(2)])
    cl = as_user("alice")
    page = cl.get("/cards?all=jira|write|inactive_user").text
    open_ids = [f"jira-{i:02d}" for i in range(2, PER_CLASS)]
    form = {"csrf": csrf_of(page), "class_id": "jira|write|inactive_user", "answer": "approved_except",
            "evidence_hash": "hash-jira-v1", "shown": open_ids, "keep": open_ids[1:]}
    r = cl.post("/cards/answer", data=form, follow_redirects=False)
    assert r.status_code == 303, r.text
    assert calls and calls[0]["except_ids"] == (open_ids[0],)
    assert "Approve: remove all 10" in page


@pytest.mark.parametrize("path,kind,form", [
    ("/cards/answer", "approve", {"class_id": "slack|member|unused", "evidence_hash": "hash-slack-v1",
                                  "answer": "approved"}),
    ("/applied/undo", "undo", {"class_id": "zoom|basic|unused"}),
])
def test_other_requests_are_served_while_a_change_runs(world, as_user, fake_apply, path, kind, form):
    """Approving or undoing a large class makes Okta requests per grant and may wait out a rate limit; the
    dashboard keeps answering everyone else meanwhile (the change runs off the event loop)."""
    started, release = threading.Event(), threading.Event()
    real = getattr(fake_apply, kind)

    def slow(*a, **kw):
        started.set()
        release.wait(30)
        return real(*a, **kw)
    setattr(fake_apply, kind, slow)
    with as_user("alice") as cl:
        token = csrf_of(cl.get("/cards").text)
        done: dict = {}
        change = threading.Thread(target=lambda: done.update(r=cl.post(path, data={"csrf": token, **form})))
        change.start()
        try:
            assert started.wait(10), "the change never started"
            other: dict = {}
            page = threading.Thread(target=lambda: other.update(r=cl.get("/record")))
            page.start()
            page.join(10)
            assert not page.is_alive() and other["r"].status_code == 200, "a page waited on the change"
            assert not done                                  # the change is still running
        finally:
            release.set()
            change.join(30)
        assert done["r"].status_code == 200 and fake_apply.calls and fake_apply.calls[0][0] == kind


def test_changes_from_the_dashboard_run_one_at_a_time(world, as_user, fake_apply):
    """Off the event loop, two answers still never run together in one process (as when they ran on it)."""
    inside, most, lock = [0], [0], threading.Lock()
    real = fake_apply.approve

    def counting(*a, **kw):
        with lock:
            inside[0] += 1
            most[0] = max(most[0], inside[0])
        threading.Event().wait(0.3)
        with lock:
            inside[0] -= 1
        return real(*a, **kw)
    fake_apply.approve = counting
    with as_user("alice") as cl:
        token = csrf_of(cl.get("/cards").text)
        posts = [threading.Thread(target=cl.post, args=("/cards/answer",), kwargs={"data": {
            "csrf": token, "class_id": cid, "evidence_hash": f"hash-{cid.split('|')[0]}-v1", "answer": "rejected"}})
            for cid in ("slack|member|unused", "github|admin|unused", "jira|write|inactive_user")]
        for t in posts:
            t.start()
        for t in posts:
            t.join(30)
    assert len(fake_apply.calls) == 3 and most[0] == 1


def test_a_double_submit_answers_once_and_says_so(world, as_user, fake_apply):
    """The same answer sent twice (a double click): the second waits for the first, then finds the card answered.
    It is told so, and apply is never asked again (no refusal written to the record)."""
    started, release = threading.Event(), threading.Event()
    real = fake_apply.approve

    def slow(*a, **kw):
        if not started.is_set():
            started.set()
            release.wait(30)
        return real(*a, **kw)
    fake_apply.approve = slow
    form = {"class_id": "slack|member|unused", "evidence_hash": "hash-slack-v1", "answer": "rejected"}
    with as_user("alice") as cl:
        token = csrf_of(cl.get("/cards").text)
        out: dict = {}
        first = threading.Thread(target=lambda: out.update(a=cl.post("/cards/answer", data={"csrf": token, **form},
                                                                     follow_redirects=False)))
        first.start()
        try:
            assert started.wait(10)
            second = threading.Thread(target=lambda: out.update(b=cl.post("/cards/answer", data={"csrf": token, **form},
                                                                          follow_redirects=False)))
            second.start()
            threading.Event().wait(0.5)
        finally:
            release.set()
            first.join(30)
        second.join(30)
    assert len(fake_apply.calls) == 1

    def flash(r):   # each response's own flash, from the session cookie it set (the shared jar keeps only the last)
        payload = r.cookies["lpa_session"].split(".")[0]
        return json.loads(base64.b64decode(payload + "=" * (-len(payload) % 4)))["flash"]["text"]
    assert flash(out["a"]).startswith("Rejected.") and "already answered" in flash(out["b"])


def test_a_post_with_no_session_is_refused_before_its_body_is_read(as_user, monkeypatch):
    """Security scan F5: a POST from no session (no CSRF token issued) is refused before its form is parsed."""
    from starlette.requests import Request
    parsed, orig = [], Request.form
    monkeypatch.setattr(Request, "form", lambda self, *a, **k: parsed.append(1) or orig(self, *a, **k))
    cl = as_user("alice")                                    # no page fetched: the session holds no CSRF token
    r = cl.post("/logout", data={"csrf": "x"})
    assert r.status_code == 403 and not parsed


def test_an_oversized_form_is_refused_unread(as_user):
    """Security scan F5: a form body past the cap is refused (413) on its Content-Length, never read."""
    from lpa.web.app import FORM_LIMIT
    cl = as_user("alice")
    tok = csrf_of(cl.get("/cards").text)
    body = f"csrf={tok}&pad=".encode() + b"a" * (FORM_LIMIT + 1)
    r = cl.post("/logout", content=body, headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413


def test_a_large_card_answer_is_not_refused_for_its_size(as_user, fake_apply):
    """Blind review of 8a6153d: "Show all" on a card of thousands of accounts posts a shown= and keep= field each
    (about 110 bytes an Okta account). A 1 MiB answer is read, not refused as too large."""
    cl = as_user("alice")
    tok = csrf_of(cl.get("/cards").text)
    ids = [f"okta:0oa{'a' * 17}:00u{i:017d}" for i in range(5000)]      # Okta-shaped grant ids, 5,000 accounts
    body = "&".join([f"csrf={tok}", "class_id=slack%7Cmember%7Cunused", "evidence_hash=hash-slack-v1",
                     "answer=rejected"] + [f"shown={g}&keep={g}" for g in ids]).encode()
    assert len(body) > 256 * 1024
    r = cl.post("/cards/answer", content=body, follow_redirects=False,
                headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code in (200, 303), r.text
    assert fake_apply.calls and fake_apply.calls[0][0] == "approve"


def test_a_slow_upload_does_not_hold_up_other_changes(world, monkeypatch, fake_apply):
    """Blind review of 8a6153d: a change's form is read before it queues for its turn, so one slow upload holds
    up only itself, never every approval, undo and template edit behind it."""
    import anyio
    import httpx
    from lpa.web.app import create_app
    monkeypatch.setenv("LPA_DEV_USER", "alice")
    for v in ("OKTA_ORG_URL", "LPA_SESSION_SECRET"):
        monkeypatch.delenv(v, raising=False)
    eng, chain = world
    app = create_app(eng, chain, adapter=object(), today=TODAY)

    async def main():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as c:
            tok = csrf_of((await c.get("/cards")).text)
            gate = anyio.Event()
            head = f"csrf={tok}&class_id=slack%7Cmember%7Cunused&evidence_hash=hash-slack-v1&answer=".encode()

            async def slow_body():
                yield head
                await gate.wait()
                yield b"rejected"

            async def slow_post():
                await c.post("/cards/answer", content=slow_body(), headers={
                    "content-type": "application/x-www-form-urlencoded",
                    "content-length": str(len(head) + len(b"rejected"))})
            async with anyio.create_task_group() as tg:
                tg.start_soon(slow_post)
                await anyio.sleep(0.3)                       # the slow upload is under way
                try:
                    with anyio.fail_after(5):
                        r = await c.post("/cards/answer", data={
                            "csrf": tok, "class_id": "github|admin|unused", "evidence_hash": "hash-github-v1",
                            "answer": "rejected"}, follow_redirects=False)
                finally:
                    gate.set()
            return r
    r = anyio.run(main)
    assert r.status_code in (200, 303), r.text


def test_an_answer_with_an_outsized_evidence_hash_is_refused(as_user, fake_apply):
    """Security scan of 27fd2bd, F3: the evidence hash from the form goes into a signed receipt, so one that isn't
    hash-shaped (here 10,000 characters) is refused before apply, and the record doesn't grow."""
    cl = as_user("alice")
    tok = csrf_of(cl.get("/cards").text)
    r = cl.post("/cards/answer", data={"csrf": tok, "class_id": "slack|member|unused", "evidence_hash": "a" * 10_000,
                                       "answer": "rejected"}, follow_redirects=False)
    assert r.status_code == 400 and not fake_apply.calls


# ---- "Approve all" never removes an account the approver unchecked ---------------------------------------------------

def test_approve_all_with_an_unchecked_account_is_refused(as_user, fake_apply):
    """The boxes start checked and unchecked accounts are meant to keep their access, so "Approve all" sent with a box
    unchecked is refused rather than removing that account too."""
    cl = as_user("alice")
    card = card_html(cl.get("/cards", params={"all": "jira|write|inactive_user"}).text, "jira")
    shown = re.findall(r'name="shown" value="([^"]+)"', card)
    r = cl.post("/cards/answer", data={"csrf": csrf_of(card), "class_id": "jira|write|inactive_user",
                                       "evidence_hash": "hash-jira-v1", "answer": "approved",
                                       "shown": shown, "keep": shown[1:]}, follow_redirects=False)
    assert r.status_code == 400 and "Remove N checked" in r.text and fake_apply.calls == []


def test_approve_all_with_keep_fields_short_of_the_card_is_refused(as_user, fake_apply):
    cl = as_user("alice")
    tok = csrf_of(cl.get("/cards").text)
    r = cl.post("/cards/answer", data={"csrf": tok, "class_id": "jira|write|inactive_user",
                                       "evidence_hash": "hash-jira-v1", "answer": "approved",
                                       "keep": [f"jira-{i:02d}" for i in range(PER_CLASS - 1)]}, follow_redirects=False)
    assert r.status_code == 400 and fake_apply.calls == []


def test_approve_all_with_every_box_checked_goes_ahead(as_user, fake_apply):
    cl = as_user("alice")
    card = card_html(cl.get("/cards").text, "jira")                  # a sample: 8 of 12 shown, all checked
    shown = re.findall(r'name="shown" value="([^"]+)"', card)
    r = cl.post("/cards/answer", data={"csrf": csrf_of(card), "class_id": "jira|write|inactive_user",
                                       "evidence_hash": "hash-jira-v1", "answer": "approved",
                                       "shown": shown, "keep": shown})
    assert r.status_code == 200 and "Approved." in r.text and fake_apply.calls[0][1]["answer"] == "approved"


def test_approve_all_says_it_covers_accounts_not_shown(as_user, fake_apply):
    cl = as_user("alice")
    card = card_html(cl.get("/cards").text, "jira")
    button = re.search(r'value="approved" class="primary">([^<]+)<', card).group(1)
    assert f"Approve: remove all {PER_CLASS}" in button and f"{PER_CLASS - 8} not shown" in button
    full = card_html(cl.get("/cards", params={"all": "jira|write|inactive_user"}).text, "jira")
    assert "checked or not" in full and "not shown" not in full


# ---- the signed-in person is on the approve record --------------------------------------------------------------------

def test_an_answer_records_the_signed_in_person(world, as_user, fake_apply):
    cl = as_user("alice")
    tok = csrf_of(cl.get("/cards").text)
    cl.post("/cards/answer", data={"csrf": tok, "class_id": "slack|member|unused", "evidence_hash": "hash-slack-v1",
                                   "answer": "rejected"})
    assert fake_apply.calls[0][1]["signed_in"] == {"user": "alice"}


# ---- a template's ceiling is LOW or MED, as in the CLI ----------------------------------------------------------------

def test_a_template_ceiling_of_high_is_refused(world, as_user, fake_apply):
    eng, chain = world
    cl = as_user("alice")
    page = cl.get("/templates").text
    assert 'value="HIGH"' not in page
    before = chain.count()
    r = cl.post("/templates/save", data={"csrf": csrf_of(page), "permset": "admin", "approver": "alice",
                                         "auto": "on", "threshold": "1", "ceiling": "HIGH", "daily_cap": "5",
                                         "do": "save"})
    assert "Not saved" in r.text and chain.count() == before
    with eng.connect() as c:
        assert store.get_template(c, "admin").ceiling == "LOW"


def test_a_template_stored_with_a_high_ceiling_shows_as_medium(world, as_user, fake_apply):
    """HIGH never goes automatically, so a HIGH ceiling (which older versions of this form could save) acts as MED.
    The form shows it as MED, so saving another field keeps what the template does."""
    eng, _ = world
    with store.tx(eng) as c:
        store.put_template(c, Template("admin", "alice", ceiling="HIGH"))
    page = as_user("alice").get("/templates").text
    form = page.split('value="admin"')[1].split("</form>")[0]
    assert '<option value="MED" selected>' in form


def test_approve_all_ignores_an_unchecked_account_already_removed(world, as_user, fake_apply):
    """An account removed automatically after the card was shown isn't part of the answer, so leaving its box
    unchecked doesn't refuse Approve all."""
    eng, _ = world
    cl = as_user("alice")
    card = card_html(cl.get("/cards", params={"all": "jira|write|inactive_user"}).text, "jira")
    shown = re.findall(r'name="shown" value="([^"]+)"', card)
    with store.tx(eng) as c:
        c.execute(insert(store.changes), [dict(grant_id=shown[0], class_id="jira|write|inactive_user", intent="i-x",
                                               done="d-x", prior="{}")])
    r = cl.post("/cards/answer", data={"csrf": csrf_of(card), "class_id": "jira|write|inactive_user",
                                       "evidence_hash": "hash-jira-v1", "answer": "approved",
                                       "shown": shown, "keep": shown[1:]})
    assert r.status_code == 200 and fake_apply.calls[0][1]["answer"] == "approved"


# ---- the answer form says what each button does, and Enter never answers (the owner's walk, 12/3) -------------------

def buttons(form_html):
    """Each <button> in tree order: (its attributes, its text without tags or extra spaces)."""
    return [(attrs, " ".join(re.sub(r"<[^>]+>", "", text).split()))
            for attrs, text in re.findall(r"<button([^>]*)>(.*?)</button>", form_html, re.S)]


def default_button(form_html):
    """The button a browser clicks when Enter submits the form: its first submit button. Chromium skips a disabled
    one and takes the next, so the first must be enabled and must itself be the no-op."""
    attrs, _ = buttons(form_html)[0]
    assert 'type="submit"' in attrs and "disabled" not in attrs and " hidden" not in attrs
    assert 'tabindex="-1"' in attrs and 'aria-hidden="true"' in attrs and "visually-hidden" in attrs
    return attrs


@pytest.mark.parametrize("show_all", [False, True])
def test_enter_never_submits_an_answer(as_user, fake_apply, show_all):
    """Pressing Enter in a form submits it through its first submit button (the "default button"). The first one in
    every answer form is enabled, out of sight and out of the tab order, and sends answer=none, which the server
    treats as nothing: no key and no default can approve or reject a card."""
    cl = as_user("alice")
    page = cl.get("/cards", params={"all": "jira|write|inactive_user"} if show_all else None).text
    forms = page.split('<form method="post" action="/cards/answer">')[1:]
    assert len(forms) == 3                                            # alice's three cards
    for f in forms:
        attrs = default_button(f.split("</form>")[0])
        assert 'name="answer" value="none"' in attrs


@pytest.mark.parametrize("show_all", [False, True])
def test_the_default_button_changes_nothing(world, as_user, fake_apply, show_all):
    """What Enter sends (answer=none, with the boxes as they stand) records nothing and changes nothing."""
    eng, chain = world
    cl = as_user("alice")
    card = card_html(cl.get("/cards", params={"all": "jira|write|inactive_user"} if show_all else None).text, "jira")
    shown = re.findall(r'name="shown" value="([^"]+)"', card)
    before = chain.count()
    r = cl.post("/cards/answer", data={"csrf": csrf_of(card), "class_id": "jira|write|inactive_user",
                                       "evidence_hash": "hash-jira-v1", "answer": "none", "shown": shown,
                                       "keep": shown}, follow_redirects=False)
    assert r.status_code == 303 and fake_apply.calls == [] and chain.count() == before
    assert class_row(eng, "jira|write|inactive_user")["state"] == "pending"
    assert "Nothing was changed" in cl.get(r.headers["location"]).text


def test_a_template_form_has_a_no_op_default_and_it_saves_nothing(world, as_user, fake_apply):
    """Enter in a template's fields would save through the form's first submit button; that button saves nothing."""
    eng, chain = world
    cl = as_user("alice")
    page = cl.get("/templates").text
    forms = page.split('<form method="post" action="/templates/save" class="grid">')[1:]
    assert forms
    for f in forms:
        assert 'name="do" value="none"' in default_button(f.split("</form>")[0])
    before = chain.count()
    with eng.connect() as c:
        old = store.get_template(c, "admin")
    r = cl.post("/templates/save", data={"csrf": csrf_of(page), "permset": "admin", "approver": "carol", "auto": "on",
                                         "threshold": "50", "ceiling": "MED", "daily_cap": "9", "do": "none"})
    assert "Not saved" in r.text and chain.count() == before
    with eng.connect() as c:
        assert store.get_template(c, "admin") == old


def test_undo_and_sign_out_forms_have_nothing_enter_could_submit_from(world, as_user, fake_apply):
    """An undo or sign-out form holds hidden fields and its one button, so only that button (clicked, or Enter on it)
    submits it."""
    cl = as_user("alice")
    for page, action in (("/applied", "/applied/undo"),):
        html = cl.get(page).text
        forms = html.split(f'action="{action}"')[1:]
        assert forms
        for f in forms:
            f = f.split("</form>")[0]
            assert all('type="hidden"' in i for i in re.findall(r"<input[^>]*>", f))
            assert not re.search(r"<(select|textarea)", f) and len(buttons(f)) == 1
    base = (__import__("pathlib").Path(__import__("lpa.web.app", fromlist=["x"]).__file__).parent
            / "templates" / "base.html").read_text()
    out = base.split('action="/logout"')[1].split("</form>")[0]
    assert all('type="hidden"' in i for i in re.findall(r"<input[^>]*>", out)) and len(buttons(out)) == 1


def test_refusal_and_hint_name_the_buttons_as_they_read(as_user, fake_apply):
    cl = as_user("alice")
    full = card_html(cl.get("/cards", params={"all": "jira|write|inactive_user"}).text, "jira")
    hint = re.search(r'<span class="hint">(.*?)</span>', full, re.S).group(1)
    assert "Approve: remove all" in hint and "Remove all" not in hint.replace("Approve: remove all", "")
    shown = re.findall(r'name="shown" value="([^"]+)"', full)
    r = cl.post("/cards/answer", data={"csrf": csrf_of(full), "class_id": "jira|write|inactive_user",
                                       "evidence_hash": "hash-jira-v1", "answer": "approved",
                                       "shown": shown, "keep": shown[1:]}, follow_redirects=False)
    assert r.status_code == 400 and "Approve: remove all" in r.text and "Remove N checked" in r.text


def test_a_form_sent_without_an_answer_changes_nothing(world, as_user, fake_apply):
    eng, _ = world
    cl = as_user("alice")
    card = card_html(cl.get("/cards", params={"all": "jira|write|inactive_user"}).text, "jira")
    shown = re.findall(r'name="shown" value="([^"]+)"', card)
    r = cl.post("/cards/answer", data={"csrf": csrf_of(card), "class_id": "jira|write|inactive_user",
                                       "evidence_hash": "hash-jira-v1", "shown": shown, "keep": shown[:3]},
                follow_redirects=False)
    assert r.status_code == 400 and fake_apply.calls == []
    assert class_row(eng, "jira|write|inactive_user")["state"] == "pending"


def test_answer_buttons_say_what_is_removed_and_what_is_kept(as_user, fake_apply):
    cl = as_user("alice")
    sample = dict((re.search(r'value="(\w+)"', a).group(1), t)
                  for a, t in buttons(card_html(cl.get("/cards").text, "jira"))
                  if 'name="answer"' in a and 'value="none"' not in a)
    assert sample == {"approved": f"Approve: remove all {PER_CLASS}, including {PER_CLASS - 8} not shown",
                      "rejected": f"Reject: keep all {PER_CLASS}"}
    full_card = card_html(cl.get("/cards", params={"all": "jira|write|inactive_user"}).text, "jira")
    full = dict((re.search(r'value="(\w+)"', a).group(1), (a, t)) for a, t in buttons(full_card)
                if 'name="answer"' in a and 'value="none"' not in a)
    assert full["approved"][1] == f"Approve: remove all {PER_CLASS}"
    # every box starts checked (checked = remove), so the page as served removes all and keeps none
    assert full["approved_except"][1] == f"Remove {PER_CLASS} checked, keep 0"
    assert f'data-total="{PER_CLASS}"' in full["approved_except"][0]     # app.js keeps the counts live
    assert full["rejected"][1] == f"Reject: keep all {PER_CLASS}"
    assert full_card.count('name="keep"') == full_card.count(" checked aria-label=\"Remove ") == PER_CLASS


def test_approve_except_removes_only_the_checked_accounts(world, as_user, fake_apply):
    """Unchanged by the relabel: the server counts the boxes sent. Three checked: those three go, the rest stay."""
    eng, _ = world
    cl = as_user("alice")
    card = card_html(cl.get("/cards", params={"all": "jira|write|inactive_user"}).text, "jira")
    shown = re.findall(r'name="shown" value="([^"]+)"', card)
    r = cl.post("/cards/answer", data={"csrf": csrf_of(card), "class_id": "jira|write|inactive_user",
                                       "evidence_hash": "hash-jira-v1", "answer": "approved_except",
                                       "shown": shown, "keep": shown[:3]})
    call = fake_apply.calls[0][1]
    assert call["answer"] == "approved_except" and call["except_ids"] == tuple(shown[3:])
    assert r.status_code == 200 and f"keeping {PER_CLASS - 3} accounts" in r.text


# ---- a template's badge says what it allows, not what will happen ---------------------------------------------------

def tpl_section(html, permset):
    for part in html.split('<section class="card tpl">')[1:]:
        if f"<h2>{permset}</h2>" in part:
            return part.split("</section>")[0]
    raise AssertionError(f"no template {permset}")


def test_an_automatic_template_says_allowed_and_when_it_still_asks(as_user, fake_apply):
    page = as_user("alice").get("/templates").text
    assert "Automatic on" not in page
    t = tpl_section(page, "basic")
    assert "Automatic allowed" in t
    for words in ("high risk", "above", "would have broken", "fewer than 10 past cases", "sign-in history"):
        assert words in t, words
    assert "Automatic allowed" not in tpl_section(page, "member")      # auto off: asks first


def test_a_template_whose_app_deprovisions_says_it_always_asks(world, as_user, fake_apply):
    eng, _ = world
    with store.tx(eng) as c:
        store.put_app(c, "zoom", provisioning=True)
    page = as_user("alice").get("/templates").text
    t = tpl_section(page, "basic")
    assert "Automatic allowed" not in t and "Always asks" in t
    assert "zoom" in t and "may delete the account" in t
    assert "may delete the account" not in tpl_section(page, "member")
    # a read-only viewer gets the same truth
    assert "Always asks" in tpl_section(as_user("bob").get("/templates").text, "basic")


def test_a_template_with_one_deprovisioning_app_names_it(world, as_user, fake_apply):
    eng, _ = world
    with store.tx(eng) as c:
        store.put_grants(c, [Grant("teams-00", "u0", "teams", "basic", "read")])
        store.put_app(c, "zoom", provisioning=True)
        store.put_app(c, "teams", provisioning=False)
    t = tpl_section(as_user("alice").get("/templates").text, "basic")
    assert "Automatic allowed" in t and "zoom" in t and "may delete the account" in t and "teams" not in t


# ---- the record shows each entry's id and the id it follows ---------------------------------------------------------

def test_the_record_shows_each_entry_and_the_one_it_follows(world, as_user, fake_apply):
    eng, chain = world
    for i in range(3):
        chain.append("decide", actor={"user": "system", "agent": "lpa"}, subject=f"s{i}", data={"i": i})
    page = as_user("alice").get("/record").text
    body = page.split("<tbody>")[1].split("</tbody>")[0]
    rows = [re.findall(r'title="([0-9a-f]{64})">([0-9a-f]{12})<', tr) for tr in body.split("<tr")[1:]]
    want = list(reversed(chain.all()))                                   # newest first
    assert len(rows) == len(want) == 4
    for shown, r in zip(rows, want):
        assert shown[0] == (r["id"], r["id"][:12])                       # this entry, short, full in the title
        if r["body"]["prev"]:
            assert shown[1] == (r["body"]["prev"], r["body"]["prev"][:12])
        else:
            assert len(shown) == 1                                       # the first entry follows nothing
    for newer, older in zip(rows, rows[1:]):
        assert newer[1][0] == older[0][0]                                # N's prev is N-1's id


# ---- round 3: "Remove N checked" only when it removes some and keeps some; Save only by Save ------------------------

def full_jira(cl):
    return card_html(cl.get("/cards", params={"all": "jira|write|inactive_user"}).text, "jira")


@pytest.mark.parametrize("checked,words", [("all", "Approve: remove all"), ("none", "Reject: keep all")])
def test_remove_checked_with_all_or_none_checked_is_refused(world, as_user, fake_apply, checked, words):
    """apply.approve refuses approve-except with nothing to keep, and with nothing removed it would record a rejection
    as an approval. The dashboard refuses both before apply, records nothing, and names the button to use."""
    eng, chain = world
    cl = as_user("alice")
    card = full_jira(cl)
    shown = re.findall(r'name="shown" value="([^"]+)"', card)
    before = chain.count()
    r = cl.post("/cards/answer", data={"csrf": csrf_of(card), "class_id": "jira|write|inactive_user",
                                       "evidence_hash": "hash-jira-v1", "answer": "approved_except", "shown": shown,
                                       "keep": shown if checked == "all" else []}, follow_redirects=False)
    assert r.status_code == 400 and words in r.text and "Nothing was changed" in r.text
    assert fake_apply.calls == [] and chain.count() == before
    assert class_row(eng, "jira|write|inactive_user")["state"] == "pending"


def test_remove_checked_is_served_disabled_while_every_box_is_checked(as_user, fake_apply):
    """As served every box is checked, so "Remove N checked, keep 0" would be refused: it starts disabled, and
    app.js enables it only while some boxes are checked and some aren't."""
    attrs = [a for a, _ in buttons(full_jira(as_user("alice"))) if 'value="approved_except"' in a][0]
    assert "disabled" in attrs


def test_a_template_save_needs_the_save_button(world, as_user, fake_apply):
    eng, chain = world
    cl = as_user("alice")
    page = cl.get("/templates").text
    with eng.connect() as c:
        old = store.get_template(c, "admin")
    before = chain.count()
    for extra in ({}, {"do": "junk"}):
        r = cl.post("/templates/save", data={"csrf": csrf_of(page), "permset": "admin", "approver": "carol",
                                             "threshold": "5", "ceiling": "MED", "daily_cap": "9", **extra},
                    follow_redirects=False)
        assert r.status_code == 400, extra
    with eng.connect() as c:
        assert store.get_template(c, "admin") == old
    assert chain.count() == before


def test_read_only_facts_show_the_ceiling_that_applies(world, as_user, fake_apply):
    """A HIGH ceiling acts as Medium (high risk never goes automatically); the read-only facts say so too."""
    eng, _ = world
    with store.tx(eng) as c:
        store.put_template(c, Template("admin", "alice", auto=True, ceiling="HIGH"))
    t = tpl_section(as_user("bob").get("/templates").text, "admin")
    assert "<dd>Medium (High is never automatic)</dd>" in t and "<dd>High</dd>" not in t


def test_every_answer_and_template_form_has_a_polite_live_message(as_user, fake_apply):
    """When app.js stops an Enter, it says why in a polite live region, so Enter isn't silently ignored."""
    cl = as_user("alice")
    for page, action, n in (("/cards", "/cards/answer", 3), ("/templates", "/templates/save", 4)):
        forms = cl.get(page).text.split(f'action="{action}"')[1:]
        assert len(forms) == n, page
        for f in forms:
            assert re.search(r'<[^>]*data-live[^>]*aria-live="polite"', f.split("</form>")[0]), page
