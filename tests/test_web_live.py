"""The dashboard's Okta sign-in, live: a real Okta org, the dashboard served over HTTP by uvicorn (as `lpa serve` does),
and a scripted browser (one cookie jar for both sites) that signs in through /login, Okta and /callback, then acts as
the signed-in approver.

Needs `scripts/okta_fixtures.py --dashboard` (OKTA_CLIENT_ID, OKTA_CLIENT_SECRET, LPA_BASE_URL,
OKTA_TEST_DASHBOARD_USER), OKTA_API_TOKEN (to give the test user a fresh password, held in memory only, as
`--signins` does) and the service app (OKTA_SERVICE_CLIENT_ID, OKTA_PRIVATE_KEY: the dashboard asks Okta about the
person before each change). Run with `-m live -s` to see the log lines it prints.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
from datetime import date
from urllib.parse import urlsplit

import pytest
import requests

from lpa import receipts, store
from lpa.models import Template

NEEDS = ("OKTA_ORG_URL", "OKTA_CLIENT_ID", "OKTA_CLIENT_SECRET", "LPA_BASE_URL", "OKTA_TEST_DASHBOARD_USER",
         "OKTA_API_TOKEN", "OKTA_SERVICE_CLIENT_ID", "OKTA_PRIVATE_KEY", "OKTA_APPS")
CID = "0oaLIVEDASH|lpa-live|unused"        # a card the test seeds; rejecting it removes nothing


def _password(org: str, login: str) -> str:
    """A fresh random password for the test user (never stored), and the account activated without email."""
    s = requests.Session()
    s.headers.update({"Authorization": f"SSWS {os.environ['OKTA_API_TOKEN']}", "Accept": "application/json"})
    pw = secrets.token_urlsafe(18) + "Aa1!"
    r = s.post(f"{org}/api/v1/users/{login}", json={"credentials": {"password": {"value": pw}}}, timeout=20)
    r.raise_for_status()
    if r.json()["status"] != "ACTIVE":
        s.post(f"{org}/api/v1/users/{r.json()['id']}/lifecycle/activate", params={"sendEmail": "false"},
               timeout=20).raise_for_status()
    return pw


def _csrf(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


@pytest.mark.live
@pytest.mark.skipif(not all(os.environ.get(n) for n in NEEDS), reason="needs " + ", ".join(NEEDS))
def test_live_dashboard_sign_in_and_an_answer(tmp_path, monkeypatch):
    import uvicorn
    from lpa.adapters.okta import OktaAdapter
    from lpa.web.app import create_app

    org, base = os.environ["OKTA_ORG_URL"].rstrip("/"), os.environ["LPA_BASE_URL"].rstrip("/")
    login = os.environ["OKTA_TEST_DASHBOARD_USER"]
    monkeypatch.delenv("LPA_DEV_USER", raising=False)
    monkeypatch.setenv("LPA_SESSION_SECRET", secrets.token_urlsafe(32))

    eng = store.connect(f"sqlite:///{tmp_path}/live.db")
    chain = receipts.Chain(eng, receipts.Signer.generate())
    with store.tx(eng) as c:
        store.put_template(c, Template("lpa-live", login))
        c.execute(store.classes.insert(), [dict(
            id=CID, severity="LOW", grant_ids=json.dumps([]), replay_k=0, replay_n=0, days_seen=0, route="card",
            why="Needs an approver: live sign-in test.", state="pending", evidence_hash="live-v1")])
    app = create_app(eng, chain, OktaAdapter.from_env(), today=date.today())
    u = urlsplit(base)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=u.port or 80, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    assert server.started, "the dashboard didn't start (is the port in use?)"
    step = lambda msg: print(f"live-dashboard: {msg}")   # noqa: E731
    try:
        b = requests.Session()                           # the browser: one cookie jar for the dashboard and Okta
        r = b.get(f"{base}/cards", allow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login"
        r = b.get(f"{base}/login", allow_redirects=False)
        authorize = r.headers["location"]
        assert r.status_code == 303 and authorize.startswith(f"{org}/oauth2/v1/authorize?")
        step("GET /login -> 303 to Okta's authorize endpoint")

        a = requests.post(f"{org}/api/v1/authn", json={"username": login, "password": _password(org, login)},
                          headers={"Accept": "application/json"}, timeout=20)
        assert a.ok and a.json().get("status") == "SUCCESS", a.text[:200]
        step("Okta password sign-in -> SUCCESS")
        # Okta sets its session cookie, sends the browser on to authorize, which redirects to /callback with a code;
        # the dashboard trades it, checks the ID token, and sends the browser to /cards.
        r = b.get(f"{org}/login/sessionCookieRedirect", params={"token": a.json()["sessionToken"],
                                                                "redirectUrl": authorize}, timeout=30)
        hops = [h.url.split("?")[0] for h in r.history]
        step("redirects: " + " -> ".join(hops + [r.url.split("?")[0]]))
        assert any(h.startswith(f"{base}/callback") for h in hops), hops
        assert r.status_code == 200 and r.url == f"{base}/cards", (r.status_code, r.url, r.text[:300])
        assert login in r.text and "Sign out" in r.text
        step(f"signed in to the dashboard as {login}")

        page = r.text
        assert 'name="evidence_hash" value="live-v1"' in page        # the approver sees the card's answer form
        r = b.post(f"{base}/cards/answer", allow_redirects=False, data={
            "csrf": _csrf(page), "class_id": CID, "evidence_hash": "live-v1", "answer": "rejected"})
        assert r.status_code == 303
        with eng.connect() as c:
            state = c.execute(store.classes.select().where(store.classes.c.id == CID)).mappings().first()["state"]
        assert state == "rejected"
        done = [x for x in chain.all() if x["body"]["kind"] == "approve"]
        assert len(done) == 1 and done[0]["body"]["actor"]["user"] == login
        step(f"answered the card as the signed-in approver (rejected); receipt {done[0]['id'][:12]}")

        # Okta turns the approver off mid-session: the next change asks Okta first and is refused, and the sign-in
        # ends for every copy of its cookie.
        cookie = b.cookies.get("lpa_session")
        form = _csrf(b.get(f"{base}/templates").text)
        admin = requests.Session()
        admin.headers.update({"Authorization": f"SSWS {os.environ['OKTA_API_TOKEN']}", "Accept": "application/json"})
        uid = admin.get(f"{org}/api/v1/users/{login}", timeout=20).json()["id"]
        admin.post(f"{org}/api/v1/users/{uid}/lifecycle/suspend", timeout=20).raise_for_status()
        try:
            r = b.post(f"{base}/templates/save", allow_redirects=False, data={
                "csrf": form, "permset": "lpa-live", "approver": login, "threshold": "0", "daily_cap": "1",
                "ceiling": "LOW", "auto": "on", "do": "save"})
            assert r.status_code == 403 and "account is off" in r.text, (r.status_code, r.text[:200])
        finally:
            admin.post(f"{org}/api/v1/users/{uid}/lifecycle/unsuspend", timeout=20).raise_for_status()
        with eng.connect() as c:
            assert store.get_template(c, "lpa-live").auto is False                 # nothing was changed
        copy = requests.get(f"{base}/cards", cookies={"lpa_session": cookie}, allow_redirects=False)
        assert copy.status_code == 303 and copy.headers["location"] == "/login"
        step("suspended in Okta mid-session: the next change was refused (403), and the session's cookie no longer "
             "signs in; unsuspended again")
        assert receipts.verify(chain.all(), chain.signer.public_key) == []
        step(f"record: {len(chain.all())} receipts verify")
    finally:
        server.should_exit = True
        t.join(timeout=10)
