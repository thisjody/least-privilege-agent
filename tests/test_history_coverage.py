"""Per-app history coverage: a grant is called unused, and a past case counted, only over days for which that app's
sign-in history is known to be complete, and only up to where that history ends (the review's findings 1 and 2)."""
import json
from datetime import date, datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

from okta_fake import FakeClock, OktaFake
from lpa import decide, rules, store
from lpa.adapters.okta import OktaAdapter
from lpa.importers.okta_syslog import collect, import_files
from lpa.models import ClassKey, Grant, Template, User
from lpa.receipts import Chain, Signer

TODAY = date(2026, 11, 28)
NOW = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
APP, NEW = "0oa1", "0oaNEW"
BASE, TOKEN = "https://fake.okta.test", "fake-token-for-tests"
PEOPLE = [f"00u{i}" for i in range(20)]


@pytest.fixture
def eng(tmp_path):
    return store.connect(f"sqlite:///{tmp_path}/x.db")


@pytest.fixture
def chain(eng):
    return Chain(eng, Signer.generate())


def ago(n: int, today: date = TODAY) -> date:
    return today - timedelta(days=n)


def sso(uid: str, day: date, app: str = APP) -> dict:
    return {"eventType": "user.authentication.sso", "published": f"{day}T10:00:00.000Z",
            "actor": {"id": uid, "type": "User"}, "outcome": {"result": "SUCCESS"},
            "target": [{"id": app, "type": "AppInstance"}]}


def archive(path, events):
    path.write_text("".join(json.dumps(e) + "\n" for e in events))
    return path


def holders(eng, app, *, ended_contractor=False):
    """The 20 people hold editor on ``app`` since 2024, directly; a template that trusts the class."""
    with store.tx(eng) as c:
        people = [User(u, "employee", "eng") for u in PEOPLE]
        grants = [Grant(f"okta:{app}:{u}", u, app, "editor", "read", granted_on=date(2024, 1, 1)) for u in PEOPLE]
        if ended_contractor:
            people.append(User("00uC", "contractor", "eng", active=False))
            grants.append(Grant(f"okta:{app}:00uC", "00uC", app, "editor", "read", granted_on=date(2024, 1, 1)))
        store.put_users(c, people)
        store.put_grants(c, grants)
        store.put_template(c, Template("editor", "ann", auto=True, threshold=0.05, ceiling="LOW"))
        store.put_app(c, app, provisioning=False)


def decided(eng, chain, today=TODAY):
    with store.tx(eng) as c:
        for p in rules.candidates(c, today=today):
            store.put_proposal(c, p, None)
    return {d.key.id(): d for d in decide.decide(eng, chain, today=today)}


# ---- finding 1: an app with no history of its own ----------------------------------------------------------------

def test_an_app_never_read_is_not_judged_on_another_apps_history(eng, chain, tmp_path):
    """A year of history for APP only. NEW was never in OKTA_APPS when the archive was read, so nothing is known
    about who used it: nothing is proposed for it, and its replay has no past cases."""
    holders(eng, NEW)
    import_files(eng, chain, archive(tmp_path / "a.jsonl", [sso("00u99", ago(d)) for d in range(365, 0, -1)]),
                 apps=[APP], today=TODAY)
    with eng.connect() as c:
        assert rules.candidates(c, today=TODAY, app=NEW) == []
        assert decide.replay(c, ClassKey(NEW, "editor", "unused"), today=TODAY).n == 0
    assert not any(d.route == "auto" for d in decided(eng, chain).values())


def fake_org(apps):
    clock = FakeClock(NOW.timestamp())
    fake = OktaFake(token=TOKEN, clock=clock, base_url=BASE, page_size=50, max_limit=50)
    s = requests.Session()
    s.mount(BASE, fake)
    return fake, clock, s


def sso_live(fake, uid, day, app):
    fake.sso(uid, app, f"{day}T10:00:00.000Z")
    fake.log[-1]["outcome"] = {"result": "SUCCESS"}


def test_an_app_added_to_the_collector_later_is_backfilled_and_judged_only_on_its_own_days(eng, chain, tmp_path):
    """The review's reproduction: the collector already has a cursor when NEW is added to OKTA_APPS. NEW's 20
    users sign in every week, last 3 days before the collector first reads NEW. Before the fix the shared cursor
    never read NEW's past, so all 20 looked unused and the class went automatically."""
    holders(eng, NEW)
    import_files(eng, chain, archive(tmp_path / "a.jsonl", [sso("00u99", ago(d)) for d in range(365, 0, -1)]),
                 apps=[APP], today=TODAY)
    fake, clock, s = fake_org([APP, NEW])
    for u in PEOPLE:
        for d in range(3, 85, 7):
            sso_live(fake, u, ago(d), NEW)
    collect(eng, chain, OktaAdapter(BASE, TOKEN, apps=[APP], session=s, sleep=clock.sleep, now=clock.now), now=NOW)
    later, today2 = NOW + timedelta(days=1), TODAY + timedelta(days=1)
    collect(eng, chain, OktaAdapter(BASE, TOKEN, apps=[APP, NEW], session=s, sleep=clock.sleep, now=clock.now),
            now=later)
    reads = [parse_qs(urlsplit(p).query) for _, p in fake.requests if p.startswith("/api/v1/logs")]
    oldest = datetime(*(ago(89, today2)).timetuple()[:3], tzinfo=timezone.utc)
    assert reads[-1]["since"] == [oldest.isoformat()]       # NEW had no days of its own: read all Okta keeps
    with eng.connect() as c:
        assert rules.candidates(c, today=today2, app=NEW) == []
        h = rules.history(c, NEW, today2)
        assert h == (ago(89, today2), ago(1, today2))       # 89 whole days: less than the 90-day window
    assert not any(d.route == "auto" for d in decided(eng, chain, today2).values())


# ---- finding 2: a stopped collector -------------------------------------------------------------------------------

def test_a_stopped_collector_is_not_read_as_nobody_using_the_app(eng, chain, tmp_path):
    """20 people used APP every day for 270 days; then the history stops 95 days ago (the collector died)."""
    holders(eng, APP, ended_contractor=True)
    got = import_files(eng, chain, archive(tmp_path / "a.jsonl",
                                           [sso(u, ago(d)) for d in range(365, 94, -1) for u in PEOPLE]),
                       apps=[APP], today=TODAY)
    assert got["apps"][APP]["last_day"] == ago(95).isoformat()
    assert got["apps"][APP]["tail_gap_days"] == 94           # 94 ago .. yesterday: nothing known
    with eng.connect() as c:
        assert [p.grant_id for p in rules.candidates(c, today=TODAY)] == [f"okta:{APP}:00uC"]
        assert decide.replay(c, ClassKey(APP, "editor", "unused"), today=TODAY).n == 0
    out = decided(eng, chain)
    d = out[f"{APP}|editor|contractor_ended"]
    assert d.route == "card" and "history" in d.why and "stops" in d.why, d.why


@pytest.mark.parametrize("tail, proposed", [(2, False), (3, None)])
def test_unused_is_measured_up_to_where_the_history_ends(eng, chain, tmp_path, tail, proposed):
    """History ends ``tail`` days before yesterday. One person last used APP 92 days ago. Against today that is
    past the 90-day window; against where the history ends (2 days earlier) it is inside it, so not unused.
    A tail of up to 2 days is the collector's normal lag; at 3 nothing is proposed at all."""
    holders(eng, APP)
    last = 1 + tail
    events = [sso("00u99", ago(d)) for d in range(365, last - 1, -1)] + [sso("00u0", ago(92))]
    import_files(eng, chain, archive(tmp_path / "a.jsonl", events), apps=[APP], today=TODAY)
    with eng.connect() as c:
        got = {p.grant_id: p for p in rules.candidates(c, today=TODAY)}
    if proposed is None:
        assert got == {}
    else:
        assert f"okta:{APP}:00u0" not in got and len(got) == 19
        ev = got[f"okta:{APP}:00u1"].evidence
        assert ev["history_through"] == ago(last).isoformat() and ev["days_seen"] == 365 - last + 1


def test_a_hole_in_an_apps_history_restarts_what_is_known(eng, chain, tmp_path):
    """Days 200..100 ago are covered, then nothing for 10 days, then 89..1 ago: only the last unbroken run counts,
    and it is shorter than the window, so nothing is proposed until it is long enough."""
    holders(eng, APP)
    events = [sso("00u99", ago(d)) for d in list(range(200, 99, -1)) + list(range(89, 0, -1))]
    import_files(eng, chain, archive(tmp_path / "a.jsonl", events), apps=[APP], today=TODAY)
    with eng.connect() as c:
        assert rules.history(c, APP, TODAY) == (ago(89), ago(1))
        assert rules.candidates(c, today=TODAY) == []


def test_an_auto_class_decided_before_the_collector_stopped_is_withdrawn_when_it_stops(eng, chain, tmp_path):
    """The review's ``lpa auto`` 95 days later: auto re-decides first, and with no history since, the class that
    went automatically yesterday is withdrawn rather than applied."""
    holders(eng, APP)
    import_files(eng, chain, archive(tmp_path / "a.jsonl", [sso("00u99", ago(d)) for d in range(365, 0, -1)]),
                 apps=[APP], today=TODAY)
    key = f"{APP}|editor|unused"
    assert decided(eng, chain)[key].route == "auto"
    later = TODAY + timedelta(days=95)
    assert key not in decided(eng, chain, later)
    with eng.connect() as c:
        assert c.execute(store.classes.select().where(store.classes.c.id == key)).first() is None
