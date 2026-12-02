"""A class key round-trips any permission set and app name, including Okta's free-text role with `|` or `#` in it."""
from datetime import date

from hypothesis import given, settings
from hypothesis import strategies as st
from sqlalchemy import select

from lpa import decide, rules, store
from lpa.models import REASONS, ClassKey, Grant, Template, User
from lpa.receipts import Chain, Signer

TODAY = date(2025, 12, 31)
OLD = date(2020, 1, 1)

# Weighted toward the characters the id format uses, so the separators and the escape are always well exercised.
# Escape-shaped runs ("%7C" as literal text) are drawn whole, so a key that only round-trips by luck is caught.
text = st.lists(st.one_of(st.sampled_from(["|", "#", "%", "%7C", "%23", "%25", "#12"]), st.characters()),
                max_size=12).map("".join)


@settings(max_examples=500, deadline=None)
@given(app=text, permset=text, reason=st.sampled_from(REASONS), batch=st.integers(min_value=2, max_value=999))
def test_any_key_round_trips(app, permset, reason, batch):
    k = ClassKey(app, permset, reason)
    assert ClassKey.parse(k.id()) == k
    assert ClassKey.parse(f"{k.id()}#{batch}") == k


@settings(max_examples=500, deadline=None)
@given(a=text, b=text, c=text, d=text)
def test_different_keys_have_different_ids(a, b, c, d):
    if (a, b) != (c, d):
        assert ClassKey(a, b, "unused").id() != ClassKey(c, d, "unused").id()


def test_escape_shaped_roles_round_trip():
    for role in ("%7C", "50%23", "%25", "a%7Cb|c#2"):
        assert ClassKey.parse(ClassKey("0oa1", role, "unused").id()).permset == role


def test_a_plain_key_keeps_the_id_it_always_had():
    """Rows already stored keep matching: a key without `|`, `#` or `%` is written exactly as before."""
    assert ClassKey("0oa1abc", "Sales Rep", "unused").id() == "0oa1abc|Sales Rep|unused"
    assert ClassKey.parse("0oa1abc|Sales Rep|unused#3") == ClassKey("0oa1abc", "Sales Rep", "unused")


def test_ids_the_old_encoding_stored_still_read():
    """The old encoding wrote the role as it was; the first decide stored such a row before the second one crashed."""
    assert ClassKey.parse("0oa1|Admin | Finance|unused") == ClassKey("0oa1", "Admin | Finance", "unused")
    assert ClassKey.parse("0oa1|Admin | Finance|unused#2") == ClassKey("0oa1", "Admin | Finance", "unused")
    assert ClassKey.parse("0oa1|Tier #1|inactive_user") == ClassKey("0oa1", "Tier #1", "inactive_user")
    assert ClassKey.parse("0oa1|Tier #1|inactive_user#4") == ClassKey("0oa1", "Tier #1", "inactive_user")


def test_decide_twice_with_separators_in_the_role(tmp_path):
    """Reproduces the crash: the second decide parsed the first one's row and raised ValueError."""
    eng = store.connect(f"sqlite:///{tmp_path}/x.db")
    roles = ["Admin | Finance", "Tier #1", "50% | #2"]
    with store.tx(eng) as c:
        store.put_users(c, [User(f"u{i}", "employee", "eng") for i in range(len(roles))])
        store.put_grants(c, [Grant(f"g{i}", f"u{i}", "0oa1", r, "read", granted_on=OLD) for i, r in enumerate(roles)])
        store.put_usage(c, [("x", "0oa1", date(2025, 1, 1)), ("x", "0oa1", date(2025, 12, 30))])
        # unused is measured on the app's own fully read days (fix/c2-history), so the year is recorded as read
        store.put_coverage(c, ["0oa1"], store.days_between(date(2025, 1, 1), date(2025, 12, 30)))
        for r in roles:
            store.put_template(c, Template(r, "pat"))
    chain = Chain(eng, Signer.generate())
    for _ in range(2):
        with store.tx(eng) as c:
            for p in rules.candidates(c, today=TODAY):
                store.put_proposal(c, p, None)
        out = decide.decide(eng, chain, today=TODAY)
    assert sorted(d.key.permset for d in out) == sorted(roles)
    with eng.connect() as c:
        ids = list(c.execute(select(store.classes.c.id)).scalars())
    assert sorted(ClassKey.parse(i).permset for i in ids) == sorted(roles)
