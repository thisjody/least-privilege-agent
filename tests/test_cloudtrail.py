"""The CloudTrail importer on a tiny gzipped fixture with a known answer."""
import gzip
from datetime import date
from pathlib import Path

import pytest
from sqlalchemy import select

from lpa import store
from lpa.importers.cloudtrail import ImportFailed, import_into, principal_of, privilege

FIX = Path(__file__).parent / "fixtures" / "cloudtrail"
ALICE = "arn:aws:iam::123456789012:user/alice"
ROLE = "arn:aws:sts::123456789012:assumed-role/Level6"
ROOT = "arn:aws:iam::123456789012:root"


@pytest.fixture
def eng(tmp_path):
    return store.connect(f"sqlite:///{tmp_path}/x.db")


def test_fixture_maps_exactly(eng):
    stats = import_into(eng, FIX)
    assert stats["files"] == 2 and stats["records"] == 10 and stats["kept"] == 7
    assert stats["skipped_by_reason"] == {"error_code": 1, "event_time_bad": 1, "identity_type:AWSService": 1}
    with eng.connect() as c:
        users = {r.id: r.kind for r in c.execute(select(store.users))}
        grants = {(r.user, r.app, r.permset): (r.privilege, r.granted_on) for r in c.execute(select(store.grants))}
        usage = {(r.user, r.app, r.day) for r in c.execute(select(store.usage))}
    # the two assumed-role sessions collapse into one principal
    assert users == {ALICE: "employee", ROLE: "service", ROOT: "break_glass"}
    assert grants == {
        (ALICE, "s3.amazonaws.com", "GetObject"): ("read", date(2018, 3, 1)),
        (ALICE, "s3.amazonaws.com", "DeleteBucket"): ("admin", date(2018, 3, 5)),
        (ROLE, "ec2.amazonaws.com", "RunInstances"): ("write", date(2018, 3, 2)),
        (ROLE, "ec2.amazonaws.com", "DescribeInstances"): ("read", date(2018, 4, 11)),
        (ROOT, "iam.amazonaws.com", "ListUsers"): ("admin", date(2018, 3, 3)),
    }
    assert usage == {(ALICE, "s3.amazonaws.com", date(2018, 3, 1)), (ALICE, "s3.amazonaws.com", date(2018, 3, 5)),
                     (ROLE, "ec2.amazonaws.com", date(2018, 3, 2)), (ROLE, "ec2.amazonaws.com", date(2018, 4, 10)),
                     (ROLE, "ec2.amazonaws.com", date(2018, 4, 11)), (ROOT, "iam.amazonaws.com", date(2018, 3, 3))}
    assert stats["users"] == 3 and stats["grants"] == 5 and stats["usage_days"] == 6


def test_privilege_rules():
    assert privilege("kms.amazonaws.com", "ListKeys") == "admin"
    assert privilege("s3.amazonaws.com", "PutBucketPolicy") == "admin"
    assert privilege("s3.amazonaws.com", "PutObject") == "write"
    assert privilege("s3.amazonaws.com", "ListBuckets") == "read"


def test_bad_chunks_fail(tmp_path, eng):
    with pytest.raises(ImportFailed):
        import_into(eng, tmp_path)                       # no chunks at all
    (tmp_path / "x.json.gz").write_bytes(gzip.compress(b'{"Events": []}'))
    with pytest.raises(ImportFailed):
        import_into(eng, tmp_path)
    (tmp_path / "x.json.gz").write_bytes(b"not gzip")
    with pytest.raises(ImportFailed):
        import_into(eng, tmp_path)


def test_one_principal_two_kinds_fails(tmp_path, eng):
    body = ('{"Records": [{"eventTime": "2018-03-01T00:00:00Z", "eventSource": "s3", "eventName": "GetObject",'
            ' "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:user/x"}},'
            ' {"eventTime": "2018-03-01T00:00:00Z", "eventSource": "s3", "eventName": "GetObject",'
            ' "userIdentity": {"type": "Root", "arn": "arn:aws:iam::1:user/x"}}]}')
    (tmp_path / "x.json.gz").write_bytes(gzip.compress(body.encode()))
    with pytest.raises(ImportFailed):
        import_into(eng, tmp_path)


def test_corrupt_deflate_fails_as_import_failed(tmp_path, eng):
    data = gzip.compress(b'{"Records": []}' * 50)
    (tmp_path / "x.json.gz").write_bytes(data[:10] + b"\xff" * 8 + data[18:])
    with pytest.raises(ImportFailed):
        import_into(eng, tmp_path)


def test_unknown_identity_types_are_counted_as_other():
    assert principal_of({"type": "SomethingNew", "arn": "arn:aws:iam::1:user/x"}) == "identity_type:other"
    assert principal_of({"type": "AWSService"}) == "identity_type:AWSService"
