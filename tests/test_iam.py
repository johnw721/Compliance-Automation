import boto3

from cloudaudit.models import Status
from tests.conftest import run_one


def test_root_access_keys_pass_when_none(ctx):
    assert [f.status for f in run_one(ctx, "cis-1.4")] == [Status.PASS]


def test_password_policy_missing_fails(ctx):
    assert [f.status for f in run_one(ctx, "cis-1.8")] == [Status.FAIL]


def test_password_policy_short_fails(ctx):
    boto3.client("iam").update_account_password_policy(MinimumPasswordLength=8)
    assert [f.status for f in run_one(ctx, "cis-1.8")] == [Status.FAIL]


def test_password_policy_long_enough_passes(ctx):
    boto3.client("iam").update_account_password_policy(MinimumPasswordLength=14)
    assert [f.status for f in run_one(ctx, "cis-1.8")] == [Status.PASS]
