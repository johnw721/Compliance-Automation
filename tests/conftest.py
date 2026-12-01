import boto3
import pytest
from moto import mock_aws

from cloudaudit.context import ScanContext

REGION = "us-east-1"


@pytest.fixture(autouse=True)
def fake_aws_credentials(monkeypatch):
    """Guarantee tests can never reach a real AWS account."""
    for key, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": REGION,
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("AWS_PROFILE", raising=False)


@pytest.fixture
def mocked_aws():
    with mock_aws():
        yield


@pytest.fixture
def ctx(mocked_aws):
    return ScanContext(session=boto3.Session(region_name=REGION), regions=[REGION])


def run_one(ctx, check_id):
    """Run a single registered check and return its findings."""
    from cloudaudit.registry import get_checks
    from cloudaudit.runner import run_checks

    return run_checks(ctx, get_checks(ids=[check_id])).findings
