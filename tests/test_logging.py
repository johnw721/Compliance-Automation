import boto3

from cloudaudit.models import Status
from tests.conftest import run_one


def _trail(multi_region: bool, start: bool):
    boto3.client("s3").create_bucket(Bucket="trail-logs")
    ct = boto3.client("cloudtrail")
    ct.create_trail(Name="org-trail", S3BucketName="trail-logs", IsMultiRegionTrail=multi_region)
    if start:
        ct.start_logging(Name="org-trail")


def test_no_trail_fails(ctx):
    assert [f.status for f in run_one(ctx, "cis-3.1")] == [Status.FAIL]


def test_single_region_trail_fails(ctx):
    _trail(multi_region=False, start=True)
    assert [f.status for f in run_one(ctx, "cis-3.1")] == [Status.FAIL]


def test_stopped_multi_region_trail_fails(ctx):
    _trail(multi_region=True, start=False)
    assert [f.status for f in run_one(ctx, "cis-3.1")] == [Status.FAIL]


def test_logging_multi_region_trail_passes(ctx):
    _trail(multi_region=True, start=True)
    assert [f.status for f in run_one(ctx, "cis-3.1")] == [Status.PASS]
