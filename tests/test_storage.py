import boto3

from cloudaudit.models import Status
from tests.conftest import run_one

ALL_ON = {k: True for k in
          ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}


def test_no_buckets_is_not_applicable(ctx):
    assert [f.status for f in run_one(ctx, "cis-2.1.4")] == [Status.NOT_APPLICABLE]


def test_bucket_states(ctx):
    s3 = boto3.client("s3")
    for name in ("locked", "open", "partial"):
        s3.create_bucket(Bucket=name)
    s3.put_public_access_block(Bucket="locked", PublicAccessBlockConfiguration=ALL_ON)
    s3.delete_public_access_block(Bucket="open")
    s3.put_public_access_block(
        Bucket="partial", PublicAccessBlockConfiguration={**ALL_ON, "BlockPublicPolicy": False}
    )

    by_bucket = {f.resource_id: f.status for f in run_one(ctx, "cis-2.1.4")}
    assert by_bucket == {"locked": Status.PASS, "open": Status.FAIL, "partial": Status.FAIL}
