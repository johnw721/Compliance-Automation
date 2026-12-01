"""CIS Section 2: Storage (S3 for the MVP)."""

from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudaudit.context import ScanContext
from cloudaudit.models import Result, Section, Severity, Status
from cloudaudit.registry import check

_BPA_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


@check(
    cis_id="2.1.4",
    title="Ensure that S3 buckets are configured with 'Block public access'",
    section=Section.STORAGE,
    severity=Severity.HIGH,
    remediation=(
        "aws s3api put-public-access-block --bucket <name> --public-access-block-configuration "
        "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,"
        "RestrictPublicBuckets=true"
    ),
)
def bucket_block_public_access(ctx: ScanContext) -> Iterator[Result]:
    s3 = ctx.client("s3")
    # TODO: an account-level block (s3control get-public-access-block) also satisfies this.
    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket["Name"]
        try:
            config = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                yield Result(Status.FAIL, name, "No public access block configured.")
                continue
            raise
        missing = [flag for flag in _BPA_FLAGS if not config.get(flag)]
        if missing:
            yield Result(Status.FAIL, name, f"Public access block disabled: {', '.join(missing)}.")
        else:
            yield Result(Status.PASS, name, "All four public access block settings enabled.")


# TODO (see docs/CHECKS.md): 2.1.1 deny HTTP requests (TLS-only bucket policy),
# 2.1.2 MFA delete, 2.2.1 EBS default encryption.
