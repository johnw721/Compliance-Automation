"""CIS Section 3: Logging."""

from __future__ import annotations

from collections.abc import Iterator

from cloudaudit.context import ScanContext
from cloudaudit.models import Result, Section, Severity, Status
from cloudaudit.registry import check


@check(
    cis_id="3.1",
    title="Ensure CloudTrail is enabled in all regions",
    section=Section.LOGGING,
    severity=Severity.HIGH,
    remediation=(
        "aws cloudtrail create-trail --name <name> --s3-bucket-name <bucket> "
        "--is-multi-region-trail && aws cloudtrail start-logging --name <name>"
    ),
)
def cloudtrail_multi_region(ctx: ScanContext) -> Iterator[Result]:
    ct = ctx.client("cloudtrail")
    trails = ct.describe_trails(includeShadowTrails=False).get("trailList", [])
    logging_trails = [
        t["Name"]
        for t in trails
        if t.get("IsMultiRegionTrail")
        and ct.get_trail_status(Name=t["TrailARN"]).get("IsLogging")
    ]
    # TODO: also confirm the trail captures management events (get_event_selectors).
    if logging_trails:
        yield Result(
            Status.PASS,
            "account",
            f"Multi-region trail(s) logging: {', '.join(logging_trails)}.",
            region=ctx.home_region,
        )
    else:
        yield Result(
            Status.FAIL,
            "account",
            "No multi-region CloudTrail trail is actively logging.",
            region=ctx.home_region,
        )


# TODO (see docs/CHECKS.md): 3.2 log file validation, 3.3 AWS Config enabled,
# 3.5 CloudTrail logs encrypted with KMS, 3.9 VPC flow logs.
