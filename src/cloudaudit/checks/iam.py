"""CIS Section 1: Identity and Access Management."""

from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudaudit.context import ScanContext
from cloudaudit.models import Result, Section, Severity, Status
from cloudaudit.registry import check

MIN_PASSWORD_LENGTH = 14


@check(
    cis_id="1.4",
    title="Ensure no 'root' user account access key exists",
    section=Section.IAM,
    severity=Severity.CRITICAL,
    remediation="Sign in as root > Security credentials > delete all access keys.",
)
def root_access_keys(ctx: ScanContext) -> Iterator[Result]:
    summary = ctx.client("iam").get_account_summary()["SummaryMap"]
    present = summary.get("AccountAccessKeysPresent", 0)
    if present:
        yield Result(Status.FAIL, "root", f"Root user has {present} active access key(s).")
    else:
        yield Result(Status.PASS, "root", "Root user has no access keys.")


@check(
    cis_id="1.8",
    title="Ensure IAM password policy requires minimum length of 14 or greater",
    section=Section.IAM,
    severity=Severity.MEDIUM,
    remediation=(
        "aws iam update-account-password-policy "
        f"--minimum-password-length {MIN_PASSWORD_LENGTH}"
    ),
)
def password_min_length(ctx: ScanContext) -> Iterator[Result]:
    try:
        policy = ctx.client("iam").get_account_password_policy()["PasswordPolicy"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            yield Result(Status.FAIL, "password-policy", "No account password policy is set.")
            return
        raise
    length = policy.get("MinimumPasswordLength", 0)
    status = Status.PASS if length >= MIN_PASSWORD_LENGTH else Status.FAIL
    yield Result(status, "password-policy", f"Minimum password length is {length}.")


# TODO (see docs/CHECKS.md): 1.5 root MFA, 1.12 unused credentials,
# 1.14 access key rotation, 1.15 no policies attached directly to users.
