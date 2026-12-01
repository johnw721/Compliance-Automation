"""Core data types shared by checks, the runner, and reporters."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"  # the check itself could not run (permissions, API error)
    NOT_APPLICABLE = "N/A"  # nothing in scope (e.g. no buckets)


class Section(str, Enum):
    """CIS AWS Foundations Benchmark sections covered by the MVP."""

    IAM = "iam"
    STORAGE = "storage"
    LOGGING = "logging"
    NETWORKING = "networking"


@dataclass(frozen=True)
class CheckMeta:
    """Static description of a control. Lives next to the check function."""

    id: str  # e.g. "cis-1.4"
    cis_id: str  # e.g. "1.4"
    title: str
    section: Section
    severity: Severity
    remediation: str
    cis_version: str = "3.0.0"


@dataclass(frozen=True)
class Result:
    """What a check function yields: one evaluation of one resource."""

    status: Status
    resource_id: str
    message: str
    region: str = "global"


@dataclass(frozen=True)
class Finding:
    """A Result joined with its check's metadata. This is what gets reported."""

    check_id: str
    cis_id: str
    title: str
    section: Section
    severity: Severity
    status: Status
    resource_id: str
    region: str
    message: str
    remediation: str

    @classmethod
    def from_result(cls, meta: CheckMeta, result: Result) -> Finding:
        return cls(
            check_id=meta.id,
            cis_id=meta.cis_id,
            title=meta.title,
            section=meta.section,
            severity=meta.severity,
            status=result.status,
            resource_id=result.resource_id,
            region=result.region,
            message=result.message,
            remediation=meta.remediation,
        )

@dataclass
class ScanReport:
    account_id: str
    regions: list[str]
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    findings: list[Finding] = field(default_factory=list)

    def summary(self) -> dict[str, int]:
        counts = Counter(f.status.value for f in self.findings)
        return {s.value: counts.get(s.value, 0) for s in Status}

    def failures_at_or_above(self, threshold: Severity) -> list[Finding]:
        return [
            f
            for f in self.findings
            if f.status is Status.FAIL and f.severity.rank >= threshold.rank
        ]
