from __future__ import annotations

from cloudaudit.models import ScanReport, Status

_ICON = {Status.PASS: "✅", Status.FAIL: "❌", Status.ERROR: "⚠️", Status.NOT_APPLICABLE: "➖"}


def render(report: ScanReport) -> str:
    summary = report.summary()
    lines = [
        "# CIS AWS Foundations scan",
        "",
        f"- **Account:** {report.account_id}",
        f"- **Regions:** {', '.join(report.regions)}",
        f"- **Started:** {report.started_at.isoformat(timespec='seconds')}",
        "- **Summary:** " + " · ".join(f"{k}: {v}" for k, v in summary.items()),
        "",
        "| Status | CIS | Severity | Resource | Region | Detail |",
        "|---|---|---|---|---|---|",
    ]
    for f in report.findings:
        lines.append(
            f"| {_ICON[f.status]} {f.status.value} | {f.cis_id} | {f.severity.value} "
            f"| `{f.resource_id}` | {f.region} | {f.message} |"
        )
    failed = [f for f in report.findings if f.status is Status.FAIL]
    if failed:
        lines += ["", "## Remediation", ""]
        seen: set[str] = set()
        for f in failed:
            if f.check_id not in seen:
                seen.add(f.check_id)
                lines.append(f"- **{f.cis_id} {f.title}:** `{f.remediation}`")
    return "\n".join(lines) + "\n"
