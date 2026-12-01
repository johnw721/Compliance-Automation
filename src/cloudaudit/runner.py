"""Executes registered checks and assembles a ScanReport."""

from __future__ import annotations

from collections.abc import Iterable

from cloudaudit.context import ScanContext
from cloudaudit.models import Finding, Result, ScanReport, Status
from cloudaudit.registry import RegisteredCheck


def run_checks(ctx: ScanContext, checks: Iterable[RegisteredCheck]) -> ScanReport:
    report = ScanReport(account_id=ctx.account_id, regions=ctx.regions)
    for registered in checks:
        try:
            results = list(registered.func(ctx))
            if not results:
                results = [Result(Status.NOT_APPLICABLE, "account", "No resources in scope.")]
        except Exception as exc:  # noqa: BLE001 - one broken check must not kill the scan
            results = [Result(Status.ERROR, "n/a", f"{type(exc).__name__}: {exc}")]
        report.findings.extend(Finding.from_result(registered.meta, r) for r in results)
    return report
