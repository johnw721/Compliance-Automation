"""Rule registry. Each control is a plain function decorated with @check.

    @check(cis_id="1.4", title="...", section=Section.IAM,
           severity=Severity.CRITICAL, remediation="...")
    def root_access_keys(ctx: ScanContext) -> Iterator[Result]:
        ...

Check functions take a ScanContext and yield Result objects. They never build
Findings or catch their own unexpected errors; the runner does both.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from cloudaudit.models import CheckMeta, Result, Section, Severity

if TYPE_CHECKING:
    from cloudaudit.context import ScanContext

CheckFn = Callable[["ScanContext"], Iterable[Result]]


@dataclass(frozen=True)
class RegisteredCheck:
    meta: CheckMeta
    func: CheckFn


_REGISTRY: dict[str, RegisteredCheck] = {}


def check(
    *,
    cis_id: str,
    title: str,
    section: Section,
    severity: Severity,
    remediation: str,
    cis_version: str = "3.0.0",
) -> Callable[[CheckFn], CheckFn]:
    check_id = f"cis-{cis_id}"

    def decorator(fn: CheckFn) -> CheckFn:
        if check_id in _REGISTRY:
            raise ValueError(f"Duplicate check id: {check_id}")
        meta = CheckMeta(
            id=check_id,
            cis_id=cis_id,
            title=title,
            section=section,
            severity=severity,
            remediation=remediation,
            cis_version=cis_version,
        )
        _REGISTRY[check_id] = RegisteredCheck(meta=meta, func=fn)
        return fn

    return decorator


def _load_builtin_checks() -> None:
    # Importing the package runs every @check decorator in it.
    importlib.import_module("cloudaudit.checks")


def get_checks(
    sections: Iterable[Section] | None = None,
    ids: Iterable[str] | None = None,
) -> list[RegisteredCheck]:
    _load_builtin_checks()
    wanted_sections = set(sections or [])
    wanted_ids = set(ids or [])
    selected = [
        c
        for c in _REGISTRY.values()
        if (not wanted_sections or c.meta.section in wanted_sections)
        and (not wanted_ids or c.meta.id in wanted_ids)
    ]
    return sorted(selected, key=lambda c: [int(p) for p in c.meta.cis_id.split(".")])
