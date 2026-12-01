from __future__ import annotations

import json
from dataclasses import asdict
from enum import Enum

from cloudaudit import __version__
from cloudaudit.models import ScanReport


def _default(obj: object) -> object:
    if isinstance(obj, Enum):
        return obj.value
    if hasattr(obj, "isoformat"):
        return obj.isoformat()
    raise TypeError(f"Not JSON serializable: {type(obj).__name__}")


def render(report: ScanReport) -> str:
    payload = {
        "tool": {"name": "cloudaudit", "version": __version__},
        "account_id": report.account_id,
        "regions": report.regions,
        "started_at": report.started_at,
        "summary": report.summary(),
        "findings": [asdict(f) for f in report.findings],
    }
    return json.dumps(payload, indent=2, default=_default)
