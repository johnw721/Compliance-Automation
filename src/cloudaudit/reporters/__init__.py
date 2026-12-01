"""Report renderers. Each takes a ScanReport and returns a string."""

from __future__ import annotations

from enum import Enum

from cloudaudit.models import ScanReport
from cloudaudit.reporters import json_report, markdown_report


class Format(str, Enum):
    JSON = "json"
    MARKDOWN = "markdown"
    # TODO: HTML = "html"


_RENDERERS = {
    Format.JSON: json_report.render,
    Format.MARKDOWN: markdown_report.render,
}


def render(report: ScanReport, fmt: Format) -> str:
    return _RENDERERS[fmt](report)
