"""Command-line entry point: `cloudaudit scan` and `cloudaudit list-checks`."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Optional

import typer

from cloudaudit.context import ScanContext
from cloudaudit.models import Section, Severity
from cloudaudit.registry import get_checks
from cloudaudit.reporters import Format, render
from cloudaudit.runner import run_checks

app = typer.Typer(no_args_is_help=True, add_completion=False, help=__doc__)

# Typer reads these annotations at runtime, so keep Optional/list forms it understands.
SectionOpt = Annotated[Optional[list[Section]], typer.Option("--section", "-s")]  # noqa: UP045


@app.command("list-checks")
def list_checks(section: SectionOpt = None) -> None:
    """Show every registered check."""
    for c in get_checks(sections=section):
        m = c.meta
        typer.echo(f"{m.id:<12} {m.section.value:<11} {m.severity.value:<9} {m.title}")


@app.command()
def scan(
    profile: Annotated[Optional[str], typer.Option(help="AWS named profile.")] = None,  # noqa: UP045
    region: Annotated[
        Optional[list[str]],  # noqa: UP045
        typer.Option("--region", "-r", help="Region(s) to scan. First is the home region."),
    ] = None,
    section: SectionOpt = None,
    check_id: Annotated[Optional[list[str]], typer.Option("--check", "-c")] = None,  # noqa: UP045
    fmt: Annotated[Format, typer.Option("--format", "-f")] = Format.MARKDOWN,
    output: Annotated[Optional[Path], typer.Option("--output", "-o")] = None,  # noqa: UP045
    fail_on: Annotated[
        Severity, typer.Option(help="Exit 1 if any FAIL at or above this severity.")
    ] = Severity.HIGH,
) -> None:
    """Scan the account behind your current AWS credentials."""
    ctx = ScanContext.create(profile=profile, regions=region)
    report = run_checks(ctx, get_checks(sections=section, ids=check_id))
    rendered = render(report, fmt)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
        typer.echo(f"Report written to {output}")
    else:
        typer.echo(rendered)
    if report.failures_at_or_above(fail_on):
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
