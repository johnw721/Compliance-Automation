from cloudaudit.models import CheckMeta, Section, Severity, Status
from cloudaudit.registry import RegisteredCheck
from cloudaudit.runner import run_checks


def _meta():
    return CheckMeta(id="t-1", cis_id="0.1", title="t", section=Section.IAM,
                     severity=Severity.LOW, remediation="r")


def test_exception_becomes_error_finding(ctx):
    def boom(_ctx):
        raise RuntimeError("AccessDenied")
        yield  # pragma: no cover

    report = run_checks(ctx, [RegisteredCheck(_meta(), boom)])
    assert [f.status for f in report.findings] == [Status.ERROR]
    assert "AccessDenied" in report.findings[0].message


def test_no_results_is_not_applicable(ctx):
    report = run_checks(ctx, [RegisteredCheck(_meta(), lambda _ctx: [])])
    assert report.findings[0].status is Status.NOT_APPLICABLE
