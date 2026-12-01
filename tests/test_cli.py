import json

from typer.testing import CliRunner

from cloudaudit.cli import app

runner = CliRunner()


def test_list_checks():
    result = runner.invoke(app, ["list-checks"])
    assert result.exit_code == 0
    assert "cis-1.4" in result.stdout


def test_scan_json_exit_code(mocked_aws):
    # An empty moto account has no CloudTrail -> HIGH failure -> exit 1.
    result = runner.invoke(app, ["scan", "-r", "us-east-1", "-f", "json"])
    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["summary"]["FAIL"] >= 1


def test_scan_fail_on_critical_exits_zero(mocked_aws):
    result = runner.invoke(app, ["scan", "-r", "us-east-1", "--fail-on", "critical"])
    assert result.exit_code == 0, result.output
