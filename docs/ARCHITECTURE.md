# Architecture

## Design goals

- **Every control is reviewable in isolation.** A check is one function plus its metadata.
- **Checks don't handle plumbing.** No client construction, no error wrapping, no formatting.
- **Testable without AWS.** All AWS access flows through `ScanContext.client()`, so moto
  intercepts everything.
- **One broken check never kills a scan.** The runner converts exceptions to `ERROR` findings.

## Components

| Module | Responsibility |
|---|---|
| `models.py` | `Severity`, `Status`, `Section`, `CheckMeta`, `Result`, `Finding`, `ScanReport` |
| `registry.py` | `@check` decorator; `get_checks()` filters by section / id, sorts by CIS id |
| `context.py` | `ScanContext`: boto3 session, regions, cached clients, account id |
| `runner.py` | Runs checks, joins `Result` + `CheckMeta` into `Finding`, catches errors |
| `checks/` | One module per CIS section |
| `reporters/` | Renderers: `ScanReport -> str` |
| `cli.py` | Typer CLI: `scan`, `list-checks` |

## Status semantics

| Status | Meaning |
|---|---|
| `PASS` | Resource meets the control |
| `FAIL` | Resource violates the control |
| `ERROR` | The check could not run (missing permission, API error) |
| `N/A` | Nothing in scope (e.g. no S3 buckets) |

## Decisions

- **Python rule registry over OPA/Rego or wrapping Prowler.** The detection logic is owned
  and unit-tested here; it keeps one language and no external binary.
- **Live account first.** A Terraform-plan collector can later feed the same checks.
- **Home region** = first `--region`. Global services (IAM, S3 listing, STS) use it.

## Planned

- HTML reporter
- Live scan job in GitHub Actions via OIDC into a read-only role
- Scheduled Lambda (EventBridge) deployed with Terraform, reports to S3, alerts via SNS
- Terraform plan JSON collector (shift-left)
- Optional export of findings to Security Hub (ASFF)
