# cloudaudit

Checks a live AWS account against the **CIS AWS Foundations Benchmark (v3.0.0)** and reports
what passes, what fails, and how to fix it. Every check is a small, tested Python function.

> Status: MVP skeleton. 5 controls implemented across all four sections. See
> [docs/CHECKS.md](docs/CHECKS.md) for the roadmap.

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

cloudaudit list-checks
cloudaudit scan --profile sandbox -r us-east-1 -r us-west-2 -f markdown -o reports/scan.md
```

Exit code is `1` when any check fails at or above `--fail-on` (default `high`), so it can gate
a pipeline.

### Credentials

The scan is read-only. Attach the AWS managed `SecurityAudit` policy to the role or user
you scan with. Tests never touch AWS; they run against [moto](https://github.com/getmoto/moto).

## How it works

```
CLI ──► ScanContext (boto3 session, regions, client cache)
          │
          ▼
       Registry ──► @check functions (one module per CIS section) ──► yield Result
          │
          ▼
       Runner (adds metadata, turns exceptions into ERROR findings) ──► ScanReport
          │
          ▼
       Reporters (JSON, Markdown)
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Adding a check

1. Add a function to `src/cloudaudit/checks/<section>.py` decorated with `@check(...)`.
2. Yield one `Result(status, resource_id, message, region)` per resource evaluated.
3. Add a moto test in `tests/test_<section>.py` covering pass and fail cases.
4. Update the table in `docs/CHECKS.md`.

## Development

```bash
ruff check .
pytest --cov=cloudaudit
```
