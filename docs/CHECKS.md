# Control coverage

Benchmark: CIS Amazon Web Services Foundations Benchmark v3.0.0.
Control numbers should be verified against the benchmark PDF before each release.

| CIS | Control | Section | Severity | Status |
|---|---|---|---|---|
| 1.4 | No root user access keys | IAM | critical | ✅ implemented |
| 1.5 | MFA enabled for root user | IAM | critical | planned |
| 1.8 | Password policy minimum length ≥ 14 | IAM | medium | ✅ implemented |
| 1.12 | Credentials unused 45+ days disabled | IAM | medium | planned |
| 1.14 | Access keys rotated within 90 days | IAM | medium | planned |
| 1.15 | Users receive permissions only through groups | IAM | low | planned |
| 2.1.1 | S3 bucket policy denies HTTP requests | Storage | medium | planned |
| 2.1.4 | S3 Block Public Access enabled | Storage | high | ✅ implemented (bucket level) |
| 2.2.1 | EBS default encryption enabled | Storage | medium | planned |
| 3.1 | CloudTrail enabled in all regions | Logging | high | ✅ implemented |
| 3.2 | CloudTrail log file validation enabled | Logging | medium | planned |
| 3.3 | AWS Config enabled in all regions | Logging | medium | planned |
| 3.5 | CloudTrail logs encrypted with KMS | Logging | medium | planned |
| 3.9 | VPC flow logging enabled | Logging | medium | planned |
| 5.1 | NACLs don't allow 0.0.0.0/0 to admin ports | Networking | high | planned |
| 5.2 | Security groups don't allow 0.0.0.0/0 to admin ports | Networking | high | ✅ implemented |
| 5.3 | Security groups don't allow ::/0 to admin ports | Networking | high | planned |
| 5.4 | Default security group restricts all traffic | Networking | medium | planned |
