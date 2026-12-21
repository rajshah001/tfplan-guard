# tfplan-guard

A zero-dependency CI guardrail that reads `terraform show -json` or `tofu show -json` plan output and blocks dangerous AWS infrastructure changes before merge.

- **Offline & credential-free:** Evaluates static plan JSON directly — no cloud credentials, no network calls, and no provider downloads.
- **Zero runtime dependencies:** Uses only the Python standard library (`argparse`, `json`, `importlib.resources`, and a built-in strict YAML subset parser).
- **Change-aware evaluation:** Evaluates only `create`, `update`, and `replace` actions. On updates, compares `change.before` against `change.after` so remediations pass while persisting misconfigurations and regressions that remove protection are blocked. `delete`, `no-op`, and `read` actions are ignored.
- **Accountable exceptions:** Every `--ignore` or config `ignores` override requires an explicit `owner` and an unexpired ISO 8601 `expires` date (`YYYY-MM-DD`). Missing-owner or expired entries are rejected with exit code `2`.
- **CI-native outputs:** Emits terminal tables, GitHub Flavored Markdown for `$GITHUB_STEP_SUMMARY` or PR comments, structured JSON, and OASIS SARIF 2.1.0 ready for the GitHub Security tab.

## Quick Start

### Install

Requires Python 3.10 or later (zero runtime dependencies):

```bash
pip install .
```

Or run directly with [uv](https://docs.astral.sh/uv/):

```bash
uv sync --group dev
uv run tfplan-guard --version
```

### Evaluate a Plan

Pipe directly from OpenTofu or Terraform:

```bash
tofu plan -out=tfplan
tofu show -json tfplan | tfplan-guard --format table --fail-on high
```

Or pass a saved plan JSON file (both `tfplan-guard` and `python -m tfplan_guard` are supported):

```bash
# Terminal table (default)
python -m tfplan_guard tests/fixtures/violating.json

# SARIF 2.1.0 for GitHub Code Scanning
python -m tfplan_guard tests/fixtures/violating.json --format sarif --fail-on high --output results.sarif

# GitHub Flavored Markdown for $GITHUB_STEP_SUMMARY or a PR comment
python -m tfplan_guard tests/fixtures/violating.json --format markdown --fail-on high

# Clean plan
python -m tfplan_guard tests/fixtures/compliant.json

# List all built-in rules
tfplan-guard --list-rules
```

### Exit Codes

| Exit Code | Meaning |
| --------- | ------- |
| `0` | Clean — no active findings at or above `--fail-on` severity |
| `1` | Policy violation — one or more unignored findings meet or exceed `--fail-on` |
| `2` | Usage, plan parse, config, or ignore validation error (missing owner / expired exception) |

## Built-in Rule Catalog

Rules are defined declaratively in [`src/tfplan_guard/rules.yaml`](src/tfplan_guard/rules.yaml) and paired with focused Python predicates in [`src/tfplan_guard/predicates.py`](src/tfplan_guard/predicates.py).

| Rule ID | Severity | Resource Type(s) | Failing Attribute Path | Check |
| ------- | -------- | ---------------- | ---------------------- | ----- |
| `TFPG-S3-001` | `high` | `aws_s3_bucket`, `aws_s3_bucket_public_access_block` | `public_access_block` | S3 bucket must have a public access block with all four protections enabled |
| `TFPG-S3-002` | `high` | `aws_s3_bucket`, `aws_s3_bucket_acl` | `acl` | S3 bucket must not use public canned ACLs or AllUsers/AuthenticatedUsers grants |
| `TFPG-S3-003` | `critical` | `aws_s3_bucket`, `aws_s3_bucket_policy` | `policy` | S3 bucket policy must not allow unscoped wildcard `Principal: "*"` |
| `TFPG-S3-004` | `high` | `aws_s3_bucket`, `aws_s3_bucket_server_side_encryption_configuration` | `server_side_encryption_configuration` | S3 bucket must configure server-side encryption (`AES256`, `aws:kms`, or `aws:kms:dsse`) |
| `TFPG-NET-001` | `high` | `aws_security_group`, `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule` | `ingress.cidr_blocks` | Security group ingress must not expose `0.0.0.0/0` or `::/0` outside `allowed_ports` (default `[80, 443]`) |
| `TFPG-EC2-001` | `high` | `aws_instance` | `metadata_options.http_tokens` | EC2 instance must enforce IMDSv2 (`http_tokens = "required"`) or disable IMDS |
| `TFPG-EBS-001` | `high` | `aws_ebs_volume` | `encrypted` | EBS volume must enable encryption at rest (`encrypted = true`) |
| `TFPG-RDS-001` | `high` | `aws_db_instance`, `aws_rds_cluster` | `storage_encrypted` | RDS instance or Aurora cluster must enable storage encryption (`storage_encrypted = true`) |
| `TFPG-CACHE-001` | `high` | `aws_elasticache_replication_group` | `at_rest_encryption_enabled` | ElastiCache replication group must enable encryption at rest |
| `TFPG-DDB-001` | `medium` | `aws_dynamodb_table` | `server_side_encryption.enabled` | DynamoDB table must enable `server_side_encryption` |
| `TFPG-EFS-001` | `high` | `aws_efs_file_system`, `aws_efs_mount_target` | `encrypted` / `file_system_id` | EFS file system (and any mount target referencing it) must enable encryption at rest |
| `TFPG-IAM-001` | `critical` | `aws_iam_policy`, `aws_iam_role_policy`, `aws_iam_user_policy`, `aws_iam_group_policy` | `policy` | IAM policy must not grant `Effect: "Allow"` with both `Action: "*"` and `Resource: "*"` |
| `TFPG-IAM-002` | `critical` | `aws_iam_role` | `assume_role_policy` | IAM role trust policy must not allow a wildcard `Principal: "*"` |
| `TFPG-EKS-001` | `high` | `aws_eks_cluster` | `vpc_config.public_access_cidrs` | EKS public API endpoint must restrict `public_access_cidrs` (no `0.0.0.0/0` or `::/0`) or disable public access |
| `TFPG-EKS-002` | `medium` | `aws_eks_cluster` | `enabled_cluster_log_types` | EKS cluster must enable both `audit` and `authenticator` control plane logs |
| `TFPG-CT-001` | `medium` | `aws_cloudtrail` | `enable_log_file_validation` | CloudTrail trail must enable log file validation (`enable_log_file_validation = true`) |

## Configuration & Accountable Exceptions

Configuration precedence is strictly: **CLI flags > `--config rules.yaml` > bundled defaults** (`fail_on: low`).

### `--config rules.yaml`

Override severities, disable specific rules, tune `allowed_ports`, set a default `fail_on` threshold, and declare time-bound `ignores`:

```yaml
fail_on: high

rules:
  TFPG-CT-001:
    severity: high
  TFPG-NET-001:
    severity: critical
    allowed_ports: [443]
  TFPG-DDB-001:
    enabled: false

ignores:
  - resource: aws_s3_bucket.legacy_static
    rule: TFPG-S3-001
    owner: platform-security
    expires: "2027-06-01"
    reason: "Migrating static site behind CloudFront OAC"
```

### `--ignore` CLI Flag

Repeatable exceptions can also be supplied on the command line, and must carry both `owner` and an unexpired ISO `expires` date (`YYYY-MM-DD`):

```bash
tfplan-guard plan.json \
  --config rules.yaml \
  --ignore "aws_s3_bucket.legacy_static=TFPG-S3-001,owner=platform-security,expires=2027-06-01,reason=migrating"
```

Omitting `owner`, omitting `expires`, supplying a non-ISO date, or referencing a past expiry date immediately rejects the run with exit code `2` so stale exceptions cannot silently accumulate in CI.

## Example Output

### Terminal Table

Observed output from `python -m tfplan_guard tests/fixtures/rules/tfpg_net_001_violating.json`:

```text
RULE          SEVERITY  RESOURCE                     ATTRIBUTE               REMEDIATION
------------  --------  ---------------------------  ----------------------  --------------------------------------------------------
TFPG-NET-001  HIGH      aws_security_group.open_ssh  ingress[0].cidr_blocks  Restrict ingress CIDR blocks from 0.0.0.0/0 or ::/0 to
                                                                             specific trusted ranges or limit public exposure to
                                                                             allowlisted ports only.

FAIL: 1 violation(s) across 1 resource(s) [high=1] (evaluated=1, ignored=0, fail-on=low).
```

Observed output from `python -m tfplan_guard tests/fixtures/compliant.json`:

```text
PASS: No policy violations found (18 resource(s) evaluated).
```

### Markdown

`--format markdown` renders GitHub Flavored Markdown for a job summary (`$GITHUB_STEP_SUMMARY`) or a PR comment: an H2 title, one pass/fail line with per-severity counts, and the findings table.

Observed output from `python -m tfplan_guard tests/fixtures/violating.json --format markdown --fail-on high` (exit code `1`):

```markdown
## tfplan-guard

**FAIL**: 17 finding(s) [critical=3, high=11, medium=3, low=0] (evaluated=14, ignored=0, fail-on=high).

| Rule ID | Severity | Resource Address | Action | Message |
| --- | --- | --- | --- | --- |
| TFPG-IAM-001 | critical | aws_iam_policy.overprivileged | create | IAM policy statement allows Action '\*' on Resource '\*'. |
| TFPG-IAM-002 | critical | aws_iam_role.wildcard_trust | create | IAM role trust policy allows a wildcard Principal '\*'. |
| TFPG-S3-003 | critical | aws_s3_bucket_policy.public_assets | create | S3 bucket policy allows public access with wildcard Principal '\*'. |
| TFPG-EBS-001 | high | aws_ebs_volume.data | create | EBS volume encrypted is False (expected true). |
| TFPG-EFS-001 | high | aws_efs_file_system.shared | create | EFS file system encrypted is False (expected true). |
| TFPG-EFS-001 | high | aws_efs_mount_target.shared_a | create | EFS mount target attaches to unencrypted file system aws_efs_file_system.shared (encrypted=False). |
| TFPG-EKS-001 | high | aws_eks_cluster.prod | create | EKS cluster public endpoint allows unrestricted access from 0.0.0.0/0. |
| TFPG-CACHE-001 | high | aws_elasticache_replication_group.sessions | create | ElastiCache replication group at_rest_encryption_enabled is False (expected true). |
| TFPG-EC2-001 | high | aws_instance.app | create | EC2 instance metadata_options.http_tokens is 'optional' (expected 'required'). |
| TFPG-RDS-001 | high | aws_rds_cluster.aurora | create | Aurora/RDS cluster storage_encrypted is False (expected true). |
| TFPG-S3-001 | high | aws_s3_bucket.unprotected_logs | create | S3 bucket has no associated aws_s3_bucket_public_access_block resource. |
| TFPG-S3-002 | high | aws_s3_bucket.unprotected_logs | create | S3 bucket uses public canned ACL 'public-read'. |
| TFPG-S3-004 | high | aws_s3_bucket.unprotected_logs | create | S3 bucket has no server-side encryption configuration. |
| TFPG-NET-001 | high | aws_security_group.web_ssh | create | Security group ingress allows 0.0.0.0/0 on port 22 (outside allowlist \[80, 443]). |
| TFPG-CT-001 | medium | aws_cloudtrail.org | create | CloudTrail enable_log_file_validation is False (expected true). |
| TFPG-DDB-001 | medium | aws_dynamodb_table.events | create | DynamoDB table does not set server_side_encryption.enabled = true. |
| TFPG-EKS-002 | medium | aws_eks_cluster.prod | create | EKS cluster is missing required control plane log type(s): audit, authenticator. |
```

Observed output from `python -m tfplan_guard tests/fixtures/compliant.json --format markdown` (exit code `0`):

```markdown
## tfplan-guard

**PASS**: 0 finding(s) [critical=0, high=0, medium=0, low=0] (evaluated=18, ignored=0, fail-on=low).

No blocked changes.
```

A plan that passes still lists findings below the `--fail-on` threshold beneath the `No blocked changes` line.

Every table cell is escaped, so plan-controlled values (resource addresses, actions, messages) are rendered as plain text inside their cell: newlines are collapsed and pipes, backticks, angle brackets, and the other inline markup characters are neutralized, so a plan value cannot break out of the table or add HTML, emphasis, link, or image markup. Intraword underscores stay readable (`aws_s3_bucket`).

To publish the report on a workflow run's summary page, append it to `$GITHUB_STEP_SUMMARY`. The exit code still follows the gate (`0` clean, `1` blocked):

```bash
tofu show -json tfplan | tfplan-guard --format markdown --fail-on high >> "$GITHUB_STEP_SUMMARY"
```

### SARIF 2.1.0

Observed output excerpt from `python -m tfplan_guard tests/fixtures/rules/tfpg_iam_001_violating.json --format sarif` (abbreviated to the triggered rule):

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "tfplan-guard",
          "version": "0.1.0",
          "informationUri": "https://github.com/rajshah001/tfplan-guard",
          "rules": [
            {
              "id": "TFPG-IAM-001",
              "name": "IamWildcardPolicy",
              "shortDescription": {
                "text": "IAM policy grants wildcard Action '*' on Resource '*'"
              },
              "fullDescription": {
                "text": "IAM policy grants wildcard Action '*' on Resource '*'. Applies to aws_iam_policy, aws_iam_role_policy, aws_iam_user_policy, aws_iam_group_policy (attribute: policy)."
              },
              "help": {
                "text": "Remediation: Replace Effect = \"Allow\" statements combining Action = \"*\" and Resource = \"*\" with least-privilege actions and explicit resource ARNs.",
                "markdown": "**Remediation:** Replace Effect = \"Allow\" statements combining Action = \"*\" and Resource = \"*\" with least-privilege actions and explicit resource ARNs."
              },
              "defaultConfiguration": {
                "level": "error"
              },
              "properties": {
                "tags": ["security", "terraform", "opentofu", "aws"],
                "precision": "high",
                "security-severity": "9.0",
                "resource_types": [
                  "aws_iam_policy",
                  "aws_iam_role_policy",
                  "aws_iam_user_policy",
                  "aws_iam_group_policy"
                ],
                "attribute_path": "policy"
              }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "TFPG-IAM-001",
          "level": "error",
          "message": {
            "text": "aws_iam_policy.wildcard_admin (policy): IAM policy statement allows Action '*' on Resource '*'. Remediation: Replace Effect = \"Allow\" statements combining Action = \"*\" and Resource = \"*\" with least-privilege actions and explicit resource ARNs."
          },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": {
                  "uri": "tests/fixtures/rules/tfpg_iam_001_violating.json"
                }
              },
              "logicalLocations": [
                {
                  "name": "aws_iam_policy.wildcard_admin",
                  "fullyQualifiedName": "aws_iam_policy.wildcard_admin.policy",
                  "kind": "resource"
                }
              ]
            }
          ],
          "partialFingerprints": {
            "primaryLocationLineHash": "108a856ee76265a181097f0eea0789ce"
          },
          "properties": {
            "severity": "critical",
            "resource_address": "aws_iam_policy.wildcard_admin",
            "resource_type": "aws_iam_policy",
            "attribute_path": "policy",
            "remediation": "Replace Effect = \"Allow\" statements combining Action = \"*\" and Resource = \"*\" with least-privilege actions and explicit resource ARNs.",
            "actions": ["create"],
            "change_status": "created"
          },
          "ruleIndex": 11
        }
      ]
    }
  ]
}
```

## GitHub Actions Integration

[`.github/workflows/tfplan-guard.yml`](.github/workflows/tfplan-guard.yml) provides a reusable two-job workflow designed with least privilege:

1. **`plan-and-guard`** runs with `permissions: contents: read`, executes `tofu plan -out=tfplan`, pipes `tofu show -json tfplan` directly into `tfplan-guard --format sarif`, saves the SARIF artifact, and exits with the gate's exit code.
2. **`upload-sarif`** is the only job granted `security-events: write`. It downloads the SARIF artifact and uploads it to the GitHub Security tab via a SHA-pinned `github/codeql-action/upload-sarif`.

All third-party GitHub Actions in both `.github/workflows/ci.yml` and `.github/workflows/tfplan-guard.yml` are pinned to full 40-character commit SHAs.

## Pre-Merge Cloud Guardrails

Runtime cloud scanners catch misconfigurations only after an unencrypted database, wildcard IAM policy, or public S3 bucket has already been provisioned — when rotating credentials, migrating data into an encrypted replacement resource, or investigating exposure is far more expensive. Evaluating the resolved Terraform/OpenTofu plan JSON before merge closes that window:

- **Evaluates resolved values, not raw HCL:** Variables, module outputs, `for_each` expansions, and merged `change.before` / `change.after` states are already resolved by the plan engine.
- **Complements post-scan remediation:** Pair `tfplan-guard` at PR time with remediation tooling such as [`sec-remediate`](https://github.com/rajshah001/sec-remediate) for existing accounts — `sec-remediate` generates Terraform fixes for legacy scanner findings, while `tfplan-guard` prevents new regressions from ever reaching `apply`.
- **Prevents permanent exception debt:** Requiring an explicit `owner` and `expires` date on every exception turns waivers into auditable, self-expiring work items rather than forgotten suppressions.

## Development

```bash
uv sync --group dev
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
```

## Security & License

- See [`SECURITY.md`](SECURITY.md) for responsible disclosure guidelines.
- Licensed under the [Apache License 2.0](LICENSE).
