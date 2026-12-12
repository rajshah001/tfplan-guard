# Security Policy

## Supported Versions

Security fixes are applied to the `main` branch and included in subsequent releases.

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in `tfplan-guard` (such as a policy bypass,
parser crash on untrusted plan JSON/YAML, or GitHub Actions workflow issue), please
report it responsibly instead of opening a public issue:

1. Use [GitHub Private Vulnerability Reporting](https://github.com/rajshah001/tfplan-guard/security/advisories/new)
   for `rajshah001/tfplan-guard`.
2. Include a minimal reproduction (for example, a redacted `terraform show -json`
   snippet or YAML config) and the expected vs. actual behavior.

You can expect an acknowledgement within 3 business days and a status update or
remediation timeline within 7 business days.

## Security Design Principles

- **Offline by design:** `tfplan-guard` never requires cloud credentials, never makes
  network calls, and evaluates only static plan JSON produced by `terraform show -json`
  or `tofu show -json`.
- **Zero runtime dependencies:** Only the Python standard library is required at
  runtime, minimizing supply-chain exposure.
- **Accountable exceptions:** Every `--ignore` or config `ignores` exception requires
  an explicit `owner` and an ISO 8601 `expires` date; expired or ownerless exceptions
  are rejected with exit code `2`.
- **Least-privilege CI:** GitHub Actions workflows pin third-party actions to full
  commit SHAs and scope `security-events: write` strictly to the SARIF upload job.
