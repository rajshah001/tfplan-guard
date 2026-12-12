# Minimal provider-free OpenTofu/Terraform configuration for smoke testing
# the tfplan-guard workflow without cloud credentials or provider downloads.

resource "terraform_data" "smoke" {
  input = "tfplan-guard-smoke-check"
}
