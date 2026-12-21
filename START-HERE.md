# Start here

This repository shows how to release a secret on Amazon EKS only to a pod whose specification you approved and that runs in a Nitro Sandbox (confidential mode), with an attestation document and an AWS KMS key policy as the gate. It also shows a least-privilege way to deploy it into an existing cluster. It is sample code for non-production use and learning.

Evidence tags in the documents: [measured] = observed in a test account; [public docs] = public AWS documentation; [inferred] = not tested.

Who reads what:

| You are | Read | Then |
|---|---|---|
| Anyone who wants the idea first | [README.md](README.md) (what it is, safety, requirements) | [docs/design.md](docs/design.md) |
| The **administrator** who attaches the permissions | [README.md](README.md), "Permissions", and [lp/README-lp.md](lp/README-lp.md) | [lp/policy/README.md](lp/policy/README.md) (every policy statement), then run `lp/admin/apply-policies.sh` and `lp/admin/cluster-prepare.sh` |
| The **operator** who deploys | [lp/README-lp.md](lp/README-lp.md) and [lp/docs/egress-allowlist.md](lp/docs/egress-allowlist.md) | `lp/lp.env.example`, `lp/00-env-check.sh`, `lp/10-deploy.sh`, `lp/90-cleanup.sh` |
| The **application owner** | [docs/onboarding-your-application.md](docs/onboarding-your-application.md) | `lp/biz/onboard.sh`, [docs/node-health-check.md](docs/node-health-check.md) |
| A **security reviewer** | [docs/threat-model.txt](docs/threat-model.txt), [docs/security-and-hardening.md](docs/security-and-hardening.md) | [docs/design.md](docs/design.md), [docs/test-results.md](docs/test-results.md), [docs/permission-inventory.md](docs/permission-inventory.md) |

The order of work, in short:

1. The operator copies `lp/lp.env.example` to `lp/lp.env`, fills in `ACCOUNT`, `CLUSTER`, `SUBNETS` and `BUILDER_SUBNET`, and downloads the two Firecracker files into `lp/vendor/` (see `lp/vendor/README.md`), or sets `FIRECRACKER_SOURCE=github`.
2. The administrator runs `lp/admin/apply-policies.sh <ops-role-name>` (first with `--render-only`) and `lp/admin/cluster-prepare.sh <ops-role-name>` once. The cluster endpoint must be reachable from the ops machine on port 443.
3. The operator runs `lp/00-env-check.sh` (expect 0 failures), then `lp/10-deploy.sh --dry-run` and `lp/10-deploy.sh`. The last step shows three demo pods: approved, changed and control.
4. The application owner onboards an application with `lp/biz/onboard.sh --app <app> --image <ECR image> ...` (and `--check`).
5. Anyone checks health with `lp/biz/node-health.sh` (read-only, needs only `kubectl` and `aws`).
6. When the deployment is no longer needed, the operator runs `lp/90-cleanup.sh --yes`, then the administrator runs `lp/admin/cluster-prepare.sh <ops-role-name> --remove` (optional) and `lp/admin/remove-policies.sh <ops-role-name> --yes`.

The offline self-tests need no AWS access: `bash tests/lp-lib-selftest.sh` and the other `tests/lp-*-selftest.sh` files.

Everything creates real AWS resources and costs money; use a dedicated test account and a test cluster, and run `--dry-run` first where a script has it. The scripts and documents were tested only in `ap-northeast-1` with EKS 1.36.5. Nothing in this repository was run against your account.
