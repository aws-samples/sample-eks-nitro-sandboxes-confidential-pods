# Release secrets only to approved pods in Nitro Sandboxes on Amazon EKS with AWS KMS attestation

This sample shows how to release a secret (a database password, an API key) on Amazon EKS only to a pod whose specification you approved, and that runs in a Nitro Sandbox. Nitro Sandboxes (generally available on EKS 1.36 and later) run a pod in its own lightweight virtual machine, a first-level guest that runs alongside its parent instance (the node) on the Nitro hypervisor, not nested virtualization. In the confidential mode (`runtimeClassName: confidential-sandbox`) the parent instance is not trusted, a Cedar policy pins the fields of the container (image digest, arguments, environment, mounts, security settings), `exec` is denied by default, and the sandbox can give a Nitro attestation document that carries the measurement of the policy (PCR17). A build host runs `genpolicy` and predicts PCR17 for a pod specification; the key policy of an AWS KMS key releases the decryption only to a sandbox whose attestation document carries that PCR17 and comes from an EKS sandbox (PCR8 service name); the pod reads a ciphertext from AWS Secrets Manager and decrypts it with a KMS call that carries the attestation document. A pod with one environment value changed has another PCR17 and is refused; a pod that has the same IAM role but no attestation is refused too.

The sample deploys this into an existing cluster in a **least-privilege way** (the `lp/` directory): an administrator attaches a set of restricted IAM policies and a permissions boundary to the role of one "ops machine" once, and the operator then checks the environment, deploys, onboards applications and cleans up from that machine without administrator rights. The nodes get the sandbox runtime with the unmodified AWS install script, and Firecracker travels through your own ECR repository, so the build host does not need to reach GitHub.

A note on the word "release". "Release a secret" (and "the key policy that releases the decryption") means handing a secret to a pod that passed the checks. A "release" of an application is not a concept of this sample: a new version of an application is a new image digest, a new PCR17, and an update of the key policy (see [docs/onboarding-your-application.md](docs/onboarding-your-application.md)). `release_version` is a parameter of the EKS-optimized AMI that the scripts read.

## What is inside

```
START-HERE.md        who reads what
lp/                  the deployment: lp.env.example, 00-env-check.sh, 10-deploy.sh, 90-cleanup.sh, README-lp.md (details),
                     admin/ (apply-policies.sh, cluster-prepare.sh, remove-policies.sh, policy-selftest.py),
                     biz/ (onboard.sh, node-health.sh), policy/ (policy templates and their explanation),
                     docs/ (egress allow-list), vendor/ (where you put the two Firecracker files), lib-*.sh, kp-verify.jq
infra/               what runs on the build host and the shared helpers: remote/ (ami.sh, tools.sh, fc-curl-wrapper.sh),
                     ssm-run.sh, ssm-ship.sh, lib.sh, manifests/ (RuntimeClasses, genpolicy profile, KMS key policy template),
                     ami-overlay/ (copies of the AWS install script and its files), demo/ (the demo application image)
tests/               offline self-tests (no AWS access) and the stubs of aws, kubectl and SSM that they use
docs/                design, threat model, test results, diagrams, permission inventory, and guides for onboarding your
                     application, node health checks, and security and hardening
```

## Safety: what the scripts do

Read this before you run anything. The scripts create and delete real resources in your AWS account and in your Kubernetes cluster.

- **They create** (`lp/10-deploy.sh` and `lp/biz/onboard.sh`): an ECR repository `<PREFIX>-demo` with the demo image and the Firecracker archive as an OCI artifact; IAM roles for the build host, the node and every pod, all with a permissions boundary; a build host (`c7i.2xlarge`) with a security group (no inbound rule), which is stopped after the build; an AMI with snapshots; a launch template and a managed node group (default: `m6i.xlarge`, 0 / 1 / 2 nodes, 60 GiB disk); a KMS key with the alias `alias/<PREFIX>-sbx`; Secrets Manager secrets (ciphertext only); Pod Identity associations; an EKS access entry for the node role. In the cluster: pods and service accounts in namespaces `<PREFIX>-*` (default `nitrosbx-demo`). Every resource is tagged `Project=<PREFIX>` (Kubernetes objects are named with the prefix). The default `PREFIX` is `nitrosbx`.
- **The administrator creates**, once: the policies `<PREFIX>-boundary`, `<PREFIX>-ops`, `<PREFIX>-ops-2`, `<PREFIX>-ops-3` and their attachment to the ops role (`lp/admin/apply-policies.sh`); the two RuntimeClasses `isolated-sandbox` and `confidential-sandbox`, the namespaces, the EKS access entry of the ops role (the namespace-scoped `AmazonEKSEditPolicy` for `<PREFIX>-*`, a read-only ClusterRole `<PREFIX>-ops-read`, and a Role in `kube-system`) (`lp/admin/cluster-prepare.sh`).
- **Permissions**: the operator needs only the restricted ops policies (see "Permissions" below). Use a dedicated test account and a test cluster, not a shared or production one.
- **They write locally**: `.state/state.env` (resource ids, PCR17, fingerprints), `.state/deploy-<time>.log`, `.state/kubeconfig`, `.state/apps/<app>.env`, `lp/policy/rendered/` (rendered policies with real ids), and a pod manifest `<app>.yaml` (default: in the current directory) for every onboarded application. `.state/`, `lp/lp.env`, `lp/policy/rendered/` and the Firecracker files in `lp/vendor/` are in `.gitignore`. The scripts do not print secret plaintext: a secret that you give to `onboard.sh` is read from a file or from the terminal, kept in a private temporary file, and encrypted with `kms:Encrypt`; the ops role has no `kms:Decrypt`.
- **Costs**: the node, NAT gateway traffic, the build host while it runs, EBS volumes and snapshots, ECR storage and the KMS key are billed to your account until you clean up.
- **Cleanup is destructive**: `lp/90-cleanup.sh --yes` deletes the secrets without recovery, deletes AMIs and snapshots at once, deletes the ECR repository with its images, and schedules the KMS key for deletion (the minimum is 7 days; a key in PendingDeletion counts as cleaned). Anything encrypted under that key becomes unreadable. The script touches only resources that carry the tag `Project=<PREFIX>` (for IAM, exactly the names of this sample and the tag), and then asks every service whether anything of the prefix is left.
- **A confidential sandbox does not make the application safe**: the application process is outside the confidential boundary and can leak the plaintext. The profile of this sample allows reading logs (the demo is judged by a marker in the log). See [docs/security-and-hardening.md](docs/security-and-hardening.md).

## Requirements

- A dedicated AWS account for non-production use and an existing Amazon EKS cluster with Kubernetes **1.36 or 1.37** (the AWS install script supports only these two minor versions), authentication mode `API` or `API_AND_CONFIG_MAP`, and the **EKS Pod Identity Agent** add-on. This sample was run only in `ap-northeast-1`, on EKS 1.36.5.
- Private subnets for the node group and for the build host that have a route to a NAT gateway or to the needed endpoints: AWS APIs and the public bucket `amazon-eks` (us-west-2) are needed; GitHub is not needed in the default mode. The list is in [lp/docs/egress-allowlist.md](lp/docs/egress-allowlist.md).
- Instance types: the defaults are `c7i.2xlarge` (build host) and `m6i.xlarge` (node); `m8i.xlarge` was also tested. Other types were not tested.
- An **ops machine**: an Amazon Linux 2 instance (or any host) with an IAM role that the administrator gives the ops policies, reachable through SSM, with AWS CLI **v2** (AL2 ships v1; put `/usr/local/bin` first in `PATH`), `kubectl`, `jq`, `openssl`, `curl` and `python3` (the optional `lp/admin/policy-selftest.py` also needs `boto3`). It needs no docker, no cosign and no Internet. It has to reach port 443 of the cluster API endpoint; with a private endpoint the cluster security group must allow the security group of the ops machine.
- Two files that you download by hand (any machine with Internet access; the build host does not reach GitHub): `firecracker-v1.18.0-x86_64.tgz` and its `.sha256.txt`; see [lp/vendor/README.md](lp/vendor/README.md). With `FIRECRACKER_SOURCE=github` in `lp/lp.env` the build host downloads them itself.
- An administrator with IAM, IAM Access Analyzer and cluster-administrator permissions for the one-time steps.
- For the offline self-tests: `bash`, `jq`, `python3` with the module `jmespath`.

## Usage

The commands run from the repository root. The detailed guide, with the steps, troubleshooting and what was not tested, is [lp/README-lp.md](lp/README-lp.md).

| Role | What they do |
|---|---|
| Operator | Fills in `lp/lp.env`, checks the environment, deploys, cleans up |
| Administrator | Once: creates the permissions boundary and the ops policies and attaches them to the role of the ops machine; prepares the cluster (RuntimeClasses, namespaces, access entry) |
| Application owner | Onboards an application, checks node health |

### 1. Operator: fill in `lp/lp.env` and put the Firecracker files in place

```bash
cp lp/lp.env.example lp/lp.env     # fill in ACCOUNT, CLUSTER, SUBNETS, BUILDER_SUBNET; REGION is the tested value
# download firecracker-v1.18.0-x86_64.tgz and firecracker-v1.18.0-x86_64.tgz.sha256.txt into lp/vendor/
# (https://github.com/firecracker-microvm/firecracker/releases/tag/v1.18.0, see lp/vendor/README.md)
```

Give a copy of `lp/lp.env` to the administrator: the policies contain these values (`CLUSTER`, `SUBNETS`, `BUILDER_SUBNET`, `BUILDER_TYPE`, `NODE_TYPE`), so both must use the same file content. `lp/lp.env.example` lists the optional variables (`NODEGROUP_NAME`, `NODEGROUP_LABELS`, `NODEGROUP_TAINTS`, `NODE_MIN`, `NODE_DESIRED`, `NODE_MAX`, `BUNDLE_DATE`, `NAMESPACE`, `GENPOLICY_PROFILE`, `DEMO_BASE_IMAGE`, `KMS_POLICY_WAIT`). An unknown variable name is a fatal error.

### 2. Administrator, once: least-privilege ops policies, permissions boundary, cluster preparation

```bash
lp/admin/apply-policies.sh <ops-role-name> --render-only   # render and validate (IAM Access Analyzer), IAM is not changed
lp/admin/apply-policies.sh <ops-role-name>                 # create <PREFIX>-boundary, <PREFIX>-ops, -ops-2, -ops-3 and attach the ops policies
lp/admin/cluster-prepare.sh <ops-role-name> --dry-run      # then without --dry-run: RuntimeClasses, namespace, access entry of the ops role
lp/admin/cluster-prepare.sh <ops-role-name> --namespace <PREFIX>-myapp   # one namespace for each application that you onboard later
```

The boundary policy is attached to no role; it is only the permissions boundary of the roles that ops creates. The first command renders the policies from `lp/lp.env` and from the cluster (VPC and security group), validates them with IAM Access Analyzer, and, without `--render-only`, only adds policies to `<ops-role-name>`. Run `apply-policies.sh` again whenever the cluster, the subnets or the instance types in `lp.env` change. Optional: `lp/admin/policy-selftest.py` simulates the rendered policies (it needs `iam:SimulateCustomPolicy`; see "Script options").

### 3. Operator, on the ops machine: check the environment, then deploy

```bash
export PATH=/usr/local/bin:$PATH     # AWS CLI v2 must come first
lp/00-env-check.sh                   # read-only; expect "env-check: 0 failure(s), 0 warning(s)"
lp/10-deploy.sh --dry-run            # plan: SKIP / CREATE / FIX / RESUME / MISSING per step, changes nothing
lp/10-deploy.sh                      # 15 steps; run it again to continue after a failure
```

The steps are `ecr-repo vendor builder ami node-role nodegroup runtimeclass-check kms-key secret pod-role pod-identity demo-image policy demo-run stop-builder`; `--from <step>` and `--only <step>` select steps. The run ends with `PASS` / `FAIL` for three demo pods: **approved** (the specification that the key policy approves reads the secret), **changed** (the same image with one environment value changed is refused by KMS) and **control** (the same role without attestation is refused by KMS). A deployment from zero took about 41 minutes in the test run, a second run skipped all 15 steps (see [docs/test-results.md](docs/test-results.md)).

### 4. Onboard your own application

An application needs a namespace that the administrator created (step 2), an image in an ECR repository `<PREFIX>-*` (your pipeline pushes it; the ops role cannot push), and code that asks the NSM for an attestation document and calls `kms:Decrypt` with it (the reference implementation is `infra/demo/`; see [docs/onboarding-your-application.md](docs/onboarding-your-application.md)).

```bash
lp/biz/onboard.sh --app myapp --image <account>.dkr.ecr.<region>.amazonaws.com/<PREFIX>-apps:v1 \
  --namespace <PREFIX>-myapp --secret db=./db-password.txt --cpu 2 --memory 4Gi
lp/biz/onboard.sh --app myapp --namespace <PREFIX>-myapp --check     # read-only status
```

`onboard.sh` resolves the image to a digest, creates the pod role (zero identity policies), the service account and the Pod Identity association, encrypts the secret, writes the pod manifest, runs genpolicy on the build host, replaces the statement of this application in the KMS key policy (and keeps the two explicit Deny statements), and applies the manifest. **A new image or a change of any pinned field is a new PCR17: run it again with the same arguments.** The rate limits of a sandbox (log bandwidth, packets per second, bandwidth, conntrack, DNS) are written explicitly as the AWS defaults; see section 5 of `lp/README-lp.md` before you rely on them.

### 5. Check node health

```bash
lp/biz/node-health.sh                       # read-only; nodes, slots, AMI origin, RuntimeClasses, sandbox pods, the KMS gate
lp/biz/node-health.sh --namespace <PREFIX>-myapp --max-pods 30
```

It needs only `kubectl` and `aws` on the ops machine (no SSM, no login to the node). The last line is `RESULT: OK` or `RESULT: FAIL`. See [docs/node-health-check.md](docs/node-health-check.md).

### 6. Clean up

```bash
lp/90-cleanup.sh --dry-run      # read-only: what exists and would be deleted
lp/90-cleanup.sh --yes          # delete, then verify service by service
```

A successful cleanup ends with `cleanup complete: nothing of <PREFIX> is left ...`. Then the administrator runs `lp/admin/cluster-prepare.sh <ops-role-name> --remove` (RuntimeClasses are cluster-wide and are deleted only with the extra option `--yes-really`) and `lp/admin/remove-policies.sh <ops-role-name> --yes`.

## Script options

| Script | Arguments and environment variables |
|---|---|
| `lp/admin/apply-policies.sh <ops-role-name> [--render-only]` | `LP_ENV=<file>` selects another `lp.env` |
| `lp/admin/cluster-prepare.sh <ops-role-name> [--namespace <PREFIX>-x]... [--dry-run] [--remove] [--yes-really]` | Administrator step; `--yes-really` is needed to remove the RuntimeClasses |
| `lp/admin/remove-policies.sh <ops-role-name> [--yes]` | Without `--yes` it only prints the plan |
| `lp/admin/policy-selftest.py` | Needs `boto3` and IAM access (`iam:SimulateCustomPolicy`); `PREFIX`, `ACCOUNT`, `REGION`, `CLUSTER`, `RENDERED`, `TWIN_EKS`, `TWIN_EC2`, `OTHER_OURS`, `OTHER_PREFIXES`; run it after `apply-policies.sh --render-only` |
| `lp/00-env-check.sh` | `LP_ENV=<file>`; exit code 1 when a check fails (a warning does not fail) |
| `lp/10-deploy.sh [--dry-run] [--from <step>] [--only <step>]` | Steps as listed in "Usage", step 3 |
| `lp/biz/onboard.sh --app <app> --image <ref> [--namespace <ns>] [--secret <name>[=<file>]]... [--env NAME=VALUE]... [--cpu <n>] [--memory <q>] [--log-bandwidth <v>] [--egress-bandwidth <v>] [--ingress-bandwidth <v>] [--egress-pps <n>] [--ingress-pps <n>] [--conntrack <n>] [--dns-qps <n>] [--restart <policy>] [--out <file>] [--no-apply] [--check] [--reseal]` | `-h` prints the full description |
| `lp/biz/node-health.sh [--namespace <ns>]... [--max-pods <n>] [--no-logs] [--key <key-id\|arn\|alias/name>]` | Exit code 0 = OK, 1 = a FAIL, 2 = usage error |
| `lp/90-cleanup.sh --dry-run \| --yes` | `--yes` is irreversible |
| `infra/ssm-run.sh <instance-id> <script-file> [polls]` | Runs a local script on an instance through SSM Run Command (used by the lp scripts) |
| `infra/ssm-ship.sh <instance-id> <local-file> <remote-path>` | Copies a file in chunks through SSM Run Command (used by the lp scripts) |
| `tests/lp-*-selftest.sh` | Offline self-tests that use the stubs in `tests/stub/`; they never call AWS |

## How to read the results

- **env-check**: one line per check (`[OK]`, `[WARN]`, `[FAIL]` with a hint), then `env-check: <n> failure(s), <m> warning(s)`. Deploy only with 0 failures.
- **Deployment**: one line per step `<RESULT> <step> <message>` (`SKIP`, `CREATE`, `FIX`, `RESUME`, `MISSING`) and `DONE <step>`; at the end `PASS` / `FAIL` of the three demo pods. A second run should skip all steps.
- **Onboarding**: the pod phase and the last log line (`attested-secret-ok bytes=... sha256=...` for the demo workload), and `--check` for the status of the role, the association and the key policy statement.
- **Node health**: `[OK]` / `[WARN]` / `[FAIL]` lines in numbered sections, a line `summary: OK <n>, WARN <m>, FAIL <k>`, and a last line `RESULT: OK` or `RESULT: FAIL`.
- **A refused request**: a pod that KMS refuses ends `Failed` with `AccessDeniedException ... kms:Decrypt ... explicit deny`. In CloudTrail a refused `Decrypt` has no attestation fields; to see which measurement was wrong, compare the policy annotation of the pod with the approved list (`lp/biz/node-health.sh` section 5 and `lp/biz/onboard.sh --check`).

## Output files

| Path | Content |
|---|---|
| `.state/state.env` | Resource ids, AMI tags, PCR17 and fingerprints recorded by the scripts (do not delete it: a resumed run depends on it) |
| `.state/deploy-<time>.log` | The log of a deployment run |
| `.state/kubeconfig`, `.state/apps/<app>.env` | The kubeconfig that the scripts use, and the state of every onboarded application |
| `lp/policy/rendered/` | The rendered policies (they contain real ids) and the `validate-policy` results |
| `<app>.yaml` | The pod manifest that `onboard.sh` writes (default: the current directory) |

## Measured results and limits

Results come from a few runs in one account and one Region (`ap-northeast-1`), on one EKS 1.36.5 cluster, with `m6i.xlarge` nodes. Details are in [docs/test-results.md](docs/test-results.md); the design, trust assumptions and the threat model are in [docs/design.md](docs/design.md) and [docs/threat-model.txt](docs/threat-model.txt).

- A deployment from zero with an ops role that had only the policies of this sample ended with 3 of 3 demo pods as expected (about 41 minutes; 0 AccessDenied in the deploy phase); a second run skipped all 15 steps; onboarding a second application took about 3 minutes; the cleanup took about 11 minutes, and an independent check found nothing left under the prefix.
- The predicted PCR17 equaled the PCR17 in the attestation document of the running pod bit for bit; the same input predicted again gave the same value.
- One attestation document can be reused for any number of `Decrypt` calls within 5 minutes (400 of 400 calls succeeded) and is refused after that; there is no nonce.
- The run found 8 defects, which were fixed (see `docs/test-results.md`). One fix, the deletion of the access entry of the node role by principal in the cleanup, was not verified with a real ops role.
- Offline self-tests: 59 + 77 + 17 + 95 + 85 cases and 18 cases of the ship test, 0 failures.
- The CPU of the guest is not visible on the node, and the default rate limits are set by AWS and can be low for some workloads: raise them for your own load and measure; this sample gives no throughput figure.
- The node is outside the trust boundary in confidential mode: it can terminate sandboxes, get Pod Identity credentials, see logs and storage. The pod roles have no identity policy, so a node that holds the credentials can read the ciphertext but cannot decrypt it.
- The ops role is a root of trust: it can approve a new PCR17 with `PutKeyPolicy`. The sample detects a changed key policy (`lp/kp-verify.jq`) and does not prevent it.
- Each application has one approved measurement: a new image replaces the old one at once, and there is no window in which both are approved. Kubernetes RBAC and admission control for pod specifications are not configured by this sample.
- The AMI is not bit-for-bit reproducible, and a new bundle in the public bucket does not trigger a new bake automatically.
- Not tested: Regions other than `ap-northeast-1`, an AMI rolling, a new bundle, a Deployment as the workload, node groups with taints, aarch64, `FIRECRACKER_SOURCE=github`, a secondary CIDR or IPv6, EBS and EFS, clients in other languages than Python, the built-in genpolicy profile `confidential`, and the policies of this sample and of the companion samples attached to one role in a real run. The full list is in `docs/test-results.md`.

## Permissions

The idea: one ops role does the whole deployment, and it can do only what the deployment needs, only on resources of one prefix, and it cannot give itself more. The statement-by-statement explanation is [lp/policy/README.md](lp/policy/README.md); every AWS call of the scripts, matched to a statement, is in [docs/permission-inventory.md](docs/permission-inventory.md).

**What the ops role can do** (managed policies `<PREFIX>-ops`, `<PREFIX>-ops-2`, `<PREFIX>-ops-3`; 52 statements in total in the test render):

- Create and manage the resources of the sample: the build host and its security group, AMIs and snapshots, a launch template, the managed node group and the access entry of its node role, a KMS key and alias, secrets, the ECR repository `<PREFIX>-demo`, the build host, node and pod roles, Pod Identity associations; send SSM commands to the build host.
- Read what the scripts need, limited by resource name or tag where AWS supports it; the List / Describe calls that have no resource-level permission are listed one by one and limited to the Region.

**What it cannot do:** `kms:Decrypt` (only an attested sandbox can decrypt), `secretsmanager:GetSecretValue`, start an SSM session, create IAM policies, change or replace the boundary, attach or write identity policies on pod roles, or use ECR `GetAuthorizationToken` (images are built and pushed on the build host with the role of the build host).

**Tag conditions.** Everything carries `Project=<PREFIX>`. Creating needs `aws:RequestTag/Project=<PREFIX>` and limits the tag keys; changing and deleting need `aws:ResourceTag/Project=<PREFIX>` and the Region; EC2 tags can be set only at creation. For KMS tagging an Allow condition is used and not a Deny per prefix, so that several prefixes can share one ops role.

**Permissions boundary.** Ops creates three kinds of IAM roles (build host, node, pod), so it needs `iam:CreateRole`. To stop it from creating an administrator role for itself: `iam:CreateRole` is allowed only for the name patterns `<PREFIX>-builder-role`, `<PREFIX>-node-role` and `<PREFIX>-pod-*`, and only with `iam:PermissionsBoundary=<PREFIX>-boundary`; `iam:AttachRolePolicy` only for the SSM policy of the build host and the three node policies; `iam:PassRole` only for these roles and the matching service; explicit Deny statements stop ops from changing the boundary policy, from replacing or removing the boundary of a role, and from attaching or writing identity policies on pod roles. The boundary allows only what each kind of role needs, per role with `aws:PrincipalArn`; the pod roles have an upper limit of `secretsmanager:GetSecretValue` and `kms:Decrypt`, but no identity policy, so the real authorization is the key policy and the resource policy of the secret.

**The KMS key policy.** The key is created with a policy that denies every decryption. `lp/10-deploy.sh` and `lp/biz/onboard.sh` add one Allow statement for the pod role of each application (conditions: PCR17 and `PCR8:ServiceName=eks.amazonaws.com`), and keep two explicit Deny statements for all principals (PCR17 not on the approved list; attestation not from an EKS sandbox). Before and after each write `lp/kp-verify.jq` checks that the policy is still this gate.

**Sharing the ops role.** The policies can be attached to the same role as the policies of the companion samples `sample-eks-nitrotpm-kms-attestation` and `sample-ec2-nitrotpm-kms-attestation`; count 3 managed policies per sample and prefix against the limit of managed policies per role (`apply-policies.sh` reads the quota and stops before it writes when it would be exceeded). This was checked only by IAM simulation.

**What remains a trust assumption.** Ops can approve a new PCR17 (`PutKeyPolicy`), so it can approve a backdoored image; the account administrators are a root of trust too. Ops can read Kubernetes Secrets in the `<PREFIX>-*` namespaces, and the trust policy of the pod roles that it creates is not restricted (they are capped by the boundary and have no identity policy). Some read-only List / Describe calls stay `Resource: *`. The full list is in [lp/policy/README.md](lp/policy/README.md).

## Third-party software

This sample downloads or references the following software. Check the licenses and terms of each before you use them.

| Software | How it is used | License |
|---|---|---|
| [Firecracker](https://github.com/firecracker-microvm/firecracker), v1.18.0 or newer | You download the archive into `lp/vendor/`; it is pushed to your ECR repository and installed into the node AMI | Apache-2.0 (as shown on the repository page) |
| Nitro Sandboxes runtime bundle and `eks-nitro-sandbox-genpolicy`, in the public bucket `amazon-eks` | Downloaded by the build host (shim, guest image, genpolicy); the genpolicy archive is signature-checked | Published by AWS; see the terms that apply to it; not checked here |
| The AWS install script `install-pod-isolation.sh` and its files (copies in `infra/ami-overlay/`) | Run unmodified on the build host | MIT-0 (see "License") |
| The demo application `infra/demo/` (copies from the AWS sample repository `aws-samples/sample-eks-nitro-sandbox`) | Built into the demo image and run as the demo pod | MIT-0 (see "License") |
| Python packages `boto3`, `cryptography`, `cbor2`, `asn1crypto` (versions pinned in `infra/demo/requirements.txt`), and the base image `python:3.12-slim-bookworm` (pinned by digest, from Docker Hub) | Installed or pulled when the demo image is built | See the project or package metadata of each; not checked here |
| Amazon Linux 2023 packages (for example `docker`, `erofs-utils`) and the EKS-optimized AL2023 AMI | Installed on the build host with `dnf`, and used as the base of the node AMI | See the package metadata; not checked here |

No file of this repository has an Apache-2.0 header; the Apache-2.0 software above is downloaded by you and is not part of this repository.

## Sample code notice

This is sample code, for non-production usage and for learning. Review it, adapt it to your environment, and work with your security and legal teams to meet your organizational requirements before deploying it.

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information.

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.

Some files are copies of files that are also published under MIT-0: the demo application in `infra/demo/` comes from the AWS sample repository `aws-samples/sample-eks-nitro-sandbox` (`examples/confidential/secrets-manager-secret` and `examples/confidential/_shared`), and the files in `infra/ami-overlay/` come from the `templates/al2023` directories of the `awslabs/amazon-eks-ami` repository. They are unchanged except for the two-line SPDX header; see `infra/demo/LICENSE-NOTE.md` and `infra/ami-overlay/README.md`. The shape of `infra/manifests/kms-key-policy.json` and the genpolicy profile `infra/manifests/confidential-profile.yaml` follow the same sample repository, with the changes described in them.
