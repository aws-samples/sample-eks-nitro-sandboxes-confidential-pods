# lp: how to run it (Nitro Sandboxes on Amazon EKS)

Evidence tags: [measured] = observed in a test account; [public docs] = public AWS documentation; [inferred] = not tested. The entry document
is `START-HERE.md` in the repository root; this document has the details. The guides for application owners, operators and the
security team are `docs/onboarding-your-application.md`, `docs/node-health-check.md` and `docs/security-and-hardening.md`.

## 1. Configure `lp/lp.env`

See `lp/lp.env.example`. **An unknown variable name is a fatal error** (a typo is not ignored silently). The main points:

- `PREFIX` (default `nitrosbx`): every name is `<PREFIX>-*`, every resource has the tag `Project=<PREFIX>`.
- `FIRECRACKER_VERSION` (default `v1.18.0`, not lower than `v1.18.0`) and `FIRECRACKER_SOURCE` (`ecr` is the default; `github` is an explicit choice).
- `NODEGROUP_NAME` / `NODEGROUP_LABELS` / `NODEGROUP_TAINTS` / `NODE_*`: the node group. **A managed node group refuses labels with the prefixes
  `eks.amazonaws.com/`, `kubernetes.io/` and `k8s.io/`** [measured: `Label cannot start with reserved prefixes`]; the label
  `eks.amazonaws.com/nitro-sandbox=true` is set by a kubelet argument of the AMI, so do not write it here.
- `BUNDLE_DATE`: empty = the build host lists the public bucket and takes the newest bundle date that **has a runtime archive** for the Kubernetes patch
  version of the cluster (it is printed) and writes it into the AMI tags; when you fix it, an AMI that is built again uses the same bundle.

## 2. Steps (`lp/10-deploy.sh`)

Order: `ecr-repo vendor builder ami node-role nodegroup runtimeclass-check kms-key secret pod-role pod-identity demo-image policy demo-run stop-builder`.
Every step first probes the real state: `SKIP` (already right), `CREATE`, `FIX` (exists but wrong or not recorded), `RESUME` (a long task is
already running), `MISSING` (somebody else has to do it first, for example the namespace of the administrator, or the Firecracker files that you
download by hand). `--dry-run` only probes. The state is in `.state/state.env`, the log in `.state/deploy-<time>.log`.

| Step | What it does |
|---|---|
| `vendor` | Checks the two files in `lp/vendor/`, then pushes them as an OCI artifact with the ECR layer upload calls (no docker needed). `SKIP` when the AMI already exists or with `FIRECRACKER_SOURCE=github` |
| `builder` | Role (with the boundary) + inline policy + instance profile + security group (no inbound rule) + build host (`EnclaveOptions Enabled=true`, the EKS-optimized AL2023 AMI from the SSM public parameter, IMDSv2). When it exists but is stopped, it is started only if a later step still needs it |
| `ami` | On the build host: discover the bundle, fetch Firecracker from ECR and check the sha256, run the **unmodified** AWS script `install-pod-isolation.sh` (a shell function `curl`, exported with `export -f`, turns its two `curl` calls to `github.com` into reads of the local file; every other request goes to the real `curl`), reboot, verify (`/dev/nitro_enclaves`, the kernel argument `nitro_enclaves.mempool`, the shim, the Firecracker version, cri-proxy, the nodeadm configuration of the kubelet label, the guest image), clean up, `create-image`. The AMI is named `<PREFIX>-sandbox-<time>` and has the tags `SbxBundle` (`<patch version>_<bundle date>`), `SbxFirecracker`, `SbxFcSha256`, `SbxRuntime` (sha256 prefix of the shim); the sha256 of the shim and of the guest EIF are also kept in the state. **The AMI is not bit-for-bit reproducible** (dnf packages and the bundle change), so the origin is recorded to trace the rolling of the node group |
| `nodegroup` | Launch template (custom AMI, `EnclaveOptions`, NodeConfig user data, IMDSv2) + managed node group (`--ami-type CUSTOM`). When the AMI changed: a new launch template version + `update-nodegroup-version` (rolling); when labels or taints changed: `update-nodegroup-config`. Waits for ACTIVE, and for a Ready node with `eks.amazonaws.com/nitro-sandbox` capacity > 0 |
| `runtimeclass-check` | Read-only check of the two RuntimeClasses (the administrator creates them) |
| `kms-key` | The key is born with a policy that denies every decryption. Ops has no `kms:Decrypt` |
| `secret` | A random 64-character plaintext exists only in a private temporary file of the ops machine (never on a command line, in a log or in the state), is encrypted with `kms:Encrypt`, and the ciphertext envelope is put into `<PREFIX>/demo` |
| `pod-role`, `pod-identity` | `<PREFIX>-pod-demo`: boundary, **zero identity policies** (the script stops when it finds one), trust for `pods.eks.amazonaws.com` + three RequestTag conditions; ServiceAccount + Pod Identity association; the resource policy of the secret gives only this role `GetSecretValue` |
| `demo-image` | On the build host: `docker build` + `docker push` (with the ECR permissions of the build host role; no token is sent through SSM). The image tag is the hash of the build inputs; an existing image is not built again |
| `policy` | On the build host: genpolicy gives the Cedar policy + the predicted PCR17; the script checks that the policy pins this image digest under the `CreateContainer` permit; then it reads, changes and writes the KMS key policy (before and after the write it checks that the policy is still the gate). **It can be run again**: when the image digest, an environment value, the ciphertext, the bundle or the profile changes, the fingerprint changes, so PCR17 changes and the key policy is updated |
| `demo-run` | approved: `Succeeded` and the log has `attested-secret-ok bytes=... sha256=...`; changed: the same image with one environment value changed (`DEMO_VARIANT`) gives another PCR17 and must end `Failed` with an authorization denial of `kms:Decrypt`; control: the same role in an ordinary pod (no attestation) can read the ciphertext but `kms:Decrypt` is denied (up to 3 tries; a pod that got no answer from KMS is no evidence). Every item reports `PASS` or `FAIL`; any FAIL makes the script exit with 1 |
| `stop-builder` | Stops (does not terminate) the build host |

Profile of genpolicy: `GENPOLICY_PROFILE=custom` (default, `infra/manifests/confidential-profile.yaml`). [public docs] The AWS sample repository
explains that the built-in `--profile confidential` generated a policy with attributes that the guest image of that time did not know, so it uses
a custom profile, while the Amazon EKS User Guide writes `--profile confidential`. [inferred] The built-in profile was not used to start a pod in
this sample. You can change to `confidential` and try again after the guest has been updated.

## 3. Traceability and security properties that matter

- The build host and ops talk only through SSM. Large inputs (the script bundle, the image build context, the pod manifest) are sent in chunks with
  `infra/ssm-ship.sh` (a SendCommand request has a size limit) and are never inlined.
- The build host verifies the `SHA256SUM.sig` of the genpolicy archive (AWS public key, [public docs]) and checks that the sha256 of the shim in the signed
  manifest equals the shim installed in the AMI; when they differ, no policy is generated. The AWS install script itself only checks the `.sha256` side file
  in the same bucket.
- Every AWS error stops the script, except the "does not exist" error codes (`LP_NOTFOUND_RE`); only `AccessDenied` in the eventual-consistency case of
  tag or alias authorization is retried with a log line (`retry_denied`), and `invalid principals` of `put-key-policy` (a role that was just created).
- The sample has no S3 bucket of its own; Firecracker travels through ECR; the public bucket `amazon-eks` is read anonymously by the build host.

## 4. Troubleshooting

| Symptom | Cause / what to do |
|---|---|
| `MISSING vendor` | A file in `lp/vendor/` is missing or the sha256 does not match: download the two files again |
| `MISSING pod-identity` / `runtimeclass-check` | The administrator has not run `cluster-prepare.sh` yet (namespace / RuntimeClass) |
| `builder` never gets Online | The subnet of the build host cannot reach the SSM endpoints (NAT / VPC endpoint); `AccessDenied for 'ssm describe-instance-information'` in the log means that a policy that was just attached is not effective yet, and the script keeps polling |
| `ami` reports `no bundle found under s3://amazon-eks/<version>/` | The build host cannot reach `amazon-eks.s3.us-west-2.amazonaws.com`; or no bundle is published yet for that patch version of 1.36 / 1.37 |
| `ami` reports `install-pod-isolation.sh exited with ...` | Read `/opt/lp/build.log` on the build host (the script prints the last 30 lines) |
| `nodegroup` reports `InvalidParameterException ... reserved prefixes` | `NODEGROUP_LABELS` uses a reserved prefix |
| `nodegroup` creation fails with AccessDenied | The caller needs its own forward access session (FAS) permissions (`ec2:RunInstances` and others) and the permission to read the cluster role: check that the `lp.env` of the administrator is the same as yours |
| A node is Ready but has no `eks.amazonaws.com/nitro-sandbox` capacity | The node does not use the AMI of this sample, or the instance has no `EnclaveOptions`, or the kernel is older than 6.18.51 |
| `kms-key` / `secret` report AccessDenied and retry | The tags of a new key take a few seconds to work for `aws:ResourceTag`; the script retries |
| The control item of `demo-run` is FAIL with "no answer from KMS" | The pod in the namespace cannot reach the KMS / Secrets Manager endpoints |
| `policy` reports that the image pinned by the policy is not this one | genpolicy and the pod manifest disagree on the image: delete `.state/policy-*.b64` and run `--only policy` |

## 5. Onboarding an application: `lp/biz/onboard.sh`

```
lp/biz/onboard.sh --app myapp --image <acct>.dkr.ecr.<region>.amazonaws.com/<PREFIX>-apps:v1 \
   [--secret db=./db-password.txt] [--env NAME=VALUE] [--namespace <PREFIX>-myapp] [--cpu 2 --memory 4Gi] \
   [--log-bandwidth disabled --egress-pps 20000 ...] [--no-apply] [--out myapp.yaml]
lp/biz/onboard.sh --app myapp --check       # read-only status
```

What it does (it can be run again; nothing is written when nothing changed): the image is resolved to a digest (the pod always runs the digest), then the
role `<PREFIX>-pod-<app>` (boundary, zero policies), the ServiceAccount `<app>` and the Pod Identity association; an optional secret
(`<PREFIX>/<app>-<name>`, encrypted with the same key, readable only by the role of this application; the pod gets the environment variables
`SBX_SECRET_<NAME>` and `SBX_KMS_KEY_ARN`, in the format of the envelope of the demo); then the pod manifest (`runtimeClassName: confidential-sandbox`);
genpolicy on the build host; a read-change-write of the KMS key policy (add or replace `AttestedDecrypt<App>`, keep the two explicit Deny statements);
the manifest with the `sandbox.amazonaws.com/policy` annotation is written to `--out`, applied, awaited, and the log is read once. The namespace must
exist already (administrator: `cluster-prepare.sh <ops-role-name> --namespace <PREFIX>-myapp`).

Defaults that can bite [public docs]. `onboard.sh` writes them **explicitly** into the pod annotations; the defaults are the AWS defaults, and you change
them with the options:

| Option (annotation `sandbox.amazonaws.com/...`) | Default | Notes |
|---|---|---|
| `--log-bandwidth` (`log-bandwidth`) | `2M` | Streaming of the container logs. **A process that writes logs is blocked**, not dropped; the last lines that are still queued when the pod exits can be lost. Even with the limit removed (`disabled`) the log path of a sandbox is not the same as that of an ordinary pod, so measure it with your own log volume |
| `--egress-bandwidth` / `--ingress-bandwidth` | `100M` | Bandwidth and packet rate are **independent** token buckets: raising only one has no effect |
| `--egress-pps` / `--ingress-pps` | `1500` | [measured] The default was enforced in a test. Even with the limit raised the network path of a sandbox is not the same as that of an ordinary pod, so measure it with your own load |
| `--conntrack` (`conntrack-limit`) | `4096` | Per address family; range 64 to 65536; cannot be turned off (`0` and `disabled` make the pod fail) |
| `--dns-qps` (`dns-packets-per-second`) | `100` | Maximum 512, `disabled` = no limit; `0` makes the pod fail |

The values of the annotations are not checked against an upper limit [measured: very large numbers were accepted]; the real limit is the data path of the
sandbox. A sandbox pod without `requests` gets a guest with 1 vCPU and about 145 MB: `--cpu` / `--memory` default to `1` / `1Gi`. The CPU of the guest is not
visible on the node [measured: the firecracker process on the host showed less than 0.1 core]; use pod-level metrics for monitoring.

### Read-only check of nodes and pods: `lp/biz/node-health.sh`

```
lp/biz/node-health.sh [--namespace <ns>]... [--max-pods <n>] [--no-logs] [--key <key-id|arn|alias/name>]
```

It uses only read calls of `kubectl` and `aws` (no SSM, no login to the nodes): cluster and node group, launch template and AMI (the origin tags are compared with
`.state`), sandbox nodes (Ready, kernel, `eks.amazonaws.com/nitro-sandbox` capacity and free slots, the AMI of the instance), RuntimeClasses and the Pod Identity
Agent, the most recent sandbox pods (the reason of Pending / Failed, the policy annotation and the last log line of a confidential pod), and whether the KMS key
policy is still "the attestation gate" (`lp/kp-verify.jq`). The output is `[OK]` / `[WARN]` / `[FAIL]` lines and a last line `RESULT: OK|FAIL` (exit code 0 / 1,
2 = usage error). It needs no new IAM statement. Offline self-test: `bash tests/lp-health-selftest.sh`. It was run read-only on a test cluster [measured]
(node group 0 to 1 to 0); the lines about confidential pods were checked only by the offline self-test. Details: `docs/node-health-check.md`.

## 6. Where the measured numbers come from (a test account)

[measured] An attestation document can be used again within 300 seconds (after that KMS returns `five-minute age limit`); an attested `Decrypt` had p50 13.9 ms
(p95 47 ms). These are single measurements from the first phase on m6i/m8i.xlarge, not guarantees.

## 6b. VPC CNI custom networking (node subnets and pod subnets are separate)

Many production clusters put nodes and pods in different subnets (nodes use `AWS_VPC_K8S_CNI_CUSTOM_NETWORK_CFG=true` of `aws-node`, one ENIConfig per Availability Zone
that points to the pod subnet and the pod security group). The public sandbox documentation does not say whether this case is supported, so it was tested:

[measured] (EKS 1.36.5, m6i.xlarge, ap-northeast-1; two new `/24` subnets used only by pods were created in the primary CIDR of the same VPC, one in the Availability Zone of the node):
- The node IP stays in the old node subnet; the IPs of an `isolated-sandbox` pod and of an ordinary pod both come from the pod subnet; the additional ENI on the node is in the pod subnet and carries the pod security group of the ENIConfig.
- In the sandbox pod `product_name` is `m6i.enclave`, so it is still a separate VM; HTTPS to the Internet through the own route (NAT) of the pod subnet returned 200; a TCP connection from the sandbox pod to an ordinary pod in the same subnet reached the peer (the peer refused the port, which shows that the network works).
- When the security group of the sandbox pod was changed to allow only given sources, the traffic was blocked, and it worked again after the change was reverted (verified in the first phase; this run used the same mechanism).

The procedure is the same as for an ordinary pod; sandboxes need no extra configuration: enable custom networking and create the ENIConfigs first, then let the nodes join
(**a node that already runs has to be replaced**; an ENIConfig applies only to new nodes). The name of the ENIConfig of each Availability Zone has to equal the
`topology.kubernetes.io/zone` of the node, or you name another label with `ENI_CONFIG_LABEL_DEF`.

Note:
- The pod subnet needs its own egress route (for example NAT); without it the sandbox cannot pull images or call KMS.
- The pod security group has to allow egress to KMS, Secrets Manager and ECR; whether it allows traffic to the kubelet port of the node depends on your security group: the security
  group used in the test and the cluster security group allowed everything between each other, so the sandbox pod could connect to port 10250 of the node. In production, narrow the pod security group.
- [inferred] Not tested: a secondary CIDR as the pod subnet (the mechanism is the same and only the origin of the subnet differs, but it was not run), and IPv6 clusters.

## 7. Results of the test run and what was not tested

[measured] First complete run (a test account, an ops role that had only the policies of this sample, EKS 1.36.5, ap-northeast-1): env-check 0 failures; `10-deploy.sh` from zero to 3/3
PASS in about 41 minutes (AMI about 11 minutes, node group 2.5 minutes); the second run skipped all 15 steps; `onboard.sh --check` passed; `90-cleanup.sh --yes` returned 0;
an independent check found no leftover under the prefix. The run found these defects, which were fixed: reading the `kubelet` version, the Principal format of the initial KMS key policy,
genpolicy output truncated by SSM, `AmazonEKSViewPolicy` has no nodes / RuntimeClass (replaced by the `<P>-ops-read` ClusterRole), the access entry of the node role that EKS creates itself has no tag (the delete
permission is now by principal), and the ops machine must reach the cluster API endpoint on 443.

Not tested:
- The new permission in the cleanup that deletes the access entry of the node role by principal (the fix was made after the run and was checked only by simulation and self-test).
- A node group with taints: the demo pod has the matching tolerations / nodeSelector, but this was not run.
- A workload as a Deployment: `onboard.sh` generates only a Pod; the support of genpolicy for Deployments was not tested.
- `FIRECRACKER_SOURCE=github`, a fixed `BUNDLE_DATE`, an AMI rolling (a node group that changes the AMI), aarch64.
