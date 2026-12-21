# Test results

This is a summary of what was measured with this sample. Evidence tags: [measured] = observed in a test account; [inferred] = reasoning or not tested. All results come from one account, one Region (`ap-northeast-1`) and one EKS cluster, in two parts: a first phase in which an administrator explored by hand (baking an AMI, running the confidential example of the AWS sample repository, measuring attestation reuse, KMS latency and custom networking), and one complete run of the scripts of this repository with an ops role that had only the policies of this sample (deploy, onboard a second application, clean up, independent check). The numbers are single measurements, not guarantees. The design is in [design.md](design.md).

Nothing here was run against your account.

## 1. Environment

| Item | Value |
|---|---|
| Region, cluster | `ap-northeast-1`; EKS 1.36.5, authentication mode `API`, private and public endpoint |
| Instance types | Build host `c7i.2xlarge`; node `m6i.xlarge` (in the first phase `m8i.xlarge` was also tested; both advertise 20 sandbox slots) |
| Node | Kernel 6.18.56-125.164.amzn2023; kubelet v1.36.5; Firecracker v1.18.0 |
| Runtime | Bundle 2026-11-06; shim 0.1.4274.0; guest kernel 6.18.56 (a different build number from the host) |
| Ops machine | SSM only; the ops role had only the policies of this sample; `aws` v2, `kubectl` v1.34.12, `jq` 1.6, `python3` 3.7.16 |
| Starting state | 0 resources under the prefix at the start of the run; the cluster had other node groups (desired 0) from the first phase, and at the end they were as at the start |

## 2. The three demo pods (step `demo-run`)

The same KMS gate gives three results (Figure 7 in [diagrams-mermaid.md](diagrams-mermaid.md)).

| Pod | What it is | Result [measured] |
|---|---|---|
| approved | `runtimeClassName: confidential-sandbox`, Pod Identity role `<P>-pod-demo` | Phase `Succeeded`, exit code 0. The log has, in this order, `kernel: 6.18.56 ... product: m6i.enclave` (the guest kernel and an instance model that ends with `.enclave` show that it is a separate VM), `secrets-manager-secret-ready`, and `attested-secret-ok bytes=64 sha256=...`, where the sha256 equals the one recorded when the secret was sealed |
| changed | The same image with another value of the environment variable `DEMO_VARIANT` | The predicted PCR17 differs from the approved one (the prefixes of the two values differed). Deployment log: `PASS demo-run changed: pod Failed, KMS refused kms:Decrypt`. In CloudTrail: `AccessDenied ... not authorized to perform: kms:Decrypt on resource ...`, the principal is the Pod Identity session of the pod role |
| control | The same role, an ordinary pod (no NSM) | `PASS demo-run control: same role, no attestation: could read the ciphertext and was refused kms:Decrypt`; the script retries up to 3 times, and a pod that got no answer from KMS is not counted as evidence |

changed and control are deleted by the deployment after the evidence is read; approved stays (`Completed`).

## 3. The three questions about attestation reuse (first phase)

[measured] One attestation document can be used for any number of `Decrypt` calls within 5 minutes after it was generated.

| Question | Test | Result |
|---|---|---|
| Can one document be used for many calls on the same ciphertext? | 5 calls on one ciphertext | All succeeded |
| Can it be used for other ciphertexts? | 1 call each on 3 other ciphertexts | All succeeded |
| Can it be used from several threads? | 8 threads, 400 calls in total | All 400 succeeded |

There is no one-time or nonce restriction. After 5 minutes KMS returns `ValidationException ... exceeded the five-minute age limit`; the call was refused at 299.8 seconds and still accepted at 298.8 seconds (the time is counted with the NSM timestamp in the document, not with the clock of the pod), and a freshly obtained document works at once. Every reuse is an event of its own in CloudTrail (all 400 were recorded). A refused `Decrypt` is an `AccessDenied` event without PCR information (`requestParameters` is empty); a successful event carries the attestation information in `additionalEventData` (module ID, PCR1/2/3/4/8/17 and `PCR8ServiceName`).

## 4. Latency of an attested decryption (first phase)

[measured] Pod with 2 vCPUs on `m8i.xlarge`; single measurements.

| Operation | Result |
|---|---|
| The NSM produces an attestation document | p50 0.7 ms, p95 0.93 ms |
| `Decrypt` with attestation (including a new document and the CMS unwrapping) | p50 13.9 ms, p95 47 ms, p99 82 ms |
| The first call after more than 15 seconds idle | about 80 ms (a new TLS connection) |
| Ephemeral RSA-4096 key generation | 150 to 720 ms, once per pod |

## 5. Deployment timings (complete run from zero)

[measured] Test account, `ap-northeast-1`, build host `c7i.2xlarge`, node `m6i.xlarge`.

| Step | Duration |
|---|---|
| `ecr-repo` | 1 second |
| `vendor` (7.6 MB) | about 3 seconds |
| `builder` | 44 seconds |
| `ami` | 11 minutes 13 seconds (discovering the bundle 53 seconds; the AWS script about 68 seconds; `create-image` until available 6 minutes 2 seconds) |
| `node-role` | 5 seconds |
| `nodegroup` | 2 minutes 33 seconds |
| `kms-key` | about 3 seconds |
| `secret` | about 1 second |
| `pod-role` + `pod-identity` | about 35 seconds together |
| `demo-image` | 2 minutes |
| `policy` | 1 minute 45 seconds (with a 15-second wait) |
| `demo-run` | 2 minutes 51 seconds |
| `stop-builder` | under 1 minute |
| Sum of the steps | about 22 minutes |
| From zero to 3/3 PASS (wall clock) | 41 minutes 28 seconds, including three rounds of "fix a script defect and resume" (about 15 minutes of diagnosis) |

The first phase ran the same AWS script by hand in 32 seconds in total (Firecracker downloaded directly from GitHub); in the run it took about 68 seconds, and the reason for the difference was not investigated.

## 6. Other results

- **Second run**: `--dry-run` reported 15 `SKIP`; the real run took 28 seconds, 15 `SKIP`, no CREATE, FIX or RESUME, and the build host was not started.
- **Onboarding an application**: `onboard.sh --app app1 ...` took 2 minutes 52 seconds (starting the build host 36 seconds, genpolicy 56 seconds); the pod was `Succeeded` and the log had `attested-secret-ok`; `--check` exited with 0. The comparison of the key policy before and after shows only one more statement `AttestedDecryptApp1`; the approved list grew from 1 to 2 values; the two Deny statements were unchanged; `kp-verify.jq` accepted the changed policy and rejected a copy without the service Deny.
- **`00-env-check.sh`**: the third run gave `0 failure(s), 0 warning(s)` in about 34 seconds; the failures of the first two runs are problems 1 to 3 in section 7.
- **Cleanup**: `lp/90-cleanup.sh --yes` took 10 minutes 42 seconds, exit code 0, 0 FAILED (deleting the node group took about 8.5 minutes); the KMS key went to PendingDeletion (7 days), the secret was deleted without recovery, the ECR repository was deleted with its images and the Firecracker artifact. On the administrator side `cluster-prepare.sh --remove` and `remove-policies.sh` undo the preparation.
- **Independent check** (administrator, read-only, not relying on the checks of the scripts themselves): no leftover under the prefix in EC2, node group, AMI, snapshot, volume, ENI, security group, secret, KMS, ECR, IAM, access entry, Pod Identity association and Kubernetes objects; the only key was in PendingDeletion; the ops role was back to its original 2 policies; the node groups of the first phase were as at the start. **The first check found problem 4 in section 7.**
- **Predicted PCR17 = running PCR17**: `eks-nitro-sandbox-genpolicy` predicted before the deployment a PCR17 that was bit-for-bit equal to the one in the attestation document of the running pod; the same input predicted again gave the same value (after a failure in the run it was retried and both predictions were equal); the approved demo pod and the later `app1` decrypted thanks to this.
- **Permission simulation** (`lp/admin/policy-selftest.py`, IAM simulation, two prefixes of this sample and the prefixes of the companion samples in one union): `cases: ops 615 (cross-prefix 170) boundary 137 builder 38 node 35 keypolicy 11 twin 121x4 union 164 ... eks-conflicts 0 bad 0`; `validate-policy` of the boundary, the three ops policies and the inline policy of the build host gave 0 ERROR / SECURITY_WARNING / WARNING / SUGGESTION. 8 `SimulateCustomPolicy` probes made by `00-env-check.sh` with the real ops role: `kms:Decrypt` and `secretsmanager:GetSecretValue` are implicitDeny. The deployment run had 0 AccessDenied.
- **Offline self-tests** (no AWS access, in this repository): `tests/lp-biz-selftest.sh` 59, `tests/lp-deploy-selftest.sh` 77, `tests/lp-firecracker-selftest.sh` 17, `tests/lp-health-selftest.sh` 95, `tests/lp-lib-selftest.sh` 85, `tests/lp-ship-selftest.sh` 18 cases; 0 failures.
- **Read-only health check**: `lp/biz/node-health.sh` was run read-only on a test cluster with a node group scaled 0 to 1 to 0 and one `isolated-sandbox` hello pod; the lines about confidential pods were checked only by the offline self-test.
- **Custom networking, pod subnets separate from node subnets** (`m6i.xlarge`): two `/24` subnets used only by pods were created in the primary CIDR of the VPC. The node IP stayed in its old subnet; the IPs of sandbox pods and of ordinary pods came from the pod subnet; the additional ENI was in the pod subnet and had the pod security group of the ENIConfig; `product_name` in the sandbox was `m6i.enclave`; HTTPS to the Internet through the NAT of the pod subnet returned 200; a TCP connection to an ordinary pod in the same subnet reached the peer; when the security group of the sandbox pod was changed to allow only given sources, the traffic was blocked. The security group used in the test allowed everything between the groups, so the sandbox pod could connect to port 10250 of the node; narrow it in production.
- **Slots**: the node (4 vCPUs) advertised 20 `eks.amazonaws.com/nitro-sandbox`; 20 concurrent sandboxes were not started.
- **Defaults enforced**: the default packet rate limit was enforced in a test, and annotation values far above any limit were accepted without an upper-limit check. No throughput figure is given here; measure with your own load.

## 7. Problems found in the run and fixed

Problems 1 to 4 are gaps in the environment, the permissions or the design; problems 5 to 8 are script defects.

| # | What was seen and why | Fix | Where |
|---|---|---|---|
| 1 | `kubectl` timed out at the API endpoint: the ops machine resolved the private IP and the cluster security group allowed only itself | The administrator adds an inbound rule for 443; written down as a precondition | START-HERE.md, `lp/00-env-check.sh` |
| 2 | Ops got `Forbidden` when it read nodes and RuntimeClasses: `AmazonEKSViewPolicy` does not include them | ClusterRole `<P>-ops-read`, bound to the group of the access entry | `lp/admin/cluster-prepare.sh` |
| 3 | env-check could not read the DaemonSet `eks-pod-identity-agent`: the edit policy covers only the `<P>-*` namespaces | A Role in kube-system that allows only `get` on this one DaemonSet | `lp/admin/cluster-prepare.sh` |
| 4 | The independent check after the cleanup found that the access entry of the node role that EKS creates for a managed node group has no tag and stays after the node group is deleted; the delete permission of ops requires a tag | A new statement `EksDeleteNodeAccessEntry`, by principal and only for the node role; the cleanup deletes by principal. **Not verified with a real ops role** (the fix was made after the run, and the policies had been removed) | ops policy template, `lp/90-cleanup.sh` |
| 5 | `ami` could not discover the bundle: `rpm -q` printed a sentence to standard output for a package that is not installed, and it was taken as a version | Read `kubelet --version` first; rpm is used only when it returns a clean version number | `infra/remote/ami.sh` |
| 6 | `CreateKey` of `kms-key` returned `MalformedPolicyDocumentException`: Principal was nested one level too deep | Fix `kp_born` and add a self-test (the offline test had not checked the shape of Principal) | `lp/lib-kp.sh` |
| 7 | `policy` failed: genpolicy itself succeeded, but its log has about 250 lines, more than the 200 lines of SSM output tail that the deployment keeps, and the start marker was cut | Return only the PCR17 section; add a self-test with a log of real size | `infra/remote/tools.sh` |
| 8 | In the cleanup dry run: the instance profile query for the node and pod roles was refused with AccessDenied (`ReadIamOwn` opens only the one of the build host); the plan line for the launch template was swallowed | Probe only the instance profile of the build host; print the missing line | `lp/90-cleanup.sh` |

Notes: the offline test of problem 6 did not check the shape of Principal, and the assumption of problem 7 about the output format was right but the length of the log was wrong; both were exposed only by the real run, and each got a self-test that fails on the old code. The deployment phase had 0 AccessDenied in total and no IAM propagation retry was recorded. The offline tests and the IAM simulation passed, and the real run still found 8 problems; this is why the measured results are listed separately and why what was not run is written down.

### Behavior that differed from the documentation or from the expectation

| What | Explanation | Evidence |
|---|---|---|
| A managed node group refuses labels with the prefix `eks.amazonaws.com/` | The documentation says to set the label in the labels of the node group; in fact it can only be set by a kubelet argument of the AMI | [measured] `Label cannot start with reserved prefixes` |
| `aws` on the ops machine is v1 | Under `sudo -u ec2-user` or `bash -lc` the PATH has no `/usr/local/bin`, `aws` is 1.18.147 and `kubectl` is not found; in the run `/usr/local/bin` was put first. env-check checks `aws --version`, and the message "v2 is required" is expected; it is not fixed automatically | [measured] |
| The output of `SendCommand` keeps only the tail | See problem 7; a step that depends on long output on the build host cannot expect to see the beginning | [measured] |
| The base AMI already has kernel 6.18.56 | `dnf install` of the kernel is a no-op; the reboot is needed only because of the new kernel argument `nitro_enclaves.mempool` | [measured], first phase |
| A node group scaled to 0 stayed in `Terminating:Wait` | The last CoreDNS replica is protected by a PodDisruptionBudget and could not go anywhere | [measured] on a test cluster; the instance was terminated by hand |

## 8. Not tested

- Regions other than `ap-northeast-1`.
- A secondary CIDR as the pod subnet; IPv6 clusters.
- A node group with taints (the code path in which the demo pod carries tolerations and nodeSelector was checked only by the offline self-test).
- A workload as a Deployment (`onboard.sh` generates only a Pod; the support of genpolicy for Deployments was not tested).
- `FIRECRACKER_SOURCE=github`, a fixed `BUNDLE_DATE`, aarch64.
- Rolling of the AMI (a node group that changes the AMI) and whether PCR17 changes under a new bundle.
- The new cleanup permission that deletes the access entry of the node role by principal, with a real ops role.
- The density of 20 concurrent sandboxes.
- EBS and EFS storage; image encryption and signature verification.
- Clients in languages other than Python for the attested `Decrypt`.
- The behavior after logs are changed to deny; CloudTrail alarms; two people running `onboard.sh` at the same time.
- The built-in `confidential` genpolicy profile on the newest guest.
- A real run with the policies of the companion samples attached to the same ops role (IAM simulation only).
- A rate-limit setting at the maximum values and the load behavior of a sandbox: no load test was made and no throughput figure is given.
