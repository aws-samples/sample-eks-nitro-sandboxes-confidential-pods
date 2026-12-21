# Node health check for Nitro Sandboxes

The text uses the default prefix `nitrosbx`; when you changed the prefix, replace it with yours.

Evidence tags: [measured] = observed in a test account; [public docs] = public documentation; [inferred] = reasoning or not tested.

Unlike a NitroTPM instance, a sandbox node is an **ordinary EKS managed node** (only its AMI has the sandbox runtime in addition), and it **does not need a login**: the state of the node, the capacity, the origin of the AMI and the phases of the pods can all be read with `kubectl` and `aws` on the **ops machine**. The check script uses only these two tools, **needs no SSM and no login to the node**, and makes only read calls.

## The conclusion at a glance: the one-command check script

The script `lp/biz/node-health.sh` reads and never changes anything. It prints `[OK]` / `[WARN]` / `[FAIL]` lines and a last line `RESULT: OK` or `RESULT: FAIL`; the exit code is 0 = OK (WARN is possible), 1 = at least one FAIL, 2 = usage error. Copy it from the repository as a file; do not copy it from a PDF or a web page that wraps long lines.

```bash
# in the repository root, on the ops machine (it reads lp/lp.env and .state/)
lp/biz/node-health.sh                       # default: scan the sandbox pods in all nitrosbx-* namespaces, show the most recent 15
lp/biz/node-health.sh --namespace nitrosbx-myapp --max-pods 30
lp/biz/node-health.sh --no-logs             # do not read the last log line and the termination message of the pods
lp/biz/node-health.sh --key alias/other-key # check another KMS key, not the one recorded in .state
```

The permissions it needs are already in the `<PREFIX>-ops*` policies and in the cluster read access that `lp/admin/cluster-prepare.sh` creates ([measured] no IAM statement was added for it):

| What it reads | Permission used |
|---|---|
| Cluster, node group, launch template version, AMI, the instance of a node | `eks:DescribeCluster`, `eks:DescribeNodegroup`, `ec2:Describe*` (`ReadEks`, `ReadRegional`) |
| Nodes, RuntimeClasses, namespaces | The cluster role `<PREFIX>-ops-read` (`get/list/watch`) |
| Pods, events and logs in the `<PREFIX>-*` namespaces | The namespace-scoped `AmazonEKSEditPolicy` of the access entry |
| The KMS key policy, whether a pod role has identity policies | `kms:DescribeKey/GetKeyPolicy` (only keys with the `Project` tag), `iam:ListRolePolicies` and others (`ReadKmsOwn`, `ReadIamOwn`) |

It reads no key and no ciphertext: the key policy is a policy document, and from a pod log it takes only the last line (at most 160 characters; account IDs and role session names are masked). **Do not print plaintext in the logs of your application**; when you handle confidential data, it is recommended to deny reading logs in the Cedar policy; the script then only says that it cannot read the log, and the result is not affected.

### What it checks

| Section | Check | When it is not right |
|---|---|---|
| 0 | `aws`, `kubectl` and `jq` exist; AWS credentials work; `kubectl` can reach the cluster API | FAIL; most often the ops machine cannot reach the cluster endpoint on 443 (with a private endpoint the cluster security group has to allow the security group of the ops machine, [measured]) |
| 1 | The cluster is ACTIVE and is 1.36 or 1.37; the node group is ACTIVE, `amiType` is CUSTOM, no health issues; the launch template has `EnclaveOptions` and IMDSv2; **the AMI of the launch template = the AMI recorded in `.state`**; the AMI is available, and its **origin tags** (`SbxBundle` = `<k8s patch version>_<bundle date>`, `SbxFirecracker`, `SbxFcSha256`, `SbxRuntime`) agree with `.state` | A different AMI: WARN (the node group was changed, or `.state` is from another deployment); no EnclaveOptions, AMI not available: FAIL |
| 2 | For every node with `eks.amazonaws.com/nitro-sandbox=true`: Ready, no pressure conditions, not cordoned, kernel 6.18.51 or newer, the instance type equals `lp.env`, **the extended resource `eks.amazonaws.com/nitro-sandbox` has capacity**; the instance behind the node uses the recorded AMI and has `EnclaveOptions`; kubelet version, container runtime and taints are printed as information | A node of the node group without the sandbox label, capacity 0, a kernel that is too old, not Ready: FAIL. Node group desired 0 and no node: WARN |
| 3 | The two RuntimeClasses exist, and handler, overhead (each pod takes 1 sandbox slot) and nodeSelector equal the manifest in this repository; the DaemonSet of the EKS Pod Identity Agent is ready | A missing RuntimeClass, an agent that is not ready: FAIL |
| 4 | **Free slots**; the phase of the most recent sandbox pods: the reason of Pending (`Insufficient eks.amazonaws.com/nitro-sandbox`, nodeSelector mismatch, taints, image pull failure), the exit code and termination message of Failed; pods without CPU requests; for a confidential pod: **whether it has the annotation `sandbox.amazonaws.com/policy`**, whether the image is pinned by digest, whether the annotation equals the policy generated last (`.state`), the rate-limit annotations, the last log line | Pending for more than 10 minutes, Failed, a confidential pod without a policy annotation: FAIL; the rest WARN |
| 5 | The KMS key is usable; **the key policy is still the attestation gate** (`lp/kp-verify.jq`: the two explicit Deny statements exist, the number of approved measurements, the role and the PCR17 prefix of every `AttestedDecrypt<App>` statement); the pod roles have no identity policy | Not the gate, a role with identity policies, a key that is not Enabled: FAIL; cannot read (no permission, key not found): WARN |

> **Free slots** = "the capacity that the node reports - the slots used by the pods that the script can see". The ops role can read only pods in the `<PREFIX>-*` namespaces and cannot see sandbox pods in other namespaces, so the result is **at most** that many free slots.

### Example output

[measured] On a test cluster, with the node group scaled from 0 to 1 and one `isolated-sandbox` hello pod started, the same script was run read-only with administrator credentials (node name and IDs replaced; the AMI of this test cluster was not built by this sample, so there is a WARN about the origin tags). The script printed Chinese messages in that run; the text below is the output with the English messages of this repository:

```
NitroSandboxes node health check (read-only)  prefix nitrosbx, cluster <cluster>, Region <region>
== 0. tools and connectivity
[OK]   AWS credentials work (...:user/<administrator>)
[OK]   kubectl can reach the cluster API
== 1. cluster, node group and AMI
[OK]   cluster <cluster>: ACTIVE, Kubernetes 1.36, authentication mode API
[OK]   node group nitrosbx-sbx: ACTIVE (desired 1, min 0, max 2, amiType CUSTOM)
[OK]   the node group has no health issues
[OK]   launch template version 1: EnclaveOptions enabled (only then does the node have /dev/nitro_enclaves)
[OK]   the launch template requires IMDSv2
[OK]   the AMI of the node group launch template = the AMI recorded in .state (<AMI ID>)
[OK]   AMI <AMI ID> is available: nitrosbx-sandbox-<time> (created <time>)
[WARN] the AMI has no SbxBundle / SbxFirecracker tag: it is not an AMI built by this sample, or the tags were deleted
== 2. sandbox nodes
[OK]   node <node> Ready (m8i.xlarge, kubelet v1.36.5-eks-6e7947a, containerd://2.3.7+unknown)
[OK]   kernel 6.18.56-125.164.amzn2023.x86_64 (sandboxes need 6.18.51 or newer)
[OK]   extended resource eks.amazonaws.com/nitro-sandbox: capacity 20, allocatable 20
[OK]   the instance of node <node> uses AMI <AMI ID> = the AMI recorded in .state
== 3. RuntimeClass and Pod Identity Agent
[OK]   RuntimeClass isolated-sandbox (handler isolated-sandbox, each pod takes 1 sandbox slot, scheduled only to sandbox nodes)
[OK]   RuntimeClass confidential-sandbox (handler confidential-sandbox, each pod takes 1 sandbox slot, scheduled only to sandbox nodes)
[OK]   EKS Pod Identity Agent: 1/1 ready (the AWS credentials of the pods come from here)
== 4. sandbox pods (the most recent 15)
[OK]   node <node> sandbox slots: allocatable 20, used by the pods this check can see 1, at most 19 free
[OK]   pod <namespace>/hello-sandbox (isolated-sandbox, 1m): Running
[WARN] pod <namespace>/hello-sandbox (isolated-sandbox, 1m) has no CPU requests: the sandbox guest gets only 1 vCPU / about 145 MB
== 5. KMS attestation gate (key policy, read-only)
[OK]   the key policy is the attestation gate (lp/kp-verify.jq passes): two explicit Deny statements (PCR17 not on the approved list / attestation not from an EKS sandbox), 1 approved measurements
       AttestedDecryptOnly: <pod role>, PCR17 <first 16 hex characters>...
[OK]   role <pod role> has no identity policy (its permissions come only from the key policy and the resource policy of the secret)

summary: OK 21, WARN 2, FAIL 0
RESULT: OK
```

(An excerpt; a few `info` lines are left out. The lines of a confidential pod about the policy annotation, the last log line and the rate-limit annotations did not appear in this run because there was no confidential pod on the test cluster at that time; these lines are covered by the offline self-test `tests/lp-health-selftest.sh` and [inferred] were not seen on a real cluster.)

After a successful deployment a typical confidential pod looks like this in section 4 (the shape of the output of the offline self-test):

```
[OK]   pod nitrosbx-myapp/myapp (confidential-sandbox, 5m): Running
[OK]   pod nitrosbx-myapp/myapp (confidential-sandbox, 5m): policy annotation present (3700 base64 characters), equal to the one generated last (.state)
       rate-limit annotations: log-bandwidth=2M egress-bandwidth=100M ... dns-packets-per-second=100
       last log line: attested-secret-ok bytes=62 sha256=...
```

## What can and cannot be seen from the API

| Fact | Visible from the API? | How |
|---|---|---|
| Node Ready, kubelet version, container runtime (containerd), kernel | Yes | `.status.nodeInfo` of `kubectl get node <node> -o json` (section 2 of the script) |
| Whether the sandbox device is registered, how many slots | Yes | `eks.amazonaws.com/nitro-sandbox` in `.status.capacity` of the node (20 for a 4 vCPU instance type, [measured]) |
| The AMI of the node | Yes (through the instance) | `providerID` of the node, then `ImageId` of `ec2 describe-instances`, compared with `.state` (sections 1 and 2 of the script) |
| The origin of the AMI (bundle date, Firecracker version and sha256, shim sha256 prefix) | Yes | The tags of the AMI: `aws ec2 describe-images --image-ids <AMI> --query 'Images[0].Tags'`; `.state/state.env` also has `AMI_BUNDLE`, `AMI_FC_SHA256`, `AMI_SHIM_SHA256`, `AMI_EIF_SHA256`, `AMI_KERNEL` |
| The state of the services `cri-proxy`, `containerd`, `kubelet`, `/dev/nitro_enclaves`, the kernel argument `nitro_enclaves.mempool` | **No** | Look on the node (next section). What the API shows indirectly: when the node is Ready and reports sandbox capacity, the chain kubelet - CRI works |
| The CPU use inside the guest | **No** (on the node only a tiny firecracker process is visible, [measured]) | Use pod-level metrics |
| The use of emptyDir and of the container writable layer | **No** (always shows 0, [public docs]) | Monitor it in the application |

## When you have to log in to a node (administrator, rarely)

The ops policy has **no** `ssm:StartSession`, so these checks on the node are done by an identity that has Session Manager permission (for example the administrator). Look only, and exit when you are done:

```bash
systemctl is-active kubelet containerd cri-proxy        # all should be active (the cri-proxy service is enabled in the AMI, [measured] on the build host; on the build host it restarts again and again because no containerd is configured there, which is expected)
ls -l /dev/nitro_enclaves                               # the character device exists
grep -o 'nitro_enclaves.mempool=[^ ]*' /proc/cmdline    # the kernel argument is there (95%-1G is the default of the AWS script, [measured] on the build host)
firecracker --version; containerd-shim-nitro-sandbox-v2 --version 2>&1 | head -1
uname -r                                                # 6.18.51 or newer
```

The last step of the AMI build has already verified these on the build host (`/dev/nitro_enclaves`, the kernel argument, the shim, the Firecracker version, the enabled cri-proxy service, the guest image), see `lp/README-lp.md`; checking them again on the node is an extra safety [inferred], and it was not made into a script because it needs an SSM session.

## What you can check without a login (on the ops machine)

| What | Command |
|---|---|
| Nodes and slots | `kubectl get nodes -L eks.amazonaws.com/nitro-sandbox`; `kubectl get node <node> -o jsonpath='{.status.allocatable}'` |
| Events of the sandbox pods | `kubectl get events -n <namespace> --sort-by=.lastTimestamp \| tail -20` |
| The node group | `aws eks describe-nodegroup --cluster-name <cluster> --nodegroup-name nitrosbx-sbx --query nodegroup.[status,health,scalingConfig]` |
| The deployment state | `lp/10-deploy.sh --dry-run` (`SKIP` on every step means the state is right) |
| Whether an application is onboarded completely | `lp/biz/onboard.sh --app <app> --namespace <ns> --check` |
| Events when KMS refused | The `AccessDenied` `Decrypt` events on that key in CloudTrail. [measured] A refused event has **no** PCR information of the attestation document (`requestParameters` is empty); only a successful event carries PCR8 / PCR17 and so on (see [security-and-hardening.md](security-and-hardening.md)) |

## Common problems and what to do

| Symptom | Possible cause | What to do |
|---|---|---|
| Section 0: `kubectl cannot reach the cluster API` | The ops machine cannot reach the cluster endpoint on 443; or the ops role has no access entry | Administrator: let the cluster security group allow the security group of the ops machine; run `lp/admin/cluster-prepare.sh <ops-role-name>` ([measured]) |
| A node is Ready but has no `nitro-sandbox` capacity, or the node has no sandbox label | The node does not use the AMI of this sample, or the instance has no `EnclaveOptions`, or the kernel is older than 6.18.51 | Look at the launch template in section 1 and at the instance AMI of the node; change the node group to the AMI recorded in `.state` (`lp/10-deploy.sh` aligns them) |
| The instance AMI of a node differs from the AMI of `.state` | The node group is rolling, or `.state` is not from this deployment | Wait until the rolling ends; when it still differs, what AWS shows is right: look at the plan with `lp/10-deploy.sh --dry-run` |
| Section 1: the AMI has no origin tags | It is not an AMI built by this sample, or the tags were deleted | The bundle version cannot be traced; bake again (the `ami` step of `lp/10-deploy.sh`) |
| The slots are full, new pods stay `Pending` | The number of sandboxes on the node reached the limit (5 times the vCPUs of the node, half for overcommit instance types, [public docs]) | Scale up the node group (`NODE_DESIRED`); set requests as needed |
| A confidential pod is `Failed` with a hint about PCR17 | The measurement is not in the key policy | Run `lp/biz/onboard.sh` again with the same arguments, see [onboarding-your-application.md](onboarding-your-application.md) |
| Section 5: `the key policy is not the attestation gate` | Someone changed the key policy (removed a Deny, or added another Allow) | Look at once for `PutKeyPolicy` in CloudTrail; then restore with `onboard.sh`; this is a security event and not a small operations problem |
| Section 5: the key policy cannot be read | The ops role can read only keys with the tag `Project=<prefix>`; or the key does not exist yet | Name it with `--key`; check that the `kms-key` step has run |
| A pod has no log, `kubectl logs` reports an error | The policy denies ReadLogs (the recommended practice), or the pod has not started | Not a fault; debug with non-confidential data |
| After scaling the node group to 0 a node stays in `Terminating:Wait` | The last CoreDNS replica is protected by a PodDisruptionBudget and cannot go anywhere ([measured] seen on a test cluster) | After you have made sure that no application pod is there, terminate the instance of this node by hand; the node group itself does not need a change |
