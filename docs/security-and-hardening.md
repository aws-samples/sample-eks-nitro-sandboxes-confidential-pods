# Nitro Sandboxes on EKS: security mechanisms and hardening for production

Readers: the security team, the platform team, and the people who approve a go-live. How to onboard an application is in [onboarding-your-application.md](onboarding-your-application.md); how to check nodes and pods is in [node-health-check.md](node-health-check.md). The text uses the default prefix `nitrosbx`.

Evidence tags: [measured] = observed in a test account (EKS 1.36, ap-northeast-1); [public docs] = the public Amazon EKS User Guide and Amazon EC2 User Guide pages about Nitro Sandboxes ("Security model and parent instance trust assumptions", "Cedar policies", "Limits" and others); [inferred] = reasoning or not tested.

This is sample code for non-production use and for learning. This document describes what the sample does and does not do, and what you would have to harden; it is not an assessment of your environment.

## 1. What this sample enforces and what it does not

**What it enforces**: KMS gives the plaintext only to a pod for which all the following hold:
1. It runs in a **Nitro Sandbox** whose system image is issued by EKS (the service name of `PCR8` in the attestation document is `eks.amazonaws.com`).
2. The **hash of its Cedar policy (PCR17)** is on the approved list of the key policy. The policy pins the image digest, args, environment variables, mounts, capabilities, security settings and so on ([public docs]), so "PCR17 is right" means "the approved specification is what runs".
3. The caller is the pod role of this application (a Pod Identity role without any identity policy).
4. The call carries an attestation document signed by the NSM (`Recipient`); the plaintext appears only in `CiphertextForRecipient`, which goes to this pod and can be opened only by the ephemeral private key in the memory of the pod.

These four are enforced by the KMS key policy: one Allow (the role of the application + PCR17 + service name) and two explicit Deny statements for all principals (PCR17 not on the approved list; attestation not from an EKS sandbox). **The KMS conditions are the real gate.**

[measured] What was verified:
- The approved pod reads the secret; the changed pod (the same image with one environment value changed, so another PCR17) is refused by KMS with an explicit Deny; the control pod (the same role, an ordinary pod, no attestation) can read the ciphertext, but `Decrypt` is refused with an explicit Deny.
- **The predicted PCR17 = the PCR17 in the attestation document of the running pod** (bit for bit), and the same input predicted again gives the same value.
- One attestation document can be used for any number of `Decrypt` calls within 5 minutes and is refused after that.
- A key policy without the service Deny is rejected by `lp/kp-verify.jq`.

**What it does not cover** (each point is explained below):
- **Without a verifier, a measurement is only a passive record** ([public docs]): the sandbox measures the policy into PCR17, but nothing inside or outside the sandbox compares it with an expected value; the loop is closed by an external verifier. So every KMS key that protects confidential data must carry a `kms:RecipientAttestation` condition (section 2.2).
- **The application process is outside the confidential boundary**: it can leak the plaintext through stdout, files or the network (sections 2.3 and 2.5).
- **The node (the parent instance) is not part of the trust boundary, but it controls resources**: it can stop, starve and drop packets of a sandbox, can get Pod Identity credentials for any pod on the node, can see logs, can see plaintext in shared storage, and can forge time, DNS and location metadata (section 1.2).
- **The pod specification and the Cedar policy are trusted inputs**: the feature is designed to run untrusted images, **not** to run untrusted pod specifications (section 2.1).
- A person who may approve a new PCR17 and change the key policy can act maliciously (section 2.2).

### 1.1 What a PCR is, and which ones this sample uses

A **PCR** (Platform Configuration Register) is a register of measurements that can only be extended and not rewritten. When the NSM in the sandbox issues an attestation document, it puts the measurements of the guest system image, of the issuer and of the policy into it ([public docs]). When KMS decrypts, it verifies the signature of the document, reads the PCRs and compares them with the conditions of the key policy (condition key `kms:RecipientAttestation:PCR<number>`, [public docs]).

| PCR | What it records | In this sample | In the key policy? |
|---|---|---|---|
| PCR0 | The guest system image | Changes with the guest image that AWS publishes ([measured] the value is in the document) | No: not used by this sample ([inferred] the system image is guarded indirectly by the issuer condition of PCR8) |
| **PCR8** | The certificate that signed the system image; `PCR8:ServiceName` is the service name in the certificate | `eks.amazonaws.com` ([measured]) | **Yes** (`kms:RecipientAttestation:PCR8:ServiceName`, an Allow condition + an explicit Deny): the attestation really comes from the Nitro Sandbox of EKS and not from another enclave |
| **PCR17** | The hash of the Cedar policy of the pod (SHA-384, 96 hexadecimal characters) | **Different for every specification**; predicted before deployment by `eks-nitro-sandbox-genpolicy`, equal to the run value bit for bit ([measured]) | **Yes** (one value per application, in the Allow condition and in the approved list of the explicit Deny): binds the pod to "the specification that we approved" |

In one sentence: **PCR8:ServiceName proves "this is a sandbox of EKS", PCR17 proves "the approved specification is what runs"**. The public guidance recommends using at least these two ([public docs]).

Points to know:
- **Any change of a field that the policy pins changes PCR17**: a new image digest, the value of an environment variable, args, mounts and so on ([measured]). So a new version = an update of the key policy; this step must be part of CI ("Rule" section of [onboarding-your-application.md](onboarding-your-application.md)).
- **The policy is generated from the final specification**, after all mutating webhooks; otherwise the policy refuses the pod ([public docs]).
- The genpolicy profile of this sample is a custom one (`infra/manifests/confidential-profile.yaml`), not the built-in `confidential`: the AWS sample repository explains that the policy generated by the built-in profile had attributes that the guest image of that time did not know, and the guest rejected the whole policy ([public docs], statement of the sample repository; [inferred] this sample did not start a pod with the built-in profile itself). The custom version pins fewer things: the "OCI hardening attributes", and it does not assert the state of the "encrypted ephemeral layer". **This means that the policy of this sample pins slightly less than the built-in profile** ([inferred] the effect is only two assertions fewer; the confidential runtime class itself still gives the pod an encrypted ephemeral layer, [public docs]). After the guest image is updated, change `GENPOLICY_PROFILE` back to `confidential` and test again.

### 1.2 Does the node have to be attested too?

**Short answer: in confidential mode the node is not inside the trust boundary and does not have to be attested.**

What the node does: through Firecracker it provides network, block storage and vsock to the sandbox as virtio devices (the sandbox and the node are two side-by-side VMs on the Nitro Hypervisor; the vCPUs and the memory of the sandbox come from the parent instance, and its life cycle and billing follow the parent instance; it is a first-level guest, not nested virtualization); it runs Firecracker and the shim; it provides Pod Identity, DNS, NTP and the log channel; it enforces network policies and security groups. **What it cannot do** ([public docs], guaranteed by the Nitro Hypervisor and the sandbox runtime together): read or write guest memory; read CPU registers; forge attestation documents or NSM measurements; decrypt encrypted image layers; in confidential mode read the writable container layer and emptyDir (they are on the encrypted overlay in the sandbox, and the authentication tags are in guest memory, so the node cannot roll back with a snapshot); read or write the NFS traffic from the sandbox to EFS.

What the node **can do** ([public docs]; so design your application with the assumption that it happens):

| Ability | What it means for you |
|---|---|
| Terminate sandboxes, starve CPU and memory, drop packets, damage storage | Denial of service cannot be removed technically. Design for termination at any time and for idempotent operations |
| Get Pod Identity credentials for any pod on the node | **Treat the permissions of a pod role as available to the node.** The pod roles of this sample have no identity policy, and their permissions come only from the key policy and the resource policy of the secret, so a node that gets the credentials can only read the ciphertext and **cannot decrypt** ([measured] the control pod with the same role and no attestation was refused at `Decrypt`) |
| See logs and the I/O of exec (when the policy allows it) | When you handle confidential data, deny `ReadLogs`, `Exec` and `WriteStdin` in the policy |
| See the contents of shared storage | An EBS volume is attached to the sandbox as a raw virtio-blk device that the node can read directly; the node can mount EFS directly with its own IAM identity. Encrypt at the application layer before you write |
| See or change unencrypted network traffic (including DNS); rewrite `/etc/hosts` | Use TLS everywhere and verify certificates; use DNS-over-TLS / DNS-over-HTTPS; use `127.0.0.1` and not `localhost` for communication inside the pod |
| Give a wrong time or wrong location metadata | Do not make security decisions from the wall clock; do not make security decisions from Region / Availability Zone metadata |
| Serve arbitrary content for the allowed paths | Treat it as untrusted configuration |
| Connect over vsock to a port that listens in the guest | Any root process on the node can connect; do not assume that a service is unreachable because it "has no network interface" |

**Attesting the node with NitroTPM is an optional defense in depth, not something the secrets in the sandbox need:**
- It can help **availability** (only nodes from an approved AMI join and carry sandboxes, which reduces failures caused by a modified node) and the **secrets that the node holds itself** (node role credentials, kubelet credentials, image-pull credentials);
- It **cannot** and does not need to protect the secrets in the sandbox: their protection comes from the hardware isolation of the sandbox and the check of PCR17 in KMS, and does not depend on whether the node is attested;
- [inferred] This is a judgement of the authors, based on the public security model that defines the node as not trusted; no experiment was made on "an attested node" and the secrets inside the sandbox.

### 1.3 Relation to the NitroTPM samples

The two approaches are **two sources of attestation**; they complement each other and do not replace each other:

| | Nitro Sandboxes (this sample) | NitroTPM (the companion samples for EC2 and EKS) |
|---|---|---|
| What is attested | The pod (this specification in the sandbox) | The node or instance (the image it booted) |
| Who signs the attestation document | The NSM in the sandbox | The NitroTPM of the instance |
| KMS condition keys | `kms:RecipientAttestation:PCR17`, `...:PCR8:ServiceName` | `kms:RecipientAttestation:NitroTPMPCR<number>` ([public docs]) |
| Trust boundary | The node is **outside** | The instance is **inside**; root on the instance is the boundary |

One KMS key is guarded by one of the two sources (the conditions of the key policy decide); both can exist in the same cluster: confidential pods on the sandbox node group use the sandbox key, workloads on a TPM node group use the TPM key. The scripts, the policies and the prefixes of the samples are independent of each other.

## 2. Risks and hardening in order of priority

| # | Risk | Priority | Status in this sample | Hardening for production |
|---|---|---|---|---|
| 2.1 | Who can write pod specifications (runtime classes `*-sandbox`) | **Highest** | The ops role of this sample has edit rights in the `<P>-*` namespaces, can create pods and read Secrets; the specification and the policy are trusted inputs | RBAC + admission control that limit who can use the sandbox runtime classes; review of specifications |
| 2.2 | The ops role and the key policy are a root of trust | **Highest** | Ops has `kms:PutKeyPolicy` (for tagged keys) and can remove the two Deny statements and add an Allow for itself | Separation of duties, two-person approval, SCP; a separate role for changing the key policy |
| 2.3 | Plaintext leaks through logs and exec | High | The demo profile allows reading logs; the confidential profile denies exec and stdin | Deny logs when you handle confidential data |
| 2.4 | What the node can do | High | See section 1.2 | Design for termination; least privilege on pod roles; TLS |
| 2.5 | Plaintext lands on EBS / EFS / CSI | High | The node can read it directly | Encrypt at the application layer first; do not use the Secrets Store CSI for confidential values |
| 2.6 | Network, DNS, time, trust anchors | Medium | The node can observe and change unencrypted traffic | TLS, DoT/DoH, trust anchors baked into the image, key ARN and not alias |
| 2.7 | The build chain (build host, genpolicy, Firecracker, AMI) | Medium | The build host decides "what is approved" | Power the build host only while building; signature checks; check the origin of Firecracker yourself |
| 2.8 | Accepted risks of the permission design | Medium | See 2.8 | See 2.8 |
| 2.9 | Audit | Medium | CloudTrail records by default, there is no alarm | Configure the alarms listed below |
| 2.10 | Availability | Medium | A node can DoS; there is a dependency on KMS and Secrets Manager; an attestation document lasts 5 minutes | Several nodes, retries, raise the limits and measure |

### 2.1 Who can write pod specifications (one of the most important)

**Why**: The Cedar policy is generated from the pod specification, and the image, command, environment variables, mounts and security settings in it are chosen by whoever writes the specification. A person who can submit specifications can let a pod run any image and read any mount; together with a role that can change the key policy, KMS can be made to let it pass. The public guidance is to limit with Kubernetes RBAC and admission control who can create or change pods that use the runtime classes `isolated-sandbox` and `confidential-sandbox`, and to treat submitting a specification as a privileged operation ([public docs]).

**Status**: The ops role gets the namespace-scoped `AmazonEKSEditPolicy` for the `<P>-*` namespaces through an EKS access entry ([measured] `can-i get secrets` is yes there and no cluster-wide), so ops can create pods in these namespaces; the (cluster) administrator can of course too. The key policy is the second gate: KMS does not let a specification pass whose PCR17 is not approved.

**Hardening**:
1. Use a ValidatingAdmissionPolicy or an admission controller that you already have: allow only given ServiceAccounts / pipeline identities to create pods with `runtimeClassName: confidential-sandbox`.
2. Give write permission in the application namespaces only to the pipeline identity; limit the edit permission of ops to test namespaces.
3. Review the specifications in a code repository, and use digests in image references.
4. Look regularly with `lp/biz/node-health.sh` for confidential pods without a policy annotation.

### 2.2 The key policy: the ops role and the administrator are a root of trust

**Why**: The guarantee "only an approved specification can decrypt" assumes that the key policy accepts only approved PCR17 values. Approving a new PCR17 is one `PutKeyPolicy` on the key (this is what `onboard.sh` does). So:
- Whoever controls the ops role can build an image with a backdoor, write its PCR17 into the approved list and so open the secret; or even remove the two Deny statements, add an Allow for itself and then decrypt. Such a change appears in CloudTrail, `lp/10-deploy.sh` and `onboard.sh` check with `lp/kp-verify.jq` before and after each write that the key policy is still "the gate", and `node-health.sh` and `onboard.sh --check` find a changed policy at any time, but this is **detection**, not **prevention**.
- The statement `KeyAdministration` of the key policy authorizes the account root, so an account administrator who is authorized by IAM can also change the policy.
- Ops has no `kms:Decrypt` and no `secretsmanager:GetSecretValue` ([measured] by simulation and by the run).

**Hardening**:
1. **Separate "approve a new PCR17" from "build"**: the build and genpolicy can be done by ops, but changing the key policy needs the approval of a second person and is executed by another role.
2. **SCP**: limit at the organization level that only given roles can run `kms:PutKeyPolicy`, `kms:CreateGrant`, `kms:ScheduleKeyDeletion` and `kms:DisableKey` on keys of `alias/nitrosbx-*`.
3. Also limit "encrypt" (`kms:Encrypt`): encryption needs no attestation, so whoever can encrypt and can write a secret `nitrosbx/*` can replace or roll back the ciphertext (the ciphertext is not bound to a version). Add a resource policy to the secret that limits who can `PutSecretValue`.
4. Alarms: see section 2.9.

### 2.3 Logs and exec

**Why**: The stdout / stderr of a sandbox flow through the log channel to `/var/log/pods/...` on the node ([measured] it is the same file as for an ordinary pod, written by containerd on the node), and everybody on the node who can read logs (a log collector DaemonSet, `kubectl logs`) can see what the application prints. The same holds for `exec` and `stdin`. The Cedar policy decides whether the node may take this data out ([public docs]).

**Status**: The profile of this sample denies exec and stdin and **allows logs**, because the demo pod is judged by a marker in the log (`attested-secret-ok bytes=... sha256=...`), and `onboard.sh` reads the log once. The application must print only lengths and hashes, never plaintext.

**Hardening**:
1. When you handle confidential data, change `logs` to `deny` in the profile (this sample sets it with the `logs:` field of `infra/manifests/confidential-profile.yaml`, which is one global file; a change applies to all policies that are generated afterwards; [inferred] the behavior after the change was not tested). Run the demo first (it is judged by the log), then change it.
2. After you deny logs, use an encrypted log channel of the application itself (TLS to your log system).
3. The application must not write plaintext into error messages on stderr.

### 2.4 What the node can do

See the table of section 1.2. For production:
- **Least privilege on pod roles**: the pod roles of this sample have no identity policy, and the permissions come only from the key policy and the resource policy of the secret; if you add other permissions (reading S3 and so on), be aware that the node can get these credentials.
- Design the application to be **terminated at any time** and to be idempotent after a restart.
- Do not make security decisions only from the wall clock of the guest (certificate validity, token validity and so on): the node controls the clock source of the guest and proxies NTP ([public docs]).

### 2.5 Plaintext on shared storage

- EFS: the node can mount the same file system with its own IAM identity; the EFS CSI uses a node-level identity and all pods on the node share one principal; the generated policy allows any file system ID by default, and in confidential mode you have to write a custom permit that pins `context.file_system_id` ([public docs]).
- EBS: the volume is attached to the sandbox as a raw block device that the node can read directly.
- The secrets that the Secrets Store CSI Driver transports are visible to the node ([public docs]). Encrypt confidential data at the application layer before you write it to disk, with a KMS key that is guarded by attestation. Storage was not tested in this sample ([inferred]).

### 2.6 Network, DNS, trust anchors

- Use TLS for all sensitive communication and verify certificates ([public docs]).
- DNS: the node can see queries and change responses; use DNS-over-TLS or DNS-over-HTTPS ([public docs]; [inferred] not tested in this sample).
- Trust anchors (a CA bundle, pinned certificates) must come from the **image** (the policy pins the image by digest); the contents of a ConfigMap, a Secret and a projected volume are controlled by the node ([public docs]).
- **KMS: use the key ARN, not the alias**: the sandbox derives the KMS endpoint from the ARN and ignores the Region metadata that the node gives ([public docs]). `onboard.sh` gives the pod `SBX_KMS_KEY_ARN`.
- IMDS opens only a few paths (`placement/*`, `services/*`), and AWS credentials go through Pod Identity ([public docs]).
- Network policies and security groups are enforced by the node, and a compromised workload in the sandbox cannot switch them off; this protects the node and the VPC ([public docs]).

### 2.7 The build chain

- **The build host decides "what is approved"**: genpolicy runs on the build host, and the PCR17 it predicts is written into the key policy. A compromised build host can approve a malicious specification. The build host is powered on only while building (the deploy script stops it after the build), nobody logs in to it, it is used only through SSM, and its inputs are subject to review.
- The build host verifies the `SHA256SUM.sig` of the genpolicy archive (the AWS public key) and checks that the sha256 of the shim in the signed manifest equals the shim installed in the AMI; when they differ no policy is generated ([measured]). The AWS AMI install script itself only checks the `.sha256` side file in the same bucket ([measured] by reading the script and by a run).
- **Firecracker is brought in through your ECR** (the `vendor` step; the build host does not reach GitHub): this sample only provides the property that "the bytes that you put in = the bytes that the build host installs" (the sha256 is carried through the ECR artifact and the AMI tags); whether the origin is trustworthy you have to check yourself with your own process (against the checksum on the upstream release page, or build from source).
- The AMI is not bit-for-bit reproducible (dnf packages and the bundle change); the AMI tags record the bundle date, the Firecracker version and sha256, and the sha256 prefix of the shim to make tracing possible (section 1 of `node-health.sh` checks them).

### 2.8 Accepted risks of the permission design

The full text is in `lp/policy/README.md`, section "The remaining `Resource: *` ... and the accepted risks". The main points:

- **Ops is the administrator of the key** (section 2.2).
- **The `AmazonEKSEditPolicy` lets the ops role read Kubernetes Secrets in the `<P>-*` namespaces** ([measured] `kubectl auth can-i get secrets -n <ns>` is yes). This sample does not use Kubernetes Secrets for confidential values, but do not put other sensitive Secrets in these namespaces.
- **The trust policy of `iam:CreateRole` is not restricted**: ops can create a `nitrosbx-pod-x` that trusts any principal; it is still capped by the permissions boundary and cannot have an identity policy (explicit Deny), and whoever gets it can do only what the key policy or the resource policy of the secret explicitly grants to this role name.
- **The `Resource: *` of `ReadRegional`**: list / Describe actions have no resource-level permission and can still read information of others in the Region (launch template contents, names of aliases and secrets, SSM command output); do not put secrets in user data in the same account.
- **Read-only access limited by name**, **overlapping prefixes** (when one prefix is the other plus `-xxx`), and **the eventual consistency of tag authorization** (the tags of a new key or role take a few seconds; the scripts retry only AccessDenied and log it).
- **One permission was not verified in a real run**: in the cleanup, deleting by principal the access entry of the node role (the untagged one that EKS creates itself for a managed node group) was checked only by simulation and the offline self-test. For `ec2:CreateImage` the resource types worked in the run ([measured]); which IAM action authorizes the ECR event `ListImageReferrers` is still [inferred] and has to be confirmed (the node can pull images because of the actions that the managed policy already has).
- **The administrator is a higher root of trust**: the policies that the administrator attaches to ops decide what ops can do.

### 2.9 Audit and alarms

- **CloudTrail, KMS**:
  - A successful attested `Decrypt` event carries the attestation information: `additionalEventData` has the module ID of the attestation document, PCR1/2/3/4/8/17 and `PCR8ServiceName`, and the identity is a Pod Identity session `eks-<cluster>-<pod>-<uuid>` ([measured]).
  - **A refused `Decrypt` (the changed pod, the control pod) is an `AccessDenied` event without any attestation / PCR information** (`requestParameters` is empty), so you cannot see which PCR was wrong ([measured]); the key ARN is in `errorMessage`. To find out "why was it refused", compare the policy annotation of the pod and the output of `node-health.sh`, not CloudTrail.
  - Every reuse of the same attestation document is an event of its own ([measured] all 400 were recorded).
  - Alarm on the high-risk operations: `PutKeyPolicy`, `CreateGrant`, `ScheduleKeyDeletion`, `DisableKey`, `DeleteAlias` on this key.
- **CloudTrail, Secrets Manager**: `PutSecretValue`, `PutResourcePolicy`, `DeleteSecret` on `nitrosbx/*`.
- **CloudTrail, EKS / IAM**: `UpdateAssumeRolePolicy`, `AttachRolePolicy`, `PutRolePolicy` on `nitrosbx-pod-*` roles (a pod role should have no identity policy); the creation of Pod Identity associations; changes of EKS access entries.
- **Kubernetes audit log** (has to be turned on): who created pods that use the sandbox runtime classes.
- **Run `lp/biz/node-health.sh` regularly**: when section 5 finds that the key policy is no longer "the gate", treat it as a security event.

This sample configures none of these alarms ([inferred]).

### 2.10 Availability

- A node can terminate sandboxes; the number of sandboxes on a node has an upper limit (5 times the vCPUs of the node, half for overcommit instance types, [public docs]).
- Dependencies: the application needs the KMS and Secrets Manager endpoints at start ([measured] when the pod could not reach these endpoints, the control pod reported "no answer from KMS"); create VPC endpoints for production.
- An attestation document expires after 5 minutes; a long-running service must fetch a new one regularly ([onboarding-your-application.md](onboarding-your-application.md)).
- The default rate limits are set by AWS and can be low for some workloads (log 2M, 1500 pps and so on), and the data path of a sandbox is not the same as that of an ordinary pod: **raise the limits before production and measure with your own load**; estimate capacity from your own traffic profile.
- Put key policy changes and pod releases into the same pipeline, to avoid a short refusal caused by "the new pod starts first and the key policy changes afterwards".

## 3. Checklist before production

- [ ] Kubernetes version 1.36 or newer (1.36 or 1.37; [public docs] the AWS script supports only these two minor versions)
- [ ] Network precondition: the ops machine reaches the cluster API endpoint on 443 (with a private endpoint the cluster security group allows the security group of the ops machine, [measured])
- [ ] Who can create pods with the `*-sandbox` runtime classes: RBAC / admission control limits it; the edit permission of ops does not cover production namespaces (2.1)
- [ ] The regeneration of the policy is in CI: a new image digest or a change of any pinned field leads to genpolicy after all mutating webhooks, then an update of the key policy, then apply ([onboarding-your-application.md](onboarding-your-application.md))
- [ ] The key policy has one Allow for every application (role + PCR17 + `PCR8:ServiceName`) and two explicit Deny statements for all principals; section 5 of `lp/biz/node-health.sh` is OK (2.2)
- [ ] The role that changes the key policy is separate from the role that builds; an SCP limits `PutKeyPolicy` / `CreateGrant` / `ScheduleKeyDeletion`; `kms:Encrypt` and the write permission on secrets are limited (2.2)
- [ ] For pods that handle confidential data: logs / exec / stdin are denied in the Cedar policy, and the application does not print plaintext (2.3)
- [ ] All external communication uses TLS with certificate verification; DNS uses DoT / DoH; trust anchors are in the image (2.6)
- [ ] Data written to EBS / EFS is encrypted at the application layer first; the Secrets Store CSI is not used for confidential values (2.5)
- [ ] The application uses the KMS **key ARN**, not the alias (2.6)
- [ ] Pod Identity roles have least privilege: no identity policy, or only permissions for which you explicitly accept "the node can get them" (2.4)
- [ ] The build host does not reach GitHub (use the `vendor` step, `FIRECRACKER_SOURCE=ecr`); the origin of the Firecracker archive was checked with your own process (2.7)
- [ ] The default rate limits (log, pps, bandwidth, conntrack, DNS) were raised for your own load and measured; requests are set; for SMT instance types CPU is requested in multiples of 2
- [ ] Leftovers of the trial phase are cleaned up: the demo pods, the demo key and secret, temporary security group rules, unused namespaces and access entries (`lp/90-cleanup.sh` checks service by service; a KMS key in PendingDeletion takes 7 days at least)
- [ ] The CloudTrail alarms of section 2.9 are configured; the Kubernetes audit log is on
- [ ] Accepted: the node can terminate sandboxes; the data path of a sandbox is not the same as that of an ordinary pod
