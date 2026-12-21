# Design: Nitro Sandboxes on Amazon EKS with a least-privilege deployment

> This is sample code for non-production use and for learning. It shows a pattern; it is not a hardened product.
> This document applies to an existing Amazon EKS cluster with Kubernetes 1.36 or later in which you want a secret to be handed only to an approved pod specification. It relies only on public AWS documentation (the Amazon EKS User Guide and the Amazon EC2 User Guide pages about Nitro Sandboxes) and on the measurements of this sample.
> Evidence tags: **[measured]** = observed in a test run in a test account; **[public docs]** = taken from the public documentation; **[inferred]** = reasoning that was not tested.
> All measurements come from one account, one Region (`ap-northeast-1`) and one cluster. See [test-results.md](test-results.md). The diagrams are also in [diagrams-mermaid.md](diagrams-mermaid.md). How to onboard an application, how to check health, and what to harden before production are in [onboarding-your-application.md](onboarding-your-application.md), [node-health-check.md](node-health-check.md) and [security-and-hardening.md](security-and-hardening.md); this document records the architecture and the decisions.

**How this document came about.** It describes what was built and run. The basis is three things: (1) a first phase in which an administrator explored by hand in a test account: baking an AMI, running the confidential example of the AWS sample repository, and measuring attestation reuse, KMS latency, the limits and the VPC CNI custom networking; (2) writing it as scripts and least-privilege policies, with offline unit tests and IAM simulation; (3) one complete run from zero with an **ops role that has only the policies of this sample** (deploy, onboard an application, clean up, independent check that nothing is left). The run exposed 4 gaps in permissions or design and 4 script defects, all fixed. Every [measured] tag comes from one of these runs; what was not run is tagged [inferred] and listed in "Not tested".

## What a Nitro Sandbox is, and the two modes

[public docs] A Nitro Sandbox is a pod that runs in its own lightweight virtual machine (a Firecracker microVM driven by a shim on the node). The sandbox is a first-level guest that runs **alongside** its parent instance on the Nitro Hypervisor. It is not nested virtualization, and the node does not run the sandbox inside itself: the node (the parent instance) and the sandbox are two side-by-side VMs. The vCPUs and the memory of the sandbox come from the parent instance (the memory from a pool that is reserved when the parent instance starts), and its life cycle and its billing follow the parent instance. The node provides network, block storage and vsock to the sandbox through Firecracker as virtio devices.

| | Isolated mode (`isolated-sandbox`) | Confidential mode (`confidential-sandbox`) |
|---|---|---|
| Trust in the parent instance (the node) | The parent instance is trusted | The parent instance is **not trusted** |
| What it adds | A separate VM per pod, so pods on one node do not share a kernel | A Cedar policy that pins the container fields (image digest, arguments, environment, mounts, security settings), `exec` denied by default, and a Nitro attestation document that carries the measurement of the policy |
| Cedar policy | Applies | Applies |

This sample runs the application and the demo in the confidential mode; the administrator creates both RuntimeClasses (`lp/admin/cluster-prepare.sh`). The rest of this document is about the confidential mode.

## Goals and non-goals

**Goal**: on an Amazon EKS cluster that you already have, with an ops machine of your own (SSM only, no Internet), a repeatable, reversible and cleanable path that makes "the secret goes only to an approved pod specification" real:

| Goal | Done by | Evidence |
|---|---|---|
| Nodes with the Nitro Sandboxes runtime, without changing the AWS install script | steps `ami`, `nodegroup` | [measured] the AWS script exited with 0, the node advertised sandbox capacity |
| The build host that bakes the AMI does not reach GitHub, and the sample has no S3 bucket of its own | step `vendor`: Firecracker travels through your own ECR | [measured] Firecracker was fetched from ECR, the AWS script exited with 0, GitHub did not have to be allowed on the build host |
| The ops role has least privilege and cannot get the plaintext | three managed policies + a permissions boundary | [measured] 0 AccessDenied in the deploy phase; the rest by IAM simulation [inferred] |
| The KMS key denies every decryption from its birth; only an approved pod specification can decrypt | steps `kms-key`, `policy` | [measured] approved succeeded; changed and control were explicitly denied |
| An application is onboarded with one command | `lp/biz/onboard.sh` | [measured] a second application was onboarded, `--check` passed |
| Can be run again, resumed, and cleaned up | state probing + `lp/90-cleanup.sh` | [measured] the second run skipped all 15 steps; the independent check after the cleanup found nothing left |
| Read-only health check | `lp/biz/node-health.sh` | [measured] run read-only on a node group scaled 0 to 1 to 0; the lines about confidential pods were checked only by the offline self-test |

**What it enforces** is narrow: KMS gives the plaintext only to a pod for which all four conditions hold: it runs in a Nitro Sandbox that EKS issues the system image for (`PCR8:ServiceName`); the hash of its Cedar policy (`PCR17`) is on the approved list; the caller is the pod role of that application; and the call carries an attestation document signed by the NSM. How to say it to others is in [security-and-hardening.md](security-and-hardening.md).

**Non-goals** (written down because they are the easiest to mistake for "solved"):

1. **It does not prove that the application code is correct.** PCR17 proves that the approved specification runs. When an approved image has a vulnerability or a backdoor, KMS still lets it pass; when the application is exploited remotely, the attacker is the application.
2. **It does not protect data from the workload itself.** The workload in the guest is outside the confidential boundary and can write the plaintext to stdout, EFS or EBS, or send it to an endpoint of an attacker [public docs]. Auditing the image, the application code and the extensions that are loaded at run time is your responsibility.
3. **It does not prevent denial of service.** The node can terminate sandboxes at any time, starve them or drop packets, and no technical measure prevents it [public docs].
4. **It does not run untrusted pod specifications.** The feature is designed to run untrusted **images**; the specification and the Cedar policy generated from it are trusted inputs [public docs]. Who may write a specification is a matter of RBAC and admission control, which this sample does not configure.
5. **It does not replace NitroTPM.** This sample does not attest the node; see "Relation to the NitroTPM samples".
6. **It does not cover GPUs and device passthrough** (Firecracker does not support them, [public docs], limits page).
7. **It does not deploy or test image encryption, signature verification, EBS and EFS** (the product supports them, [public docs]).
8. **It has no preventive control over key policy changes.** Ops can change the key policy; this sample only detects it (see "Threat model").
9. **It is not a high-availability design**: no multi-Region, no multi-cluster, no EKS Auto Mode (the public documentation has its own limits page), no SLA.

## Architecture

### Component diagram

Cylinders are AWS managed services. The "ops machine" and the "build host" talk only through SSM. The nodes of the "node group" start from the "node AMI"; a sandbox pod runs in a Firecracker microVM next to the node's own workloads.

```mermaid
---
title: Figure 1 Components (Nitro Sandboxes on EKS)
---
flowchart LR
  ops["ops machine<br/>lp scripts"]
  bld["build host<br/>genpolicy"]
  ecr[("ECR<br/>images, Firecracker")]
  ami["node AMI<br/>sandbox runtime"]
  ng["node group<br/>managed nodes"]
  pod["sandbox pod<br/>application container"]
  pid["Pod Identity<br/>role credentials"]
  kms["KMS key<br/>attestation gate"]
  sm[("Secrets Manager<br/>ciphertext")]
  ops -->|"SSM commands"| bld
  ops -->|"create node group"| ng
  ops -->|"change key policy"| kms
  ops -->|"encrypt, then store"| sm
  bld -->|"fetch artifact, push image"| ecr
  bld -->|"bake AMI"| ami
  ami -->|"boots"| ng
  ng -->|"runs"| pod
  ecr -->|"pull image"| pod
  pid -->|"temporary credentials"| pod
  pod -->|"read ciphertext"| sm
  pod -->|"Decrypt with attestation"| kms
```

### What each component is for

| Component | Created by | What problem it solves, and why it is used |
|---|---|---|
| ops machine | you (existing) | The entry point of the deployer. It works over SSM only, with no docker and no Internet: the heavy work is done on the build host |
| build host | step `builder` | The AWS script has to run on the EKS-optimized AL2023; genpolicy exists only for Linux; the image has to be built for amd64. It is stopped after the build and has no inbound access |
| node AMI | step `ami` | Gives the node the sandbox runtime: shim, Firecracker, cri-proxy, guest image, kubelet label. The AMI is not bit-for-bit reproducible, so tags record the origin (note 1) |
| launch template + managed node group | step `nodegroup` | The custom AMI and `EnclaveOptions` are given through the launch template; a managed node group lets EKS manage the rolling, so no Auto Scaling permission is needed |
| node role | step `node-role` | Three managed policies intersected with the boundary; no KMS and no Secrets Manager permission |
| RuntimeClass `isolated-sandbox`, `confidential-sandbox` | administrator | Select the sandbox runtime; a fixed memory overhead (256Mi, 512Mi) and 1 extended resource `eks.amazonaws.com/nitro-sandbox`; `nodeSelector` sends the pod to a sandbox node. Cluster-scoped objects; ops has read-only access |
| sandbox pod: Firecracker microVM + shim + guest agent | the node, when the pod is created | One separate VM per pod: its own kernel, an NSM device, an encrypted overlay; the guest agent decides by the Cedar policy which operations are allowed |
| Cedar policy and the annotation `sandbox.amazonaws.com/policy` | genpolicy on the build host | Turns the pod specification into something that can be measured: the hash of the policy is PCR17, and the annotation cannot be changed after creation |
| KMS key | step `kms-key` | The attestation gate: PCR17, PCR8:ServiceName and the role are conditions of the key policy, and KMS verifies the attestation document. Without it a measurement is only passively recorded [public docs] |
| Ciphertext in Secrets Manager | step `secret`, `onboard.sh` | Stores the encrypted ciphertext. The ciphertext is not sensitive and cannot be opened without attestation; the resource policy lets only the pod role of the application call `GetSecretValue` |
| ECR repository `<P>-demo`, the Firecracker OCI artifact | steps `ecr-repo`, `vendor` | One repository holds the demo image, the application images and the Firecracker archive: no egress to GitHub and no bucket of our own; the sha256 is carried through the ECR artifact and the AMI tags |
| Pod Identity association + pod role | `pod-identity`, `onboard.sh` | IMDS in a sandbox does not give AWS credentials [public docs], so Pod Identity is used. The role has **zero identity policies**: a node that gets the credentials still cannot open the ciphertext |
| Cluster RBAC | administrator (`cluster-prepare.sh`) | The access entry of ops: `AmazonEKSEditPolicy` limited to the `<P>-*` namespaces + the read-only ClusterRole `<P>-ops-read`. It is not ClusterAdmin |
| Permissions boundary `<P>-boundary`, the three ops policies | administrator (once) | Lets ops create roles itself without exceeding its rights: every created role is capped by the boundary, which ops cannot change |
| `.state/state.env` | ops machine | Records the AMI, PCR17 and the policy fingerprint, so that each step probes the real state first and then decides |

Note 1: AMI tags `SbxBundle` (`<patch version>_<bundle date>`), `SbxFirecracker`, `SbxFcSha256`, `SbxRuntime` (sha256 prefix of the shim); `node-health.sh` uses them to check the AMI that the nodes really use.

### One read of a secret with attestation

The data flow on the application side [measured with the demo image]: the application generates an ephemeral RSA key pair in the guest, asks the NSM for an attestation document that carries the ephemeral public key, reads the ciphertext with the Pod Identity credentials, and calls KMS `Decrypt` with the attestation document; KMS checks the conditions of the key policy, encrypts the plaintext to the ephemeral public key of the document, and the application opens it with the ephemeral private key.

```mermaid
---
title: Figure 2 One read of a secret with attestation
---
sequenceDiagram
  autonumber
  participant app as application in the sandbox
  participant nsm as NSM device
  participant sm as Secrets Manager
  participant kms as KMS
  app->>app: generate an ephemeral RSA key pair
  app->>nsm: ask for attestation (with the ephemeral public key)
  nsm-->>app: attestation document (PCR8, PCR17)
  app->>sm: GetSecretValue (Pod Identity credentials)
  sm-->>app: ciphertext envelope
  app->>kms: Decrypt (Recipient = attestation document)
  kms->>kms: check PCR17 and the PCR8 service name
  alt conditions not met
    kms-->>app: AccessDenied
  end
  kms-->>app: CiphertextForRecipient
  app->>app: open it with the ephemeral private key
```

**In this flow the node only forwards bytes**: the attestation document is signed by the NSM in the guest, and the plaintext exists only inside `CiphertextForRecipient`, which is encrypted to the ephemeral public key [public docs].

## Chain of trust and trust boundary

### Hop by hop: what each link trusts

| Link | What it trusts | Basis |
|---|---|---|
| Nitro Hypervisor | The node cannot read guest memory and registers | [public docs] |
| NSM | Issues the attestation document in the guest; the node cannot forge it | [public docs]; [measured] the document has PCR0, 1 to 6, 8 and 17 |
| PCR8 | The certificate that signed the system image; `PCR8:ServiceName` is taken from the certificate, value `eks.amazonaws.com` | [public docs]; [measured] the value in a real document |
| PCR17 | The SHA-384 of the Cedar policy, which pins the image digest, args, environment variables, mounts and security settings | [public docs]; [measured] predicted value = running value |
| KMS | Verifies the signature of the attestation document, then applies the conditions of the key policy | [public docs]; [measured] approved / changed / control |
| Pod Identity role | Only the "who may call" half; zero identity policies | [measured] |

The last link of the chain is KMS, not the sandbox and not the node: the sandbox only measures honestly, and **KMS verifies outside the boundary** ([public docs]: without an external verifier a measurement is only a passive record).

### Root of trust: who decides "what is approved"

These roles and machines are not protected by the pod, but they decide what is approved:

| Who | What they decide | How this sample limits it |
|---|---|---|
| Build host and genpolicy | Which PCR17 is predicted | Powered on only while building; the genpolicy archive is signature-checked; the sha256 of the shim is compared |
| The ops role | Which PCR17 is written into the key policy | Cannot Decrypt; the policy is checked with `kp-verify.jq` before and after each write; changes stay in CloudTrail (detection, not prevention) |
| The administrator | The policies attached to ops, the access entry | A one-time action with scripts and rendered policies that can be audited |
| Whoever can write a pod specification | Image, environment variables, mounts | A trusted input; RBAC and admission control are needed (this sample does not configure them) |

### Why the node is not in the trust boundary

In confidential mode **the node is not inside the trust boundary, so it does not have to be attested**. The node (the parent instance) and the sandbox are two side-by-side VMs on the Nitro Hypervisor (see above); the node gives the sandbox network, block storage and vsock as virtio devices through Firecracker and forwards the services that the sandbox needs, but it does not see what is inside the sandbox [public docs, Amazon EC2 User Guide]:

- **The node provides**: virtio network, block storage and vsock through Firecracker; it runs Firecracker and the shim; Pod Identity credentials, DNS, NTP; the log channel; the enforcement of network policies and security groups.
- **The node can do** ([public docs]; so design the application with the assumption that it happens): terminate, starve, drop packets and damage storage (DoS); get Pod Identity credentials for any pod on the node; see logs and the I/O of exec when the policy allows them; read and write the raw block device of EBS and mount EFS with its own IAM identity; watch or change unencrypted network traffic, including DNS, and rewrite `/etc/hosts`; give a wrong time and wrong Region and Availability Zone metadata; serve arbitrary content for the allowed paths; connect over vsock to a port that listens in the guest.
- **The node cannot do** ([public docs]; guaranteed by the Nitro Hypervisor and the sandbox runtime together): read or write guest memory; read CPU registers; forge attestation documents and NSM measurements; decrypt encrypted image layers; in confidential mode read the writable container layer and emptyDir (they are on the encrypted overlay in the sandbox, and the authentication tags are in guest memory, so the node cannot roll back with an old snapshot); read or write the NFS traffic between the sandbox and EFS.

[measured] Of the "node can do" group only the most important point was tested: the control pod uses the same pod role without attestation, can read the ciphertext, and `Decrypt` is explicitly denied; that is, "a node that gets the Pod Identity credentials still cannot decrypt". The "node cannot do" group comes from the AWS guarantees; it was not attacked, and it cannot be attacked from your account.

```mermaid
---
title: Figure 3 Trust boundary
---
flowchart TD
  subgraph NODE["node (parent instance): outside the trust boundary"]
    prov["provides<br/>virtio network and block storage<br/>Firecracker, shim<br/>Pod Identity, DNS, NTP"]
    can["can do<br/>terminate, starve, drop packets<br/>get Pod Identity credentials<br/>read logs, EBS, EFS<br/>change DNS, time, metadata"]
  end
  subgraph SBX["Nitro Sandbox (guest)"]
    cannot["node cannot<br/>read memory and registers<br/>forge attestation documents<br/>read the encrypted overlay"]
    app["application container<br/>still outside the confidential boundary<br/>can leak plaintext itself"]
  end
  kms["KMS<br/>verifies the attestation outside the boundary"]
  NODE -->|"Firecracker creates the sandbox<br/>side-by-side VM, virtio only"| SBX
  SBX -->|"Decrypt with attestation"| kms
```

### Two premises that are easy to forget

1. **The application process is itself outside the confidential boundary.** It can leak the plaintext through stdout, files or the network [public docs]. The profile of this sample sets exec and stdin to deny and **logs to allow** (the demo decides PASS by a marker in the log, and `onboard.sh` also reads the log once), so the application should print only lengths and hashes. When you handle confidential data, set logs to deny as well ([inferred]: the behavior after that change was not tested).
2. **Without a KMS verifier an attestation is passive.** So every key that protects confidential data must carry a `kms:RecipientAttestation` condition; `kp-verify.jq` of this sample exists to make this machine-checkable.

## Threat model

The table has only the conclusions; the details of each row are in the note with the same number below the table. Evidence column: [measured], [public docs], [inferred].

| # | What the attacker does | Result in this design | Evidence |
|---|---|---|---|
| T1 | The root of the node is compromised | Cannot read the plaintext; can do DoS, take pod credentials, see logs | [public docs] [measured] |
| T2 | Ops credentials are stolen | Cannot Decrypt and cannot read the secret; can change the key policy (T6) | [measured] |
| T3 | The image or the pod specification is changed | PCR17 changes, KMS explicitly denies | [measured] |
| T4 | The same pod role, without attestation | Can read the ciphertext; `Decrypt` is explicitly denied | [measured] |
| T5 | Someone with kubectl rights writes a pod specification | A changed specification does not get the key; but any sandbox pod can be created | [public docs] [measured] |
| T6 | Someone changes the KMS key policy | Accepted risk: detected only, not prevented | [measured] [inferred] |
| T7 | Replay of an old attestation document | Reusable for 300 seconds; the real gate is the key policy | [measured] |
| T8 | An approved image contains malicious code | It is isolated in the sandbox; but the data it handles is its own | [public docs] |
| T9 | Plaintext is written to EBS or EFS | The node can read it | [public docs] |
| T10 | Plaintext is printed to the log | The node can read it when logs are allowed | [measured] [public docs] |
| T11 | The node takes Pod Identity credentials | Zero identity policies; they can only read the ciphertext | [measured] |
| T12 | The build host is compromised | The PCR17 of a malicious specification can be predicted and approved | [inferred] |
| T13 | The ciphertext in Secrets Manager is replaced or rolled back | Encryption needs no attestation | [inferred] |
| T14 | Time, DNS and Region metadata are forged | Do not make security decisions from them | [public docs] |

**Notes**:

1. **T1**: The node cannot read guest memory and registers, cannot forge attestation documents, and in confidential mode cannot read the encrypted overlay ([public docs]). What it can do is in "Why the node is not in the trust boundary". [measured] Only "a node that gets the credentials still cannot decrypt" could be verified, which is T4.
2. **T2**: The IAM policies of ops contain no `kms:Decrypt`, no `secretsmanager:GetSecretValue` and no `ecr:GetAuthorizationToken` (the image build and push are done on the build host with the role of the build host). [measured] `00-env-check.sh` makes 8 `SimulateCustomPolicy` probes with the real ops role; Decrypt and GetSecretValue are implicitDeny; the deployment run had 0 AccessDenied, which shows that the deployment does not need them. But ops can `PutKeyPolicy` (T6), and it can read Kubernetes Secrets in the `<P>-*` namespaces ([measured] `can-i get secrets` is yes there and no cluster-wide).
3. **T3**: [measured] The changed pod is the same image as approved, only `DEMO_VARIANT` differs, and the predicted PCR17 differs; KMS explicitly denies. The denied event in CloudTrail has **no** PCR information; to investigate, compare with the policy annotation of the pod.
4. **T4**: [measured] The control pod uses the same pod role, is an ordinary pod and has no NSM; it can read the ciphertext, and `Decrypt` is explicitly denied. Without attestation the condition keys do not exist, `StringNotEqualsIgnoreCase` is true and the Deny applies ([public docs], IAM semantics).
5. **T5**: A person who can create pods in a `<P>-*` namespace can start any image, but the PCR17 of their specification differs from the approved one, so they do not get the key; when they copy the approved specification exactly, they get a legitimate pod. **This layer is RBAC and admission control, which this sample does not configure.** The `AmazonEKSEditPolicy` of ops can read the Secrets of these namespaces, so do not put other sensitive Secrets in them.
6. **T6**: Ops has `kms:PutKeyPolicy` (only for tagged keys). In theory it can approve the PCR17 of a backdoored image, or even remove the two Deny statements and add an Allow for itself. The mitigation is detection only: the deployment and `onboard.sh` check with `lp/kp-verify.jq` before and after each write, `onboard.sh --check` and `node-health.sh` verify at any time ([measured] a copy without the service Deny was rejected), and the change stays in CloudTrail. [inferred] This sample configures no alarm rule; prevention needs separation of duties, an SCP and two-person approval.
7. **T7**: [measured] One attestation document works for any number of `Decrypt` calls within 300 seconds (400 calls all succeeded); it was refused at 299.8 seconds and still accepted at 298.8 seconds (the timing uses the NSM timestamp in the document); there is no nonce, so **freshness is not the gate**. A stolen document is not enough either: the response is encrypted to the ephemeral public key in the document ([public docs]), and the credentials of the pod role are also needed.
8. **T8**: The sandbox locks an untrusted image in; it cannot reach the node and other pods ([public docs]); but approving an image means letting it handle the data, and the sandbox does not judge whether the image is trustworthy.
9. **T9**: EBS is attached to the sandbox as a raw virtio-blk device that the node can read; the node can mount EFS with its own IAM identity ([public docs]). Encrypt at the application layer before writing. [inferred] Storage was not tested in this sample.
10. **T10**: [measured] The stdout of a sandbox lands on the node in the same `/var/log/pods/.../0.log` as for an ordinary pod, and a log collector DaemonSet reads it as usual. The profile of this sample allows logs because the demo decides by a marker in the log.
11. **T11**: The node can mint Pod Identity credentials for any pod on the node ([public docs]). The pod roles of this sample have no identity policy, so whoever gets the credentials can read the ciphertext but cannot decrypt it ([measured], that is T4). When you add other permissions to a pod role, these permissions are available to the node.
12. **T12**: The PCR17 that genpolicy predicts on the build host is written into the key policy, so it decides "what is approved". The build host is powered on only while building, has no inbound access and is used only through SSM; the genpolicy archive is signature-checked, and the sha256 of the shim is compared with the one in the AMI ([measured]). For Firecracker the sample only provides the property "the bytes put into ECR = the bytes installed into the AMI"; you have to check the origin yourself.
13. **T13**: `kms:Encrypt` needs no attestation, so whoever can encrypt and can write the secret can replace or roll back the ciphertext; the ciphertext is not bound to a version. Mitigation: a secret resource policy that limits `PutSecretValue`, and an alarm ([inferred], not tested).
14. **T14**: The node controls the clock source of the guest and proxies NTP, and the Region and Availability Zone metadata also come from the node ([public docs]). KMS uses the key ARN, not the alias, and the sandbox derives the endpoint from the ARN; `onboard.sh` gives the pod `SBX_KMS_KEY_ARN`.

## The KMS key policy, statement by statement

### The statements

The policy at key creation comes from the template `infra/manifests/kms-key-policy.json`. Its shape is taken from the confidential example of the AWS sample repository ([public docs]) with one change: the PCR17 Deny accepts a **list**, so that the demo and several applications can share one key.

| Sid | Effect | Principal | What it does |
|---|---|---|---|
| `KeyAdministration` | Allow | account root | 17 administration actions, **no** Decrypt and no ReEncryptFrom |
| `BuildTimeEncrypt` | Allow | account root | `kms:Encrypt`, encrypts the secret at build time, needs no attestation |
| `DenyUnlessThePolicyMeasurementMatches` | Deny | `*` | Denies when PCR17 is not on the approved list |
| `DenyUnlessTheAttestationComesFromAnEKSSandbox` | Deny | `*` | Denies when the service name is not `eks.amazonaws.com` |
| `AttestedDecrypt<App>` | Allow | the pod role of that application | `kms:Decrypt`; PCR17 and the service name must both be equal |

### Shape

This is the shape, shortened (placeholders stand for the account and for PCR17; in a real policy there is one `AttestedDecrypt<App>` per application, and a PCR17 is 96 hexadecimal characters):

```json
{
  "Version": "2012-10-17",
  "Id": "nitro-sandbox-attestation-gate",
  "Statement": [
    { "Sid": "KeyAdministration", "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::<ACCOUNT_ID>:root" },
      "Action": [ "kms:DescribeKey", "kms:GetKeyPolicy", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion" ],
      "Resource": "*" },
    { "Sid": "BuildTimeEncrypt", "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::<ACCOUNT_ID>:root" },
      "Action": "kms:Encrypt", "Resource": "*" },
    { "Sid": "DenyUnlessThePolicyMeasurementMatches", "Effect": "Deny",
      "Principal": "*", "Action": [ "kms:Decrypt", "kms:ReEncryptFrom" ], "Resource": "*",
      "Condition": { "StringNotEqualsIgnoreCase": {
        "kms:RecipientAttestation:PCR17": [ "<PCR17 of app A>", "<PCR17 of app B>" ] } } },
    { "Sid": "DenyUnlessTheAttestationComesFromAnEKSSandbox", "Effect": "Deny",
      "Principal": "*", "Action": [ "kms:Decrypt", "kms:ReEncryptFrom" ], "Resource": "*",
      "Condition": { "StringNotEqualsIgnoreCase": {
        "kms:RecipientAttestation:PCR8:ServiceName": "eks.amazonaws.com" } } },
    { "Sid": "AttestedDecryptAppA", "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::<ACCOUNT_ID>:role/<P>-pod-appa" },
      "Action": "kms:Decrypt", "Resource": "*",
      "Condition": { "StringEqualsIgnoreCase": {
        "kms:RecipientAttestation:PCR8:ServiceName": "eks.amazonaws.com",
        "kms:RecipientAttestation:PCR17": "<PCR17 of app A>" } } }
  ]
}
```

The next figure draws the same thing as a decision structure: when any Deny matches, the request is refused; when neither Deny matches, an Allow of that application is still needed.

```mermaid
---
title: Figure 4 Decision structure of the key policy
---
flowchart TD
  req["Decrypt request<br/>pod role + NSM attestation"]
  subgraph POL["KMS key policy"]
    d1["Deny 1, all principals<br/>PCR17 is not<br/>on the approved list"]
    d2["Deny 2, all principals<br/>service name is not<br/>eks.amazonaws.com"]
    a1["Allow: role of app A<br/>PCR17 equals the value of A<br/>and the service name is equal"]
    a2["Allow: role of app B<br/>PCR17 equals the value of B<br/>and the service name is equal"]
    adm["KeyAdministration, BuildTimeEncrypt<br/>account root, no Decrypt"]
  end
  no["Refused<br/>a Deny matches<br/>or no matching Allow"]
  ok["Allowed<br/>plaintext is encrypted to<br/>the ephemeral public key of the document"]
  req --> POL
  POL --> no
  POL --> ok
```

### Explanation

1. **`KeyAdministration`**: Without the account root the key could be locked out ([public docs]); the price is that an IAM-authorized administrator can change the policy (see T6). The actions are **listed one by one** and `kms:*` is not used: `kms:Decrypt` is not among them, and the scope in which the root statement lets IAM policies work is exactly the listed actions, so no IAM identity policy alone can grant Decrypt ([public docs], KMS authorization model); `kms:ReEncryptFrom` is not among them either (see item 4).
2. **`BuildTimeEncrypt`**: Encryption needs no attestation. Ops uses it to wrap the ciphertext and cannot read it back because it has no `kms:Decrypt`. The price is T13.
3. **`AttestedDecrypt<App>`**: The principal is one concrete pod role; the conditions need `PCR17` equal to the predicted value **and** `PCR8:ServiceName` equal to `eks.amazonaws.com`; the only action is `kms:Decrypt`, without `ReEncrypt*`, `CreateGrant` and `GenerateDataKey*`: the pod only has to decrypt, and the encryption is done by ops at build time with `kms:Encrypt`. There is exactly one per application; the Sid is `AttestedDecrypt` plus the application name (without `-`, first letter capital).
4. **`DenyUnlessThePolicyMeasurementMatches`**: `Principal: *` + `StringNotEqualsIgnoreCase` applies to **all principals** (including account administrators); the list is the union of the PCR17 values of all `AttestedDecrypt<App>`, and several values are an OR. `kms:ReEncryptFrom` is in the Action list because a ReEncrypt cannot carry an attestation document, and otherwise the ciphertext could be moved under a key that has no attestation condition ([public docs]; the companion EC2 sample tested that ReEncrypt is explicitly denied [measured there]; this sample uses the same wording and [inferred] did not test it separately in a sandbox).
5. **`DenyUnlessTheAttestationComesFromAnEKSSandbox`**: Pins "from a sandbox that EKS issues" on its own, so that a document from another enclave is refused even if its PCR17 happens to be the same. The public guidance recommends using at least PCR8:ServiceName and PCR17 ([public docs]).
6. **Why two Deny statements when the Allow already has conditions**: The Deny statements guard against "another Allow": when someone adds another `kms:Decrypt` Allow, or a principal gets broad rights, they cannot get around an explicit Deny. For this reason `kp-verify.jq` requires that, apart from `AttestedDecrypt*`, no Allow can reach `kms:Decrypt` / `ReEncryptFrom` / `CreateGrant`, and the matching is glob-aware (`kms:De*` and `kms:*crypt` count as well).

### Why it is written and changed this way

- **Born denied** (step `kms-key`): the key is created with a policy at once: the template without any `AttestedDecrypt*`, and a PCR17 list of only 96 zeros (`kp_born`); the default policy is not tightened afterwards, so there is no window. [measured] After creation the run verified at once that the gate is closed.
- **Read-change-write, no overwrite** (`kp_rmw`): one key is shared by several applications. Each time the live policy is read, only the Allow of **this application** is added or replaced, and the Deny list is recomputed as the PCR17 values of all `AttestedDecrypt*`. Before the write the result is checked to still be the gate (when the live policy has an Allow that the script does not know and that can reach the decryption, the write is refused); after the write the policy is read again and checked, and the new measurement must really be in it; when nothing changed, nothing is written. There is no lock, so two people who run `onboard.sh` at the same time can overwrite each other ([inferred], not tested).
- **`Principal.AWS` is a string, not nested**: [measured] a defect found in the run: the first version of `kp_born` produced `{"AWS": {"AWS": "arn:...:root"}}` and `CreateKey` returned `MalformedPolicyDocumentException`; the offline test had not checked the shape of Principal. It is fixed and a self-test was added.
- **A role that was just created makes `PutKeyPolicy` return `invalid principals`**: KMS cannot see a role that was just created for a short time ([measured] in the first phase: 1 of 5 `PutKeyPolicy` calls and 2 of 4 `CreateKey` calls failed). `kp_put` retries only this one error (12 times x 5 seconds, logged); AccessDenied (eventual consistency of the tag authorization of a new key) is retried 5 times x 6 seconds; every other error stops the script. When a write falls into the propagation of the role, KMS stores the unique ID of the role and not the ARN, so `kp-verify.jq` also accepts the role ID that the caller passes in.
- **Key ARN, not alias**: an alias has no Region information, and the sandbox derives the KMS endpoint from the ARN ([public docs]). The alias `alias/<P>-sbx` is used only by ops to find the key.
- **The check is independent**: `node-health.sh` and `onboard.sh --check` call the same `kp-verify.jq` and do not rely on "I wrote it a moment ago".

## PCR semantics

| PCR | What it records | How this sample uses it |
|---|---|---|
| PCR0 | The guest system image | In the attestation document ([measured]); the key policy does not compare it; it changes with the guest image that AWS publishes |
| PCR8 | The certificate that signed the system image; `PCR8:ServiceName` is the service name in the certificate | **Used**: an Allow condition + an explicit Deny, value `eks.amazonaws.com` ([measured]) |
| PCR17 | The hash of the Cedar policy of the pod (SHA-384, 96 hexadecimal characters) | **Used**: one value per application, in the Allow condition and in the approved list of the explicit Deny |

The attestation document also has PCR1 to 6 ([measured] that they exist); this sample does not use them and does not interpret them ([inferred]).

**Predicted value = running value.** [measured] In the first phase the PCR17 that `eks-nitro-sandbox-genpolicy` predicted before the deployment was bit-for-bit equal to the PCR17 in the NSM document of the running pod. [measured] In the run, both the approved demo pod and the later onboarded `app1` decrypted thanks to this (the Allow condition needs equality). [measured] The same input predicted twice gives the same value (after a failure in the run it was retried, and both predictions were equal).

**What changes PCR17.** Every field that the policy pins: image digest, args, the values of environment variables, mounts, capabilities, security settings, working directory, host name and so on (see the profile), and the environment variables and projected volumes that the Pod Identity webhook injects (so genpolicy must be run with `--with-pod-identity`), and the `KUBERNETES_*` variables that the kubelet injects. [measured] The same image with only one environment value changed has another PCR17; the demo generates a new random secret at each setup and pins its sha256 in an environment variable, so PCR17 changes every time. **The policy has to be generated from the final pod specification**, that is, after all mutating webhooks ([public docs]). Whether the rate-limit annotations and the requests are part of the measurement depends on the profile; to be safe, always run `onboard.sh` again ([inferred]). The `policy` step of `10-deploy.sh` makes a fingerprint of the pod specification, the profile, the genpolicy profile name, the bundle of the AMI and the sha256 of the shim, and generates again when one of them changes.

**The custom genpolicy profile.** By default this sample uses `GENPOLICY_PROFILE=custom` (`infra/manifests/confidential-profile.yaml`) and not the built-in `confidential`. Reason: the policy that the built-in profile generated had Cedar attributes that the guest that was tested (runtime 0.1.4274.0, bundle 2026-11-06) does not know, and the guest rejected the whole policy before any container started; the AWS sample repository therefore also uses a custom profile, while the documentation writes `--profile confidential`. This sample follows the conclusion of the sample repository and **did not start a pod with the built-in profile itself** ([inferred]). The custom version pins **slightly fewer** fields than the built-in one, two fewer: `pin_oci_hardening: false` (`has_zos`, `linux_net_devices`, `linux_intel_rdt` are not pinned), and the state of the encrypted ephemeral layer is not asserted (`required_ephemeral_layer` is omitted). All other admission fields (image, args, env, working directory, host name, mounts, identity, capabilities, security, masked paths, seccomp, apparmor, namespaces, sysctls) are pinned, exec and stdin are denied, and logs are allowed. The confidential runtime class itself still gives the pod an encrypted ephemeral layer ([public docs]); the policy only does not assert it. After a guest update you can change `GENPOLICY_PROFILE` back to `confidential` and test again.

**When PCR0 changes.** With the guest image (that is, with the bundle). The key policy does not compare PCR0, so a new guest does not make KMS refuse directly; but the policy schema and the genpolicy version are published as a pair, and whether the predicted PCR17 changes under a new bundle was not tested ([inferred], AMI rolling not tested). See "Release and rollback".

## Relation to the NitroTPM samples

The two approaches are **two sources of attestation**; they complement each other and do not replace each other.

| Aspect | Nitro Sandboxes (this sample) | NitroTPM (the companion samples for EKS and EC2) |
|---|---|---|
| What is attested | The specification of this pod (one VM per pod) | The image with which the node or instance booted |
| Who signs the attestation document | The NSM in the guest | The NitroTPM of the instance |
| KMS condition keys | `PCR17`, `PCR8:ServiceName` | `NitroTPMPCR4`, `PCR12`, `PCR13` ([public docs]) |
| Does the application change | Yes: the application asks the NSM for attestation itself and calls KMS with `Recipient` ([measured] the demo image is a Python reference implementation) | It does not touch the TPM: the EKS sample uses a key broker on the node, the EC2 sample a local Unix socket |
| Runtime class | `confidential-sandbox` + the sandbox AMI | An ordinary pod plus an Attestable node AMI (EKS); an Attestable AMI for EC2 |
| Who checks the image | genpolicy pins the digest, then PCR17, then KMS | EKS: the broker verifies the cosign signature; EC2 variant A bakes it into the AMI (PCR4), variant B verifies the signature in a launcher |
| What the root of the node can see | The node is outside the boundary: it cannot read guest memory; it sees credentials, logs and storage | The node is inside the boundary: root on the node or instance equals the application itself |
| Maturity | A feature of AWS; one complete run in one account and one Region | Each companion sample was run completely in a test account |

**One KMS key is guarded by one of the two sources**, decided by the conditions of the key policy. On the same cluster and with the same ops role both can exist side by side: confidential pods on the sandbox node group use the sandbox key, workloads on a TPM node group use the TPM key. [measured] Coexistence is shown only at the permission level: the policies of this sample and of the companion samples were put into one union for IAM simulation, `eks-conflicts 0 bad 0`; no workload of both kinds was run in one cluster.

**How to choose.** When what you protect is "one concrete pod specification", you want the node out of the trust scope, and you can accept changing the application to call the NSM: choose Sandboxes. When what you protect is "the software stack of a whole node or instance", you do not want to change the application, and you can trust the root of the node: choose NitroTPM.

**Attesting the node with NitroTPM is an optional defense in depth, not something the secrets in the sandbox need.** It can help **availability** (let only nodes from an approved AMI carry sandboxes, which reduces failures caused by a modified node) and the **secrets that the node holds itself** (node role credentials, kubelet credentials, image-pull credentials); the protection of the secret in the sandbox comes from the hardware isolation and from the check of PCR17 in KMS, and does not depend on whether the node is attested. [inferred] This is a judgement of the authors, based on the public definition of the node as not trusted; no experiment was made on "an attested node" and the secrets inside the sandbox.

## Steps, order and state

### Steps and the durations in the test run

The order of the steps of `lp/10-deploy.sh` (`--only` / `--from` / `--dry-run` use these names). The durations are from the test run [measured] (test account, `ap-northeast-1`, build host `c7i.2xlarge`, node `m6i.xlarge`), the real times of the steps in one run:

| # | Step | What it does | Duration in the run |
|---|---|---|---|
| 1 | `ecr-repo` | ECR repository `<P>-demo` (immutable tags, Project tag) | 1 second |
| 2 | `vendor` | Checks the sha256 of the Firecracker archive and pushes it as an OCI artifact with the ECR layer upload calls | about 3 seconds (7.6 MB) |
| 3 | `builder` | Build host role (boundary), inline policy, instance profile, security group, instance, wait for SSM Online | 44 seconds |
| 4 | `ami` | Discover the bundle, fetch and check Firecracker, run the AWS script, reboot, verify, clean up, `create-image` | 11 minutes 13 seconds (note 1) |
| 5 | `node-role` | `<P>-node-role` (boundary) + 3 managed policies | 5 seconds |
| 6 | `nodegroup` | Launch template + managed node group, wait for ACTIVE and for sandbox capacity on the node | 2 minutes 33 seconds |
| 7 | `runtimeclass-check` | Checks that the two RuntimeClasses exist | not recorded separately |
| 8 | `kms-key` | KMS key + alias, created with the policy that denies every decryption | about 3 seconds |
| 9 | `secret` | A random plaintext only in a private temporary file of the ops machine, `kms:Encrypt`, the ciphertext goes into Secrets Manager | about 1 second |
| 10 | `pod-role` | `<P>-pod-demo` (boundary, zero identity policies, trust for `pods.eks.amazonaws.com` + 3 RequestTag conditions) | about 35 seconds (with the next step, note 2) |
| 11 | `pod-identity` | ServiceAccount + Pod Identity association; the secret resource policy gives only this role `GetSecretValue` | same |
| 12 | `demo-image` | Builds and pushes the demo image on the build host | 2 minutes |
| 13 | `policy` | genpolicy on the build host gives PCR17, then the KMS key policy is updated | 1 minute 45 seconds (with a 15-second wait) |
| 14 | `demo-run` | The three pods approved, changed, control | 2 minutes 51 seconds |
| 15 | `stop-builder` | Stops (does not terminate) the build host | under 1 minute |

Notes:
1. In `ami`: discovering the bundle took 53 seconds; the AWS script about 68 seconds (the build host had fetched Firecracker through ECR); `create-image` until available 6 minutes 2 seconds, the largest part of this step. The first phase ran the same script by hand in 32 seconds in total (Firecracker downloaded directly from GitHub); in the run it took 68 seconds, and the reason for the difference was not investigated.
2. Steps 10 and 11 together took about 35 seconds and were not recorded separately.
3. The sum of the step durations is about 22 minutes. The wall clock from zero to 3/3 PASS was 41 minutes 28 seconds, which includes three "fix a script defect and resume" rounds; about 15 minutes of it was diagnosis time. The second run is in "Measured results".
4. A managed node group **refuses** labels with the prefix `eks.amazonaws.com/` ([measured], first phase), so `eks.amazonaws.com/nitro-sandbox` is set by a kubelet argument of the AMI and is not in `NODEGROUP_LABELS` of `lp.env`; in the run there were no labels and no taints, and the node advertised the capacity as expected.

### State machine

Every step first probes the real state and then prints: `SKIP` (already right), `CREATE`, `FIX` (exists but wrong or not recorded), `RESUME` (a long task is already running), `MISSING` (somebody else has to do it first, for example the namespace of the administrator or the Firecracker files that you download by hand). `--dry-run` only probes read-only and prints the plan; it changes nothing. The state is in `.state/state.env`, the log in `.state/deploy-<time>.log`. Every AWS error, except the "does not exist" error codes, stops the script; only AccessDenied in the eventual-consistency case of tag authorization is retried, with a log line.

### Deployment sequence

```mermaid
---
title: Figure 5 Deployment sequence
---
sequenceDiagram
  autonumber
  participant adm as administrator
  participant ops as ops machine
  participant bld as build host
  participant eks as EKS cluster
  participant kms as KMS
  adm->>adm: once: attach policies, create RuntimeClasses
  adm->>eks: create namespace and access entry
  ops->>ops: 00-env-check, read-only check
  ops->>bld: start build host, bake node AMI
  ops->>eks: create node group, wait for sandbox capacity
  ops->>kms: create key (born denied)
  ops->>kms: encrypt the secret, write to Secrets Manager
  ops->>bld: build image, genpolicy gives PCR17
  ops->>kms: update key policy (approve PCR17)
  ops->>eks: run the three demo pods
  eks-->>ops: results of approved, changed, control
```

## Who runs what

| Who | Action | Notes |
|---|---|---|
| Administrator (once, administrator credentials) | `lp/admin/apply-policies.sh <ops-role-name>` | Renders and validates (`validate-policy`) the policies, creates the boundary (attached to no role), attaches the three ops policies to the **existing** instance role of the ops machine. It counts the quota before it writes and stops when it would be exceeded |
| Administrator (once, cluster administrator) | `lp/admin/cluster-prepare.sh <ops-role-name>` | The two RuntimeClasses, the namespace; the EKS access entry of the ops role (`STANDARD`, with the Project tag, Kubernetes group `<P>-ops`): `AmazonEKSEditPolicy` limited to the `<P>-*` namespaces + the read-only ClusterRole `<P>-ops-read`; run it again with `--namespace` for every application namespace |
| Ops | `lp/00-env-check.sh`, `lp/10-deploy.sh`, `lp/biz/onboard.sh`, `lp/90-cleanup.sh` | All deploy steps are ops steps; no step needs the administrator |
| Build host | Driven by ops over SSM | Bakes the AMI, runs genpolicy, builds and pushes images; it talks with ops only through SSM, and large inputs go as chunked base64 (`infra/ssm-ship.sh`; a `SendCommand` request has a size limit), never inline |

**The kubectl permission of ops was changed after the run.** The original design was `AmazonEKSEditPolicy` limited to namespaces plus `AmazonEKSViewPolicy` cluster-wide. [measured] The run showed that `AmazonEKSViewPolicy` **does not include nodes and RuntimeClass**; ops got `Forbidden` when it read them. The fix: `cluster-prepare.sh` creates a ClusterRole + ClusterRoleBinding `<P>-ops-read` (get / list / watch on nodes, namespaces, runtimeclasses) bound to the group `<P>-ops` that the access entry carries, plus a Role in kube-system (only `get` on the DaemonSet `eks-pod-identity-agent`, limited by resource name); the association of `ViewPolicy` is removed (an old one left by an earlier version is disassociated). A second run keeps the group list equal with `update-access-entry`; `--remove` deletes these objects, but RuntimeClasses are cluster-scoped and are deleted only with the extra option `--yes-really`.

**Network precondition ([measured] found in the run)**: the ops machine must reach port 443 of the cluster API endpoint. When the cluster has both the private and the public endpoint, the ops machine resolves the private IP; when the cluster security group allows only itself, `kubectl` times out. The administrator has to add an inbound rule for 443 from the security group of the ops machine to the cluster security group. START-HERE and the failure hint of `00-env-check.sh` say so.

## Versions and discovery

- The **Kubernetes minor version** comes from the cluster (`eks:DescribeCluster`); the **patch version** comes from the SSM parameter `release_version` of the base AMI ([measured] in the run: 1.36.5); the **bundle date** is obtained by the build host by listing the public bucket `amazon-eks` anonymously, taking the newest date for that patch version that **has a runtime archive** ([measured] in the run: 5 bundles were seen, 2026-11-06 was chosen); `BUNDLE_DATE` can fix it ([inferred], not tested).
- The **Firecracker version** is in `lp.env` (default `v1.18.0`, not lower than the minimum in the script).
- The **kubelet version** is read from the binary (`kubelet --version`) and does not depend on rpm: [measured] defect found in the run: on EKS AL2023 1.36 the kubelet is a plain binary, and `rpm -q` printed a sentence to standard output when the package is "not installed", which was taken as the version.
- What was chosen is printed and recorded; an unknown variable name in `lp.env` is fatal.

## Key decisions

1. **The AWS script is not changed for Firecracker.** The AWS script downloads Firecracker from `github.com` ([public docs], script source; [measured] a DNS capture in the first phase confirmed that this is the only non-AWS domain in the AMI build). On the build host a shell function `curl` (`export -f curl`) intercepts these two `curl` calls and reads the local file; every other URL goes to the real `curl`. Copies of the script are pinned in `infra/ami-overlay/` (with `SHA256SUMS`; the self-test checks it). `FIRECRACKER_SOURCE=github` is an explicit switch.
2. **Tag authorization.** `Project=<P>` as request tag and as resource tag; for KMS tagging an Allow condition is used and not an explicit Deny per prefix: when several prefixes share one ops role, an explicit Deny applies to every policy on the role and the prefixes block each other (found in a test run of the companion samples [measured]).
3. **Ops gets no `kms:Decrypt` and no `secretsmanager:GetSecretValue`**; `kms:PutKeyPolicy` only for tagged keys.
4. **Boundary.** `<P>-boundary` is attached to no role; it is only the permission ceiling of the three kinds of roles builder, node, pod (`aws:PrincipalArn` says who may use what).
5. **Managed node group, no self-managed Auto Scaling.** The custom AMI is given through the launch template and EKS manages the rolling; so the ops policy has no `autoscaling:*`, and the upgrade paths of the companion samples ("pin the version in the ASG") do not exist here.
6. **No S3 bucket of our own**, and none is required from you: Firecracker goes through ECR; the public bucket `amazon-eks` is read anonymously by the build host.
7. **genpolicy and the image build are on the build host.** genpolicy exists only as a Linux build ([measured], first phase); the image build uses the ECR permissions of the build host role itself and does not send a token inside the text of an SSM command (the manual way in the first phase did the latter; this sample changed it).
8. **Exactly one Allow and one measurement per application in the key policy.** It is simple and changing the measurement is a replacement; the price is that one application has no window in which an old and a new version are both approved (see "Release and rollback").
9. **Zero identity policies on pod roles.** The authorization comes only from the key policy and the resource policy of the secret; the `pod-role` step stops when it finds an identity policy.
10. **The custom genpolicy profile.** See "PCR semantics".
11. **Cleanup by prefix, checked service by service.** After deleting, `lp/90-cleanup.sh` asks every service (EC2, EKS, ECR, KMS, Secrets Manager, IAM) directly; the tag index is only a cross-check because it lags; a KMS key in PendingDeletion (7 days at least) counts as cleaned.

## Permission model

This section covers only the layers and the trade-offs. Which statement belongs to which step and the list of the remaining `*` are in the permission design document (`lp/policy/README.md`, "Ops statement to script step" and "The remaining `Resource: *` ... and the accepted risks") and in `docs/permission-inventory.md`.

```mermaid
---
title: Figure 6 Permission layers
---
flowchart TD
  adm["administrator, once<br/>apply-policies, cluster-prepare"]
  ops["ops role<br/>three managed policies, 52 statements<br/>no Decrypt, no GetSecretValue"]
  bd["permissions boundary P-boundary<br/>attached to no role, only a ceiling"]
  subgraph ROLES["three kinds of roles that ops creates (all must carry the boundary)"]
    b["build host role<br/>ECR, SSM"]
    n["node role<br/>three managed policies"]
    p["pod role<br/>zero identity policies"]
  end
  res["authorization in resource policies<br/>KMS key policy, secret resource policy"]
  adm -->|"attaches policies"| ops
  adm -->|"creates the boundary"| bd
  ops -->|"creates roles"| ROLES
  bd -->|"caps"| ROLES
  p --> res
```

| Layer | Who | Can do | Cannot do |
|---|---|---|---|
| Administrator (once) | administrator | Attach the three policies to the ops role, create the boundary, run `cluster-prepare` | Not something this sample can constrain; it is a higher root of trust |
| Ops role | the deployer | Create, change and delete resources that are named `<P>-*` and carry the `Project` tag; `ssm:SendCommand` only on tagged instances and `AWS-RunShellScript`; a role must be created with the boundary and only as `<P>-builder-role`, `<P>-node-role`, `<P>-pod-*` | `kms:Decrypt`, `GetSecretValue`, the ECR authorization token, change the boundary, replace the boundary, attach or write identity policies on pod roles, `iam:CreatePolicy*`, `ssm:StartSession`, `autoscaling:*`, wildcard actions |
| Build host role | the build host | The SSM Agent; pull the `<P>-*` repositories; push only `<P>-demo` | S3, KMS, Secrets Manager, EC2 writes |
| Node role | the node | Three AWS managed policies intersected with the boundary | KMS, Secrets Manager |
| Pod role | the application pod | No identity policy; the boundary is only a ceiling | Everything; it can do only what the key policy and the secret resource policy explicitly grant to it |

Numbers ([measured] IAM simulation render, an ops role name of 53 characters, a prefix of 5 characters): the three ops managed policies have 5922, 5915 and 5049 characters (limit 6144) and 52 statements in total; the boundary 4701 characters and 13 statements; the inline policy of the build host 695 characters and 3 statements; `validate-policy` gave 0 ERROR, WARNING and SUGGESTION. The split points depend on the length of the ops role name, so env-check has to render with the same role name.

**Accepted risks** (the full text is in the permission design document): ops is the administrator of the key and can change the key policy (T6); the `AmazonEKSEditPolicy` lets ops read Kubernetes Secrets in the `<P>-*` namespaces ([measured] `can-i get secrets` is yes; this sample does not use Kubernetes Secrets for confidential values); the trust policy of `iam:CreateRole` is not restricted, so ops can create a `<P>-pod-x` that trusts any principal, but it is capped by the boundary and cannot have an identity policy; the `Resource: *` of `ReadRegional`, read-only access limited by name, overlapping when one prefix is the other plus a suffix, and the eventual consistency of tag authorization.

**Sharing one ops role with other samples.** The policies of the companion samples (3 for the EKS sample, 3 per prefix for the EC2 sample) can be attached to the same role: `apply-policies.sh` reads the real quota of managed policies of the account before it writes (default 20, can be raised to 25, older accounts may still have 10), counts, and stops when it would be exceeded. [measured] In the run the ops role had 2 policies, and with our 3 it was far below the limit. IAM simulation (two prefixes of this sample and three prefixes of the companion samples in one union): `eks-conflicts 0 bad 0`, and the control experiment (policies broken on purpose) produces BAD lines. **A real run with the policies of the companion samples attached together has not been done** (the document of the EC2 companion sample records a real run in which it was attached together with the EKS sample).

## Release and rollback

### Release: a new version of an application

A new image = a new digest = a new PCR17 = the key policy has to be updated. The order (running `onboard.sh` again with the same arguments is this step; put it into your CI):

1. Build the image and push it to ECR; `onboard.sh` resolves the tag to a digest (the pod always runs the digest).
2. Render the pod manifest. Generate the policy **after all mutating webhooks**; otherwise the specification is changed after the generation and the policy rejects the pod ([public docs]).
3. genpolicy on the build host gives the Cedar policy and the predicted PCR17; the script checks that the policy pins this digest under the permit of `CreateContainer`.
4. Read-change-write of the key policy: **replace** the `AttestedDecrypt<App>` of this application and recompute the Deny list ([measured] in the run: after onboarding `app1` the list grew from 1 to 2 values, the other statements were unchanged).
5. Wait `KMS_POLICY_WAIT` seconds (default 15); delete the old pod (the policy annotation cannot be changed after creation); apply the new manifest; check with `--check`.

**The key point**: in this version each application has one Allow and one measurement, and step 4 removes the old measurement **at the same time**. A pod of the old specification that calls `Decrypt` afterwards is refused; a process that already got the key is not affected. A rolling release that needs both the old and the new version approved is not implemented in this version (`onboard.sh` generates only a Pod; the Deployment form is not implemented, [inferred] not tested). A possible workaround is to onboard the two versions as two applications (two roles, two Allow statements); [inferred] feasible by design, not tested.

### Rollback

A rollback is running `onboard.sh` again with the old digest: the same input gives the same PCR17 ([measured] the same input predicted twice gives the same value), and the statement of the application in the key policy is replaced by the old value. **The key policy keeps no history**: the replaced measurement does not stay on the approved list, so after a rollback the pods of the new specification are refused in turn; the history of approvals can only come from your CI records and from the CloudTrail events of `PutKeyPolicy`. This version also has no command to "revoke the approval of one application", only the cleanup of the whole prefix. The precondition is that genpolicy, the profile, the bundle and the shim are the same as then; whether the prediction is the same when the AMI was changed in between was not tested ([inferred]).

### Changes of the node AMI

`10-deploy.sh` handles an existing AMI as written in the code (`probe_ami` / `do_ami`):

- The state has `AMI_ID`, it is available, and the AMI tag `SbxFirecracker` equals `FIRECRACKER_VERSION` of `lp.env`: `SKIP`.
- The version in the tag differs from `lp.env`: `CREATE`, bake a new AMI; then the `nodegroup` step finds that the AMI in the launch template is not the recorded one: `FIX`, a new launch template version + `update-nodegroup-version` (rolling the nodes).
- Nothing recorded in the state, but the account has an available AMI with `Project=<P>` and a matching Firecracker tag: `FIX`, the newest of them is adopted. The AMI is still pending: `RESUME`, wait.
- **The probe compares only the Firecracker tag, not the bundle date**: a newer bundle in the public bucket does not trigger a new bake automatically; this version has no switch to "force a new bake" ([inferred] a way is to raise `FIRECRACKER_VERSION`, or to deregister the old AMI and clear the record in the state; not tested).
- While nodes roll, the sandbox pods on the old nodes are terminated; sandboxes do not support snapshot restore and live migration ([public docs]), so design the application to be terminated at any time.

**[inferred] The rolling of an AMI was not tested.** A new guest image (a new bundle) may change PCR0 and may change the predicted PCR17. How to judge: with the new AMI, run genpolicy again on the build host for every application and compare the predicted value with the approved value in the key policy; when they are equal nothing has to be done, when they differ the key policy has to be updated before the new nodes start to carry load. Because each application has only one measurement, the same application cannot be approved on old and new nodes at the same time; when you need no interruption, split the application into two as above. The fingerprint of the `policy` step contains the bundle and the sha256 of the shim, so after the bundle or the shim changed, the `policy` step of the demo shows `FIX`.

## Defaults and limits

A sandbox pod has a set of rate limits and resource defaults. `onboard.sh` writes them **explicitly** into the pod annotations (the values are the AWS defaults); to change them use the matching options. **The default limits are set by AWS and can be low for some workloads, and the data path of a sandbox is not the same as that of an ordinary pod: raise the limits for your own traffic profile and measure with your own load; do not copy the numbers of ordinary pods.** The values of the annotations are not checked against an upper limit ([measured] very large numbers were accepted); the real limit is the data path of the sandbox, so measure after raising them.

| Item | Default | Effect on the application | Basis |
|---|---|---|---|
| `log-bandwidth` | `2M` | **A process that writes logs is blocked**, not dropped; the last lines that are still queued when the pod exits can be lost | [public docs] default value |
| `egress-` / `ingress-bandwidth` | `100M` | Bandwidth and packet rate are independent token buckets | [public docs] |
| `egress-` / `ingress-packets-per-second` | `1500` | The default was enforced in a test [measured]; bandwidth and packet rate are **independent** token buckets, so raising only one has no effect | [public docs]; [measured] |
| `conntrack-limit` | `4096` | Per address family; range 64 to 65536; cannot be turned off | [public docs] |
| `dns-packets-per-second` | `100` | Maximum 512, `disabled` = no limit; `0` makes the pod fail | [public docs] |
| A sandbox without requests | A guest with 1 vCPU and about 145 MB; `onboard.sh` defaults to `--cpu 1 --memory 1Gi` | The application is starved | [measured] |
| Fixed overhead of the RuntimeClass | 256Mi (isolated), 512Mi (confidential), plus 1 sandbox extended resource; plus 16 MiB for every different image | Leave room in memory requests | [measured] manifest; [public docs] |
| SMT instance types | The compute that a sandbox can use is about half of the advertised vCPUs | Use a multiple of 2 for CPU requests | [public docs] |
| Number of sandboxes | At most 5 times the vCPUs of the node; half for instance types with CPU overcommit | A 4 vCPU node advertised 20; when used up, new pods stay Pending | [measured] advertised value; [public docs] (20 concurrent sandboxes were not run) |
| `hostNetwork: true` | Not supported | The pod fails to start | [public docs] |
| IMDS in a sandbox | Only 5 placement and partition paths, all others 404 | Use Pod Identity for AWS credentials | [public docs] |
| Ephemeral storage use, CPU of the guest | The kubelet always reports 0; the CPU of the guest is not visible on the node | Eviction and monitoring based on them do not work; use pod-level metrics | [public docs]; [measured] |
| Node group | min / desired / max = 0 / 1 / 2; disk 60 GiB; build host 50 GiB | Changeable in `lp.env` | Defaults of this sample |
| Metadata of nodes and build host | IMDSv2 required, hop limit 2 | The node role has no KMS and no Secrets Manager permission | Defaults of this sample (launch template) |
| Validity of an attestation document | 300 seconds | A long-running service must fetch a new one regularly | [measured] |
| Wait after a key policy change | `KMS_POLICY_WAIT=15` seconds | Change the key policy first, then start the pod | Default of this sample |
| genpolicy profile | `custom` | See "PCR semantics" | Default of this sample |

## Measured results

The full results (environment, the cases, attestation reuse, timings, problems found and fixed, and what was not tested) are in [test-results.md](test-results.md). The short version [measured]: in one account, one Region (`ap-northeast-1`) and one cluster (EKS 1.36.5), a deployment from zero with an ops role that had only the policies of this sample ended with 3/3 PASS in 41 minutes 28 seconds (about 22 minutes of step time), the second run skipped all 15 steps in 28 seconds, onboarding a second application took 2 minutes 52 seconds, the cleanup took 10 minutes 42 seconds and an independent check found nothing left under the prefix. The approved pod decrypted; the pod with one changed environment value and the control pod without attestation were refused by KMS.

```mermaid
---
title: Figure 7 The three demo pods
---
flowchart TD
  gate["KMS attestation gate<br/>PCR17 plus service name"]
  a["approved<br/>approved specification"]
  c["changed<br/>one environment variable changed"]
  n["control<br/>same role, no attestation"]
  a -->|"PCR17 is on the list"| ok1["secret read<br/>Succeeded"]
  c -->|"PCR17 differs"| no1["Decrypt refused<br/>Failed"]
  n -->|"no attestation document"| no2["Decrypt refused<br/>Failed"]
  ok1 --- gate
  no1 --- gate
  no2 --- gate
```

## Component versions

| Component | Version | Fixed or discovered at run time |
|---|---|---|
| Region, instance types | `ap-northeast-1`; `c7i.2xlarge` (build host), `m6i.xlarge` (node) | Fixed (`lp.env`) |
| Kubernetes | 1.36.5 (platform version eks.17) | Decided by the cluster; the patch version is found from the SSM parameter of the base AMI |
| Base AMI | EKS-optimized AL2023 1.36 `recommended` (in the first phase recorded up to v20261031) | Discovered at run time (SSM public parameter) |
| Kernel | 6.18.56-125.164.amzn2023 (6.18.51 or newer is required) | Comes with the base AMI |
| kubelet, containerd | v1.36.5-eks; containerd 2.3.7 (first phase) | Comes with the base AMI |
| Firecracker | v1.18.0, the sha256 is recorded in the ECR artifact, the AMI tags and the state | **Fixed** (`lp.env`; the default is the minimum version); you download the file by hand |
| Nitro Sandboxes bundle | 2026-11-06 (the newest of 5 bundles for that patch version) | Discovered at run time; can be fixed with `BUNDLE_DATE` |
| shim, guest image | shim 0.1.4274.0; guest kernel 6.18.56 | From the bundle |
| genpolicy | In the runtime archive of the bundle, signature-checked with `SHA256SUM.sig` | Discovered at run time and signature-checked |
| AWS install script and helper files | Copies from the `amazon-eks-ami` main branch, pinned by `SHA256SUMS` | **Fixed** |
| genpolicy profile | `infra/manifests/confidential-profile.yaml` | **Fixed** |
| Demo base image | `python:3.12-slim-bookworm@sha256:...` | **Fixed** (the digest is in `lp/lp.env.example`) |
| Software on the build host | docker 25.0.14 (first phase), erofs-utils 1.8.6 | Installed with `dnf` at build time, not pinned |
| Tools of the ops machine | aws v2 2.38.5, kubectl v1.34.12, jq 1.6, python3 3.7.16, openssl 1.0.2k, curl 8.3.0 | Decided by your environment |
| EKS add-ons | vpc-cni v1.22.4, kube-proxy v1.36.0, coredns v1.14.7, eks-pod-identity-agent v1.4.1 (the defaults when the cluster was created in the first phase) | Decided by your cluster; this sample only checks the Pod Identity Agent |
| Offline tests | biz 59, deploy 77, firecracker 17, health 95, lib 85, ship 18 cases, 0 failures | In the repository |

## Known limits and directions

1. **Ops can change the key policy** (T6). This is a trust assumption of the sample (ops is the deployer). Direction: separate the role that changes the key policy from the role that builds, limit `PutKeyPolicy`, `CreateGrant` and `ScheduleKeyDeletion` with an SCP, two-person approval; CloudTrail alarm templates ([inferred], not done).
2. **One measurement per application**, no window in which the old and the new version are both approved, no command to revoke one application; the read-change-write of the key policy has no lock. Direction: several measurements per application, the Deployment form, `--revoke`.
3. **The write permission on pod specifications depends on your RBAC and admission control**, which this sample does not configure. The `AmazonEKSEditPolicy` of ops can read Secrets in the `<P>-*` namespaces.
4. **The custom profile pins two fields fewer than the built-in one**; test the built-in profile again after a guest update.
5. **The AMI is not bit-for-bit reproducible and has no "force a new bake" switch**, and an AMI rolling was never tested; a new bundle in the public bucket does not trigger a new bake. Direction: include the bundle date in the AMI probe and give a tested procedure for an AMI rolling.
6. **The default limits are low for some workloads, the data path of a sandbox is not the same as that of an ordinary pod, and the CPU of the guest is not visible on the node.** Raise the limits before production, measure with your own load, and use pod-level metrics for monitoring.
7. **An attestation document expires after 5 minutes**: a long-running service must fetch a new one regularly; there is no nonce, so freshness is not the gate.
8. **Life cycle of nodes and pods**: the node can terminate a sandbox at any time; sandboxes do not support snapshot restore and live migration ([public docs]). Make the application idempotent.
9. **One complete run in one account, one Region and one cluster.** What was not tested is below.
10. To evaluate later ([inferred]): a network-origin condition in the key policy; deny logs by default for pods that handle confidential data; encrypted images and signature verification; samples for application-layer encryption on EBS and EFS; samples of NSM clients in other languages.

### Not tested

State clearly, and test what you need before production:

- **Regions other than `ap-northeast-1`**; all runs were in Tokyo.
- **A secondary CIDR as the pod subnet**; custom networking was tested only with separate pod subnets in the primary CIDR. IPv6 clusters were not tested either.
- **A node group with taints**: the code path in which the demo pod carries the matching tolerations and nodeSelector was checked only by the offline self-test.
- **A workload as a Deployment**: `onboard.sh` generates only a Pod; the support of genpolicy for Deployments was not tested.
- **`FIRECRACKER_SOURCE=github`**, **a fixed `BUNDLE_DATE`**, **aarch64**.
- **Rolling of the AMI** (a node group that changes the AMI) and whether PCR17 changes under a new bundle.
- **The new permission in the cleanup that deletes the access entry of the node role by principal**, with a real ops role.
- **The density of 20 concurrent sandboxes**; the node advertised 20, and 20 were not really started.
- **EBS and EFS storage**, **image encryption and signature verification**.
- **Clients in other languages**: the reference implementation in which the application asks the NSM for attestation and calls KMS with `Recipient` is Python; clients in other languages were not tested.
- **The behavior after logs are changed to deny**; **CloudTrail alarms**; **two people running `onboard.sh` at the same time**.
- **The built-in `confidential` profile** on the newest guest.
- **A real run with the policies of the companion samples attached to the same ops role** (IAM simulation only).
