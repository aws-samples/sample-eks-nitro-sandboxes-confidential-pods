# Onboarding your application (Nitro Sandboxes): run your service in a confidential sandbox pod and read a secret

This guide applies after `lp/10-deploy.sh` has finished (the three demo pods give PASS: approved reads the secret, changed and control are refused by KMS) and `lp/00-env-check.sh` reports `0 failure`. The text uses the default prefix `nitrosbx`; when you changed the prefix, replace it with yours.

Evidence tags: [measured] = observed in a test account; [public docs] = public documentation; [inferred] = reasoning or not tested.

## What your side has to do

A confidential sandbox pod (RuntimeClass `confidential-sandbox`) puts your container into a Nitro Sandbox (a Firecracker microVM) whose memory the node (the parent instance) cannot read. Whether the secret is given to this pod is decided by the **key policy of KMS**: KMS checks the attestation document that the Nitro Secure Module (NSM) in the pod signs, and gives the plaintext to the pod only when the measurements in the document equal the approved ones in the key policy ([public docs]).

Unlike the NitroTPM samples, **your application process has to call KMS with the attestation itself** (there is no local agent). So your side has three things to do:

1. The pod manifest: `runtimeClassName: confidential-sandbox`, the policy annotation `sandbox.amazonaws.com/policy`, and a ServiceAccount that uses Pod Identity.
2. The ciphertext in Secrets Manager, encrypted with the KMS key (`lp/biz/onboard.sh` does it with one command).
3. In the application code: first ask the NSM for an attestation document with an ephemeral public key, then call `kms:Decrypt` with the `Recipient` parameter, and finally open the returned `CiphertextForRecipient` with the ephemeral private key (see "How the application calls KMS with attestation").

Your application process does **not** need any permission on the host, and no fixed IAM user key (the credentials come from EKS Pod Identity, and the role has no identity policy at all).

## How the data is encrypted and decrypted

Business data (for example a database password) is plaintext at only two moments: **before you encrypt it on the ops machine**, and **after KMS has given it to the application in the sandbox**. Everything in between that is stored or transported is ciphertext.

```mermaid
---
title: Encryption and decryption of business data
---
sequenceDiagram
  autonumber
  participant ops as ops machine
  participant kms as KMS
  participant sm as Secrets Manager
  participant app as application in the sandbox
  participant nsm as NSM device
  Note over ops,sm: Encrypt (you do it once on the ops machine)
  ops->>kms: Encrypt (plaintext)
  kms-->>ops: ciphertext
  ops->>sm: store only the ciphertext envelope
  Note over app,kms: Decrypt (every time the application needs the secret)
  app->>nsm: ask for attestation (with the ephemeral public key)
  nsm-->>app: attestation document (PCR8, PCR17)
  app->>sm: read the ciphertext (Pod Identity credentials)
  sm-->>app: ciphertext envelope
  app->>kms: Decrypt (ciphertext, Recipient = attestation document)
  kms->>kms: check PCR17 and the PCR8 service name
  kms-->>app: CiphertextForRecipient
  app->>app: open it with the ephemeral private key, get the plaintext
```

### Encryption: which key, and where it shows

| Link | Where | Notes |
|---|---|---|
| Which key encrypts | `lp/biz/onboard.sh --secret <name>[=<file>]`: `kms encrypt` | The key is a **symmetric** KMS key created at deployment with the alias `alias/nitrosbx-sbx`; its ARN is in `KMS_KEY_ARN` of `.state/state.env` on the ops machine. The key is created with a policy that denies every decryption (an all-zero PCR17), so nobody can decrypt from the moment it exists |
| What is stored | A small JSON envelope `{version, key_arn, ciphertext}` | The envelope records which key it belongs to; the application checks it first, so a ciphertext of another key is not used by mistake |
| Where | Secrets Manager `nitrosbx/<app>-<name>` | Only the ciphertext. The resource policy gives only the pod role of this application `GetSecretValue` |
| Who can encrypt | The ops role (it has `kms:Encrypt` and no `kms:Decrypt`) | The plaintext appears only in a private temporary file of the ops machine, never on a command line, in a log or in the state, and is deleted right after the encryption |

### Decryption: why only an approved pod gets the plaintext

| Link | Where | Notes |
|---|---|---|
| Attestation document | NSM device `/dev/nsm` (in the sandbox guest) | The document is signed by the Nitro system and has PCR0 (the guest system image), PCR8 (the certificate that signed the system image, service name `eks.amazonaws.com`), PCR17 (the hash of the Cedar policy of the pod) and the ephemeral public key that you give ([public docs]; [measured] these PCRs are in the document) |
| The check of KMS | Key policy: `AttestedDecrypt<App>` allows the role of this application, with the conditions `kms:RecipientAttestation:PCR17` = the approved value and `kms:RecipientAttestation:PCR8:ServiceName` = `eks.amazonaws.com`; there are also two explicit Deny statements for everybody (PCR17 not on the approved list; attestation not from an EKS sandbox) | When any field that the policy pins is changed in the pod, PCR17 changes and KMS refuses ([measured] the changed pod, with only one environment value changed, was refused with `AccessDeniedException`) |
| Without attestation | The same role, an ordinary pod, no `Recipient` | KMS refuses explicitly ([measured] the control pod could read the ciphertext and `Decrypt` was refused) |
| The plaintext does not leave in the KMS response | KMS returns `CiphertextForRecipient` (a CMS envelope) | Only the private key that matches the ephemeral public key in the document can open it, and that key exists only in the memory of the application process |
| Predicted PCR17 = real PCR17 | `eks-nitro-sandbox-genpolicy` predicts PCR17 without running the pod | [measured] The predicted value was bit-for-bit equal to the PCR17 in the attestation document of the running pod, so the key policy can be changed before the pod is started |

## Onboard one application: one command, `lp/biz/onboard.sh`

Preconditions: the administrator has created the namespace for your application (`lp/admin/cluster-prepare.sh <ops-role-name> --namespace nitrosbx-myapp`); the application image is already in an ECR repository `nitrosbx-*` (your pipeline builds and pushes it; the ops role has no `GetAuthorizationToken`, so images cannot be pushed from the ops machine).

```bash
lp/biz/onboard.sh --app myapp \
  --image <account>.dkr.ecr.<region>.amazonaws.com/nitrosbx-apps:v1 \
  --namespace nitrosbx-myapp \
  --secret db=./db-password.txt \
  --env SECRET_ID=nitrosbx/myapp-db --cpu 2 --memory 4Gi
lp/biz/onboard.sh --app myapp --namespace nitrosbx-myapp --check     # read-only status
```

| Option | Meaning |
|---|---|
| `--app <name>` | Application name: lowercase letters, digits, `-`, at most 30. It decides the role `nitrosbx-pod-<app>`, the ServiceAccount `<app>` and the pod name `<app>`. `demo` is reserved for the demo of the deployment |
| `--image <reference>` | Must be an image in a `nitrosbx-*` repository of this account and Region, as tag or digest. **A tag is resolved to a digest and the pod always runs the digest** (the policy pins the digest) |
| `--namespace <ns>` | Default `NAMESPACE` of `lp.env`; must start with the prefix and must already exist |
| `--secret <name>[=<file>]` | Can be repeated. From a file, or typed on the terminal (not echoed). An existing ciphertext is left as it is; only `--reseal` overwrites it. The pod gets the environment variables `SBX_SECRET_<NAME in capitals>` (the ARN of the secret) and `SBX_KMS_KEY_ARN` |
| `--env NAME=VALUE` | An extra environment variable. **The values of environment variables are pinned by the policy and are part of the measurement** |
| `--cpu`, `--memory` | The requests of the pod, default `1`, `1Gi`. A sandbox pod without requests gets a guest with 1 vCPU and about 145 MB ([measured]) |
| `--log-bandwidth` and the other limit options | See "What the defaults do to your application" below |
| `--restart` | `Never` (default), `OnFailure`, `Always` |
| `--out <file>` | Where the pod manifest is written (default `./<app>.yaml`) |
| `--no-apply` | Only update the key policy and write the manifest; do not start the pod |
| `--check` | Read-only: the role, the Pod Identity association, the statement of this application in the key policy (and whether the key policy is still "the gate"), the pod phase. Exits with 1 when something is missing |
| `--reseal` | Overwrite an existing ciphertext |

It does these things in order (it can be run again; nothing is written when nothing changed):

| # | What it does | Notes |
|---|---|---|
| 1 | Resolves the image tag to a digest | Stops when the image does not exist |
| 2 | Creates the role `nitrosbx-pod-<app>` (with the permissions boundary, **zero identity policies**), the ServiceAccount and the Pod Identity association | Stops when it finds an identity policy on the role |
| 3 | Optional: encrypts the secret and puts it into Secrets Manager; the resource policy gives only this role access | |
| 4 | Generates the pod manifest and runs genpolicy on the build host, which gives the Cedar policy and the predicted PCR17 | genpolicy exists only for Linux, so it runs on the build host ([measured]) |
| 5 | **Updates the KMS key policy** | See below |
| 6 | Writes the manifest with the annotation `sandbox.amazonaws.com/policy` to `--out`, waits until the key policy is effective (`KMS_POLICY_WAIT`, default 15 seconds), deletes the old pod (the policy annotation cannot be changed after creation), applies the manifest, waits, and reads the log once | |

### What it changes in the KMS key policy

Only one thing: it adds or replaces the Allow statement `AttestedDecrypt<App>` of **this application** (principal = `nitrosbx-pod-<app>`, condition = the predicted PCR17 + `PCR8:ServiceName=eks.amazonaws.com`), and it updates the approved list of `DenyUnlessThePolicyMeasurementMatches` to the PCR17 values that are approved now for **all applications**. The two explicit Deny statements are always kept. Before and after the write, the script uses `lp/kp-verify.jq` to check that "this is really the gate" (the shape is right, and no other Allow can reach the decryption, including wildcards such as `kms:De*`), and refuses to write when it is not.

[measured] (onboarding a second application `app1`): comparing the key policy before and after, there is one more statement `AttestedDecryptApp1`, the approved list went from 1 to 2 values, and the other statements were unchanged; `--check` passed; `kp-verify.jq` accepted the changed policy and rejected a copy without the service Deny.

> The ops role has `kms:PutKeyPolicy` (only for tagged keys). This is a trust assumption of this sample: ops is the deployer. How to tighten it in production is in [security-and-hardening.md](security-and-hardening.md).

## Rule: when the pod specification changes, generate the policy again and update the key policy

The confidential policy pins the admission fields of the container (image digest, args, environment variables, mounts, capabilities, security settings and so on, [public docs]). So:

- **A new image digest, or a change of any pinned field (including the value of an environment variable) = a new PCR17 = the PCR17 condition of the key policy has to be updated** ([measured] the same image with only one environment value changed has another PCR17, and KMS refuses).
- The policy must be **generated from the final pod specification**: **after** all mutating webhooks (sidecar injectors, policy controllers and so on) have changed the specification. When the specification is changed again after the generation, the policy refuses the pod ([public docs]).
- Put this step into CI/CD: `build the image -> get the digest -> render the manifest -> (after all webhooks) genpolicy -> update the key policy -> apply the manifest`. Running `lp/biz/onboard.sh` again with the same arguments is this step ([measured] the PCR17 of a new image replaced only the statement of that application, and other applications were not affected).
- **Update the key policy first, then start the pod**: a key policy change needs a few seconds to take effect (the script waits 15 seconds).
- Updating the statement makes the **old measurement invalid**: a pod of the old specification that asks for decryption afterwards is refused. For a rolling release, let the old pods exit first or accept that they are refused. `onboard.sh` does not implement the Deployment form with several replicas ([inferred], not tested); when two versions have to be approved at the same time (a rolling release), the script has to be extended: in this version each application has one Allow statement and one measurement.

## How the application calls KMS with attestation

The demo image in this repository (`infra/demo`, Python) is the reference implementation, and it was run during the deployment. The flow has four steps:

1. Generate an ephemeral RSA key pair in the guest (KMS accepts 2048, 3072 and 4096 bits; the demo uses 4096; the generation takes 150 to 720 ms, so **generate it once per pod, not at every call** [measured]).
2. Send an `Attestation` request (CBOR encoded, with the ephemeral public key) to `/dev/nsm` and get the attestation document ([measured] 0.7 ms in one test).
3. Call `kms.decrypt(KeyId=<key ARN>, CiphertextBlob=..., Recipient={"KeyEncryptionAlgorithm": "RSAES_OAEP_SHA_256", "AttestationDocument": <attestation document>})`.
4. In the response `Plaintext` must be empty; `CiphertextForRecipient` is a CMS EnvelopedData, which you open with the ephemeral private key (RSA-OAEP SHA-256) to get the plaintext.

A Python outline (the full implementation in the demo image also checks the OAEP parameters of the CMS and the `KeyId` in the response; please use it directly):

```python
import boto3, cbor2, ctypes, fcntl
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

key = rsa.generate_private_key(public_exponent=65537, key_size=4096)      # once per pod
pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

def attestation_document(public_key_der: bytes) -> bytes:                 # NSM ioctl, structures: see the NSM API of AWS
    req = cbor2.dumps({"Attestation": {"user_data": None, "nonce": None, "public_key": public_key_der}})
    ...                                                                    # open("/dev/nsm"), fcntl.ioctl(0xC0200A00, two iovecs)
    return cbor2.loads(resp)["Attestation"]["document"]

doc = attestation_document(pub)                                           # can be used again for 5 minutes
kms = boto3.client("kms", region_name=REGION)                              # credentials come from Pod Identity
r = kms.decrypt(KeyId=KEY_ARN, CiphertextBlob=ciphertext,
                Recipient={"KeyEncryptionAlgorithm": "RSAES_OAEP_SHA_256", "AttestationDocument": doc})
plaintext = unwrap_cms(key, r["CiphertextForRecipient"])                   # a CMS envelope, open it with the ephemeral private key
```

Points to note:
- **Use the key ARN, not the alias**: the sandbox derives the KMS endpoint from the ARN and ignores the Region information that the host gives; an alias has no Region ([public docs]).
- **Set both `AWS_REGION` and `AWS_DEFAULT_REGION` in the environment** ([measured] this is needed; `onboard.sh` writes them).
- **Print only the length and the sha256, never the plaintext**; keep the plaintext in memory only. Logs flow to the node (see the security guide).
- Retries: when `Decrypt` fails, tell `AccessDeniedException` (the measurement does not match, retrying does not help) from network errors (can be retried).

### An attestation document can be reused ([measured])

One attestation document can be used for any number of `Decrypt` calls **within 5 minutes after it was generated**. The three questions and the answers from the first phase:

1. *Can one document be used for many calls on the same ciphertext?* Yes: 5 calls on the same ciphertext all succeeded.
2. *Can it be used for other ciphertexts?* Yes: 1 call each on 3 other ciphertexts succeeded.
3. *Can it be used from several threads?* Yes: 8 threads with 400 calls in total all succeeded.

There is no one-time or nonce restriction. After 5 minutes KMS returns `ValidationException: ... exceeded the five-minute age limit` ([measured] refused at 299.8 seconds, still accepted at 298.8 seconds; the time is counted with the NSM timestamp and not with the clock of the pod), and a freshly obtained document works at once. So: fetching the secret once at start is the simplest; a long-running service that decrypts repeatedly should fetch a new attestation document about every 4 minutes.

### Timing ([measured], a confidential sandbox pod with 2 vCPUs)

| Operation | Result |
|---|---|
| The NSM produces an attestation document | 0.7 ms (p50), p95 0.93 ms |
| `Decrypt` with attestation (including a new document and the CMS unwrapping) | p50 13.9 ms, p95 47 ms, p99 82 ms |
| The first call after more than 15 seconds idle | about 80 ms (a new TLS connection) |
| Ephemeral RSA-4096 key generation | 150 to 720 ms, once per pod |

These are single measurements, not guarantees.

### A note for Java 17 [inferred], not tested

- **Credentials**: the default credential chain of the AWS SDK for Java v2 can get credentials through Pod Identity (the SDK reads `AWS_CONTAINER_CREDENTIALS_FULL_URI` and the token file that the webhook injects), so the application code needs no special handling. The precondition is that the policy was generated with `--with-pod-identity` (`onboard.sh` already does it).
- **The `Recipient` parameter**: the `DecryptRequest` of `KmsClient.decrypt` supports `recipient(RecipientInfo)` with the attestation document and `RSAES_OAEP_SHA_256`; the SDK does **not** ask the NSM for the attestation document for you and does not open `CiphertextForRecipient`. These two steps need NSM support: Java 17 has no ready NSM binding, so use JNI or a foreign function call to `/dev/nsm`, or call a small tool of the NSM API (as a fixed binary in the image, run in the same pod). This was not tested with Java.
- **Suggestion**: start from the example in the confidential blueprint (the sample repository that the Nitro Sandboxes section of the Amazon EKS User Guide points to) that is closest to your language; have your security team review a Java implementation before you use it. A CMS unwrapping can use `CMSEnvelopedData` of Bouncy Castle, with the algorithm RSA-OAEP (SHA-256, MGF1-SHA256).

## What the defaults do to your application

A sandbox pod has a set of rate limits and resource defaults. `onboard.sh` writes them **explicitly** into the pod annotations (the values are the AWS defaults); to change them use the matching options. **The default limits are set by AWS and can be low for some workloads, and the data path of a sandbox is not the same as that of an ordinary pod: before production raise them for your own workload and measure with your own load; do not copy the numbers of ordinary pods.**

| Annotation (`sandbox.amazonaws.com/...`) / option | Default | Effect on the application | Basis |
|---|---|---|---|
| `log-bandwidth` / `--log-bandwidth` | `2M` | **A process that writes logs to stdout/stderr is blocked (the write call stalls), logs are not dropped**; the last lines that are still queued when the pod exits can be lost | [public docs] default value; [measured] the backpressure and the lost last lines |
| `egress-packets-per-second`, `ingress-packets-per-second` / `--egress-pps`, `--ingress-pps` | `1500` | A service with many requests is limited in its packet rate | [public docs]; [measured] the default was enforced |
| `egress-bandwidth`, `ingress-bandwidth` / `--egress-bandwidth`, `--ingress-bandwidth` | `100M` | Limits the TCP throughput | [public docs]; [measured] |
| Bandwidth and packet rate | Two **independent** groups of token buckets | Raising only one has no effect; raise both | [measured]; [public docs] |
| `conntrack-limit` / `--conntrack` | `4096` | 4096 simultaneous connections per address family; range 64 to 65536; cannot be turned off (`0` and `disabled` make the pod fail) | [public docs] |
| `dns-packets-per-second` / `--dns-qps` | `100` | 100 DNS queries per second; maximum 512, `disabled` = no limit; `0` makes the pod fail | [public docs] |
| `overlay-disk-bandwidth`, `overlay-disk-iops` | `400M`, `1500` | Throughput and IOPS of the container writable layer and of emptyDir | [public docs] (`onboard.sh` has no option for them; change the manifest when you need it) |
| `hostNetwork: true` | Not supported | The pod fails to start | [public docs] |
| IMDS | Only `placement/region`, `placement/availability-zone`, `placement/availability-zone-id`, `services/domain` and `services/partition` can be read; all others return 404 | Use Pod Identity for AWS credentials | [public docs] |
| A sandbox without requests | A guest with 1 vCPU and about 145 MB | The application is starved | [measured] |
| Memory overhead | A fixed overhead of the RuntimeClass (512Mi for confidential, plus 16 MiB for every different image); when the request is above 1 GiB the usable memory is about 1 to 2% less than the request | Leave room in the request | [public docs] |
| SMT instance types (two threads per core, most Intel and AMD) | The two threads of one physical core do not run two different sandboxes at the same time, so the compute that a sandbox can use is about half of the advertised vCPUs | Use a multiple of 2 for CPU requests, or choose an instance type with one thread per core | [public docs] |
| Number of sandboxes | Neither the number of sandboxes nor the total sandbox vCPUs of a node exceeds 5 times the vCPUs of the node; half of it for instance types with CPU overcommit | When the extended resource `eks.amazonaws.com/nitro-sandbox` is used up, new pods stay Pending | [measured] the node advertised 20 (an instance type with 4 vCPUs); [public docs] |
| Ephemeral storage use | The use of emptyDir and of the container writable layer is **always 0** in the kubelet (the data is in the sandbox, and the node cannot see it) | Eviction and monitoring based on it do not work; write `ephemeral-storage` requests / limits, or use an emptyDir with `medium: Memory` and a `sizeLimit` | [public docs] |
| The CPU of the guest | The CPU use of the guest is not visible on the node (the firecracker process on the host shows only a tiny value) | Use pod-level metrics for monitoring, not node-level | [measured] |
| Annotations are read only at creation | To change an annotation, delete the pod and create it again | | [public docs] |
| The values are not checked against an upper limit | Very large numbers are accepted | The real limit is the data path of the sandbox, so measure with your own load after you raise them | [measured] |

## Nodes and pods in different subnets (VPC CNI custom networking)

Sandbox pods work with custom networking: the IP and the security group of the pod come from the pod subnet that the ENIConfig points to, and the node stays in its old subnet ([measured], see `lp/README-lp.md`, section 6b). The points: enable custom networking first and then let the nodes join, and replace nodes that already run; the pod subnet needs an egress route; narrow the pod security group in production. [inferred] A secondary CIDR and IPv6 clusters were not tested.

## Common errors

Only what was actually seen ([measured]) or covered by the offline tests (offline) is listed; the rest is tagged [inferred].

| Symptom | Cause | What to do |
|---|---|---|
| A pod stays `Pending`, the events have `Insufficient eks.amazonaws.com/nitro-sandbox` | The sandbox slots of the node are used up, or there is no sandbox node (the node group desired is 0) (offline) | Look at the slots with `lp/biz/node-health.sh`; scale up the node group or delete pods that are not used |
| A pod stays `Pending` with `didn't match Pod's node affinity/selector` | There is no node with `eks.amazonaws.com/nitro-sandbox=true`, or the node is not the AMI of this sample (offline) | See [node-health-check.md](node-health-check.md), section 2 |
| A pod is `Pending` with `untolerated taint` | The node group has a taint and the pod has no tolerations (offline) | `onboard.sh` writes them from `NODEGROUP_TAINTS` of `lp.env`; add them to a manifest that you write yourself |
| A pod is `Failed`, and the log or the termination message has `AccessDeniedException ... kms:Decrypt ... explicit deny` | The measurement (PCR17) of this pod is not in the key policy, or the attestation is not from an EKS sandbox ([measured] this is how the changed pod and the control pod are refused) | When the specification changed: generate the policy again and update the key policy (run `onboard.sh` again with the same arguments), then delete the pod and create it again |
| `AccessDeniedException` but the pod was not changed | The key policy was just changed and is not effective yet (a few seconds to more than ten); or the pod manifest was changed by a webhook after the policy was generated ([public docs]) | Wait and retry; generate the policy after all webhooks |
| `ImagePullBackOff` / `ErrImagePull` | The image is not in the ECR repository, the digest is wrong, or the node role has no pull permission for the repository ([measured] the node role can pull only from `nitrosbx-*` repositories) | Check that the repository name starts with the prefix; `onboard.sh` stops at once when it cannot find the image while it resolves the tag |
| `kms:Decrypt` reports `ValidationException ... five-minute age limit` | An attestation document older than 5 minutes was reused ([measured]) | Ask the NSM for a new one |
| `AccessDeniedException` at `secretsmanager:GetSecretValue` | The pod role is not in the resource policy of this secret, or the wrong secret was read ([inferred]) | `onboard.sh --check`; the secret name should be `nitrosbx/<app>-<name>` |
| The application exits at start, the log says `NoCredentialsError` / no credentials | No Pod Identity association, a wrong ServiceAccount, or the policy was not generated with `--with-pod-identity` ([inferred]) | `onboard.sh --check` shows the association; generate the manifest with `onboard.sh` |
| The pod does not start, the policy refuses it (at admission) | The specification changed after the policy was generated ([public docs]) | Generate the policy again |
| `onboard.sh` reports `namespace ... does not exist` | The administrator creates namespaces (offline) | The administrator runs `lp/admin/cluster-prepare.sh <ops-role-name> --namespace <ns>` |
| `onboard.sh` reports `refusing to write a key policy that is not the attestation gate` | The live key policy was changed by someone and is no longer "the gate" (offline) | Look in CloudTrail for who changed it; `--check` points to it |
| Logs are always slow, the application seems stuck | The default `log-bandwidth` of 2M applies backpressure ([measured]) | Raise `--log-bandwidth`, or write fewer logs |
| The throughput does not rise | Only the bandwidth or only the packet rate was raised ([measured]) | Raise both |
| `kubectl exec` is refused, `kubectl logs` cannot read | The policy denies exec (the default of the confidential profile); when logs are denied too, logs cannot be read either ([public docs]) | This is by design; it is recommended when you handle confidential data |
| `kubectl port-forward` cannot reach a service that listens only on `127.0.0.1` | [public docs] a known limit | Let the service listen on `0.0.0.0` |
| Other errors | | [inferred] For an error that was not seen, send the pod events and the output of `node-health.sh` to your support contact |

## What to do after a change

| Change | What to do |
|---|---|
| A new image (the digest changed) | `onboard.sh --app <app> --image <new reference> ...`: a new PCR17, the statement of this application in the key policy is updated, the pod is deleted and created again. The ciphertext does not have to be encrypted again |
| Change environment variables, args, mounts, securityContext | The same (a change of a pinned field = a new PCR17) |
| Change the rate-limit annotations or the requests | The pod is also created again; whether the annotations and the requests are part of the measurement depends on the genpolicy profile, so **to be safe run `onboard.sh` again as above** [inferred] |
| Change the password | `onboard.sh ... --secret <name>=<file> --reseal`; the application reads it again (the pod can stay as it is, because the ciphertext is in Secrets Manager; the application has to read it again) |
| Add an application | The administrator creates the namespace, then `onboard.sh --app <new application> ...` |
| Remove an application | `kubectl delete pod`, delete the role and the secret; the statement of the application in the key policy has to be removed by the administrator or ops by hand for now, [inferred] this version has no script for it |
| Upgrade the node AMI (a new bundle, a new guest image) | The computation of PCR0 and PCR17 may change with the guest image: after the AMI is changed, run `onboard.sh` again for every application and check the predicted value ([inferred] the rolling of an AMI was not tested) |

## Security and hardening

Who can write pod specifications, what the node can and cannot do, the policy for logs and exec, the root of trust of the key policy, audit alarms, and the checklist before production are in [security-and-hardening.md](security-and-hardening.md). **Before production, have your security team go through the checklist of that document.**
