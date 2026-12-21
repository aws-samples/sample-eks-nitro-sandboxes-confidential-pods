# Architecture and sequence diagrams (Mermaid)

> The seven figures of this sample as Mermaid source. GitHub renders them in the page. The same figures are embedded in [design.md](design.md); when you change a figure, change both places.
> Every Mermaid block starts with a `---` / `title:` front matter block. Only flowchart and sequenceDiagram are used.
> Evidence tags: [measured] = result of a test run, [public docs] = from the public documentation, [inferred] = reasoning, not tested. The figures only describe the design. The results of the three demo pods [measured] are in [test-results.md](test-results.md).

## Figure 1: Components

Cylinders are AWS managed services. The ops machine and the build host talk only through SSM. The nodes of the node group start from the node AMI; a sandbox pod runs in a Firecracker microVM.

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

## Figure 2: One read of a secret with attestation

The application in the sandbox asks the NSM for an attestation document, reads the ciphertext, and calls KMS `Decrypt` with the document as `Recipient`.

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

## Figure 3: Trust boundary

The node (the parent instance) and the sandbox are side-by-side VMs on the Nitro Hypervisor. The node is outside the trust boundary; KMS verifies the attestation outside the boundary.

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

## Figure 4: Decision structure of the key policy

When any Deny matches, the request is refused. When neither Deny matches, the Allow of that application is still needed.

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

## Figure 5: Deployment sequence

The order of the work from the administrator's one-time step to the three demo pods.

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

## Figure 6: Permission layers

Who can give what to whom: the boundary caps the three kinds of roles that ops creates.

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

## Figure 7: The three demo pods

The same KMS gate gives three results. The results [measured] are in `docs/test-results.md`.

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
