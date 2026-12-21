# Egress allow-list (by kind of machine)

This document lists the host names that each kind of machine of this sample has to reach. Evidence tags: [measured] = names
observed with a DNS capture (tcpdump) in a test account; [public docs] = public documentation or script source; [inferred] = not measured
with resolver logs; check it with Route 53 Resolver query logs before you rely on it.

**Summary**: the only non-AWS domain in the AMI build on the build host is `github.com` (Firecracker download, and its redirect target
`release-assets.githubusercontent.com`). By default (`FIRECRACKER_SOURCE=ecr`) this sample brings Firecracker in through your own ECR
repository, so **GitHub does not have to be allowed**. Nodes and pods do not contact GitHub at run time [measured: no GitHub name in the
names captured on the node].

Replace `<region>` and `<account>` with your Region and account. AWS service names can use a VPC endpoint when you have one, so they do not
have to go through the NAT gateway.

## 1. The ops machine (SSM only, no Internet)

`aws` and `kubectl` on the ops machine have to reach these AWS APIs (through VPC endpoints or your existing egress proxy):

| Host name | Used for | Evidence |
|---|---|---|
| `sts.<region>.amazonaws.com` | identity, `aws eks get-token` | [inferred] |
| `ec2.<region>.amazonaws.com` | build host, launch template, AMI, security group | [inferred] |
| `eks.<region>.amazonaws.com` | node group, Pod Identity, `update-kubeconfig` | [inferred] |
| `iam.amazonaws.com` | roles, instance profile (IAM is a global service) | [inferred] |
| `api.ecr.<region>.amazonaws.com` | repository, layer upload of the Firecracker artifact (the `aws ecr` layer upload calls; no docker needed) | [inferred] |
| `kms.<region>.amazonaws.com` | create the key, change the key policy, encrypt | [inferred] |
| `secretsmanager.<region>.amazonaws.com` | secrets | [inferred] |
| `ssm.<region>.amazonaws.com` | send commands to the build host, read the public parameter of the AMI | [inferred] |
| `tagging.<region>.amazonaws.com` | cross-check at cleanup (tag index) | [inferred] |
| `servicequotas.us-east-1.amazonaws.com` | optional: read the quota "managed policies per role" | [inferred] |
| the API address of the EKS cluster (`<id>.<suffix>.<region>.eks.amazonaws.com`) | `kubectl` | [inferred] |
| `access-analyzer.<region>.amazonaws.com` | only the administrator's `apply-policies.sh` (`validate-policy`) | [inferred] |

The ops machine needs no S3, no GitHub and no Docker Hub.

## 2. The build host (private subnet + NAT)

| Host name | Used for | Evidence |
|---|---|---|
| `al2023-repos-<region>-<id>.s3.dualstack.<region>.amazonaws.com` | `dnf install erofs-utils` (AWS script), `dnf install docker` (demo image) | [measured] (DNS capture on the build host) |
| `amazon-eks.s3.us-west-2.amazonaws.com` | the runtime archive (about 40 MB), the EIF of the guest (about 13 MB), the guest disk image (2 GiB, uncompressed); the genpolicy archive and its signature file. Public bucket, anonymous read; the AWS script first signs the request with the instance role and, when that fails, retries without signature (one `retrying with an unsigned request` line in the log; harmless) | [measured] (DNS capture; the bucket is in us-west-2, so the access is cross-Region) |
| `github.com` + `release-assets.githubusercontent.com` | **only with `FIRECRACKER_SOURCE=github`**: the Firecracker archive and its `.sha256.txt` | [measured] (not needed with the default `ecr`) |
| `ssm.<region>`, `ssmmessages.<region>`, `ec2messages.<region>` `.amazonaws.com` | SSM Agent (the ops machine drives the build host through SSM) | [measured] (the build host came online); host names [inferred] |
| `api.ecr.<region>.amazonaws.com` | fetch the Firecracker artifact (`batch-get-image`, `get-download-url-for-layer`), `get-login-password` | [inferred] |
| `<account>.dkr.ecr.<region>.amazonaws.com`, `prod-<region>-starport-layer-bucket.s3.<region>.amazonaws.com` | `docker push`, genpolicy resolving the image (ECR stores the layers under this S3 host name) | [inferred] (the same names on the node side were [measured]) |
| `registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com` | the base image `python:3.12-slim-bookworm` of the demo image (Docker Hub). When they are not allowed, point `DEMO_BASE_IMAGE` of `lp.env` at your own image (an ECR pull-through cache or a registry) | [inferred] (derived from the Dockerfile, not captured) |
| `pypi.org`, `files.pythonhosted.org` | `pip install` of the demo image (four dependencies, boto3 and others). When they are not allowed, use your own PyPI mirror; the Dockerfile has to be changed | [inferred] (same) |

The role of the build host has only the SSM managed policy plus ECR pull and push on the `<PREFIX>-*` repositories, and **no S3 permission**
(the public bucket is read anonymously).

## 3. The node (run time)

[measured] (capture on `:53` on the node while pods were started):

| Host name | Used for |
|---|---|
| the API address of the EKS cluster (form `*.gr7.<region>.eks.amazonaws.com`) | kubelet, nodeadm |
| `<account>.dkr.ecr.<region>.amazonaws.com`, `api.ecr.<region>.amazonaws.com` | pull images |
| `prod-<region>-starport-layer-bucket.s3.<region>.amazonaws.com` | ECR image layers |
| `ec2.<region>.amazonaws.com` | VPC CNI |
| `sts.<region>.amazonaws.com`, `eks-auth.<region>.amazonaws.com` | Pod Identity Agent |
| `public.ecr.aws`, `api.ecr-public.us-east-1.amazonaws.com` and one CloudFront name | only when public images are used |
| AWS telemetry host names (not listed here) | AWS components |

The node AMI is built once on the build host. At run time the node **does not contact GitHub or the `amazon-eks` bucket** [measured: not
in the names captured]. The node group does not need SSM: when Default Host Management Configuration (DHMC) is on in the account, the node
registers itself; this sample adds no SSM permission to the node role.

## 4. The pod (the guest in a confidential-sandbox)

[inferred] (from observations in the first phase and from public documentation; not captured):

| Destination | Used for |
|---|---|
| `kms.<region>.amazonaws.com`, `secretsmanager.<region>.amazonaws.com`, `sts.<region>.amazonaws.com` | the demo application: read the secret, `kms:Decrypt` with attestation, calls after it got the Pod Identity credentials |
| `169.254.169.123` (Amazon Time Sync) | guest clock; [public docs] this is not controlled by the policy |
| `169.254.170.23` (Pod Identity Agent) | credentials; [public docs] this is not controlled by the policy |
| the VPC DNS resolver | resolves the names above (default 100 QPS per pod, `lp/biz/onboard.sh --dns-qps`) |

The network of the pod is an ordinary VPC IP address that the VPC CNI of the node assigns [measured]; security groups and network policies work by pod
IP. Add the external dependencies of your own application separately.

## 5. How to check

Use Route 53 Resolver query logs (or the audit mode of DNS Firewall) over one complete run of `lp/10-deploy.sh` and `lp/biz/onboard.sh`, and compare
the names that were queried with this table item by item. For rows tagged [inferred] your own logs decide.
