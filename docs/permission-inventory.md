# Permission inventory: every AWS call in the scripts, to statement Sid, to resource pattern

This table is the list of calls that was obtained by scanning all scripts under `lp/` and `infra/` with `grep -oE 'aws <service> <action>'`, and then matching each call to a statement
of `lp/policy/*.json.tpl`. `lp/admin/policy-selftest.py` simulated every row of the table with real-shaped ARNs and condition keys, in both directions (`allowed`, and the overreaching
`implicitDeny`).

- In the resource column `<P>` is `PREFIX`; `R` / `A` are Region / account; "tag" means `aws:ResourceTag/Project=<P>` (change, delete, read) or `aws:RequestTag/Project=<P>` (create).
- The **build host** and the **node** use their own roles, which are not part of the ops policy; see the two sections at the end.
- The administrator scripts (`apply-policies.sh`, `cluster-prepare.sh`, `remove-policies.sh`) use administrator credentials and are not in this table.

## The ops role

| Step / script | Call | Statement Sid (`lp/policy/ops-policy.json.tpl`) | Resource / main conditions |
|---|---|---|---|
| all | `sts get-caller-identity` | (no permission needed) | - |
| ecr-repo | `ecr describe-repositories` / `list-tags-for-resource` / `describe-images` | `ReadEcrOwn` | `repository/<P>-*` |
| ecr-repo | `ecr create-repository --tags` (includes `ecr:TagResource`) | `CreateTagged` | `repository/<P>-*`, RequestTag, TagKeys={Project} |
| vendor | `ecr batch-check-layer-availability` / `initiate-layer-upload` / `upload-layer-part` / `complete-layer-upload` / `put-image` / `batch-get-image` | `EcrDemoImages` | only `repository/<P>-demo` |
| builder | `ssm get-parameter` (AMI id, release_version) | `SsmParams` | `parameter/aws/service/eks/optimized-ami/*` |
| builder | `iam create-role` (with the boundary) | `IamCreateRole` | `role/<P>-builder-role`, `iam:PermissionsBoundary=<P>-boundary`, RequestTag, TagKeys |
| builder | `iam tag-role` / `create-instance-profile` / `tag-instance-profile` | `CreateTagged` | the role / the instance profile of the same name |
| builder | `iam put-role-policy` (inline policy) | `IamRolePolicyTagged` | `<P>-builder-role`, ResourceTag + boundary |
| builder | `iam attach-role-policy` (SSM managed policy) | `IamAttachBuilder` | `iam:PolicyARN`=`AmazonSSMManagedInstanceCore`, ResourceTag + boundary |
| builder | `iam add-role-to-instance-profile` | `IamModifyTagged` | ResourceTag |
| builder | `iam get-role` / `get-role-policy` / `list-attached-role-policies` / `list-role-tags` / `get-instance-profile` / `list-instance-profile-tags` | `ReadIamOwn` | only our names (not by tag: a resource that does not exist has to give NoSuchEntity) |
| builder | `ec2 create-security-group` | `Ec2Create`, `Ec2SgVpc` | RequestTag; only the VPC of the cluster |
| builder | `ec2 run-instances` | `Ec2RunInstance`, `Ec2RunVolNic`, `Ec2RunImage`, `Ec2RunSubnet`, `Ec2RunTagged` | instance type in {BUILDER_TYPE, NODE_TYPE}, IMDSv2, RequestTag, AMI owner in {amazon, this account}, subnet in lp.env, SG tagged |
| builder | (tags of run-instances) `ec2:CreateTags` | `Ec2TagOnCreate` | `ec2:CreateAction=RunInstances` |
| builder | `iam:PassRole` | `IamPassBuilder` | `<P>-builder-role`, `iam:PassedToService=ec2.amazonaws.com` |
| builder | `ec2 describe-instances` / `describe-security-groups` / `describe-tags` / `describe-images` | `ReadRegional` | `*` + `aws:RequestedRegion` |
| builder / stop-builder | `ec2 start-instances` / `stop-instances` | `ModifyDeleteTaggedEc2` | ResourceTag of the instance |
| builder, ami, demo-image, policy | `ssm describe-instance-information` / `get-command-invocation` | `ReadRegional` | `*` + Region (these two SSM actions have no resource-level permission) |
| ami, demo-image, policy | `ssm send-command` (`infra/ssm-run.sh`, `ssm-ship.sh`) | `SsmSendTagged`, `SsmSendDoc` | ResourceTag of the instance; the document can only be `AWS-RunShellScript` |
| ami | `ec2 create-image` | `Ec2CreateImageSource`, `Ec2CreateImageNew` | ResourceTag of the source instance; RequestTag for the new AMI / snapshot, TagKeys in {Project, Name, SbxBundle, SbxFirecracker, SbxFcSha256, SbxRuntime} |
| ami | (tags of create-image) `ec2:CreateTags` | `Ec2ImageTagOnCreate` | `ec2:CreateAction=CreateImage` |
| ami | `ec2 describe-images`, `ec2 wait image-available` | `ReadRegional` | `*` + Region |
| node-role | `iam create-role` (with the boundary) | `IamCreateRole` | `role/<P>-node-role` |
| node-role | `iam attach-role-policy` (3 managed policies) | `IamAttachNode` | `iam:PolicyARN` in {AmazonEKSWorkerNodePolicy, AmazonEKS_CNI_Policy, AmazonEC2ContainerRegistryReadOnly} |
| node-role | `iam list-attached-role-policies` / `get-role` | `ReadIamOwn` | `role/<P>-node-role` |
| nodegroup | `ec2 create-launch-template` / `create-launch-template-version` / `describe-launch-templates` / `describe-launch-template-versions` | `Ec2Create`, `ModifyDeleteTaggedEc2`, `ReadRegional` | RequestTag; ResourceTag |
| nodegroup | `eks create-nodegroup --tags` | `EksNodegroupCreate`, `EksTagOnCreate` | `cluster/<cluster>`, RequestTag, TagKeys={Project} (`eks:TagResource` on the cluster ARN: EKS requires it when a node group is created with tags; found in a test run of the companion EKS sample) |
| nodegroup | `iam:PassRole` (node role to EKS) | `IamPassNode` | `<P>-node-role`, `iam:PassedToService` in {ec2, eks} |
| nodegroup | **FAS** (forward access session) EKS as the caller: `ec2:RunInstances` (instance, volume, network interface, AMI, subnet, SG, launch template, snapshot), `ec2:DescribeSubnets`, `ec2:DescribeLaunchTemplateVersions`, `iam:GetRole` / `ListAttachedRolePolicies` (cluster role and the service-linked role of the node group) | `Ec2Run*`, `Ec2RunClusterSg` (the cluster SG can be used only through the launch template), `ReadRegional`, `ReadEksRoles` | The same conditions as for the build host; the ARN of the cluster role comes from `eks:DescribeCluster` |
| nodegroup | `iam:CreateServiceLinkedRole` | `IamEksSlr` | only `AWSServiceRoleForAmazonEKSNodegroup` (when the account does not have it yet) |
| nodegroup | `eks describe-nodegroup` / `list-nodegroups` / `describe-access-entry` | `ReadEks` | the cluster, `nodegroup/<cluster>/<P>-*/*`, the access entry of the node role |
| nodegroup | `eks create-access-entry` (EC2_LINUX, node role) | `EksAccessEntryCreate` | `eks:accessEntryType=EC2_LINUX`, `eks:principalArn`=node role, no groups / username |
| nodegroup | `eks update-nodegroup-version` / `update-nodegroup-config` | `ModifyDeleteTaggedEks` | `nodegroup/<cluster>/<P>-*/*` + ResourceTag |
| nodegroup, all | `eks describe-cluster` (includes `update-kubeconfig`) | `ReadEks` | the cluster ARN |
| nodegroup, runtimeclass-check, pod-identity, demo-run | `kubectl` (not an AWS API) | EKS access entry (created by the administrator) | `AmazonEKSEditPolicy` limited to the `<P>-*` namespaces + the ClusterRole `<P>-ops-read` (read-only on nodes / namespaces / runtimeclasses, bound to the group `<P>-ops`; `AmazonEKSViewPolicy` has no nodes and no RuntimeClass [measured]) |
| kms-key | `kms create-key --policy --tags` | `KmsCreateKey`, `ModifyDeleteTaggedKms` (`PutKeyPolicy`: KMS takes the tags of the request as the tags of the new key for this decision) | RequestTag, TagKeys={Project}, Region |
| kms-key | `kms:TagResource` (`--tags`) | `KmsTagOnCreate` | `key/*` + RequestTag **and** ResourceTag (an Allow condition; no explicit Deny per prefix) |
| kms-key | `kms create-alias` | `KmsAlias` + `ModifyDeleteTaggedKms` | `alias/<P>-sbx`; the key is tagged |
| kms-key, policy, onboard | `kms describe-key` (by alias) / `get-key-policy` / `list-resource-tags` | `ReadKmsAlias`, `ReadKmsOwn` | alias `alias/<P>-sbx`; `key/*` and ResourceTag |
| kms-key, policy, onboard | `kms put-key-policy` (read, change, write) | `ModifyDeleteTaggedKms` | `key/*` + ResourceTag + Region |
| secret, onboard | `kms encrypt` | `ModifyDeleteTaggedKms` | as above (**no `kms:Decrypt`**) |
| secret, onboard | `secretsmanager create-secret --tags` | `CreateTagged` | `secret:<P>/*`, RequestTag |
| secret, onboard | `secretsmanager put-secret-value` / `put-resource-policy` | `ModifyDeleteTaggedSecrets` | `secret:<P>/*` + ResourceTag |
| secret, pod-identity, onboard | `secretsmanager describe-secret` / `get-resource-policy` | `ReadSecretsOwn` | `secret:<P>/*` (**no `GetSecretValue`**) |
| pod-role, onboard | `iam create-role` / `tag-role` (with the boundary) | `IamCreateRole`, `CreateTagged` | `role/<P>-pod-*` |
| pod-role, onboard | `iam update-assume-role-policy` | `IamPodRoleTagged` | `<P>-pod-*` + ResourceTag + boundary |
| pod-role, onboard | `iam get-role` / `list-role-policies` / `list-attached-role-policies` (checks that there is no policy) | `ReadIamOwn` | `<P>-pod-*` |
| pod-role | **no** `PutRolePolicy` / `AttachRolePolicy` | `DenyPodRoleIdentityPolicy` (explicit Deny) | `<P>-pod-*` |
| pod-identity, onboard | `eks create-pod-identity-association --tags` | `EksPodIdentityCreate`, `EksTagOnCreate` | the cluster, RequestTag |
| pod-identity, onboard | `iam:PassRole` (pod role to EKS Pod Identity) | `IamPassPod` | `<P>-pod-*`, `iam:PassedToService=pods.eks.amazonaws.com` |
| pod-identity, onboard | `eks list-pod-identity-associations` / `describe-pod-identity-association` | `ReadEks` | the cluster; `podidentityassociation/<cluster>/*` |
| demo-image, onboard | `ecr describe-images` (to get the digest) | `ReadEcrOwn` | `repository/<P>-*` |
| env-check | `iam get-policy` / `get-policy-version` | `ReadIamOwn` | `policy/<P>-boundary`, `policy/<P>-ops`, `policy/<P>-ops-?` |
| env-check | `iam simulate-principal-policy`, `iam get-role` / `list-attached-role-policies` (read itself) | `ReadOpsSelf` | only the ops role itself (`__OPS_ROLE__`) |
| env-check | `ec2 describe-subnets` / `describe-route-tables` / `describe-instance-type-offerings` | `ReadRegional` | `*` + Region |
| cleanup | `eks delete-nodegroup` / `delete-access-entry` / `delete-pod-identity-association` | `ModifyDeleteTaggedEks` | ResourceTag |
| cleanup | `ec2 delete-launch-template` / `delete-security-group` / `terminate-instances` / `deregister-image` / `delete-snapshot` | `ModifyDeleteTaggedEc2` | ResourceTag + Region |
| cleanup | `kms delete-alias` / `schedule-key-deletion` | `KmsAlias`, `ModifyDeleteTaggedKms` | as above |
| cleanup | `secretsmanager delete-secret` | `ModifyDeleteTaggedSecrets` | as above |
| cleanup | `ecr delete-repository` | `ModifyDeleteTaggedEcr` | `repository/<P>-*` + ResourceTag |
| cleanup | `iam detach-role-policy` / `delete-role-policy` / `remove-role-from-instance-profile` / `delete-instance-profile` / `delete-role` | `IamRolePolicyTagged`, `IamModifyTagged` | our three name patterns + ResourceTag |
| cleanup | `kms list-aliases`, `secretsmanager list-secrets`, `tag get-resources`, `eks list-nodegroups` | `ReadRegional`, `ReadEks` | list actions have no resource; limited to the Region |
| biz/node-health (all read-only) | `sts get-caller-identity`; `eks describe-cluster` / `describe-nodegroup`; `ec2 describe-launch-template-versions` / `describe-images` / `describe-instances`; `kms describe-key` / `get-key-policy`; `iam list-role-policies` / `list-attached-role-policies`; `aws eks update-kubeconfig` (writes only a local file) | `ReadEks`, `ReadRegional`, `ReadKmsOwn` / `ReadKmsAlias`, `ReadIamOwn` | No new statement is needed. The reads of `kubectl` go through the access entry (`<P>-ops-read` cluster read-only + the edit policy limited to the namespaces) |

## The build host role `<P>-builder-role` (boundary intersected with the inline policy + AmazonSSMManagedInstanceCore)

| Call (on the build host) | Source | Statement |
|---|---|---|
| SSM Agent: `ssm:UpdateInstanceInformation`, `ssmmessages:*`, `ec2messages:*` and others | managed policy `AmazonSSMManagedInstanceCore` | boundary `SsmManagedInstance` (`aws:PrincipalArn` = build host role, Region) |
| `ecr get-login-password` | `infra/remote/tools.sh` (genpolicy, docker) | inline `EcrAuthToken` + boundary `EcrAuthToken` (`*`, a limit of ECR; conditions: Region / principal) |
| `ecr batch-get-image` / `get-download-url-for-layer` (Firecracker artifact, demo image, image resolved by genpolicy) | `infra/remote/ami.sh`, docker, genpolicy | inline `EcrPullPrefixRepos` + boundary `BuilderEcrPull`: `repository/<P>-*` |
| `ecr describe-images` | `tools.sh image-build` | as above |
| `docker push` (`InitiateLayerUpload` ... `PutImage`) | `tools.sh image-build` | inline `EcrPushDemoRepo` + boundary `BuilderEcrPush`: only `repository/<P>-demo` |
| the public bucket `amazon-eks` (anonymous) | the AWS script, genpolicy | no IAM permission needed (unsigned request) |

The build host has **no** S3, KMS, Secrets Manager or EC2 write permission.

## The node role `<P>-node-role` (three AWS managed policies intersected with the boundary)

| Call | Actions in the managed policy | Boundary statement |
|---|---|---|
| kubelet / VPC CNI read EC2, create ENIs, assign IPs | `AmazonEKSWorkerNodePolicy`, `AmazonEKS_CNI_Policy` | `NodeDescribe`, `NodeEniOps`, `NodeEniTagOnCreate`, `NodeEniTagOwnPrimary` (Region + principal) |
| nodeadm: `eks:DescribeCluster`; Pod Identity Agent: `eks-auth:AssumeRoleForPodIdentity` | `AmazonEKSWorkerNodePolicy` | `NodeEksReads` (only this cluster) |
| pull images: `ecr:GetAuthorizationToken`, `BatchGetImage`, `GetDownloadUrlForLayer`, `BatchCheckLayerAvailability`, `ListImages`, `DescribeImages` | `AmazonEC2ContainerRegistryReadOnly` | `EcrAuthToken`; `NodeEcrOwnImages` (`repository/<P>-*`); `NodeEcrAddonImages` (the account that holds the EKS add-on images) |

The node role has **no** KMS or Secrets Manager permission (confidential mode treats the parent instance, that is the node, as not trusted). The parts of the managed policies that are wider than the boundary are cut off by the boundary; the `node` class of
`policy-selftest.py` reads the real documents of the three managed policies with `iam:GetPolicyVersion`, intersects them with the boundary and then simulates.

## The pod roles `<P>-pod-*` (zero identity policies)

No identity policy. The permissions come only from resource policies: `AttestedDecrypt<App>` of the KMS key policy (`kms:Decrypt`, which needs `kms:RecipientAttestation:PCR17` and `PCR8:ServiceName`) and the resource policy of the
ciphertext secret (only `secretsmanager:GetSecretValue`). The boundary statements `PodSecretRead` and `PodKeyDecrypt` are its upper limit.

## IAM quota needed besides this table

Managed policies on the ops role: 3 policies `<P>-ops*` of this sample (`apply-policies.sh` checks against the real quota of the account and stops before it writes).
