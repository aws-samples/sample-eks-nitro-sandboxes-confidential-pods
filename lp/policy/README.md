# lp permission policies: statement to script step

Evidence tags: [measured] = observed in a test account; [public docs] = public documentation; [inferred] = not tested. In this document "simulation" means
`iam:SimulateCustomPolicy` (read-only, it changes nothing in IAM); it is not the same as a real run in your account.

## 1. Files and rendering

| File | What it becomes | Who uses it |
|---|---|---|
| `ops-policy.json.tpl` | The customer managed policies `<PREFIX>-ops`, `<PREFIX>-ops-2`, `<PREFIX>-ops-3` (split in the order of the statements, each at most 6144 characters, explicit Deny statements first); they are attached to the **existing** instance role of the ops machine | `00-env-check.sh`, `10-deploy.sh`, `90-cleanup.sh`, `biz/onboard.sh` (all under `lp/`) on the ops machine |
| `boundary-policy.json.tpl` | The customer managed policy `<PREFIX>-boundary`. It is **attached to no role**; it is only the permissions boundary of the three kinds of roles that ops creates (build host, node, pod) | Passed when ops creates a role |
| `builder-policy.json.tpl` | The inline policy of the build host role `<PREFIX>-builder-role` (ops runs `put-role-policy` in the `builder` step) | The build host |
| Node role | No policy file of its own: the intersection of three AWS managed policies (`AmazonEKSWorkerNodePolicy`, `AmazonEKS_CNI_Policy`, `AmazonEC2ContainerRegistryReadOnly`) with the boundary | The node |
| Pod roles `<PREFIX>-pod-*` | **Zero identity policies**; the permissions come only from the KMS key policy and the resource policy of the secret | The pod |

Placeholders: `__ACCOUNT__ __REGION__ __PREFIX__ __CLUSTER__ __CLUSTER_ROLE_ARN__ __CLUSTER_SG__ __VPC__ __BUILDER_SUBNET__ __SUBNETS_ARN_LIST__ __BUILDER_TYPE__ __NODE_TYPE__ __EKS_ECR_ACCOUNT__ __OPS_ROLE__`.
The cluster information before the last four is read by `apply-policies.sh` with `eks:DescribeCluster`; `__OPS_ROLE__` is the argument of `apply-policies.sh <ops-role-name>` and is used only in `ReadOpsSelf`.
`lp/00-env-check.sh` renders with the same role name and compares the result one by one with the attached policies. `--render-only` works with any role name (the role does not have to exist).
**The administrator and the operator must use the same `lp.env`**: `CLUSTER`, `SUBNETS`, `BUILDER_SUBNET`, `BUILDER_TYPE` and `NODE_TYPE` are written into the conditions, so when one of them changes the
administrator has to run `apply-policies.sh` again.

## 2. Size and quota

[measured] (an IAM simulation of the rendered policies, a prefix of 5 characters, an ops role name of 53 characters; output of `apply-policies.sh --render-only`; the sizes depend on the length of the prefix):

| Part | characters / 6144 | statements |
|---|---|---|
| `<P>-ops` | 5922 | 20 |
| `<P>-ops-2` | 5915 | 15 |
| `<P>-ops-3` | 5049 | 17 |
| `<P>-boundary` | 4701 | 13 |
| inline policy of the build host | 695 | 3 |

The ops policy is 3 managed policies and 52 statements. The split points depend on the length of the ops role name, so env-check has to render with the same role name. **Quota**: the IAM quota "managed policies per role"
is 20 by default and can be raised to 25 ([public docs], IAM quotas page); older accounts may still have 10. The ops role may already have the policies of the companion samples attached (3 for the EKS sample,
3 per prefix for the EC2 sample); `apply-policies.sh` reads the real quota of the account and counts before it writes, and stops when the limit would be exceeded (when the quota cannot be read it counts with 10).

## 3. Principles

- Every statement gives only the narrowest resource that the API supports. Creating needs `aws:RequestTag/Project=<PREFIX>` and limits the tag keys with `aws:TagKeys`; changing and deleting need `aws:ResourceTag/Project=<PREFIX>`; EC2 tags
  can be set only at creation (`ec2:CreateAction`); list / Describe calls that have no resource-level permission use `Resource: *` and are limited by `aws:RequestedRegion`.
- Ops **must pass the boundary** when it creates a role (`iam:PermissionsBoundary=<PREFIX>-boundary`) and can create only three kinds of names: `<P>-builder-role`, `<P>-node-role`, `<P>-pod-*`. Explicit Deny: changing the boundary,
  replacing the boundary, attaching or writing identity policies on pod roles.
- `iam:PassRole` has three statements by role name and service: build host role to `ec2.amazonaws.com`, node role to `ec2` / `eks`, pod role to `pods.eks.amazonaws.com`.
- The caller of `eks:CreateNodegroup` must have forward access session (FAS) permissions itself (EKS runs `ec2:RunInstances`, `DescribeSubnets` and `DescribeLaunchTemplateVersions` as the caller), and EKS reads the cluster role and the
  service-linked role of the node group with the credentials of the caller (`ReadEksRoles`). Both points come from a test run of the companion EKS sample [measured].
- Ops has **no** `kms:Decrypt` (and no `ReEncrypt*`, `CreateGrant`, `GenerateDataKey`), no `secretsmanager:GetSecretValue`, no `iam:CreatePolicy*`, no `ssm:StartSession`, no `ec2:CreateVolume/CreateSnapshot/RegisterImage`, and no
  ECR `GetAuthorizationToken` (the image build and push are done on the build host with the role of the build host).
- Ops tags KMS keys with `KmsTagOnCreate`: an **Allow** condition (the request tag and the existing tag of the key must both be `Project=<PREFIX>`), and **not** an explicit Deny per prefix. An explicit Deny applies to every policy on the role,
  so when several prefixes share one ops role, the Deny of each prefix would block `CreateKey --tags` of the other prefix (found in a test run of the companion samples [measured]).
- There is no wildcard action of `iam:*` / `kms:*` / `eks:*` / `ecr:*` / `secretsmanager:*` / `ssm:SendCommand`; `ssm:SendCommand` works only on tagged instances and the document `AWS-RunShellScript`.
- There is no `autoscaling:*`: this sample uses a managed node group and creates no ASG, so the upgrade paths of the companion samples ("pin the version in the ASG / no StartInstanceRefresh") do not exist here. A node group changes its AMI with
  `eks:UpdateNodegroupVersion` (only on the node group of this sample).

## 4. Ops statement to script step

The complete table "call -> Sid -> resource" (made by scanning the scripts with grep) is in `docs/permission-inventory.md`. The statements at a glance:

| Sid | What it allows or denies | Step that uses it |
|---|---|---|
| `DenyBoundaryEdit`, `DenyBoundarySwap`, `DenyPodRoleIdentityPolicy` | **Explicit Deny**: change or delete the boundary policy; `Put/DeleteRolePermissionsBoundary`; `AttachRolePolicy` / `PutRolePolicy` on `<P>-pod-*` | No step uses them |
| `ReadRegional` | The EC2 Describe calls that the scripts really make (not `ec2:Describe*`), `kms:ListAliases`, `secretsmanager:ListSecrets`, `ssm:DescribeInstanceInformation` / `GetCommandInvocation`, `tag:GetResources`; `Resource: *` + Region | All probes, env-check, cleanup |
| `ReadKmsOwn`, `ReadKmsAlias` | `kms:DescribeKey/GetKeyPolicy/ListResourceTags`: only keys with `Project=<P>`; by alias `alias/<P>-sbx` only `DescribeKey` (the NotFoundException is needed while the key does not exist) | kms-key, policy, onboard, cleanup |
| `ReadIamOwn`, `ReadOpsSelf`, `ReadEksRoles` | Read only the three role name patterns of this sample, the instance profile of the build host, the three policy names; the ops role can read and simulate only itself; the cluster role and the service-linked role of the node group (EKS reads them as the caller) | All IAM probes, env-check, nodegroup |
| `ReadSecretsOwn`, `ReadEcrOwn`, `ReadEks` | `secret:<P>/*` (only `DescribeSecret`, `GetResourcePolicy`); `repository/<P>-*`; the cluster, `nodegroup/<cluster>/<P>-*/*`, the access entry of the node role, Pod Identity associations | Probes |
| `SsmParams` | Only `parameter/aws/service/eks/optimized-ami/*` | builder |
| `EcrDemoImages` | Layer upload + `PutImage` + pull, only `repository/<P>-demo` | vendor |
| `Ec2RunInstance`, `Ec2RunVolNic`, `Ec2RunImage`, `Ec2RunSubnet`, `Ec2RunTagged`, `Ec2RunClusterSg` | `ec2:RunInstances`, one statement per resource type: instance type in {build host type, node type}, IMDSv2, request tags; AMI owner in {amazon, this account}; subnets only those of lp.env; SG / launch template / snapshot must be tagged; the cluster SG can be used only through the launch template | builder; nodegroup (FAS) |
| `Ec2Create`, `Ec2SgVpc`, `Ec2TagOnCreate` | Create a launch template / security group (request tags, only in the cluster VPC); tag at creation | builder, nodegroup |
| `Ec2CreateImageSource`, `Ec2CreateImageNew`, `Ec2ImageTagOnCreate` | `ec2:CreateImage`: the source instance must be tagged; the new AMI / snapshot must have request tags, with tag keys in {Project, Name, SbxBundle, SbxFirecracker, SbxFcSha256, SbxRuntime} | ami |
| `ModifyDeleteTaggedEc2` / `Kms` / `Secrets` / `Ecr` / `Eks` | Change and delete actions, one service at a time: ARN + ResourceTag + Region | builder (Start/Stop), nodegroup, cleanup, kms-key, secret |
| `IamCreateRole`, `CreateTagged`, `IamRolePolicyTagged`, `IamPodRoleTagged`, `IamAttachBuilder`, `IamAttachNode`, `IamModifyTagged`, `IamPassBuilder/Node/Pod`, `IamEksSlr` | Role life cycle, all limited by name + boundary + tag; the managed policies that can be attached are only the SSM policy for the build host and the three policies for the node | builder, node-role, pod-role, onboard, cleanup |
| `KmsCreateKey`, `KmsTagOnCreate`, `KmsAlias` | Create a key (request tags), tag at creation, the alias `alias/<P>-sbx` | kms-key |
| `EksNodegroupCreate`, `EksPodIdentityCreate`, `EksAccessEntryCreate`, `EksTagOnCreate` | Create a node group / Pod Identity association (request tags); create an `EC2_LINUX` access entry only for the **node role**, no groups / username | nodegroup, pod-identity, onboard |
| `SsmSendTagged`, `SsmSendDoc` | `ssm:SendCommand` only on tagged instances and only with `AWS-RunShellScript` | ami, demo-image, policy |

## 5. The boundary `<PREFIX>-boundary`

Every statement uses `aws:PrincipalArn` to say for which kind of role it is.

| Sid | Who | What it allows |
|---|---|---|
| `SsmManagedInstance` | build host | The action list of the SSM Agent (concrete actions, plus `ssmmessages:*` and `ec2messages:*`), limited to the Region, without `ssm:GetParameter(s)` |
| `NodeDescribe`, `NodeEniOps`, `NodeEniTagOnCreate`, `NodeEniTagOwnPrimary` | node | EC2 reads and ENI operations that the kubelet / VPC CNI need (limited to the Region; tagging an ENI only at creation or on the primary interface of the node with its own Project tag) |
| `NodeEksReads` | node | `eks:DescribeCluster`, `eks-auth:AssumeRoleForPodIdentity`, only for this cluster |
| `NodeEcrAddonImages`, `NodeEcrOwnImages` | node | Pull from the account that holds the EKS add-on images; pull from `repository/<P>-*` (including `ListImages`, `DescribeImages`) |
| `EcrAuthToken` | node, build host | `ecr:GetAuthorizationToken` (only `*` is possible; no Region condition, because the kubelet asks for a token in the Region of the add-on images) |
| `BuilderEcrPull`, `BuilderEcrPush` | build host | Pull from `repository/<P>-*`; push only to `repository/<P>-demo` |
| `PodSecretRead`, `PodKeyDecrypt` | pod roles | `secretsmanager:GetSecretValue` (`secret:<P>/*`); `kms:Decrypt` (keys with the tag `Project=<P>`). This is only an upper limit: the role has no identity policy, and the real authorization and the attestation conditions are in the key policy |

The node role has **no** KMS or Secrets Manager permission; the build host role has **no** S3, KMS, Secrets Manager or EC2 write permission. The `boundary`, `builder` and `node` cases of `policy-selftest.py` verify this.

## 6. The KMS key policy (the gate)

`infra/manifests/kms-key-policy.json` is the template (its shape comes from the confidential example of the AWS sample repository, with one change: the PCR17 Deny accepts a **list**, so that the demo and several
business applications can share one key). The `kms-key` step creates the key with a policy that has no `AttestedDecrypt` statement and a PCR17 list of all zeros, so the key denies every decryption from the moment it exists.
The `policy` step and `onboard.sh` read, change and write: they add or replace `AttestedDecrypt<App>` (principal = the pod role of that application; conditions `kms:RecipientAttestation:PCR17` and `PCR8:ServiceName=eks.amazonaws.com`),
update the Deny list to all approved measurements, and always keep the two explicit Deny statements. Before and after the write `lp/kp-verify.jq` checks that "this is really the gate" (the shape, and no other Allow that can reach
the decryption, including wildcards such as `kms:De*`). The `keypolicy` class of `policy-selftest.py` simulates this policy as a resource policy: an approved measurement gives allowed; a changed pod (another PCR17), a control pod
without attestation, and a correct PCR17 that does not come from an EKS sandbox give explicitDeny; the ops role and other pod roles have no Allow.

## 7. Cross-prefix, union and companion samples

The cases of `policy-selftest.py`:

- Every write action of this policy is tested against resources of other prefixes (by default `nitrosbx` and two other prefixes) and must be implicitDeny (`cross-prefix`).
- `twin`: the ops policies of the companion EKS sample and the companion EC2 sample are tested with the same write actions against **our** resources (our names, our tag value) and must be implicitDeny (resources that are not bound to a prefix are
  excepted: AMI owner, subnets, the SSM document, service-linked roles).
- `union`: every action that we must allow is tested again against the union of the policies "ours + the companion samples + another prefix of this sample" and must still be allowed; a denial is reported as `CONFLICT` and counted in `eks-conflicts`.

Simulation result [measured] (a simulation, run twice with two different prefixes, the other prefix and the three prefixes of the companion samples were added to the union): `cases: ops 615 (cross-prefix 170) boundary 137 builder 38 node 35 keypolicy 11 twin 121x4 union 164 ... eks-conflicts 0 bad 0`.
Control experiment: when the ops policy is broken on purpose (add `kms:Decrypt`, leave only half of `DenyBoundarySwap`, remove the boundary condition of the role creation), BAD lines appear, which shows that the cases catch such errors.
**A real run with an ops role that has only the policies of this sample was done once** (see `lp/README-lp.md`, section 7, and `docs/test-results.md`); the simulation is not a replacement for it in your account. See also `docs/permission-inventory.md`.

## 8. Validation

`lp/admin/apply-policies.sh <role-name> --render-only` renders and calls `aws accessanalyzer validate-policy --policy-type IDENTITY_POLICY` for each part; an ERROR or SECURITY_WARNING makes the script fail. [measured] The boundary, `-ops`, `-ops-2`, `-ops-3` and the inline policy of
the build host all had 0 ERROR / SECURITY_WARNING / WARNING / SUGGESTION findings. validate-policy also caught one wrongly written action name (see section 9).

## 9. The remaining `Resource: *` (AWS has no resource-level permission) and the accepted risks

`Resource: *` appears only in:

| Statement | Why `*` |
|---|---|
| `ReadRegional` | List / Describe actions have no resource-level permission ([public docs], Service Authorization Reference); limited to the Region, and for EC2 only the Describe calls that the scripts really make. It can still read information of others in the Region (launch template contents, names of aliases and secrets, SSM command output): do not put secrets in user data in the same account |
| `KmsCreateKey` | The key does not exist yet when it is created; request tags, TagKeys and Region are required |
| `DenyBoundarySwap` | An explicit Deny; it only takes permissions away |
| Boundary `SsmManagedInstance`, `NodeDescribe`, `NodeEniOps`, `EcrAuthToken` | The SSM Agent, EC2 Describe / ENI operations and `ecr:GetAuthorizationToken` have no resource-level permission; there is `aws:PrincipalArn`, and in most of them the Region |
| `EcrAuthToken` of the inline policy of the build host | Same; Region |

Risks that are accepted or left to the administrator:

- **Ops is the administrator of the key**: `kms:PutKeyPolicy` is limited to tagged keys. Ops has no IAM permission `kms:Decrypt`, but it can change the key policy, so in theory it could remove the two Deny statements, add an Allow for itself, and then decrypt.
  The change appears in CloudTrail, `lp/10-deploy.sh` and `onboard.sh` check before and after each write that the policy is still the gate, and `--check` finds a policy that was changed; but this is not prevention. It is a trust assumption of the sample
  (ops is the deployer). In production leave `kms:PutKeyPolicy` to a separate role, or limit it with an SCP.
- **The trust policy of `iam:CreateRole` is not restricted**: ops can create a `<P>-pod-x` that trusts any principal. It is still capped by the boundary and has no identity policy (`DenyPodRoleIdentityPolicy`); whoever gets it can do only what the key policy
  and the resource policy of the secret explicitly grant to this role name.
- **Read-only access limited by name** (`ReadIamOwn`, `ReadSecretsOwn`, `ReadKmsAlias`): IAM and secrets cannot be limited by tag (a resource that does not exist has to give NotFound); a resource that has the same name but is not ours is refused by
  the scripts by looking at the tag. These names are specific to this sample.
- **Overlapping names**: `PREFIX` may contain `-`; when one prefix is the other plus `-xxx`, the parts that are limited by name overlap; change and delete additionally need the `Project` tag. Do not use such prefixes for two deployments in the same account.
- **Tag authorization is eventually consistent**: the tags of a new key or role need a few seconds to work for `aws:ResourceTag`. The scripts retry only AccessDenied (`retry_denied`, 10 times x 6 seconds, logged) and stop on every other error.
  The only exception is `invalid principals` of `kms put-key-policy` (KMS cannot see a role that was just created yet): up to 12 retries x 5 seconds, logged.
- **The resource type of `CreateImage`**: the IAM documentation describes the resource types of `ec2:CreateImage` as instance + image (+ snapshot); if a real run shows that `volume` is also needed, add a line to `Ec2CreateImageNew`. [inferred] Not verified in a real run.
- **`ListImageReferrers` in ECR**: in the first phase the CloudTrail event name `ListImageReferrers` was seen on the node, but `validate-policy` says that `ecr:ListImageReferrers` is not an IAM action (writing it in the boundary is judged INVALID_ACTION, so it was removed). The node can pull images
  because of `ecr:BatchGetImage` / `ListImages` / `DescribeImages` in the managed policy, and the boundary keeps these for the `<P>-*` repositories; which action authorizes it in fact is [inferred] and has to be confirmed in a real run.
