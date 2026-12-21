#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""lp/admin/policy-selftest.py - read-only self-test of the RENDERED policies (iam:SimulateCustomPolicy, nothing changes in IAM).
Run after `lp/admin/apply-policies.sh <ops-role-name> --render-only`:
    PREFIX=nitrosbx ACCOUNT=<acct> REGION=<region> CLUSTER=<cluster> python3 lp/admin/policy-selftest.py
Classes (label in the output):
  ops       the ops policy parts (<P>-ops, -ops-2, ...): every call the scripts make, with realistic ARNs and context keys
            (docs/permission-inventory.md), and the negatives: escalation attempts, foreign-tagged / foreign-named / other-region
            / other-account resources, and the OTHER prefixes (default: nitrosbx, sbxa, sbxb without our own) which must be
            implicitDeny for every write
  boundary  the boundary alone: what each of the three role kinds (builder, node, pod) may use at most (aws:PrincipalArn)
  builder   builder inline policy + boundary
  node      the three AWS managed policies of the node role (read live with iam:GetPolicyVersion) + boundary: the intersection
  keypolicy the KMS key policy that lp/10-deploy.sh builds, as a resource policy (simulate-custom-policy --resource-policy
            --caller-arn): the approved attestation is allowed, a wrong PCR17 / no attestation / the ops role is refused
  static    no wildcard action in the ops policy, Resource "*" only in the listed statements
  twin      the rendered ops policies of the companion samples (sample-eks-nitrotpm-kms-attestation, sample-ec2-nitrotpm-kms-attestation)
            evaluated on OUR resources: implicitDeny
  union     our positive ops cases evaluated against our policy TOGETHER with the companions' on one role: must stay allowed
            (a mismatch is reported as CONFLICT and counted in eks-conflicts, and in bad)
Each case states the expected decision (allowed / implicitDeny / explicitDeny). Exit 1 if anything differs. Environment:
  RENDERED=<dir>          other rendered policies (default lp/policy/rendered)
  TWIN_EKS=<dir>[:<dir>]  rendered ops policies of the EKS companion sample (default ../sample-eks-nitrotpm-kms-attestation/lp/policy/rendered-example), prefix nitrotpmpoc
  TWIN_EC2=<dir>[:<dir>]  ... of the EC2 companion sample (default ../sample-ec2-nitrotpm-kms-attestation/lp/policy/rendered), prefixes nitrotpmec2 nitrotpmec2a
  OTHER_OURS="p=dir ..."  rendered ops policies of another deployment of this sample (same role): added to the companions
  OTHER_PREFIXES="a b"    prefixes that must have no effect (default: nitrosbx sbxa sbxb minus PREFIX)"""
import json, os, re, sys
from concurrent.futures import ThreadPoolExecutor
try:
    import boto3
    from botocore.config import Config
except ImportError:
    sys.exit('policy-selftest.py needs boto3 (pip3 install boto3) and AWS credentials; it calls iam:SimulateCustomPolicy')

HERE = os.path.dirname(os.path.abspath(__file__))
P = os.environ.get('PREFIX', 'nitrosbx'); A = os.environ['ACCOUNT']; R = os.environ['REGION']; CL = os.environ.get('CLUSTER', 'nitrosbx')
D = os.environ.get('RENDERED') or os.path.join(HERE, '..', 'policy', 'rendered')
OTHERS = os.environ.get('OTHER_PREFIXES', '').split() or [x for x in ('nitrosbx', 'sbxa', 'sbxb') if x != P]
ROOT = os.path.join(HERE, '..', '..', '..')

def load_ops(d, p):
    if not os.path.isdir(d): return []
    names = [f'{p}-ops.json'] + sorted((f for f in os.listdir(d) if re.fullmatch(re.escape(p) + r'-ops-[0-9]+\.json', f)),
                                       key=lambda f: int(f.rsplit('-', 1)[1].split('.')[0]))
    return [open(os.path.join(d, f)).read() for f in names if os.path.exists(os.path.join(d, f))]

pols = load_ops(D, P)
if not pols: sys.exit(f'no rendered ops policy for {P} in {D}: run lp/admin/apply-policies.sh <role> --render-only first')
bpol = open(os.path.join(D, f'{P}-boundary.json')).read()
bldpol = open(os.path.join(D, f'{P}-builder-inline.json')).read()
_all = ''.join(pols)
_st = {s['Sid']: s for pp in pols for s in json.loads(pp)['Statement']}
SUBNET = _st['Ec2RunSubnet']['Resource'][0].rsplit('/', 1)[1]
SUBNET2 = (_st['Ec2RunSubnet']['Resource'] + [None, None])[1]
SUBNET2 = SUBNET2.rsplit('/', 1)[1] if SUBNET2 else SUBNET
VPC = re.search(r'vpc/(vpc-[0-9a-f]+)', _all).group(1)
CSG = re.search(r'security-group/(sg-[0-9a-f]+)', _all).group(1)
BTYPE, NTYPE = _st['Ec2RunInstance']['Condition']['StringEquals']['ec2:InstanceType']
CLROLE = _st['ReadEksRoles']['Resource'][0]
OPS = _st['ReadOpsSelf']['Resource'][0].split(':role/', 1)[1]
EKSACCT = re.search(r'ecr:\*:(\d{12}):repository/\*', bpol).group(1)

def c(name, vals, typ='string'): return f'ContextKeyName={name},ContextKeyValues={vals},ContextKeyType={typ}'
IAM = boto3.client('iam', region_name=R, config=Config(retries={'max_attempts': 10, 'mode': 'standard'}, max_pool_connections=32))
def ctx_entry(e):   # 'ContextKeyName=n,ContextKeyValues=a,b,ContextKeyType=t' (the form c() writes) -> the API structure
    kv = dict(x.split('=', 1) for x in re.split(r',(?=ContextKey(?:Name|Values|Type)=)', e))
    return {'ContextKeyName': kv['ContextKeyName'], 'ContextKeyValues': kv['ContextKeyValues'].split(','), 'ContextKeyType': kv['ContextKeyType']}
RT = c('aws:RequestTag/Project', P); TK1 = c('aws:TagKeys', 'Project', 'stringList'); TK2 = c('aws:TagKeys', 'Project,Name', 'stringList')
IMGKEYS = c('aws:TagKeys', 'Project,Name,SbxBundle,SbxFirecracker,SbxFcSha256,SbxRuntime', 'stringList')
RES = c('aws:ResourceTag/Project', P); RG = c('aws:RequestedRegion', R); RG_O = c('aws:RequestedRegion', 'us-east-1')
RES_O = c('aws:ResourceTag/Project', 'someone-else')
def RESg(p): return c('aws:ResourceTag/Project', p)
def RTg(p): return c('aws:RequestTag/Project', p)
def CA(a): return c('ec2:CreateAction', a)
B = f'arn:aws:iam::{A}:policy/{P}-boundary'
PB = c('iam:PermissionsBoundary', B); PBX = c('iam:PermissionsBoundary', f'arn:aws:iam::{A}:policy/other-boundary')
def role(n, acct=A): return f'arn:aws:iam::{acct}:role/{n}'
BR, NR, POD = role(f'{P}-builder-role'), role(f'{P}-node-role'), role(f'{P}-pod-demo')
BIP = f'arn:aws:iam::{A}:instance-profile/{P}-builder-role'
SVC = lambda s: c('iam:PassedToService', s)
KT = f'arn:aws:kms:{R}:{A}:key/'
KEY = KT + '11111111-2222-3333-4444-55555555555a'; KEY_NEW = KT + 'bbbbbbbb-2222-3333-4444-55555555555a'
KEY_OR = f'arn:aws:kms:us-east-1:{A}:key/11111111-2222-3333-4444-55555555555a'; KEY_OA = f'arn:aws:kms:{R}:1111' f'11111111:key/11111111-2222-3333-4444-55555555555a'
ALIAS = f'arn:aws:kms:{R}:{A}:alias/{P}-sbx'
def RA(al): return c('kms:RequestAlias', al)
def sec(n, r=R, a=A): return f'arn:aws:secretsmanager:{r}:{a}:secret:{n}-AbCdEf'
def ec2(t): return f'arn:aws:ec2:{R}:{A}:{t}'
def ec2g(t): return f'arn:aws:ec2:{R}::{t}'
def repo(n, reg=R, acct=A): return f'arn:aws:ecr:{reg}:{acct}:repository/{n}'
DEMO = repo(f'{P}-demo')
CLU = f'arn:aws:eks:{R}:{A}:cluster/{CL}'
NG = f'arn:aws:eks:{R}:{A}:nodegroup/{CL}/{P}-sbx/11111111-2222-3333-4444-55555555555a'
AE = f'arn:aws:eks:{R}:{A}:access-entry/{CL}/role/{A}/{P}-node-role/11111111-2222-3333-4444-55555555555a'
PIA = f'arn:aws:eks:{R}:{A}:podidentityassociation/{CL}/a-0123456789abcdef0'
INST = ec2('instance/i-0123456'); LT = ec2('launch-template/lt-0123456'); SGB = ec2('security-group/sg-0123456')
IMDS = c('ec2:MetadataHttpTokens', 'required'); IMDS1 = c('ec2:MetadataHttpTokens', 'optional')
IT = c('ec2:InstanceType', BTYPE); IT2 = c('ec2:InstanceType', NTYPE); ITX = c('ec2:InstanceType', 'p5.48xlarge')
AMI = ec2g('image/ami-0123456'); SNAP = ec2g('snapshot/snap-0123456')
SLR_NG = role('aws-service-role/eks-nodegroup.amazonaws.com/AWSServiceRoleForAmazonEKSNodegroup')
OPS_ARN = role(OPS)
MANAGED = ['AmazonSSMManagedInstanceCore']
tests = []
def ok(a, r, cx=()): tests.append(('allowed', a, r, list(cx)))
def no(a, r, cx=()): tests.append(('implicitDeny', a, r, list(cx)))
def ed(a, r, cx=()): tests.append(('explicitDeny', a, r, list(cx)))
def okm(acts, r, cx=()):
    for a in acts: ok(a, r, cx)
def nom(acts, r, cx=()):
    for a in acts: no(a, r, cx)

# =============================================================================== ops: positive cases, by deploy step
# --- ecr-repo / vendor (step ecr-repo, vendor; lp/biz/onboard.sh reads digests)
ok('ecr:CreateRepository', DEMO, [RT, TK1]); ok('ecr:TagResource', DEMO, [RT, TK1])
okm(['ecr:DescribeRepositories', 'ecr:DescribeImages', 'ecr:ListTagsForResource'], DEMO)
okm(['ecr:BatchGetImage', 'ecr:GetDownloadUrlForLayer', 'ecr:BatchCheckLayerAvailability', 'ecr:InitiateLayerUpload', 'ecr:UploadLayerPart',
     'ecr:CompleteLayerUpload', 'ecr:PutImage'], DEMO)
# --- builder
ok('ssm:GetParameter', f'arn:aws:ssm:{R}::parameter/aws/service/eks/optimized-ami/1.36/amazon-linux-2023/x86_64/standard/recommended/image_id')
ok('ssm:GetParameter', f'arn:aws:ssm:{R}::parameter/aws/service/eks/optimized-ami/1.36/amazon-linux-2023/x86_64/standard/recommended/release_version')
ok('iam:CreateRole', BR, [PB, RT, TK1]); ok('iam:TagRole', BR, [RT, TK1])
ok('iam:PutRolePolicy', BR, [RES, PB]); ok('iam:AttachRolePolicy', BR, [RES, PB, c('iam:PolicyARN', 'arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore')])
ok('iam:CreateInstanceProfile', BIP, [RT, TK1]); ok('iam:TagInstanceProfile', BIP, [RT, TK1]); ok('iam:AddRoleToInstanceProfile', BIP, [RES])
ok('iam:PassRole', BR, [SVC('ec2.amazonaws.com')])
ok('ec2:CreateSecurityGroup', ec2(f'vpc/{VPC}')); ok('ec2:CreateSecurityGroup', SGB, [RT, TK2]); ok('ec2:CreateTags', SGB, [RT, TK2, CA('CreateSecurityGroup')])
ok('ec2:RunInstances', INST, [RT, TK2, IMDS, IT]); ok('ec2:RunInstances', ec2('volume/vol-1'), [RT, TK2]); ok('ec2:RunInstances', ec2('network-interface/eni-1'), [RT, TK2])
ok('ec2:RunInstances', AMI, [c('ec2:Owner', 'amazon')]); ok('ec2:RunInstances', ec2(f'subnet/{SUBNET}')); ok('ec2:RunInstances', SGB, [RES])
okm(['ec2:CreateTags'], INST, [RT, TK2, CA('RunInstances')]); ok('ec2:CreateTags', ec2('volume/vol-1'), [RT, TK2, CA('RunInstances')])
ok('ec2:CreateTags', ec2('network-interface/eni-1'), [RT, TK2, CA('RunInstances')])
okm(['ec2:StartInstances', 'ec2:StopInstances', 'ec2:TerminateInstances'], INST, [RES, RG])
okm(['ec2:DescribeInstances', 'ec2:DescribeSecurityGroups', 'ec2:DescribeSubnets', 'ec2:DescribeVpcs', 'ec2:DescribeImages', 'ec2:DescribeTags',
     'ec2:DescribeInstanceTypes', 'ec2:DescribeInstanceTypeOfferings', 'ec2:DescribeRouteTables', 'ec2:DescribeSnapshots', 'ssm:DescribeInstanceInformation', 'ssm:GetCommandInvocation',
     'tag:GetResources', 'kms:ListAliases', 'secretsmanager:ListSecrets'], '*', [RG])
# --- ami: ssm commands to the builder, create-image, tags, wait, deregister
ok('ssm:SendCommand', INST, [RES]); ok('ssm:SendCommand', f'arn:aws:ssm:{R}::document/AWS-RunShellScript')
ok('ec2:CreateImage', INST, [RES, RG]); ok('ec2:CreateImage', AMI, [RT, IMGKEYS]); ok('ec2:CreateImage', SNAP, [RT, IMGKEYS])
ok('ec2:CreateTags', AMI, [RT, IMGKEYS, CA('CreateImage')]); ok('ec2:CreateTags', SNAP, [RT, IMGKEYS, CA('CreateImage')])
okm(['ec2:DeregisterImage'], AMI, [RES, RG]); ok('ec2:DeleteSnapshot', SNAP, [RES, RG])
# --- node-role
ok('iam:CreateRole', NR, [PB, RT, TK1]); ok('iam:TagRole', NR, [RT, TK1]); ok('iam:PutRolePolicy', NR, [RES, PB]); ok('iam:DeleteRolePolicy', NR, [RES, PB])
okm(['iam:AttachRolePolicy'], NR, [RES, PB, c('iam:PolicyARN', 'arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy')])
ok('iam:AttachRolePolicy', NR, [RES, PB, c('iam:PolicyARN', 'arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy')])
ok('iam:AttachRolePolicy', NR, [RES, PB, c('iam:PolicyARN', 'arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly')])
ok('iam:DetachRolePolicy', NR, [RES, PB])
# --- nodegroup (+ the [FAS] calls EKS makes with the caller's credentials)
ok('ec2:CreateLaunchTemplate', LT, [RT, TK2]); ok('ec2:CreateTags', LT, [RT, TK2, CA('CreateLaunchTemplate')])
ok('ec2:CreateLaunchTemplateVersion', LT, [RES, RG]); ok('ec2:DeleteLaunchTemplate', LT, [RES, RG])
ok('eks:CreateNodegroup', CLU, [RT, TK1]); ok('eks:TagResource', CLU, [RT, TK1]); ok('eks:TagResource', NG, [RT, TK1])
ok('iam:PassRole', NR, [SVC('eks.amazonaws.com')]); ok('iam:PassRole', NR, [SVC('ec2.amazonaws.com')])
ok('ec2:RunInstances', INST, [RT, TK2, IMDS, IT2]); ok('ec2:RunInstances', AMI, [c('ec2:Owner', A)]); ok('ec2:RunInstances', ec2(f'subnet/{SUBNET2}'))
ok('ec2:RunInstances', SNAP, [RES]); ok('ec2:RunInstances', LT, [RES])
ok('ec2:RunInstances', ec2(f'security-group/{CSG}'), [c('ec2:LaunchTemplate', LT)])
okm(['ec2:DescribeSubnets', 'ec2:DescribeLaunchTemplateVersions', 'ec2:DescribeLaunchTemplates'], '*', [RG])
okm(['iam:GetRole', 'iam:ListAttachedRolePolicies'], CLROLE); okm(['iam:GetRole', 'iam:ListAttachedRolePolicies'], SLR_NG)
ok('iam:CreateServiceLinkedRole', SLR_NG, [c('iam:AWSServiceName', 'eks-nodegroup.amazonaws.com')])
ok('eks:CreateAccessEntry', CLU, [c('eks:accessEntryType', 'EC2_LINUX'), c('eks:principalArn', NR), RT, TK1])
okm(['eks:DescribeCluster', 'eks:ListNodegroups'], CLU); okm(['eks:DescribeNodegroup', 'eks:DescribeUpdate'], NG); ok('eks:DescribeAccessEntry', AE); ok('eks:ListUpdates', CLU)
okm(['eks:UpdateNodegroupVersion', 'eks:UpdateNodegroupConfig', 'eks:DeleteNodegroup'], NG, [RES, RG]); ok('eks:DeleteAccessEntry', AE, [RG])   # live: the access entry EKS creates for the node group carries NO tag, so no ResourceTag condition here (the principal is pinned in the ARN)
ok('eks:TagResource', AE, [RT, TK1])
# --- kms-key / secret
ok('kms:CreateKey', '*', [RT, TK1, RG]); ok('kms:TagResource', KEY_NEW, [RT, TK1, RG, RES]); ok('kms:PutKeyPolicy', KEY_NEW, [RES, RG])
ok('kms:CreateAlias', ALIAS); ok('kms:CreateAlias', KEY, [RES, RG]); ok('kms:DeleteAlias', ALIAS); ok('kms:DeleteAlias', KEY, [RES, RG])
okm(['kms:DescribeKey', 'kms:GetKeyPolicy', 'kms:ListResourceTags'], KEY, [RES, RG]); ok('kms:DescribeKey', KEY, [RA(f'alias/{P}-sbx')])
okm(['kms:PutKeyPolicy', 'kms:ScheduleKeyDeletion', 'kms:Encrypt'], KEY, [RES, RG])
ok('secretsmanager:CreateSecret', sec(f'{P}/demo'), [RT, TK1]); ok('secretsmanager:TagResource', sec(f'{P}/demo'), [RT, TK1])
okm(['secretsmanager:PutSecretValue', 'secretsmanager:DeleteSecret', 'secretsmanager:PutResourcePolicy'], sec(f'{P}/demo'), [RES, RG])
okm(['secretsmanager:DescribeSecret', 'secretsmanager:GetResourcePolicy'], sec(f'{P}/demo'))
# --- pod-role / pod-identity
ok('iam:CreateRole', POD, [PB, RT, TK1]); ok('iam:TagRole', POD, [RT, TK1]); ok('iam:UpdateAssumeRolePolicy', POD, [RES, PB]); ok('iam:DeleteRole', POD, [RES])
okm(['iam:GetRole', 'iam:ListRolePolicies', 'iam:ListAttachedRolePolicies', 'iam:ListRoleTags'], POD)
ok('iam:PassRole', POD, [SVC('pods.eks.amazonaws.com')]); ok('iam:PassRole', role(f'{P}-pod-app1'), [SVC('pods.eks.amazonaws.com')])
ok('eks:CreatePodIdentityAssociation', CLU, [RT, TK1]); ok('eks:TagResource', PIA, [RT, TK1]); ok('eks:ListPodIdentityAssociations', CLU)
ok('eks:DescribePodIdentityAssociation', PIA); ok('eks:DeletePodIdentityAssociation', PIA, [RES, RG])
# --- cleanup of the rest
okm(['iam:RemoveRoleFromInstanceProfile', 'iam:DeleteInstanceProfile'], BIP, [RES]); ok('iam:DeleteRole', BR, [RES]); ok('iam:DeleteRole', NR, [RES])
okm(['iam:GetRole', 'iam:GetRolePolicy', 'iam:ListRolePolicies', 'iam:ListAttachedRolePolicies', 'iam:ListRoleTags', 'iam:ListInstanceProfilesForRole'], BR)
okm(['iam:GetInstanceProfile', 'iam:ListInstanceProfileTags'], BIP); okm(['iam:GetPolicy'], B)
okm(['iam:GetPolicy', 'iam:GetPolicyVersion'], f'arn:aws:iam::{A}:policy/{P}-ops-2'); ok('iam:GetPolicyVersion', B)
okm(['ecr:DeleteRepository', 'ecr:BatchDeleteImage'], DEMO, [RES, RG]); ok('ec2:DeleteSecurityGroup', SGB, [RES, RG])
okm(['iam:SimulatePrincipalPolicy', 'iam:GetRole', 'iam:ListAttachedRolePolicies', 'iam:ListRolePolicies'], OPS_ARN)
ok('iam:GetRole', role(f'some/path/{OPS}'))

# =============================================================================== ops: negatives (escalation, foreign, region)
# escalation attempts
no('iam:CreateRole', BR, [RT, TK1]); no('iam:CreateRole', BR, [PBX, RT, TK1]); no('iam:CreateRole', BR, [PB, TK1]); 
no('iam:CreateRole', role(f'{P}-pod'), [PB, RT, TK1]); no('iam:CreateRole', role(f'{P}-ops'), [PB, RT, TK1]); no('iam:CreateRole', role(f'{P}-cluster-role'), [PB, RT, TK1])
no('iam:CreateRole', role('admin-role'), [PB, RT, TK1]); no('iam:CreateRole', role(f'{P}-node-role-2'), [PB, RT, TK1])
no('iam:CreateRole', role(f'{P}-pod-demo', '1111' '11111111'), [PB, RT, TK1])
ed('iam:PutRolePermissionsBoundary', POD); ed('iam:PutRolePermissionsBoundary', BR); ed('iam:DeleteRolePermissionsBoundary', NR); ed('iam:DeleteRolePermissionsBoundary', role('anything'))
ed('iam:CreatePolicyVersion', B); ed('iam:DeletePolicy', B); ed('iam:SetDefaultPolicyVersion', B); ed('iam:DeletePolicyVersion', B)
ed('iam:PutRolePolicy', POD, [RES, PB]); ed('iam:AttachRolePolicy', POD, [RES, PB, c('iam:PolicyARN', 'arn:aws:iam::aws:policy/AdministratorAccess')])
ed('iam:AttachRolePolicy', role(f'{P}-pod-app1'), [RES, PB, c('iam:PolicyARN', 'arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore')])
no('iam:AttachRolePolicy', NR, [RES, PB, c('iam:PolicyARN', 'arn:aws:iam::aws:policy/AdministratorAccess')]); no('iam:AttachRolePolicy', NR, [RES, c('iam:PolicyARN', 'arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy')])
no('iam:AttachRolePolicy', NR, [RES, PBX, c('iam:PolicyARN', 'arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy')])
no('iam:AttachRolePolicy', BR, [RES, PB, c('iam:PolicyARN', 'arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy')]); no('iam:AttachRolePolicy', BR, [RES, PB, c('iam:PolicyARN', 'arn:aws:iam::aws:policy/AdministratorAccess')])
no('iam:AttachRolePolicy', NR, [RES, PB, c('iam:PolicyARN', 'arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore')])
no('iam:PutRolePolicy', BR, [RES]); no('iam:PutRolePolicy', BR, [RES, PBX]); no('iam:PutRolePolicy', role('other-role'), [RES, PB]); no('iam:PutRolePolicy', role(OPS), [RES, PB])
no('iam:UpdateAssumeRolePolicy', NR, [RES, PB]); no('iam:UpdateAssumeRolePolicy', BR, [RES, PB]); no('iam:UpdateAssumeRolePolicy', POD, [RES]); no('iam:UpdateAssumeRolePolicy', role(OPS), [RES, PB])
nom(['iam:CreateUser', 'iam:CreateAccessKey', 'iam:CreatePolicy', 'iam:CreateLoginProfile', 'iam:AttachUserPolicy', 'iam:PutUserPolicy', 'iam:AddUserToGroup',
     'iam:CreateOpenIDConnectProvider', 'iam:UpdateRole', 'sts:AssumeRole'], '*', [RG])
# PassRole: only our three roles, only to the matching service
no('iam:PassRole', POD, [SVC('ec2.amazonaws.com')]); no('iam:PassRole', POD, [SVC('eks.amazonaws.com')]); no('iam:PassRole', BR, [SVC('pods.eks.amazonaws.com')])
no('iam:PassRole', BR, [SVC('eks.amazonaws.com')]); no('iam:PassRole', NR, [SVC('pods.eks.amazonaws.com')]); no('iam:PassRole', NR, [SVC('lambda.amazonaws.com')])
no('iam:PassRole', role('other-role'), [SVC('ec2.amazonaws.com')]); no('iam:PassRole', role('other-role'), [SVC('pods.eks.amazonaws.com')]); no('iam:PassRole', CLROLE, [SVC('eks.amazonaws.com')])
no('iam:PassRole', role(OPS), [SVC('ec2.amazonaws.com')]); no('iam:PassRole', NR, []); no('iam:PassRole', role(f'{P}-pod-demo', '1111' '11111111'), [SVC('pods.eks.amazonaws.com')])
# KMS: no decrypt of any kind, key policy only on tagged keys, tags only on create / own keys
nom(['kms:Decrypt', 'kms:ReEncryptFrom', 'kms:ReEncryptTo', 'kms:CreateGrant', 'kms:GenerateDataKey', 'kms:Sign', 'kms:GetPublicKey', 'kms:EnableKeyRotation', 'kms:DisableKey'], KEY, [RES, RG])
no('kms:PutKeyPolicy', KT + 'untagged', [RG]); no('kms:PutKeyPolicy', KEY, [RES_O, RG]); no('kms:PutKeyPolicy', KEY_OR, [RES, RG]); no('kms:PutKeyPolicy', KEY_OA, [RES, RG])
no('kms:PutKeyPolicy', KEY, [RES, RG_O]); no('kms:ScheduleKeyDeletion', KT + 'untagged', [RG]); no('kms:Encrypt', KT + 'untagged', [RG])
no('kms:TagResource', KT + 'foreign', [RT, TK1, RG]); no('kms:TagResource', KT + 'foreign', [RT, TK1, RG, RES_O]); no('kms:TagResource', KEY, [RT, c('aws:TagKeys', 'Project,Owner', 'stringList'), RG, RES])
no('kms:UntagResource', KEY, [TK1, RES]); no('kms:CreateKey', '*', [RG]); no('kms:CreateKey', '*', [RT, TK1, RG_O]); no('kms:CreateKey', '*', [RT, c('aws:TagKeys', 'Project,Owner', 'stringList'), RG])
no('kms:CreateAlias', f'arn:aws:kms:{R}:{A}:alias/other', []); no('kms:CreateAlias', f'arn:aws:kms:{R}:{A}:alias/{P}-sbx2', []); no('kms:CreateAlias', KT + 'untagged', [RG])
no('kms:DescribeKey', KT + 'untagged', [RG]); no('kms:GetKeyPolicy', KT + 'untagged', [RG]); no('kms:ListResourceTags', KEY, [RES_O, RG])
no('kms:DescribeKey', KEY, [RA('alias/other')]); no('kms:GetKeyPolicy', KEY, [RA(f'alias/{P}-sbx')]); no('kms:DescribeKey', KEY_OR, [RA(f'alias/{P}-sbx')])
# ssm: only tagged instances, only RunShellScript, no sessions
no('ssm:SendCommand', INST, []); no('ssm:SendCommand', INST, [RES_O]); no('ssm:SendCommand', f'arn:aws:ssm:{R}::document/AWS-RunPowerShellScript')
no('ssm:SendCommand', f'arn:aws:ssm:{R}::document/AWS-RunShellScript-x'); nom(['ssm:StartSession', 'ssm:ResumeSession', 'ssm:CreateAssociation', 'ssm:PutParameter'], INST, [RES, RG])
no('ssm:GetParameter', f'arn:aws:ssm:{R}:{A}:parameter/secret'); no('ssm:GetParameter', f'arn:aws:ssm:{R}::parameter/aws/service/ami-amazon-linux-latest/x'); no('ssm:GetParameters', '*', [RG])
# secrets: ops never reads a value
nom(['secretsmanager:GetSecretValue', 'secretsmanager:BatchGetSecretValue'], sec(f'{P}/demo'), [RES, RG])
no('secretsmanager:CreateSecret', sec('other/x'), [RT, TK1]); no('secretsmanager:CreateSecret', sec(f'{P}/demo'), [TK1]); no('secretsmanager:PutSecretValue', sec(f'{P}/demo'), [RG])
no('secretsmanager:PutResourcePolicy', sec('other/x'), [RES, RG]); no('secretsmanager:PutResourcePolicy', sec(f'{P}/demo'), [RES_O, RG]); no('secretsmanager:DescribeSecret', sec('other/x'))
no('secretsmanager:DeleteSecret', sec(f'{P}/demo', 'us-east-1'), [RES, RG]); no('secretsmanager:DescribeSecret', sec(f'{P}x/demo'))
# ecr: only <P>-* repos of this region/account, push only to <P>-demo
no('ecr:PutImage', repo(f'{P}-other')); no('ecr:PutImage', repo('other')); no('ecr:PutImage', repo(f'{P}-demo', 'us-east-1')); no('ecr:PutImage', repo(f'{P}-demo', R, '1111' '11111111'))
no('ecr:InitiateLayerUpload', repo('foreign')); no('ecr:BatchGetImage', repo('foreign')); no('ecr:CreateRepository', DEMO, []); no('ecr:CreateRepository', repo('other'), [RT, TK1])
nom(['ecr:SetRepositoryPolicy', 'ecr:PutLifecyclePolicy', 'ecr:PutImageTagMutability', 'ecr:DeleteRepositoryPolicy', 'ecr:BatchImportUpstreamImage'], DEMO, [RES, RG])
no('ecr:GetAuthorizationToken', '*', [RG]); no('ecr:DeleteRepository', DEMO, [RG]); no('ecr:DeleteRepository', repo('other'), [RES, RG]); no('ecr:DescribeRepositories', repo('other'))
# ec2: instance type, IMDS, tags, owner, subnet, SG, snapshot
no('ec2:RunInstances', INST, [RT, TK2, IMDS, ITX]); no('ec2:RunInstances', INST, [RT, TK2, IMDS]); no('ec2:RunInstances', INST, [RT, TK2, IMDS1, IT]); no('ec2:RunInstances', INST, [RT, TK2, IT])
no('ec2:RunInstances', INST, [IMDS, IT]); no('ec2:RunInstances', INST, [RTg('someone-else'), TK2, IMDS, IT]); no('ec2:RunInstances', INST, [RT, c('aws:TagKeys', 'Project,Owner', 'stringList'), IMDS, IT])
no('ec2:RunInstances', ec2('volume/vol-1'), []); no('ec2:RunInstances', AMI, [c('ec2:Owner', '1111' '11111111')]); no('ec2:RunInstances', AMI, [c('ec2:Owner', 'aws-marketplace')]); no('ec2:RunInstances', AMI, [])
no('ec2:RunInstances', ec2('subnet/subnet-0000000')); no('ec2:RunInstances', SGB, []); no('ec2:RunInstances', SGB, [RES_O]); no('ec2:RunInstances', SGB, [RT, TK2])
no('ec2:RunInstances', ec2(f'security-group/{CSG}'), []); no('ec2:RunInstances', LT, []); no('ec2:RunInstances', SNAP, [RT, TK2]); no('ec2:RunInstances', ec2('key-pair/kp'), [])
no('ec2:RunInstances', f'arn:aws:ec2:us-east-1:{A}:instance/i-1', [RT, TK2, IMDS, IT, RG_O])
no('ec2:CreateSecurityGroup', ec2('vpc/vpc-0000000')); no('ec2:CreateSecurityGroup', SGB, []); no('ec2:CreateLaunchTemplate', LT, []); no('ec2:CreateLaunchTemplate', LT, [RTg('someone-else'), TK2])
no('ec2:CreateTags', INST, [RT]); no('ec2:CreateTags', INST, [RT, TK2, CA('CreateImage')]); no('ec2:CreateTags', AMI, [RT, IMGKEYS, CA('RegisterImage')]); no('ec2:CreateTags', AMI, [RT, TK2])
no('ec2:CreateTags', ec2('subnet/subnet-1'), [RT, TK2, CA('CreateSecurityGroup')]); no('ec2:CreateTags', ec2('vpc/vpc-1'), [RT, TK2, CA('RunInstances')])
no('ec2:CreateImage', INST, [RG]); no('ec2:CreateImage', INST, [RES_O, RG]); no('ec2:CreateImage', AMI, [RT, c('aws:TagKeys', 'Project,Name,Owner', 'stringList')]); no('ec2:CreateImage', AMI, [])
no('ec2:CreateImage', SNAP, [TK1]); no('ec2:CreateTags', SNAP, [RT, c('aws:TagKeys', 'Project,Owner', 'stringList'), CA('CreateImage')])
nom(['ec2:StopInstances', 'ec2:TerminateInstances', 'ec2:StartInstances'], INST, [RG]); no('ec2:TerminateInstances', INST, [RES_O, RG]); no('ec2:TerminateInstances', f'arn:aws:ec2:us-east-1:{A}:instance/i-1', [RES, RG])
no('ec2:TerminateInstances', f'arn:aws:ec2:{R}:1111' f'11111111:instance/i-1', [RES, RG]); no('ec2:DeregisterImage', AMI, [RG]); no('ec2:DeleteSnapshot', SNAP, [RES_O, RG])
nom(['ec2:AuthorizeSecurityGroupIngress', 'ec2:AuthorizeSecurityGroupEgress', 'ec2:RevokeSecurityGroupEgress', 'ec2:ModifyInstanceAttribute', 'ec2:AttachVolume', 'ec2:CreateVolume',
     'ec2:CreateSnapshot', 'ec2:RegisterImage', 'ec2:CopyImage', 'ec2:ModifyImageAttribute', 'ec2:ModifySnapshotAttribute', 'ec2:AssociateIamInstanceProfile', 'ec2:ReplaceIamInstanceProfileAssociation',
     'ec2:ModifyInstanceMetadataOptions', 'ec2:RebootInstances', 'ec2:GetConsoleOutput', 'ec2:CreateKeyPair', 'ec2:CreateNetworkInterface'], '*', [RES, RG])
nom(['ec2:DescribeKeyPairs', 'ec2:DescribeAddresses', 'ec2:DescribeVolumes', 'ec2:DescribeNetworkInterfaces', 'iam:ListRoles', 'iam:ListPolicies', 'eks:ListClusters', 'ecr:DescribeRegistry'], '*', [RG])
nom(['ec2:DescribeInstances', 'ec2:DescribeImages', 'tag:GetResources', 'ssm:GetCommandInvocation', 'ssm:DescribeInstanceInformation', 'kms:ListAliases', 'secretsmanager:ListSecrets', 'ec2:DescribeSubnets'], '*', [RG_O])
nom(['ec2:DescribeInstances', 'tag:GetResources'], '*', [])
# eks
no('eks:CreateNodegroup', CLU, []); no('eks:CreateNodegroup', CLU, [RTg('someone-else'), TK1]); no('eks:CreateNodegroup', f'arn:aws:eks:{R}:{A}:cluster/other', [RT, TK1])
no('eks:CreateAccessEntry', CLU, [c('eks:accessEntryType', 'STANDARD'), c('eks:principalArn', NR), RT, TK1])
no('eks:CreateAccessEntry', CLU, [c('eks:accessEntryType', 'EC2_LINUX'), c('eks:principalArn', NR), RT, TK1, c('eks:kubernetesGroups', 'system:masters', 'stringList')])
no('eks:CreateAccessEntry', CLU, [c('eks:accessEntryType', 'EC2_LINUX'), c('eks:principalArn', NR), RT, TK1, c('eks:username', 'admin')])
no('eks:CreateAccessEntry', CLU, [c('eks:accessEntryType', 'EC2_LINUX'), c('eks:principalArn', role('other-role')), RT, TK1]); no('eks:CreateAccessEntry', CLU, [c('eks:accessEntryType', 'EC2_LINUX'), c('eks:principalArn', BR), RT, TK1])
no('eks:CreateAccessEntry', CLU, [c('eks:accessEntryType', 'EC2_LINUX'), c('eks:principalArn', role(OPS)), RT, TK1])
no('eks:DeleteAccessEntry', AE.replace(f'{P}-node-role', OPS.replace('role/','')), [RG]); no('eks:DeleteAccessEntry', AE.replace(f'{P}-node-role', 'other-role'), [RG])
nom(['eks:AssociateAccessPolicy', 'eks:CreateCluster', 'eks:DeleteCluster', 'eks:UpdateClusterConfig', 'eks:CreateAddon', 'eks:CreateFargateProfile', 'eks:UpdateAccessEntry', 'eks:DisassociateAccessPolicy'], CLU, [RT, TK1, RES, RG])
no('eks:CreatePodIdentityAssociation', CLU, []); no('eks:CreatePodIdentityAssociation', CLU, [RTg('someone-else'), TK1]); no('eks:CreatePodIdentityAssociation', f'arn:aws:eks:{R}:{A}:cluster/other', [RT, TK1])
no('eks:DeleteNodegroup', f'arn:aws:eks:{R}:{A}:nodegroup/{CL}/foreign-ng/uuid', [RES, RG]); no('eks:DeleteNodegroup', f'arn:aws:eks:{R}:{A}:nodegroup/other/{P}-sbx/uuid', [RES, RG]); no('eks:DeleteNodegroup', NG, [RES_O, RG])
no('eks:DeleteAccessEntry', f'arn:aws:eks:{R}:{A}:access-entry/{CL}/role/{A}/{OPS}/uuid', [RES, RG]); no('eks:DeleteAccessEntry', f'arn:aws:eks:{R}:{A}:access-entry/{CL}/role/{A}/{P}-builder-role/uuid', [RES, RG])
no('eks:DeletePodIdentityAssociation', f'arn:aws:eks:{R}:{A}:podidentityassociation/other/a-1', [RES, RG]); no('eks:DescribeCluster', f'arn:aws:eks:{R}:{A}:cluster/other')
no('eks:TagResource', f'arn:aws:eks:{R}:{A}:cluster/other', [RT, TK1]); no('eks:TagResource', CLU, [RT, c('aws:TagKeys', 'Project,karpenter.sh/discovery', 'stringList')])
no('eks:TagResource', f'arn:aws:eks:{R}:{A}:nodegroup/{CL}/foreign-ng/uuid', [RT, TK1])
# reads are bound to our names
for a in ['iam:GetRole', 'iam:ListRoleTags', 'iam:ListAttachedRolePolicies', 'iam:GetRolePolicy']:
    for r in [role('other'), role(f'{P}-x'), role(f'{P}-node-role-2'), role(f'{P}-builder-role', '1111' '11111111'), role(f'x{OPS}'), role(f'{OPS}x')]: no(a, r)
for r in [role('aws-service-role/eks.amazonaws.com/AWSServiceRoleForAmazonEKS'), CLROLE + 'x']: no('iam:GetRole', r)
nom(['iam:GetRolePolicy', 'iam:ListRolePolicies', 'iam:ListRoleTags', 'iam:UpdateAssumeRolePolicy', 'iam:PassRole'], CLROLE)
for r in [role('other'), NR, BR, role(f'{OPS}x'), f'arn:aws:iam::{A}:user/admin', role(OPS, '1111' '11111111')]: no('iam:SimulatePrincipalPolicy', r)
nom(['iam:ListRoleTags', 'iam:GetRolePolicy', 'iam:UpdateAssumeRolePolicy'], OPS_ARN)
nom(['iam:GetPolicy'], f'arn:aws:iam::{A}:policy/other'); nom(['iam:GetPolicy'], 'arn:aws:iam::aws:policy/AdministratorAccess'); no('iam:GetPolicyVersion', f'arn:aws:iam::{A}:policy/other')
nom(['iam:GetInstanceProfile', 'iam:ListInstanceProfileTags'], f'arn:aws:iam::{A}:instance-profile/other')

# =============================================================================== other prefixes: nothing of theirs is ours
def cross(x):
    t = []
    def n(a, r, cx=()): t.append(('implicitDeny', a, r, list(cx)))
    Bx = f'arn:aws:iam::{A}:policy/{x}-boundary'; PBx = c('iam:PermissionsBoundary', Bx); rx = lambda s: role(f'{x}-{s}')
    for s in ('builder-role', 'node-role', 'pod-demo', 'pod-app1'):
        n('iam:CreateRole', rx(s), [PBx, RTg(x), TK1]); n('iam:PassRole', rx(s), [SVC('ec2.amazonaws.com')]); n('iam:PassRole', rx(s), [SVC('eks.amazonaws.com')]); n('iam:PassRole', rx(s), [SVC('pods.eks.amazonaws.com')])
        n('iam:TagRole', rx(s), [RTg(x), TK1]); n('iam:DeleteRole', rx(s), [RESg(x)]); n('iam:PutRolePolicy', rx(s), [RESg(x), PBx]); n('iam:GetRole', rx(s))
        n('iam:UpdateAssumeRolePolicy', rx(s), [RESg(x), PBx]); n('iam:AttachRolePolicy', rx(s), [RESg(x), PBx, c('iam:PolicyARN', 'arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy')])
    n('iam:CreateInstanceProfile', f'arn:aws:iam::{A}:instance-profile/{x}-builder-role', [RTg(x), TK1]); n('iam:GetPolicy', Bx)
    n('ecr:CreateRepository', repo(f'{x}-demo'), [RTg(x), TK1]); n('ecr:PutImage', repo(f'{x}-demo')); n('ecr:BatchGetImage', repo(f'{x}-demo')); n('ecr:DescribeRepositories', repo(f'{x}-demo'))
    n('ecr:DeleteRepository', repo(f'{x}-demo'), [RESg(x), RG])
    n('kms:CreateKey', '*', [RTg(x), TK1, RG]); n('kms:TagResource', KEY, [RTg(x), TK1, RG, RESg(x)]); n('kms:CreateAlias', f'arn:aws:kms:{R}:{A}:alias/{x}-sbx')
    for a in ('kms:PutKeyPolicy', 'kms:ScheduleKeyDeletion', 'kms:Encrypt', 'kms:DescribeKey', 'kms:GetKeyPolicy', 'kms:Decrypt'): n(a, KEY, [RESg(x), RG])
    n('secretsmanager:CreateSecret', sec(f'{x}/demo'), [RTg(x), TK1]); n('secretsmanager:DescribeSecret', sec(f'{x}/demo'))
    for a in ('secretsmanager:PutSecretValue', 'secretsmanager:DeleteSecret', 'secretsmanager:PutResourcePolicy'): n(a, sec(f'{x}/demo'), [RESg(x), RG])
    for a, r in [('ec2:TerminateInstances', INST), ('ec2:StopInstances', INST), ('ec2:StartInstances', INST), ('ec2:CreateImage', INST), ('ec2:DeregisterImage', AMI), ('ec2:DeleteSnapshot', SNAP),
                 ('ec2:DeleteLaunchTemplate', LT), ('ec2:CreateLaunchTemplateVersion', LT), ('ec2:DeleteSecurityGroup', SGB), ('ssm:SendCommand', INST)]: n(a, r, [RESg(x), RG])
    n('ec2:RunInstances', INST, [RTg(x), TK2, IMDS, IT]); n('ec2:RunInstances', SGB, [RESg(x)]); n('ec2:RunInstances', LT, [RESg(x)]); n('ec2:RunInstances', SNAP, [RESg(x)])
    n('ec2:CreateLaunchTemplate', LT, [RTg(x), TK2]); n('ec2:CreateSecurityGroup', SGB, [RTg(x), TK2]); n('ec2:CreateTags', INST, [RTg(x), TK2, CA('RunInstances')])
    n('eks:CreateNodegroup', CLU, [RTg(x), TK1]); n('eks:CreatePodIdentityAssociation', CLU, [RTg(x), TK1]); n('eks:TagResource', CLU, [RTg(x), TK1])
    n('eks:DeleteNodegroup', f'arn:aws:eks:{R}:{A}:nodegroup/{CL}/{x}-sbx/uuid', [RESg(x), RG]); n('eks:UpdateNodegroupConfig', f'arn:aws:eks:{R}:{A}:nodegroup/{CL}/{x}-sbx/uuid', [RESg(x), RG])
    n('eks:CreateAccessEntry', CLU, [c('eks:accessEntryType', 'EC2_LINUX'), c('eks:principalArn', rx('node-role')), RTg(x), TK1])
    n('eks:DeleteAccessEntry', f'arn:aws:eks:{R}:{A}:access-entry/{CL}/role/{A}/{x}-node-role/uuid', [RESg(x), RG])
    return t
xtests = [t for x in OTHERS for t in cross(x)]
tests += xtests

# =============================================================================== boundary: what the three role kinds may use at most
def PA(r): return c('aws:PrincipalArn', r)
NP, BP, PP = PA(NR), PA(BR), PA(POD)
btests = []
def bok(a, r, cx=()): btests.append(('allowed', a, r, list(cx)))
def bno(a, r, cx=()): btests.append(('implicitDeny', a, r, list(cx)))
bok('ssm:UpdateInstanceInformation', '*', [BP, RG]); bok('ssmmessages:OpenDataChannel', '*', [BP, RG]); bok('ec2messages:GetMessages', '*', [BP, RG])
bno('ssm:UpdateInstanceInformation', '*', [BP, RG_O]); bno('ssm:UpdateInstanceInformation', '*', [NP, RG]); bno('ssm:UpdateInstanceInformation', '*', [PP, RG]); bno('ssm:UpdateInstanceInformation', '*', [RG])
bno('ssm:GetParameter', '*', [BP]); bno('ssm:GetParameters', '*', [BP]); bno('ssm:StartSession', '*', [BP, RG])
for a in ['ec2:DescribeInstances', 'ec2:DescribeSubnets', 'ec2:DescribeNetworkInterfaces', 'ec2:DescribeTags']: bok(a, '*', [NP, RG]); bno(a, '*', [NP, RG_O]); bno(a, '*', [BP, RG]); bno(a, '*', [PP, RG]); bno(a, '*', [RG])
bok('ec2:CreateNetworkInterface', '*', [NP, RG]); bno('ec2:CreateNetworkInterface', '*', [NP, RG_O]); bno('ec2:CreateNetworkInterface', '*', [BP, RG]); bno('ec2:CreateNetworkInterface', '*', [PA(role(f'{P}-node-role-x')), RG])
bno('ec2:DeleteNetworkInterface', '*', [NP]); bno('ec2:RunInstances', ec2('instance/i-1'), [NP, RT, TK2]); bno('ec2:CreateSnapshot', ec2('volume/vol-1'), [NP, RES]); bno('ec2:AttachVolume', ec2('volume/vol-1'), [NP, RES])
bok('ec2:CreateTags', ec2('network-interface/eni-1'), [CA('CreateNetworkInterface'), NP])
bok('ec2:CreateTags', ec2('network-interface/eni-1'), [RES, c('aws:TagKeys', 'cluster.k8s.amazonaws.com/name,eks:eni:owner,node.k8s.amazonaws.com/instance_id', 'stringList'), NP])
bno('ec2:CreateTags', ec2('network-interface/eni-1'), [c('aws:TagKeys', 'cluster.k8s.amazonaws.com/name', 'stringList'), NP]); bno('ec2:CreateTags', ec2('network-interface/eni-1'), [RES, TK1, NP])
bno('ec2:CreateTags', INST, [CA('RunInstances'), NP, RT])
bok('eks:DescribeCluster', CLU, [NP]); bok('eks-auth:AssumeRoleForPodIdentity', CLU, [NP]); bno('eks-auth:AssumeRoleForPodIdentity', f'arn:aws:eks:{R}:{A}:cluster/other', [NP])
bno('eks:DescribeCluster', f'arn:aws:eks:{R}:{A}:cluster/other', [NP]); bno('eks:DescribeCluster', CLU, [BP]); bno('eks:DescribeCluster', CLU, [PP]); bno('eks-auth:AssumeRoleForPodIdentity', CLU, [PP])
for a in ['ecr:GetDownloadUrlForLayer', 'ecr:BatchGetImage', 'ecr:BatchCheckLayerAvailability']:
    bok(a, DEMO, [NP]); bok(a, DEMO, [BP]); bno(a, DEMO, [PP]); bno(a, repo(f'{P}-demo', 'us-west-2'), [NP]); bno(a, repo('other-repo'), [NP]); bno(a, repo('other-repo'), [BP])
    bno(a, repo(f'{P}-demo', R, '1111' '11111111'), [NP]); bok(a, repo('amazon-k8s-cni', R, EKSACCT), [NP]); bok(a, repo('amazon-k8s-cni-init', 'us-west-2', EKSACCT), [NP])
    bno(a, repo('amazon-k8s-cni', R, EKSACCT), [BP]); bno(a, repo('foreign', R, '1111' '11111111'), [NP])
bok('ecr:ListImages', DEMO, [NP]); bok('ecr:DescribeImages', DEMO, [BP]); bno('ecr:PutImage', DEMO, [NP]); bno('ecr:PutImage', repo('amazon-k8s-cni', R, EKSACCT), [NP])
bok('ecr:GetAuthorizationToken', '*', [NP]); bok('ecr:GetAuthorizationToken', '*', [BP]); bno('ecr:GetAuthorizationToken', '*', [PP]); bno('ecr:GetAuthorizationToken', '*', [PA(role('other-role'))]); bno('ecr:GetAuthorizationToken', '*', [])
for a in ['ecr:PutImage', 'ecr:InitiateLayerUpload', 'ecr:UploadLayerPart', 'ecr:CompleteLayerUpload']:
    bok(a, DEMO, [BP]); bno(a, repo(f'{P}-other'), [BP]); bno(a, repo(f'{P}-demo', 'us-east-1'), [BP]); bno(a, DEMO, [PP])
bno('ecr:DeleteRepository', DEMO, [BP]); bno('ecr:BatchDeleteImage', DEMO, [BP])
bok('secretsmanager:GetSecretValue', sec(f'{P}/demo'), [PP]); bno('secretsmanager:GetSecretValue', sec('other/x'), [PP]); bno('secretsmanager:GetSecretValue', sec(f'{P}/demo'), [NP])
bno('secretsmanager:GetSecretValue', sec(f'{P}/demo'), [BP]); bno('secretsmanager:PutSecretValue', sec(f'{P}/demo'), [PP]); bno('secretsmanager:GetSecretValue', sec(f'{P}/demo', 'us-east-1'), [PP])
for x in OTHERS: bno('secretsmanager:GetSecretValue', sec(f'{x}/demo'), [PP])
bok('kms:Decrypt', KEY, [RES, PP]); bno('kms:Decrypt', KEY, [RES, NP]); bno('kms:Decrypt', KEY, [RES, BP]); bno('kms:Decrypt', KEY, [PP]); bno('kms:Decrypt', KEY, [RES_O, PP])
bno('kms:Decrypt', KEY, [RES, PA(role('other-role'))]); bno('kms:Encrypt', KEY, [RES, PP]); bno('kms:Sign', KEY, [RES, PP]); bno('kms:Decrypt', KEY_OR, [RES, PP])
bno('iam:CreateRole', NR, [NP]); bno('sts:AssumeRole', NR, [NP]); bno('s3:GetObject', 'arn:aws:s3:::any/object', [NP]); bno('s3:GetObject', 'arn:aws:s3:::any/object', [PP])
for x in OTHERS:
    bno('ec2:DescribeInstances', '*', [PA(role(f'{x}-node-role')), RG]); bno('ecr:BatchGetImage', repo(f'{x}-demo'), [NP]); bno('ssm:UpdateInstanceInformation', '*', [PA(role(f'{x}-builder-role')), RG])

# =============================================================================== builder inline policy + boundary
bldtests = []
def lok(a, r, cx=()): bldtests.append(('allowed', a, r, list(cx)))
def lno(a, r, cx=()): bldtests.append(('implicitDeny', a, r, list(cx)))
for a in ['ecr:BatchGetImage', 'ecr:GetDownloadUrlForLayer', 'ecr:BatchCheckLayerAvailability', 'ecr:DescribeImages']: lok(a, DEMO, [BP]); lok(a, repo(f'{P}-app1'), [BP])   # vendor artifact, demo + onboarding pulls
for a in ['ecr:PutImage', 'ecr:InitiateLayerUpload', 'ecr:UploadLayerPart', 'ecr:CompleteLayerUpload']: lok(a, DEMO, [BP]); lno(a, repo(f'{P}-app1'), [BP]); lno(a, repo('other'), [BP])
lok('ecr:GetAuthorizationToken', '*', [BP, RG]); lno('ecr:GetAuthorizationToken', '*', [BP, RG_O]); lno('ecr:GetAuthorizationToken', '*', [BP])
lno('ecr:BatchGetImage', repo('other'), [BP]); lno('ecr:BatchGetImage', repo(f'{P}-demo', 'us-west-2'), [BP]); lno('ecr:BatchGetImage', repo(f'{P}-demo', R, '1111' '11111111'), [BP])
lno('ecr:DeleteRepository', DEMO, [BP]); lno('ecr:BatchDeleteImage', DEMO, [BP]); lno('ecr:CreateRepository', DEMO, [BP, RT, TK1])
for x in OTHERS: lno('ecr:BatchGetImage', repo(f'{x}-demo'), [BP])
lno('kms:Decrypt', KEY, [BP, RES]); lno('secretsmanager:GetSecretValue', sec(f'{P}/demo'), [BP]); lno('s3:GetObject', 'arn:aws:s3:::amazon-eks/x', [BP]); lno('iam:PassRole', NR, [BP])
lno('ec2:DescribeInstances', '*', [BP, RG]); lno('ec2:RunInstances', INST, [BP, RT, TK2]); lno('sts:AssumeRole', NR, [BP])

# =============================================================================== node role: the three managed policies (live) intersected with the boundary
def managed_docs():
    docs = []
    for n in ('AmazonEKSWorkerNodePolicy', 'AmazonEKS_CNI_Policy', 'AmazonEC2ContainerRegistryReadOnly'):
        arn = f'arn:aws:iam::aws:policy/{n}'
        try:
            ver = IAM.get_policy(PolicyArn=arn)['Policy']['DefaultVersionId']
            docs.append(json.dumps(IAM.get_policy_version(PolicyArn=arn, VersionId=ver)['PolicyVersion']['Document']))
        except Exception:
            return None
    return docs
ntests = []
def nok(a, r, cx=()): ntests.append(('allowed', a, r, list(cx)))
def nno(a, r, cx=()): ntests.append(('implicitDeny', a, r, list(cx)))
for a in ['ec2:DescribeInstances', 'ec2:DescribeSubnets', 'ec2:DescribeNetworkInterfaces', 'ec2:DescribeTags']: nok(a, '*', [NP, RG])      # kubelet / VPC CNI
nok('ec2:CreateNetworkInterface', '*', [NP, RG]); nok('ec2:AssignPrivateIpAddresses', '*', [NP, RG]); nok('ec2:AttachNetworkInterface', '*', [NP, RG])
nok('eks:DescribeCluster', CLU, [NP]); nok('eks-auth:AssumeRoleForPodIdentity', CLU, [NP])              # nodeadm at boot, Pod Identity agent
nok('ecr:GetAuthorizationToken', '*', [NP]); nok('ecr:BatchGetImage', DEMO, [NP]); nok('ecr:GetDownloadUrlForLayer', DEMO, [NP]); nok('ecr:BatchCheckLayerAvailability', DEMO, [NP])
nok('ecr:ListImages', DEMO, [NP]); nok('ecr:DescribeImages', DEMO, [NP]); nok('ecr:BatchGetImage', repo('amazon-k8s-cni', R, EKSACCT), [NP])    # sandbox shim reads referrers; add-on images
nno('ecr:BatchGetImage', repo('other-repo'), [NP]); nno('ecr:BatchGetImage', repo('foreign', R, '1111' '11111111'), [NP]); nno('ecr:BatchGetImage', repo('other-repo', 'us-west-2'), [NP])
nno('ecr:PutImage', DEMO, [NP]); nno('ecr:GetRepositoryPolicy', DEMO, [NP]); nno('ecr:GetLifecyclePolicy', DEMO, [NP]); nno('ecr:DescribeImageScanFindings', DEMO, [NP])
for x in OTHERS: nno('ecr:BatchGetImage', repo(f'{x}-demo'), [NP])
nno('kms:Decrypt', KEY, [NP, RES]); nno('secretsmanager:GetSecretValue', sec(f'{P}/demo'), [NP]); nno('ssm:UpdateInstanceInformation', '*', [NP, RG])
nno('ec2:DescribeInstances', '*', [NP, RG_O]); nno('ec2:DeleteNetworkInterface', '*', [NP]); nno('ec2:DescribeVolumes', '*', [PA(role('other-role')), RG]); nno('ec2:CreateNetworkInterface', '*', [PP, RG])
nno('ec2:DescribeInstanceTypes', '*', [RG]); nno('ec2:RunInstances', INST, [NP, RT, TK2]); nno('iam:PassRole', NR, [NP])

# =============================================================================== key policy as a resource policy
ktests = []
KP = None
def kp_doc(pcr17, extra_allow=None):
    kpf = os.path.join(HERE, '..', '..', 'infra', 'manifests', 'kms-key-policy.json')
    d = json.load(open(kpf)); d.pop('_comment', None)
    for s in d['Statement']:
        for k in ('Principal',):
            if isinstance(s.get(k), dict) and 'AWS' in s[k]:
                s[k]['AWS'] = s[k]['AWS'].replace('<ACCOUNT_ID>', A).replace('<POD_ROLE_ARN>', POD)
        if s['Sid'] == 'AttestedDecryptDemo':
            s['Condition']['StringEqualsIgnoreCase']['kms:RecipientAttestation:PCR17'] = pcr17
        if s['Sid'] == 'DenyUnlessThePolicyMeasurementMatches':
            s['Condition']['StringNotEqualsIgnoreCase']['kms:RecipientAttestation:PCR17'] = [pcr17]
    for s in d['Statement']: s['Resource'] = KEY   # the simulator wants an ARN here; a real key policy says "*"
    return json.dumps(d)
PCR = 'ab' * 48; PCR_BAD = 'cd' * 48
ATT = [c('kms:RecipientAttestation:PCR17', PCR), c('kms:RecipientAttestation:PCR8:ServiceName', 'eks.amazonaws.com')]
ktests = [  # (want, action, caller arn, context)
 ('allowed', 'kms:Decrypt', POD, ATT),
 ('explicitDeny', 'kms:Decrypt', POD, [c('kms:RecipientAttestation:PCR17', PCR_BAD), ATT[1]]),                  # changed pod: other PCR17
 ('explicitDeny', 'kms:Decrypt', POD, []),                                                                        # control pod: no attestation at all
 ('explicitDeny', 'kms:Decrypt', POD, [ATT[0]]),                                                                  # PCR17 right, not an EKS sandbox
 ('explicitDeny', 'kms:Decrypt', POD, [ATT[0], c('kms:RecipientAttestation:PCR8:ServiceName', 'ecs.amazonaws.com')]),
 ('implicitDeny', 'kms:Decrypt', OPS_ARN, ATT),                                                                   # a role that is not the pod role: no allow
 ('explicitDeny', 'kms:Decrypt', OPS_ARN, []), ('explicitDeny', 'kms:Decrypt', NR, []), ('explicitDeny', 'kms:ReEncryptFrom', POD, []),
 ('implicitDeny', 'kms:Decrypt', role(f'{P}-pod-other'), ATT),                                                    # attested, but the allow names only the demo pod role
 ('implicitDeny', 'kms:CreateGrant', POD, ATT),
]

# =============================================================================== running
def run(label, polist, cases, boundary=None, tag='BAD ', resource_policy=None, caller=False):
    def one(case):
        want, act, res, cx = case[:4]
        kw = dict(PolicyInputList=polist, ActionNames=[act], ResourceArns=[res])
        if boundary: kw['PermissionsBoundaryPolicyInputList'] = [boundary]
        if resource_policy: kw['ResourcePolicy'] = resource_policy
        if caller: kw['CallerArn'] = case[4]
        if cx: kw['ContextEntries'] = [ctx_entry(e) for e in cx]
        try:
            got = IAM.simulate_custom_policy(**kw)['EvaluationResults'][0]['EvalDecision']
        except Exception as e:   # anything else is printed and counted as BAD, never hidden
            got = f'{type(e).__name__}: {e}'.replace('\n', ' ')[:120]
        return case, got
    bad = 0
    with ThreadPoolExecutor(12) as ex:
        for case, got in ex.map(one, cases):
            want, act, res = case[:3]
            okk = got == want or (label == 'twin' and want == 'implicitDeny' and got == 'explicitDeny')
            bad += 0 if okk else 1
            print(('OK  ' if okk else tag) + f'[{label}] {act} {res.split(":", 5)[-1][:70]} -> {got} (want {want})')
    return bad

# static checks on the rendered ops policy
def stmts(docs): return [s for d in docs for s in json.loads(d)['Statement']]
def lst(x): return x if isinstance(x, list) else [x]
STAR_OK = {'DenyBoundarySwap', 'ReadRegional', 'KmsCreateKey'}
star = sorted({s['Sid'] for s in stmts(pols) if '*' in lst(s['Resource'])})
wild = sorted({a for s in stmts(pols) for a in lst(s['Action']) if '*' in a})
sbad = int(not set(star) <= STAR_OK) + int(bool(wild))
print(('OK  ' if not sbad else 'BAD ') + f'[static] Resource "*" only in {star} (allowed: {sorted(STAR_OK)}); wildcard actions in ops: {wild or "none"}')
unc = sorted(s['Sid'] for s in stmts(pols) if s['Effect'] == 'Allow' and '*' in lst(s['Resource']) and 'Condition' not in s)
sbad += int(bool(unc)); print(('OK  ' if not unc else 'BAD ') + f'[static] Allow statements with Resource "*" and no Condition: {unc or "none"}')

# companion samples ("twins")
def dirs(env, default): return (os.environ.get(env) or os.path.join(ROOT, default)).split(':')
TWINS = {}
for pfx, env, default in [('nitrotpmpoc', 'TWIN_EKS', 'sample-eks-nitrotpm-kms-attestation/lp/policy/rendered-example'), ('nitrotpmec2', 'TWIN_EC2', 'sample-ec2-nitrotpm-kms-attestation/lp/policy/rendered'),
                          ('nitrotpmec2a', 'TWIN_EC2', 'sample-ec2-nitrotpm-kms-attestation/lp/policy/rendered')]:
    ps = [pp for d in dirs(env, default) for pp in load_ops(d, pfx)]
    if ps: TWINS[pfx] = ps
# a second deployment of THIS package on the same ops role: OTHER_OURS="<prefix>=<rendered dir>[ <prefix>=<dir>]" (render it with its own lp.env first)
for kv in os.environ.get('OTHER_OURS', '').split():
    pfx, d = kv.split('=', 1)
    ps = load_ops(d, pfx)
    if ps: TWINS[pfx] = ps
bad = sbad + run('ops', pols, tests) + run('boundary', [bpol], btests) + run('builder', [bldpol], bldtests, boundary=bpol)
summary = f'prefix {P} others {"+".join(OTHERS)} cases: ops {len(tests)} (cross-prefix {len(xtests)}) boundary {len(btests)} builder {len(bldtests)}'
md = managed_docs()
if md:
    bad += run('node', md, ntests, boundary=bpol); summary += f' node {len(ntests)}'
else:
    print('SKIP [node] the AWS managed policies could not be read (iam:GetPolicy / iam:GetPolicyVersion): node role intersection not tested'); summary += ' node skipped'
kd_ok = os.path.exists(os.path.join(HERE, '..', '..', 'infra', 'manifests', 'kms-key-policy.json'))
if kd_ok:
    kp = kp_doc(PCR); bad += run('keypolicy', ['{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:GetCallerIdentity","Resource":"*"}]}'],
                                [(w, a, KEY, cx, caller) for (w, a, caller, cx) in ktests], resource_policy=kp, caller=True)
    summary += f' keypolicy {len(ktests)}'
if TWINS:
    # the companion samples' ops policies on OUR prefix-bound resources (our names, our tag value): nothing of ours is theirs.
    # Resources that are not bound to a prefix (images by owner, subnets, VPCs, the SSM document, service-linked roles, "*" reads) are shared by design.
    wr = [('implicitDeny', a, r, cx) for (w, a, r, cx) in tests if w == 'allowed' and (P in r or any(f'={P},' in x or x.endswith(f'={P}') for x in cx))]
    for x, ps in TWINS.items():
        bad += run('twin', ps, wr)
    summary += f' twin {len(wr)}x{len(TWINS)}'
    utests = [t for t in tests if t[0] == 'allowed']
    allps = pols + [pp for ps in TWINS.values() for pp in ps]
    conf = run('union', allps, utests, tag='CONFLICT '); bad += conf
    summary += f' union {len(utests)} (with {"+".join(TWINS)}, {sum(len(v) for v in TWINS.values())} twin policies) eks-conflicts {conf}'
else:
    summary += ' union skipped (no twin policies found)'
print(f'{summary} bad {bad}')
sys.exit(1 if bad else 0)
