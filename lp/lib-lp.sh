#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# lp/lib-lp.sh - helpers shared by lp/*.sh, lp/admin/*.sh and lp/biz/*.sh. Source it; sourcing does not touch AWS.
# Written for bash >= 3.2 (macOS) and 4.2 (Amazon Linux 2 ops machine). Similar to the lib-lp.sh of the companion samples sample-eks-nitrotpm-kms-attestation and sample-ec2-nitrotpm-kms-attestation.
LP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC2034  # (LP_ROOT is used by the scripts that source this file)
LP_ROOT="$(cd "$LP_DIR/.." && pwd)"
lp_err()   { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
lp_fatal() { lp_err "FAIL: $*"; exit 1; }

# LP_NOTFOUND_RE (grep -E): error CODES that mean "the resource does not exist", matched on the code in
# "An error occurred (<code>) ..." (never on free text): EC2 <Thing>.NotFound, launch-template codes that do not end in
# .NotFound, InvalidAMIID.Unavailable, IAM NoSuchEntity, KMS NotFoundException, Secrets Manager / EKS / Pod Identity
# ResourceNotFoundException, ECR RepositoryNotFoundException / ImageNotFoundException / LayersNotFoundException, SSM
# ParameterNotFound. Anything else (AccessDenied, Throttling, validation errors) is an error, never "absent".
# The one definition: lp/10-deploy.sh, lp/90-cleanup.sh, lp/00-env-check.sh, lp/biz/*.
# shellcheck disable=SC2034  # (used by the scripts that source this file)
LP_NOTFOUND_RE='\(([A-Za-z0-9]+\.)+NotFound\)|\(InvalidLaunchTemplateName\.NotFoundException\)|\(InvalidLaunchTemplateId\.VersionNotFound\)|\(InvalidAMIID\.Unavailable\)|\((NoSuchEntity|NotFoundException|ResourceNotFoundException|RepositoryNotFoundException|ImageNotFoundException|LayersNotFoundException|ParameterNotFound)\)'

# LP_ENV_KEYS: the only variable names lp.env may set (lp_load_env stops on any other name: typos, unknown settings).
LP_ENV_KEYS="PREFIX REGION ACCOUNT CLUSTER VPC SUBNETS BUILDER_SUBNET BUILDER_TYPE NODE_TYPE ARCH BUILDER_DISK_GB NODE_DISK_GB NODEGROUP_NAME NODEGROUP_LABELS NODEGROUP_TAINTS NODE_MIN NODE_DESIRED NODE_MAX FIRECRACKER_VERSION FIRECRACKER_SOURCE BUNDLE_DATE NAMESPACE GENPOLICY_PROFILE DEMO_BASE_IMAGE EKS_ECR_ACCOUNT KMS_POLICY_WAIT"

# lp_load_env: read lp/lp.env (or $LP_ENV), apply defaults, validate. Exports every key plus AWS_REGION and BOUNDARY_ARN.
lp_load_env() {
  local f="${LP_ENV:-$LP_DIR/lp.env}" keep="${LP_ENV:+1}" v s n bad="" kv k val
  [ -f "$f" ] || lp_fatal "no $f (copy lp/lp.env.example to lp/lp.env and edit it)"
  f="$(cd "$(dirname "$f")" && pwd)/$(basename "$f")"   # absolute, so nested lp scripts read the same file
  # lp.env and .state/state.env are the only sources: drop same-named variables exported in the caller's shell
  for v in $LP_ENV_KEYS BOUNDARY_ARN; do unset "$v" 2>/dev/null || true; done
  # only known names may be set in lp.env: a typo or a variable this version does not read must not be ignored silently
  for n in $(sed -nE 's/^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=.*/\2/p' "$f"); do
    case " $LP_ENV_KEYS " in *" $n "*) ;; *) case " $bad " in *" $n "*) ;; *) bad="$bad $n" ;; esac ;; esac
  done
  [ -z "$bad" ] || lp_fatal "unknown variable(s) in $f:$bad (allowed: $LP_ENV_KEYS)"
  set -a
  # shellcheck disable=SC1090
  . "$f"
  set +a
  if [ -n "$keep" ]; then LP_ENV="$f"; export LP_ENV; fi
  PREFIX="${PREFIX:-nitrosbx}"; BUILDER_TYPE="${BUILDER_TYPE:-c7i.2xlarge}"; NODE_TYPE="${NODE_TYPE:-m6i.xlarge}"; ARCH="${ARCH:-x86_64}"
  BUILDER_DISK_GB="${BUILDER_DISK_GB:-50}"; NODE_DISK_GB="${NODE_DISK_GB:-60}"
  NODEGROUP_NAME="${NODEGROUP_NAME:-$PREFIX-sbx}"; NODE_MIN="${NODE_MIN:-0}"; NODE_DESIRED="${NODE_DESIRED:-1}"; NODE_MAX="${NODE_MAX:-2}"
  FIRECRACKER_VERSION="${FIRECRACKER_VERSION:-v1.18.0}"; FIRECRACKER_SOURCE="${FIRECRACKER_SOURCE:-ecr}"; BUNDLE_DATE="${BUNDLE_DATE:-}"
  NAMESPACE="${NAMESPACE:-$PREFIX-demo}"; GENPOLICY_PROFILE="${GENPOLICY_PROFILE:-custom}"; KMS_POLICY_WAIT="${KMS_POLICY_WAIT:-15}"
  DEMO_BASE_IMAGE="${DEMO_BASE_IMAGE:-python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70}"
  VPC="${VPC:-}"; NODEGROUP_TAINTS="$(set -f; echo ${NODEGROUP_TAINTS:-})"
  SUBNETS=$(set -f; echo ${SUBNETS:-})
  for v in ACCOUNT REGION CLUSTER SUBNETS BUILDER_SUBNET; do
    [ -n "${!v:-}" ] || lp_fatal "$v is not set (or empty) in $f"
  done
  [[ "$PREFIX" =~ ^[a-z][a-z0-9-]{1,14}$ ]] || lp_fatal "PREFIX '$PREFIX': lowercase letters/digits/'-', start with a letter, 2-15 chars"
  [[ "$ACCOUNT" =~ ^[0-9]{12}$ ]] || lp_fatal "ACCOUNT '$ACCOUNT' is not a 12-digit account id"
  [[ "$REGION" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]$ ]] || lp_fatal "REGION '$REGION' does not look like a region name"
  [[ "$CLUSTER" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$ ]] || lp_fatal "CLUSTER '$CLUSTER' does not look like an EKS cluster name"
  [ -z "$VPC" ] || [[ "$VPC" =~ ^vpc-[0-9a-z]{8,17}$ ]] || lp_fatal "VPC '$VPC' does not look like a VPC id (vpc-...)"
  [[ "$BUILDER_SUBNET" =~ ^subnet-[0-9a-z]{8,17}$ ]] || lp_fatal "BUILDER_SUBNET '$BUILDER_SUBNET' does not look like a subnet id"
  for s in $SUBNETS; do [[ "$s" =~ ^subnet-[0-9a-z]{8,17}$ ]] || lp_fatal "SUBNETS: '$s' does not look like a subnet id (subnet-...)"; done
  for v in BUILDER_TYPE NODE_TYPE; do
    [[ "${!v}" =~ ^[a-z][a-z0-9-]*\.[a-z0-9-]+$ ]] || lp_fatal "$v '${!v}' does not look like an instance type"
  done
  [[ "$ARCH" =~ ^(x86_64|aarch64)$ ]] || lp_fatal "ARCH '$ARCH' must be x86_64 or aarch64"
  for v in BUILDER_DISK_GB NODE_DISK_GB NODE_MIN NODE_DESIRED NODE_MAX KMS_POLICY_WAIT; do
    [[ "${!v}" =~ ^[0-9]{1,4}$ ]] || lp_fatal "$v '${!v}' must be a number"
  done
  [ "$NODE_MIN" -le "$NODE_DESIRED" ] && [ "$NODE_DESIRED" -le "$NODE_MAX" ] || lp_fatal "NODE_MIN <= NODE_DESIRED <= NODE_MAX required"
  [[ "$FIRECRACKER_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || lp_fatal "FIRECRACKER_VERSION '$FIRECRACKER_VERSION' must look like v1.18.0"
  [ "$(printf '%s\n%s\n' v1.18.0 "$FIRECRACKER_VERSION" | sort -V | head -n 1)" = v1.18.0 ] \
    || lp_fatal "FIRECRACKER_VERSION $FIRECRACKER_VERSION is older than v1.18.0, the first release that can drive a Nitro Sandbox (AWS install script MIN_FIRECRACKER_VERSION)"
  [[ "$FIRECRACKER_SOURCE" =~ ^(ecr|github)$ ]] || lp_fatal "FIRECRACKER_SOURCE '$FIRECRACKER_SOURCE' must be ecr or github"
  [ -z "$BUNDLE_DATE" ] || [[ "$BUNDLE_DATE" =~ ^20[0-9]{2}-[0-9]{2}-[0-9]{2}$ ]] || lp_fatal "BUNDLE_DATE '$BUNDLE_DATE' must look like 2026-11-06"
  [[ "$GENPOLICY_PROFILE" =~ ^(custom|confidential)$ ]] || lp_fatal "GENPOLICY_PROFILE '$GENPOLICY_PROFILE' must be custom or confidential"
  [[ "$NAMESPACE" =~ ^$PREFIX-[a-z0-9-]{1,40}$ ]] || lp_fatal "NAMESPACE '$NAMESPACE' must start with '$PREFIX-' (lowercase letters, digits, '-')"
  [[ "$NODEGROUP_NAME" =~ ^$PREFIX-[A-Za-z0-9_-]{1,40}$ ]] || lp_fatal "NODEGROUP_NAME '$NODEGROUP_NAME' must start with '$PREFIX-' (letters, digits, '-', '_')"
  [[ "$DEMO_BASE_IMAGE" =~ ^[A-Za-z0-9._/:@-]+$ ]] || lp_fatal "DEMO_BASE_IMAGE '$DEMO_BASE_IMAGE' has characters that are not allowed in an image reference"
  NODEGROUP_LABELS="$(printf '%s ' ${NODEGROUP_LABELS:-} | sed 's/ $//')"
  for kv in $NODEGROUP_LABELS; do
    [[ "$kv" == *=* ]] || lp_fatal "NODEGROUP_LABELS: '$kv' is not key=value"
    k="${kv%%=*}"; val="${kv#*=}"
    [[ "$k" =~ ^([a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?/)?[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$ ]] || lp_fatal "NODEGROUP_LABELS: '$k' is not a valid Kubernetes label key"
    [[ -z "$val" || "$val" =~ ^[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$ ]] || lp_fatal "NODEGROUP_LABELS: value '$val' of '$k' is not a valid Kubernetes label value"
    case "$k" in *kubernetes.io/*|*k8s.io/*|eks.amazonaws.com/*) lp_fatal "NODEGROUP_LABELS: '$k' uses a reserved prefix (managed node groups reject kubernetes.io/, k8s.io/, eks.amazonaws.com/; the nitro-sandbox label comes from the AMI)" ;; esac
  done
  for kv in $NODEGROUP_TAINTS; do   # key=value:Effect (value may be empty: key=:NoSchedule)
    [[ "$kv" =~ ^[A-Za-z0-9][-A-Za-z0-9_./]{0,62}=[-A-Za-z0-9_.]{0,63}:(NoSchedule|PreferNoSchedule|NoExecute)$ ]] || lp_fatal "NODEGROUP_TAINTS: '$kv' must look like key=value:NoSchedule (Effect NoSchedule, PreferNoSchedule or NoExecute)"
  done
  if [ -z "${EKS_ECR_ACCOUNT:-}" ]; then   # account that owns the EKS add-on image registry of the region (node role pulls from it)
    case "$REGION" in
      ap-east-1) EKS_ECR_ACCOUNT=800184""023465 ;; me-south-1) EKS_ECR_ACCOUNT=558608""220178 ;; af-south-1) EKS_ECR_ACCOUNT=877085""696533 ;;
      eu-south-1) EKS_ECR_ACCOUNT=590381""155156 ;; ap-southeast-3) EKS_ECR_ACCOUNT=296578""399912 ;;
      *) EKS_ECR_ACCOUNT=602401""143452 ;;
    esac
  fi
  [[ "$EKS_ECR_ACCOUNT" =~ ^[0-9]{12}$ ]] || lp_fatal "EKS_ECR_ACCOUNT '$EKS_ECR_ACCOUNT' is not a 12-digit account id"
  # the builder must have the CPU architecture of the AMI: Graviton families have a 'g' after the generation digit(s)
  local fam="${BUILDER_TYPE%%.*}" nfam="${NODE_TYPE%%.*}" ba=x86_64 na=x86_64
  [[ "$fam" =~ ^[a-z]+[0-9]+g[a-z]*$ ]] && ba=aarch64
  [[ "$nfam" =~ ^[a-z]+[0-9]+g[a-z]*$ ]] && na=aarch64
  [ "$ba" = "$ARCH" ] || lp_fatal "BUILDER_TYPE $BUILDER_TYPE is $ba, ARCH is $ARCH"
  [ "$na" = "$ARCH" ] || lp_fatal "NODE_TYPE $NODE_TYPE is $na, ARCH is $ARCH"
  export PREFIX REGION ACCOUNT CLUSTER VPC SUBNETS BUILDER_SUBNET BUILDER_TYPE NODE_TYPE ARCH BUILDER_DISK_GB NODE_DISK_GB NODEGROUP_NAME \
         NODEGROUP_LABELS NODEGROUP_TAINTS NODE_MIN NODE_DESIRED NODE_MAX FIRECRACKER_VERSION FIRECRACKER_SOURCE BUNDLE_DATE NAMESPACE \
         GENPOLICY_PROFILE DEMO_BASE_IMAGE EKS_ECR_ACCOUNT KMS_POLICY_WAIT
  export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION"
  BOUNDARY_ARN="arn:aws:iam::$ACCOUNT:policy/$PREFIX-boundary"; export BOUNDARY_ARN
}

# lp_render <template> <out>: substitute __ACCOUNT__ __REGION__ __PREFIX__ __CLUSTER__ __BUILDER_SUBNET__ __BUILDER_TYPE__
# __NODE_TYPE__ __EKS_ECR_ACCOUNT__ and, when set by the caller, __VPC__ (LP_VPC_ID), __CLUSTER_SG__ (LP_CLUSTER_SG),
# __CLUSTER_ROLE_ARN__ (LP_CLUSTER_ROLE_ARN), __OPS_ROLE__ (LP_OPS_ROLE: the NAME of the ops role; statement ReadOpsSelf).
# __SUBNETS_ARN_LIST__ becomes the comma-separated, quoted subnet ARNs of SUBNETS (inside a JSON array). A placeholder left
# over is caught by the caller.
lp_render() {
  local s list=""
  for s in $SUBNETS; do list="${list:+$list, }\"arn:aws:ec2:$REGION:$ACCOUNT:subnet/$s\""; done
  sed -e "s|__ACCOUNT__|$ACCOUNT|g" -e "s|__REGION__|$REGION|g" -e "s|__PREFIX__|$PREFIX|g" -e "s|__CLUSTER__|$CLUSTER|g" \
      -e "s|__BUILDER_SUBNET__|$BUILDER_SUBNET|g" -e "s|__SUBNETS_ARN_LIST__|$list|g" \
      -e "s|__BUILDER_TYPE__|$BUILDER_TYPE|g" -e "s|__NODE_TYPE__|$NODE_TYPE|g" -e "s|__EKS_ECR_ACCOUNT__|$EKS_ECR_ACCOUNT|g" \
      ${LP_VPC_ID:+-e "s|__VPC__|$LP_VPC_ID|g"} ${LP_CLUSTER_SG:+-e "s|__CLUSTER_SG__|$LP_CLUSTER_SG|g"} \
      ${LP_CLUSTER_ROLE_ARN:+-e "s|__CLUSTER_ROLE_ARN__|$LP_CLUSTER_ROLE_ARN|g"} \
      ${LP_OPS_ROLE:+-e "s|__OPS_ROLE__|$LP_OPS_ROLE|g"} "$1" > "$2"
}

# lp_ops_dedup: filter (stdin -> stdout): drop duplicate ARNs inside a Resource list (BUILDER_SUBNET is usually one of SUBNETS)
lp_ops_dedup() {
  jq '.Statement |= map(if (.Resource | type) == "array" then .Resource |= reduce .[] as $r ([]; if index([$r]) then . else . + [$r] end) else . end)'
}

# lp_ops_split [<outdir>] < ops-full.json: split the rendered ops policy into the customer managed policies <PREFIX>-ops,
# <PREFIX>-ops-2, ... of at most LP_OPS_SPLIT_LIMIT characters each (statement order kept: the Denies come first). Prints the
# part names, one per line; with <outdir> also writes <outdir>/<name>.json. Used by lp/admin/apply-policies.sh and lp/00-env-check.sh.
LP_OPS_SPLIT_LIMIT=6000   # the managed policy limit is 6144 non-whitespace characters; keep headroom when splitting
lp_ops_split() {
  local dir="${1:-}" n=1 cur="" curlen=40 st l
  while IFS= read -r st; do
    l=$(printf '%s' "$st" | tr -d ' \t\r\n' | wc -c | tr -d ' ')
    if [ $((curlen + l + 1)) -gt "$LP_OPS_SPLIT_LIMIT" ]; then _lp_ops_flush; fi
    cur="$cur$st"$'\n'; curlen=$((curlen + l + 1))
  done < <(jq -c '.Statement[]')
  _lp_ops_flush
}
_lp_ops_flush() {   # (uses the locals of lp_ops_split)
  [ -n "$cur" ] || return 0
  local name="$PREFIX-ops"; [ "$n" -eq 1 ] || name="$PREFIX-ops-$n"
  [ -z "$dir" ] || printf '%s' "$cur" | jq -s '{Version:"2012-10-17",Statement:.}' > "$dir/$name.json"
  echo "$name"; n=$((n + 1)); cur=""; curlen=40
}

# lp_mp_quota: print the applied IAM quota 'Managed policies per role' (L-0DA4ABF3, Service Quotas, us-east-1) or nothing when
# it cannot be read. Read-only; short timeouts. The IAM default is 20 (adjustable to 25); older accounts may still have 10.
lp_mp_quota() {
  local q
  q=$(AWS_MAX_ATTEMPTS=1 aws --cli-connect-timeout 5 --cli-read-timeout 10 service-quotas get-service-quota --service-code iam \
        --quota-code L-0DA4ABF3 --region us-east-1 --query Quota.Value --output text 2>/dev/null) || q=""
  q=${q%%.*}
  if [[ "$q" =~ ^[0-9]+$ ]]; then echo "$q"; fi
  return 0
}

# lp_sha256 <file>: sha256 of a file (GNU or BSD tools)
lp_sha256() { (sha256sum "$1" 2>/dev/null || shasum -a 256 "$1") | cut -d' ' -f1; }
