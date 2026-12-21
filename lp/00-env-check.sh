#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# lp/00-env-check.sh - read-only check of the machine, the permissions and the cluster BEFORE lp/10-deploy.sh. Changes nothing.
#   lp/00-env-check.sh            exit 1 if anything FAILs (WARN does not fail)
# Sections: tools; identity; permissions (the <P>-ops policies on the ops role, simulated probes); cluster; network; vendor files; existing resources.
# Run it on the ops machine as the ops role. Run as administrator it differs only in the permission section (an administrator is not the ops role).
set -euo pipefail
LPD="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lp/lib-lp.sh
source "$LPD/lib-lp.sh"
lp_load_env
# shellcheck source=infra/lib.sh
source "$LP_ROOT/infra/lib.sh"
state_load
NF=0; NW=0; cj=""; _=""
ok()   { printf 'OK    %s\n' "$*"; }
warn() { printf 'WARN  %s\n' "$*"; NW=$((NW + 1)); }
fail() { printf 'FAIL  %s\n' "$*"; NF=$((NF + 1)); }
sec()  { printf '\n== %s\n' "$*"; }
# aws_try <var> <aws args...>: stdout in <var>, rc 0/1; stderr kept in $ERRF
ERRF=$(mktemp); trap 'rm -f "$ERRF"' EXIT
tryq() { local __v="$1" __o __rc=0; shift; __o=$("$@" 2>"$ERRF") || __rc=$?; printf -v "$__v" '%s' "$__o"; return "$__rc"; }
denied() { grep -qE 'AccessDenied|not authorized' "$ERRF"; }

sec "tools"
for c in aws jq kubectl openssl python3 base64; do command -v "$c" >/dev/null 2>&1 && ok "$c: $(command -v "$c")" || fail "$c is not installed"; done
if command -v aws >/dev/null 2>&1; then v=$(aws --version 2>&1 | head -1); case "$v" in aws-cli/2.*) ok "$v" ;; *) fail "AWS CLI v2 is required ($v)" ;; esac; fi
if command -v jq >/dev/null 2>&1; then jv=$(jq --version 2>&1); case "$jv" in jq-1.[0-5]|jq-1.5*) warn "$jv: jq 1.6 or newer is recommended" ;; *) ok "$jv" ;; esac; fi
if [ "${BASH_VERSINFO[0]}" -gt 4 ] || { [ "${BASH_VERSINFO[0]}" -eq 4 ] && [ "${BASH_VERSINFO[1]}" -ge 2 ]; }; then ok "bash ${BASH_VERSION}"; else warn "bash ${BASH_VERSION}: 4.2 or newer expected (the scripts are written to run on 3.2 too)"; fi

sec "identity"
CALLER=""; tryq CALLER aws sts get-caller-identity --query '[Account,Arn]' --output text || { fail "aws sts get-caller-identity failed: $(head -c 200 "$ERRF")"; exit 1; }
CACCT=$(cut -f1 <<<"$CALLER"); CARN=$(cut -f2 <<<"$CALLER")
[ "$CACCT" = "$ACCOUNT" ] && ok "account $ACCOUNT, region $REGION" || fail "credentials are for account $CACCT, lp.env says $ACCOUNT"
OPS_ROLE="${OPS_ROLE:-}"
if [ -z "$OPS_ROLE" ] && [[ "$CARN" =~ ^arn:aws[a-z-]*:sts::[0-9]+:assumed-role/([^/]+)/ ]]; then OPS_ROLE="${BASH_REMATCH[1]}"; fi
[ -n "$OPS_ROLE" ] && ok "caller $CARN (ops role name: $OPS_ROLE)" || warn "caller $CARN is not an assumed role: not the ops machine's instance role (permission section skipped; set OPS_ROLE=<role name> to check a role)"

sec "permissions (lp/admin/apply-policies.sh)"
if [ -n "$OPS_ROLE" ]; then
  att=""; if tryq att aws iam list-attached-role-policies --role-name "$OPS_ROLE" --query 'AttachedPolicies[].PolicyName' --output text; then
    parts=$(tr '\t' '\n' <<<"$att" | grep -E "^$PREFIX-ops(-[0-9]+)?$" | sort -V | tr '\n' ' ')
    if [ -z "$parts" ]; then fail "the ops role $OPS_ROLE has no $PREFIX-ops policy attached: ask the administrator to run lp/admin/apply-policies.sh $OPS_ROLE"
    else
      ok "attached to $OPS_ROLE: $parts"
      # compare with the policy this lp.env renders to (the administrator and the ops person must use the same lp.env)
      tryq cj aws eks describe-cluster --name "$CLUSTER" --query 'cluster.{v:resourcesVpcConfig.vpcId,s:resourcesVpcConfig.clusterSecurityGroupId,r:roleArn}' --output json && {
        LP_VPC_ID=$(jq -r .v <<<"$cj"); LP_CLUSTER_SG=$(jq -r .s <<<"$cj"); LP_CLUSTER_ROLE_ARN=$(jq -r .r <<<"$cj"); LP_OPS_ROLE="$OPS_ROLE"; export LP_VPC_ID LP_CLUSTER_SG LP_CLUSTER_ROLE_ARN LP_OPS_ROLE
        W=$(mktemp -d); lp_render "$LPD/policy/ops-policy.json.tpl" "$W/raw.json"; lp_ops_dedup < "$W/raw.json" > "$W/full.json"; want=$(lp_ops_split "$W" < "$W/full.json" | tr '\n' ' ')
        if [ "$want" != "$parts" ]; then fail "the ops role has [$parts], this lp.env renders to [$want]: the administrator's lp.env differs from yours, or an older version of the package was applied"
        else
          same=1
          for p in $want; do
            dv=""; tryq dv aws iam get-policy --policy-arn "arn:aws:iam::$ACCOUNT:policy/$p" --query Policy.DefaultVersionId --output text || { fail "cannot read policy $p: $(head -c 160 "$ERRF")"; same=0; continue; }
            doc=""; tryq doc aws iam get-policy-version --policy-arn "arn:aws:iam::$ACCOUNT:policy/$p" --version-id "$dv" --query PolicyVersion.Document --output json || { warn "cannot read the document of $p ($(head -c 100 "$ERRF"))"; continue; }
            [ "$(jq -S -c . <<<"$doc")" = "$(jq -S -c . "$W/$p.json")" ] || { fail "policy $p differs from what lp.env renders to (re-run lp/admin/apply-policies.sh)"; same=0; }
          done
          [ "$same" = 1 ] && ok "the attached policies are exactly what this lp.env renders to"
        fi
        rm -rf "$W"; }
    fi
  else warn "cannot list the policies of $OPS_ROLE ($(head -c 120 "$ERRF"))"; fi
  if tryq _ aws iam get-policy --policy-arn "$BOUNDARY_ARN" --query Policy.PolicyName --output text; then ok "boundary policy $PREFIX-boundary exists"; elif denied; then warn "cannot read the boundary policy (access denied)"; else fail "boundary policy $BOUNDARY_ARN does not exist: run lp/admin/apply-policies.sh"; fi
  # simulated probes: what the policy says for calls the scripts make, and for the escalations it must refuse
  sim() {   # sim <want allowed|denied> <action> <resource> [context entries...]
    local want="$1" a="$2" r="$3" d=""; shift 3
    if tryq d aws iam simulate-principal-policy --policy-source-arn "arn:aws:iam::$ACCOUNT:role/$OPS_ROLE" --action-names "$a" --resource-arns "$r" ${1:+--context-entries "$@"} --query 'EvaluationResults[0].EvalDecision' --output text; then
      case "$d:$want" in allowed:allowed|*Deny:denied) ok "simulate $a -> $d" ;; *) fail "simulate $a on ${r##*:} -> $d (expected $want)" ;; esac
    else
      if denied; then warn "iam:SimulatePrincipalPolicy on $OPS_ROLE is not allowed: the simulated probes are skipped"; return 1; fi; fail "simulate $a failed: $(head -c 160 "$ERRF")"
    fi
  }
  c() { printf 'ContextKeyName=%s,ContextKeyValues=%s,ContextKeyType=%s' "$1" "$2" "${3:-string}"; }
  RT=$(c aws:RequestTag/Project "$PREFIX"); TK=$(c aws:TagKeys Project stringList); RG=$(c aws:RequestedRegion "$REGION"); RES=$(c aws:ResourceTag/Project "$PREFIX")
  PB=$(c iam:PermissionsBoundary "$BOUNDARY_ARN")
  if sim allowed iam:CreateRole "arn:aws:iam::$ACCOUNT:role/$PREFIX-pod-probe" "$PB" "$RT" "$TK"; then
    sim denied iam:CreateRole "arn:aws:iam::$ACCOUNT:role/$PREFIX-pod-probe" "$RT" "$TK"
    sim denied iam:PutRolePermissionsBoundary "arn:aws:iam::$ACCOUNT:role/$PREFIX-pod-probe"
    sim denied kms:Decrypt "arn:aws:kms:$REGION:$ACCOUNT:key/00000000-0000-0000-0000-000000000000" "$RES" "$RG"
    sim denied secretsmanager:GetSecretValue "arn:aws:secretsmanager:$REGION:$ACCOUNT:secret:$PREFIX/demo-AbCdEf" "$RES"
    sim allowed kms:CreateKey '*' "$RT" "$TK" "$RG"
    sim allowed eks:CreateNodegroup "arn:aws:eks:$REGION:$ACCOUNT:cluster/$CLUSTER" "$RT" "$TK"
    sim allowed ecr:PutImage "arn:aws:ecr:$REGION:$ACCOUNT:repository/$PREFIX-demo"
    sim denied ecr:PutImage "arn:aws:ecr:$REGION:$ACCOUNT:repository/other"
  fi
fi

sec "cluster"
cj=""
if tryq cj aws eks describe-cluster --name "$CLUSTER" --query 'cluster.{v:version,a:accessConfig.authenticationMode,vpc:resourcesVpcConfig.vpcId,s:status}' --output json; then
  cv=$(jq -r .v <<<"$cj"); ca=$(jq -r .a <<<"$cj"); cvpc=$(jq -r .vpc <<<"$cj")
  [ "$(jq -r .s <<<"$cj")" = ACTIVE ] && ok "cluster $CLUSTER ACTIVE, Kubernetes $cv" || fail "cluster $CLUSTER is $(jq -r .s <<<"$cj")"
  case "$cv" in 1.36|1.37) ok "Kubernetes $cv: the runtime and guest image are published for it" ;; *) fail "Kubernetes $cv: Nitro Sandboxes need 1.36 or 1.37" ;; esac
  case "$ca" in API|API_AND_CONFIG_MAP) ok "authentication mode $ca" ;; *) fail "authentication mode $ca: the ops role's access entry needs API or API_AND_CONFIG_MAP" ;; esac
  [ -z "$VPC" ] || [ "$VPC" = "$cvpc" ] || fail "lp.env VPC $VPC, the cluster is in $cvpc"
else fail "cannot describe cluster $CLUSTER: $(head -c 200 "$ERRF")"; cvpc=""; fi
kcfg="$STATE/kubeconfig"
if aws eks update-kubeconfig --name "$CLUSTER" --kubeconfig "$kcfg" --region "$REGION" >/dev/null 2>&1 && command -v kubectl >/dev/null 2>&1; then
  k() { kubectl --kubeconfig "$kcfg" --request-timeout=30s "$@"; }
  if k get --raw /version >/dev/null 2>&1; then ok "kubectl reaches the API server"; else fail "kubectl cannot reach the API server of $CLUSTER (this machine must reach the cluster endpoint on 443: private endpoint = the cluster security group must allow the ops machine's security group; or no access entry for the ops role: lp/admin/cluster-prepare.sh)"; fi
  for rc in isolated-sandbox confidential-sandbox; do k get runtimeclass "$rc" >/dev/null 2>&1 && ok "RuntimeClass $rc" || fail "RuntimeClass $rc missing: the administrator runs lp/admin/cluster-prepare.sh <ops-role-name>"; done
  k get namespace "$NAMESPACE" >/dev/null 2>&1 && ok "namespace $NAMESPACE" || fail "namespace $NAMESPACE missing: lp/admin/cluster-prepare.sh <ops-role-name>"
  k -n kube-system get daemonset eks-pod-identity-agent >/dev/null 2>&1 && ok "EKS Pod Identity Agent is installed" || fail "the EKS Pod Identity Agent add-on is not installed in kube-system (the demo's credentials come from it)"
  [ "$(k auth can-i create pods -n "$NAMESPACE" 2>/dev/null)" = yes ] && ok "kubectl: may create pods in $NAMESPACE" || fail "kubectl: may NOT create pods in $NAMESPACE (access policy / namespace scope)"
  [ "$(k auth can-i get nodes 2>/dev/null)" = yes ] && ok "kubectl: may read nodes (cluster-wide view)" || fail "kubectl: may NOT read nodes (the ClusterRole <PREFIX>-ops-read / the access entry group is missing: lp/admin/cluster-prepare.sh)"
  [ "$(k auth can-i create clusterrolebindings 2>/dev/null)" = no ] && ok "kubectl: no cluster-admin rights (cannot create clusterrolebindings)" || warn "kubectl: the caller can create clusterrolebindings, i.e. has more than namespace-scoped rights"
  k get nodes -l eks.amazonaws.com/nitro-sandbox=true --no-headers 2>/dev/null | grep -q . && ok "a node already carries eks.amazonaws.com/nitro-sandbox=true" || ok "no sandbox node yet (the deploy creates the node group)"
else warn "kubectl / kubeconfig not usable: cluster object checks skipped"; fi

sec "network (read-only)"
sn=""; tryq sn aws ec2 describe-subnets --subnet-ids $SUBNETS "$BUILDER_SUBNET" --query 'Subnets[].[SubnetId,VpcId,AvailabilityZone,AvailableIpAddressCount]' --output text && {
  while read -r sid svpc saz sip; do
    [ -z "$cvpc" ] || [ "$svpc" = "$cvpc" ] && ok "subnet $sid in $saz ($sip free IPs)" || fail "subnet $sid is in $svpc, not the cluster VPC $cvpc"
  done <<<"$sn"; } || fail "cannot read the subnets: $(head -c 160 "$ERRF")"
rt=""; if tryq rt aws ec2 describe-route-tables --filters "Name=association.subnet-id,Values=$BUILDER_SUBNET" --query 'RouteTables[0].Routes[?DestinationCidrBlock==`0.0.0.0/0`].[NatGatewayId,GatewayId]' --output text; then
  case "$rt" in nat-*|*nat-*) ok "BUILDER_SUBNET $BUILDER_SUBNET has a default route through a NAT gateway" ;; "") warn "BUILDER_SUBNET $BUILDER_SUBNET has no explicit default route in its own route table (main route table or no internet path): the build host needs the AWS endpoints and the public bucket amazon-eks (lp/docs/egress-allowlist.md)" ;; *) warn "BUILDER_SUBNET default route: $rt (a NAT gateway is expected)" ;; esac
else warn "cannot read the route tables ($(head -c 100 "$ERRF"))"; fi
for t in "$BUILDER_TYPE" "$NODE_TYPE"; do
  o=""; tryq o aws ec2 describe-instance-type-offerings --location-type region --filters "Name=instance-type,Values=$t" --query 'InstanceTypeOfferings[0].InstanceType' --output text && { [ "$o" = "$t" ] && ok "instance type $t is offered in $REGION" || fail "instance type $t is not offered in $REGION"; } || warn "cannot check the offering of $t"
done

sec "vendor files"
FCF="firecracker-$FIRECRACKER_VERSION-$ARCH.tgz"
if [ "$FIRECRACKER_SOURCE" = github ]; then ok "FIRECRACKER_SOURCE=github: the build host downloads Firecracker from github.com (explicit opt-in)"
elif [ -n "${AMI_ID:-}" ]; then ok "an AMI is recorded ($AMI_ID): the vendor files are not needed again"
elif [ -s "${LP_VENDOR_DIR:-$LPD/vendor}/$FCF" ] && [ -s "${LP_VENDOR_DIR:-$LPD/vendor}/$FCF.sha256.txt" ]; then
  want=$(cut -d' ' -f1 < "${LP_VENDOR_DIR:-$LPD/vendor}/$FCF.sha256.txt"); got=$(lp_sha256 "${LP_VENDOR_DIR:-$LPD/vendor}/$FCF")
  [ "$want" = "$got" ] && ok "lp/vendor/$FCF matches its .sha256.txt ($got)" || fail "lp/vendor/$FCF sha256 $got, the .sha256.txt says $want: download both files again"
else fail "lp/vendor/$FCF and lp/vendor/$FCF.sha256.txt are missing: download them by hand (lp/vendor/README.md)"; fi

sec "existing resources of $PREFIX (read-only)"
for r in "$PREFIX-builder-role" "$PREFIX-node-role" "$PREFIX-pod-demo"; do
  b=""; if tryq b aws iam get-role --role-name "$r" --query 'Role.PermissionsBoundary.PermissionsBoundaryArn' --output text; then
    t=$(aws iam list-role-tags --role-name "$r" --query "Tags[?Key=='Project'].Value | [0]" --output text 2>/dev/null || true)
    [ "$t" = "$PREFIX" ] && [ "$b" = "$BOUNDARY_ARN" ] && ok "role $r exists (tag, boundary ok)" || fail "role $r exists but is not ours or has another boundary (tag '$t', boundary '$b')"
  elif grep -qE "$LP_NOTFOUND_RE" "$ERRF"; then ok "role $r does not exist yet"; elif denied; then warn "cannot read role $r (access denied)"; else fail "iam get-role $r: $(head -c 160 "$ERRF")"; fi
done
a=""; if tryq a aws kms describe-key --key-id "alias/$PREFIX-sbx" --query KeyMetadata.KeyId --output text; then ok "KMS alias/$PREFIX-sbx exists ($a)"; elif grep -qE "$LP_NOTFOUND_RE" "$ERRF"; then ok "KMS alias/$PREFIX-sbx does not exist yet"; else warn "cannot read alias/$PREFIX-sbx ($(head -c 120 "$ERRF"))"; fi
r=""; if tryq r aws ecr describe-repositories --repository-names "$PREFIX-demo" --query 'repositories[0].repositoryName' --output text; then ok "ECR repository $PREFIX-demo exists"; elif grep -qE "$LP_NOTFOUND_RE" "$ERRF"; then ok "ECR repository $PREFIX-demo does not exist yet"; else warn "cannot read ECR repository $PREFIX-demo ($(head -c 120 "$ERRF"))"; fi

printf '\nenv-check: %d failure(s), %d warning(s)\n' "$NF" "$NW"
[ "$NF" = 0 ]
