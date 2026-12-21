#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# lp/admin/apply-policies.sh - ADMIN step (run once, with administrator credentials, not on the ops machine).
#   lp/admin/apply-policies.sh <ops-role-name> [--render-only]
# 1. renders lp/policy/{boundary,ops,builder}-policy.json.tpl with the values of lp/lp.env, the VPC, the cluster security group
#    and the cluster IAM role of the cluster (read with eks:DescribeCluster; the statement ReadEksRoles: eks:CreateNodegroup
#    reads the cluster role with the CALLER's credentials) and <ops-role-name> (__OPS_ROLE__, statement ReadOpsSelf: the ops role
#    may read / simulate only itself). Output: lp/policy/rendered/ (git-ignored). --render-only works for any role name; the
#    role does not have to exist.
# 2. runs `aws accessanalyzer validate-policy --policy-type IDENTITY_POLICY` on every rendered policy; ERROR and
#    SECURITY_WARNING findings stop the script, WARNING / SUGGESTION findings are shown.
# 3. (not with --render-only) creates or updates the customer managed policy <PREFIX>-boundary (new default version; old
#    versions pruned so that at most 5 exist; it is NOT attached to any role) and installs the ops policy on <ops-role-name>, an
#    EXISTING role (nothing else on it is touched): customer managed policies <PREFIX>-ops, <PREFIX>-ops-2, ... of at most 6144
#    characters each (statement order kept, explicit Denies first), attached to the role. The script counts the role's attached
#    policies against the applied quota 'Managed policies per role' and stops BEFORE writing anything if they would not fit.
#    Re-running is idempotent. A get/list call that fails for any reason other than NoSuchEntity stops the script.
set -euo pipefail
source "$(dirname "$0")/../lib-lp.sh"
usage() { sed -n '2,/^set -/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 2; }
ROLE=""; RENDER_ONLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --render-only) RENDER_ONLY=1; shift ;;
    -h|--help) usage ;;
    -*) echo "unknown option $1" >&2; usage ;;
    *) [ -z "$ROLE" ] || usage; ROLE="$1"; shift ;;
  esac
done
[ -n "$ROLE" ] || usage
[[ "$ROLE" =~ ^[A-Za-z0-9+=,.@_-]{1,64}$ ]] || lp_fatal "'$ROLE' is not an IAM role NAME (letters, digits, +=,.@_-; at most 64; no path, no ARN)"
# shellcheck disable=SC2034  # read by lp_render (lp/lib-lp.sh)
LP_OPS_ROLE="$ROLE"
command -v jq >/dev/null || lp_fatal "jq is required"
command -v aws >/dev/null || lp_fatal "aws CLI is required"
lp_load_env
OUT="${LP_RENDER_DIR:-$LP_DIR/policy/rendered}"; mkdir -p "$OUT"; rm -f "$OUT"/*.json "$OUT"/*.txt
size_of() { tr -d ' \t\r\n' < "$1" | wc -c | tr -d ' '; }

# ---- 0. what we need to know about the cluster ------------------------------------------------------------------------
CJ=$(aws eks describe-cluster --name "$CLUSTER" --query 'cluster.{v:resourcesVpcConfig.vpcId,s:resourcesVpcConfig.clusterSecurityGroupId,r:roleArn,k:version}' --output json 2>&1) \
  || lp_fatal "cannot read cluster $CLUSTER (eks:DescribeCluster): $CJ"
LP_VPC_ID=$(jq -r .v <<<"$CJ"); LP_CLUSTER_SG=$(jq -r .s <<<"$CJ"); LP_CLUSTER_ROLE_ARN=$(jq -r .r <<<"$CJ"); K8S=$(jq -r .k <<<"$CJ")
[[ "$LP_VPC_ID" =~ ^vpc-[0-9a-f]+$ ]] || lp_fatal "unexpected VPC id of cluster $CLUSTER: '$LP_VPC_ID'"
[[ "$LP_CLUSTER_SG" =~ ^sg-[0-9a-f]+$ ]] || lp_fatal "unexpected cluster security group of $CLUSTER: '$LP_CLUSTER_SG'"
[[ "$LP_CLUSTER_ROLE_ARN" =~ ^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$ ]] || lp_fatal "unexpected IAM role of cluster $CLUSTER: '$LP_CLUSTER_ROLE_ARN'"
[ -z "$VPC" ] || [ "$VPC" = "$LP_VPC_ID" ] || lp_fatal "lp.env VPC $VPC, but cluster $CLUSTER is in $LP_VPC_ID"
case "$K8S" in 1.36|1.37) ;; *) lp_fatal "cluster $CLUSTER is Kubernetes $K8S: the Nitro Sandboxes runtime and guest image are published for 1.36 and 1.37 only (AWS install script)" ;; esac
SN=$(aws ec2 describe-subnets --subnet-ids $SUBNETS "$BUILDER_SUBNET" --query 'Subnets[].[SubnetId,VpcId]' --output text 2>&1) \
  || lp_fatal "cannot read the subnets of lp.env (ec2:DescribeSubnets): $SN"
while read -r sid svpc; do
  [ "$svpc" = "$LP_VPC_ID" ] || lp_fatal "subnet $sid is in $svpc, but cluster $CLUSTER is in $LP_VPC_ID"
done <<<"$SN"
export LP_VPC_ID LP_CLUSTER_SG LP_CLUSTER_ROLE_ARN
echo "cluster $CLUSTER: Kubernetes $K8S, VPC $LP_VPC_ID, cluster security group $LP_CLUSTER_SG, cluster role $LP_CLUSTER_ROLE_ARN; EKS add-on image registry account $EKS_ECR_ACCOUNT"

# ---- 1. render ---------------------------------------------------------------------------------------------------------
lp_render "$LP_DIR/policy/boundary-policy.json.tpl" "$OUT/$PREFIX-boundary.json"
lp_render "$LP_DIR/policy/builder-policy.json.tpl" "$OUT/$PREFIX-builder-inline.json"
lp_render "$LP_DIR/policy/ops-policy.json.tpl" "$OUT/ops-full.raw"
for f in "$OUT/$PREFIX-boundary.json" "$OUT/$PREFIX-builder-inline.json" "$OUT/ops-full.raw"; do
  jq -e . "$f" >/dev/null || lp_fatal "rendered $(basename "$f") is not valid JSON"
  ! grep -q '__[A-Z_]*__' "$f" || lp_fatal "placeholder left in $(basename "$f")"
done
jq . "$OUT/$PREFIX-boundary.json" > "$OUT/.t" && mv "$OUT/.t" "$OUT/$PREFIX-boundary.json"
jq . "$OUT/$PREFIX-builder-inline.json" > "$OUT/.t" && mv "$OUT/.t" "$OUT/$PREFIX-builder-inline.json"
lp_ops_dedup < "$OUT/ops-full.raw" > "$OUT/ops-full.json"; rm -f "$OUT/ops-full.raw"
PARTS=$(lp_ops_split "$OUT" < "$OUT/ops-full.json" | tr '\n' ' ')
rm -f "$OUT/ops-full.json"
POLICIES="$PREFIX-boundary $PARTS$PREFIX-builder-inline"
TOTAL=0
for p in $POLICIES; do
  s=$(size_of "$OUT/$p.json"); TOTAL=$((TOTAL + s))
  echo "rendered $p.json ($s of 6144 characters, $(jq '.Statement | length' "$OUT/$p.json") statements)"
  [ "$s" -le 6144 ] || lp_fatal "$p is $s characters; a managed policy may hold 6144"
done
echo "ops policy parts: $(wc -w <<<"$PARTS" | tr -d ' ') (the ops role needs that many of its 'Managed policies per role')"

# ---- 2. validate -------------------------------------------------------------------------------------------------------
FAILED=0
for p in $POLICIES; do
  res=$(aws accessanalyzer validate-policy --policy-type IDENTITY_POLICY --policy-document "file://$OUT/$p.json" --output json) \
    || lp_fatal "validate-policy call failed for $p (needs access-analyzer:ValidatePolicy)"
  echo "$res" > "$OUT/$p.validate.json.txt"
  cnt() { jq --arg t "$1" '[.findings[] | select(.findingType == $t)] | length' <<< "$res"; }
  echo "validate-policy $p: ERROR=$(cnt ERROR) SECURITY_WARNING=$(cnt SECURITY_WARNING) WARNING=$(cnt WARNING) SUGGESTION=$(cnt SUGGESTION)"
  jq -r '.findings[] | "  [\(.findingType)] \(.issueCode): \(.findingDetails) (\(.locations[0].path // [] | map(tostring) | join("/")))"' <<< "$res"
  if [ "$(cnt ERROR)" != 0 ] || [ "$(cnt SECURITY_WARNING)" != 0 ]; then FAILED=1; fi
done
[ "$FAILED" = 0 ] || lp_fatal "validate-policy reported ERROR / SECURITY_WARNING findings (see above)"
echo "validate-policy: no ERROR / SECURITY_WARNING findings"
if [ "$RENDER_ONLY" = 1 ]; then echo "render-only: nothing changed in IAM"; exit 0; fi

# ---- 3. create / update / attach ---------------------------------------------------------------------------------------
CALLER_ACCT=$(aws sts get-caller-identity --query Account --output text)
[ "$CALLER_ACCT" = "$ACCOUNT" ] || lp_fatal "credentials are for account $CALLER_ACCT, lp.env says $ACCOUNT"
iam_get() {   # iam_get <var> <aws iam get-/list- command...>: stdout in <var>; "" if NoSuchEntity; any other error stops the script
  local __v="$1" __o __rc=0; shift
  __o=$("$@" 2>&1) || __rc=$?
  if [ "$__rc" -ne 0 ]; then
    if grep -q 'NoSuchEntity' <<< "$__o"; then __o=""; else lp_fatal "$* -> $(tr '\n' ' ' <<< "$__o" | cut -c1-300)"; fi
  fi
  printf -v "$__v" '%s' "$__o"
}
iam_get rolearn aws iam get-role --role-name "$ROLE" --query Role.Arn --output text
[ -n "$rolearn" ] || lp_fatal "ops role '$ROLE' not found"
attached_now=""
iam_get attached_now aws iam list-attached-role-policies --role-name "$ROLE" --query 'AttachedPolicies[].PolicyName' --output text
new_n=0; for p in $PARTS; do tr '\t' '\n' <<< "$attached_now" | grep -qx "$p" || new_n=$((new_n + 1)); done
have_n=$(tr '\t' '\n' <<< "$attached_now" | grep -c . || true)
quota=$(lp_mp_quota); quota=${quota:-10}   # unreadable quota: assume the old default of 10
if [ $((have_n + new_n)) -gt "$quota" ]; then
  lp_fatal "role $ROLE has $have_n managed policies attached and needs $new_n more ($PARTS): over the IAM quota of $quota managed policies per role. Raise the quota (Service Quotas, 'Managed policies per role') or detach a policy that is not needed."
fi
echo "managed policies on $ROLE: $have_n attached + $new_n new <= quota $quota"
apply_managed() {   # apply_managed <policy-name> <attach 0|1>
  local p="$1" att="$2" arn="arn:aws:iam::$ACCOUNT:policy/$1" got cur old v attached
  iam_get got aws iam get-policy --policy-arn "$arn" --query Policy.DefaultVersionId --output text
  if [ -n "$got" ]; then
    cur=$(aws iam get-policy-version --policy-arn "$arn" --version-id "$got" --query PolicyVersion.Document --output json | jq -S -c .)
    if [ "$cur" = "$(jq -S -c . "$OUT/$p.json")" ]; then echo "policy $p: unchanged"
    else
      while [ "$(aws iam list-policy-versions --policy-arn "$arn" --query 'length(Versions)' --output text)" -ge 5 ]; do
        old=$(aws iam list-policy-versions --policy-arn "$arn" --query 'sort_by(Versions[?IsDefaultVersion==`false`], &CreateDate)[0].VersionId' --output text)
        aws iam delete-policy-version --policy-arn "$arn" --version-id "$old"; echo "policy $p: pruned old version $old"
      done
      v=$(aws iam create-policy-version --policy-arn "$arn" --policy-document "file://$OUT/$p.json" --set-as-default --query PolicyVersion.VersionId --output text)
      echo "policy $p: new default version $v"
    fi
  else
    aws iam create-policy --policy-name "$p" --policy-document "file://$OUT/$p.json" --tags "Key=Project,Value=$PREFIX" \
      --description "$PREFIX nitro sandboxes least-privilege: $p" --query Policy.Arn --output text | sed "s|^|policy $p: created |"
  fi
  [ "$att" = 1 ] || return 0
  attached=$(aws iam list-attached-role-policies --role-name "$ROLE" --query 'AttachedPolicies[].PolicyArn' --output text | tr '\t' '\n')
  if grep -qx "$arn" <<< "$attached"; then echo "policy $p: already attached to $ROLE"
  else aws iam attach-role-policy --role-name "$ROLE" --policy-arn "$arn"; echo "policy $p: attached to $ROLE"; fi
}
apply_managed "$PREFIX-boundary" 0
for p in $PARTS; do apply_managed "$p" 1; done
# stale parts: <PREFIX>-ops-N that are not in $PARTS any more -> detach, delete if used nowhere else
for stale in $(aws iam list-attached-role-policies --role-name "$ROLE" --query 'AttachedPolicies[].PolicyName' --output text | tr '\t' '\n' | grep -E "^$PREFIX-ops-[0-9]+$" || true); do
  case " $PARTS " in *" $stale "*) continue ;; esac
  sarn="arn:aws:iam::$ACCOUNT:policy/$stale"
  aws iam detach-role-policy --role-name "$ROLE" --policy-arn "$sarn"; echo "policy $stale: no longer needed, detached from $ROLE"
  others=$(aws iam list-entities-for-policy --policy-arn "$sarn" --query 'length(PolicyRoles) + length(PolicyUsers) + length(PolicyGroups)' --output text)
  if [ "$others" = 0 ]; then
    for v in $(aws iam list-policy-versions --policy-arn "$sarn" --query 'Versions[?IsDefaultVersion==`false`].VersionId' --output text); do
      aws iam delete-policy-version --policy-arn "$sarn" --version-id "$v"
    done
    aws iam delete-policy --policy-arn "$sarn"; echo "policy $stale: deleted"
  else echo "policy $stale: still attached to $others other entity(ies); detached from $ROLE only"; fi
done
echo "done. The boundary $PREFIX-boundary is NOT attached to any role: the ops machine passes it to every role it creates."
