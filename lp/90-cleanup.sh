#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# lp/90-cleanup.sh - remove everything lp/10-deploy.sh and lp/biz/onboard.sh created for this PREFIX, then VERIFY per service that nothing is left.
#   lp/90-cleanup.sh --dry-run      (default) read-only: list what exists and would be deleted
#   lp/90-cleanup.sh --yes          delete, then verify
# Order: pods and service accounts, Pod Identity associations, node group (+ its access entry), launch template, KMS aliases + keys
# (scheduled for deletion: 7 days, the minimum; PendingDeletion counts as gone), secrets, ECR repositories, build host, AMIs + snapshots,
# security group, IAM roles / instance profile. Only resources tagged Project=<PREFIX> (or, for IAM, with exactly our names AND the tag) are touched.
# The final verification asks each SERVICE (EC2, EKS, ECR, KMS, Secrets Manager, IAM) - not the tagging index, which lags behind deletions;
# the index is printed as a cross-check only. The administrator's objects (RuntimeClasses, namespaces, access entry of the ops role,
# policies on the ops role) are NOT touched: lp/admin/cluster-prepare.sh --remove and lp/admin/remove-policies.sh.
# Exit 1 if anything of the prefix is left or could not be checked.
set -euo pipefail
LPD="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lp/lib-lp.sh
source "$LPD/lib-lp.sh"
YES=0
while [ $# -gt 0 ]; do case "$1" in --yes) YES=1; shift ;; --dry-run) YES=0; shift ;; -h|--help) sed -n '2,/^set -/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 2 ;; *) echo "unknown argument $1" >&2; exit 2 ;; esac; done
lp_load_env
# shellcheck source=infra/lib.sh
source "$LP_ROOT/infra/lib.sh"
state_load
KUBECONFIG_FILE="$STATE/kubeconfig"
LEFT=0; UNKNOWN=0
say() { printf '%s\n' "$*"; }
act() { if [ "$YES" = 1 ]; then say "+ $*"; "$@" || { say "  FAILED: $*"; LEFT=$((LEFT + 1)); }; else say "WOULD $*"; fi; }
Q_ERR=$(mktemp); trap 'rm -f "$Q_ERR"' EXIT
# q <var> <cmd...>: stdout in <var>; "" when the resource does not exist (LP_NOTFOUND_RE); any other error = could not determine (counted, "")
q() { local __v="$1" __o __rc=0; shift; __o=$("$@" 2>"$Q_ERR") || __rc=$?
  if [ "$__rc" -ne 0 ]; then
    if grep -qE "$LP_NOTFOUND_RE" "$Q_ERR"; then __o=""; else say "  COULD NOT CHECK: $* -> $(tr '\n' ' ' < "$Q_ERR" | cut -c1-200)"; UNKNOWN=$((UNKNOWN + 1)); __o=""; fi
  fi; case "$__o" in None|null) __o="" ;; esac; printf -v "$__v" '%s' "$__o"; }
tag_of() { aws "$@" 2>/dev/null | head -1; }
NG="$NODEGROUP_NAME"; DEMO_REPO="$PREFIX-demo"; ALIAS="alias/$PREFIX-sbx"
say "cleanup of PREFIX=$PREFIX in $REGION (account $ACCOUNT, cluster $CLUSTER): $([ "$YES" = 1 ] && echo DELETING || echo 'dry run')"

# ---- 1. Kubernetes objects (namespace-scoped; the namespaces themselves belong to the administrator) --------------------------
if command -v kubectl >/dev/null 2>&1 && aws eks update-kubeconfig --name "$CLUSTER" --kubeconfig "$KUBECONFIG_FILE" --region "$REGION" >/dev/null 2>&1; then
  kc() { kubectl --kubeconfig "$KUBECONFIG_FILE" --request-timeout=60s "$@"; }
  for ns in $(kc get namespaces -o name 2>/dev/null | sed 's#namespace/##' | grep -E "^$PREFIX-" || true); do
    pods=$(kc get pods -n "$ns" -l app.kubernetes.io/managed-by=lp -o name 2>/dev/null || true)
    sas=$(kc get serviceaccounts -n "$ns" -l app.kubernetes.io/managed-by=lp -o name 2>/dev/null || true)
    for o in $pods $sas; do act kc delete "$o" -n "$ns" --ignore-not-found --wait=true --timeout=5m; done
  done
else say "kubectl / kubeconfig not usable: pods and service accounts were not looked at (they disappear with the node group / namespace)"; fi

# ---- 2. Pod Identity associations (tag Project) -------------------------------------------------------------------------------
assocs=""; q assocs aws eks list-pod-identity-associations --cluster-name "$CLUSTER" --query 'associations[].associationId' --output text
for a in $assocs; do
  t=""; q t aws eks describe-pod-identity-association --cluster-name "$CLUSTER" --association-id "$a" --query 'association.tags.Project' --output text
  if [ "$t" = "$PREFIX" ]; then act aws eks delete-pod-identity-association --cluster-name "$CLUSTER" --association-id "$a" --query association.associationId --output text; fi
done

# ---- 3. node group, access entry, launch template ------------------------------------------------------------------------------
ngs=""; q ngs aws eks describe-nodegroup --cluster-name "$CLUSTER" --nodegroup-name "$NG" --query 'nodegroup.tags.Project' --output text
if [ -n "$ngs" ]; then
  if [ "$ngs" = "$PREFIX" ]; then act aws eks delete-nodegroup --cluster-name "$CLUSTER" --nodegroup-name "$NG" --query nodegroup.status --output text
    [ "$YES" = 0 ] || aws eks wait nodegroup-deleted --cluster-name "$CLUSTER" --nodegroup-name "$NG" || say "  node group $NG still deleting"
  else say "node group $NG exists with tag Project='$ngs': not ours, left alone"; fi
fi
# live finding: the access entry that EKS creates for the managed node group carries NO tag and outlives the node group; the principal is our node role, so delete it by that
ae=""; q ae aws eks describe-access-entry --cluster-name "$CLUSTER" --principal-arn "arn:aws:iam::$ACCOUNT:role/$PREFIX-node-role" --query 'accessEntry.principalArn' --output text
[ -z "$ae" ] || act aws eks delete-access-entry --cluster-name "$CLUSTER" --principal-arn "arn:aws:iam::$ACCOUNT:role/$PREFIX-node-role"
lt=""; q lt aws ec2 describe-launch-templates --launch-template-names "$NG" --query 'LaunchTemplates[0].LaunchTemplateId' --output text
if [ -n "$lt" ]; then [ "$(tag_of ec2 describe-tags --filters "Name=resource-id,Values=$lt" Name=key,Values=Project --query 'Tags[0].Value' --output text)" = "$PREFIX" ] && act aws ec2 delete-launch-template --launch-template-id "$lt" --query LaunchTemplate.LaunchTemplateId --output text; fi

# ---- 4. KMS (alias first; the key is scheduled for deletion, the minimum is 7 days) --------------------------------------------
kid=""; q kid aws kms describe-key --key-id "$ALIAS" --query KeyMetadata.KeyId --output text
if [ -n "$kid" ]; then
  kt=$(tag_of kms list-resource-tags --key-id "$kid" --query "Tags[?TagKey=='Project'].TagValue | [0]" --output text)
  if [ "$kt" = "$PREFIX" ]; then act aws kms delete-alias --alias-name "$ALIAS"; act aws kms schedule-key-deletion --key-id "$kid" --pending-window-in-days 7 --query DeletionDate --output text
  else say "$ALIAS resolves to key $kid with tag Project='$kt': not ours, left alone"; fi
fi

# ---- 5. secrets <P>/* -----------------------------------------------------------------------------------------------------------
secs=""; q secs aws secretsmanager list-secrets --filters "Key=name,Values=$PREFIX/" --query 'SecretList[].Name' --output text
for s in $(tr '\t' '\n' <<<"$secs" | grep -E "^$PREFIX/" || true); do
  st=""; q st aws secretsmanager describe-secret --secret-id "$s" --query "Tags[?Key=='Project'].Value | [0]" --output text
  if [ "$st" = "$PREFIX" ]; then act aws secretsmanager delete-secret --secret-id "$s" --force-delete-without-recovery --query Name --output text; else say "secret $s: tag Project='$st', left alone"; fi
done

# ---- 6. ECR repositories <P>-* (tagged) -----------------------------------------------------------------------------------------
# repositories: the known names (demo + the repos of onboarded images) plus what the tagging index lists (it lags, so it only ADDS candidates)
repos="$DEMO_REPO"
for f in "$STATE"/apps/*.env; do [ -f "$f" ] || continue; repos="$repos $(sed -n 's#^IMAGE=[^/]*/\([^@:]*\).*#\1#p' "$f")"; done
idx=""; q idx aws resourcegroupstaggingapi get-resources --tag-filters "Key=Project,Values=$PREFIX" --resource-type-filters ecr:repository --query 'ResourceTagMappingList[].ResourceARN' --output text
for a in $idx; do repos="$repos ${a##*/}"; done
REPOS=$(tr ' ' '\n' <<<"$repos" | sort -u | grep -E "^$PREFIX-" || true)
for r in $REPOS; do
  ex=""; q ex aws ecr describe-repositories --repository-names "$r" --query 'repositories[0].repositoryName' --output text
  [ -n "$ex" ] || continue
  rt=""; q rt aws ecr list-tags-for-resource --resource-arn "arn:aws:ecr:$REGION:$ACCOUNT:repository/$r" --query "tags[?Key=='Project'].Value | [0]" --output text
  if [ "$rt" = "$PREFIX" ]; then act aws ecr delete-repository --repository-name "$r" --force --query repository.repositoryName --output text; else say "ECR repository $r: tag Project='$rt', left alone"; fi
done

# ---- 7. build host, AMIs, snapshots, security group -----------------------------------------------------------------------------
ids=""; q ids aws ec2 describe-instances --filters "Name=tag:Project,Values=$PREFIX" Name=instance-state-name,Values=pending,running,stopping,stopped --query 'Reservations[].Instances[].InstanceId' --output text
for i in $ids; do act aws ec2 terminate-instances --instance-ids "$i" --query 'TerminatingInstances[0].CurrentState.Name' --output text; [ "$YES" = 0 ] || aws ec2 wait instance-terminated --instance-ids "$i" || say "  $i still terminating"; done
imgs=""; q imgs aws ec2 describe-images --owners self --filters "Name=tag:Project,Values=$PREFIX" --query 'Images[].ImageId' --output text
for a in $imgs; do
  snaps=""; q snaps aws ec2 describe-images --image-ids "$a" --query 'Images[0].BlockDeviceMappings[].Ebs.SnapshotId' --output text
  act aws ec2 deregister-image --image-id "$a"
  for sn in $snaps; do [ "$(tag_of ec2 describe-tags --filters "Name=resource-id,Values=$sn" Name=key,Values=Project --query 'Tags[0].Value' --output text)" = "$PREFIX" ] && act aws ec2 delete-snapshot --snapshot-id "$sn"; done
done
sgs=""; q sgs aws ec2 describe-security-groups --filters "Name=tag:Project,Values=$PREFIX" --query 'SecurityGroups[].GroupId' --output text
for sg in $sgs; do
  if [ "$YES" = 1 ]; then
    for try in 1 2 3 4 5 6; do aws ec2 delete-security-group --group-id "$sg" 2>/dev/null && { say "+ aws ec2 delete-security-group --group-id $sg"; break; }; [ "$try" -lt 6 ] || { say "  FAILED: delete-security-group $sg (network interfaces still attached? wait a few minutes and run again)"; LEFT=$((LEFT + 1)); }; sleep 10; done
  else say "WOULD aws ec2 delete-security-group --group-id $sg"; fi
done

# ---- 8. IAM roles (our exact names / <P>-pod-*), instance profile ------------------------------------------------------------------
roles="$PREFIX-builder-role $PREFIX-node-role $PREFIX-pod-demo"
for f in "$STATE"/apps/*.env; do [ -f "$f" ] || continue; roles="$roles $(sed -n 's#^ROLE_ARN=.*:role/##p' "$f")"; done
for r in $(tr ' ' '\n' <<<"$roles" | sort -u); do
  rt=""; q rt aws iam list-role-tags --role-name "$r" --query "Tags[?Key=='Project'].Value | [0]" --output text
  ex=""; q ex aws iam get-role --role-name "$r" --query Role.RoleName --output text
  if [ -n "$ex" ]; then
    [ "$rt" = "$PREFIX" ] || { say "role $r exists with tag Project='$rt': not ours, left alone"; continue; }
    for p in $(aws iam list-attached-role-policies --role-name "$r" --query 'AttachedPolicies[].PolicyArn' --output text); do act aws iam detach-role-policy --role-name "$r" --policy-arn "$p"; done
    for p in $(aws iam list-role-policies --role-name "$r" --query 'PolicyNames' --output text); do act aws iam delete-role-policy --role-name "$r" --policy-name "$p"; done
    # only the build host role has an instance profile of ours (live: GetInstanceProfile on the node / pod role names is AccessDenied; the node group's own profile is EKS's)
    ipn=""; [ "$r" != "$PREFIX-builder-role" ] || q ipn aws iam get-instance-profile --instance-profile-name "$r" --query InstanceProfile.InstanceProfileName --output text
    if [ -n "$ipn" ]; then
      act aws iam remove-role-from-instance-profile --instance-profile-name "$r" --role-name "$r"; act aws iam delete-instance-profile --instance-profile-name "$r"
    fi
    act aws iam delete-role --role-name "$r"
  fi
done

# ---- 9. verification, per service -------------------------------------------------------------------------------------------------
if [ "$YES" = 1 ]; then
  say; say "== verification (each service is asked directly)"
  chk() { local what="$1" out="$2"; if [ -n "$out" ]; then say "LEFT    $what: $out"; LEFT=$((LEFT + 1)); else say "gone    $what"; fi; }
  o=""; q o aws ec2 describe-instances --filters "Name=tag:Project,Values=$PREFIX" Name=instance-state-name,Values=pending,running,stopping,stopped --query 'Reservations[].Instances[].InstanceId' --output text; chk "EC2 instances" "$o"
  o=""; q o aws ec2 describe-images --owners self --filters "Name=tag:Project,Values=$PREFIX" --query 'Images[].ImageId' --output text; chk "AMIs" "$o"
  o=""; q o aws ec2 describe-snapshots --owner-ids self --filters "Name=tag:Project,Values=$PREFIX" --query 'Snapshots[].SnapshotId' --output text; chk "EBS snapshots" "$o"
  o=""; q o aws ec2 describe-security-groups --filters "Name=tag:Project,Values=$PREFIX" --query 'SecurityGroups[].GroupId' --output text; chk "security groups" "$o"
  o=""; q o aws ec2 describe-launch-templates --filters "Name=tag:Project,Values=$PREFIX" --query 'LaunchTemplates[].LaunchTemplateName' --output text; chk "launch templates" "$o"
  o=""; q o aws eks list-nodegroups --cluster-name "$CLUSTER" --query "nodegroups[?starts_with(@, '$PREFIX-')]" --output text; chk "EKS node groups" "$o"
  assocs=""; q assocs aws eks list-pod-identity-associations --cluster-name "$CLUSTER" --query 'associations[].associationId' --output text
  o=""; for a in $assocs; do t=""; q t aws eks describe-pod-identity-association --cluster-name "$CLUSTER" --association-id "$a" --query 'association.tags.Project' --output text; [ "$t" != "$PREFIX" ] || o="$o $a"; done; chk "Pod Identity associations" "$o"
  o=""; for r in $REPOS; do ex=""; q ex aws ecr describe-repositories --repository-names "$r" --query 'repositories[0].repositoryName' --output text; [ -z "$ex" ] || o="$o $r"; done; chk "ECR repositories (${REPOS:-none known})" "$o"
  o=""; q o aws secretsmanager list-secrets --filters "Key=name,Values=$PREFIX/" --query 'SecretList[?DeletedDate==`null`].Name' --output text; chk "secrets" "$(tr '\t' '\n' <<<"$o" | grep -E "^$PREFIX/" || true)"
  al=""; q al aws kms list-aliases --query "Aliases[?starts_with(AliasName, 'alias/$PREFIX-')].AliasName" --output text; chk "KMS aliases" "$al"
  tk=""; q tk aws kms list-aliases --query "Aliases[?starts_with(AliasName, 'alias/$PREFIX-')].TargetKeyId" --output text
  o=""; for k in $tk; do st=""; q st aws kms describe-key --key-id "$k" --query KeyMetadata.KeyState --output text; [ "$st" = PendingDeletion ] || o="$o $k($st)"; done; chk "KMS keys not PendingDeletion" "$o"
  if [ -n "${KMS_KEY_ID:-}" ]; then st=""; q st aws kms describe-key --key-id "$KMS_KEY_ID" --query KeyMetadata.KeyState --output text; case "${st:-NotFound}" in PendingDeletion|NotFound) say "gone    KMS key $KMS_KEY_ID (${st:-NotFound})" ;; *) say "LEFT    KMS key $KMS_KEY_ID is $st"; LEFT=$((LEFT + 1)) ;; esac; fi
  o=""; for r in $roles; do x=""; q x aws iam get-role --role-name "$r" --query Role.RoleName --output text; [ -z "$x" ] || o="$o $r"; done; chk "IAM roles" "$o"
  x=""; q x aws iam get-instance-profile --instance-profile-name "$PREFIX-builder-role" --query InstanceProfile.InstanceProfileName --output text; chk "IAM instance profile" "$x"
  idx=""; q idx aws resourcegroupstaggingapi get-resources --tag-filters "Key=Project,Values=$PREFIX" --query 'ResourceTagMappingList[].ResourceARN' --output text
  say "cross-check, tagging index (it lags: entries may be listed for a few minutes after the deletion): $(wc -w <<<"$idx" | tr -d ' ') entr(y/ies)"
  [ "$LEFT" != 0 ] || { rm -f "$STATE/state.env" "$STATE"/policy-*.b64; rm -rf "$STATE/apps"; }
  say; if [ "$LEFT" = 0 ] && [ "$UNKNOWN" = 0 ]; then say "cleanup complete: nothing of $PREFIX is left (KMS keys in PendingDeletion are gone for all purposes)"; else say "cleanup INCOMPLETE: $LEFT item(s) left, $UNKNOWN check(s) could not be made"; exit 1; fi
else
  say; say "dry run: nothing deleted. Run with --yes to delete and verify."
  [ "$UNKNOWN" = 0 ] || { say "$UNKNOWN check(s) could not be made"; exit 1; }
fi
