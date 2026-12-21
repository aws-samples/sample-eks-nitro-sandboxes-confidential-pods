#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# lp/admin/remove-policies.sh <ops-role-name> [--yes]
# Undo lp/admin/apply-policies.sh (administrator credentials):
#   1. detach <PREFIX>-ops, <PREFIX>-ops-2, ... (every attached part) from the ops role;
#   2. delete those managed policies (non-default versions first);
#   3. delete <PREFIX>-boundary, but only when no role uses it (run lp/90-cleanup.sh --yes first: it deletes the roles).
# Without --yes it only prints what it would do. Reads PREFIX / ACCOUNT / REGION from lp/lp.env (LP_ENV overrides).
set -euo pipefail
ROLE="${1:-}"; YES=0; [ "${2:-}" = --yes ] && YES=1
[ -n "$ROLE" ] || { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
source "$(dirname "$0")/../lib-lp.sh"
lp_load_env
run() { if [ $YES = 1 ]; then echo "+ $*"; "$@"; else echo "WOULD $*"; fi; }
arn() { echo "arn:aws:iam::$ACCOUNT:policy/$1"; }
exists() { aws iam get-policy --policy-arn "$(arn "$1")" >/dev/null 2>&1; }

echo "== 1. ops role $ROLE"
attached=$(aws iam list-attached-role-policies --role-name "$ROLE" --query 'AttachedPolicies[].PolicyName' --output text)
parts=$(tr '\t' '\n' <<<"$attached" | grep -E "^$PREFIX-ops(-[0-9]+)?$" || true)
for p in $parts; do run aws iam detach-role-policy --role-name "$ROLE" --policy-arn "$(arn "$p")"; done
[ -n "$parts" ] || echo "  no $PREFIX-ops* policy attached"

echo "== 2/3. managed policies"
allp=$(aws iam list-policies --scope Local --path-prefix / --query "Policies[?starts_with(PolicyName, '$PREFIX-ops') || PolicyName=='$PREFIX-boundary'].PolicyName" --output text | tr '\t' '\n' | grep -E "^$PREFIX-(ops(-[0-9]+)?|boundary)$" || true)
for p in $allp; do
  a=$(arn "$p")
  if [ "$p" = "$PREFIX-boundary" ]; then
    used=$(aws iam list-entities-for-policy --policy-arn "$a" --policy-usage-filter PermissionsBoundary --query 'length(PolicyRoles)' --output text)
    if [ "$used" != 0 ]; then echo "  $p is still the permissions boundary of $used role(s): run lp/90-cleanup.sh --yes first"; continue; fi
  fi
  att=$(aws iam get-policy --policy-arn "$a" --query Policy.AttachmentCount --output text)
  if [ "$att" != 0 ] && [ $YES = 1 ]; then echo "  $p still attached to $att entit(y/ies); not deleting"; continue; fi
  for v in $(aws iam list-policy-versions --policy-arn "$a" --query 'Versions[?!IsDefaultVersion].VersionId' --output text); do
    run aws iam delete-policy-version --policy-arn "$a" --version-id "$v"
  done
  run aws iam delete-policy --policy-arn "$a"
done
[ -n "$allp" ] || echo "  no lp policy of $PREFIX exists"
if [ $YES = 1 ]; then echo "done: lp policies of $PREFIX removed from $ROLE"; else echo "dry run: re-run with --yes to apply"; fi
