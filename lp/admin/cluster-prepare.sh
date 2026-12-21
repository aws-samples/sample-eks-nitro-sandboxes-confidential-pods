#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# lp/admin/cluster-prepare.sh <ops-role-name> [--namespace <P>-x]... [--dry-run] [--remove]
# ADMIN step (run once, with cluster-admin credentials, not on the ops machine). The cluster-scoped things the ops role must NOT create:
#   1. the two RuntimeClasses isolated-sandbox and confidential-sandbox (cluster-scoped; infra/manifests/runtimeclasses.yaml);
#   2. the namespace(s): NAMESPACE of lp.env (default <PREFIX>-demo) and every --namespace <PREFIX>-x (for lp/biz/onboard.sh);
#   3. the EKS access entry of the ops role (type STANDARD) with TWO access policies instead of cluster-admin:
#        AmazonEKSEditPolicy  scoped to the namespaces "<PREFIX>-*"   (pods, service accounts, logs ... only in these namespaces)
#        a ClusterRole <PREFIX>-ops-read (get/list/watch nodes, runtimeclasses, namespaces ONLY; plus a kube-system Role: get on the DaemonSet eks-pod-identity-agent) bound to the Kubernetes group
#        <PREFIX>-ops, which the access entry carries. (Live finding: AmazonEKSViewPolicy does NOT include nodes or RuntimeClasses.)
#      so the namespaces <PREFIX>-* may be created later without changing the entry.
# Needs the cluster's authentication mode API or API_AND_CONFIG_MAP, and the EKS Pod Identity Agent add-on (checked, not created).
# --dry-run prints what it would do; --remove deletes the namespaces' demo objects' namespace(s), the access entry and the RuntimeClasses
# ONLY if nothing else uses them (RuntimeClasses are cluster-wide: --remove asks you to confirm with --yes-really).
set -euo pipefail
source "$(dirname "$0")/../lib-lp.sh"
usage() { sed -n '2,/^set -/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 2; }
ROLE=""; NSX=(); DRY=0; REMOVE=0; REALLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --namespace) [ $# -ge 2 ] || usage; NSX+=("$2"); shift 2 ;;
    --dry-run) DRY=1; shift ;;
    --remove) REMOVE=1; shift ;;
    --yes-really) REALLY=1; shift ;;
    -h|--help) usage ;;
    -*) echo "unknown option $1" >&2; usage ;;
    *) [ -z "$ROLE" ] || usage; ROLE="$1"; shift ;;
  esac
done
[ -n "$ROLE" ] || usage
[[ "$ROLE" =~ ^[A-Za-z0-9+=,.@_-]{1,64}$ ]] || lp_fatal "'$ROLE' is not an IAM role NAME"
lp_load_env
for c in aws kubectl jq; do command -v "$c" >/dev/null 2>&1 || lp_fatal "$c is required"; done
KCFG="${KUBECONFIG_ADMIN:-$(mktemp)}"
aws eks update-kubeconfig --name "$CLUSTER" --kubeconfig "$KCFG" --region "$REGION" >/dev/null || lp_fatal "cannot write a kubeconfig for $CLUSTER"
kc() { kubectl --kubeconfig "$KCFG" --request-timeout=60s "$@"; }
run() { if [ "$DRY" = 1 ]; then echo "WOULD $*"; else echo "+ $*"; "$@"; fi; }
ROLE_ARN=$(aws iam get-role --role-name "$ROLE" --query Role.Arn --output text) || lp_fatal "ops role $ROLE not found"
ROLE_ARN=$(sed -E 's#(arn:aws[a-z-]*:iam::[0-9]+:role/)(.*/)?([^/]+)$#\1\3#' <<<"$ROLE_ARN")   # access entries take the role ARN WITHOUT its path
AM=$(aws eks describe-cluster --name "$CLUSTER" --query cluster.accessConfig.authenticationMode --output text)
case "$AM" in API|API_AND_CONFIG_MAP) ;; *) lp_fatal "cluster $CLUSTER authenticationMode is '$AM': access entries need API or API_AND_CONFIG_MAP" ;; esac
NAMESPACES="$NAMESPACE ${NSX[*]:-}"
for n in $NAMESPACES; do [[ "$n" =~ ^$PREFIX-[a-z0-9-]{1,40}$ ]] || lp_fatal "namespace '$n' must start with '$PREFIX-'"; done

if [ "$REMOVE" = 1 ]; then
  echo "== remove: access entry of $ROLE_ARN"
  run kc delete clusterrolebinding,clusterrole "$PREFIX-ops-read" --ignore-not-found
  run kc -n kube-system delete rolebinding,role "$PREFIX-ops-read" --ignore-not-found
  aws eks describe-access-entry --cluster-name "$CLUSTER" --principal-arn "$ROLE_ARN" >/dev/null 2>&1 && run aws eks delete-access-entry --cluster-name "$CLUSTER" --principal-arn "$ROLE_ARN" || echo "  no access entry"
  for n in $NAMESPACES; do echo "== remove: namespace $n"; run kc delete namespace "$n" --ignore-not-found --wait=true --timeout=5m; done
  if [ "$REALLY" = 1 ]; then echo "== remove: RuntimeClasses (cluster-wide: other users of the sandbox node groups lose them)"; run kc delete runtimeclass isolated-sandbox confidential-sandbox --ignore-not-found
  else echo "RuntimeClasses isolated-sandbox / confidential-sandbox are cluster-wide and were kept (add --yes-really to delete them)"; fi
  exit 0
fi

echo "== 1. RuntimeClasses"
if [ "$DRY" = 1 ]; then kc apply --dry-run=server -f "$LP_ROOT/infra/manifests/runtimeclasses.yaml" || true; else kc apply -f "$LP_ROOT/infra/manifests/runtimeclasses.yaml"; fi
echo "== 2. namespaces"
for n in $NAMESPACES; do
  if kc get namespace "$n" >/dev/null 2>&1; then echo "  $n exists"
  else run kc create namespace "$n"; run kc label namespace "$n" app.kubernetes.io/managed-by=lp "lp/project=$PREFIX" --overwrite; fi
done
echo "== 3. access entry of the ops role"
if aws eks describe-access-entry --cluster-name "$CLUSTER" --principal-arn "$ROLE_ARN" >/dev/null 2>&1; then
  echo "  access entry for $ROLE_ARN exists"
  # keep the group list in step (replaces the list; the entry was made by this script, or the administrator merges by hand)
  run aws eks update-access-entry --cluster-name "$CLUSTER" --principal-arn "$ROLE_ARN" --kubernetes-groups "$PREFIX-ops"
else run aws eks create-access-entry --cluster-name "$CLUSTER" --principal-arn "$ROLE_ARN" --type STANDARD --kubernetes-groups "$PREFIX-ops" --tags "Project=$PREFIX"; fi
assoc=$(aws eks list-associated-access-policies --cluster-name "$CLUSTER" --principal-arn "$ROLE_ARN" --query 'associatedAccessPolicies[].[policyArn,accessScope.type]' --output text 2>/dev/null || true)
EDIT=arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy
# associate-access-policy replaces the scope of an existing association, so re-running is idempotent
run aws eks associate-access-policy --cluster-name "$CLUSTER" --principal-arn "$ROLE_ARN" --policy-arn "$EDIT" --access-scope "type=namespace,namespaces=$PREFIX-*"
echo "== 3b. cluster-scoped read for the ops role (ClusterRole $PREFIX-ops-read -> group $PREFIX-ops)"
RBAC="apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: $PREFIX-ops-read, labels: {app.kubernetes.io/managed-by: lp, lp/project: $PREFIX}}
rules:
- {apiGroups: [''], resources: [nodes, namespaces], verbs: [get, list, watch]}
- {apiGroups: [node.k8s.io], resources: [runtimeclasses], verbs: [get, list, watch]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: $PREFIX-ops-read, labels: {app.kubernetes.io/managed-by: lp, lp/project: $PREFIX}}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: $PREFIX-ops-read}
subjects:
- {apiGroup: rbac.authorization.k8s.io, kind: Group, name: $PREFIX-ops}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: $PREFIX-ops-read, namespace: kube-system, labels: {app.kubernetes.io/managed-by: lp, lp/project: $PREFIX}}
rules:
- {apiGroups: [apps], resources: [daemonsets], resourceNames: [eks-pod-identity-agent], verbs: [get]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: $PREFIX-ops-read, namespace: kube-system, labels: {app.kubernetes.io/managed-by: lp, lp/project: $PREFIX}}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: $PREFIX-ops-read}
subjects:
- {apiGroup: rbac.authorization.k8s.io, kind: Group, name: $PREFIX-ops}"
if [ "$DRY" = 1 ]; then kc apply --dry-run=server -f - <<<"$RBAC" || true; else kc apply -f - <<<"$RBAC"; fi
# an association made by an earlier version of this script (AmazonEKSViewPolicy does not cover nodes / RuntimeClasses): drop it
if grep -q AmazonEKSViewPolicy <<<"$assoc"; then run aws eks disassociate-access-policy --cluster-name "$CLUSTER" --principal-arn "$ROLE_ARN" --policy-arn arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy; fi
[ -z "$assoc" ] || echo "  (before: $(tr '\t' ' ' <<<"$assoc" | tr '\n' ';'))"
echo "== 4. EKS Pod Identity Agent add-on"
st=$(aws eks describe-addon --cluster-name "$CLUSTER" --addon-name eks-pod-identity-agent --query addon.status --output text 2>/dev/null || echo missing)
[ "$st" = ACTIVE ] && echo "  eks-pod-identity-agent ACTIVE" || echo "  WARNING: eks-pod-identity-agent is '$st'. Pod Identity (the demo's credentials) needs it: aws eks create-addon --cluster-name $CLUSTER --addon-name eks-pod-identity-agent"
echo "done. The ops role $ROLE has namespace-scoped edit rights in $PREFIX-* and get/list/watch on nodes, namespaces, runtimeclasses (+ get on the eks-pod-identity-agent DaemonSet); it is NOT cluster-admin."
