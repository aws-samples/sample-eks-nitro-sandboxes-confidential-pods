#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# lp/biz/node-health.sh - READ-ONLY health check of the Nitro Sandboxes node group, its pods and the attestation gate.
# Run it on the ops machine, from the repository root, after lp/10-deploy.sh (no SSM, no login to the nodes: kubectl + aws reads only).
#   lp/biz/node-health.sh [--namespace <ns>]... [--max-pods <n>] [--no-logs] [--key <key-id|arn|alias/name>]
#   --namespace <ns>   namespace to scan for sandbox pods (repeatable). Default: every namespace named <PREFIX>-* (the ops role can list namespaces).
#   --max-pods <n>     show the n most recent sandbox pods (default 15).
#   --no-logs          do not read the last log line / termination message of the pods (default: read, 160 characters, account ids redacted).
#   --key <ref>        KMS key to check instead of the one recorded in .state (key id, key ARN or alias/<name>).
# Output: [OK] / [WARN] / [FAIL] lines in numbered sections, last line "RESULT: OK" or "RESULT: FAIL". Exit 0 = OK (WARN allowed),
# 1 = at least one FAIL, 2 = usage error. Nothing is written to AWS or to the cluster; no secret is read (the key POLICY is read, never a key or a secret value).
# What it needs: the ops role's existing permissions (lp/policy/ops-policy.json.tpl: ReadEks, ReadRegional (ec2 Describe*), ReadKmsOwn, ReadIamOwn) and the
# cluster read access of lp/admin/cluster-prepare.sh (nodes, RuntimeClasses, namespaces, pods in <PREFIX>-* namespaces).
set -uo pipefail
LPB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LPD="$LPB_DIR/.."
# shellcheck source=../lib-lp.sh
source "$LPD/lib-lp.sh"
usage() { sed -n '2,/^set -/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 2; }

NSLIST=(); MAXPODS=15; NOLOGS=0; KEYREF=""
while [ $# -gt 0 ]; do
  case "$1" in
    --namespace) [ $# -ge 2 ] || usage; NSLIST+=("$2"); shift 2 ;;
    --max-pods) [ $# -ge 2 ] || usage; MAXPODS="$2"; shift 2 ;;
    --no-logs) NOLOGS=1; shift ;;
    --key) [ $# -ge 2 ] || usage; KEYREF="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown argument $1" >&2; usage ;;
  esac
done
[[ "$MAXPODS" =~ ^[0-9]{1,3}$ ]] && [ "$MAXPODS" -ge 1 ] || { echo "--max-pods must be a number 1-999" >&2; usage; }
for n in ${NSLIST[@]+"${NSLIST[@]}"}; do [[ "$n" =~ ^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$ ]] || { echo "--namespace '$n' is not a namespace name" >&2; usage; }; done

lp_load_env
# shellcheck source=../../infra/lib.sh
source "$LP_ROOT/infra/lib.sh"
# shellcheck source=../lib-kp.sh
source "$LPD/lib-kp.sh"
state_load

NF=0; NW=0; NO=0
ok()   { printf '[OK]   %s\n' "$*"; NO=$((NO + 1)); }
warn() { printf '[WARN] %s\n' "$*"; NW=$((NW + 1)); }
bad()  { printf '[FAIL] %s\n' "$*"; NF=$((NF + 1)); }
info() { printf '       %s\n' "$*"; }
sec()  { printf '== %s\n' "$*"; }
ERRF=$(mktemp); trap 'rm -f "$ERRF"' EXIT
# tryq <var> <command...>: stdout in <var>, rc of the command, stderr in $ERRF
tryq() { local __v="$1" __o __rc=0; shift; __o=$("$@" 2>"$ERRF") || __rc=$?; printf -v "$__v" '%s' "$__o"; return "$__rc"; }
denied() { grep -qE 'AccessDenied|not authorized|Forbidden|forbidden' "$ERRF"; }
errtxt() { tr '\n' ' ' < "$ERRF" | cut -c1-160; }
# redact: account ids inside ARNs / registry hosts and Pod Identity session names never reach the output
redact() { sed -e 's/:[0-9]\{12\}:/:<ACCOUNT_ID>:/g' -e 's/[0-9]\{12\}\.dkr\.ecr/<ACCOUNT_ID>.dkr.ecr/g' -e 's|\(assumed-role/[^/]*/\)[^ "]*|\1<session>|g'; }
fmt_age() { local s="$1"; if [ "$s" -ge 86400 ]; then echo "$((s / 86400))d"; elif [ "$s" -ge 3600 ]; then echo "$((s / 3600))h"; elif [ "$s" -ge 60 ]; then echo "$((s / 60))m"; else echo "${s}s"; fi; }

NG="$NODEGROUP_NAME"; SBXLABEL="eks.amazonaws.com/nitro-sandbox"; RES="eks.amazonaws.com/nitro-sandbox"
KCFG="$STATE/kubeconfig"; export RESKEY="$RES"   # (RESKEY: read by the jq program of section 4 as $ENV.RESKEY)
k() { kubectl --kubeconfig "$KCFG" --request-timeout=30s "$@" </dev/null; }

echo "NitroSandboxes node health check (read-only)  prefix ${PREFIX}, cluster ${CLUSTER}, Region $REGION"

# ---- 0. tools --------------------------------------------------------------------------------------------------------------
sec "0. tools and connectivity"
TOOLS_OK=1
for c in aws jq kubectl; do command -v "$c" >/dev/null 2>&1 || { bad "$c is not installed"; TOOLS_OK=0; }; done
if [ "$TOOLS_OK" = 0 ]; then echo; echo "RESULT: FAIL (a tool is missing: install aws v2, kubectl and jq first)"; exit 1; fi
ID=""; if tryq ID aws sts get-caller-identity --query Arn --output text; then ok "AWS credentials work ($(sed -E 's#arn:aws[a-z-]*:(sts|iam)::[0-9]+:#...:#' <<<"$ID"))"; else bad "aws sts get-caller-identity failed: $(errtxt)"; echo; echo "RESULT: FAIL (no usable AWS credentials)"; exit 1; fi
if [ ! -s "$KCFG" ]; then aws eks update-kubeconfig --name "$CLUSTER" --kubeconfig "$KCFG" --region "$REGION" >/dev/null 2>"$ERRF" && chmod 600 "$KCFG"; fi
KUBE_OK=0
if [ -s "$KCFG" ] && k get --raw /version >/dev/null 2>"$ERRF"; then KUBE_OK=1; ok "kubectl can reach the cluster API"
else bad "kubectl cannot reach the cluster API: $(errtxt) (the ops machine must reach the cluster endpoint on 443; with a private endpoint the cluster security group must allow the security group of the ops machine)"; fi

# ---- 1. cluster + node group + AMI (aws reads) ------------------------------------------------------------------------------
sec "1. cluster, node group and AMI"
CJ=""; if tryq CJ aws eks describe-cluster --name "$CLUSTER" --query 'cluster.{s:status,v:version,a:accessConfig.authenticationMode}' --output json; then
  [ "$(jq -r .s <<<"$CJ")" = ACTIVE ] && ok "cluster ${CLUSTER}: ACTIVE, Kubernetes $(jq -r .v <<<"$CJ"), authentication mode $(jq -r .a <<<"$CJ")" || bad "cluster status $(jq -r .s <<<"$CJ")"
  case "$(jq -r .v <<<"$CJ")" in 1.36|1.37) ;; *) bad "Kubernetes $(jq -r .v <<<"$CJ"): the Nitro Sandboxes runtime and guest images are published only for 1.36 and 1.37" ;; esac
else warn "cannot read the cluster ($(errtxt))"; fi
NGJ=""; NG_DESIRED=""; LT_ID_NG=""; LT_VER_NG=""
if tryq NGJ aws eks describe-nodegroup --cluster-name "$CLUSTER" --nodegroup-name "$NG" --query nodegroup --output json; then
  st=$(jq -r .status <<<"$NGJ"); NG_DESIRED=$(jq -r '.scalingConfig.desiredSize' <<<"$NGJ")
  if [ "$st" = ACTIVE ]; then ok "node group ${NG}: ACTIVE (desired ${NG_DESIRED}, min $(jq -r .scalingConfig.minSize <<<"$NGJ"), max $(jq -r .scalingConfig.maxSize <<<"$NGJ"), amiType $(jq -r .amiType <<<"$NGJ"))"; else bad "node group $NG status $st"; fi
  [ "$(jq -r .amiType <<<"$NGJ")" = CUSTOM ] || warn "the amiType of the node group is not CUSTOM (the sandbox runtime is only in the AMI that this sample builds)"
  ni=$(jq -r '[.health.issues[]? | "\(.code): \(.message)"] | join("; ")' <<<"$NGJ")
  [ -z "$ni" ] && ok "the node group has no health issues" || bad "node group health issues: $ni"
  info "labels: $(jq -c '.labels // {}' <<<"$NGJ"); taints: $(jq -c '[.taints[]? | "\(.key)=\(.value // ""):\(.effect)"]' <<<"$NGJ")"
  LT_ID_NG=$(jq -r '.launchTemplate.id // ""' <<<"$NGJ"); LT_VER_NG=$(jq -r '.launchTemplate.version // ""' <<<"$NGJ")
elif grep -qE "$LP_NOTFOUND_RE" "$ERRF"; then bad "node group $NG does not exist: run lp/10-deploy.sh first"
else warn "cannot read node group ${NG} ($(errtxt))"; fi

LT_AMI=""
if [ -n "$LT_ID_NG" ] && [ -n "$LT_VER_NG" ]; then
  LJ=""; if tryq LJ aws ec2 describe-launch-template-versions --launch-template-id "$LT_ID_NG" --versions "$LT_VER_NG" --query 'LaunchTemplateVersions[0].LaunchTemplateData.{i:ImageId,e:EnclaveOptions.Enabled,m:MetadataOptions.HttpTokens}' --output json; then
    LT_AMI=$(jq -r '.i // ""' <<<"$LJ")
    [ "$(jq -r '.e' <<<"$LJ")" = true ] && ok "launch template version ${LT_VER_NG}: EnclaveOptions enabled (only then does the node have /dev/nitro_enclaves)" || bad "the launch template does not enable EnclaveOptions: the node has no sandbox device"
    [ "$(jq -r '.m' <<<"$LJ")" = required ] && ok "the launch template requires IMDSv2" || warn "the launch template does not enforce IMDSv2"
  else warn "cannot read the launch template ($(errtxt))"; fi
fi
REC_AMI="${AMI_ID:-}"
if [ -z "$REC_AMI" ]; then warn ".state has no recorded AMI (AMI_ID): has lp/10-deploy.sh never run on this ops machine? Cannot check whether the node AMI is the one this sample built"
else
  [ -z "$LT_AMI" ] || { [ "$LT_AMI" = "$REC_AMI" ] && ok "the AMI of the node group launch template = the AMI recorded in .state (${REC_AMI})" || warn "the node group launch template uses ${LT_AMI}, .state records ${REC_AMI} (the node group was changed by someone else, or .state is from another deployment)"; }
  AJ=""; if tryq AJ aws ec2 describe-images --image-ids "$REC_AMI" --query 'Images[0].{n:Name,s:State,c:CreationDate,t:Tags}' --output json; then
    [ "$(jq -r .s <<<"$AJ")" = available ] && ok "AMI $REC_AMI is available: $(jq -r .n <<<"$AJ") (created $(jq -r .c <<<"$AJ"))" || bad "AMI $REC_AMI state $(jq -r .s <<<"$AJ")"
    tg() { jq -r --arg k "$1" '[.t[]? | select(.Key == $k) | .Value] | first // ""' <<<"$AJ"; }
    tb=$(tg SbxBundle); tf=$(tg SbxFirecracker); ts=$(tg SbxFcSha256); tr_=$(tg SbxRuntime)
    [ -z "$tb$tf$ts$tr_" ] || info "source tags: bundle ${tb:-?}, Firecracker ${tf:-?}, Firecracker sha256 ${ts:0:16}..., runtime (shim sha256 prefix) ${tr_:-?}"
    if [ -z "$tb" ] || [ -z "$tf" ]; then warn "the AMI has no SbxBundle / SbxFirecracker tag: it is not an AMI built by this sample, or the tags were deleted"
    else
      [ -z "${AMI_BUNDLE:-}" ] || { [ "$tb" = "$AMI_BUNDLE" ] && ok "the bundle tag of the AMI = .state (${tb})" || warn "the bundle tag of the AMI $tb differs from ${AMI_BUNDLE} recorded in .state"; }
      [ -z "${AMI_FC_VERSION:-}" ] || { [ "$tf" = "$AMI_FC_VERSION" ] && ok "the Firecracker tag of the AMI = .state (${tf})" || warn "the Firecracker tag of the AMI $tf differs from ${AMI_FC_VERSION} recorded in .state"; }
    fi
  elif denied; then warn "no permission to read the AMI ($(errtxt))"
  else bad "AMI $REC_AMI cannot be read or does not exist: $(errtxt)"; fi
fi

# ---- 2. nodes (kubectl) ----------------------------------------------------------------------------------------------------
sec "2. sandbox nodes"
NODES_JSON=""; SANDBOX_NODES=""
if [ "$KUBE_OK" = 1 ]; then
  if NODES_JSON=$(k get nodes -o json 2>"$ERRF"); then
    SANDBOX_NODES=$(jq -r --arg l "$SBXLABEL" '.items[] | select(.metadata.labels[$l] == "true") | .metadata.name' <<<"$NODES_JSON")
    # nodes of our node group that did NOT get the sandbox label: wrong AMI
    nolabel=$(jq -r --arg l "$SBXLABEL" --arg ng "$NG" '.items[] | select(.metadata.labels["eks.amazonaws.com/nodegroup"] == $ng and .metadata.labels[$l] != "true") | .metadata.name' <<<"$NODES_JSON")
    for n in $nolabel; do bad "node $n belongs to node group $NG but has no label $SBXLABEL=true: it is not the AMI of this sample, or the kernel is older than 6.18.51, or EnclaveOptions is not enabled"; done
  else bad "kubectl get nodes failed: $(errtxt) (the ops role needs the cluster-level read access that lp/admin/cluster-prepare.sh creates)"; fi
fi
if [ "$KUBE_OK" = 1 ] && [ -n "$NODES_JSON" ] && [ -z "$SANDBOX_NODES" ]; then
  if [ "$NG_DESIRED" = 0 ]; then warn "no sandbox node: desired of node group $NG is 0 (scale the node group up before you run sandbox pods)"
  else bad "node group desired=${NG_DESIRED:-?}, but the cluster has no node with $SBXLABEL=true (the node is still starting, or the AMI is wrong)"; fi
fi
NODE_FREE_TOTAL=0
for n in $SANDBOX_NODES; do
  nj=$(jq -c --arg n "$n" '.items[] | select(.metadata.name == $n)' <<<"$NODES_JSON")
  ready=$(jq -r '[.status.conditions[]? | select(.type == "Ready") | .status] | first // "Unknown"' <<<"$nj")
  kv=$(jq -r '.status.nodeInfo.kubeletVersion' <<<"$nj"); cr=$(jq -r '.status.nodeInfo.containerRuntimeVersion' <<<"$nj")
  kern=$(jq -r '.status.nodeInfo.kernelVersion' <<<"$nj"); it=$(jq -r '.metadata.labels["node.kubernetes.io/instance-type"] // "?"' <<<"$nj")
  if [ "$ready" = True ]; then ok "node $n Ready (${it}, kubelet ${kv}, ${cr})"; else bad "node $n is not Ready (Ready=${ready})"; fi
  press=$(jq -r '[.status.conditions[]? | select(.type != "Ready" and .status == "True") | .type] | join(",")' <<<"$nj")
  [ -z "$press" ] || warn "node $n has pressure conditions: $press"
  [ "$(jq -r '.spec.unschedulable // false' <<<"$nj")" = true ] && warn "node $n is cordoned (it accepts no new pods)"
  [ "$(printf '%s\n%s\n' 6.18.51 "${kern%%-*}" | sort -V | head -n 1)" = 6.18.51 ] && ok "kernel ${kern} (sandboxes need 6.18.51 or newer)" || bad "kernel $kern is older than 6.18.51: the sandbox runtime needs 6.18.51 or newer"
  [ "$it" = "$NODE_TYPE" ] || warn "instance type $it differs from NODE_TYPE $NODE_TYPE of lp.env"
  cap=$(jq -r --arg r "$RES" '.status.capacity[$r] // "0"' <<<"$nj"); alloc=$(jq -r --arg r "$RES" '.status.allocatable[$r] // "0"' <<<"$nj")
  if [ "${alloc:-0}" -gt 0 ] 2>/dev/null; then ok "extended resource ${RES}: capacity ${cap}, allocatable $alloc"; else bad "extended resource $RES capacity ${cap:-0}: the sandbox device on the node is not registered (kubelet did not report it)"; fi
  info "taints: $(jq -c '[.spec.taints[]? | "\(.key)=\(.value // ""):\(.effect)"]' <<<"$nj"); the state of the cri-proxy / shim services is not visible in the API (look on the node, see the documentation)"
  # the instance behind the node: its AMI must be the recorded one
  pid=$(jq -r '.spec.providerID // ""' <<<"$nj"); iid="${pid##*/}"
  if [[ "$iid" =~ ^i-[0-9a-f]+$ ]]; then
    IJ=""; if tryq IJ aws ec2 describe-instances --instance-ids "$iid" --query 'Reservations[0].Instances[0].{a:ImageId,t:InstanceType,e:EnclaveOptions.Enabled,s:State.Name}' --output json; then
      na=$(jq -r .a <<<"$IJ")
      if [ -n "$REC_AMI" ]; then [ "$na" = "$REC_AMI" ] && ok "the instance of node $n uses AMI $na = the AMI recorded in .state" || warn "the instance of node $n uses AMI ${na}, .state records ${REC_AMI} (the node group rolling update has not finished, or .state is from another deployment)"
      else info "AMI of the instance of node $n: $na"; fi
      [ -z "$LT_AMI" ] || [ "$na" = "$LT_AMI" ] || warn "the instance AMI $na of node $n differs from the AMI ${LT_AMI} of the node group launch template (an old node, wait for the rolling update)"
      [ "$(jq -r '.e' <<<"$IJ")" = true ] || bad "the instance of node $n has no EnclaveOptions enabled"
    elif denied; then warn "no permission to read the instance ($(errtxt))"; else warn "cannot read the instance of node $n ($(errtxt))"; fi
  fi
done
# ---- 3. RuntimeClasses + Pod Identity agent ---------------------------------------------------------------------------------
sec "3. RuntimeClass and Pod Identity Agent"
if [ "$KUBE_OK" = 1 ]; then
  for rc in isolated-sandbox confidential-sandbox; do
    RJ=""; if RJ=$(k get runtimeclass "$rc" -o json 2>"$ERRF"); then
      h=$(jq -r .handler <<<"$RJ"); oh=$(jq -r --arg r "$RES" '.overhead.podFixed[$r] // ""' <<<"$RJ"); sel=$(jq -r --arg l "$SBXLABEL" '.scheduling.nodeSelector[$l] // ""' <<<"$RJ")
      if [ "$h" = "$rc" ] && [ "$oh" = 1 ] && [ "$sel" = true ]; then ok "RuntimeClass ${rc} (handler ${h}, each pod takes 1 sandbox slot, scheduled only to sandbox nodes)"
      else warn "RuntimeClass $rc differs from infra/manifests/runtimeclasses.yaml (handler ${h}, overhead ${oh}, nodeSelector ${sel})"; fi
    else bad "RuntimeClass $rc cannot be read or does not exist: $(errtxt) (the administrator runs lp/admin/cluster-prepare.sh)"; fi
  done
  DS=""; if DS=$(k get daemonset eks-pod-identity-agent -n kube-system -o json 2>"$ERRF"); then
    dn=$(jq -r '.status.desiredNumberScheduled // 0' <<<"$DS"); rd=$(jq -r '.status.numberReady // 0' <<<"$DS")
    if [ "$rd" = "$dn" ]; then ok "EKS Pod Identity Agent: $rd/$dn ready (the AWS credentials of the pods come from here)"; else bad "EKS Pod Identity Agent has only $rd/$dn ready: pods cannot get credentials"; fi
  else warn "cannot read eks-pod-identity-agent ($(errtxt))"; fi
fi

# ---- 4. sandbox pods -------------------------------------------------------------------------------------------------------
sec "4. sandbox pods (the most recent $MAXPODS)"
ALLPODS="[]"
if [ "$KUBE_OK" = 1 ]; then
  if [ ${#NSLIST[@]} -eq 0 ]; then
    if NSJ=$(k get namespaces -o json 2>"$ERRF"); then
      while IFS= read -r n; do [ -n "$n" ] && NSLIST+=("$n"); done < <(jq -r --arg p "$PREFIX-" '.items[].metadata.name | select(startswith($p))' <<<"$NSJ")
    else warn "cannot read the list of namespaces ($(errtxt)); checking only $NAMESPACE"; NSLIST+=("$NAMESPACE"); fi
  fi
  [ ${#NSLIST[@]} -gt 0 ] || info "no $PREFIX-* namespace"
  for ns in ${NSLIST[@]+"${NSLIST[@]}"}; do
    if PJ=$(k get pods -n "$ns" -o json 2>"$ERRF"); then
      ALLPODS=$(jq -c --argjson cur "$ALLPODS" '$cur + [.items[]
        | select(.spec.runtimeClassName == "isolated-sandbox" or .spec.runtimeClassName == "confidential-sandbox")
        | {ns: .metadata.namespace, name: .metadata.name, rc: .spec.runtimeClassName, phase: (.status.phase // "Unknown"), node: (.spec.nodeName // ""),
           age: ((now - (.metadata.creationTimestamp | fromdateiso8601)) | floor),
           policy: (.metadata.annotations["sandbox.amazonaws.com/policy"] // ""),
           ann: ((.metadata.annotations // {}) | with_entries(select((.key | startswith("sandbox.amazonaws.com/")) and .key != "sandbox.amazonaws.com/policy"))),
           images: [.spec.containers[].image], c0: .spec.containers[0].name,
           req: ([.spec.containers[] | (.resources.requests // {}) | .cpu // empty] | length > 0),
           ovh: (.spec.overhead[$ENV.RESKEY] // "0"),
           unsched: ([.status.conditions[]? | select(.type == "PodScheduled" and .status == "False") | .message] | first // ""),
           waiting: ([.status.containerStatuses[]? | .state.waiting // empty | "\(.reason // ""): \((.message // "") | .[0:100])"] | first // ""),
           term: ([.status.containerStatuses[]? | .state.terminated // empty | "exit \(.exitCode) \(.reason // "")"] | first // ""),
           tmsg: ([.status.containerStatuses[]? | .state.terminated.message // empty] | first // "")}]' <<<"$PJ" 2>/dev/null) || { warn "cannot parse the pod list of $ns"; ALLPODS="[]"; }
    else warn "cannot read the pods of namespace $ns ($(errtxt))"; fi
  done
fi
# free sandbox slots per node: capacity - overhead of the visible non-terminated pods (pods in namespaces the ops role cannot read are not counted)
for n in $SANDBOX_NODES; do
  alloc=$(jq -r --arg n "$n" --arg r "$RES" '.items[] | select(.metadata.name == $n) | .status.allocatable[$r] // "0"' <<<"$NODES_JSON")
  used=$(jq -r --arg n "$n" '[.[] | select(.node == $n and (.phase == "Running" or .phase == "Pending")) | (.ovh | tonumber)] | add // 0' <<<"$ALLPODS")
  free=$((alloc - used)); NODE_FREE_TOTAL=$((NODE_FREE_TOTAL + free))
  if [ "$free" -gt 0 ]; then ok "node $n sandbox slots: allocatable ${alloc}, used by the pods this check can see ${used}, at most $free free"; else warn "node $n sandbox slots are full (allocatable ${alloc}, used ${used}): a new sandbox pod will stay Pending"; fi
done
npods=$(jq 'length' <<<"$ALLPODS")
if [ "$KUBE_OK" = 1 ] && [ "$npods" = 0 ]; then info "no sandbox pod in the $PREFIX-* namespaces"; fi
PODLINES=$(jq -c --argjson m "$MAXPODS" 'sort_by(.age) | .[0:$m] | .[]' <<<"$ALLPODS")
while IFS= read -r pj; do
  [ -n "$pj" ] || continue
  ns=$(jq -r .ns <<<"$pj"); nm=$(jq -r .name <<<"$pj"); rc=$(jq -r .rc <<<"$pj"); ph=$(jq -r .phase <<<"$pj"); age=$(jq -r .age <<<"$pj")
  label="$ns/${nm} (${rc}, $(fmt_age "$age"))"
  case "$ph" in
    Running) ok "pod ${label}: Running" ;;
    Succeeded) tt=$(jq -r .term <<<"$pj"); ok "pod ${label}: Succeeded${tt:+ (${tt})}" ;;
    Pending)
      why=$(jq -r '[.unsched, .waiting] | map(select(. != "")) | join(" | ")' <<<"$pj" | redact)
      hint=""
      case "$why" in
        *"Insufficient $RES"*) hint="no free sandbox slot on the nodes (see the slot lines above): scale up the node group or delete pods that are not used" ;;
        *"node(s) didn't match Pod's node affinity/selector"*) hint="no usable node with $SBXLABEL=true (node group desired is 0? or the nodeSelector is wrong)" ;;
        *"untolerated taint"*) hint="the pod lacks tolerations for the taints of the node group (onboard.sh writes them from NODEGROUP_TAINTS of lp.env)" ;;
        *ImagePullBackOff*|*ErrImagePull*) hint="the node cannot pull the image: ECR repository name / digest / ECR read permission of the node role" ;;
      esac
      if [ "$age" -ge 600 ]; then bad "pod ${label}: Pending for more than 10 minutes: ${why:-no reason (kubectl describe pod)}${hint:+ -> $hint}"; else warn "pod ${label}: Pending: ${why:-still scheduling}${hint:+ -> $hint}"; fi ;;
    *)
      why="$(jq -r .term <<<"$pj")"; [ "$NOLOGS" = 1 ] || { tm=$(jq -r '.tmsg' <<<"$pj" | tail -n 1 | cut -c1-160 | redact); [ -z "$tm" ] || why="${why}; $tm"; }
      hint=""
      case "$why" in *AccessDenied*|*kms:Decrypt*|*"explicit deny"*) hint="KMS refused the decryption: the measurement (PCR17) of the pod is not in the key policy -> regenerate the policy and update the key policy (run lp/biz/onboard.sh again with the same arguments)" ;; esac
      bad "pod ${label}: ${ph} (${why})${hint:+ -> $hint}" ;;
  esac
  if [ "$ph" != Pending ] && [ "$(jq -r .node <<<"$pj")" = "" ]; then warn "pod $label was not scheduled to any node"; fi
  # sizing: a sandbox pod without requests gets a 1 vCPU / ~145 MB guest
  [ "$(jq -r .req <<<"$pj")" = true ] || warn "pod $label has no CPU requests: the sandbox guest gets only 1 vCPU / about 145 MB"
  if [ "$rc" = confidential-sandbox ]; then
    pol="$(jq -r .policy <<<"$pj")"
    if [ -z "$pol" ]; then bad "pod $label is confidential-sandbox, but has no sandbox.amazonaws.com/policy annotation (no Cedar policy means no PCR17, and the attestation gate of KMS cannot let it through)"
    else
      msg="policy annotation present (${#pol} base64 characters)"
      sf=""; [ ! -f "$STATE/policy-app-$nm.b64" ] || sf="$STATE/policy-app-$nm.b64"; [ -n "$sf" ] || { [ "$nm" != "${POD_NAME_APPROVED:-sbx-demo}" ] || [ ! -f "$STATE/policy-approved.b64" ] || sf="$STATE/policy-approved.b64"; }
      if [ -n "$sf" ]; then
        if [ "$(tr -d '\n' < "$sf")" = "$pol" ]; then ok "pod ${label}: ${msg}, equal to the one generated last (.state)"; else warn "pod ${label}: ${msg}, but different from the one generated last (.state) (is the pod older than the policy? After onboarding again the pod must be deleted and created again)"; fi
      else ok "pod ${label}: $msg"; fi
    fi
    while IFS= read -r im; do
      case "$im" in *@sha256:*) ;; *) warn "the image of pod $label is not pinned by digest: ${im} (the policy pins the digest)" ;; esac
    done < <(jq -r '.images[]' <<<"$pj")
    ann=$(jq -r '.ann | to_entries | map("\(.key | sub("sandbox.amazonaws.com/"; ""))=\(.value)") | join(" ")' <<<"$pj")
    info "rate-limit annotations: ${ann:-none written: the AWS defaults apply (log 2M, 1500 pps per direction, 100M bandwidth, conntrack 4096, DNS 100 qps)}"
    if [ "$NOLOGS" = 0 ] && [ "$ph" != Pending ]; then
      LL=""; if LL=$(k logs "$nm" -n "$ns" -c "$(jq -r .c0 <<<"$pj")" --tail=1 2>"$ERRF"); then
        LL=$(printf '%s' "$LL" | tail -n 1 | cut -c1-160 | redact); info "last log line: ${LL:-(empty)}"
      else info "cannot read the log: $(errtxt | redact) (the policy may deny ReadLogs, which is recommended when you handle confidential data)"; fi
    fi
  fi
done <<<"$PODLINES"
[ "$npods" -le "$MAXPODS" ] || info "$npods sandbox pods in total, showing only the most recent $MAXPODS (--max-pods changes this)"

# ---- 5. KMS key policy -----------------------------------------------------------------------------------------------------
sec "5. KMS attestation gate (key policy, read-only)"
KREF="${KEYREF:-${KMS_KEY_ID:-alias/$PREFIX-sbx}}"
KID=""; if tryq KID aws kms describe-key --key-id "$KREF" --query 'KeyMetadata.[KeyId,KeyState]' --output text; then
  ks=$(cut -f2 <<<"$KID"); KID=$(cut -f1 <<<"$KID")
  case "$KREF" in alias/*) kdesc="$KREF" ;; *) kdesc="from .state or --key" ;; esac
  case "$ks" in Enabled) ok "KMS key ${KID:0:8}... (${kdesc}): Enabled" ;; *) bad "KMS key ${KID:0:8}... state $ks" ;; esac
  KP=$(mktemp)
  if aws kms get-key-policy --key-id "$KID" --policy-name default --query Policy --output text 2>"$ERRF" | jq . > "$KP" 2>/dev/null && [ -s "$KP" ]; then
    IDS=()
    [ -z "${POD_ROLE_ID:-}" ] || IDS+=("$POD_ROLE_ID")
    for af in "$STATE"/apps/*.env; do
      [ -f "$af" ] || continue
      rn=$(sed -n 's/^ROLE_ARN=.*role\///p' "$af" | head -n 1)
      [ -z "$rn" ] || { rid=$(aws iam get-role --role-name "$rn" --query Role.RoleId --output text 2>/dev/null || true); [ -z "$rid" ] || IDS+=("$rid"); }
    done
    if kp_verify "$KP" ${IDS[@]+"${IDS[@]}"}; then
      nd=$(jq -r '[.Statement[] | select(.Sid == "DenyUnlessThePolicyMeasurementMatches") | .Condition.StringNotEqualsIgnoreCase["kms:RecipientAttestation:PCR17"] | if type == "array" then .[] else . end] | length' "$KP")
      ok "the key policy is the attestation gate (lp/kp-verify.jq passes): two explicit Deny statements (PCR17 not on the approved list / attestation not from an EKS sandbox), $nd approved measurements"
      jq -r '.Statement[] | select(.Sid | startswith("AttestedDecrypt")) | "\(.Sid)\t\(.Principal.AWS)\t\(.Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR17"])"' "$KP" | while IFS=$'\t' read -r sid pr p17; do
        info "${sid}: $(sed 's|.*role/||' <<<"$pr"), PCR17 ${p17:0:16}..."; done
    else bad "the key policy is not the attestation gate (lp/kp-verify.jq rejects it): one of the two explicit Deny statements is missing, or another Allow can reach the decryption, or someone changed it. Use lp/biz/onboard.sh --app <name> --check to see the statement of which application"; fi
    # the pod roles named in the Allow statements must not carry identity policies (their only grants are the key policy and the secret's resource policy)
    for pr in $(jq -r '.Statement[] | select(.Sid | startswith("AttestedDecrypt")) | .Principal.AWS' "$KP" | grep -E '^arn:aws[a-z-]*:iam::[0-9]+:role/' | sed 's|.*role/||'); do
      np=""; if tryq np aws iam list-role-policies --role-name "$pr" --query 'length(PolicyNames)' --output text; then
        na=$(aws iam list-attached-role-policies --role-name "$pr" --query 'length(AttachedPolicies)' --output text 2>/dev/null || echo "?")
        if [ "$np" = 0 ] && [ "$na" = 0 ]; then ok "role $pr has no identity policy (its permissions come only from the key policy and the resource policy of the secret)"; else bad "role $pr has identity policies (inline ${np}, managed ${na}): its permissions should come only from the key policy and the resource policy"; fi
      elif denied; then warn "no permission to read role $pr ($(errtxt))"; else warn "cannot read role ${pr} ($(errtxt))"; fi
    done
  else
    if grep -qE 'AccessDenied|not authorized' "$ERRF" 2>/dev/null; then warn "no permission to read the key policy (ReadKmsOwn covers only keys with the tag Project=$PREFIX)"; else warn "cannot read the key policy ($(errtxt))"; fi
  fi
  rm -f "$KP"
elif grep -qE "$LP_NOTFOUND_RE" "$ERRF"; then warn "KMS key ${KREF} not found (has the kms-key step of lp/10-deploy.sh not run yet? Use --key to name another key)"
elif denied; then warn "no permission to read the KMS key ($(errtxt))"
else warn "cannot read KMS key ${KREF} ($(errtxt))"; fi

echo
printf 'summary: OK %d, WARN %d, FAIL %d\n' "$NO" "$NW" "$NF"
if [ "$NF" = 0 ]; then echo "RESULT: OK"; exit 0; fi
echo "RESULT: FAIL (see the [FAIL] lines above and the table in docs/node-health-check.md)"; exit 1
