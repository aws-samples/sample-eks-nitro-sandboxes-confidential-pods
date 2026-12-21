#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# shellcheck disable=SC2034  # (variables used by lp/lib-deploy.sh)
# lp/biz/onboard.sh - onboard ONE business image to the confidential sandbox node group in one command (run on the ops machine, from the
# repository root, after lp/10-deploy.sh has finished). Idempotent: re-running with the same arguments changes nothing that is already right.
#
# usage: lp/biz/onboard.sh --app <app> --image <ECR image> [options]
#   --app <app>          application name (lowercase letters, digits, '-'; max 30): pod role <P>-pod-<app>, service account <app>, pod <app>
#   --image <ref>        <acct>.dkr.ecr.<region>.amazonaws.com/<P>-<repo>[:tag|@sha256:<hex>] (a tag is resolved to its digest; the pod always runs the digest)
#   --namespace <ns>     namespace of the pod (default $NAMESPACE of lp.env); must exist: the administrator creates it (lp/admin/cluster-prepare.sh --namespace)
#   --secret <name>[=<file>]  ciphertext secret <P>/<app>-<name> (repeatable): the value is read from <file>, or asked for on the terminal (not echoed);
#                        encrypted with the gate key (alias/<P>-sbx), stored as the demo's envelope, readable by this app's role only. The pod gets the env
#                        SBX_KMS_KEY_ARN and SBX_SECRET_<NAME>=<secret ARN>. An existing secret is left as it is (--reseal overwrites it).
#   --env NAME=VALUE     extra environment variable of the container (repeatable; pinned by the policy, so part of the measurement)
#   --cpu <n> --memory <q>   requests of the sandbox (default 1 / 1Gi; a sandbox pod WITHOUT requests gets a 1 vCPU / ~145 MB guest)
#  Sandbox limits (annotations sandbox.amazonaws.com/..., public docs). The defaults below are the AWS DEFAULTS, written into the pod explicitly;
#  they are what hits real workloads first, raise them on purpose:
#   --log-bandwidth 2M        container log streaming, default 2M (the documented default; writers BLOCK, they do not drop)
#   --egress-bandwidth 100M   --ingress-bandwidth 100M      (independent token buckets from the packet rates: raise both)
#   --egress-pps 1500         --ingress-pps 1500            packets per second
#   --conntrack 4096          connections in the node's conntrack table per address family (64-65536; cannot be disabled)
#   --dns-qps 100             DNS queries per second (1-512 or disabled; 0 fails the pod)
#   Values: a number, a number with K/M/G/T (bandwidth), or "disabled" (not for --conntrack). Even with log-bandwidth and the
#   network limits "disabled" the sandbox data path is slower than a normal pod's: measure with your own workload.
#   --restart <Never|OnFailure|Always>   restartPolicy of the pod (default Never, like the demo)
#   --out <file>         where to write the pod manifest (default ./<app>.yaml; JSON is written when kubectl cannot convert it)
#   --no-apply           stop after the key policy and the manifest (do not start the pod)
#   --check              read-only status of an onboarded app (role, association, key policy statement, pod); changes nothing
#   --reseal             overwrite existing --secret secrets
set -euo pipefail
LPB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LPD="$LPB_DIR/.."
# shellcheck source=../lib-lp.sh
source "$LPD/lib-lp.sh"
usage() { sed -n '2,/^set -/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 2; }

APP=""; IMAGE=""; NS=""; OUT=""; CHECK=0; NOAPPLY=0; RESEAL=0; CPU=1; MEM=1Gi; RESTART=Never; SECRETS=(); ENVS=()
L_LOG=2M; L_EBW=100M; L_IBW=100M; L_EPPS=1500; L_IPPS=1500; L_CT=4096; L_DNS=100
while [ $# -gt 0 ]; do
  case "$1" in
    --app) [ $# -ge 2 ] || usage; APP="$2"; shift 2 ;;
    --image) [ $# -ge 2 ] || usage; IMAGE="$2"; shift 2 ;;
    --namespace) [ $# -ge 2 ] || usage; NS="$2"; shift 2 ;;
    --secret) [ $# -ge 2 ] || usage; SECRETS+=("$2"); shift 2 ;;
    --env) [ $# -ge 2 ] || usage; ENVS+=("$2"); shift 2 ;;
    --cpu) [ $# -ge 2 ] || usage; CPU="$2"; shift 2 ;;
    --memory) [ $# -ge 2 ] || usage; MEM="$2"; shift 2 ;;
    --log-bandwidth) [ $# -ge 2 ] || usage; L_LOG="$2"; shift 2 ;;
    --egress-bandwidth) [ $# -ge 2 ] || usage; L_EBW="$2"; shift 2 ;;
    --ingress-bandwidth) [ $# -ge 2 ] || usage; L_IBW="$2"; shift 2 ;;
    --egress-pps) [ $# -ge 2 ] || usage; L_EPPS="$2"; shift 2 ;;
    --ingress-pps) [ $# -ge 2 ] || usage; L_IPPS="$2"; shift 2 ;;
    --conntrack) [ $# -ge 2 ] || usage; L_CT="$2"; shift 2 ;;
    --dns-qps) [ $# -ge 2 ] || usage; L_DNS="$2"; shift 2 ;;
    --restart) [ $# -ge 2 ] || usage; RESTART="$2"; shift 2 ;;
    --out) [ $# -ge 2 ] || usage; OUT="$2"; shift 2 ;;
    --no-apply) NOAPPLY=1; shift ;;
    --check) CHECK=1; shift ;;
    --reseal) RESEAL=1; shift ;;
    -h|--help) usage ;;
    *) echo "unknown argument $1" >&2; usage ;;
  esac
done
[ -n "$APP" ] || usage
[[ "$APP" =~ ^[a-z0-9][a-z0-9-]{0,29}$ ]] || lp_fatal "--app '$APP': lowercase letters, digits, '-', max 30 characters"
case "$APP" in demo) lp_fatal "--app demo is the deploy's own demo" ;; esac
[[ "$RESTART" =~ ^(Never|OnFailure|Always)$ ]] || lp_fatal "--restart must be Never, OnFailure or Always"
[[ "$CPU" =~ ^[0-9]+(\.[0-9]+)?$|^[0-9]+m$ ]] || lp_fatal "--cpu '$CPU' is not a Kubernetes quantity (1, 2, 500m)"
[[ "$MEM" =~ ^[0-9]+(Mi|Gi)$ ]] || lp_fatal "--memory '$MEM' must look like 512Mi or 2Gi"
rate_ok() { [[ "$2" =~ ^([0-9]+[KMGT]?|disabled)$ ]] || lp_fatal "$1 '$2': a number, a number with K/M/G/T, or disabled"; [ "$2" != 0 ] || lp_fatal "$1 0 fails the pod"; }
rate_ok --log-bandwidth "$L_LOG"; rate_ok --egress-bandwidth "$L_EBW"; rate_ok --ingress-bandwidth "$L_IBW"; rate_ok --egress-pps "$L_EPPS"; rate_ok --ingress-pps "$L_IPPS"
[[ "$L_CT" =~ ^[0-9]+$ ]] && [ "$L_CT" -ge 64 ] && [ "$L_CT" -le 65536 ] || lp_fatal "--conntrack '$L_CT' must be 64-65536 (it cannot be disabled)"
[[ "$L_DNS" == disabled ]] || { [[ "$L_DNS" =~ ^[0-9]+$ ]] && [ "$L_DNS" -ge 1 ] && [ "$L_DNS" -le 512 ]; } || lp_fatal "--dns-qps '$L_DNS' must be 1-512 or disabled"
for e in ${ENVS[@]+"${ENVS[@]}"}; do [[ "$e" =~ ^[A-Za-z_][A-Za-z0-9_]*=.*$ ]] || lp_fatal "--env '$e' is not NAME=VALUE"; done
SNAMES=()
for s in ${SECRETS[@]+"${SECRETS[@]}"}; do
  n="${s%%=*}"; [[ "$n" =~ ^[a-z0-9][a-z0-9-]{0,40}$ ]] || lp_fatal "--secret '$n': lowercase letters, digits, '-'"
  if [ "$s" != "$n" ]; then [ -s "${s#*=}" ] || lp_fatal "--secret $n=${s#*=}: file missing or empty"; fi
  SNAMES+=("$n")
done
[ "$CHECK" = 1 ] || [ -n "$IMAGE" ] || lp_fatal "give --image <ECR image>"

lp_load_env
# shellcheck source=../../infra/lib.sh
source "$LP_ROOT/infra/lib.sh"
# shellcheck source=../lib-kp.sh
source "$LPD/lib-kp.sh"
state_load
SS=${SS:-$ROOT/infra/ssm-run.sh}; SHIP=${SHIP:-$ROOT/infra/ssm-ship.sh}; DRY=0
KUBECONFIG_FILE="$STATE/kubeconfig"; MAIN_PID=$$
die() { log "FAIL: $*"; [ "$(exec sh -c 'echo $PPID')" = "$MAIN_PID" ] || kill -TERM "$MAIN_PID" 2>/dev/null; exit 1; }
trap 'exit 1' TERM
nap() { [ -n "${LP_TEST:-}" ] || sleep "$1"; }
REG="$ACCOUNT.dkr.ecr.$REGION.amazonaws.com"; DEMO_REPO="$PREFIX-demo"; BUILDER_NAME="$PREFIX-builder"; SSM_ARCH=$ARCH; [ "$ARCH" = aarch64 ] && SSM_ARCH=arm64
FC_FILE="firecracker-$FIRECRACKER_VERSION-$ARCH.tgz"; FC_TAG="vendor-firecracker-$FIRECRACKER_VERSION-$ARCH"
# shellcheck source=../lib-deploy.sh
source "$LPD/lib-deploy.sh"
for c in aws kubectl jq; do command -v "$c" >/dev/null 2>&1 || die "$c not found in PATH"; done
NS="${NS:-$NAMESPACE}"; [[ "$NS" =~ ^$PREFIX-[a-z0-9-]{1,40}$ ]] || die "--namespace '$NS' must start with '$PREFIX-'"
ROLE="$PREFIX-pod-$APP"; SA="$APP"; OUT="${OUT:-./$APP.yaml}"; KEY_ARN="${KMS_KEY_ARN:-}"
[ -n "$KEY_ARN" ] && [ -n "${KMS_KEY_ID:-}" ] || die "no KMS_KEY_ARN in .state/state.env: run lp/10-deploy.sh first (from this directory)"
[ -n "${AMI_BUNDLE:-}" ] || die "no AMI recorded in .state/state.env: run lp/10-deploy.sh first"
mkdir -p "$STATE/apps"; APPSTATE="$STATE/apps/$APP.env"
ensure_kubeconfig
log "app $APP: namespace $NS, role $ROLE, key $KMS_KEY_ID"

# ---- --check: read-only status ---------------------------------------------------------------------------------------------
if [ "$CHECK" = 1 ]; then
  rc=0; sid=$(kp_sid "$APP")
  rid=""; q rid aws iam get-role --role-name "$ROLE" --query Role.RoleId --output text
  [ -n "$rid" ] && say "OK   role $ROLE ($rid)" || { say "MISSING role $ROLE"; rc=1; }
  as=""; q as aws eks list-pod-identity-associations --cluster-name "$CLUSTER" --namespace "$NS" --service-account "$SA" --query 'associations[0].associationId' --output text
  [ -n "$as" ] && say "OK   Pod Identity association $as ($NS/$SA)" || { say "MISSING Pod Identity association for $NS/$SA"; rc=1; }
  f=$(mktemp); retry_denied aws kms get-key-policy --key-id "$KMS_KEY_ID" --policy-name default --query Policy --output text > "$f" || die "cannot read the key policy"
  if kp_verify "$f" ${rid:+"$rid"}; then
    p17=$(jq -r --arg sid "$sid" '.Statement[] | select(.Sid == $sid) | .Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR17"]' "$f")
    [ -n "$p17" ] && say "OK   key policy: $sid allows $ROLE for PCR17 ${p17:0:16}... (the key policy is the attestation gate)" || { say "MISSING key policy statement $sid"; rc=1; }
  else say "FAIL the live key policy is not the attestation gate"; rc=1; fi
  rm -f "$f"
  ph=$(kc get pod "$APP" -n "$NS" -o jsonpath='{.status.phase}' 2>/dev/null || true); say "pod $NS/$APP: ${ph:-not found}"
  exit "$rc"
fi

# ---- 1. image digest -------------------------------------------------------------------------------------------------------
[[ "$IMAGE" =~ ^$REG/($PREFIX-[a-z0-9._/-]+)(:[A-Za-z0-9._-]+|@sha256:[0-9a-f]{64})$ ]] || die "--image '$IMAGE' must be $REG/$PREFIX-<repo>[:tag|@sha256:<hex>] (an image in a $PREFIX-* repository of this account and region)"
IREPO="${BASH_REMATCH[1]}"; IREF="${BASH_REMATCH[2]}"
if [[ "$IREF" == @sha256:* ]]; then DIGEST="${IREF#@}"; q chk aws ecr describe-images --repository-name "$IREPO" --image-ids "imageDigest=$DIGEST" --query 'imageDetails[0].imageDigest' --output text; [ -n "${chk:-}" ] || die "image $IREPO@$DIGEST not found"
else q DIGEST aws ecr describe-images --repository-name "$IREPO" --image-ids "imageTag=${IREF#:}" --query 'imageDetails[0].imageDigest' --output text; [ -n "$DIGEST" ] || die "image $IREPO${IREF} not found in $REG (push it first)"; fi
IMAGE_PIN="$REG/$IREPO@$DIGEST"
log "1/6 image $IMAGE_PIN"

# ---- 2. role, service account, association, secrets ------------------------------------------------------------------------
kc get namespace "$NS" >/dev/null 2>&1 || die "namespace $NS does not exist: the administrator creates it: lp/admin/cluster-prepare.sh <ops-role-name> --namespace $NS"
trust=$(jq -nc --arg c "$CLUSTER" --arg n "$NS" --arg s "$SA" '{Version:"2012-10-17",Statement:[{Sid:"AllowEKSPodIdentityToAssumeThisRole",Effect:"Allow",Principal:{Service:"pods.eks.amazonaws.com"},Action:["sts:AssumeRole","sts:TagSession"],Condition:{StringEquals:{"aws:RequestTag/eks-cluster-name":$c,"aws:RequestTag/kubernetes-namespace":$n,"aws:RequestTag/kubernetes-service-account":$s}}}]}')
rj=""; q rj aws iam get-role --role-name "$ROLE" --query Role --output json
if [ -z "$rj" ]; then
  aws iam create-role --role-name "$ROLE" --tags "$(tags)" --assume-role-policy-document "$trust" --permissions-boundary "$BOUNDARY_ARN" --description "$PREFIX pod role of $APP (EKS Pod Identity); no identity policies by design" >/dev/null || die "iam create-role $ROLE failed"
  log "created role $ROLE"
else
  [ "$(jq -r '.PermissionsBoundary.PermissionsBoundaryArn // ""' <<<"$rj")" = "$BOUNDARY_ARN" ] || die "role $ROLE exists without the boundary $BOUNDARY_ARN"
  require_project_tag "$ROLE" role >/dev/null
  [ "$(jq -S -c .AssumeRolePolicyDocument <<<"$rj")" = "$(jq -S -c . <<<"$trust")" ] || { aws iam update-assume-role-policy --role-name "$ROLE" --policy-document "$trust" || die "update-assume-role-policy failed"; log "updated the trust policy of $ROLE"; }
fi
[ "$(aws iam list-role-policies --role-name "$ROLE" --query 'length(PolicyNames)' --output text)" = 0 ] && [ "$(aws iam list-attached-role-policies --role-name "$ROLE" --query 'length(AttachedPolicies)' --output text)" = 0 ] \
  || die "role $ROLE carries identity policies: its only grants must be the key policy and the secrets' resource policies"
ROLE_ARN=$(aws iam get-role --role-name "$ROLE" --query Role.Arn --output text); RID=$(aws iam get-role --role-name "$ROLE" --query Role.RoleId --output text)
jq -nc --arg n "$SA" --arg ns "$NS" --arg p "$PREFIX" '{apiVersion:"v1",kind:"ServiceAccount",metadata:{name:$n,namespace:$ns,labels:{"app.kubernetes.io/managed-by":"lp","lp/project":$p}},automountServiceAccountToken:false}' | kc apply -f - >/dev/null || die "kubectl apply serviceaccount failed"
as=""; q as aws eks list-pod-identity-associations --cluster-name "$CLUSTER" --namespace "$NS" --service-account "$SA" --query 'associations[0].associationId' --output text
if [ -z "$as" ]; then as=$(aws eks create-pod-identity-association --cluster-name "$CLUSTER" --namespace "$NS" --service-account "$SA" --role-arn "$ROLE_ARN" --tags "Project=$PREFIX" --query association.associationId --output text) || die "create-pod-identity-association failed"; log "created Pod Identity association $as"
else rp=""; q rp aws eks describe-pod-identity-association --cluster-name "$CLUSTER" --association-id "$as" --query association.roleArn --output text; [ "$rp" = "$ROLE_ARN" ] || die "the association $as of $NS/$SA points at $rp, not $ROLE_ARN"; fi
log "2/6 role $ROLE, service account $NS/$SA, association ok"
SECRET_ENVS=()
for n in ${SNAMES[@]+"${SNAMES[@]}"}; do
  full="$PREFIX/$APP-$n"; sj=""; q sj aws secretsmanager describe-secret --secret-id "$full" --output json
  src=""; for s in "${SECRETS[@]}"; do [ "${s%%=*}" = "$n" ] && [ "$s" != "$n" ] && src="${s#*=}"; done
  if [ -n "$sj" ] && [ "$RESEAL" = 0 ]; then log "secret $full exists, left as it is (--reseal overwrites it)"; sarn=$(jq -r .ARN <<<"$sj")
  else
    w=$(mktemp -d); chmod 700 "$w"
    if [ -n "$src" ]; then cp "$src" "$w/plaintext"
    elif [ -t 0 ]; then printf 'value for secret %s (not echoed): ' "$full" >&2; IFS= read -rs v; echo >&2; printf '%s' "$v" > "$w/plaintext"; unset v
    else rm -rf "$w"; die "--secret $n has no =<file> and there is no terminal to ask for the value"; fi
    chmod 600 "$w/plaintext"; [ -s "$w/plaintext" ] || { rm -rf "$w"; die "the value of $n is empty"; }
    ct=$(retry_denied aws kms encrypt --key-id "$KEY_ARN" --plaintext "fileb://$w/plaintext" --query CiphertextBlob --output text) || { rm -rf "$w"; die "kms encrypt failed"; }
    jq -n --arg k "$KEY_ARN" --arg c "$ct" '{version: 1, key_arn: $k, ciphertext: $c}' > "$w/env.json"
    if [ -n "$sj" ]; then aws secretsmanager put-secret-value --secret-id "$full" --secret-string "file://$w/env.json" >/dev/null || { rm -rf "$w"; die "put-secret-value failed"; }
    else aws secretsmanager create-secret --name "$full" --description "ciphertext envelope for key $KMS_KEY_ID" --secret-string "file://$w/env.json" --tags "Key=Project,Value=$PREFIX" >/dev/null || { rm -rf "$w"; die "create-secret failed"; }; fi
    rm -rf "$w"; sarn=$(aws secretsmanager describe-secret --secret-id "$full" --query ARN --output text); log "sealed secret $full (the value was only in a private temp file)"
  fi
  rpol=$(jq -nc --arg r "$ROLE_ARN" '{Version:"2012-10-17",Statement:[{Sid:"AllowTheAppRoleToReadTheCiphertext",Effect:"Allow",Principal:{AWS:$r},Action:"secretsmanager:GetSecretValue",Resource:"*"}]}')
  cur=""; q cur aws secretsmanager get-resource-policy --secret-id "$full" --query ResourcePolicy --output text
  if [ -z "$cur" ] || [ "$(jq -S -c . <<<"$cur" 2>/dev/null)" != "$(jq -S -c . <<<"$rpol")" ]; then
    aws secretsmanager put-resource-policy --secret-id "$full" --resource-policy "$rpol" >/dev/null || die "put-resource-policy failed"
  fi
  SECRET_ENVS+=("SBX_SECRET_$(tr 'a-z-' 'A-Z_' <<<"$n")=$sarn")
done
[ ${#SNAMES[@]} -eq 0 ] || SECRET_ENVS+=("SBX_KMS_KEY_ARN=$KEY_ARN")
log "3/6 secrets: ${#SNAMES[@]}"

# ---- 3. the pod manifest and its policy ------------------------------------------------------------------------------------
envjson=$(jq -nc '[{name:"AWS_REGION",value:env.REGION},{name:"AWS_DEFAULT_REGION",value:env.REGION}]')
for e in ${SECRET_ENVS[@]+"${SECRET_ENVS[@]}"} ${ENVS[@]+"${ENVS[@]}"}; do envjson=$(jq -c --arg n "${e%%=*}" --arg v "${e#*=}" '. + [{name:$n,value:$v}]' <<<"$envjson"); done
POD=$(jq -n --arg name "$APP" --arg ns "$NS" --arg sa "$SA" --arg image "$IMAGE_PIN" --arg cpu "$CPU" --arg mem "$MEM" --arg restart "$RESTART" --argjson env "$envjson" \
      --argjson tol "$(tolerations_json)" --argjson sel "$(selector_json)" \
      --arg lb "$L_LOG" --arg ebw "$L_EBW" --arg ibw "$L_IBW" --arg epps "$L_EPPS" --arg ipps "$L_IPPS" --arg ct "$L_CT" --arg dns "$L_DNS" '{
  apiVersion: "v1", kind: "Pod",
  metadata: {name: $name, namespace: $ns, labels: {"app.kubernetes.io/name": $name, "app.kubernetes.io/managed-by": "lp"},
    annotations: {"sandbox.amazonaws.com/log-bandwidth": $lb, "sandbox.amazonaws.com/egress-bandwidth": $ebw, "sandbox.amazonaws.com/ingress-bandwidth": $ibw,
                  "sandbox.amazonaws.com/egress-packets-per-second": $epps, "sandbox.amazonaws.com/ingress-packets-per-second": $ipps,
                  "sandbox.amazonaws.com/conntrack-limit": $ct, "sandbox.amazonaws.com/dns-packets-per-second": $dns}},
  spec: ({runtimeClassName: "confidential-sandbox", serviceAccountName: $sa, restartPolicy: $restart, hostname: $name, automountServiceAccountToken: false,
    enableServiceLinks: false, securityContext: {runAsUser: 65534, runAsGroup: 65534, runAsNonRoot: true, supplementalGroupsPolicy: "Strict", seccompProfile: {type: "RuntimeDefault"}},
    containers: [{name: "main", image: $image, env: $env, securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}},
      resources: {requests: {cpu: $cpu, memory: $mem}, limits: {cpu: $cpu, memory: $mem}}}]}
    + (if ($tol | length) > 0 then {tolerations: $tol} else {} end) + (if ($sel | length) > 0 then {nodeSelector: $sel} else {} end))}')
pj=$(mktemp); printf '%s\n' "$POD" > "$pj"
genpolicy_remote "$pj" "app-$APP"; rm -f "$pj"
log "4/6 predicted PCR17 for $APP: $GP_PCR17"

# ---- 4. key policy: read-modify-write, the two explicit Denies stay ----------------------------------------------------------
before=$(kp_get "$KMS_KEY_ARN" | jq -S -c .)
kp_rmw "$KMS_KEY_ARN" "$APP" "$ROLE_ARN" "$GP_PCR17" "$RID"
after=$(kp_get "$KMS_KEY_ARN" | jq -S -c .)
if [ "$before" = "$after" ]; then log "5/6 the key policy already carries $(kp_sid "$APP") for this measurement (no change)"; else log "5/6 key policy updated: $(kp_sid "$APP") = $ROLE + PCR17 ${GP_PCR17:0:16}...; both explicit Denies kept"; fi
printf 'IMAGE=%s\nPCR17=%s\nROLE_ARN=%s\n' "$IMAGE_PIN" "$GP_PCR17" "$ROLE_ARN" > "$APPSTATE"

# ---- 5. manifest, apply, wait, read once -----------------------------------------------------------------------------------
B64=$(cat "$STATE/policy-app-$APP.b64")
FULL=$(jq --arg p "$B64" '.metadata.annotations["sandbox.amazonaws.com/policy"] = $p' <<<"$POD")
if printf '%s\n' "$FULL" | kubectl create --dry-run=client --validate=false -o yaml -f - > "$OUT" 2>/dev/null && [ -s "$OUT" ]; then :; else printf '%s\n' "$FULL" > "$OUT"; fi
chmod 600 "$OUT"; log "6/6 pod manifest (with the sandbox.amazonaws.com/policy annotation) written to $OUT"
if [ "$NOAPPLY" = 1 ]; then log "--no-apply: start it with: kubectl apply -f $OUT"; exit 0; fi
nap "$KMS_POLICY_WAIT"
kc delete pod "$APP" -n "$NS" --ignore-not-found --wait=true --timeout=5m >/dev/null || die "cannot delete the old pod $APP"   # the policy annotation is immutable
kc apply -f "$OUT" >/dev/null || die "kubectl apply failed"
ph=""
for _ in $(seq 1 90); do
  ph=$(kc get pod "$APP" -n "$NS" -o jsonpath='{.status.phase}' 2>/dev/null || true)
  case "$ph" in Running|Succeeded|Failed) break ;; esac
  nap 5
done
say "pod $NS/$APP: ${ph:-Pending (not started within 7.5 minutes)}"
say "---- last log lines (read once)"
pod_logs "$APP" | tail -n 20
[ "$ph" = Running ] || [ "$ph" = Succeeded ] || exit 1
