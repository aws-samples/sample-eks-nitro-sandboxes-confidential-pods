#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# lp/lib-deploy.sh - helpers shared by lp/10-deploy.sh and lp/biz/onboard.sh: q/qt probes, kubectl, the build host over SSM
# (ensure_remote, bsh_cmd, genpolicy_remote ...). Source it AFTER lp_load_env, infra/lib.sh, lib-kp.sh, state_load and after the caller
# defined: die (that also stops a parent shell when called in $(...)), nap, SS, SHIP, KUBECONFIG_FILE, DRY, and the names REG, DEMO_REPO,
# BUILDER_NAME, SSM_ARCH, FC_TAG, FC_FILE, FIRECRACKER_* .
# (Everything here only talks to AWS through the aws CLI and to the build host only through SSM.)
# ---- helpers ------------------------------------------------------------------------------------------------------------
say() { printf '%s\n' "$*"; }
val() { printf '%s' "${!1:-}"; }
sset() { [ "$DRY" = 1 ] || state_set "$1" "$2"; }
# q <var> <command...>: store stdout in <var>; "" if the resource does not exist (LP_NOTFOUND_RE: error CODES only; "None" / "null" too);
# die on any other error (AccessDenied, throttling, ...: never taken as "absent")
q() {
  local __v="$1" __o __rc=0; shift
  __o=$("$@" 2>"$STATE/.q.err") || __rc=$?
  if [ "$__rc" -ne 0 ]; then
    if grep -qE "$LP_NOTFOUND_RE" "$STATE/.q.err"; then __o=""
    else die "$* -> $(tr '\n' ' ' < "$STATE/.q.err" | cut -c1-400)"; fi
  fi
  case "$__o" in None|null) __o="" ;; esac
  printf -v "$__v" '%s' "$__o"
}
# qt <var> <command...>: like q, for a TAG READ of a resource that might not be ours (KMS keys: ops may read tags only of keys that
# carry Project=<P>). A new key's tag needs a few seconds to count for aws:ResourceTag, so AccessDenied is retried first (logged), then
# taken as "not ours": <var> = "".
qt() {
  local __v="$1" __o __rc __i=1 __n="${RETRY_DENIED_N:-10}"; shift
  while :; do
    __rc=0; __o=$("$@" 2>"$STATE/.q.err") || __rc=$?
    [ "$__rc" -ne 0 ] && [ "$__i" -lt "$__n" ] && grep -qE 'AccessDenied|not authorized' "$STATE/.q.err" || break
    log "AccessDenied for '$1 $2 $3' - tag authorization of a new resource can take a few seconds; retry $__i/$((__n - 1)) in ${RETRY_DENIED_SLEEP:-6}s"
    __i=$((__i + 1)); nap "${RETRY_DENIED_SLEEP:-6}"
  done
  if [ "$__rc" -ne 0 ]; then
    if grep -qE "$LP_NOTFOUND_RE" "$STATE/.q.err"; then __o=""
    elif grep -qE 'AccessDenied|not authorized' "$STATE/.q.err"; then log "$1 $2 $3: AccessDenied - not readable for ops, i.e. not tagged Project=$PREFIX"; __o=""
    else die "$* -> $(tr '\n' ' ' < "$STATE/.q.err" | cut -c1-400)"; fi
  fi
  case "$__o" in None|null) __o="" ;; esac
  printf -v "$__v" '%s' "$__o"
}
kc() { kubectl --kubeconfig "$KUBECONFIG_FILE" --request-timeout=60s "$@"; }
ensure_kubeconfig() {
  [ -s "$KUBECONFIG_FILE" ] && return 0
  aws eks update-kubeconfig --name "$CLUSTER" --kubeconfig "$KUBECONFIG_FILE" --region "$REGION" >/dev/null 2>"$STATE/.q.err" \
    || die "aws eks update-kubeconfig failed: $(tr '\n' ' ' < "$STATE/.q.err" | cut -c1-300)"
  chmod 600 "$KUBECONFIG_FILE"
}
# shellcheck disable=SC2034  # (CL_* are used by the sourcing script)
cluster_info() {   # sets CL_VERSION CL_VPC CL_SG CL_ENDPOINT CL_CA CL_CIDR (one describe-cluster per run)
  [ -z "${CL_VERSION:-}" ] || return 0
  local j; q j aws eks describe-cluster --name "$CLUSTER" --query 'cluster.{v:version,vpc:resourcesVpcConfig.vpcId,sg:resourcesVpcConfig.clusterSecurityGroupId,e:endpoint,ca:certificateAuthority.data,c:kubernetesNetworkConfig.serviceIpv4Cidr}' --output json
  [ -n "$j" ] || die "cluster $CLUSTER not found in $REGION"
  CL_VERSION=$(jq -r .v <<<"$j"); CL_VPC=$(jq -r .vpc <<<"$j"); CL_SG=$(jq -r .sg <<<"$j"); CL_ENDPOINT=$(jq -r .e <<<"$j"); CL_CA=$(jq -r .ca <<<"$j"); CL_CIDR=$(jq -r .c <<<"$j")
  case "$CL_VERSION" in 1.36|1.37) ;; *) die "cluster $CLUSTER is Kubernetes $CL_VERSION: the Nitro Sandboxes runtime/guest are published for 1.36 and 1.37 only" ;; esac
  [ -z "$VPC" ] || [ "$VPC" = "$CL_VPC" ] || die "lp.env VPC $VPC, but cluster $CLUSTER is in $CL_VPC"
}
sha_file() { lp_sha256 "$1"; }
render() { lp_render "$1" "$2"; }
iam_wait() { log "waiting ${1:-15}s for IAM to propagate ($2)"; nap "${1:-15}"; }

# ---- the build host: talk only through SSM --------------------------------------------------------------------------------
builder_state() {   # sets B_STATE = instance state of the build host ("" if none); finds it by tag when the state lost its id
  local id=""
  B_STATE=""
  if [ -z "${BUILDER_ID:-}" ]; then
    q id aws ec2 describe-instances --filters "Name=tag:Name,Values=$BUILDER_NAME" "Name=tag:Project,Values=$PREFIX" \
        Name=instance-state-name,Values=pending,running,stopping,stopped --query 'Reservations[0].Instances[0].InstanceId' --output text
    [ -n "$id" ] || return 0
    BUILDER_ID="$id"; sset BUILDER_ID "$id"
  fi
  q B_STATE aws ec2 describe-instances --instance-ids "$BUILDER_ID" --query 'Reservations[0].Instances[0].State.Name' --output text
  case "$B_STATE" in terminated|shutting-down) B_STATE=""; BUILDER_ID=""; sset BUILDER_ID "" ;; esac
}
need_builder() {   # the build host must be running and SSM Online; starts it when it is stopped (and says so)
  builder_state
  [ -n "$B_STATE" ] || die "no build host (run: lp/10-deploy.sh --only builder)"
  if [ "$B_STATE" = stopped ]; then
    log "build host $BUILDER_ID is stopped: starting it"
    aws ec2 start-instances --instance-ids "$BUILDER_ID" >/dev/null || die "ec2 start-instances $BUILDER_ID failed"
    aws ec2 wait instance-running --instance-ids "$BUILDER_ID"
  fi
  local p; p=$(wait_ssm_online "$BUILDER_ID") || die "build host $BUILDER_ID is not SSM Online (is '${p:-unknown}')"
}
bsh_cmd() {   # bsh_cmd '<script text>' [polls]: run on the build host through SSM Run Command (infra/ssm-run.sh, base64); output in BOUT
  local f rc=0; f=$(mktemp); printf '%s\n' "$1" > "$f"
  BOUT=$(SSM_TAIL_LINES=${SSM_TAIL_LINES:-200} sh "$SS" "$BUILDER_ID" "$f" "${2:-6}" 2>&1) || rc=$?
  rm -f "$f"; return $rc
}
bval() { sed -n "s/^LP_$1=//p" <<<"$BOUT" | tail -1; }
bship() { bash "$SHIP" "$BUILDER_ID" "$1" "$2" >&2 || die "ssm-ship of $1 to the build host failed"; }
REMOTE_FP=""
remote_fp() {   # fingerprint of everything shipped to the build host
  [ -n "$REMOTE_FP" ] || REMOTE_FP=$(cd "$ROOT/infra" && { find remote ami-overlay -type f | LC_ALL=C sort | while read -r f; do lp_sha256 "$f"; done; } | { sha256sum 2>/dev/null || shasum -a 256; } | cut -c1-16)
  printf '%s' "$REMOTE_FP"
}
ensure_remote() {   # /opt/lp/remote = infra/remote + infra/ami-overlay on the build host (chunked transfer, skipped when the fingerprint matches)
  local fp t; fp=$(remote_fp)
  bsh_cmd "cat /opt/lp/remote/.fp 2>/dev/null || echo none" 3 || true
  if grep -qx "$fp" <<<"$BOUT"; then log "build host: scripts $fp already in place"; return 0; fi
  t=$(mktemp -d); mkdir -p "$t/remote"
  cp "$ROOT"/infra/remote/*.sh "$t/remote/"; cp -r "$ROOT/infra/ami-overlay" "$t/remote/ami-overlay"
  tar czf "$t/remote.tgz" -C "$t" remote
  bship "$t/remote.tgz" "/opt/lp/remote-$fp.tgz"
  bsh_cmd "set -e; rm -rf /opt/lp/remote; tar xzf /opt/lp/remote-$fp.tgz -C /opt/lp; chmod +x /opt/lp/remote/*.sh; echo $fp > /opt/lp/remote/.fp; rm -f /opt/lp/remote-$fp.tgz; echo LP_REMOTE_OK=1" 3 \
    || die "cannot unpack the scripts on the build host: $(tail -n 5 <<<"$BOUT")"
  [ "$(bval REMOTE_OK)" = 1 ] || die "unpacking the scripts on the build host failed: $(tail -n 5 <<<"$BOUT")"
  rm -rf "$t"
}
write_remote_env() {   # /opt/lp/env on the build host: validated values only (lp_load_env), no secrets
  local sha=""; [ ! -f "${LP_VENDOR_DIR:-$ROOT/lp/vendor}/$FC_FILE.sha256.txt" ] || sha=$(cut -d' ' -f1 < "${LP_VENDOR_DIR:-$ROOT/lp/vendor}/$FC_FILE.sha256.txt")
  bsh_cmd "mkdir -p /opt/lp; cat > /opt/lp/env <<'EOE'
export ARCH=$ARCH REGION=$REGION ACCOUNT=$ACCOUNT
export K8S_PATCH=${AMI_K8S_PATCH:-} BUNDLE_DATE=${AMI_BUNDLE_DATE:-$BUNDLE_DATE}
export FC_VERSION=$FIRECRACKER_VERSION FIRECRACKER_SOURCE=$FIRECRACKER_SOURCE
export FC_REPO=$DEMO_REPO FC_TAG=$FC_TAG FC_SHA256=$sha
EOE
chmod 600 /opt/lp/env; echo LP_ENV_OK=1" 3 >/dev/null || die "cannot write /opt/lp/env on the build host"
}


bundle_from_ami() {
  [ -z "${AMI_BUNDLE:-}" ] || { AMI_K8S_PATCH="${AMI_BUNDLE%_*}"; AMI_BUNDLE_DATE="${AMI_BUNDLE#*_}"; }
}
genpolicy_remote() {   # genpolicy_remote <pod.json> <name>: runs genpolicy on the build host; sets GP_PCR17 and writes $STATE/policy-<name>.b64
  local pj="$1" name="$2" pf prof log b64
  prof=$(profile_file); pf="builtin:confidential"
  need_builder; bundle_from_ami; ensure_remote; write_remote_env
  bsh_cmd "bash /opt/lp/remote/tools.sh genpolicy-tools" 24 || { tail -n 8 <<<"$BOUT" >&2; die "genpolicy tools on the build host: $(bval ERROR)"; }
  [ -z "$(bval ERROR)" ] || die "genpolicy tools: $(bval ERROR)"
  if [ -n "$(bval SIGNED_SHIM_SHA256)" ] && [ -n "${AMI_SHIM_SHA256:-}" ] && [ "$(bval SIGNED_SHIM_SHA256)" != "$AMI_SHIM_SHA256" ]; then
    die "the shim in the AMI (sha256 ${AMI_SHIM_SHA256:0:16}...) is not the one in the signed release checksums of bundle ${AMI_BUNDLE} (signed: $(bval SIGNED_SHIM_SHA256)): refusing to generate policies for it"
  fi
  bship "$pj" "/opt/lp/gp/in/$name.json"
  if [ -n "$prof" ]; then bship "$prof" "/opt/lp/gp/in/profile.yaml"; pf=/opt/lp/gp/in/profile.yaml; fi
  bsh_cmd "bash /opt/lp/remote/tools.sh genpolicy-run /opt/lp/gp/in/$name.json $pf $name" 12 || true
  [ "$(bval GP_RC)" = 0 ] || { tail -n 25 <<<"$BOUT" >&2; die "genpolicy failed on the build host (rc $(bval GP_RC))"; }
  bsh_cmd "bash /opt/lp/remote/tools.sh genpolicy-fetch $name" 6 || die "cannot read the generated policy back from the build host"
  b64=$(sed -n '/^LP_POLICY_B64_BEGIN$/,/^LP_POLICY_B64_END$/p' <<<"$BOUT" | sed '1d;$d' | tr -d '\r\n ')
  log=$(mktemp); sed -n '/^LP_GP_LOG_BEGIN$/,/^LP_GP_LOG_END$/p' <<<"$BOUT" | sed '1d;$d' > "$log"
  GP_PCR17=$(read_predicted_pcr17 "$log"); rm -f "$log"
  [[ "$GP_PCR17" =~ ^[0123456789abcdef]{96}$ ]] || die "could not read a predicted PCR17 from the generator's output"
  [ "$GP_PCR17" != "$KP_ZERO96" ] || die "the predicted PCR17 is all zeros (the value that means 'denied')"
  [ -n "$b64" ] || die "the generated policy is empty"
  printf '%s' "$b64" > "$STATE/policy-$name.b64"; chmod 600 "$STATE/policy-$name.b64"
  check_image_pin "$b64" "$(jq -r '.spec.containers[0].image' "$pj")"
}
check_image_pin() {   # check_image_pin <policy b64> <expected image ref>: the policy must pin THIS image digest under the CreateContainer permit (a comment or a forbid rule with the digest pins nothing)
  local raw pin env; raw=$(mktemp)
  printf '%s' "$1" | base64 --decode > "$raw" 2>/dev/null || { rm -f "$raw"; die "the generated policy is not base64"; }
  if [ "$(head -c 2 "$raw" | od -An -tx1 | tr -d ' \n')" = 1f8b ]; then gzip -dc "$raw" > "$raw.j"; else cp "$raw" "$raw.j"; fi
  jq -e '(.version | type) == "number" and (.admission_policy | type) == "string" and (.runtime_policy | type) == "string"' "$raw.j" >/dev/null || { rm -f "$raw" "$raw.j"; die "the generated policy envelope has an unexpected schema"; }
  pin=$(jq -r '.admission_policy' "$raw.j" | awk '
    /^[[:space:]]*permit\(/ { rule = "permit"; which = ""; next }
    /^[[:space:]]*forbid\(/ { rule = "forbid"; which = ""; next }
    /^[[:space:]]*action == Agent::Action::"CreateContainer"/ { which = "create"; next }
    /^[[:space:]]*context\.image_ref == "/ { if (rule == "permit" && which == "create" && !seen) { l = $0; sub(/^[^"]*"/, "", l); sub(/".*$/, "", l); print l; seen = 1 } }')
  rm -f "$raw" "$raw.j"
  env="$2"
  [ "$pin" = "$env" ] || die "the generated policy pins '$pin' under its CreateContainer permit, not the image of this run ($env)"
}

tolerations_json() {   # NODEGROUP_TAINTS (key=value:Effect) -> pod tolerations
  local kv o="[]"
  for kv in $NODEGROUP_TAINTS; do o=$(jq -c --arg k "${kv%%=*}" --arg v "$(sed 's/^[^=]*=//; s/:[A-Za-z]*$//' <<<"$kv")" --arg e "${kv##*:}" '. + [{key: $k, operator: "Equal", value: $v, effect: $e}]' <<<"$o"); done
  printf '%s' "$o"
}
selector_json() { local kv o="{}"; for kv in $NODEGROUP_LABELS; do o=$(jq -c --arg k "${kv%%=*}" --arg v "${kv#*=}" '. + {($k): $v}' <<<"$o"); done; printf '%s' "$o"; }
profile_file() { if [ "$GENPOLICY_PROFILE" = custom ]; then printf '%s' "$ROOT/infra/manifests/confidential-profile.yaml"; else printf ''; fi; }

pod_logs() { { kc logs "$1" -n "$NAMESPACE" -c main 2>/dev/null || true; kc get pod "$1" -n "$NAMESPACE" -o jsonpath='{range .status.containerStatuses[*]}{.state.terminated.message}{.state.waiting.message}{end}' 2>/dev/null || true; } | sed -e 's/:[0-9]\{12\}:/:<ACCOUNT_ID>:/g' -e 's|\(assumed-role/[^/]*/\)[^ "]*|\1<session>|g'; }
