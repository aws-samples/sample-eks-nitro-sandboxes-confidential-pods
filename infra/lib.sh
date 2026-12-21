#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# infra/lib.sh - helpers shared by lp/10-deploy.sh, lp/90-cleanup.sh, lp/biz/*.sh. Source it AFTER lp_load_env.
# (retry_denied, wait_ssm_online and state helpers; the same helpers exist in the companion sample sample-ec2-nitrotpm-kms-attestation.)
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE="${LP_STATE_DIR:-$ROOT/.state}"; mkdir -p "$STATE"
log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() { log "FAIL: $*"; exit 1; }
state_load() { set -a; [ -f "$STATE/state.env" ] && . "$STATE/state.env"; set +a; return 0; }
state_set() { touch "$STATE/state.env"; grep -v "^$1=" "$STATE/state.env" > "$STATE/.tmp" || true
              printf '%s=%q\n' "$1" "$2" >> "$STATE/.tmp"; mv "$STATE/.tmp" "$STATE/state.env"; export "$1=$2"; }
state_unset() { local v; touch "$STATE/state.env"
  for v in "$@"; do grep -v "^$v=" "$STATE/state.env" > "$STATE/.tmp" || true; mv "$STATE/.tmp" "$STATE/state.env"; unset "$v"; done; }
tags() { echo "Key=Project,Value=$PREFIX"; }
# retry_denied <command...>: run the command; if it fails with AccessDenied / not authorized, retry (default 10 x 6 s,
# RETRY_DENIED_N / RETRY_DENIED_SLEEP). Tag- and alias-based authorization (aws:ResourceTag, kms:ResourceAliases) needs a few
# seconds to take effect on a freshly created key / role. Every retry is logged; any other error, or the last AccessDenied,
# is passed through unchanged (stdout, stderr, exit code). This is the ONLY place that retries.
retry_denied() {
  local n="${RETRY_DENIED_N:-10}" s="${RETRY_DENIED_SLEEP:-6}" i=1 out err rc
  err=$(mktemp)
  while :; do
    rc=0; out=$("$@" 2>"$err") || rc=$?
    if [ "$rc" -eq 0 ]; then rm -f "$err"; [ -z "$out" ] || printf '%s\n' "$out"; return 0; fi
    if [ "$i" -lt "$n" ] && grep -qE 'AccessDenied|not authorized|UnauthorizedOperation' "$err"; then
      log "AccessDenied for '$1 ${2:-} ${3:-}' - tag/alias authorization of a new resource can take a few seconds; retry $i/$((n - 1)) in ${s}s"
      i=$((i + 1)); sleep "$s"; continue
    fi
    cat "$err" >&2; rm -f "$err"; [ -z "$out" ] || printf '%s\n' "$out"; return "$rc"
  done
}
# wait_ssm_online <instance-id> [polls] [sleep-s]: poll ssm:DescribeInstanceInformation until PingStatus=Online (default 40 x 15 s);
# prints the last status, returns 1 if never Online. AccessDenied is logged and polled again (IAM is eventually consistent: SSM was
# seen to refuse DescribeInstanceInformation minutes after the admin attached the policies). Any other error stops.
wait_ssm_online() {
  local id="$1" n="${2:-40}" s="${3:-15}" i p="" rc err
  err=$(mktemp)
  for i in $(seq 1 "$n"); do
    rc=0; p=$(aws ssm describe-instance-information --filters "Key=InstanceIds,Values=$id" \
                --query 'InstanceInformationList[0].PingStatus' --output text 2>"$err") || rc=$?
    if [ "$rc" -ne 0 ]; then
      grep -qE 'AccessDenied|not authorized' "$err" || { cat "$err" >&2; rm -f "$err"; die "ssm describe-instance-information $id failed"; }
      log "AccessDenied for 'ssm describe-instance-information' (poll $i/$n) - a policy attached a few minutes ago may not be in effect in SSM yet; polling again in ${s}s"
      p=""
    fi
    [ "$p" = Online ] && break
    [ "$i" -lt "$n" ] && sleep "$s"
  done
  rm -f "$err"; printf '%s\n' "$p"; [ "$p" = Online ]
}
# require_project_tag <id> <kind>: die unless the EXISTING resource carries tag Project=$PREFIX (so a same-name resource that is
# not ours is never touched). kinds: role | instance-profile | sg | instance | lt | ami | kms | secret | ecr (repository name)
require_project_tag() {
  local id="$1" kind="$2" v k
  case "$kind" in
    role) v=$(aws iam list-role-tags --role-name "$id" --query "Tags[?Key=='Project'].Value | [0]" --output text) || v= ;;
    instance-profile) v=$(aws iam list-instance-profile-tags --instance-profile-name "$id" --query "Tags[?Key=='Project'].Value | [0]" --output text) || v= ;;
    sg|instance|lt|ami) v=$(aws ec2 describe-tags --filters "Name=resource-id,Values=$id" Name=key,Values=Project --query 'Tags[0].Value' --output text) || v= ;;
    kms) k=$(aws kms describe-key --key-id "$id" --query KeyMetadata.KeyId --output text) || k=
         v=; [ -n "$k" ] && { v=$(retry_denied aws kms list-resource-tags --key-id "$k" --query "Tags[?TagKey=='Project'].TagValue | [0]" --output text) || v=; } ;;
    secret) v=$(aws secretsmanager describe-secret --secret-id "$id" --query "Tags[?Key=='Project'].Value | [0]" --output text) || v= ;;
    ecr) v=$(aws ecr list-tags-for-resource --resource-arn "arn:aws:ecr:$REGION:$ACCOUNT:repository/$id" --query "tags[?Key=='Project'].Value | [0]" --output text) || v= ;;
    *) die "require_project_tag: unknown kind '$kind'" ;;
  esac
  [ "$v" = "$PREFIX" ] || die "$kind $id: tag Project=${v:-none}, not $PREFIX (not ours, or the lookup failed); refusing to touch it"
  log "$kind $id: tag Project=$PREFIX ok"
}
# read_predicted_pcr17 <genpolicy log>: the first 96-hex line after the header '--- Predicted PCR17 ---' (SHA-384). The hex class is
# written out because a bracket RANGE depends on the locale's collating order and this value is what the KMS key is gated on.
read_predicted_pcr17() {
  awk '/--- Predicted PCR17 ---/ { f = 1; next }
       f { v = tolower($0); gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); if (v ~ /^[0123456789abcdef]{96}$/) { print v; exit } }' "$1"
}
