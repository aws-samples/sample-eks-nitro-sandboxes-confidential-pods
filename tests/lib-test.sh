#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# tests/lib-test.sh - tiny assertion helpers + the fake world for the offline self-tests. Source it.
T_PASS=0; T_FAIL=0
TROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pass() { T_PASS=$((T_PASS + 1)); [ -z "${T_VERBOSE:-}" ] || echo "ok   $*"; }
bad()  { T_FAIL=$((T_FAIL + 1)); echo "FAIL $*"; }
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$name"; else bad "$name"; fi; }
ok_eq() { if [ "$2" = "$3" ]; then pass "$1"; else bad "$1: got [$2] want [$3]"; fi; }
ok_has() { if grep -qE -- "$3" <<<"$2"; then pass "$1"; else bad "$1: no match for /$3/ in: $(head -c 400 <<<"$2")"; fi; }
ok_no() { if grep -qE -- "$3" <<<"$2"; then bad "$1: unexpected /$3/ in: $(head -c 400 <<<"$2")"; else pass "$1"; fi; }
t_summary() { echo "$(basename "$0"): $T_PASS passed, $T_FAIL failed"; [ "$T_FAIL" = 0 ]; }
# need_jmespath: the fake aws needs the python module jmespath; without it the fake-world tests are SKIPPED (and say so)
need_jmespath() { python3 -c 'import jmespath' 2>/dev/null || { echo "$(basename "$0"): SKIPPED (python3 module jmespath is not installed; the fake aws CLI needs it)"; exit 0; }; }
# new_world [prefix]: temp dir with lp.env, state dir, stubs on PATH; sets W (dir) and the env the scripts read
new_world() {
  W=$(mktemp -d); export LP_WORLD="$W/world.json" LP_STATE_DIR="$W/state" LP_VENDOR_DIR="$W/vendor" LP_ENV="$W/lp.env" LP_TEST=1 LP_CLUSTER=testclu
  export SS="$TROOT/tests/stub/ssm-run.sh" SHIP="$TROOT/tests/stub/ssm-ship.sh" AWS_REGION=ap-northeast-1 AWS_DEFAULT_REGION=ap-northeast-1
  export PATH="$TROOT/tests/stub:$PATH" RETRY_DENIED_SLEEP=0 AWS_ACCESS_KEY_ID=x AWS_SECRET_ACCESS_KEY=x
  mkdir -p "$W/vendor" "$LP_STATE_DIR"
  printf 'FAKE-FIRECRACKER-TARBALL\n' > "$W/vendor/firecracker-v1.18.0-x86_64.tgz"
  echo "$(lp_sha256 "$W/vendor/firecracker-v1.18.0-x86_64.tgz")  firecracker-v1.18.0-x86_64.tgz" > "$W/vendor/firecracker-v1.18.0-x86_64.tgz.sha256.txt"
  cat > "$LP_ENV" <<EOT
PREFIX=${1:-tst}
REGION=ap-northeast-1
ACCOUNT=1234""56789012
CLUSTER=testclu
SUBNETS="subnet-xxxxxxxxx subnet-yyyyyyyyy"
BUILDER_SUBNET=subnet-xxxxxxxxx
NODEGROUP_LABELS="role=sandbox"
NODEGROUP_TAINTS="dedicated=sandbox:NoSchedule"
KMS_POLICY_WAIT=0
EOT
  echo '{"keys": {}}' > "$LP_WORLD"; : > "$LP_WORLD.calls"
}
calls() { cat "$LP_WORLD.calls"; }
