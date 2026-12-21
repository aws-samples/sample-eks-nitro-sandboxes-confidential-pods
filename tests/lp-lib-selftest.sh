#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# tests/lp-lib-selftest.sh - offline test of lp/lib-lp.sh, infra/lib.sh (retry_denied, read_predicted_pcr17), lp/lib-kp.sh + lp/kp-verify.jq
# (the KMS key policy gate), the policy templates (render, split, sizes) and the remote-script/overlay integrity. No AWS call.
set -u
source "$(dirname "$0")/lib-test.sh"
source "$TROOT/lp/lib-lp.sh"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkenv() { cat > "$W/e.env" <<EOT
PREFIX=${PREFIX_T:-tst}
REGION=ap-northeast-1
ACCOUNT=1234""56789012
CLUSTER=testclu
SUBNETS="subnet-xxxxxxxxx subnet-yyyyyyyyy"
BUILDER_SUBNET=subnet-xxxxxxxxx
$*
EOT
}
load() { if ( LP_ENV="$W/e.env"; lp_load_env >/dev/null 2>"$W/err" ); then echo OK; else echo "FAIL: $(cat "$W/err")"; fi; }
mkenv ""; ok_eq "valid minimal lp.env loads" "$(load)" OK
mkenv "SHEME=b"; ok_has "unknown variable name is fatal" "$(load)" "unknown variable.*SHEME"
mkenv "FIRECRACKER_VERSIOM=v1.18.0"; ok_has "typo in a variable name is fatal" "$(load)" "unknown variable.*FIRECRACKER_VERSIOM"
for bad in "PREFIX=Bad_Prefix" "ACCOUNT=123" "REGION=nowhere" "FIRECRACKER_VERSION=v1.17.0" "FIRECRACKER_VERSION=latest" "FIRECRACKER_SOURCE=ftp" "ARCH=arm" \
           "BUILDER_TYPE=c7g.2xlarge" "NODE_TYPE=m6g.xlarge" "BUNDLE_DATE=yesterday" "NAMESPACE=other-ns" "NODEGROUP_NAME=other-ng" "NODEGROUP_LABELS=eks.amazonaws.com/nitro-sandbox=true" \
           "NODEGROUP_LABELS=kubernetes.io/role=x" "NODEGROUP_LABELS=noequals" "NODEGROUP_TAINTS=a=b:Bogus" "NODE_MIN=3" "GENPOLICY_PROFILE=x" "DEMO_BASE_IMAGE=\"bad image\"" "SUBNETS=notasubnet"; do
  mkenv "$bad"; ok_has "rejected: $bad" "$(load)" "FAIL"
done
for good in "FIRECRACKER_VERSION=v1.18.0" "FIRECRACKER_VERSION=v1.20.1" "FIRECRACKER_SOURCE=github" "ARCH=aarch64
BUILDER_TYPE=c7g.2xlarge
NODE_TYPE=m7g.xlarge" "NODEGROUP_LABELS=\"role=sandbox team=a\"" "NODEGROUP_TAINTS=\"dedicated=sandbox:NoSchedule\"" "BUNDLE_DATE=2026-11-06"; do
  mkenv "$good"; ok_eq "accepted: $(echo "$good" | head -1)" "$(load)" OK
done
# defaults
mkenv ""; ( LP_ENV="$W/e.env"; lp_load_env; echo "$FIRECRACKER_VERSION $FIRECRACKER_SOURCE $NODEGROUP_NAME $NAMESPACE $ARCH $NODE_TYPE $KMS_POLICY_WAIT $BOUNDARY_ARN" ) > "$W/d.txt" 2>&1
ok_eq "defaults" "$(cat "$W/d.txt")" "v1.18.0 ecr tst-sbx tst-demo x86_64 m6i.xlarge 15 arn:aws:iam::123456789012:policy/tst-boundary"
# the shell environment must not leak into lp.env
mkenv ""; ok_eq "an exported FIRECRACKER_SOURCE of the caller is dropped" "$( FIRECRACKER_SOURCE=github LP_ENV="$W/e.env" bash -c "source $TROOT/lp/lib-lp.sh; lp_load_env; echo \$FIRECRACKER_SOURCE")" ecr

# LP_NOTFOUND_RE: codes, not text
nf() { grep -qE "$LP_NOTFOUND_RE" <<<"$1" && echo notfound || echo error; }
for c in NoSuchEntity NotFoundException ResourceNotFoundException RepositoryNotFoundException ImageNotFoundException InvalidInstanceID.NotFound InvalidAMIID.NotFound ParameterNotFound InvalidLaunchTemplateName.NotFoundException; do
  ok_eq "not found: $c" "$(nf "An error occurred ($c) when calling the X operation: y")" notfound
done
for c in AccessDeniedException AccessDenied ThrottlingException ValidationException InvalidParameterException UnauthorizedOperation; do
  ok_eq "error (never absent): $c" "$(nf "An error occurred ($c) when calling the X operation: y")" error
done
ok_eq "free text 'not found' in an AccessDenied message is not NotFound" "$(nf "An error occurred (AccessDenied) when calling the X operation: key was not found in your account")" error

# infra/lib.sh helpers
( export LP_STATE_DIR="$W/st" LP_ENV="$W/e.env"; mkenv ""; lp_load_env; source "$TROOT/infra/lib.sh"
  bump() { echo x >> "$W/cnt.$1"; wc -l < "$W/cnt.$1" | tr -d ' '; }
  failer() { c=$(bump a); if [ "$c" -lt 3 ]; then echo "An error occurred (AccessDenied) when calling the X operation: no" >&2; return 1; fi; echo "done"; }
  RETRY_DENIED_SLEEP=0 retry_denied failer >"$W/r1.txt" 2>"$W/r1.err"; echo "$? $(wc -l < "$W/cnt.a" | tr -d ' ')" > "$W/r1.rc"
  thr() { bump b >/dev/null; echo "An error occurred (ThrottlingException) when calling the X operation: slow" >&2; return 1; }
  RETRY_DENIED_SLEEP=0 retry_denied thr >/dev/null 2>&1; echo "$? $(wc -l < "$W/cnt.b" | tr -d ' ')" > "$W/r2.rc"
  alw() { bump c >/dev/null; echo "An error occurred (AccessDenied) when calling the X operation: no" >&2; return 1; }
  RETRY_DENIED_N=4 RETRY_DENIED_SLEEP=0 retry_denied alw >/dev/null 2>&1; echo "$? $(wc -l < "$W/cnt.c" | tr -d ' ')" > "$W/r3.rc"
  printf 'x\n--- Predicted PCR17 ---\n%s\nmore\n' "$(printf 'ab%.0s' $(seq 48))" > "$W/gp.log"; read_predicted_pcr17 "$W/gp.log" > "$W/p17.txt"
  printf -- '--- Predicted PCR17 ---\nnot-hex\n' > "$W/gp2.log"; read_predicted_pcr17 "$W/gp2.log" > "$W/p17b.txt"
  state_set A "x y"; state_set A "z"; state_set B 2; state_unset B; cat "$STATE/state.env" > "$W/state.txt" )
ok_eq "retry_denied: AccessDenied twice, then success (3 calls), logged" "$(cat "$W/r1.rc") retries-logged=$(grep -c 'retry' "$W/r1.err")" "0 3 retries-logged=2"
ok_eq "retry_denied: a throttling error is NOT retried (1 call, rc 1)" "$(cat "$W/r2.rc")" "1 1"
ok_eq "retry_denied: gives up after RETRY_DENIED_N tries" "$(cat "$W/r3.rc")" "1 4"
ok_eq "read_predicted_pcr17" "$(cat "$W/p17.txt")" "$(printf 'ab%.0s' $(seq 48))"
ok_eq "read_predicted_pcr17: not 96 hex -> nothing" "$(cat "$W/p17b.txt")" ""
ok_eq "state_set replaces, state_unset removes" "$(cat "$W/state.txt")" "A=z"

# policy templates: render, split, sizes, no placeholder left, nothing but our prefix
mkenv ""
( export LP_ENV="$W/e.env" LP_VPC_ID=vpc-0aaaaaa LP_CLUSTER_SG=sg-0cccccc LP_CLUSTER_ROLE_ARN=arn:aws:iam::123456789012:role/clu-role LP_OPS_ROLE=my-ops-role-with-a-longer-name
  lp_load_env; mkdir -p "$W/out"
  lp_render "$TROOT/lp/policy/ops-policy.json.tpl" "$W/ops.raw"; lp_ops_dedup < "$W/ops.raw" > "$W/ops.full"; lp_ops_split "$W/out" < "$W/ops.full" > "$W/parts.txt"
  lp_render "$TROOT/lp/policy/boundary-policy.json.tpl" "$W/out/b.json"; lp_render "$TROOT/lp/policy/builder-policy.json.tpl" "$W/out/bld.json" )
ok_eq "no placeholder left in the rendered policies" "$(cat "$W"/ops.raw "$W"/out/*.json | grep -c '__[A-Z_]*__')" 0
ok_eq "ops policy split into parts" "$(tr '\n' ' ' < "$W/parts.txt")" "tst-ops tst-ops-2 tst-ops-3 "
for f in "$W"/out/*.json; do ok_eq "valid JSON and <= 6144 characters: $(basename "$f")" "$(jq -e . "$f" >/dev/null && [ "$(tr -d ' \t\r\n' < "$f" | wc -c)" -le 6144 ] && echo yes)" yes; done
ok_eq "explicit Denies come first" "$(jq -r '.Statement[0:3][].Effect' "$W/out/tst-ops.json" | tr '\n' ' ')" "Deny Deny Deny "
ok_eq "SUBNET list expanded and de-duplicated" "$(jq -r '.Statement[]|select(.Sid=="Ec2RunSubnet").Resource|length' "$W/out/tst-ops.json" "$W/out/tst-ops-2.json" "$W/out/tst-ops-3.json" | grep -v '^$' | head -1)" 2
ok_eq "no kms:Decrypt in any ops part" "$(cat "$W"/out/tst-ops*.json | jq -r '.Statement[].Action | if type=="array" then .[] else . end' | grep -ci 'kms:decrypt')" 0
ok_eq "no iam:* / kms:* / eks:* / ecr:* wildcard action in the ops parts" "$(cat "$W"/out/tst-ops*.json | jq -r '.Statement[].Action | if type=="array" then .[] else . end' | grep -cE '^(iam|kms|eks|ecr|secretsmanager|ssm|ec2|sts):\*$|^\*$')" 0
ok_eq "a different prefix renders its own names only" "$(PREFIX_T=other; mkenv ""; ( export LP_ENV="$W/e.env" LP_VPC_ID=vpc-0aaaaaa LP_CLUSTER_SG=sg-0cccccc LP_CLUSTER_ROLE_ARN=arn:aws:iam::123456789012:role/clu-role LP_OPS_ROLE=r; lp_load_env; lp_render "$TROOT/lp/policy/ops-policy.json.tpl" "$W/o2.raw"; grep -c 'tst-' "$W/o2.raw" ))" 0

# the key policy gate (lp/lib-kp.sh + lp/kp-verify.jq)
( export LP_ENV="$W/e.env" LP_STATE_DIR="$W/st2"; PREFIX_T=tst; mkenv ""; lp_load_env; source "$TROOT/infra/lib.sh"; LP_DIR="$TROOT/lp"; source "$TROOT/lp/lib-kp.sh"
  P1=$(printf 'ab%.0s' $(seq 48)); P2=$(printf 'cd%.0s' $(seq 48)); R1="arn:aws:iam::123456789012:role/tst-pod-demo"; R2="arn:aws:iam::123456789012:role/tst-pod-my-app"
  v() { if kp_verify "$1"; then echo accepted; else echo refused; fi; }
  kp_born > "$W/k0.json"; echo "born $(v "$W/k0.json")" > "$W/kp.txt"
  kp_with_allow demo "$R1" "$P1" < "$W/k0.json" > "$W/k1.json"; echo "one-app $(v "$W/k1.json")" >> "$W/kp.txt"
  kp_with_allow my-app "$R2" "$P2" < "$W/k1.json" > "$W/k2.json"; echo "two-apps $(v "$W/k2.json")" >> "$W/kp.txt"
  kp_with_allow demo "$R1" "$P2" < "$W/k2.json" > "$W/k3.json"; echo "demo-pcr-changed $(v "$W/k3.json") denylist=$(jq -r '.Statement[]|select(.Sid=="DenyUnlessThePolicyMeasurementMatches").Condition.StringNotEqualsIgnoreCase["kms:RecipientAttestation:PCR17"]|length' "$W/k3.json")" >> "$W/kp.txt"
  jq 'del(.Statement[]|select(.Sid=="DenyUnlessTheAttestationComesFromAnEKSSandbox"))' "$W/k2.json" > "$W/t1.json"; echo "no-service-deny $(v "$W/t1.json")" >> "$W/kp.txt"
  jq 'del(.Statement[]|select(.Sid=="DenyUnlessThePolicyMeasurementMatches"))' "$W/k2.json" > "$W/t2.json"; echo "no-pcr-deny $(v "$W/t2.json")" >> "$W/kp.txt"
  jq '.Statement += [{"Sid":"X","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:role/ops"},"Action":"kms:De*","Resource":"*"}]' "$W/k2.json" > "$W/t3.json"; echo "glob-allow $(v "$W/t3.json")" >> "$W/kp.txt"
  jq '.Statement += [{"Sid":"Y","Effect":"Allow","Principal":"*","Action":"kms:*","Resource":"*"}]' "$W/k2.json" > "$W/t4.json"; echo "kms-star-allow $(v "$W/t4.json")" >> "$W/kp.txt"
  jq '(.Statement[]|select(.Sid=="AttestedDecryptDemo").Principal.AWS)="arn:aws:iam::123456789012:role/ops"' "$W/k2.json" > "$W/t5.json"; echo "foreign-principal $(v "$W/t5.json")" >> "$W/kp.txt"
  jq '(.Statement[]|select(.Sid=="AttestedDecryptDemo").Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR17"])="ff"' "$W/k2.json" > "$W/t6.json"; echo "bad-pcr $(v "$W/t6.json")" >> "$W/kp.txt"
  jq '(.Statement[]|select(.Sid=="AttestedDecryptDemo").Condition.StringEqualsIgnoreCase)|=del(.["kms:RecipientAttestation:PCR8:ServiceName"])' "$W/k2.json" > "$W/t7.json"; echo "no-service-condition $(v "$W/t7.json")" >> "$W/kp.txt"
  jq '(.Statement[]|select(.Sid=="DenyUnlessThePolicyMeasurementMatches").Principal)={"AWS":"arn:aws:iam::123456789012:root"}' "$W/k2.json" > "$W/t8.json"; echo "deny-not-for-everyone $(v "$W/t8.json")" >> "$W/kp.txt"
  jq '(.Statement[]|select(.Sid=="DenyUnlessThePolicyMeasurementMatches").Condition.StringNotEqualsIgnoreCase["kms:RecipientAttestation:PCR17"])=["ab"]' "$W/k2.json" > "$W/t9.json"; echo "short-deny-list $(v "$W/t9.json")" >> "$W/kp.txt"
  echo "born-principals $(jq -c '[.Statement[]|.Principal|if type=="object" then .AWS|type else type end]|unique' "$W/k0.json") $(jq -r '.Statement[0].Principal.AWS' "$W/k0.json")" >> "$W/kp.txt"
  echo "born-has-zero-pcr $(jq -r '.Statement[]|select(.Sid=="DenyUnlessThePolicyMeasurementMatches").Condition.StringNotEqualsIgnoreCase["kms:RecipientAttestation:PCR17"][0]' "$W/k0.json" | tr -d 0 | wc -c | tr -d ' ')" >> "$W/kp.txt"
  echo "no-decrypt-allow-in-admin $(jq '[.Statement[]|select(.Effect=="Allow" and .Sid!="AttestedDecryptDemo" and .Sid!="AttestedDecryptMyapp")|.Action|if type=="array" then .[] else . end|select(test("[Dd]ecrypt|ReEncrypt"))]|length' "$W/k2.json")" >> "$W/kp.txt" )
ok_has "key policy: born-denied policy is the gate" "$(cat "$W/kp.txt")" "^born accepted"
ok_has "key policy: one app" "$(cat "$W/kp.txt")" "^one-app accepted"
ok_has "key policy: two apps share the key" "$(cat "$W/kp.txt")" "^two-apps accepted"
ok_has "key policy: a changed PCR17 replaces the app's measurement, deny list = the 2 remaining" "$(cat "$W/kp.txt")" "^demo-pcr-changed accepted denylist=1"
for t in no-service-deny no-pcr-deny glob-allow kms-star-allow foreign-principal bad-pcr no-service-condition deny-not-for-everyone short-deny-list; do ok_has "key policy tamper refused: $t" "$(cat "$W/kp.txt")" "^$t refused"; done
ok_eq "born policy: every Principal is \"*\" or {AWS: <string arn>} (live finding: {AWS:{AWS:..}} is MalformedPolicyDocument)" "$(grep '^born-principals' "$W/kp.txt" | cut -d' ' -f2-)" '["string"] arn:aws:iam::123456789012:root'
ok_eq "born policy: deny list is the all-zero measurement" "$(grep '^born-has-zero-pcr' "$W/kp.txt" | cut -d' ' -f2)" 1
ok_eq "key administration allows no Decrypt/ReEncrypt" "$(grep '^no-decrypt-allow-in-admin' "$W/kp.txt" | cut -d' ' -f2)" 0

# integrity: scripts, overlay, remote
check "overlay matches SHA256SUMS" bash -c "cd '$TROOT/infra/ami-overlay' && shasum -a 256 -c SHA256SUMS"
check "no editing of the AWS script: it still contains the github.com Firecracker URL (we wrap curl instead)" grep -q 'github.com/firecracker-microvm/firecracker/releases/download' "$TROOT/infra/ami-overlay/install-pod-isolation.sh"
check "kms key policy template has the two Denies" bash -c "jq -e '[.Statement[]|select(.Effect==\"Deny\")]|length==2' '$TROOT/infra/manifests/kms-key-policy.json'"
t_summary
