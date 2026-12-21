#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# tests/lp-biz-selftest.sh - offline test of lp/biz/onboard.sh against the fake aws / kubectl / build host (tests/stub), on top of a full
# lp/10-deploy.sh run: option validation, --check, the happy path (role with boundary and NO policies, association, key policy statement per
# app with both Denies kept, annotations with the documented defaults, secret sealed), idempotence, options -> annotations, new image -> new PCR17.
set -u
source "$(dirname "$0")/lib-test.sh"; need_jmespath
source "$TROOT/lp/lib-lp.sh"
DEPLOY="$TROOT/lp/10-deploy.sh"; ONB="$TROOT/lp/biz/onboard.sh"
new_world tst
bash "$DEPLOY" >/dev/null 2>&1 || { echo "setup: the deploy failed"; exit 1; }
REG=123456789012.dkr.ecr.ap-northeast-1.amazonaws.com
python3 - <<PY
import json; w=json.load(open("$LP_WORLD")); w['repos']['tst-app']={'tags':{'Project':'tst'},'blobs':[],'images':{'v1':{'manifest':{},'digest':'sha256:'+'1'*64},'v2':{'manifest':{},'digest':'sha256:'+'2'*64}}}
w['repos']['other-app']={'tags':{},'blobs':[],'images':{'v1':{'manifest':{},'digest':'sha256:'+'3'*64}}}; json.dump(w,open("$LP_WORLD",'w'))
PY
echo 's3cr3t-value-of-the-db-password' > "$W/dbpw"
WRITES='(create-role|create-pod-identity|put-key-policy|put-resource-policy|create-secret|put-secret-value|encrypt)'
run() { bash "$ONB" "$@" 2>&1; }

# ---- option validation (nothing is touched)
: > "$LP_WORLD.calls"
ok_has "no --app" "$(run --image $REG/tst-app:v1)" "usage:"
ok_has "bad app name" "$(run --app Bad_Name --image $REG/tst-app:v1)" "lowercase letters"
ok_has "app demo is reserved" "$(run --app demo --image $REG/tst-app:v1)" "deploy's own demo"
ok_has "log-bandwidth must be a rate" "$(run --app a1 --image $REG/tst-app:v1 --log-bandwidth fast)" "number with K/M/G/T"
ok_has "0 fails the pod" "$(run --app a1 --image $REG/tst-app:v1 --egress-pps 0)" "0 fails the pod"
ok_has "conntrack range" "$(run --app a1 --image $REG/tst-app:v1 --conntrack 10)" "64-65536"
ok_has "conntrack cannot be disabled" "$(run --app a1 --image $REG/tst-app:v1 --conntrack disabled)" "64-65536"
ok_has "dns-qps range" "$(run --app a1 --image $REG/tst-app:v1 --dns-qps 600)" "1-512 or disabled"
ok_has "secret file must exist" "$(run --app a1 --image $REG/tst-app:v1 --secret db=/nonexistent)" "file missing or empty"
ok_has "image must be in a <P>-* repository of this account" "$(run --app a1 --image $REG/other-app:v1)" "must be .*tst-<repo>"
ok_has "image of another registry refused" "$(run --app a1 --image evil.example.com/tst-app:v1)" "must be .*tst-<repo>"
ok_has "unknown image tag" "$(run --app a1 --image $REG/tst-app:nope)" "not found"
ok_has "namespace of another prefix refused" "$(run --app a1 --image $REG/tst-app:v1 --namespace kube-system)" "must start with 'tst-'"
ok_eq "validation made no write call" "$(grep -cE " $WRITES" "$LP_WORLD.calls")" 0

# ---- --check before onboarding
out=$(run --app myapp --image $REG/tst-app:v1 --check); rc=$?
ok_has "--check: role missing" "$out" "MISSING role tst-pod-myapp"
out=$(bash "$ONB" --app myapp --check 2>&1); rc=$?; ok_eq "--check exit 1 while not onboarded" "$rc" 1

# ---- happy path
: > "$LP_WORLD.calls"
out=$(run --app myapp --image $REG/tst-app:v1 --secret db="$W/dbpw" --env LOG_LEVEL=info --out "$W/myapp.yaml"); rc=$?
ok_eq "onboard rc" "$rc" 0
ok_has "image resolved to the digest" "$out" "tst-app@sha256:1{64}"
ok_has "pod started" "$out" "pod tst-demo/myapp: Running"
ok_eq "role has the boundary and no policy" "$(python3 -c "import json;r=json.load(open('$LP_WORLD'))['roles']['tst-pod-myapp'];print(r['boundary'].split('/')[-1],len(r['inline']),len(r['attached']))")" "tst-boundary 0 0"
ok_has "association for the app's service account" "$(python3 -c "import json;print(list(json.load(open('$LP_WORLD'))['assocs'].values()))")" "'sa': 'myapp'.*tst-pod-myapp"
KP=$(python3 -c "import json; w=json.load(open('$LP_WORLD')); print(json.dumps(list(w['keys'].values())[0]['policy']))")
ok_has "key policy: AttestedDecryptMyapp for the app role" "$KP" "AttestedDecryptMyapp.*role/tst-pod-myapp"
ok_has "key policy: the demo's statement is still there" "$KP" "AttestedDecryptDemo"
ok_eq "key policy: both explicit Denies kept" "$(jq '[.Statement[]|select(.Effect=="Deny")]|length' <<<"$KP")" 2
ok_eq "key policy: deny list = the 2 approved measurements" "$(jq -r '.Statement[]|select(.Sid=="DenyUnlessThePolicyMeasurementMatches").Condition.StringNotEqualsIgnoreCase["kms:RecipientAttestation:PCR17"]|length' <<<"$KP")" 2
M=$(cat "$W/myapp.yaml")
ok_eq "manifest: confidential-sandbox runtime class" "$(jq -r .spec.runtimeClassName "$W/myapp.yaml")" confidential-sandbox
ok_eq "manifest: policy annotation present" "$(jq -r '.metadata.annotations["sandbox.amazonaws.com/policy"]|length>100' "$W/myapp.yaml")" true
for kv in "log-bandwidth=2M" "egress-bandwidth=100M" "ingress-bandwidth=100M" "egress-packets-per-second=1500" "ingress-packets-per-second=1500" "conntrack-limit=4096" "dns-packets-per-second=100"; do
  ok_eq "manifest default annotation $kv" "$(jq -r --arg k "sandbox.amazonaws.com/${kv%%=*}" '.metadata.annotations[$k]' "$W/myapp.yaml")" "${kv#*=}"; done
ok_has "manifest: secret ARN + key ARN in env" "$M" "SBX_SECRET_DB"
ok_has "manifest: extra env" "$M" "LOG_LEVEL"
ok_has "manifest: toleration for the node group taint" "$M" "dedicated"
ok_eq "manifest: resource requests" "$(jq -r '.spec.containers[0].resources.requests|"\(.cpu) \(.memory)"' "$W/myapp.yaml")" "1 1Gi"
ok_eq "the secret was sealed under the app's name" "$(python3 -c "import json;print('tst/myapp-db' in json.load(open('$LP_WORLD'))['secrets'])")" True
ok_has "the app role (only) can read the ciphertext" "$(python3 -c "import json;print(json.load(open('$LP_WORLD'))['secrets']['tst/myapp-db']['policy'])")" "role/tst-pod-myapp"
pt=$(cat "$W/dbpw"); ok_no "the secret value is not in the output" "$out" "$pt"; ok_eq "the secret value is not in any aws call" "$(grep -c -- "$pt" "$LP_WORLD.calls")" 0
ok_eq "the secret value is nowhere in the state dir or the manifest" "$(grep -rl -- "$pt" "$LP_STATE_DIR" "$W/myapp.yaml" 2>/dev/null | wc -l | tr -d ' ')" 0
out=$(bash "$ONB" --app myapp --check 2>&1); rc=$?; ok_eq "--check after onboarding rc" "$rc" 0; ok_has "--check sees the key policy statement" "$out" "OK   key policy: AttestedDecryptMyapp"

# ---- idempotent
: > "$LP_WORLD.calls"
out=$(run --app myapp --image $REG/tst-app:v1 --secret db="$W/dbpw" --env LOG_LEVEL=info --out "$W/myapp2.yaml"); rc=$?
ok_eq "second onboard rc" "$rc" 0
ok_eq "second onboard: no create/put call except the pod itself" "$(grep -cE " (create-role|create-pod-identity|put-key-policy|put-resource-policy|create-secret|put-secret-value|encrypt)" "$LP_WORLD.calls")" 0
ok_has "second onboard: says nothing to write" "$out" "nothing to write|no change"

# ---- options -> annotations; --no-apply
out=$(run --app fastapp --image $REG/tst-app:v1 --log-bandwidth disabled --egress-pps 20000 --ingress-pps 20000 --egress-bandwidth 1G --dns-qps disabled --conntrack 20000 --cpu 2 --memory 4Gi --no-apply --out "$W/fast.yaml"); rc=$?
ok_eq "--no-apply rc" "$rc" 0
ok_eq "log-bandwidth disabled" "$(jq -r '.metadata.annotations["sandbox.amazonaws.com/log-bandwidth"]' "$W/fast.yaml")" disabled
ok_eq "egress pps 20000" "$(jq -r '.metadata.annotations["sandbox.amazonaws.com/egress-packets-per-second"]' "$W/fast.yaml")" 20000
ok_eq "dns disabled / conntrack 20000" "$(jq -r '.metadata.annotations["sandbox.amazonaws.com/dns-packets-per-second"] + " " + .metadata.annotations["sandbox.amazonaws.com/conntrack-limit"]' "$W/fast.yaml")" "disabled 20000"
ok_eq "--no-apply did not start the pod" "$(find "$LP_WORLD.k" -name 'pod-fastapp*' | wc -l | tr -d ' ')" 0
# a different env value = a different measurement for the same image
KP=$(python3 -c "import json; w=json.load(open('$LP_WORLD')); print(json.dumps(list(w['keys'].values())[0]['policy']))")
ok_eq "three approved measurements (demo, myapp, fastapp)" "$(jq -r '.Statement[]|select(.Sid=="DenyUnlessThePolicyMeasurementMatches").Condition.StringNotEqualsIgnoreCase["kms:RecipientAttestation:PCR17"]|length' <<<"$KP")" 3
# new image -> new PCR17 for the app only
old=$(jq -r '.Statement[]|select(.Sid=="AttestedDecryptMyapp").Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR17"]' <<<"$KP")
out=$(run --app myapp --image $REG/tst-app:v2 --secret db="$W/dbpw" --env LOG_LEVEL=info --no-apply --out "$W/myapp3.yaml"); rc=$?
KP=$(python3 -c "import json; w=json.load(open('$LP_WORLD')); print(json.dumps(list(w['keys'].values())[0]['policy']))")
new=$(jq -r '.Statement[]|select(.Sid=="AttestedDecryptMyapp").Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR17"]' <<<"$KP")
[ "$new" != "$old" ] && pass "new image: the app's PCR17 changed" || bad "new image: PCR17 unchanged"
ok_eq "...and the old measurement left the deny list" "$(grep -c "$old" <<<"$KP")" 0
ok_eq "...the demo's statement is untouched" "$(jq -r '.Statement[]|select(.Sid=="AttestedDecryptDemo").Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR17"]' <<<"$KP")" "$(grep '^PCR17=' "$LP_STATE_DIR/state.env" | cut -d= -f2)"
# a policy that is not the gate is refused before it is written
python3 - <<PY
import json; w=json.load(open("$LP_WORLD")); k=list(w['keys'].values())[0]
k['policy']['Statement']=[s for s in k['policy']['Statement'] if s.get('Sid')!='DenyUnlessTheAttestationComesFromAnEKSSandbox']; json.dump(w,open("$LP_WORLD",'w'))
PY
out=$(run --app myapp --image $REG/tst-app:v1 --no-apply --out "$W/x.yaml"); rc=$?
ok_eq "a live key policy without a Deny is refused" "$rc" 1; ok_has "...with the reason" "$out" "not the attestation gate"
t_summary
