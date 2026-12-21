#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# tests/lp-deploy-selftest.sh - offline test of lp/10-deploy.sh against a FAKE aws / kubectl / build host (tests/stub): dry run on an empty
# world (every step CREATE, nothing changed), a full run (steps in order, demo PASS), the second run (everything SKIP, no write call),
# resume after a failure, FIX decisions (new Firecracker version -> new AMI; new image digest -> new PCR17), --only / --from, unknown lp.env variable.
set -u
source "$(dirname "$0")/lib-test.sh"; need_jmespath
source "$TROOT/lp/lib-lp.sh"
DEPLOY="$TROOT/lp/10-deploy.sh"
new_world tst
WRITES='(create-|put-|attach-|add-role|run-instances|start-instances|stop-instances|update-nodegroup|update-assume|update-secret|encrypt|initiate-layer|upload-layer|complete-layer|tag-resource)'

# ---- 1. dry run on an empty world
out=$(bash "$DEPLOY" --dry-run 2>&1); rc=$?
ok_eq "dry-run rc (pod-identity namespace is created by the administrator, here it exists)" "$rc" 0
for s in ecr-repo vendor builder ami node-role nodegroup kms-key secret pod-role demo-image policy demo-run; do ok_has "dry-run: CREATE $s" "$out" "^CREATE $s "; done
ok_has "dry-run: runtimeclass-check SKIP (exists)" "$out" "^SKIP runtimeclass-check"
ok_has "dry-run: pod-identity CREATE" "$out" "^CREATE pod-identity "
ok_has "dry-run: stop-builder SKIP (no build host)" "$out" "^SKIP stop-builder"
ok_no "dry-run made no write call" "$(calls)" " $WRITES"
ok_eq "dry-run wrote no state" "$(find "$LP_STATE_DIR" -name 'state.env' | wc -l | tr -d ' ')" 0

# ---- 2. unknown variable, bad values
cp "$LP_ENV" "$W/lp.env.bak"; echo 'SHEME=b' >> "$LP_ENV"
out=$(bash "$DEPLOY" --dry-run 2>&1); rc=$?; ok_eq "unknown lp.env variable is fatal" "$rc" 1; ok_has "...and says which" "$out" "unknown variable.*SHEME"
cp "$W/lp.env.bak" "$LP_ENV"
out=$(bash "$DEPLOY" --only nosuchstep 2>&1); rc=$?; ok_eq "unknown step" "$rc" 2

# ---- 3. missing vendor file in a real run: instructions, nothing created
mv "$W/vendor/firecracker-v1.18.0-x86_64.tgz" "$W/fc.bak"
out=$(bash "$DEPLOY" --only vendor 2>&1); rc=$?
ok_eq "missing Firecracker tarball stops the vendor step" "$rc" 1; ok_has "...with the download instructions" "$out" "Download these two files manually"
mv "$W/fc.bak" "$W/vendor/firecracker-v1.18.0-x86_64.tgz"

# ---- 4. full run
: > "$LP_WORLD.calls"
out=$(bash "$DEPLOY" 2>&1); rc=$?
ok_eq "full run rc" "$rc" 0
order=$(grep -E '^DONE ' <<<"$out" | awk '{print $2}' | tr '\n' ' ')
ok_eq "steps done in order" "$order" "ecr-repo vendor builder ami node-role nodegroup kms-key secret pod-role pod-identity demo-image policy demo-run stop-builder "
ok_has "demo: approved PASS" "$out" "^PASS demo-run approved"
ok_has "demo: changed PASS" "$out" "^PASS demo-run changed"
ok_has "demo: control PASS" "$out" "^PASS demo-run control"
ok_has "AMI recorded with bundle + firecracker" "$(cat "$LP_STATE_DIR/state.env")" "AMI_BUNDLE=1.36.5_2026-11-06"
ok_has "AMI tags carry bundle/firecracker/sha" "$(python3 -c "import json;print(json.load(open('$LP_WORLD'))['images'])")" "SbxFirecracker.*v1.18.0"
ok_has "builder was created with EnclaveOptions" "$(calls)" "run-instances .*--enclave-options"
ok_has "vendor artifact pushed through the ECR layer API" "$(calls)" "ecr upload-layer-part"
ok_no "no S3 call at all" "$(calls)" "^s3 "
st=$(cat "$LP_STATE_DIR/state.env")
ok_has "PCR17 recorded (96 hex)" "$st" "^PCR17=[0-9a-f]{96}"
KP=$(python3 - <<PY
import json; w=json.load(open("$LP_WORLD")); k=list(w['keys'].values())[0]; print(json.dumps(k['policy']))
PY
)
ok_has "key policy: AttestedDecryptDemo with the pod role" "$KP" "AttestedDecryptDemo.*role/tst-pod-demo"
ok_eq "key policy: both explicit Denies kept" "$(jq '[.Statement[] | select(.Effect=="Deny")] | length' <<<"$KP")" 2
ok_eq "pod role has no identity policies" "$(python3 -c "import json;r=json.load(open('$LP_WORLD'))['roles']['tst-pod-demo'];print(len(r['inline'])+len(r['attached']))")" 0
ok_eq "pod role has the boundary" "$(python3 -c "import json;print(json.load(open('$LP_WORLD'))['roles']['tst-pod-demo']['boundary'])")" "arn:aws:iam::123456789012:policy/tst-boundary"
ok_eq "node group labels/taints from lp.env" "$(python3 -c "import json;n=json.load(open('$LP_WORLD'))['nodegroups']['tst-sbx'];print(n['labels'],n['taints'][0]['effect'])")" "{'role': 'sandbox'} NO_SCHEDULE"
pt=$(head -n 1 "$LP_WORLD.plain"); ok_eq "the demo secret was 64 characters" "${#pt}" 64
ok_no "the secret value is not in the deploy output" "$out" "$pt"
ok_eq "the secret value is nowhere in the state directory" "$(grep -rl -- "$pt" "$LP_STATE_DIR" 2>/dev/null | wc -l | tr -d ' ')" 0
ok_eq "the secret value is not in any aws call line" "$(grep -c -- "$pt" "$LP_WORLD.calls")" 0
ok_has "builder stopped at the end" "$(python3 -c "import json;print([i['State']['Name'] for i in json.load(open('$LP_WORLD'))['instances'].values()])")" "stopped"

# ---- 5. second run: everything SKIP, no write
: > "$LP_WORLD.calls"
out=$(bash "$DEPLOY" 2>&1); rc=$?
ok_eq "second run rc" "$rc" 0
ok_eq "second run: no CREATE/FIX/RESUME" "$(grep -cE '^(CREATE|FIX|RESUME|MISSING) ' <<<"$out")" 0
ok_eq "second run: 15 SKIP lines" "$(grep -cE '^SKIP ' <<<"$out")" 15
ok_no "second run made no write call" "$(calls)" " $WRITES"

# ---- 6. FIX: a new image (digest) -> new PCR17 -> key policy update; the old PCR17 leaves the deny list
old=$(grep '^PCR17=' "$LP_STATE_DIR/state.env" | cut -d= -f2)
python3 - <<PY
import json; w=json.load(open("$LP_WORLD")); r=w['repos']['tst-demo']['images']
for t in list(r):
    if t.startswith('v1-'): r[t]['digest']='sha256:'+'9'*64
json.dump(w,open("$LP_WORLD",'w'))
PY
sed -i.bak '/^IMAGE_DIGEST=/d' "$LP_STATE_DIR/state.env"; rm -f "$LP_STATE_DIR/state.env.bak"
out=$(bash "$DEPLOY" --dry-run --from demo-image 2>&1)
ok_has "new digest: demo-image FIX (digest not recorded)" "$out" "^FIX demo-image"
out=$(bash "$DEPLOY" --from demo-image 2>&1); rc=$?; ok_eq "re-run after the image change rc" "$rc" 0
new=$(grep '^PCR17=' "$LP_STATE_DIR/state.env" | cut -d= -f2)
[ "$new" != "$old" ] && pass "PCR17 changed with the image digest" || bad "PCR17 did not change"
KP=$(python3 -c "import json; w=json.load(open('$LP_WORLD')); print(json.dumps(list(w['keys'].values())[0]['policy']))")
ok_has "key policy carries the new PCR17" "$KP" "$new"
ok_eq "the old PCR17 is out of the deny list" "$(grep -c "$old" <<<"$KP")" 0
ok_eq "still exactly one AttestedDecrypt statement and 2 Denies" "$(jq '[.Statement[] | select((.Sid|startswith("AttestedDecrypt")) or .Effect=="Deny")] | length' <<<"$KP")" 3

# ---- 7. FIX: a new Firecracker version asks for a new AMI (and the node group is rolled)
sed -i.bak 's/^FIRECRACKER_VERSION=.*//' "$LP_ENV"; echo 'FIRECRACKER_VERSION=v1.19.0' >> "$LP_ENV"; rm -f "$LP_ENV.bak"
cp "$W/vendor/firecracker-v1.18.0-x86_64.tgz" "$W/vendor/firecracker-v1.19.0-x86_64.tgz"; echo "$(lp_sha256 "$W/vendor/firecracker-v1.19.0-x86_64.tgz")  x" > "$W/vendor/firecracker-v1.19.0-x86_64.tgz.sha256.txt"
out=$(bash "$DEPLOY" --dry-run 2>&1)
ok_has "new Firecracker version: ami CREATE" "$out" "^CREATE ami .*Firecracker.*v1.19.0"
ok_has "vendor CREATE for the new tarball" "$out" "^CREATE vendor .*v1.19.0"
out=$(bash "$DEPLOY" --only vendor 2>&1); ok_has "vendor pushes the new artifact" "$out" "^DONE vendor"
out=$(bash "$DEPLOY" --only ami 2>&1); rc=$?; ok_eq "ami rebuild rc" "$rc" 0
ok_eq "two AMIs now, tagged with their Firecracker versions" "$(python3 -c "import json;print(sorted(i['tags']['SbxFirecracker'] for i in json.load(open('$LP_WORLD'))['images'].values()))")" "['v1.18.0', 'v1.19.0']"
out=$(bash "$DEPLOY" --dry-run --only nodegroup 2>&1); ok_has "node group FIX: new AMI -> new launch template version" "$out" "^FIX nodegroup .*update-nodegroup-version"
out=$(bash "$DEPLOY" --only nodegroup 2>&1); rc=$?; ok_eq "node group roll rc" "$rc" 0
ok_has "launch template got version 2" "$(calls)" "create-launch-template-version"

# ---- 8. resume: a failure in the middle, then the same command finishes
new_world tst2
bash "$DEPLOY" --only ecr-repo >/dev/null 2>&1; bash "$DEPLOY" --only vendor >/dev/null 2>&1; bash "$DEPLOY" --only builder >/dev/null 2>&1
LP_SSM_FAIL="ami.sh fetch-fc" bash "$DEPLOY" --only ami > "$W/o.txt" 2>&1; rc=$?
ok_eq "ami fails when the build host fails" "$rc" 1
ok_no "no half AMI was recorded" "$(cat "$LP_STATE_DIR/state.env")" "^AMI_ID="
out=$(bash "$DEPLOY" --only ami 2>&1); rc=$?; ok_eq "ami resumes and finishes" "$rc" 0; ok_has "AMI recorded after the resume" "$(cat "$LP_STATE_DIR/state.env")" "^AMI_ID="
# a dying kms-key step: AccessDenied that does not go away is an error, not "absent"
out=$(LP_FAIL="kms describe-key=AccessDenied" bash "$DEPLOY" --only kms-key 2>&1); rc=$?
ok_eq "AccessDenied on describe-key stops the step (not taken as absent)" "$rc" 1
# --from / --only
out=$(bash "$DEPLOY" --dry-run --from secret 2>&1); ok_eq "--from secret starts at secret" "$(head -n 2 <<<"$out" | tail -n 1 | awk '{print $2}')" "secret"
out=$(bash "$DEPLOY" --dry-run --only kms-key 2>&1); ok_eq "--only kms-key prints one step" "$(grep -cE '^(SKIP|CREATE|FIX|RESUME|MISSING) ' <<<"$out")" 1
# namespace missing: MISSING with the administrator's command
new_world tst3
out=$(KC_NO_NS=1 bash "$DEPLOY" --dry-run 2>&1); rc=$?; ok_has "missing namespace is reported as an administrator task" "$out" "^MISSING pod-identity .*cluster-prepare.sh"; ok_eq "dry-run exit 1 while a prerequisite is missing" "$rc" 1
out=$(KC_NO_RC=1 bash "$DEPLOY" --dry-run --only runtimeclass-check 2>&1); ok_has "missing RuntimeClass is reported as an administrator task" "$out" "^MISSING runtimeclass-check"
# demo outcomes: the control pod that is NOT refused is a FAIL
new_world tst4
KC_CONTROL=norefusal bash "$DEPLOY" > "$W/o.txt" 2>&1; rc=$?
ok_eq "a control pod that is not refused fails the deploy" "$rc" 1; ok_has "...as FAIL control" "$(cat "$W/o.txt")" "^FAIL demo-run control"
# 90-cleanup (static; live findings): the instance profile is probed for the build host role only (GetInstanceProfile on node / pod role names is denied),
# and the launch-template delete is not swallowed by >/dev/null (a dry run must list it)
check "cleanup probes the instance profile only for the builder role" grep -q '\[ "\$r" != "\$PREFIX-builder-role" \] || q ipn aws iam get-instance-profile' "$TROOT/lp/90-cleanup.sh"
check "cleanup shows the launch-template delete" bash -c "! grep -q 'delete-launch-template.*>/dev/null' '$TROOT/lp/90-cleanup.sh'"
check "cleanup deletes the node role's access entry by principal (EKS creates it untagged)" grep -q "accessEntry.principalArn" "$TROOT/lp/90-cleanup.sh"
t_summary
