#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# tests/lp-health-selftest.sh - offline test of lp/biz/node-health.sh against the fake aws / kubectl (tests/stub), on top of a full lp/10-deploy.sh run
# and one onboarded app: the healthy picture (RESULT: OK), every FAIL / WARN rule one by one, the read-only guarantee (no write call to AWS or the
# cluster), no secret / account id in the output, option handling.
set -u
source "$(dirname "$0")/lib-test.sh"; need_jmespath
source "$TROOT/lp/lib-lp.sh"
DEPLOY="$TROOT/lp/10-deploy.sh"; ONB="$TROOT/lp/biz/onboard.sh"; NH="$TROOT/lp/biz/node-health.sh"
new_world tst
bash "$DEPLOY" >/dev/null 2>&1 || { echo "setup: the deploy failed"; exit 1; }
REG=123456789012.dkr.ecr.ap-northeast-1.amazonaws.com
python3 - <<PY
import json; w=json.load(open("$LP_WORLD")); w['repos']['tst-app']={'tags':{'Project':'tst'},'blobs':[],'images':{'v1':{'manifest':{},'digest':'sha256:'+'1'*64}}}; json.dump(w,open("$LP_WORLD",'w'))
PY
echo 's3cr3t-value-of-the-db-password' > "$W/dbpw"
bash "$ONB" --app myapp --image "$REG/tst-app:v1" --secret db="$W/dbpw" --out "$W/myapp.yaml" >/dev/null 2>&1 || { echo "setup: onboard failed"; exit 1; }
K="$LP_WORLD.k"
AMI=$(sed -n 's/^AMI_ID=//p' "$LP_STATE_DIR/state.env" | head -n 1)
# the world around the deploy: one node (Ready, sandbox capacity 20) backed by an instance with the recorded AMI
node_json() {   # node_json <ready True|False> <kernel> <capacity> <ami-instance>
  jq -n --arg ready "$1" --arg kern "$2" --arg cap "$3" '{items: [{metadata: {name: "sbx-node-1", labels: {"eks.amazonaws.com/nitro-sandbox": "true", "eks.amazonaws.com/nodegroup": "tst-sbx", "node.kubernetes.io/instance-type": "m6i.xlarge"}},
    spec: {providerID: "aws:///ap-northeast-1a/i-0abc123", taints: [{key: "dedicated", value: "sandbox", effect: "NoSchedule"}]},
    status: {conditions: [{type: "Ready", status: $ready}, {type: "MemoryPressure", status: "False"}], capacity: {"eks.amazonaws.com/nitro-sandbox": $cap, cpu: "4"}, allocatable: {"eks.amazonaws.com/nitro-sandbox": $cap, cpu: "3920m"},
      nodeInfo: {kubeletVersion: "v1.36.5-eks-6e7947a", containerRuntimeVersion: "containerd://2.3.7", kernelVersion: $kern}}}]}' > "$K/nodes.json"
}
set_instance() {   # set_instance <ami> <enclave true|false>
  python3 - <<PY
import json; w=json.load(open("$LP_WORLD")); w.setdefault('instances',{})['i-0abc123']={'State':{'Name':'running'},'tags':{'Project':'tst'},'ImageId':"$1",'EnclaveOptions':{'Enabled':$([ "$2" = true ] && echo True || echo False)}}; json.dump(w,open("$LP_WORLD",'w'))
PY
}
healthy() { node_json True 6.18.56-125.164.amzn2023.x86_64 20; set_instance "$AMI" true; }
run() { bash "$NH" "$@" 2>&1; }
healthy; mkdir -p "$K"
# a Pending pod / Failed pod / confidential pod without policy are added per test as pod-<name>.json
podfile() {   # podfile <name> <runtimeClass> <phase> [json-patch for the whole object]
  jq -n --arg n "$1" --arg rc "$2" --arg ph "$3" '{kind: "Pod", metadata: {name: $n, namespace: "tst-demo", annotations: {}}, spec: {runtimeClassName: $rc, containers: [{name: "main", image: "x/y@sha256:aaaa", resources: {requests: {cpu: "1"}}}]}, _phase: $ph, _log: "app started"}' > "$K/pod-$1.json"
}

# ---- usage
out=$(run --bogus); rc=$?; ok_eq "unknown option -> rc 2" "$rc" 2; ok_has "...prints the usage" "$out" "usage|node-health"
out=$(run --max-pods x); ok_has "--max-pods must be a number" "$out" "max-pods"
out=$(run --namespace Bad_NS); ok_has "--namespace is validated" "$out" "not a namespace name"

# ---- the healthy picture; and it is read-only
: > "$LP_WORLD.calls"; : > "$LP_WORLD.kcalls"
out=$(run); rc=$?
ok_eq "healthy: rc 0" "$rc" 0
ok_has "healthy: last line RESULT: OK" "$(tail -n 1 <<<"$out")" "^RESULT: OK"
ok_no "healthy: no [FAIL]" "$out" "^\[FAIL\]"
ok_has "section 1 cluster" "$out" "cluster testclu: ACTIVE"
ok_has "node group ACTIVE" "$out" "node group tst-sbx: ACTIVE"
ok_has "launch template has EnclaveOptions" "$out" "EnclaveOptions enabled"
ok_has "launch template AMI = .state" "$out" "the AMI of the node group launch template = the AMI recorded in .state \(${AMI}\)"
ok_has "AMI available + traceable tags" "$out" "source tags: bundle .*Firecracker v1.18.0"
ok_has "AMI bundle tag = .state" "$out" "the bundle tag of the AMI = .state"
ok_has "node Ready" "$out" "node sbx-node-1 Ready"
ok_has "kernel check" "$out" "kernel 6.18.56-125.164.amzn2023.x86_64"
ok_has "extended resource present" "$out" "extended resource eks.amazonaws.com/nitro-sandbox: capacity 20, allocatable 20"
ok_has "free slots counted from the visible pods" "$out" "at most [0-9]+ free"
ok_has "node instance AMI = recorded AMI" "$out" "the instance of node sbx-node-1 uses AMI $AMI = the AMI recorded in .state"
ok_has "RuntimeClasses" "$out" "RuntimeClass confidential-sandbox"
ok_has "Pod Identity Agent" "$out" "Pod Identity Agent: 1/1 ready"
ok_has "confidential pod: policy annotation present" "$out" "pod tst-demo/myapp.*policy annotation present"
ok_has "confidential pod: last log line" "$out" "last log line: app started"
ok_has "rate annotations listed" "$out" "rate-limit annotations: .*log-bandwidth=2M"
ok_has "key policy is the gate" "$out" "the key policy is the attestation gate"
ok_has "approved measurements counted (demo + myapp)" "$out" "2 approved measurements"
ok_has "AttestedDecrypt statements listed" "$out" "AttestedDecryptMyapp: tst-pod-myapp"
ok_has "pod role has no identity policy" "$out" "role tst-pod-myapp has no identity policy"
ok_has "summary line" "$out" "summary: OK [0-9]+, WARN [0-9]+, FAIL 0"
ok_eq "read-only: no write call to AWS" "$(grep -cE ' (create|put|delete|update|run|start|stop|terminate|attach|detach|tag|untag|register|deregister|schedule|disable|enable|encrypt|decrypt|reencrypt|associate|send)-' "$LP_WORLD.calls")" 0
ok_eq "read-only: no write call to the cluster" "$(grep -cE '^(apply|create|delete|patch|replace|label|annotate|scale|cordon|uncordon|drain|taint|exec|edit|set|run|expose|rollout) ' "$LP_WORLD.kcalls")" 0
ok_eq "read-only: aws calls are get/describe/list only" "$(grep -vcE '^(sts get-caller-identity|eks (describe|update-kubeconfig)|ec2 describe|kms (describe|get)|iam (get|list)|ssm get)' "$LP_WORLD.calls")" 0
pt=$(cat "$W/dbpw"); ok_no "no secret value in the output" "$out" "$pt"
ok_no "no account id in the output" "$out" "123456789012"
ok_no "no key/secret ciphertext in the output" "$out" "CiphertextBlob|ciphertext\":"

# ---- node problems
node_json False 6.18.56-125.164.amzn2023.x86_64 20; out=$(run); rc=$?
ok_eq "node NotReady -> rc 1" "$rc" 1; ok_has "...says so" "$out" "\[FAIL\] node sbx-node-1 is not Ready"; ok_has "...RESULT: FAIL" "$(tail -n 1 <<<"$out")" "^RESULT: FAIL"
node_json True 6.18.56-125.164.amzn2023.x86_64 0; out=$(run); rc=$?
ok_eq "no sandbox capacity -> rc 1" "$rc" 1; ok_has "...says so" "$out" "\[FAIL\] extended resource eks.amazonaws.com/nitro-sandbox capacity 0"
node_json True 6.17.2-1.amzn2023.x86_64 20; out=$(run); rc=$?
ok_eq "kernel older than 6.18.51 -> rc 1" "$rc" 1; ok_has "...says so" "$out" "\[FAIL\] kernel 6.17.2.* is older than 6.18.51"
healthy; set_instance ami-0fffff true; out=$(run); rc=$?
ok_eq "node on another AMI -> WARN only" "$rc" 0; ok_has "...names both AMIs" "$out" "\[WARN\] the instance of node sbx-node-1 uses AMI ami-0fffff, .state records $AMI"
set_instance "$AMI" false; out=$(run); rc=$?
ok_eq "instance without EnclaveOptions -> rc 1" "$rc" 1; ok_has "...says so" "$out" "\[FAIL\] the instance of node sbx-node-1 has no EnclaveOptions enabled"
healthy
echo '{"items":[]}' > "$K/nodes.json"
python3 - <<PY
import json; w=json.load(open("$LP_WORLD")); w['nodegroups']['tst-sbx']['scalingConfig']['desiredSize']=0; json.dump(w,open("$LP_WORLD",'w'))
PY
out=$(run); rc=$?
ok_eq "node group scaled to 0, no node -> rc 0" "$rc" 0; ok_has "...WARN, not FAIL" "$out" "\[WARN\] no sandbox node: desired of node group tst-sbx is 0"
python3 - <<PY
import json; w=json.load(open("$LP_WORLD")); w['nodegroups']['tst-sbx']['scalingConfig']['desiredSize']=1; json.dump(w,open("$LP_WORLD",'w'))
PY
out=$(run); rc=$?
ok_eq "desired 1 but no node -> rc 1" "$rc" 1; ok_has "...says so" "$out" "\[FAIL\] node group desired=1, but the cluster has no node with"
python3 - <<'PY' > "$K/nodes.json"
import json; print(json.dumps({'items':[{'metadata':{'name':'plain-1','labels':{'eks.amazonaws.com/nodegroup':'tst-sbx'}},'spec':{},'status':{'conditions':[{'type':'Ready','status':'True'}],'capacity':{},'allocatable':{},'nodeInfo':{}}}]}))
PY
out=$(run); rc=$?
ok_eq "node of the group without the sandbox label -> rc 1" "$rc" 1; ok_has "...says so" "$out" "\[FAIL\] node plain-1 belongs to node group tst-sbx but has no label"
healthy

# ---- node group / AMI traceability
python3 - <<PY
import json; w=json.load(open("$LP_WORLD")); w['nodegroups']['tst-sbx']['health']={'issues':[{'code':'AccessDenied','message':'cannot assume'}]}; json.dump(w,open("$LP_WORLD",'w'))
PY
out=$(run); rc=$?; ok_eq "node group health issue -> rc 1" "$rc" 1; ok_has "...shown" "$out" "\[FAIL\] node group health issues: AccessDenied"
python3 - <<PY
import json; w=json.load(open("$LP_WORLD")); w['nodegroups']['tst-sbx']['health']={'issues':[]}; im=w['images']["$AMI"]; im['tags'].pop('SbxBundle',None); json.dump(w,open("$LP_WORLD",'w'))
PY
out=$(run); rc=$?; ok_eq "AMI without the bundle tag -> WARN only" "$rc" 0; ok_has "...says so" "$out" "\[WARN\] the AMI has no SbxBundle / SbxFirecracker tag"
python3 - <<PY
import json; w=json.load(open("$LP_WORLD")); w['images']["$AMI"]['tags']['SbxBundle']='1.36.9_2099-01-01'; json.dump(w,open("$LP_WORLD",'w'))
PY
out=$(run); ok_has "bundle tag differs from .state -> WARN" "$out" "\[WARN\] the bundle tag of the AMI 1.36.9_2099-01-01 differs from"
python3 - <<PY
import json; w=json.load(open("$LP_WORLD")); w['images']["$AMI"]['State']='failed'; json.dump(w,open("$LP_WORLD",'w'))
PY
out=$(run); rc=$?; ok_eq "AMI not available -> rc 1" "$rc" 1
python3 - <<PY
import json; w=json.load(open("$LP_WORLD")); w['images']["$AMI"]['State']='available'; w['images']["$AMI"]['tags']['SbxBundle']=open("$LP_STATE_DIR/state.env").read().split('AMI_BUNDLE=')[1].split('\n')[0]; json.dump(w,open("$LP_WORLD",'w'))
PY
out=$(LP_FAIL="eks describe-nodegroup=ResourceNotFoundException" run); rc=$?
ok_eq "node group missing -> rc 1" "$rc" 1; ok_has "...says so" "$out" "\[FAIL\] node group tst-sbx does not exist"
out=$(LP_FAIL="eks describe-nodegroup" run); rc=$?
ok_eq "AccessDenied on the node group is a WARN" "$rc" 0; ok_has "...says so" "$out" "\[WARN\] cannot read node group"

# ---- RuntimeClass / API
out=$(KC_NO_RC=1 run); rc=$?; ok_eq "RuntimeClass missing -> rc 1" "$rc" 1; ok_has "...hint to the administrator" "$out" "cluster-prepare.sh"
echo '{"metadata":{"name":"confidential-sandbox"},"handler":"other","overhead":{"podFixed":{}},"scheduling":{"nodeSelector":{}}}' > "$K/rc-confidential-sandbox.json"
out=$(run); ok_has "RuntimeClass drift -> WARN" "$out" "\[WARN\] RuntimeClass confidential-sandbox differs from infra/manifests/runtimeclasses.yaml"
rm -f "$K/rc-confidential-sandbox.json"
echo '{"status":{"desiredNumberScheduled":2,"numberReady":1}}' > "$K/ds-eks-pod-identity-agent.json"
out=$(run); rc=$?; ok_eq "Pod Identity agent not ready -> rc 1" "$rc" 1; ok_has "...says so" "$out" "Pod Identity Agent has only 1/2 ready"
rm -f "$K/ds-eks-pod-identity-agent.json"
out=$(KC_NO_API=1 run); rc=$?; ok_eq "API unreachable -> rc 1" "$rc" 1; ok_has "...network hint" "$out" "the cluster security group must allow the security group of the ops machine"

# ---- pods
podfile stuck isolated-sandbox Pending
jq '.status = {phase: "Pending", conditions: [{type: "PodScheduled", status: "False", message: "0/1 nodes are available: 1 Insufficient eks.amazonaws.com/nitro-sandbox."}]} | .metadata.creationTimestamp = "2026-11-10T00:00:00Z"' "$K/pod-stuck.json" > "$K/p.json"; mv "$K/p.json" "$K/pod-stuck.json"
out=$(run); rc=$?
ok_eq "Pending for a long time -> rc 1" "$rc" 1; ok_has "...with the reason and the hint" "$out" "\[FAIL\] pod tst-demo/stuck.*Pending for more than 10 minutes.*Insufficient eks.amazonaws.com/nitro-sandbox.*no free sandbox slot"
jq '.metadata.creationTimestamp = (now - 30 | strftime("%Y-%m-%dT%H:%M:%SZ"))' "$K/pod-stuck.json" > "$K/p.json"; mv "$K/p.json" "$K/pod-stuck.json"
out=$(run); rc=$?; ok_eq "a young Pending pod is a WARN" "$rc" 0; ok_has "...says so" "$out" "\[WARN\] pod tst-demo/stuck.*Pending: "
jq '.status = {phase: "Pending", conditions: [{type: "PodScheduled", status: "False", message: "0/1 nodes are available: 1 node(s) didn'"'"'t match Pod'"'"'s node affinity/selector."}]}' "$K/pod-stuck.json" > "$K/p.json"; mv "$K/p.json" "$K/pod-stuck.json"
out=$(run); ok_has "no sandbox node -> hint" "$out" "no usable node with eks.amazonaws.com/nitro-sandbox=true"
jq '.status = {phase: "Pending", containerStatuses: [{state: {waiting: {reason: "ImagePullBackOff", message: "pull access denied"}}}]}' "$K/pod-stuck.json" > "$K/p.json"; mv "$K/p.json" "$K/pod-stuck.json"
out=$(run); ok_has "ImagePullBackOff -> ECR hint" "$out" "ImagePullBackOff.*ECR repository name"
rm -f "$K/pod-stuck.json"
podfile bad confidential-sandbox Failed
jq '.status = {phase: "Failed", containerStatuses: [{state: {terminated: {exitCode: 1, reason: "Error", message: "attested-secret-error: An error occurred (AccessDeniedException) when calling the Decrypt operation: User: arn:aws:sts::123456789012:assumed-role/tst-pod-bad/eks-x is not authorized to perform: kms:Decrypt"}}}]} | .metadata.annotations["sandbox.amazonaws.com/policy"] = "QUJD"' "$K/pod-bad.json" > "$K/p.json"; mv "$K/p.json" "$K/pod-bad.json"
out=$(run); rc=$?
ok_eq "Failed pod -> rc 1" "$rc" 1; ok_has "...with the PCR17 hint" "$out" "\[FAIL\] pod tst-demo/bad.*Failed.*measurement \(PCR17\) of the pod is not in the key policy"
ok_no "...the account id of the error message is redacted" "$out" "123456789012"
out=$(run --no-logs); ok_no "--no-logs: the termination message is not shown" "$out" "attested-secret-error"
rm -f "$K/pod-bad.json"
podfile nopol confidential-sandbox Running
out=$(run); rc=$?; ok_eq "confidential pod without the policy annotation -> rc 1" "$rc" 1; ok_has "...says so" "$out" "\[FAIL\] pod tst-demo/nopol.* is confidential-sandbox, but has no sandbox.amazonaws.com/policy annotation"
rm -f "$K/pod-nopol.json"
podfile noreq isolated-sandbox Running; jq 'del(.spec.containers[0].resources)' "$K/pod-noreq.json" > "$K/p.json"; mv "$K/p.json" "$K/pod-noreq.json"
out=$(run); ok_has "pod without requests -> WARN" "$out" "\[WARN\] pod tst-demo/noreq.* has no CPU requests"
rm -f "$K/pod-noreq.json"
podfile tagged confidential-sandbox Running; jq '.spec.containers[0].image = "x/y:v1" | .metadata.annotations["sandbox.amazonaws.com/policy"] = "QUJD"' "$K/pod-tagged.json" > "$K/p.json"; mv "$K/p.json" "$K/pod-tagged.json"
out=$(run); ok_has "image without a digest -> WARN" "$out" "\[WARN\] the image of pod tst-demo/tagged.* is not pinned by digest: x/y:v1"
ok_has "annotation differs from .state -> not an error" "$out" "pod tst-demo/tagged.*: policy annotation present"
rm -f "$K/pod-tagged.json"
echo 'DIFFERENT' > "$LP_STATE_DIR/policy-app-myapp.b64"; out=$(run); ok_has "pod annotation differs from the last generated policy -> WARN" "$out" "\[WARN\] pod tst-demo/myapp.*different from the one generated last"
python3 - <<PY > "$LP_STATE_DIR/policy-app-myapp.b64"
import json; print(json.load(open("$K/pod-myapp.json"))['metadata']['annotations']['sandbox.amazonaws.com/policy'])
PY
out=$(run); ok_has "...equal again -> OK" "$out" "equal to the one generated last"
out=$(run --no-logs); ok_no "--no-logs: no log line" "$out" "last log line"
for i in 1 2 3; do podfile "old$i" isolated-sandbox Succeeded; done
out=$(run --max-pods 2); ok_has "--max-pods limits the list" "$out" "showing only the most recent 2"
out=$(run --namespace tst-other); ok_no "--namespace: only that namespace is scanned" "$out" "pod tst-demo/"
rm -f "$K"/pod-old*.json

# ---- key policy
python3 - <<PY
import json; w=json.load(open("$LP_WORLD")); k=list(w['keys'].values())[0]
k['policy']['Statement']=[s for s in k['policy']['Statement'] if s.get('Sid')!='DenyUnlessTheAttestationComesFromAnEKSSandbox']; json.dump(w,open("$LP_WORLD",'w'))
PY
out=$(run); rc=$?; ok_eq "key policy without a Deny -> rc 1" "$rc" 1; ok_has "...says so" "$out" "\[FAIL\] the key policy is not the attestation gate"
out=$(LP_FAIL="kms get-key-policy" run); rc=$?; ok_eq "no permission to read the key policy -> WARN only" "$rc" 0
ok_has "...says so" "$out" "\[WARN\] no permission to read the key policy"
out=$(LP_FAIL="kms describe-key=NotFoundException" run); ok_has "key not found -> WARN with the --key hint" "$out" "\[WARN\] KMS key .* not found"

# ---- the script itself contains no write verb
ok_eq "static: no aws write verb in node-health.sh (update-kubeconfig only writes the local kubeconfig)" "$(grep -vE '^[[:space:]]*#|update-kubeconfig' "$NH" | grep -cE 'aws [a-z0-9-]+ (create|put|delete|update|run|start|stop|terminate|attach|detach|tag|untag|register|deregister|schedule|encrypt|decrypt|associate|send|modify)-')" 0
ok_eq "static: no kubectl write verb in node-health.sh" "$(grep -vE '^[[:space:]]*#' "$NH" | grep -cE '(kubectl|[[:space:]]k) (apply|create|delete|patch|replace|label|annotate|scale|cordon|uncordon|drain|taint|exec|edit|set|run|expose|rollout|port-forward|cp) ')" 0
t_summary
