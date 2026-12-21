#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# lp/10-deploy.sh - idempotent, resumable deployment of Nitro Sandboxes on an existing EKS cluster, run on the ops machine with ONLY
# the <PREFIX>-ops policies (no administrator rights; the administrator ran lp/admin/apply-policies.sh and lp/admin/cluster-prepare.sh once).
#   lp/10-deploy.sh [--dry-run] [--from <step>] [--only <step>]
#   --dry-run      probe every step with read-only calls and print the plan (SKIP / CREATE / FIX / RESUME); changes nothing
#   --from <step>  start at <step> (earlier steps are not looked at)
#   --only <step>  run just that step
# Steps, in order (docs/design.md):
#   ecr-repo            ECR repository <P>-demo (immutable tags)
#   vendor              lp/vendor/firecracker-<ver>-<arch>.tgz -> sha256 check -> OCI artifact vendor-firecracker-<ver>-<arch> in <P>-demo
#                       (FIRECRACKER_SOURCE=github: SKIP)
#   builder             role <P>-builder-role (boundary) + inline policy + instance profile + security group + build host, SSM Online
#   ami                 on the build host: bundle date discovered, Firecracker from ECR, the AWS install script, reboot, verify, clean,
#                       create-image <P>-sandbox-<time> (tags: bundle, firecracker, sha256s)
#   node-role           <P>-node-role (boundary) + the three AWS managed node policies
#   nodegroup           launch template (AMI, EnclaveOptions) + managed node group; wait ACTIVE and the nitro-sandbox capacity
#   runtimeclass-check  isolated-sandbox and confidential-sandbox RuntimeClasses exist (the administrator creates them)
#   kms-key             KMS key alias/<P>-sbx, born with a policy that denies every decrypt
#   secret              random demo secret -> kms:Encrypt -> ciphertext envelope in Secrets Manager <P>/demo
#   pod-role            <P>-pod-demo (boundary, NO identity policies, Pod Identity trust)
#   pod-identity        ServiceAccount + Pod Identity association; the secret's resource policy grants the role GetSecretValue
#   demo-image          docker build + push of the demo image ON THE BUILD HOST (build host role)
#   policy              genpolicy ON THE BUILD HOST -> Cedar policy + predicted PCR17 -> key policy updated (read-modify-write)
#   demo-run            approved pod (Succeeded) / changed pod (refused) / control pod (refused); PASS/FAIL per case
#   stop-builder        stop (not terminate) the build host
# Each step: probe the real state -> SKIP (already right) | FIX (exists but wrong / not recorded) | CREATE | RESUME (a long job is
# already running: wait for it). Output: "<RESULT> <step> <message>", then "DONE <step>". Results go to .state/state.env; a second run
# changes nothing. Log: .state/deploy-<UTC>.log. Needs AWS CLI v2, kubectl, jq, openssl, python3. Config: lp/lp.env (lp/lp.env.example).
set -euo pipefail
LPD="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lp/lib-lp.sh
source "$LPD/lib-lp.sh"
STEPS="ecr-repo vendor builder ami node-role nodegroup runtimeclass-check kms-key secret pod-role pod-identity demo-image policy demo-run stop-builder"
DRY=0; FROM=""; ONLY=""
usage() { sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; echo "steps: $STEPS"; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1; shift ;;
    --from) [ $# -ge 2 ] || usage; FROM="$2"; shift 2 ;;
    --only) [ $# -ge 2 ] || usage; ONLY="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown argument $1" >&2; usage ;;
  esac
done
valid_step() { case " $STEPS " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
[ -z "$FROM" ] || valid_step "$FROM" || { echo "unknown step '$FROM'" >&2; usage; }
[ -z "$ONLY" ] || valid_step "$ONLY" || { echo "unknown step '$ONLY'" >&2; usage; }
[ -z "$FROM" ] || [ -z "$ONLY" ] || { echo "--from and --only exclude each other" >&2; usage; }

lp_load_env
# shellcheck source=infra/lib.sh
source "$LP_ROOT/infra/lib.sh"
# shellcheck source=lp/lib-kp.sh
source "$LPD/lib-kp.sh"
state_load
SS=${SS:-$ROOT/infra/ssm-run.sh}       # SSM helpers (tests: stubs with the same arguments)
SHIP=${SHIP:-$ROOT/infra/ssm-ship.sh}
KUBECONFIG_FILE="$STATE/kubeconfig"
MAIN_PID=$$
die() { log "FAIL: $*"; [ "$(exec sh -c 'echo $PPID')" = "$MAIN_PID" ] || kill -TERM "$MAIN_PID" 2>/dev/null; exit 1; }
trap 'exit 1' TERM
nap() { [ -n "${LP_TEST:-}" ] || sleep "$1"; }
REG="$ACCOUNT.dkr.ecr.$REGION.amazonaws.com"
DEMO_REPO="$PREFIX-demo"; BUILDER_NAME="$PREFIX-builder"; BUILDER_ROLE="$PREFIX-builder-role"; NODE_ROLE="$PREFIX-node-role"
POD_ROLE="$PREFIX-pod-demo"; SA=sbx-demo; KEY_ALIAS="alias/$PREFIX-sbx"; SECRET_NAME="$PREFIX/demo"
FC_FILE="firecracker-$FIRECRACKER_VERSION-$ARCH.tgz"; FC_TAG="vendor-firecracker-$FIRECRACKER_VERSION-$ARCH"
SSM_ARCH=$ARCH; [ "$ARCH" = aarch64 ] && SSM_ARCH=arm64
P_RESULT=""; P_MSG=""; BOUT=""; ANY_FAIL=0

# shellcheck source=lp/lib-deploy.sh
source "$LPD/lib-deploy.sh"

# ====================================================================================================== ecr-repo
probe_ecr_repo() {
  local r=""
  q r aws ecr describe-repositories --repository-names "$DEMO_REPO" --query 'repositories[0].repositoryName' --output text
  if [ -z "$r" ]; then P_RESULT=CREATE; P_MSG="ECR repository $DEMO_REPO (immutable tags, tag Project=$PREFIX)"; return; fi
  require_project_tag "$DEMO_REPO" ecr >/dev/null
  P_RESULT=SKIP; P_MSG="ECR repository $DEMO_REPO exists (tag Project=$PREFIX)"
}
do_ecr_repo() {
  aws ecr create-repository --repository-name "$DEMO_REPO" --image-tag-mutability IMMUTABLE --image-scanning-configuration scanOnPush=false \
    --encryption-configuration encryptionType=AES256 --tags "$(tags)" --query repository.repositoryUri --output text >/dev/null || die "ecr create-repository $DEMO_REPO failed"
  log "created ECR repository $DEMO_REPO"
}

# ====================================================================================================== vendor
# install-pod-isolation.sh downloads Firecracker from github.com. You download two files by hand (lp/vendor/README.md) and this
# step puts the tarball into your own ECR repo <P>-demo as an OCI artifact (one layer = the tarball) with the ECR layer-upload
# API (no docker needed). The build host reads the layer back with its own role (infra/remote/ami.sh fetch-fc) and checks the sha256.
V_DIR="${LP_VENDOR_DIR:-$LPD/vendor}"; V_URL="https://github.com/firecracker-microvm/firecracker/releases/tag/$FIRECRACKER_VERSION"
V_SHA=""; V_LOCAL=""; V_ERR=""; V_FATAL=0
V_CONFIG_BLOB='{}'; V_CONFIG_DIGEST="sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"   # sha256 of the 2 bytes "{}"
V_MAXPART=10485760
v_missing_msg() {
  echo "Firecracker $FIRECRACKER_VERSION is missing in lp/vendor/ ($1). Download these two files manually (any machine with internet) from"
  echo "  $V_URL"
  echo "  (Assets: $FC_FILE  and  $FC_FILE.sha256.txt)"
  echo "and copy both into $V_DIR/ on this machine. The build host never contacts GitHub; the tarball goes through your ECR repo $DEMO_REPO."
}
v_check_local() {   # sets V_SHA (expected, from the .sha256.txt file), V_LOCAL (sha256 of the tarball); returns 1 with a message if a file is missing / differs
  local f="$V_DIR/$FC_FILE" s="$V_DIR/$FC_FILE.sha256.txt"
  [ -s "$s" ] || { V_ERR="$(v_missing_msg "$FC_FILE.sha256.txt not found")"; return 1; }
  V_SHA=$(cut -d' ' -f1 < "$s")
  [[ "$V_SHA" =~ ^[0-9a-f]{64}$ ]] || { V_ERR="$s does not start with a sha256 (64 hex characters)"; return 1; }
  [ -s "$f" ] || { V_ERR="$(v_missing_msg "$FC_FILE not found")"; return 1; }
  V_LOCAL=$(sha_file "$f")
  [ "$V_LOCAL" = "$V_SHA" ] || { V_ERR="lp/vendor/$FC_FILE has sha256 $V_LOCAL, but $FC_FILE.sha256.txt says $V_SHA: download both files again from $V_URL"; return 1; }
}
v_remote_layer() {   # prints the layer digest of the manifest behind tag $FC_TAG ("" if the tag is absent); "ERR..." if it is not a single-layer OCI artifact
  local mf=""
  q mf aws ecr batch-get-image --repository-name "$DEMO_REPO" --image-ids "imageTag=$FC_TAG" \
      --accepted-media-types application/vnd.oci.image.manifest.v1+json --query 'images[0].imageManifest' --output text
  [ -n "$mf" ] || { echo ""; return 0; }
  jq -r 'if (.layers | length) == 1 then .layers[0].digest else "ERR layers=\(.layers | length)" end' <<< "$mf" 2>/dev/null || echo "ERR unparsable manifest"
}
probe_vendor() {
  local have=""
  if [ "$FIRECRACKER_SOURCE" = github ]; then P_RESULT=SKIP; P_MSG="FIRECRACKER_SOURCE=github: the build host downloads Firecracker from github.com (explicit opt-in)"; return; fi
  if [ -n "${AMI_ID:-}" ] && [ "${AMI_FC_VERSION:-}" = "$FIRECRACKER_VERSION" ]; then
    local st=""; q st aws ec2 describe-images --image-ids "$AMI_ID" --query 'Images[0].State' --output text
    if [ "$st" = available ]; then P_RESULT=SKIP; P_MSG="not needed: AMI $AMI_ID with Firecracker $FIRECRACKER_VERSION exists"; return; fi
  fi
  if ! v_check_local; then
    P_RESULT=MISSING; P_MSG="$(head -n 1 <<<"$V_ERR") [$(wc -l <<<"$V_ERR" | tr -d ' ') line(s); run without --dry-run to see the instructions]"; V_FATAL=1; return
  fi
  have=""; local rr=""
  q rr aws ecr describe-repositories --repository-names "$DEMO_REPO" --query 'repositories[0].repositoryName' --output text
  [ -z "$rr" ] || have=$(v_remote_layer)
  if [ "$have" = "sha256:$V_SHA" ]; then
    if [ "${FC_ECR_REF:-}" = "$REG/$DEMO_REPO:$FC_TAG" ]; then P_RESULT=SKIP; P_MSG="$DEMO_REPO:$FC_TAG holds $FC_FILE (layer sha256:${V_SHA:0:16}...), recorded"
    else P_RESULT=FIX; P_MSG="$DEMO_REPO:$FC_TAG already holds $FC_FILE (layer digest == sha256 file); record it"; fi
  elif [ -n "$have" ]; then die "$DEMO_REPO:$FC_TAG exists but its layer is '$have', not sha256:$V_SHA (tags are immutable: delete that image with ecr batch-delete-image, then run again)"
  else P_RESULT=CREATE; P_MSG="push lp/vendor/$FC_FILE (sha256 ${V_SHA:0:16}..., verified) as OCI artifact $DEMO_REPO:$FC_TAG (aws ecr layer upload, parts <= 10 MiB)"; fi
}
v_upload_blob() {   # v_upload_blob <file> <sha256:digest>: upload one layer with the ECR layer-upload API (skip if the registry has it)
  local f="$1" dg="$2" av="" uid="" ps="" size td off n pf last psz
  q av aws ecr batch-check-layer-availability --repository-name "$DEMO_REPO" --layer-digests "$dg" --query 'layers[0].layerAvailability' --output text
  if [ "$av" = AVAILABLE ]; then log "layer $dg already in $DEMO_REPO"; return 0; fi
  size=$(wc -c < "$f" | tr -d ' ')
  read -r uid ps < <(aws ecr initiate-layer-upload --repository-name "$DEMO_REPO" --query '[uploadId,partSize]' --output text) || die "initiate-layer-upload failed"
  [ -n "$uid" ] || die "initiate-layer-upload returned no upload id"
  ps=${ps:-$V_MAXPART}; [[ "$ps" =~ ^[0-9]+$ ]] || ps=$V_MAXPART; [ "$ps" -le "$V_MAXPART" ] || ps=$V_MAXPART
  td=$(mktemp -d); off=0; n=0
  split -b "$ps" "$f" "$td/p."
  for pf in $(ls "$td" | LC_ALL=C sort); do
    psz=$(wc -c < "$td/$pf" | tr -d ' '); last=$((off + psz - 1))
    aws ecr upload-layer-part --repository-name "$DEMO_REPO" --upload-id "$uid" --part-first-byte "$off" --part-last-byte "$last" \
        --layer-part-blob "fileb://$td/$pf" --query lastByteReceived --output text >/dev/null \
      || { rm -rf "$td"; die "upload-layer-part $n ($off-$last) failed"; }
    off=$((last + 1)); n=$((n + 1))
  done
  rm -rf "$td"
  [ "$off" = "$size" ] || die "uploaded $off bytes of $size"
  aws ecr complete-layer-upload --repository-name "$DEMO_REPO" --upload-id "$uid" --layer-digests "$dg" --query layerDigest --output text >/dev/null \
    || die "complete-layer-upload for $dg failed"
  log "layer $dg uploaded ($size bytes in $n part(s))"
}
do_vendor() {
  local f="$V_DIR/$FC_FILE" size m cf have
  v_check_local || die "$V_ERR"
  size=$(wc -c < "$f" | tr -d ' ')
  have=$(v_remote_layer)
  if [ "$have" != "sha256:$V_SHA" ]; then
    [ -z "$have" ] || die "$DEMO_REPO:$FC_TAG exists with a different layer ($have)"
    cf=$(mktemp); printf '%s' "$V_CONFIG_BLOB" > "$cf"
    [ "$(sha_file "$cf")" = "${V_CONFIG_DIGEST#sha256:}" ] || { rm -f "$cf"; die "internal error: config blob digest"; }
    v_upload_blob "$f" "sha256:$V_SHA"
    v_upload_blob "$cf" "$V_CONFIG_DIGEST"
    m=$(mktemp)
    jq -n --arg d "sha256:$V_SHA" --argjson s "$size" --arg t "$FC_FILE" --arg cd "$V_CONFIG_DIGEST" '{
        schemaVersion: 2, mediaType: "application/vnd.oci.image.manifest.v1+json", artifactType: "application/vnd.nitrosbx.firecracker.v1",
        config: {mediaType: "application/vnd.oci.empty.v1+json", digest: $cd, size: 2},
        layers: [{mediaType: "application/gzip", digest: $d, size: $s, annotations: {"org.opencontainers.image.title": $t}}]}' > "$m"
    if ! aws ecr put-image --repository-name "$DEMO_REPO" --image-manifest "file://$m" \
           --image-manifest-media-type application/vnd.oci.image.manifest.v1+json --image-tag "$FC_TAG" --query image.imageId.imageDigest --output text 2>"$STATE/.vendor.err"; then
      if grep -q ImageAlreadyExists "$STATE/.vendor.err"; then
        have=$(v_remote_layer)
        [ "$have" = "sha256:$V_SHA" ] || { rm -f "$cf" "$m"; die "$DEMO_REPO:$FC_TAG was created meanwhile with a different layer ($have)"; }
        log "tag $FC_TAG already exists with the same layer (created by a parallel run): ok"
      else rm -f "$cf" "$m"; die "put-image $FC_TAG failed: $(tr '\n' ' ' < "$STATE/.vendor.err" | cut -c1-400)"; fi
    fi
    rm -f "$cf" "$m"
    have=$(v_remote_layer)
    [ "$have" = "sha256:$V_SHA" ] || die "after put-image the layer of $DEMO_REPO:$FC_TAG is '$have', expected sha256:$V_SHA"
  fi
  state_set FC_ECR_REF "$REG/$DEMO_REPO:$FC_TAG"; state_set FC_SHA256 "$V_SHA"
}

# ====================================================================================================== builder
builder_role_ok() {   # role exists, tag Project, boundary set, inline policy = the rendered builder policy, SSM managed policy attached
  local b="" inl=""
  q b aws iam get-role --role-name "$BUILDER_ROLE" --query Role.PermissionsBoundary.PermissionsBoundaryArn --output text
  [ -n "$b" ] || return 1
  [ "$b" = "$BOUNDARY_ARN" ] || die "role $BUILDER_ROLE exists with permissions boundary '$b', expected '$BOUNDARY_ARN'; delete it (lp/90-cleanup.sh) and run again"
  require_project_tag "$BUILDER_ROLE" role >/dev/null
  local want got; want=$(mktemp); render "$LPD/policy/builder-policy.json.tpl" "$want"
  q inl aws iam get-role-policy --role-name "$BUILDER_ROLE" --policy-name "$PREFIX-builder" --query PolicyDocument --output json
  got=$([ -z "$inl" ] || jq -S -c . <<<"$inl"); [ "$got" = "$(jq -S -c . "$want")" ] || { rm -f "$want"; return 1; }
  rm -f "$want"
  aws iam list-attached-role-policies --role-name "$BUILDER_ROLE" --query 'AttachedPolicies[].PolicyArn' --output text | tr '\t' '\n' | grep -qx 'arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore' || return 1
}
probe_builder() {
  builder_state
  local ok=0 p=""
  builder_role_ok && ok=1
  case "$B_STATE" in
    running)
      q p aws ssm describe-instance-information --filters "Key=InstanceIds,Values=$BUILDER_ID" --query 'InstanceInformationList[0].PingStatus' --output text
      if [ "$ok" = 1 ] && [ "$p" = Online ]; then P_RESULT=SKIP; P_MSG="build host $BUILDER_ID running, SSM Online, role $BUILDER_ROLE ok"
      elif [ "$ok" = 1 ]; then P_RESULT=RESUME; P_MSG="build host $BUILDER_ID running, SSM '${p:-not registered}': wait for Online"
      else P_RESULT=FIX; P_MSG="build host $BUILDER_ID running, but role/policy/profile of $BUILDER_ROLE is not as expected: bring it in line"; fi ;;
    pending) P_RESULT=RESUME; P_MSG="build host $BUILDER_ID is starting: wait for SSM Online" ;;
    stopped|stopping)
      if [ "$ok" = 1 ] && [ -n "${AMI_ID:-}" ] && [ -n "${IMAGE_DIGEST:-}" ] && [ -n "${POLICY_FP:-}" ]; then
        P_RESULT=SKIP; P_MSG="build host $BUILDER_ID is $B_STATE; AMI, demo image and policy are done, so it is started again only when a step needs it"
      else P_RESULT=FIX; P_MSG="build host $BUILDER_ID is $B_STATE: start it and wait for SSM Online"; fi ;;
    *) P_RESULT=CREATE; P_MSG="role $BUILDER_ROLE (boundary $PREFIX-boundary) + inline policy + instance profile + security group $PREFIX-builder-sg + $BUILDER_TYPE in $BUILDER_SUBNET (EnclaveOptions Enabled=true, IMDSv2, ${BUILDER_DISK_GB} GiB), then SSM Online" ;;
  esac
}
ensure_role_bounded() {   # ensure_role_bounded <name> <trust-json> <description>: create (boundary + tag) or reuse (must be ours, same boundary)
  local r="$1" trust="$2" desc="$3" out
  if out=$(aws iam get-role --role-name "$r" --query Role.PermissionsBoundary.PermissionsBoundaryArn --output text 2>&1); then
    require_project_tag "$r" role >/dev/null
    [ "$out" != None ] || out=
    [ "$out" = "$BOUNDARY_ARN" ] || die "role $r exists with permissions boundary '${out:-none}', expected '$BOUNDARY_ARN'; delete it (lp/90-cleanup.sh) and run again"
    log "role $r exists (permissions boundary $BOUNDARY_ARN)"
  elif grep -q NoSuchEntity <<<"$out"; then
    aws iam create-role --role-name "$r" --tags "$(tags)" --assume-role-policy-document "$trust" --description "$desc" --permissions-boundary "$BOUNDARY_ARN" >/dev/null \
      || die "iam create-role $r failed"
    log "created role $r (permissions boundary $BOUNDARY_ARN)"
  else die "iam get-role $r failed: $out"; fi
}
ec2_trust() { jq -nc --arg s "$1" '{Version:"2012-10-17",Statement:[{Effect:"Allow",Principal:{Service:$s},Action:"sts:AssumeRole"}]}'; }
do_builder() {
  cluster_info
  local w prof="" sg="" ami="" iid=""
  builder_state
  if [ "$B_STATE" = stopped ] || [ "$B_STATE" = running ] || [ "$B_STATE" = pending ]; then
    if builder_role_ok; then need_builder; log "build host $BUILDER_ID is running and SSM Online"; return 0; fi
  fi
  ensure_role_bounded "$BUILDER_ROLE" "$(ec2_trust ec2.amazonaws.com)" "$PREFIX nitro sandboxes build host"
  w=$(mktemp); render "$LPD/policy/builder-policy.json.tpl" "$w"
  aws iam put-role-policy --role-name "$BUILDER_ROLE" --policy-name "$PREFIX-builder" --policy-document "file://$w" || { rm -f "$w"; die "iam put-role-policy $PREFIX-builder failed"; }
  rm -f "$w"
  aws iam list-attached-role-policies --role-name "$BUILDER_ROLE" --query 'AttachedPolicies[].PolicyArn' --output text | tr '\t' '\n' | grep -qx 'arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore' \
    || aws iam attach-role-policy --role-name "$BUILDER_ROLE" --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore || die "iam attach-role-policy (SSM) failed"
  q prof aws iam get-instance-profile --instance-profile-name "$BUILDER_ROLE" --query 'InstanceProfile.Roles[0].RoleName' --output text
  if [ -z "$prof" ]; then
    q iid aws iam get-instance-profile --instance-profile-name "$BUILDER_ROLE" --query InstanceProfile.InstanceProfileName --output text
    [ -n "$iid" ] || aws iam create-instance-profile --instance-profile-name "$BUILDER_ROLE" --tags "$(tags)" >/dev/null || die "iam create-instance-profile failed"
    aws iam add-role-to-instance-profile --instance-profile-name "$BUILDER_ROLE" --role-name "$BUILDER_ROLE" || die "iam add-role-to-instance-profile failed"
    iam_wait 15 "instance profile $BUILDER_ROLE"
  else [ "$prof" = "$BUILDER_ROLE" ] || die "instance profile $BUILDER_ROLE holds role $prof"; require_project_tag "$BUILDER_ROLE" instance-profile >/dev/null; fi
  q sg aws ec2 describe-security-groups --filters "Name=group-name,Values=$PREFIX-builder-sg" "Name=vpc-id,Values=$CL_VPC" --query 'SecurityGroups[0].GroupId' --output text
  if [ -z "$sg" ]; then
    sg=$(aws ec2 create-security-group --group-name "$PREFIX-builder-sg" --description "$PREFIX build host (no inbound)" --vpc-id "$CL_VPC" \
           --tag-specifications "ResourceType=security-group,Tags=[{Key=Project,Value=$PREFIX},{Key=Name,Value=$PREFIX-builder-sg}]" --query GroupId --output text) || die "ec2 create-security-group failed"
    log "created security group $sg"
  else require_project_tag "$sg" sg >/dev/null; fi
  sset BUILDER_SG "$sg"
  ami=$(aws ssm get-parameter --name "/aws/service/eks/optimized-ami/$CL_VERSION/amazon-linux-2023/$SSM_ARCH/standard/recommended/image_id" --query Parameter.Value --output text) \
    || die "cannot read the EKS optimized AL2023 AMI parameter for $CL_VERSION/$SSM_ARCH"
  log "base AMI (EKS-optimized AL2023 $CL_VERSION, $SSM_ARCH): $ami"
  if [ "$B_STATE" = stopped ] || [ "$B_STATE" = running ] || [ "$B_STATE" = pending ]; then need_builder; return 0; fi
  iid=$(aws ec2 run-instances --image-id "$ami" --instance-type "$BUILDER_TYPE" --subnet-id "$BUILDER_SUBNET" --security-group-ids "$sg" \
          --iam-instance-profile "Name=$BUILDER_ROLE" --enclave-options Enabled=true --metadata-options HttpTokens=required,HttpPutResponseHopLimit=2 \
          --block-device-mappings "DeviceName=/dev/xvda,Ebs={VolumeSize=$BUILDER_DISK_GB,VolumeType=gp3,DeleteOnTermination=true}" \
          --tag-specifications "ResourceType=instance,Tags=[{Key=Project,Value=$PREFIX},{Key=Name,Value=$BUILDER_NAME}]" \
                               "ResourceType=volume,Tags=[{Key=Project,Value=$PREFIX},{Key=Name,Value=$BUILDER_NAME}]" \
                               "ResourceType=network-interface,Tags=[{Key=Project,Value=$PREFIX},{Key=Name,Value=$BUILDER_NAME}]" \
          --query 'Instances[0].InstanceId' --output text) || die "ec2 run-instances failed"
  state_set BUILDER_ID "$iid"; BUILDER_ID="$iid"; state_set BUILDER_BASE_AMI "$ami"
  log "build host $iid launched"
  aws ec2 wait instance-running --instance-ids "$iid"
  local p; p=$(wait_ssm_online "$iid") || die "build host $iid did not become SSM Online (last status '${p:-none}'); check the subnet's route to the SSM endpoints (NAT / VPC endpoints)"
  log "build host $iid is SSM Online"
}

# ====================================================================================================== ami
# The AMI of record is traceable: AMI_ID, AMI_BUNDLE (<k8s patch>_<date>), AMI_FC_VERSION, AMI_FC_SHA256, AMI_SHIM_SHA256 in the state
# and in the AMI tags. The AMI is not bit-reproducible (dnf, a new bundle), so the tags are the record of what went in.
ami_tag() { aws ec2 describe-images --image-ids "$1" --query "Images[0].Tags[?Key=='$2'].Value | [0]" --output text 2>/dev/null; }
probe_ami() {
  local st="" a="" fc=""
  if [ -n "${AMI_ID:-}" ]; then
    q st aws ec2 describe-images --image-ids "$AMI_ID" --query 'Images[0].State' --output text
    if [ "$st" = available ]; then
      fc=$(ami_tag "$AMI_ID" SbxFirecracker)
      if [ "$fc" = "$FIRECRACKER_VERSION" ]; then
        P_RESULT=SKIP; P_MSG="AMI $AMI_ID available (bundle ${AMI_BUNDLE:-?}, Firecracker $fc, ${AMI_FC_SHA256:+sha256 ${AMI_FC_SHA256:0:12}...})"; return
      fi
      P_RESULT=CREATE; P_MSG="AMI $AMI_ID has Firecracker '$fc', lp.env asks for $FIRECRACKER_VERSION: build a new AMI (the node group is rolled by step nodegroup)"; return
    fi
    [ "$st" != pending ] || { P_RESULT=RESUME; P_MSG="AMI $AMI_ID is still pending: wait for available"; return; }
  fi
  q a aws ec2 describe-images --owners self --filters "Name=tag:Project,Values=$PREFIX" "Name=tag:SbxFirecracker,Values=$FIRECRACKER_VERSION" "Name=state,Values=available" \
        --query 'sort_by(Images,&CreationDate)[-1].ImageId' --output text
  if [ -n "$a" ]; then P_RESULT=FIX; P_MSG="AMI $a (tag Project=$PREFIX, Firecracker $FIRECRACKER_VERSION) exists but is not recorded: adopt it"; return; fi
  if [ -n "${AMI_BUILD_STARTED:-}" ]; then P_RESULT=RESUME; P_MSG="an AMI build was started on $(val BUILDER_ID) (phase ${AMI_PHASE:-build}): continue"; return; fi
  P_RESULT=CREATE
  P_MSG="on the build host: discover the bundle (public bucket amazon-eks), Firecracker $FIRECRACKER_VERSION from $([ "$FIRECRACKER_SOURCE" = ecr ] && echo "ECR $DEMO_REPO" || echo github.com), run install-pod-isolation.sh, reboot, verify, create-image $PREFIX-sandbox-<time>"
}
poll_build() {   # wait for /opt/lp/build.done (the install script runs detached); up to 40 min
  local i rc
  for i in $(seq 1 160); do
    bsh_cmd "cat /opt/lp/build.done 2>/dev/null || echo running; tail -n 2 /opt/lp/build.log 2>/dev/null" 3 || true
    rc=$(head -n 1 <<<"$(sed -n '/^---- stdout/,$p' <<<"$BOUT" | sed 1d)")
    case "$rc" in 0) return 0 ;; running|"") ;; *) bsh_cmd "tail -n 30 /opt/lp/build.log" 3 || true; tail -n 32 <<<"$BOUT" >&2; die "install-pod-isolation.sh exited with $rc on the build host (log: /opt/lp/build.log)" ;; esac
    [ $((i % 4)) -ne 0 ] || log "install script still running (poll $i/160)"
    nap 15
  done
  die "the install script did not finish within 40 minutes"
}
boot_id() { bsh_cmd "cat /proc/sys/kernel/random/boot_id" 3 >/dev/null 2>&1 || true; sed -n '/^---- stdout/,$p' <<<"$BOUT" | grep -E '^[0-9a-f-]{36}$' | head -1; }
do_ami() {
  local a st="" nm now tags sha rt t0
  if [ -z "${AMI_ID:-}" ] || [ "${AMI_PHASE:-}" = "" ]; then
    q a aws ec2 describe-images --owners self --filters "Name=tag:Project,Values=$PREFIX" "Name=tag:SbxFirecracker,Values=$FIRECRACKER_VERSION" "Name=state,Values=available" \
          --query 'sort_by(Images,&CreationDate)[-1].ImageId' --output text
    if [ -n "$a" ] && [ -z "${AMI_BUILD_STARTED:-}" ]; then
      state_set AMI_ID "$a"; state_set AMI_FC_VERSION "$FIRECRACKER_VERSION"; state_set AMI_BUNDLE "$(ami_tag "$a" SbxBundle)"; state_set AMI_FC_SHA256 "$(ami_tag "$a" SbxFcSha256)"
      log "adopted AMI $a (bundle $AMI_BUNDLE)"; return 0
    fi
  fi
  if [ -n "${AMI_ID:-}" ]; then   # a recorded AMI that is still pending
    q st aws ec2 describe-images --image-ids "$AMI_ID" --query 'Images[0].State' --output text
    if [ "$st" = pending ]; then log "waiting for AMI $AMI_ID"; aws ec2 wait image-available --image-ids "$AMI_ID"; return 0; fi
  fi
  cluster_info; need_builder
  if [ "$FIRECRACKER_SOURCE" = ecr ]; then v_check_local || die "$V_ERR"; fi
  ensure_remote; write_remote_env
  if [ "${AMI_PHASE:-}" != built ] && [ "${AMI_PHASE:-}" != rebooted ] && [ "${AMI_PHASE:-}" != verified ]; then
    bsh_cmd "bash /opt/lp/remote/ami.sh discover" 4 || { tail -n 8 <<<"$BOUT" >&2; die "bundle discovery failed: $(bval ERROR)"; }
    [ -z "$(bval ERROR)" ] || die "bundle discovery: $(bval ERROR)"
    state_set AMI_K8S_PATCH "$(bval K8S_PATCH)"; state_set AMI_BUNDLE_DATE "$(bval BUNDLE_DATE)"
    log "Kubernetes patch version of the base AMI: $AMI_K8S_PATCH (cluster $CL_VERSION); bundle date: $AMI_BUNDLE_DATE ($(bval BUNDLES_SEEN) bundles seen${BUNDLE_DATE:+, pinned by lp.env}); Firecracker $FIRECRACKER_VERSION from $FIRECRACKER_SOURCE"
    [ "${AMI_K8S_PATCH%.*}" = "$CL_VERSION" ] || die "the base AMI is Kubernetes $AMI_K8S_PATCH, the cluster is $CL_VERSION"
    write_remote_env
    if [ "$FIRECRACKER_SOURCE" = ecr ]; then
      bsh_cmd "bash /opt/lp/remote/ami.sh fetch-fc" 6 || { tail -n 8 <<<"$BOUT" >&2; die "fetching Firecracker from ECR failed: $(bval ERROR)"; }
      [ -z "$(bval ERROR)" ] || die "fetching Firecracker from ECR: $(bval ERROR)"
      [ "$(bval FC_SHA256)" = "$V_SHA" ] || die "Firecracker tarball sha256 on the build host is '$(bval FC_SHA256)', expected $V_SHA"
      log "Firecracker $FIRECRACKER_VERSION pulled from ECR on the build host, sha256 $V_SHA verified"
    fi
    if [ -z "${AMI_BUILD_STARTED:-}" ]; then
      bsh_cmd "bash /opt/lp/remote/ami.sh build" 3 || die "starting the build failed: $(tail -n 5 <<<"$BOUT")"
      state_set AMI_BUILD_STARTED "$(date -u +%FT%TZ)"; state_set AMI_PHASE build
    fi
    poll_build; state_set AMI_PHASE built
    log "install-pod-isolation.sh finished with exit 0"
  fi
  if [ "${AMI_PHASE:-}" = built ]; then
    local old; old=$(boot_id); [ -n "$old" ] || die "cannot read the boot id of the build host"
    bsh_cmd "bash /opt/lp/remote/ami.sh reboot" 3 >/dev/null 2>&1 || true
    t0=0; nap 45
    while :; do
      t0=$((t0 + 1)); [ "$t0" -le 40 ] || die "the build host did not come back after the reboot"
      nap 15; local new; new=$(boot_id); [ -z "$new" ] || [ "$new" = "$old" ] || break
    done
    state_set AMI_PHASE rebooted; log "build host rebooted"
  fi
  if [ "${AMI_PHASE:-}" = rebooted ]; then
    bsh_cmd "bash /opt/lp/remote/ami.sh verify" 4 || true
    if ! grep -q '^LP_VERIFY_OK' <<<"$BOUT"; then tail -n 15 <<<"$BOUT" >&2; die "verification after the reboot failed: $(grep -o 'LP_VERIFY_FAIL.*' <<<"$BOUT" | head -1)"; fi
    state_set AMI_FIRECRACKER_VERSION_LINE "$(bval FIRECRACKER)"; state_set AMI_SHIM_SHA256 "$(bval SHIM_SHA256)"; state_set AMI_EIF_SHA256 "$(bval EIF_SHA256)"
    state_set AMI_SHIM_VERSION "$(bval SHIM_VERSION)"; state_set AMI_KERNEL "$(bval KERNEL)"
    log "verified: kernel $AMI_KERNEL, $(bval FIRECRACKER), shim sha256 ${AMI_SHIM_SHA256:0:16}..., guest EIF sha256 ${AMI_EIF_SHA256:0:16}..."
    state_set AMI_PHASE verified
  fi
  if [ "${AMI_PHASE:-}" = verified ]; then
    bsh_cmd "bash /opt/lp/remote/ami.sh clean" 4 || die "cleaning the build host failed: $(tail -n 5 <<<"$BOUT")"
    now=$(date -u +%Y%m%d-%H%M%S); nm="$PREFIX-sandbox-$now"
    sha="${V_SHA:-${FC_SHA256:-none}}"; [ "$FIRECRACKER_SOURCE" = ecr ] || sha="github"
    rt="${AMI_SHIM_SHA256:0:16}"; [ -n "$rt" ] || rt=unknown
    tags="{Key=Project,Value=$PREFIX},{Key=Name,Value=$nm},{Key=SbxBundle,Value=${AMI_K8S_PATCH}_${AMI_BUNDLE_DATE}},{Key=SbxFirecracker,Value=$FIRECRACKER_VERSION},{Key=SbxFcSha256,Value=$sha},{Key=SbxRuntime,Value=$rt}"
    a=$(aws ec2 create-image --instance-id "$BUILDER_ID" --name "$nm" \
          --description "EKS $CL_VERSION AL2023 + Nitro Sandbox runtime (bundle ${AMI_K8S_PATCH}/${AMI_BUNDLE_DATE}, firecracker $FIRECRACKER_VERSION)" \
          --tag-specifications "ResourceType=image,Tags=[$tags]" "ResourceType=snapshot,Tags=[$tags]" --query ImageId --output text) || die "ec2 create-image failed"
    state_set AMI_ID "$a"; state_set AMI_NAME "$nm"; state_set AMI_FC_VERSION "$FIRECRACKER_VERSION"; state_set AMI_FC_SHA256 "$sha"; state_set AMI_BUNDLE "${AMI_K8S_PATCH}_${AMI_BUNDLE_DATE}"
    log "AMI $a ($nm) is being created from the build host (the instance reboots once); tags: bundle ${AMI_BUNDLE}, firecracker $FIRECRACKER_VERSION, fc sha256 $sha, runtime $rt"
    aws ec2 wait image-available --image-ids "$a" || die "AMI $a did not become available"
    state_unset AMI_BUILD_STARTED AMI_PHASE; log "AMI $a available"
  fi
}

# ====================================================================================================== node-role
NODE_POLICIES="arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly"
probe_node_role() {
  local b="" att="" miss="" p
  q b aws iam get-role --role-name "$NODE_ROLE" --query Role.PermissionsBoundary.PermissionsBoundaryArn --output text
  if [ -z "$b" ]; then
    local ex=""; q ex aws iam get-role --role-name "$NODE_ROLE" --query Role.RoleName --output text
    if [ -z "$ex" ]; then P_RESULT=CREATE; P_MSG="role $NODE_ROLE (boundary $PREFIX-boundary, trust ec2.amazonaws.com) + 3 AWS managed node policies"; return; fi
    die "role $NODE_ROLE exists without a permissions boundary; delete it (lp/90-cleanup.sh) and run again"
  fi
  [ "$b" = "$BOUNDARY_ARN" ] || die "role $NODE_ROLE has permissions boundary '$b', expected '$BOUNDARY_ARN'"
  require_project_tag "$NODE_ROLE" role >/dev/null
  att=$(aws iam list-attached-role-policies --role-name "$NODE_ROLE" --query 'AttachedPolicies[].PolicyArn' --output text | tr '\t' '\n')
  for p in $NODE_POLICIES; do grep -qx "$p" <<<"$att" || miss="$miss ${p##*/}"; done
  if [ -n "$miss" ]; then P_RESULT=FIX; P_MSG="role $NODE_ROLE exists; attach:$miss"; else P_RESULT=SKIP; P_MSG="role $NODE_ROLE (boundary, tag, 3 managed policies) ok"; fi
}
do_node_role() {
  local p att
  ensure_role_bounded "$NODE_ROLE" "$(ec2_trust ec2.amazonaws.com)" "$PREFIX nitro sandbox node role"
  att=$(aws iam list-attached-role-policies --role-name "$NODE_ROLE" --query 'AttachedPolicies[].PolicyArn' --output text | tr '\t' '\n')
  for p in $NODE_POLICIES; do grep -qx "$p" <<<"$att" || { aws iam attach-role-policy --role-name "$NODE_ROLE" --policy-arn "$p" || die "attach $p failed"; log "attached ${p##*/}"; }; done
  state_set NODE_ROLE_ARN "arn:aws:iam::$ACCOUNT:role/$NODE_ROLE"
}

# ====================================================================================================== nodegroup
NG="$NODEGROUP_NAME"
lt_data() {   # lt_data <ami> : the launch template data (JSON): custom AMI, EnclaveOptions, NodeConfig user data, IMDSv2, tags on instance/volume/ENI
  cluster_info
  local ud
  ud=$(printf 'MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="//"\n\n--//\nContent-Type: application/node.eks.aws\n\n---\napiVersion: node.eks.aws/v1alpha1\nkind: NodeConfig\nspec:\n  cluster:\n    name: %s\n    apiServerEndpoint: %s\n    certificateAuthority: %s\n    cidr: %s\n--//--\n' \
        "$CLUSTER" "$CL_ENDPOINT" "$CL_CA" "$CL_CIDR" | base64 | tr -d '\n')
  jq -n --arg ami "$1" --arg ud "$ud" --arg sg "$CL_SG" --arg disk "$NODE_DISK_GB" --arg p "$PREFIX" --arg n "$NG" '{
    ImageId: $ami, EnclaveOptions: {Enabled: true}, UserData: $ud, SecurityGroupIds: [$sg],
    MetadataOptions: {HttpTokens: "required", HttpPutResponseHopLimit: 2},
    BlockDeviceMappings: [{DeviceName: "/dev/xvda", Ebs: {VolumeSize: ($disk|tonumber), VolumeType: "gp3", DeleteOnTermination: true}}],
    TagSpecifications: [("instance","volume","network-interface") | {ResourceType: ., Tags: [{Key: "Project", Value: $p}, {Key: "Name", Value: $n}]}]}'
}
ng_labels_json() { local kv o="{}"; for kv in $NODEGROUP_LABELS; do o=$(jq -c --arg k "${kv%%=*}" --arg v "${kv#*=}" '. + {($k): $v}' <<<"$o"); done; printf '%s' "$o"; }
ng_taints_json() {   # key=value:Effect -> [{key,value,effect}] (EKS API names)
  local kv o="[]" e
  for kv in $NODEGROUP_TAINTS; do
    case "${kv##*:}" in NoSchedule) e=NO_SCHEDULE ;; PreferNoSchedule) e=PREFER_NO_SCHEDULE ;; NoExecute) e=NO_EXECUTE ;; esac
    kv="${kv%:*}"; o=$(jq -c --arg k "${kv%%=*}" --arg v "${kv#*=}" --arg e "$e" '. + [{key: $k, value: $v, effect: $e}]' <<<"$o")
  done
  printf '%s' "$o"
}
ng_state() {   # sets NGJ = describe-nodegroup JSON ("" if none)
  q NGJ aws eks describe-nodegroup --cluster-name "$CLUSTER" --nodegroup-name "$NG" --query 'nodegroup.{status:status,labels:labels,taints:taints,lt:launchTemplate,desired:scalingConfig.desiredSize,tags:tags,health:health.issues}' --output json
}
lt_latest_ami() {   # the ImageId of the version the node group uses
  local id ver
  id=$(jq -r '.lt.id' <<<"$NGJ"); ver=$(jq -r '.lt.version' <<<"$NGJ")
  aws ec2 describe-launch-template-versions --launch-template-id "$id" --versions "$ver" --query 'LaunchTemplateVersions[0].LaunchTemplateData.ImageId' --output text
}
probe_nodegroup() {
  [ -n "${AMI_ID:-}" ] || { [ "$DRY" = 1 ] && { P_RESULT=CREATE; P_MSG="launch template $NG (AMI of step ami, EnclaveOptions) + managed node group $NG ($NODE_TYPE, ${NODE_MIN}/${NODE_DESIRED}/${NODE_MAX}), wait ACTIVE and the nitro-sandbox capacity"; return; }; die "no AMI recorded: run step ami first"; }
  ng_state
  if [ -z "$NGJ" ]; then
    P_RESULT=CREATE; P_MSG="launch template $NG (AMI $AMI_ID, EnclaveOptions) + managed node group $NG ($NODE_TYPE, ${NODE_MIN}/${NODE_DESIRED}/${NODE_MAX}, labels '${NODEGROUP_LABELS:-none}', taints '${NODEGROUP_TAINTS:-none}'), wait ACTIVE and the nitro-sandbox capacity"; return
  fi
  require_project_tag_ng
  local st la; st=$(jq -r .status <<<"$NGJ")
  case "$st" in CREATING|UPDATING) P_RESULT=RESUME; P_MSG="node group $NG is $st: wait for ACTIVE"; return ;; DEGRADED|CREATE_FAILED|DELETING|DELETE_FAILED) die "node group $NG is $st: $(jq -c '.health' <<<"$NGJ" | cut -c1-300)" ;; esac
  la=$(lt_latest_ami)
  if [ "$la" != "$AMI_ID" ]; then P_RESULT=FIX; P_MSG="node group $NG uses AMI $la, the AMI of record is $AMI_ID: new launch template version + update-nodegroup-version (rolls the nodes)"; return; fi
  local wl wt dl dt
  wl=$(ng_labels_json); wt=$(ng_taints_json)
  dl=$(jq -c --argjson w "$wl" '(.labels // {}) as $l | $w | with_entries(select(.value != $l[.key]))' <<<"$NGJ"); dt=$(jq -c --argjson w "$wt" '(.taints // []) as $t | [$w[] | select(. as $x | $t | index($x) | not)]' <<<"$NGJ")
  if [ "$dl" != "{}" ] || [ "$dt" != "[]" ]; then P_RESULT=FIX; P_MSG="node group $NG: labels/taints differ from lp.env (labels to set $dl, taints to add $dt): update-nodegroup-config"; return; fi
  P_RESULT=SKIP; P_MSG="node group $NG ACTIVE on AMI $AMI_ID"
}
require_project_tag_ng() { [ "$(jq -r '.tags.Project // ""' <<<"$NGJ")" = "$PREFIX" ] || die "node group $NG exists without tag Project=$PREFIX (not ours); choose another NODEGROUP_NAME"; }
nodes_ready() {   # wait until a node of the group is Ready and advertises eks.amazonaws.com/nitro-sandbox
  [ "$NODE_DESIRED" -gt 0 ] || { log "NODE_DESIRED=0: not waiting for nodes"; return 0; }
  ensure_kubeconfig
  local i out
  for i in $(seq 1 60); do
    out=$(kc get nodes -l "eks.amazonaws.com/nodegroup=$NG" -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.allocatable.eks\.amazonaws\.com/nitro-sandbox}{" "}{range .status.conditions[?(@.type=="Ready")]}{.status}{end}{"\n"}{end}' 2>"$STATE/.q.err") \
      || die "kubectl get nodes failed: $(tr '\n' ' ' < "$STATE/.q.err" | cut -c1-300) (the ops role needs the cluster-scoped read access entry: lp/admin/cluster-prepare.sh)"
    if awk '$2 ~ /^[0-9]+$/ && $2 > 0 && $3 == "True" {f=1} END{exit !f}' <<<"$out"; then
      log "node ready: $(awk '$3=="True"{print $1" nitro-sandbox="$2}' <<<"$out" | head -n 3 | tr '\n' ' ')"; return 0
    fi
    [ $((i % 4)) -ne 0 ] || log "waiting for a Ready node advertising eks.amazonaws.com/nitro-sandbox (poll $i/60)"
    nap 20
  done
  die "no node of $NG advertised eks.amazonaws.com/nitro-sandbox within 20 minutes (is the AMI from step ami? kubectl get nodes -l eks.amazonaws.com/nodegroup=$NG -o yaml)"
}
do_nodegroup() {
  cluster_info
  local lt="" lv="" labels taints args=() f sn=()
  ng_state
  if [ -n "$NGJ" ]; then
    case "$(jq -r .status <<<"$NGJ")" in CREATING|UPDATING) aws eks wait nodegroup-active --cluster-name "$CLUSTER" --nodegroup-name "$NG" || die "node group $NG did not become ACTIVE"; ng_state ;; esac
    local la; la=$(lt_latest_ami)
    if [ "$la" != "$AMI_ID" ]; then
      lt=$(jq -r '.lt.id' <<<"$NGJ"); require_project_tag "$lt" lt >/dev/null
      f=$(mktemp); lt_data "$AMI_ID" > "$f"
      lv=$(aws ec2 create-launch-template-version --launch-template-id "$lt" --source-version '$Latest' --launch-template-data "file://$f" --query LaunchTemplateVersion.VersionNumber --output text) || { rm -f "$f"; die "create-launch-template-version failed"; }
      rm -f "$f"
      aws eks update-nodegroup-version --cluster-name "$CLUSTER" --nodegroup-name "$NG" --launch-template "id=$lt,version=$lv" --query update.id --output text >/dev/null || die "eks update-nodegroup-version failed"
      log "node group $NG: new launch template version $lv (AMI $AMI_ID), rolling"
      aws eks wait nodegroup-active --cluster-name "$CLUSTER" --nodegroup-name "$NG" || die "node group $NG did not become ACTIVE after the update"
    fi
    labels=$(ng_labels_json); taints=$(ng_taints_json)
    if [ "$labels" != "{}" ] || [ "$taints" != "[]" ]; then
      aws eks update-nodegroup-config --cluster-name "$CLUSTER" --nodegroup-name "$NG" \
        --labels "addOrUpdateLabels=$(jq -r 'to_entries|map("\(.key)=\(.value)")|join(",")' <<<"$labels")" \
        ${taints:+--taints "addOrUpdateTaints=$(jq -c . <<<"$taints")"} --query update.id --output text >/dev/null 2>"$STATE/.q.err" \
        || log "update-nodegroup-config: $(tr '\n' ' ' < "$STATE/.q.err" | cut -c1-300)"
    fi
    nodes_ready; return 0
  fi
  q lt aws ec2 describe-launch-templates --launch-template-names "$NG" --query 'LaunchTemplates[0].LaunchTemplateId' --output text
  if [ -z "$lt" ]; then
    f=$(mktemp); lt_data "$AMI_ID" > "$f"
    lt=$(aws ec2 create-launch-template --launch-template-name "$NG" --launch-template-data "file://$f" \
           --tag-specifications "ResourceType=launch-template,Tags=[{Key=Project,Value=$PREFIX},{Key=Name,Value=$NG}]" --query LaunchTemplate.LaunchTemplateId --output text) || { rm -f "$f"; die "create-launch-template failed"; }
    rm -f "$f"; log "created launch template $lt"
  else require_project_tag "$lt" lt >/dev/null; fi
  state_set LT_ID "$lt"
  lv=$(aws ec2 describe-launch-templates --launch-template-ids "$lt" --query 'LaunchTemplates[0].LatestVersionNumber' --output text)
  labels=$(ng_labels_json); taints=$(ng_taints_json)
  read -ra sn <<<"$SUBNETS"
  args=(--cluster-name "$CLUSTER" --nodegroup-name "$NG" --node-role "arn:aws:iam::$ACCOUNT:role/$NODE_ROLE" --subnets "${sn[@]}" --instance-types "$NODE_TYPE"
        --ami-type CUSTOM --launch-template "id=$lt,version=$lv" --scaling-config "minSize=$NODE_MIN,maxSize=$NODE_MAX,desiredSize=$NODE_DESIRED" --tags "Project=$PREFIX")
  [ "$labels" = "{}" ] || args+=(--labels "$(jq -r 'to_entries|map("\(.key)=\(.value)")|join(",")' <<<"$labels")")
  [ "$taints" = "[]" ] || args+=(--taints "$(jq -c . <<<"$taints")")
  # managed node groups REJECT labels with the prefixes kubernetes.io/ k8s.io/ eks.amazonaws.com/ : the nitro-sandbox label comes from the AMI (kubelet flag)
  aws eks create-nodegroup "${args[@]}" --query nodegroup.nodegroupArn --output text >/dev/null || die "eks create-nodegroup failed (see the message above; [FAS] permissions: ec2:RunInstances on the launch template, DescribeSubnets, DescribeLaunchTemplateVersions; iam:GetRole on the cluster role)"
  log "node group $NG creating (launch template $lt version $lv)"
  aws eks wait nodegroup-active --cluster-name "$CLUSTER" --nodegroup-name "$NG" || die "node group $NG did not become ACTIVE"
  # the node's access entry is created by EKS for the node role when it is missing; lp creates the EC2_LINUX entry itself when EKS did not
  local ae=""; q ae aws eks describe-access-entry --cluster-name "$CLUSTER" --principal-arn "arn:aws:iam::$ACCOUNT:role/$NODE_ROLE" --query accessEntry.type --output text
  if [ -z "$ae" ]; then aws eks create-access-entry --cluster-name "$CLUSTER" --principal-arn "arn:aws:iam::$ACCOUNT:role/$NODE_ROLE" --type EC2_LINUX --tags "Project=$PREFIX" >/dev/null || die "eks create-access-entry (EC2_LINUX) failed"; fi
  nodes_ready
}

# ====================================================================================================== runtimeclass-check
probe_runtimeclass_check() {
  ensure_kubeconfig
  local out miss="" rc
  for rc in isolated-sandbox confidential-sandbox; do
    out=$(kc get runtimeclass "$rc" -o name 2>"$STATE/.q.err") || { grep -q 'NotFound' "$STATE/.q.err" && { miss="$miss $rc"; continue; }; die "kubectl get runtimeclass $rc failed: $(tr '\n' ' ' < "$STATE/.q.err" | cut -c1-300)"; }
  done
  if [ -n "$miss" ]; then P_RESULT=MISSING; P_MSG="RuntimeClass(es)$miss missing: the administrator creates them once: lp/admin/cluster-prepare.sh <ops-role-name>"; V_FATAL=1
  else P_RESULT=SKIP; P_MSG="RuntimeClasses isolated-sandbox and confidential-sandbox exist (read-only check)"; fi
}
do_runtimeclass_check() { die "$P_MSG"; }

# ====================================================================================================== kms-key
probe_kms_key() {
  local kid="" tag="" pol=""
  q kid aws kms describe-key --key-id "$KEY_ALIAS" --query KeyMetadata.KeyId --output text
  if [ -z "$kid" ]; then P_RESULT=CREATE; P_MSG="KMS key $KEY_ALIAS (tag Project=$PREFIX), created WITH a policy that denies every decrypt (all-zero PCR17)"; return; fi
  qt tag aws kms list-resource-tags --key-id "$kid" --query "Tags[?TagKey=='Project'].TagValue | [0]" --output text
  [ "$tag" = "$PREFIX" ] || die "$KEY_ALIAS resolves to key $kid whose tag Project is '${tag:-none}', not $PREFIX: not ours, refusing to touch it"
  [ "$(aws kms describe-key --key-id "$kid" --query KeyMetadata.KeyState --output text)" = Enabled ] || die "key $kid is not Enabled (pending deletion?)"
  qt pol aws kms get-key-policy --key-id "$kid" --policy-name default --query Policy --output text
  [ -n "$pol" ] || die "cannot read the key policy of $kid"
  local f; f=$(mktemp); printf '%s' "$pol" > "$f"
  if kp_verify "$f" ${POD_ROLE_ID:+"$POD_ROLE_ID"}; then P_RESULT=SKIP; P_MSG="KMS key $kid ($KEY_ALIAS): the key policy is the attestation gate"
  else P_RESULT=FIX; P_MSG="KMS key $kid exists but its policy is not the attestation gate: put the born-denied policy back (the demo gate is set again by step policy)"; fi
  rm -f "$f"
}
do_kms_key() {
  local kid="" arn w
  q kid aws kms describe-key --key-id "$KEY_ALIAS" --query KeyMetadata.KeyId --output text
  w=$(mktemp); kp_born > "$w"; kp_verify "$w" || { rm -f "$w"; die "internal error: the born-denied policy is not the gate"; }
  if [ -z "$kid" ]; then
    # the key is created WITH a policy, never the default one: the default policy lets the account root use kms:* (an unconditional Decrypt)
    arn=$(aws kms create-key --description "$PREFIX nitro sandboxes demo: wraps the Secrets Manager secret value" --key-usage ENCRYPT_DECRYPT --key-spec SYMMETRIC_DEFAULT \
            --policy "file://$w" --tags "TagKey=Project,TagValue=$PREFIX" --query KeyMetadata.Arn --output text) || { rm -f "$w"; die "kms create-key failed"; }
    kid=${arn##*/}
    retry_denied aws kms create-alias --alias-name "$KEY_ALIAS" --target-key-id "$kid" || { rm -f "$w"; die "kms create-alias $KEY_ALIAS failed"; }
    log "created KMS key $arn with $KEY_ALIAS (it denies every decrypt from the moment it exists)"
  else
    arn=$(aws kms describe-key --key-id "$kid" --query KeyMetadata.Arn --output text)
    kp_put "$arn" "$w" || { rm -f "$w"; die "kms put-key-policy failed"; }
    log "key policy of $arn reset to the born-denied policy"
  fi
  rm -f "$w"
  state_set KMS_KEY_ID "$kid"; state_set KMS_KEY_ARN "$arn"
  local f; f=$(mktemp); retry_denied aws kms get-key-policy --key-id "$kid" --policy-name default --query Policy --output text > "$f" || { rm -f "$f"; die "cannot read back the key policy"; }
  kp_verify "$f" || { rm -f "$f"; die "the live key policy is not the attestation gate"; }
  rm -f "$f"; log "the live key policy is the attestation gate (no allow yet; both explicit denies)"
}

# ====================================================================================================== secret
probe_secret() {
  local j=""
  q j aws secretsmanager describe-secret --secret-id "$SECRET_NAME" --output json
  if [ -z "$j" ]; then P_RESULT=CREATE; P_MSG="random 64-character demo secret -> kms:Encrypt with $KEY_ALIAS -> ciphertext envelope in Secrets Manager $SECRET_NAME (the plaintext is never printed or stored)"; return; fi
  [ "$(jq -r '[.Tags[]? | select(.Key == "Project") | .Value][0] // ""' <<<"$j")" = "$PREFIX" ] || die "secret $SECRET_NAME exists without tag Project=$PREFIX (not ours)"
  [ -z "$(jq -r '.DeletedDate // ""' <<<"$j")" ] || die "secret $SECRET_NAME is scheduled for deletion: aws secretsmanager restore-secret --secret-id $SECRET_NAME, or delete it for good, then run again"
  if [ -n "${EXPECTED_SHA256:-}" ] && [ -n "${KMS_KEY_ID:-}" ] && [ "${SECRET_KEY_ID:-}" = "$KMS_KEY_ID" ]; then
    sset SECRET_ARN "$(jq -r .ARN <<<"$j")"
    P_RESULT=SKIP; P_MSG="secret $SECRET_NAME holds a ciphertext envelope for key ${KMS_KEY_ID:0:8}... (sha256 of the plaintext recorded: ${EXPECTED_SHA256:0:12}...)"
  else
    P_RESULT=FIX; P_MSG="secret $SECRET_NAME exists but its envelope is not recorded for the current key: write a new ciphertext (new random value; PCR17 changes, step policy follows)"
  fi
}
do_secret() {
  [ -n "${KMS_KEY_ARN:-}" ] || die "no KMS key recorded: run step kms-key first"
  local w ct j=""
  w=$(mktemp -d); chmod 700 "$w"; trap 'rm -rf "$w"' RETURN
  # a random 64-character token, written straight to a file (printf is a builtin: the value is never a process argument)
  printf '%s' "$(head -c 96 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | cut -c1-64)" > "$w/plaintext"; chmod 600 "$w/plaintext"
  [ "$(wc -c < "$w/plaintext" | tr -d ' ')" = 64 ] || die "the generated secret value is not 64 bytes"
  local len sha; len=64; sha=$(sha_file "$w/plaintext")
  ct=$(retry_denied aws kms encrypt --key-id "$KMS_KEY_ARN" --plaintext "fileb://$w/plaintext" --query CiphertextBlob --output text) || die "kms encrypt failed"
  [ -n "$ct" ] || die "kms:Encrypt returned no ciphertext"
  jq -n --arg k "$KMS_KEY_ARN" --arg c "$ct" '{version: 1, key_arn: $k, ciphertext: $c}' > "$w/envelope.json"
  q j aws secretsmanager describe-secret --secret-id "$SECRET_NAME" --output json
  if [ -n "$j" ]; then
    aws secretsmanager put-secret-value --secret-id "$SECRET_NAME" --secret-string "file://$w/envelope.json" >/dev/null || die "secretsmanager put-secret-value failed"
    log "replaced the ciphertext in $SECRET_NAME"
  else
    aws secretsmanager create-secret --name "$SECRET_NAME" --description "ciphertext envelope for key $KMS_KEY_ID" --secret-string "file://$w/envelope.json" \
      --tags "Key=Project,Value=$PREFIX" --query ARN --output text >/dev/null || die "secretsmanager create-secret failed"
    log "created secret $SECRET_NAME"
  fi
  local arn; arn=$(aws secretsmanager describe-secret --secret-id "$SECRET_NAME" --query ARN --output text)
  state_set SECRET_ARN "$arn"; state_set EXPECTED_SHA256 "$sha"; state_set EXPECTED_LENGTH "$len"; state_set SECRET_KEY_ID "$KMS_KEY_ID"
  log "ciphertext stored; the plaintext ($len bytes, sha256 ${sha:0:12}...) was only in a private temp file and is removed now"
}

# ====================================================================================================== pod-role
pod_trust() {
  jq -nc --arg c "$CLUSTER" --arg n "$NAMESPACE" --arg s "$SA" '{Version:"2012-10-17",Statement:[{Sid:"AllowEKSPodIdentityToAssumeThisRole",Effect:"Allow",
    Principal:{Service:"pods.eks.amazonaws.com"},Action:["sts:AssumeRole","sts:TagSession"],
    Condition:{StringEquals:{"aws:RequestTag/eks-cluster-name":$c,"aws:RequestTag/kubernetes-namespace":$n,"aws:RequestTag/kubernetes-service-account":$s}}}]}'
}
probe_pod_role() {
  local j="" b trust
  q j aws iam get-role --role-name "$POD_ROLE" --query Role --output json
  if [ -z "$j" ]; then P_RESULT=CREATE; P_MSG="role $POD_ROLE (boundary $PREFIX-boundary, trust pods.eks.amazonaws.com + 3 RequestTag conditions: $CLUSTER/$NAMESPACE/$SA, NO identity policies)"; return; fi
  b=$(jq -r '.PermissionsBoundary.PermissionsBoundaryArn // ""' <<<"$j")
  [ "$b" = "$BOUNDARY_ARN" ] || die "role $POD_ROLE has permissions boundary '${b:-none}', expected '$BOUNDARY_ARN'"
  require_project_tag "$POD_ROLE" role >/dev/null
  local ni na; ni=$(aws iam list-role-policies --role-name "$POD_ROLE" --query 'length(PolicyNames)' --output text); na=$(aws iam list-attached-role-policies --role-name "$POD_ROLE" --query 'length(AttachedPolicies)' --output text)
  [ "$ni" = 0 ] && [ "$na" = 0 ] || die "role $POD_ROLE carries identity policies ($ni inline, $na attached). Its only grants must be the key policy and the secret's resource policy (an identity policy could allow kms:Decrypt without the attestation condition). Remove them or use another PREFIX"
  trust=$(jq -S -c .AssumeRolePolicyDocument <<<"$j")
  if [ "$trust" = "$(pod_trust | jq -S -c .)" ]; then P_RESULT=SKIP; P_MSG="role $POD_ROLE: boundary, tag, trust ok, 0 inline + 0 attached policies"
  else P_RESULT=FIX; P_MSG="role $POD_ROLE: the trust policy differs (cluster/namespace/service account): update it"; fi
}
do_pod_role() {
  local rid arn
  if aws iam get-role --role-name "$POD_ROLE" >/dev/null 2>&1; then
    require_project_tag "$POD_ROLE" role >/dev/null
    aws iam update-assume-role-policy --role-name "$POD_ROLE" --policy-document "$(pod_trust)" || die "iam update-assume-role-policy failed"
    log "updated the trust policy of $POD_ROLE"
  else
    ensure_role_bounded "$POD_ROLE" "$(pod_trust)" "$PREFIX demo pod role (EKS Pod Identity); no identity policies by design"
  fi
  arn=$(aws iam get-role --role-name "$POD_ROLE" --query Role.Arn --output text); rid=$(aws iam get-role --role-name "$POD_ROLE" --query Role.RoleId --output text)
  [[ "$rid" =~ ^AROA[A-Z0-9]+$ ]] || die "cannot read the unique id of $POD_ROLE"
  state_set POD_ROLE_ARN "$arn"; state_set POD_ROLE_ID "$rid"
}

# ====================================================================================================== pod-identity
secret_policy() { jq -nc --arg r "$POD_ROLE_ARN" '{Version:"2012-10-17",Statement:[{Sid:"AllowThePodRoleToReadTheCiphertext",Effect:"Allow",Principal:{AWS:$r},Action:"secretsmanager:GetSecretValue",Resource:"*"}]}'; }
probe_pod_identity() {
  ensure_kubeconfig
  local ns sa assoc="" rp="" miss=""
  ns=$(kc get namespace "$NAMESPACE" -o name 2>"$STATE/.q.err") || { grep -q NotFound "$STATE/.q.err" && ns="" || die "kubectl get namespace failed: $(tr '\n' ' ' < "$STATE/.q.err" | cut -c1-300)"; }
  if [ -z "$ns" ]; then P_RESULT=MISSING; P_MSG="namespace $NAMESPACE does not exist: the administrator creates it once: lp/admin/cluster-prepare.sh <ops-role-name>"; V_FATAL=1; return; fi
  [ -n "${POD_ROLE_ARN:-}" ] || { [ "$DRY" = 1 ] && { P_RESULT=CREATE; P_MSG="ServiceAccount $NAMESPACE/$SA + Pod Identity association -> $POD_ROLE + resource policy of $SECRET_NAME (after step pod-role)"; return; }; die "no pod role recorded: run step pod-role first"; }
  sa=$(kc get serviceaccount "$SA" -n "$NAMESPACE" -o name 2>"$STATE/.q.err") || { grep -q NotFound "$STATE/.q.err" && sa="" || die "kubectl get serviceaccount failed: $(tr '\n' ' ' < "$STATE/.q.err" | cut -c1-300)"; }
  [ -n "$sa" ] || miss="$miss serviceaccount"
  q assoc aws eks list-pod-identity-associations --cluster-name "$CLUSTER" --namespace "$NAMESPACE" --service-account "$SA" --query 'associations[0].associationId' --output text
  if [ -z "$assoc" ]; then miss="$miss association"
  else
    q rp aws eks describe-pod-identity-association --cluster-name "$CLUSTER" --association-id "$assoc" --query 'association.roleArn' --output text
    [ "$rp" = "$POD_ROLE_ARN" ] || die "the Pod Identity association $assoc of $NAMESPACE/$SA points at '$rp', not $POD_ROLE_ARN; changed nothing"
  fi
  local pol=""; q pol aws secretsmanager get-resource-policy --secret-id "$SECRET_NAME" --query ResourcePolicy --output text
  [ -n "$pol" ] && [ "$(jq -S -c . <<<"$pol" 2>/dev/null)" = "$(secret_policy | jq -S -c .)" ] || miss="$miss secret-resource-policy"
  if [ -n "$miss" ]; then P_RESULT=CREATE; P_MSG="missing:$miss ($NAMESPACE/$SA -> $POD_ROLE)"; else P_RESULT=SKIP; P_MSG="ServiceAccount, Pod Identity association $assoc and the secret's resource policy are in place"; fi
}
do_pod_identity() {
  ensure_kubeconfig; [ -n "${POD_ROLE_ARN:-}" ] || die "no pod role recorded: run step pod-role first"
  jq -nc --arg n "$SA" --arg ns "$NAMESPACE" --arg p "$PREFIX" '{apiVersion:"v1",kind:"ServiceAccount",metadata:{name:$n,namespace:$ns,labels:{"app.kubernetes.io/managed-by":"lp","lp/project":$p}},automountServiceAccountToken:false}' \
    | kc apply -f - >/dev/null || die "kubectl apply serviceaccount failed"
  local assoc=""; q assoc aws eks list-pod-identity-associations --cluster-name "$CLUSTER" --namespace "$NAMESPACE" --service-account "$SA" --query 'associations[0].associationId' --output text
  if [ -z "$assoc" ]; then
    assoc=$(aws eks create-pod-identity-association --cluster-name "$CLUSTER" --namespace "$NAMESPACE" --service-account "$SA" --role-arn "$POD_ROLE_ARN" --tags "Project=$PREFIX" --query association.associationId --output text) \
      || die "eks create-pod-identity-association failed"
    log "created Pod Identity association $assoc"
  fi
  state_set ASSOC_ID "$assoc"
  local w; w=$(mktemp); secret_policy > "$w"
  aws secretsmanager put-resource-policy --secret-id "$SECRET_NAME" --resource-policy "file://$w" >/dev/null || { rm -f "$w"; die "secretsmanager put-resource-policy failed"; }
  rm -f "$w"; log "the secret's resource policy grants $POD_ROLE secretsmanager:GetSecretValue and nothing else"
}

# ====================================================================================================== demo-image
DEMO_FILES="Dockerfile requirements.txt app.py readings.py no_attestation.py attested_recipient.py"
image_tag() { local f h=""; for f in $DEMO_FILES; do h="$h$(cat "$ROOT/infra/demo/$f")"; done; printf '%s' "$h$DEMO_BASE_IMAGE" | { sha256sum 2>/dev/null || shasum -a 256; } | cut -c1-12 | sed 's/^/v1-/'; }
probe_demo_image() {
  local tag dg="" rr=""; tag=$(image_tag)
  q rr aws ecr describe-repositories --repository-names "$DEMO_REPO" --query 'repositories[0].repositoryName' --output text
  [ -z "$rr" ] || q dg aws ecr describe-images --repository-name "$DEMO_REPO" --image-ids "imageTag=$tag" --query 'imageDetails[0].imageDigest' --output text
  if [ -n "$dg" ]; then
    if [ "${IMAGE_DIGEST:-}" = "$dg" ] && [ "${IMAGE_TAG:-}" = "$tag" ]; then P_RESULT=SKIP; P_MSG="$DEMO_REPO:$tag published ($dg)"
    else P_RESULT=FIX; P_MSG="$DEMO_REPO:$tag is published ($dg) but not recorded: record it"; fi
  else P_RESULT=CREATE; P_MSG="build $DEMO_REPO:$tag on the build host (docker, base image $DEMO_BASE_IMAGE) and push it with the build host's role"; fi
}
do_demo_image() {
  local tag dg="" t uri; tag=$(image_tag); uri="$REG/$DEMO_REPO:$tag"
  q dg aws ecr describe-images --repository-name "$DEMO_REPO" --image-ids "imageTag=$tag" --query 'imageDetails[0].imageDigest' --output text
  if [ -z "$dg" ]; then
    bundle_from_ami; need_builder; ensure_remote; write_remote_env
    bsh_cmd "bash /opt/lp/remote/tools.sh docker-prepare" 24 || { tail -n 8 <<<"$BOUT" >&2; die "docker on the build host: $(bval ERROR)"; }
    [ -z "$(bval ERROR)" ] || die "docker on the build host: $(bval ERROR)"
    t=$(mktemp -d); (cd "$ROOT/infra/demo" && tar czf "$t/ctx.tgz" $DEMO_FILES)
    bship "$t/ctx.tgz" /opt/lp/ctx.tgz; rm -rf "$t"
    bsh_cmd "bash /opt/lp/remote/tools.sh image-build /opt/lp/ctx.tgz $uri '$DEMO_BASE_IMAGE'" 48 || { tail -n 25 <<<"$BOUT" >&2; die "image build on the build host failed: $(bval ERROR)"; }
    [ -z "$(bval ERROR)" ] || die "image build: $(bval ERROR)"
    dg=$(bval IMAGE_DIGEST); [[ "$dg" =~ ^sha256:[0-9a-f]{64}$ ]] || die "no image digest from the build host"
    log "published $uri ($dg)"
  fi
  state_set IMAGE_TAG "$tag"; state_set IMAGE_DIGEST "$dg"
}

# ====================================================================================================== policy
# The Cedar policy pins the image digest, the whole pod spec (env values included) and the guest; the predicted PCR17 is the SHA-384 of
# that policy and the KMS key releases only to it. ANY change (new image digest, a different env value, a regenerated secret, a new
# bundle) is a new PCR17 = a key policy update: this step is the re-runnable "regenerate policy" step.
POD_NAME_APPROVED=sbx-demo; POD_NAME_CHANGED=sbx-demo-changed; POD_NAME_CONTROL=sbx-demo-control
pod_json() {   # pod_json <name> <variant> : the confidential demo pod (blueprint secrets-manager-secret, DEMO_VARIANT is the one pinned value that differs)
  jq -n --arg name "$1" --arg variant "$2" --arg ns "$NAMESPACE" --arg sa "$SA" --arg image "$REG/$DEMO_REPO@$IMAGE_DIGEST" --arg region "$REGION" \
        --arg secret "$SECRET_ARN" --arg key "$KMS_KEY_ARN" --arg len "$EXPECTED_LENGTH" --arg sha "$EXPECTED_SHA256" \
        --argjson tol "$(tolerations_json)" --argjson sel "$(selector_json)" '{
    apiVersion: "v1", kind: "Pod",
    metadata: {name: $name, namespace: $ns, labels: {"app.kubernetes.io/name": $name, "app.kubernetes.io/managed-by": "lp"}},
    spec: ({runtimeClassName: "confidential-sandbox", serviceAccountName: $sa, restartPolicy: "Never", hostname: "sbx-demo",
      automountServiceAccountToken: false, enableServiceLinks: false, terminationGracePeriodSeconds: 0,
      securityContext: {runAsUser: 65534, runAsGroup: 65534, runAsNonRoot: true, supplementalGroupsPolicy: "Strict", seccompProfile: {type: "RuntimeDefault"}},
      containers: [{name: "main", image: $image,
        env: [{name: "AWS_REGION", value: $region}, {name: "AWS_DEFAULT_REGION", value: $region}, {name: "SECRET_ID", value: $secret}, {name: "KMS_KEY_ARN", value: $key},
              {name: "EXPECTED_LENGTH", value: $len}, {name: "EXPECTED_SHA256", value: $sha}, {name: "DEMO_VARIANT", value: $variant}],
        securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}},
        resources: {requests: {cpu: "1", memory: "1Gi"}, limits: {cpu: "1", memory: "1Gi"}}}]}
      + (if ($tol | length) > 0 then {tolerations: $tol} else {} end) + (if ($sel | length) > 0 then {nodeSelector: $sel} else {} end))}'
}
control_pod_json() {   # the same role, the same image, an ordinary pod (no runtime class): no attestation document
  jq -n --arg name "$POD_NAME_CONTROL" --arg ns "$NAMESPACE" --arg sa "$SA" --arg image "$REG/$DEMO_REPO@$IMAGE_DIGEST" --arg region "$REGION" --arg secret "$SECRET_ARN" --arg key "$KMS_KEY_ARN" \
        --argjson tol "$(tolerations_json)" --argjson sel "$(selector_json)" '{
    apiVersion: "v1", kind: "Pod", metadata: {name: $name, namespace: $ns, labels: {"app.kubernetes.io/managed-by": "lp"}},
    spec: ({serviceAccountName: $sa, restartPolicy: "Never", automountServiceAccountToken: false, enableServiceLinks: false, terminationGracePeriodSeconds: 0,
      securityContext: {runAsUser: 65534, runAsGroup: 65534, runAsNonRoot: true, seccompProfile: {type: "RuntimeDefault"}},
      containers: [{name: "main", image: $image, command: ["python", "/app/no_attestation.py"],
        env: [{name: "AWS_REGION", value: $region}, {name: "AWS_DEFAULT_REGION", value: $region}, {name: "SECRET_ID", value: $secret}, {name: "KMS_KEY_ARN", value: $key}],
        securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}},
        resources: {requests: {cpu: "100m", memory: "256Mi"}, limits: {cpu: "100m", memory: "256Mi"}}}]}
      + (if ($tol | length) > 0 then {tolerations: $tol} else {} end) + (if ($sel | length) > 0 then {nodeSelector: $sel} else {} end))}'
}
policy_fp() {   # fingerprint of everything the measurement depends on
  { pod_json "$POD_NAME_APPROVED" approved; [ -z "$(profile_file)" ] || cat "$(profile_file)"; echo "$GENPOLICY_PROFILE ${AMI_BUNDLE:-} ${AMI_SHIM_SHA256:-}"; } | { sha256sum 2>/dev/null || shasum -a 256; } | cut -c1-16
}
policy_inputs_ready() { [ -n "${IMAGE_DIGEST:-}" ] && [ -n "${SECRET_ARN:-}" ] && [ -n "${KMS_KEY_ARN:-}" ] && [ -n "${EXPECTED_SHA256:-}" ] && [ -n "${POD_ROLE_ARN:-}" ]; }
probe_policy() {
  policy_inputs_ready || { if [ "$DRY" = 1 ]; then P_RESULT=CREATE; P_MSG="genpolicy ON THE BUILD HOST for the approved pod -> predicted PCR17 -> key policy AttestedDecryptDemo (needs the image, secret and pod role of the steps before)"; return; fi; die "missing inputs (image / secret / key / pod role): run the steps before"; }
  local fp live="" f; fp=$(policy_fp)
  qt live aws kms get-key-policy --key-id "$KMS_KEY_ID" --policy-name default --query Policy --output text
  f=$(mktemp); printf '%s' "$live" > "$f"
  if [ "${POLICY_FP:-}" = "$fp" ] && [ -n "${PCR17:-}" ] && kp_verify "$f" "${POD_ROLE_ID:-}" \
     && [ "$(jq -r '.Statement[] | select(.Sid == "AttestedDecryptDemo") | .Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR17"]' "$f")" = "$PCR17" ]; then
    P_RESULT=SKIP; P_MSG="policy up to date: PCR17 ${PCR17:0:16}... is in the key policy (inputs fingerprint $fp)"
  elif [ -n "${POLICY_FP:-}" ]; then P_RESULT=FIX; P_MSG="the inputs changed ($POLICY_FP -> $fp: image digest, env value, secret, bundle or profile): regenerate the policy, new PCR17, update the key policy"
  else P_RESULT=CREATE; P_MSG="genpolicy ON THE BUILD HOST for the approved pod (image $DEMO_REPO@${IMAGE_DIGEST:0:19}..., profile $GENPOLICY_PROFILE) -> predicted PCR17 -> key policy AttestedDecryptDemo"; fi
  rm -f "$f"
}
do_policy() {
  local fp pj
  fp=$(policy_fp); pj=$(mktemp); pod_json "$POD_NAME_APPROVED" approved > "$pj"
  genpolicy_remote "$pj" approved; rm -f "$pj"
  log "predicted PCR17 for the approved pod: $GP_PCR17"
  kp_rmw "$KMS_KEY_ARN" demo "$POD_ROLE_ARN" "$GP_PCR17" "${POD_ROLE_ID:-}"
  state_set PCR17 "$GP_PCR17"; state_set POLICY_FP "$fp"
  log "the gate now releases the secret only to this measurement; waiting ${KMS_POLICY_WAIT}s for the key policy to be in force everywhere"
  nap "$KMS_POLICY_WAIT"
}

# ====================================================================================================== demo-run
wait_pod_finish() {   # wait_pod_finish <pod> <tries> : prints Succeeded|Failed or nothing
  local i ph
  for i in $(seq 1 "$2"); do
    ph=$(kc get pod "$1" -n "$NAMESPACE" -o jsonpath='{.status.phase}' 2>/dev/null || true)
    if [ "$ph" = Succeeded ] || [ "$ph" = Failed ]; then printf '%s' "$ph"; return 0; fi
    nap 5
  done
  return 0
}
decrypt_denied() {   # the failure must be an authorization denial of kms:Decrypt (not throttling, not a network error, not a denied Secrets Manager read)
  grep -Eiq 'AccessDenied|not authorized|explicit deny' "$1" && grep -Eiq 'calling the Decrypt operation' "$1"
}
apply_pod() {   # apply_pod <pod.json> <policy-b64-or-empty>
  local name; name=$(jq -r .metadata.name "$1")
  kc delete pod "$name" -n "$NAMESPACE" --ignore-not-found --wait=true --timeout=5m >/dev/null || die "cannot delete the old pod $name"
  if [ -n "$2" ]; then jq --arg p "$2" '.metadata.annotations["sandbox.amazonaws.com/policy"] = $p' "$1" | kc apply -f - >/dev/null || die "kubectl apply pod $name failed"
  else kc apply -f "$1" >/dev/null || die "kubectl apply pod $name failed"; fi
}
RESULTS=""
case_result() { RESULTS="$RESULTS$1 $2 $3"$'\n'; printf '%s demo-run %s: %s\n' "$2" "$1" "$3"; [ "$2" = PASS ] || ANY_FAIL=1; }
probe_demo_run() {
  policy_inputs_ready && [ -n "${PCR17:-}" ] || { if [ "$DRY" = 1 ]; then P_RESULT=CREATE; P_MSG="approved pod (expect Succeeded), changed pod (one env value differs: expect refused), control pod (same role, no attestation: expect refused)"; return; fi; die "missing inputs: run the steps before"; }
  if [ "${DEMO_RESULT:-}" = PASS ] && [ "${DEMO_FP:-}" = "${POLICY_FP:-x}" ]; then P_RESULT=SKIP; P_MSG="the demo already ran PASS for this policy ($POLICY_FP); delete DEMO_RESULT from .state/state.env to run it again"
  else P_RESULT=CREATE; P_MSG="approved pod (expect Succeeded), changed pod (expect refused), control pod (expect refused)"; fi
}
do_demo_run() {
  ensure_kubeconfig; RESULTS=""
  local lf phase pj pol cj attempt answered=0 live
  lf=$(mktemp)
  live=$(mktemp); retry_denied aws kms get-key-policy --key-id "$KMS_KEY_ID" --policy-name default --query Policy --output text > "$live" || die "cannot read the key policy"
  kp_verify "$live" "${POD_ROLE_ID:-}" || die "the live key policy is not the attestation gate: run --only policy"; rm -f "$live"
  # 1. approved
  pj=$(mktemp); pod_json "$POD_NAME_APPROVED" approved > "$pj"; apply_pod "$pj" "$(cat "$STATE/policy-approved.b64")"; rm -f "$pj"
  phase=$(wait_pod_finish "$POD_NAME_APPROVED" 180); pod_logs "$POD_NAME_APPROVED" > "$lf"
  if [ "$phase" = Succeeded ] && grep -Fqx "attested-secret-ok bytes=$EXPECTED_LENGTH sha256=$EXPECTED_SHA256" "$lf"; then
    case_result approved PASS "pod Succeeded, decrypted the secret inside the sandbox and validated it (length + sha256 marker)"
  else case_result approved FAIL "pod ended '${phase:-not finished in 15 min}'; last log lines: $(tail -n 3 "$lf" | tr '\n' ' ' | cut -c1-300)"; fi
  # 2. changed: ONE pinned env value differs -> another PCR17 -> the gate (still the approved one) refuses
  pj=$(mktemp); pod_json "$POD_NAME_CHANGED" changed > "$pj"
  genpolicy_remote "$pj" changed
  [ "$GP_PCR17" != "$PCR17" ] || die "the changed pod has the same PCR17 as the approved pod: the demonstration would show nothing"
  log "approved PCR17 ${PCR17:0:16}...  changed PCR17 ${GP_PCR17:0:16}..."
  apply_pod "$pj" "$(cat "$STATE/policy-changed.b64")"; rm -f "$pj"
  phase=$(wait_pod_finish "$POD_NAME_CHANGED" 180); pod_logs "$POD_NAME_CHANGED" > "$lf"
  if [ "$phase" = Failed ] && decrypt_denied "$lf"; then case_result changed PASS "pod Failed, KMS refused kms:Decrypt (the measurement differs from the approved one)"
  elif [ "$phase" = Succeeded ]; then case_result changed FAIL "the changed pod SUCCEEDED: the gate released the secret to a measurement it was not set to expect"
  else case_result changed FAIL "pod ended '${phase:-not finished}' without a kms:Decrypt authorization denial; log: $(tail -n 3 "$lf" | tr '\n' ' ' | cut -c1-300)"; fi
  # 3. control: the same role without attestation (up to 3 times: a pod that reached no decision says nothing)
  cj=$(mktemp); control_pod_json > "$cj"
  for attempt in 1 2 3; do
    apply_pod "$cj" ""
    phase=$(wait_pod_finish "$POD_NAME_CONTROL" 60); pod_logs "$POD_NAME_CONTROL" > "$lf"
    if [ -n "$phase" ] && grep -Eq '^result:[[:space:]]+[^[:space:]]' "$lf" && ! grep -Eq '^result:[[:space:]]+no decision$' "$lf"; then answered=1; break; fi
    log "control pod attempt $attempt reached no answer from KMS; replacing it"
  done
  rm -f "$cj"
  if [ "$answered" = 0 ]; then case_result control FAIL "the control pod never got an answer from KMS in three attempts (can pods in $NAMESPACE reach the KMS and Secrets Manager endpoints?)"
  elif grep -Eq '^secret:[[:space:]]+read [0-9]+ bytes of ciphertext' "$lf" && grep -Eq '^result:[[:space:]]+refused$' "$lf" && decrypt_denied "$lf"; then
    case_result control PASS "same role, no attestation: could read the ciphertext and was refused kms:Decrypt"
  else case_result control FAIL "the control pod was not refused for the right reason; log: $(tail -n 4 "$lf" | tr '\n' ' ' | cut -c1-300)"; fi
  rm -f "$lf"
  kc delete pod "$POD_NAME_CHANGED" "$POD_NAME_CONTROL" -n "$NAMESPACE" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  if grep -q ' FAIL ' <<<"$RESULTS"; then state_set DEMO_RESULT FAIL; else state_set DEMO_RESULT PASS; state_set DEMO_FP "$POLICY_FP"; fi
  log "demo result: $(grep -c ' PASS ' <<<"$RESULTS") of 3 cases PASS ($(awk '{print $1":"$2}' <<<"$RESULTS" | tr '\n' ' '))"
}

# ====================================================================================================== stop-builder
probe_stop_builder() {
  builder_state
  case "$B_STATE" in
    running|pending) P_RESULT=CREATE; P_MSG="stop the build host $BUILDER_ID (stopped, not terminated: its root volume is kept for the next build)" ;;
    stopping|stopped) P_RESULT=SKIP; P_MSG="build host $BUILDER_ID is $B_STATE" ;;
    *) P_RESULT=SKIP; P_MSG="no build host" ;;
  esac
}
do_stop_builder() { aws ec2 stop-instances --instance-ids "$BUILDER_ID" >/dev/null || die "ec2 stop-instances failed"; aws ec2 wait instance-stopped --instance-ids "$BUILDER_ID"; log "build host $BUILDER_ID stopped"; }

# ====================================================================================================== main
acct=$(aws sts get-caller-identity --query Account --output text 2>/dev/null) || die "aws sts get-caller-identity failed: no credentials?"
[ "$acct" = "$ACCOUNT" ] || die "the credentials are for account $acct, lp.env says $ACCOUNT"
for c in jq kubectl base64 python3 openssl; do command -v "$c" >/dev/null 2>&1 || die "$c is required"; done
if [ "$DRY" = 0 ]; then
  LOGF="$STATE/deploy-$(date -u +%Y%m%dT%H%M%SZ).log"
  exec > >(tee -a "$LOGF") 2>&1
  say "log: $LOGF"
fi
say "PREFIX=$PREFIX REGION=$REGION CLUSTER=$CLUSTER NODEGROUP=$NG ARCH=$ARCH FIRECRACKER=$FIRECRACKER_VERSION($FIRECRACKER_SOURCE) $([ "$DRY" = 1 ] && echo '(dry run: read-only calls only)')"
run=0; [ -n "$FROM" ] || [ -n "$ONLY" ] || run=1
declare -a SUMMARY=()
for s in $STEPS; do
  if [ "$run" = 0 ]; then
    if [ -n "$FROM" ] && [ "$s" = "$FROM" ]; then run=1; fi
    if [ -n "$ONLY" ] && [ "$s" = "$ONLY" ]; then run=2; fi
    [ "$run" != 0 ] || continue
  fi
  fn="${s//-/_}"
  P_RESULT=""; P_MSG=""
  state_load
  "probe_$fn"
  say "$P_RESULT $s $P_MSG"
  SUMMARY+=("$P_RESULT")
  if [ "$DRY" = 0 ]; then
    case "$P_RESULT" in
      SKIP) ;;
      MISSING) if [ "$s" = vendor ]; then v_check_local || die "$V_ERR"; fi; die "$P_MSG" ;;
      *) "do_$fn"; say "DONE $s" ;;
    esac
  fi
  [ "$run" != 2 ] || break
done
if [ "$DRY" = 1 ]; then
  say "dry run: $(printf '%s\n' "${SUMMARY[@]}" | sort | uniq -c | awk '{printf "%s %s, ", $2, $1}' | sed 's/, $//') - nothing was changed"
  [ "$V_FATAL" = 0 ] || { say "dry run: at least one step cannot run until the missing prerequisite above is provided"; exit 1; }
  exit 0
fi
if [ "$ANY_FAIL" != 0 ]; then say "deploy finished with FAILED demo cases (see above)"; exit 1; fi
say "deploy finished: every step ok"
