#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# infra/remote/tools.sh <action> [args] - runs ON THE BUILD HOST (as root, through SSM); shipped with infra/ssm-ship.sh.
# Reads /opt/lp/env. Prints 'LP_<NAME>=<value>' lines.
#   genpolicy-tools                       public bucket -> runtime archive of the AMI's bundle, SHA256SUM.sig verified with the AWS public key, genpolicy extracted
#   genpolicy-run <manifest.json> <profile.yaml|builtin:confidential> <name>
#                                         Cedar policy + predicted PCR17 for one pod manifest (registry credentials = the build host's own role)
#   genpolicy-fetch <name>                prints the policy (base64, between LP_POLICY_B64_BEGIN / END) and the PCR17 section of the generator's log
#   docker-prepare                        installs and starts docker (not baked into the node AMI: the AMI is created before this)
#   image-build <ctx.tgz> <uri> <base-image>   docker build + push to ECR with the build host's role; prints LP_IMAGE_DIGEST
set -u
. /opt/lp/env
L=/opt/lp; G=$L/gp
case "$ARCH" in x86_64) GARCH=amd64 ;; aarch64) GARCH=arm64 ;; esac
REG=$ACCOUNT.dkr.ecr.$REGION.amazonaws.com
case "${1:-}" in
genpolicy-tools)
  B=https://amazon-eks.s3.us-west-2.amazonaws.com/$K8S_PATCH/$BUNDLE_DATE/nitro-sandboxes-runtime/linux/$GARCH
  mkdir -p $G && cd $G || exit 1
  if [ -x $G/eks-nitro-sandbox-genpolicy ] && [ "$(cat $G/.bundle 2>/dev/null)" = "$K8S_PATCH/$BUNDLE_DATE/$GARCH" ]; then echo "LP_GENPOLICY=present"; echo "LP_GENPOLICY_SHA256=$(sha256sum $G/eks-nitro-sandbox-genpolicy | cut -d' ' -f1)"; exit 0; fi
  for f in nitro-sandboxes-runtime.tar.gz SHA256SUM SHA256SUM.sig; do curl -fsS --retry 3 -m 600 -o $f $B/$f || { echo "LP_ERROR=download of $B/$f failed"; exit 1; }; done
  # public key of the signed release checksums: AWS documentation, "download the Nitro Sandboxes binaries"
  cat > pub.pem <<'EOP'
-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAESqdVXO82n+Zh5+IFLh1xjmxZLkjjZWvf
DCS927SdVYjP0AZ92XCxS+ucrs9cjuNlTaDARTHov2XVfMVgau8TEPFKGDRmVZXJ
c25CVihKHLFK8T8hNMIL+fbGcvE2fwIO
-----END PUBLIC KEY-----
EOP
  openssl dgst -sha384 -verify pub.pem -signature SHA256SUM.sig SHA256SUM >/dev/null 2>&1 || { echo "LP_ERROR=SHA256SUM.sig does not verify with the AWS public key"; exit 1; }
  echo "LP_SIGNATURE=verified"
  tar xzf nitro-sandboxes-runtime.tar.gz || { echo "LP_ERROR=cannot extract the runtime archive"; exit 1; }
  sha256sum -c SHA256SUM >/dev/null 2>&1 || { echo "LP_ERROR=sha256sum -c SHA256SUM failed after extraction"; exit 1; }
  echo "LP_SIGNED_SHIM_SHA256=$(awk '$2=="containerd-shim-nitro-sandbox-v2"{print $1}' SHA256SUM)"
  echo "LP_GENPOLICY_SHA256=$(sha256sum eks-nitro-sandbox-genpolicy | cut -d' ' -f1)"
  rm -f nitro-sandboxes-runtime.tar.gz; echo "$K8S_PATCH/$BUNDLE_DATE/$GARCH" > .bundle; echo "LP_GENPOLICY=installed" ;;
genpolicy-run)
  MAN=$2; PROF=$3; NAME=$4
  [[ "$NAME" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || { echo "LP_ERROR=bad name"; exit 2; }
  mkdir -p $G/out $G/home/.docker; chmod 700 $G/home
  TOK=$(aws ecr get-login-password --region "$REGION") || { echo "LP_ERROR=ecr get-login-password failed on the build host"; exit 1; }
  ( umask 077; printf 'AWS:%s' "$TOK" | base64 -w0 | python3 -c 'import sys,json; print(json.dumps({"auths":{sys.argv[1]:{"auth":sys.stdin.read()}}}))' "$REG" > $G/home/.docker/config.json ); unset TOK
  if [ "$PROF" = builtin:confidential ]; then PA="--profile confidential"; else PA="--profile $PROF"; fi
  rm -f $G/out/$NAME.b64 $G/out/$NAME.log
  # shellcheck disable=SC2086
  HOME=$G/home $G/eks-nitro-sandbox-genpolicy $PA --with-pod-identity --output-file-b64 $G/out/$NAME.b64 "$MAN" > $G/out/$NAME.log 2>&1; RC=$?
  rm -f $G/home/.docker/config.json
  echo "LP_GP_RC=$RC"; [ "$RC" -eq 0 ] || tail -n 20 $G/out/$NAME.log ;;
genpolicy-fetch)
  NAME=$2; echo LP_POLICY_B64_BEGIN; tr -d '\r\n' < $G/out/$NAME.b64; echo; echo LP_POLICY_B64_END
  # only the PCR17 section of the log: the whole log (the Cedar policy, ~250 lines) is cut by the SSM output tail (live finding: the BEGIN markers got lost); the full log stays in $G/out/$NAME.log
  echo LP_GP_LOG_BEGIN; sed -n '/^--- Predicted PCR17 ---/,$p' $G/out/$NAME.log | head -n 12; echo LP_GP_LOG_END ;;
docker-prepare)
  command -v docker >/dev/null 2>&1 || dnf install -y docker >$L/dnf-docker.log 2>&1 || { tail -5 $L/dnf-docker.log; echo "LP_ERROR=dnf install docker failed"; exit 1; }
  systemctl enable --now docker >/dev/null 2>&1; docker info >/dev/null 2>&1 || { echo "LP_ERROR=docker does not run"; exit 1; }
  echo "LP_DOCKER=$(docker --version | head -1)" ;;
image-build)
  CTX=$2; URI=$3; BASE=$4; R=${URI#*/}; REPO=${R%%:*}; TAG=${R##*:}
  rm -rf $L/ctx; mkdir -p $L/ctx; tar xzf "$CTX" -C $L/ctx || { echo "LP_ERROR=cannot extract the build context"; exit 1; }
  aws ecr get-login-password --region "$REGION" | docker login --username AWS --password-stdin "$REG" >/dev/null 2>&1 || { echo "LP_ERROR=docker login to ECR failed"; exit 1; }
  ( cd $L/ctx && docker build --build-arg "BASE_IMAGE=$BASE" -f Dockerfile -t "$URI" . ) >$L/image-build.log 2>&1 || { tail -n 25 $L/image-build.log; echo "LP_ERROR=docker build failed"; exit 1; }
  docker push "$URI" >>$L/image-build.log 2>&1 || { tail -n 15 $L/image-build.log; echo "LP_ERROR=docker push failed"; exit 1; }
  DG=$(aws ecr describe-images --region "$REGION" --repository-name "$REPO" --image-ids "imageTag=$TAG" --query 'imageDetails[0].imageDigest' --output text)
  [[ "$DG" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "LP_ERROR=cannot read the digest of $URI"; exit 1; }
  rm -rf $L/ctx; echo "LP_IMAGE_DIGEST=$DG" ;;
*) echo "usage: tools.sh genpolicy-tools|genpolicy-run|genpolicy-fetch|docker-prepare|image-build" >&2; exit 2 ;;
esac
