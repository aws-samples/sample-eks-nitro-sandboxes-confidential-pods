#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# infra/remote/ami.sh <action> - runs ON THE BUILD HOST (as root, through SSM). Shipped by lp/10-deploy.sh with infra/ssm-ship.sh.
# Reads /opt/lp/env (written by the deploy script: validated values only). Prints 'LP_<NAME>=<value>' lines the deploy parses.
#   discover   Kubernetes patch version of the base AMI, newest bundle date in the public bucket that has the runtime for ARCH
#   fetch-fc   FIRECRACKER_SOURCE=ecr: pull the Firecracker artifact from ECR, check its sha256 against FC_SHA256
#   build      run the unmodified install-pod-isolation.sh detached (log /opt/lp/build.log, result /opt/lp/build.done)
#   verify     after the reboot: the node components are in place; prints LP_VERIFY_OK or LP_VERIFY_FAIL <reason>
#   clean      remove build leftovers before the AMI is created
set -u
. /opt/lp/env
L=/opt/lp; W=$L/work; OV=$L/remote/ami-overlay
case "$ARCH" in x86_64) GARCH=amd64 ;; aarch64) GARCH=arm64 ;; *) echo "LP_ERROR=bad ARCH $ARCH"; exit 2 ;; esac
BUCKET_REGION=us-west-2; BUCKET=amazon-eks
s3ls() { aws --no-sign-request --region "$BUCKET_REGION" s3 ls "$@"; }
case "${1:-}" in
discover)
  # the EKS AL2023 AMI ships kubelet as a plain binary (live: `rpm -q kubelet` prints "package kubelet is not installed" on STDOUT, rc 1)
  KV=$(kubelet --version 2>/dev/null | sed -n 's/^Kubernetes v\([0-9.]*\).*/\1/p')   # e.g. 1.36.5
  [ -n "$KV" ] || KV=$(rpm -q --qf '%{VERSION}\n' kubelet 2>/dev/null | grep -E '^1\.[0-9]+\.[0-9]+$' | head -1)
  echo "LP_KUBELET_VERSION=$KV"
  PATCH="${K8S_PATCH:-$KV}"
  [[ "$PATCH" =~ ^1\.[0-9]+\.[0-9]+$ ]] || { echo "LP_ERROR=cannot determine the Kubernetes patch version (kubelet '$KV', K8S_PATCH '${K8S_PATCH:-}')"; exit 1; }
  echo "LP_K8S_PATCH=$PATCH"
  if [ -n "${BUNDLE_DATE:-}" ]; then DATES="$BUNDLE_DATE"
  else DATES=$(s3ls "s3://$BUCKET/$PATCH/" 2>/dev/null | awk '$1=="PRE"{gsub("/","",$2); print $2}' | grep -E '^20[0-9]{2}-[0-9]{2}-[0-9]{2}$' | sort -r)
  fi
  [ -n "$DATES" ] || { echo "LP_ERROR=no bundle found under s3://$BUCKET/$PATCH/ (the public bucket is read anonymously through the NAT; check the egress allow-list)"; exit 1; }
  for d in $DATES; do
    if s3ls "s3://$BUCKET/$PATCH/$d/nitro-sandboxes-runtime/linux/$GARCH/nitro-sandboxes-runtime.tar.gz" >/dev/null 2>&1; then
      echo "LP_BUNDLE_DATE=$d"; echo "LP_BUNDLES_SEEN=$(echo $DATES | wc -w | tr -d ' ')"; exit 0
    fi
  done
  echo "LP_ERROR=none of the bundles under s3://$BUCKET/$PATCH/ ($(echo $DATES | tr '\n' ' ')) has nitro-sandboxes-runtime for $GARCH"; exit 1 ;;
fetch-fc)
  mkdir -p $L/fc; F=firecracker-$FC_VERSION-$ARCH.tgz
  MF=$(aws ecr batch-get-image --region "$REGION" --repository-name "$FC_REPO" --image-ids "imageTag=$FC_TAG" \
        --accepted-media-types application/vnd.oci.image.manifest.v1+json --query 'images[0].imageManifest' --output text) || { echo "LP_ERROR=ecr batch-get-image failed"; exit 1; }
  LAYER=$(echo "$MF" | python3 -c 'import json,sys; m=json.load(sys.stdin); print(m["layers"][0]["digest"] if len(m["layers"])==1 else "ERR")' 2>/dev/null)
  [ "$LAYER" = "sha256:$FC_SHA256" ] || { echo "LP_ERROR=ECR $FC_REPO:$FC_TAG layer is '$LAYER', expected sha256:$FC_SHA256 (run lp/10-deploy.sh --only vendor)"; exit 1; }
  URL=$(aws ecr get-download-url-for-layer --region "$REGION" --repository-name "$FC_REPO" --layer-digest "$LAYER" --query downloadUrl --output text) || { echo "LP_ERROR=get-download-url-for-layer failed"; exit 1; }
  curl -fsSL --retry 3 -o $L/fc/$F "$URL" || { echo "LP_ERROR=download of the layer from ECR failed"; exit 1; }
  GOT=$(sha256sum $L/fc/$F | cut -d' ' -f1)
  [ "$GOT" = "$FC_SHA256" ] || { echo "LP_ERROR=sha256 of the downloaded Firecracker tarball is $GOT, expected $FC_SHA256"; rm -f $L/fc/$F; exit 1; }
  echo "$FC_SHA256  $F" > $L/fc/$F.sha256.txt
  echo "LP_FC_SHA256=$GOT"; echo "LP_FC_FILE=$L/fc/$F" ;;
build)
  [ "$(cd $OV && sha256sum -c SHA256SUMS >/dev/null 2>&1 && echo ok)" = ok ] || { echo "LP_ERROR=ami-overlay does not match SHA256SUMS"; exit 1; }
  rm -f $L/build.done; mkdir -p $W; rm -rf "${W:?}"/*
  cp -r $OV/helpers $OV/pod-isolation $W/
  command -v set-kernel-arg >/dev/null 2>&1 || install -m 0755 $OV/set-kernel-arg /usr/bin/set-kernel-arg
  cat > $L/run-build.sh <<EOS
#!/usr/bin/env bash
exec > $L/build.log 2>&1
date -u +"START %FT%TZ"; echo "kernel before: \$(uname -r)"
export ENABLE_POD_ISOLATION=true KUBERNETES_VERSION=$K8S_PATCH KUBERNETES_BUILD_DATE=$BUNDLE_DATE BINARY_BUCKET_NAME=$BUCKET BINARY_BUCKET_REGION=$BUCKET_REGION \\
  WORKING_DIR=$W POD_ISOLATION_FIRECRACKER_VERSION=$FC_VERSION
if [ "$FIRECRACKER_SOURCE" = ecr ]; then
  export FC_LOCAL_TGZ=$L/fc/firecracker-$FC_VERSION-$ARCH.tgz FC_LOCAL_SHA=$L/fc/firecracker-$FC_VERSION-$ARCH.tgz.sha256.txt FC_VERSION=$FC_VERSION FC_ARCH=$ARCH
  . $L/remote/fc-curl-wrapper.sh; export -f curl
fi
S=\$(date +%s)
bash $OV/install-pod-isolation.sh
RC=\$?
echo "install-pod-isolation.sh exit=\$RC seconds=\$((\$(date +%s) - S))"; date -u +"END %FT%TZ"
echo \$RC > $L/build.done
EOS
  chmod +x $L/run-build.sh; nohup setsid $L/run-build.sh >/dev/null 2>&1 &
  echo "LP_STARTED=1" ;;
verify)
  F=""; chk() { [ "$1" ] || F="$F $2;"; }
  [ -c /dev/nitro_enclaves ] && R1=1 || R1=""; chk "$R1" "no /dev/nitro_enclaves"
  grep -q 'nitro_enclaves.mempool=95%-1G' /proc/cmdline && R2=1 || R2=""; chk "$R2" "mempool kernel argument missing"
  command -v containerd-shim-nitro-sandbox-v2 >/dev/null && R3=1 || R3=""; chk "$R3" "shim missing"
  FCV=$(firecracker --version 2>/dev/null | head -1); case "$FCV" in *"${FC_VERSION#v}"*) R4=1 ;; *) R4="" ;; esac; chk "$R4" "firecracker version '$FCV' is not $FC_VERSION"
  command -v jailer >/dev/null && R5=1 || R5=""; chk "$R5" "jailer missing"
  systemctl is-enabled cri-proxy.service >/dev/null 2>&1 && R6=1 || R6=""; chk "$R6" "cri-proxy.service not enabled"
  [ -s /etc/eks/nodeadm.d/10-pod-isolation.yaml ] && grep -q 'eks.amazonaws.com/nitro-sandbox=true' /etc/eks/nodeadm.d/10-pod-isolation.yaml && R7=1 || R7=""; chk "$R7" "nodeadm drop-in (kubelet label) missing"
  [ -s /var/lib/nitro-sandbox-images/latest.eif ] && [ -s /var/lib/nitro-sandbox-images/latest-disk.img ] && R8=1 || R8=""; chk "$R8" "guest image missing"
  [ -s /etc/containerd/nitro-sandbox.toml ] && R9=1 || R9=""; chk "$R9" "nitro-sandbox.toml missing"
  echo "LP_KERNEL=$(uname -r)"; echo "LP_FIRECRACKER=$FCV"
  echo "LP_SHIM_VERSION=$(containerd-shim-nitro-sandbox-v2 --version 2>&1 | head -1)"
  echo "LP_SHIM_SHA256=$(sha256sum /usr/bin/containerd-shim-nitro-sandbox-v2 2>/dev/null | cut -d' ' -f1)"
  echo "LP_EIF_SHA256=$(sha256sum /var/lib/nitro-sandbox-images/latest.eif 2>/dev/null | cut -d' ' -f1)"
  echo "LP_FC_BIN_SHA256=$(sha256sum /usr/bin/firecracker 2>/dev/null | cut -d' ' -f1)"
  if [ -z "$F" ]; then echo LP_VERIFY_OK; else echo "LP_VERIFY_FAIL$F"; fi ;;
clean)
  rm -rf $W $L/fc $L/gp $L/ctx /var/log/cloud-init*.log 2>/dev/null
  dnf clean all >/dev/null 2>&1
  systemctl stop cri-proxy 2>/dev/null; rm -f /run/nitro-sandbox/cri-proxy.sock
  journalctl --rotate >/dev/null 2>&1; journalctl --vacuum-time=1s >/dev/null 2>&1
  echo LP_CLEAN_OK; rm -rf /opt/lp ;;
reboot) (sleep 3; systemctl reboot) >/dev/null 2>&1 & echo LP_REBOOTING=1 ;;
*) echo "usage: ami.sh discover|fetch-fc|build|verify|clean|reboot" >&2; exit 2 ;;
esac
