#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# tests/lp-firecracker-selftest.sh - offline test of the Firecracker mirroring: the UNMODIFIED install_firecracker() of the AWS script, run
# with infra/remote/fc-curl-wrapper.sh, takes the tarball from a local file (no network); wrong version / other GitHub URLs are refused;
# other URLs go to the real curl; a wrong sha256 is caught by the AWS script's own check. Also: the overlay is the pinned copy.
set -u
source "$(dirname "$0")/lib-test.sh"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
AWSSCRIPT="$TROOT/infra/ami-overlay/install-pod-isolation.sh"
VER=v1.18.0; ARCH=x86_64
# a tarball with the layout of the real release: release-<ver>-<arch>/{firecracker,jailer}-<ver>-<arch>
mkdir -p "$W/t/release-$VER-$ARCH"; printf '#!/bin/sh\necho Firecracker %s\n' "$VER" > "$W/t/release-$VER-$ARCH/firecracker-$VER-$ARCH"; printf '#!/bin/sh\necho jailer\n' > "$W/t/release-$VER-$ARCH/jailer-$VER-$ARCH"
tar czf "$W/fc.tgz" -C "$W/t" "release-$VER-$ARCH"; SHA=$(lp_sha256 "$W/fc.tgz" 2>/dev/null || shasum -a 256 "$W/fc.tgz" | cut -d' ' -f1)
echo "$SHA  firecracker-$VER-$ARCH.tgz" > "$W/fc.tgz.sha256.txt"
# extract the functions from the real, unmodified AWS script and run them with fake sudo / install
sed -n '/^resolve_firecracker_version()/,/^install_firecracker$/p' "$AWSSCRIPT" | sed '$d' > "$W/funcs.sh"
ok_eq "extracted resolve_firecracker_version + install_firecracker" "$(grep -c '^install_firecracker()' "$W/funcs.sh")" 1
cat > "$W/run.sh" <<EOT
set -u
ARCH=$ARCH; MIN_FIRECRACKER_VERSION=v1.18.0; POD_ISOLATION_FIRECRACKER_VERSION=\${FCV:-$VER}; WORKING_DIR=$W/work; mkdir -p \$WORKING_DIR
sudo() { "\$@"; }
install() { if [ "\$1" = -m ]; then shift 2; fi; mkdir -p "\$(dirname "\${@: -1}")"; cp "\$1" "\${@: -1}"; chmod 755 "\${@: -1}"; }
export FC_LOCAL_TGZ=$W/fc.tgz FC_LOCAL_SHA=\${SHAFILE:-$W/fc.tgz.sha256.txt} FC_VERSION=$VER FC_ARCH=$ARCH
. $TROOT/infra/remote/fc-curl-wrapper.sh; export -f curl
source $W/funcs.sh
install_firecracker
EOT
# install writes to /usr/bin/<name>: redirect by shadowing the path through a function wrapper
sed -i.bak "s#\"/usr/bin/\${binary}\"#\"$W/bin/\${binary}\"#" "$W/funcs.sh"; mkdir -p "$W/bin"
out=$(bash "$W/run.sh" 2>&1); rc=$?
ok_eq "install_firecracker with the wrapper: rc 0 and NO network" "$rc" 0
ok_has "it fetched the (local) tarball" "$out" "Fetching https://github.com/firecracker-microvm/firecracker/releases/download/$VER/firecracker-$VER-$ARCH.tgz"
ok_eq "firecracker and jailer were installed from the tarball" "$(ls "$W/bin" | tr '\n' ' ')" "firecracker jailer "
ok_eq "...and are the ones in the tarball" "$("$W/bin/firecracker")" "Firecracker $VER"
# wrong sha256 in the sidecar -> the AWS script's own check fails
echo "$(printf '0%.0s' $(seq 64))  x" > "$W/bad.sha"; out=$(SHAFILE="$W/bad.sha" bash "$W/run.sh" 2>&1); rc=$?
ok_eq "a wrong sha256 sidecar fails the AWS script's check" "$rc" 1; ok_has "...with the checksum mismatch message" "$out" "checksum mismatch for firecracker-$VER-$ARCH.tgz"
# the wrapper itself
( export FC_LOCAL_TGZ="$W/fc.tgz" FC_LOCAL_SHA="$W/fc.tgz.sha256.txt" FC_VERSION=$VER FC_ARCH=$ARCH; . "$TROOT/infra/remote/fc-curl-wrapper.sh"
  curl -fsS https://github.com/firecracker-microvm/firecracker/releases/latest > "$W/o1.txt" 2>&1; echo "latest=$?" > "$W/w.txt"
  curl -fsS https://github.com/firecracker-microvm/firecracker/releases/download/v1.99.0/firecracker-v1.99.0-$ARCH.tgz >> "$W/o1.txt" 2>&1; echo "otherver=$?" >> "$W/w.txt"
  curl -fsS https://release-assets.githubusercontent.com/x >> "$W/o1.txt" 2>&1; echo "cdn=$?" >> "$W/w.txt"
  echo hello > "$W/local.txt"; curl -fsS "file://$W/local.txt" > "$W/o2.txt" 2>&1; echo "passthrough=$? $(cat "$W/o2.txt")" >> "$W/w.txt" )
ok_has "the releases/latest redirect is refused" "$(cat "$W/w.txt")" "latest=22"
ok_has "another Firecracker version is refused" "$(cat "$W/w.txt")" "otherver=22"
ok_has "the GitHub CDN host is refused" "$(cat "$W/w.txt")" "cdn=22"
ok_has "other URLs go to the real curl" "$(cat "$W/w.txt")" "passthrough=0 hello"
ok_has "the refusal says why" "$(cat "$W/o1.txt")" "FIRECRACKER_SOURCE=ecr: no GitHub access"
# the real release tarball, when it is in lp/vendor (downloaded by hand): same layout as assumed
RT="$TROOT/lp/vendor/firecracker-$VER-$ARCH.tgz"
if [ -s "$RT" ]; then ok_has "real release tarball has release-<ver>-<arch>/firecracker-<ver>-<arch>" "$(tar tzf "$RT")" "release-$VER-$ARCH/firecracker-$VER-$ARCH$"; ok_has "...and jailer" "$(tar tzf "$RT")" "release-$VER-$ARCH/jailer-$VER-$ARCH$"; else echo "(no real tarball in lp/vendor: layout check against the real file skipped)"; fi
# ami.sh discover on an EKS AL2023 base (live finding): kubelet is a plain binary, `rpm -q kubelet` prints "package kubelet is not installed" on stdout
mkdir -p "$W/fb"; printf '#!/bin/sh\necho "package kubelet is not installed"; exit 1\n' > "$W/fb/rpm"
printf '#!/bin/sh\necho "Kubernetes v1.36.5-eks-6e7947a"\n' > "$W/fb/kubelet"
printf '#!/bin/sh\ncase "$*" in *"s3://amazon-eks/1.36.5/"*) printf "                           PRE 2026-10-29/\\n                           PRE 2026-11-06/\\n";; *) printf "2026-11-06 x runtime.tar.gz\\n";; esac\n' > "$W/fb/aws"
chmod +x "$W/fb/"*; printf 'ARCH=x86_64\n' > "$W/fb/env"
sed "s#^\. /opt/lp/env#. $W/fb/env#" "$TROOT/infra/remote/ami.sh" > "$W/fb/ami.sh"
out=$(PATH="$W/fb:$PATH" bash "$W/fb/ami.sh" discover 2>&1); ok_has "discover reads the patch version from the kubelet binary (rpm -q says not installed)" "$out" "LP_K8S_PATCH=1.36.5"
# tools.sh genpolicy-fetch with a REAL-sized genpolicy log (live finding: ~250 lines of Cedar policy, the SSM tail of 200 lines cut the markers)
mkdir -p "$W/gp/out"; PC=$(printf 'ab%.0s' $(seq 48))
{ for i in $(seq 1 300); do echo "permit(principal, action == Agent::Action::\"X$i\", resource);"; done; echo "info: wrote base64 envelope to x.b64"; echo "--- Predicted PCR17 ---"; echo "$PC"; echo "--- KMS Key Policy Condition ---"; for i in $(seq 1 8); do echo '"Condition": {'; done; } > "$W/gp/out/approved.log"
echo "QUJD" > "$W/gp/out/approved.b64"
sed -e "s#^\. /opt/lp/env#ARCH=x86_64; ACCOUNT=1; REGION=r#" -e "s#^L=/opt/lp; G=\$L/gp#L=$W; G=$W/gp#" "$TROOT/infra/remote/tools.sh" > "$W/tools-t.sh"
fo=$(bash "$W/tools-t.sh" genpolicy-fetch approved | tail -n 200)
lg=$(sed -n '/^LP_GP_LOG_BEGIN$/,/^LP_GP_LOG_END$/p' <<<"$fo" | sed '1d;$d' > "$W/gp.log"; source "$TROOT/infra/lib.sh" 2>/dev/null; read_predicted_pcr17 "$W/gp.log")
ok_eq "genpolicy-fetch: the PCR17 is readable after the 200-line SSM tail" "$lg" "$PC"
ok_has "genpolicy-fetch: the policy markers survive too" "$fo" "^LP_POLICY_B64_BEGIN$"
# overlay pinned
check "overlay equals SHA256SUMS" bash -c "cd '$TROOT/infra/ami-overlay' && shasum -a 256 -c SHA256SUMS"
check "ami.sh passes an explicit version (no 'latest' lookup)" grep -q 'POD_ISOLATION_FIRECRACKER_VERSION=\$FC_VERSION' "$TROOT/infra/remote/ami.sh"
t_summary
