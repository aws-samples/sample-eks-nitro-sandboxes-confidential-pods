#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# infra/remote/fc-curl-wrapper.sh - source it, then `export -f curl`. Makes the UNMODIFIED AWS script install-pod-isolation.sh
# take Firecracker from a local file instead of github.com. The script's install_firecracker() runs exactly these curl calls:
#   curl ... --output <dir>/firecracker-<ver>-<arch>.tgz  https://github.com/firecracker-microvm/firecracker/releases/download/<ver>/firecracker-<ver>-<arch>.tgz
#   curl ... https://github.com/firecracker-microvm/firecracker/releases/download/<ver>/firecracker-<ver>-<arch>.tgz.sha256.txt   (stdout)
# (and, only for POD_ISOLATION_FIRECRACKER_VERSION=latest, a releases/latest redirect: we always pass an explicit version).
# Needs: FC_LOCAL_TGZ (the tarball), FC_LOCAL_SHA (file with the sha256 line), FC_VERSION, FC_ARCH.
# Any other github.com URL is refused (exit 22 like curl --fail); everything else is the real curl.
curl() {
  local url="" out="" a prev=""
  for a in "$@"; do
    [ "$prev" = "--output" ] && out="$a"
    case "$a" in https://*) url="$a" ;; esac
    prev="$a"
  done
  local base="https://github.com/firecracker-microvm/firecracker/releases/download/${FC_VERSION}/firecracker-${FC_VERSION}-${FC_ARCH}.tgz"
  case "$url" in
    "$base") [ -n "$out" ] || { echo "fc-curl-wrapper: no --output for $url" >&2; return 2; }
             cp "$FC_LOCAL_TGZ" "$out" ;;
    "$base.sha256.txt") cat "$FC_LOCAL_SHA" ;;
    https://github.com/*|https://*.githubusercontent.com/*) echo "fc-curl-wrapper: refusing $url (FIRECRACKER_SOURCE=ecr: no GitHub access)" >&2; return 22 ;;
    *) command curl "$@" ;;
  esac
}
