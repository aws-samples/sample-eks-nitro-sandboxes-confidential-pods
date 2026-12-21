#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# lp/lib-kp.sh - the KMS key policy of the attestation gate: build, read-modify-write, verify. Source after lib-lp.sh + infra/lib.sh.
# Template: infra/manifests/kms-key-policy.json. Verification: lp/kp-verify.jq (the gate is only worth anything if the live policy IS the gate).
KP_TEMPLATE="$LP_ROOT/infra/manifests/kms-key-policy.json"
KP_ZERO96=$(printf '0%.0s' $(seq 1 96))
# kp_sid <app>: Sid of the app's allow statement: AttestedDecrypt + the app name without '-' (Sids are alphanumeric; 'demo' -> AttestedDecryptDemo)
kp_sid() { local a="${1//-/}"; echo "AttestedDecrypt$(printf '%s' "${a:0:1}" | tr '[:lower:]' '[:upper:]')${a:1}"; }
# kp_born: stdout = the born-denied policy: the template without any AttestedDecrypt* statement, deny list = [all-zero measurement]
kp_born() {
  jq --arg acct "$ACCOUNT" --arg zero "$KP_ZERO96" 'del(._comment)
    | .Statement |= map(select(.Sid | startswith("AttestedDecrypt") | not))
    | .Statement |= map(.Principal |= (if type == "object" then {AWS: (.AWS | sub("<ACCOUNT_ID>"; $acct))} else . end))
    | (.Statement[] | select(.Sid == "DenyUnlessThePolicyMeasurementMatches").Condition.StringNotEqualsIgnoreCase["kms:RecipientAttestation:PCR17"]) = [$zero]' "$KP_TEMPLATE"
}
# kp_with_allow <app> <role-arn> <pcr17>: stdin = a key policy, stdout = the same with the app's allow statement set (added or replaced)
# and the deny list = the measurements of ALL AttestedDecrypt* statements (the all-zero entry is dropped once there is a real one)
kp_with_allow() {
  local sid; sid=$(kp_sid "$1")
  jq --arg sid "$sid" --arg role "$2" --arg pcr "$3" '
    (.Statement | map(select(.Sid == $sid)) | .[0]) as $old
    | .Statement |= (map(select(.Sid != $sid)) )
    | .Statement += [{Sid: $sid, Effect: "Allow", Principal: {AWS: $role}, Action: "kms:Decrypt", Resource: "*",
        Condition: {StringEqualsIgnoreCase: {"kms:RecipientAttestation:PCR17": $pcr, "kms:RecipientAttestation:PCR8:ServiceName": "eks.amazonaws.com"}}}]
    | ([.Statement[] | select(.Sid | startswith("AttestedDecrypt")) | .Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR17"]] | unique) as $all
    | (.Statement[] | select(.Sid == "DenyUnlessThePolicyMeasurementMatches").Condition.StringNotEqualsIgnoreCase["kms:RecipientAttestation:PCR17"]) = $all'
}
# kp_verify <policy-file> [<role-id>...]: 0 if the policy is the gate (lp/kp-verify.jq); the allow statements may name pod roles of this
# prefix (ARN) or one of the given unique role ids
kp_verify() {
  local f="$1"; shift
  jq -e --arg rolere "^arn:aws:iam::$ACCOUNT:role/$PREFIX-pod-[A-Za-z0-9._-]+\$" --argjson ids "$(printf '%s\n' "$@" | jq -R . | jq -s .)" \
     --from-file "$LP_DIR/kp-verify.jq" "$f" >/dev/null
}
# kp_put <key-arn> <policy-file>: PutKeyPolicy. A policy that names a role AWS created seconds ago is refused with
# MalformedPolicyDocumentException "invalid principals" until the role is visible to KMS: ONLY that error is retried (12 x 5 s, logged).
kp_put() {
  local key="$1" f="$2" i err rc
  err=$(mktemp)
  for i in $(seq 1 12); do
    rc=0; aws kms put-key-policy --key-id "$key" --policy-name default --policy "file://$f" 2>"$err" || rc=$?
    if [ "$rc" -eq 0 ]; then rm -f "$err"; return 0; fi
    if ! grep -Fq 'invalid principals' "$err"; then
      if grep -qE 'AccessDenied|not authorized' "$err" && [ "$i" -lt 6 ]; then
        log "AccessDenied for 'kms put-key-policy' - tag authorization of a new key can take a few seconds; retry $i/5 in 6s"; sleep 6; continue
      fi
      cat "$err" >&2; rm -f "$err"; return "$rc"
    fi
    log "kms put-key-policy: the new IAM role is not visible to KMS yet (invalid principals); retry $i/11 in 5s"; sleep 5
  done
  cat "$err" >&2; rm -f "$err"; return 1
}
# kp_get <key-arn>: stdout = the live policy (pretty JSON)
kp_get() { aws kms get-key-policy --key-id "$1" --policy-name default --query Policy --output text | jq .; }
# kp_rmw <key-arn> <app> <role-arn> <pcr17> [<role-id>]: read the live policy, set the app's allow + the deny list, verify the result
# BEFORE and AFTER writing. The two explicit Denies are never removed: kp_verify refuses a policy without them.
kp_rmw() {
  local key="$1" app="$2" role="$3" pcr="$4" rid="${5:-}" cur new sid
  sid=$(kp_sid "$app")
  cur=$(mktemp); new=$(mktemp)
  kp_get "$key" > "$cur" || { rm -f "$cur" "$new"; return 1; }
  kp_with_allow "$app" "$role" "$pcr" < "$cur" > "$new"
  kp_verify "$new" ${rid:+"$rid"} || { rm -f "$cur" "$new"; die "refusing to write a key policy that is not the attestation gate (the live policy has statements this script did not write?)"; }
  if [ "$(jq -S -c . "$cur")" = "$(jq -S -c . "$new")" ]; then log "key policy already carries $sid for this measurement: nothing to write"
  else kp_put "$key" "$new" || { rm -f "$cur" "$new"; return 1; }; fi
  kp_get "$key" > "$cur"
  kp_verify "$cur" ${rid:+"$rid"} || { rm -f "$cur" "$new"; die "the live key policy is not the attestation gate after the update"; }
  [ "$(jq -r --arg sid "$sid" '.Statement[] | select(.Sid == $sid) | .Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR17"]' "$cur")" = "$pcr" ] || { rm -f "$cur" "$new"; die "the live key policy does not carry the new measurement for $app"; }
  rm -f "$cur" "$new"
}
