# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# kp-verify.jq - is this KMS key policy the attestation gate lp installs? Reads a key policy on stdin, exit 0 (jq -e) only when:
#   * the ONLY Allow statements that can reach a decrypt are Sids starting with AttestedDecrypt (glob-aware: kms:De*, kms:*crypt ...);
#   * each of them: Action exactly kms:Decrypt, Principal = a pod role of this prefix (ARN matching $rolere, or an id in $ids), BOTH conditions
#     (PCR17 = 96 hex, PCR8:ServiceName = eks.amazonaws.com) and nothing else in the Condition, and its PCR17 is in the deny list;
#   * DenyUnlessThePolicyMeasurementMatches: Deny, Principal *, covers kms:Decrypt, ONE condition key (PCR17), a non-empty list of 96-hex values;
#   * DenyUnlessTheAttestationComesFromAnEKSSandbox: Deny, Principal *, covers kms:Decrypt, ONE condition key (PCR8:ServiceName = eks.amazonaws.com).
# Arguments: --arg rolere '^arn:aws:iam::<acct>:role/<P>-pod-[A-Za-z0-9._-]+$' (the pod roles of this prefix) --argjson ids '["AROA..."]'
#   (unique ids of those roles: KMS stores the id instead of the ARN when the put lands while the role is still propagating)
# The glob test is the one of the AWS sample's gate.jq: an IAM action is case-insensitive, * and ? are wildcards.
def action_matches($target):
  ascii_downcase as $glob
  | ($glob | test("^[a-z0-9:*?-]+$"))
    and ($target | test("^" + ($glob | gsub("\\*"; ".*") | gsub("\\?"; ".")) + "$"));
def actions: (.Action | if type == "array" then . else [.] end);
def reaches_decrypt: action_matches("kms:decrypt") or action_matches("kms:reencryptfrom") or action_matches("kms:creategrant");
def denies_decrypt: actions | any(action_matches("kms:decrypt"));
def hex96: type == "string" and test("^[0123456789abcdef]{96}$"; "i");
def aslist: if type == "array" then . else [.] end;

(.Statement) as $st
| ([$st[] | select(.Effect == "Deny") | select(.Sid == "DenyUnlessThePolicyMeasurementMatches")
     | select(.Principal == "*") | select(denies_decrypt)
     | select((.Condition | keys) == ["StringNotEqualsIgnoreCase"])
     | select((.Condition.StringNotEqualsIgnoreCase | keys) == ["kms:RecipientAttestation:PCR17"])
     | .Condition.StringNotEqualsIgnoreCase["kms:RecipientAttestation:PCR17"] | aslist] ) as $pcr_denies
| ([$st[] | select(.Effect == "Deny") | select(.Sid == "DenyUnlessTheAttestationComesFromAnEKSSandbox")
     | select(.Principal == "*") | select(denies_decrypt)
     | select((.Condition | keys) == ["StringNotEqualsIgnoreCase"])
     | select(.Condition.StringNotEqualsIgnoreCase == {"kms:RecipientAttestation:PCR8:ServiceName": "eks.amazonaws.com"})]) as $svc_denies
| ($pcr_denies | length) == 1 and ($svc_denies | length) == 1
  and ($pcr_denies[0] | length > 0 and all(hex96))
  and ($pcr_denies[0] | map(ascii_downcase)) as $approved
  | ([$st[] | select(.Effect == "Allow") | select(actions | any(reaches_decrypt))]) as $dec
  | ([$st[] | select(.Sid | startswith("AttestedDecrypt"))]) as $att
  | ($dec | length) == ($att | length)
    and ($att | all(
         .Effect == "Allow"
         and ((actions | map(ascii_downcase)) == ["kms:decrypt"])
         and ((.Principal.AWS | type) == "string") and ((.Principal.AWS | test($rolere)) or ([.Principal.AWS] | inside($ids)))
         and ((.Condition | keys) == ["StringEqualsIgnoreCase"])
         and ((.Condition.StringEqualsIgnoreCase | keys | sort) == ["kms:RecipientAttestation:PCR17", "kms:RecipientAttestation:PCR8:ServiceName"])
         and (.Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR8:ServiceName"] == "eks.amazonaws.com")
         and (.Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR17"] | hex96)
         and ((.Condition.StringEqualsIgnoreCase["kms:RecipientAttestation:PCR17"] | ascii_downcase) as $p | $approved | index($p) != null)))
