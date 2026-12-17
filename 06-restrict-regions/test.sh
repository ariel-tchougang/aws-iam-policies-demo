#!/usr/bin/env bash
# Example 06 - deny everything outside the approved Regions, except global services.
# Attaches the policy to IamPolicyDemo-DataTeam, then makes read-only calls in
# several Regions as that role (aws:RequestedRegion comes from --region).
#
# ALLOWED_REGION must be one of the Regions listed in restrict-regions.json,
# DENIED_REGION must NOT be. If you edit the policy, adjust these two variables.
set -uo pipefail
cd "$(dirname "$0")"
. ../scripts/lib.sh

POLICY=restrict-regions.json
TRAP=trap-deny-all-actions.json
ALLOWED_REGION="${ALLOWED_REGION:-eu-west-3}"
DENIED_REGION="${DENIED_REGION:-sa-east-1}"
PY=python3; "$PY" -c pass 2>/dev/null || PY=python

# Safety check: the test Regions must match the policy file
"$PY" - "$POLICY" "$ALLOWED_REGION" "$DENIED_REGION" <<'EOF' || exit 1
import json, sys
policy, allowed, denied = sys.argv[1:4]
regions = [r for s in json.load(open(policy))["Statement"]
           for r in s.get("Condition", {}).get("StringNotEquals", {}).get("aws:RequestedRegion", [])]
if allowed not in regions or denied in regions:
    sys.exit(f"Edit ALLOWED_REGION/DENIED_REGION: the policy allows {regions}, "
             f"ALLOWED_REGION={allowed}, DENIED_REGION={denied}")
print(f"Policy Regions: {regions}")
EOF

../scripts/apply-policy.sh "$POLICY"

echo
echo "🧪 Real calls as IamPolicyDemo-DataTeam (the Region comes from --region)"
expect allow "ec2 describe-instances in $ALLOWED_REGION (approved Region)" \
  aws ec2 describe-instances --profile "$DATA_PROFILE" --region "$ALLOWED_REGION"
expect deny "ec2 describe-instances in $DENIED_REGION (not approved)" \
  aws ec2 describe-instances --profile "$DATA_PROFILE" --region "$DENIED_REGION"
expect deny "ec2 describe-instances in us-east-1 (EC2 is regional: no free pass in us-east-1)" \
  aws ec2 describe-instances --profile "$DATA_PROFILE" --region us-east-1
expect allow "iam get-role (global service, us-east-1 endpoint, excluded by NotAction)" \
  aws iam get-role --profile "$DATA_PROFILE" --role-name IamPolicyDemo-DataTeam
expect allow "s3api list-buckets sent to $DENIED_REGION (s3:ListAllMyBuckets is excluded)" \
  aws s3api list-buckets --profile "$DATA_PROFILE" --region "$DENIED_REGION"

echo
echo "🧮 Policy simulator"
ROLE_ARN="arn:aws:iam::$ACCOUNT_ID:role/IamPolicyDemo-DataTeam"
region() { echo "ContextKeyName=aws:RequestedRegion,ContextKeyValues=$1,ContextKeyType=string"; }
expect_sim allow "iam:GetRole requested in us-east-1, with NotAction" \
  --policy-input-list "file://$POLICY" \
  --action-names iam:GetRole --resource-arns "$ROLE_ARN" \
  --context-entries "$(region us-east-1)"
expect_sim deny "iam:GetRole requested in us-east-1, TRAP policy (Deny Action *)" \
  --policy-input-list "file://$TRAP" \
  --action-names iam:GetRole --resource-arns "$ROLE_ARN" \
  --context-entries "$(region us-east-1)"
expect_sim allow "ec2:DescribeInstances in eu-west-1 (second approved Region)" \
  --policy-input-list "file://$POLICY" \
  --action-names ec2:DescribeInstances \
  --context-entries "$(region eu-west-1)"

summary
