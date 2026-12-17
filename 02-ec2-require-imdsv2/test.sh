#!/usr/bin/env bash
# Example 02 - require IMDSv2 (and a small hop limit) on every new instance.
# Attaches the policy to IamPolicyDemo-DataTeam, then runs dry-run launches as that role.
set -uo pipefail
cd "$(dirname "$0")"
. ../scripts/lib.sh

POLICY=require-imdsv2.json
../scripts/apply-policy.sh "$POLICY"

AMI=$(latest_al2023_ami)
run() {
  aws ec2 run-instances --dry-run --profile "$DATA_PROFILE" --region "$REGION" \
    --image-id "$AMI" --instance-type t3.micro ${SUBNET_ID:+--subnet-id "$SUBNET_ID"} "$@"
}

echo
echo "ℹ️  Context (read with the admin profile, for information only)"
echo "   AMI $AMI ImdsSupport: $(aws ec2 describe-images --profile "$ADMIN_PROFILE" --region "$REGION" \
  --image-ids "$AMI" --query 'Images[0].ImdsSupport' --output text 2>&1)"
echo "   Account IMDS defaults in $REGION: $(aws ec2 get-instance-metadata-defaults --profile "$ADMIN_PROFILE" \
  --region "$REGION" --query AccountLevel --output json 2>&1 | tr -d '\n ')"

echo
echo "🧪 Real calls (aws ec2 run-instances --dry-run) as IamPolicyDemo-DataTeam"
expect allow "HttpTokens=required (IMDSv2 only)" \
  run --metadata-options "HttpEndpoint=enabled,HttpTokens=required"
expect allow "HttpTokens=required, hop limit 2 (containers)" \
  run --metadata-options "HttpEndpoint=enabled,HttpTokens=required,HttpPutResponseHopLimit=2"
expect deny "HttpTokens=optional (IMDSv1 still allowed)" \
  run --metadata-options "HttpEndpoint=enabled,HttpTokens=optional"
expect deny "no --metadata-options at all (key absent from the request, see README)" \
  run
expect deny "HttpTokens=required but hop limit 5" \
  run --metadata-options "HttpEndpoint=enabled,HttpTokens=required,HttpPutResponseHopLimit=5"

echo
echo "🧮 Policy simulator: changing the options of an existing instance"
INSTANCE_ARN="arn:aws:ec2:$REGION:$ACCOUNT_ID:instance/i-0123456789abcdef0"
sim_modify() {
  expect_sim "$1" "$2" \
    --policy-input-list "file://$POLICY" \
    --action-names ec2:ModifyInstanceMetadataOptions --resource-arns "$INSTANCE_ARN" \
    "${@:3}"
}
sim_modify deny "ModifyInstanceMetadataOptions HttpTokens=optional (downgrade to IMDSv1)" \
  --context-entries "ContextKeyName=ec2:Attribute/HttpTokens,ContextKeyValues=optional,ContextKeyType=string"
sim_modify allow "ModifyInstanceMetadataOptions HttpTokens=required" \
  --context-entries "ContextKeyName=ec2:Attribute/HttpTokens,ContextKeyValues=required,ContextKeyType=string"
sim_modify allow "ModifyInstanceMetadataOptions without HttpTokens (e.g. only the hop limit)"

summary
