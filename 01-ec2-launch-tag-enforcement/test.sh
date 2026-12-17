#!/usr/bin/env bash
# Example 01 - tag and instance type enforcement at launch.
# Attaches the policy to IamPolicyDemo-DataTeam, then runs dry-run launches as that role.
set -uo pipefail
cd "$(dirname "$0")"
. ../scripts/lib.sh

POLICY=apply-tags-restrictions-on-ec2-run-instances.json
../scripts/apply-policy.sh "$POLICY"

AMI=$(latest_al2023_ami)
run() {
  aws ec2 run-instances --dry-run --profile "$DATA_PROFILE" --region "$REGION" \
    --image-id "$AMI" ${SUBNET_ID:+--subnet-id "$SUBNET_ID"} "$@"
}
tags() { echo "ResourceType=instance,Tags=[$1]"; }
GOOD='{Key=team,Value=data},{Key=project,Value=apollo},{Key=environment,Value=dev}'

echo
echo "🧪 Real calls (aws ec2 run-instances --dry-run) as IamPolicyDemo-DataTeam"
expect allow "t3.micro with the 3 approved tags" \
  run --instance-type t3.micro --tag-specifications "$(tags "$GOOD")"
expect allow "t3.micro, same tags also applied to the volume" \
  run --instance-type t3.micro --tag-specifications "$(tags "$GOOD")" \
  "ResourceType=volume,Tags=[$GOOD]"
expect deny "m5.large (instance type not approved)" \
  run --instance-type m5.large --tag-specifications "$(tags "$GOOD")"
expect deny "no tags at all" \
  run --instance-type t3.micro
expect deny "environment tag missing" \
  run --instance-type t3.micro --tag-specifications "$(tags '{Key=team,Value=data},{Key=project,Value=apollo}')"
expect deny "environment=Prod (values are case-sensitive)" \
  run --instance-type t3.micro --tag-specifications "$(tags '{Key=team,Value=data},{Key=project,Value=apollo},{Key=environment,Value=Prod}')"
expect deny "project=hermes (value not approved)" \
  run --instance-type t3.micro --tag-specifications "$(tags '{Key=team,Value=data},{Key=project,Value=hermes},{Key=environment,Value=dev}')"

echo
echo "🧮 Policy simulator (no instance needed)"
INSTANCE_ARN="arn:aws:ec2:$REGION:$ACCOUNT_ID:instance/i-0123456789abcdef0"
expect_sim deny "change a tag AFTER launch (CreateTags without ec2:CreateAction)" \
  --policy-input-list "file://$POLICY" \
  --action-names ec2:CreateTags --resource-arns "$INSTANCE_ARN" \
  --context-entries "ContextKeyName=aws:RequestTag/environment,ContextKeyValues=prod,ContextKeyType=string"
expect_sim allow "tag during launch (ec2:CreateAction = RunInstances)" \
  --policy-input-list "file://$POLICY" \
  --action-names ec2:CreateTags --resource-arns "$INSTANCE_ARN" \
  --context-entries "ContextKeyName=ec2:CreateAction,ContextKeyValues=RunInstances,ContextKeyType=string"

summary
