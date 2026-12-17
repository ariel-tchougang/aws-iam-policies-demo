#!/usr/bin/env bash
# Example 05 - ABAC: one policy for every team, access decided by matching team tags.
# Attaches the SAME policy to both demo roles, then runs dry-run calls on the two
# instances of the abac-instances.yaml stack (see README to deploy it).
set -uo pipefail
cd "$(dirname "$0")"
. ../scripts/lib.sh

POLICY=abac-team-instances.json
STACK="${ABAC_STACK:-iam-policies-demo-abac}"

stack_output() {
  aws cloudformation describe-stacks --profile "$ADMIN_PROFILE" --region "$REGION" \
    --stack-name "$STACK" --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}
DATA_INSTANCE=$(stack_output DataInstanceId 2>/dev/null)
PLATFORM_INSTANCE=$(stack_output PlatformInstanceId 2>/dev/null)
if [[ "$DATA_INSTANCE" != i-* || "$PLATFORM_INSTANCE" != i-* ]]; then
  echo "❌ Stack $STACK not found in $REGION (or no instance IDs in its outputs). Deploy it first:"
  echo "   aws cloudformation deploy --template-file abac-instances.yaml --stack-name $STACK"
  exit 1
fi
echo "🖥️  team=data instance: $DATA_INSTANCE | team=platform instance: $PLATFORM_INSTANCE"

../scripts/apply-policy.sh "$POLICY" IamPolicyDemo-DataTeam
../scripts/apply-policy.sh "$POLICY" IamPolicyDemo-PlatformTeam

AMI=$(latest_al2023_ami)
ec2() { local profile="$1"; shift; aws ec2 "$@" --dry-run --profile "$profile" --region "$REGION"; }
run() {
  local profile="$1"; shift
  ec2 "$profile" run-instances --image-id "$AMI" --instance-type t3.micro \
    --metadata-options "HttpEndpoint=enabled,HttpTokens=required" \
    ${SUBNET_ID:+--subnet-id "$SUBNET_ID"} "$@"
}
team_tag() { echo "ResourceType=instance,Tags=[{Key=team,Value=$1},{Key=Name,Value=abac-demo}]"; }

echo
echo "🧪 Real calls (--dry-run) as IamPolicyDemo-DataTeam (principal tag team=data)"
expect allow "stop the team=data instance" \
  ec2 "$DATA_PROFILE" stop-instances --instance-ids "$DATA_INSTANCE"
expect allow "reboot the team=data instance" \
  ec2 "$DATA_PROFILE" reboot-instances --instance-ids "$DATA_INSTANCE"
expect deny "stop the team=platform instance" \
  ec2 "$DATA_PROFILE" stop-instances --instance-ids "$PLATFORM_INSTANCE"
expect deny "terminate the team=platform instance" \
  ec2 "$DATA_PROFILE" terminate-instances --instance-ids "$PLATFORM_INSTANCE"
expect allow "launch an instance tagged team=data" \
  run "$DATA_PROFILE" --tag-specifications "$(team_tag data)"
expect deny "launch an instance tagged team=platform (for another team)" \
  run "$DATA_PROFILE" --tag-specifications "$(team_tag platform)"
expect deny "launch an instance without a team tag" \
  run "$DATA_PROFILE"
expect allow "add tag owner-nickname to its own instance" \
  ec2 "$DATA_PROFILE" create-tags --resources "$DATA_INSTANCE" --tags Key=owner-nickname,Value=gandalf
expect deny "retag its own instance team=platform" \
  ec2 "$DATA_PROFILE" create-tags --resources "$DATA_INSTANCE" --tags Key=team,Value=platform
expect deny "add a tag to the team=platform instance" \
  ec2 "$DATA_PROFILE" create-tags --resources "$PLATFORM_INSTANCE" --tags Key=owner-nickname,Value=gandalf

echo
echo "🧪 Real calls (--dry-run) as IamPolicyDemo-PlatformTeam (principal tag team=platform), SAME policy"
expect allow "stop the team=platform instance" \
  ec2 "$PLATFORM_PROFILE" stop-instances --instance-ids "$PLATFORM_INSTANCE"
expect deny "stop the team=data instance" \
  ec2 "$PLATFORM_PROFILE" stop-instances --instance-ids "$DATA_INSTANCE"
expect allow "launch an instance tagged team=platform" \
  run "$PLATFORM_PROFILE" --tag-specifications "$(team_tag platform)"
expect deny "launch an instance tagged team=data" \
  run "$PLATFORM_PROFILE" --tag-specifications "$(team_tag data)"

echo
echo "🧮 Policy simulator: a new team 'security' needs no new policy"
INSTANCE_ARN="arn:aws:ec2:$REGION:$ACCOUNT_ID:instance/i-0123456789abcdef0"
sim_stop() {
  expect_sim "$1" "$2" \
    --policy-input-list "file://$POLICY" --action-names ec2:StopInstances --resource-arns "$INSTANCE_ARN" \
    --context-entries "ContextKeyName=aws:PrincipalTag/team,ContextKeyValues=security,ContextKeyType=string" \
    "ContextKeyName=ec2:ResourceTag/team,ContextKeyValues=$3,ContextKeyType=string"
}
sim_stop allow "principal team=security stops an instance tagged team=security" security
sim_stop deny "principal team=security stops an instance tagged team=data" data

summary
