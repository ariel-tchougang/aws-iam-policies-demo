#!/usr/bin/env bash
# Example 08 - iam:PassRole restricted to the application roles, and only to EC2.
# Requires the stack passrole-roles.yaml (see README). Attaches the policy to
# IamPolicyDemo-DataTeam, then runs dry-run launches with each instance profile.
set -uo pipefail
cd "$(dirname "$0")"
. ../scripts/lib.sh

POLICY=passrole-app-roles-to-ec2-only.json
APP_PROFILE=IamPolicyDemo-app-reader
ADMIN_EC2_PROFILE=IamPolicyDemo-admin-ec2

for p in "$APP_PROFILE" "$ADMIN_EC2_PROFILE"; do
  if ! aws iam get-instance-profile --profile "$ADMIN_PROFILE" --instance-profile-name "$p" >/dev/null 2>&1; then
    echo "Instance profile $p not found. Deploy the roles first:"
    echo "  aws cloudformation deploy --template-file passrole-roles.yaml --stack-name iam-policies-demo-08-passrole --capabilities CAPABILITY_NAMED_IAM"
    exit 1
  fi
done

../scripts/apply-policy.sh "$POLICY"

AMI=$(latest_al2023_ami)
run() {
  aws ec2 run-instances --dry-run --profile "$DATA_PROFILE" --region "$REGION" \
    --image-id "$AMI" --instance-type t3.micro ${SUBNET_ID:+--subnet-id "$SUBNET_ID"} "$@"
}

echo
echo "🧪 Real calls (aws ec2 run-instances --dry-run) as IamPolicyDemo-DataTeam"
expect allow "launch without instance profile (no role passed, no PassRole check)" \
  run
expect allow "launch with $APP_PROFILE (role matches IamPolicyDemo-app-*)" \
  run --iam-instance-profile "Name=$APP_PROFILE"
expect deny "launch with $ADMIN_EC2_PROFILE (admin role: PassRole denied)" \
  run --iam-instance-profile "Name=$ADMIN_EC2_PROFILE"

echo
echo "🧮 Policy simulator (iam:PassRole as evaluated when a service receives the role)"
APP_ROLE_ARN="arn:aws:iam::$ACCOUNT_ID:role/IamPolicyDemo-app-reader"
ADMIN_ROLE_ARN="arn:aws:iam::$ACCOUNT_ID:role/IamPolicyDemo-admin-ec2"
to() { echo "ContextKeyName=iam:PassedToService,ContextKeyValues=$1,ContextKeyType=string"; }
expect_sim allow "pass the app role to ec2.amazonaws.com" \
  --policy-input-list "file://$POLICY" \
  --action-names iam:PassRole --resource-arns "$APP_ROLE_ARN" \
  --context-entries "$(to ec2.amazonaws.com)"
expect_sim deny "pass the app role to lambda.amazonaws.com (wrong service)" \
  --policy-input-list "file://$POLICY" \
  --action-names iam:PassRole --resource-arns "$APP_ROLE_ARN" \
  --context-entries "$(to lambda.amazonaws.com)"
expect_sim deny "pass the admin role to ec2.amazonaws.com (wrong role)" \
  --policy-input-list "file://$POLICY" \
  --action-names iam:PassRole --resource-arns "$ADMIN_ROLE_ARN" \
  --context-entries "$(to ec2.amazonaws.com)"

summary
