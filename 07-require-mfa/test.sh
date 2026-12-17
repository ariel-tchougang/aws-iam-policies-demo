#!/usr/bin/env bash
# Example 07 - destructive actions require MFA (BoolIfExists vs the Bool trap).
# Attaches the policy to IamPolicyDemo-DataTeam (assumed WITHOUT MFA by the CLI profile),
# makes read-only calls, then uses the simulator for the three MFA situations:
# MFA present (true), MFA not used (false), key absent (long-term access keys).
#
# Optional: INSTANCE_ID=i-... ./test.sh also runs a real stop-instances --dry-run
# on one of your instances (expected: denied, the session has no MFA).
set -uo pipefail
cd "$(dirname "$0")"
. ../scripts/lib.sh

POLICY=require-mfa-for-dangerous-actions.json
TRAP=trap-bool.json
../scripts/apply-policy.sh "$POLICY"

echo
echo "🧪 Real calls as IamPolicyDemo-DataTeam (role assumed without MFA: aws:MultiFactorAuthPresent = false)"
expect allow "ec2 describe-instances (read: no MFA needed)" \
  aws ec2 describe-instances --profile "$DATA_PROFILE" --region "$REGION"
expect allow "s3api list-buckets (read: no MFA needed)" \
  aws s3api list-buckets --profile "$DATA_PROFILE"
if [ -n "${INSTANCE_ID:-}" ]; then
  expect deny "ec2 stop-instances --dry-run $INSTANCE_ID (no MFA in this session)" \
    aws ec2 stop-instances --dry-run --profile "$DATA_PROFILE" --region "$REGION" --instance-ids "$INSTANCE_ID"
else
  echo "  ⏭️  stop-instances real call skipped (set INSTANCE_ID=i-... to run it)"
fi

echo
echo "🧮 Policy simulator: the three MFA situations"
INSTANCE_ARN="arn:aws:ec2:$REGION:$ACCOUNT_ID:instance/i-0123456789abcdef0"
BUCKET_ARN="arn:aws:s3:::iam-policy-demo-example-bucket"
mfa() { echo "ContextKeyName=aws:MultiFactorAuthPresent,ContextKeyValues=$1,ContextKeyType=boolean"; }

echo " BoolIfExists policy ($POLICY)"
expect_sim allow "TerminateInstances, MFA present (true)" \
  --policy-input-list "file://$POLICY" \
  --action-names ec2:TerminateInstances --resource-arns "$INSTANCE_ARN" \
  --context-entries "$(mfa true)"
expect_sim deny "TerminateInstances, temporary credentials without MFA (false)" \
  --policy-input-list "file://$POLICY" \
  --action-names ec2:TerminateInstances --resource-arns "$INSTANCE_ARN" \
  --context-entries "$(mfa false)"
expect_sim deny "TerminateInstances, key ABSENT (long-term access keys)" \
  --policy-input-list "file://$POLICY" \
  --action-names ec2:TerminateInstances --resource-arns "$INSTANCE_ARN"
expect_sim deny "DeleteBucket, key ABSENT (long-term access keys)" \
  --policy-input-list "file://$POLICY" \
  --action-names s3:DeleteBucket --resource-arns "$BUCKET_ARN"
expect_sim allow "DescribeInstances, key ABSENT (read actions are not protected)" \
  --policy-input-list "file://$POLICY" \
  --action-names ec2:DescribeInstances

echo " ⚠️  Bool trap policy ($TRAP)"
expect_sim deny "TerminateInstances, MFA not used (false): the trap works here..." \
  --policy-input-list "file://$TRAP" \
  --action-names ec2:TerminateInstances --resource-arns "$INSTANCE_ARN" \
  --context-entries "$(mfa false)"
expect_sim allow "TerminateInstances, key ABSENT: ...but access keys bypass MFA!" \
  --policy-input-list "file://$TRAP" \
  --action-names ec2:TerminateInstances --resource-arns "$INSTANCE_ARN"

summary
