#!/usr/bin/env bash
# Example 09 - users manage their own credentials, nobody else's (${aws:username}).
# No real calls: the demo user iam-policy-demo-user has no credentials, and the
# policy is meant for IAM users (roles have no aws:username). Everything goes
# through the IAM policy simulator. Nothing is attached, nothing to clean up.
set -uo pipefail
cd "$(dirname "$0")"
. ../scripts/lib.sh

POLICY=self-manage-credentials.json
POLICY_MFA=self-manage-credentials-mfa-required.json
ME=iam-policy-demo-user
MY_ARN="arn:aws:iam::$ACCOUNT_ID:user/$ME"
ALICE_ARN="arn:aws:iam::$ACCOUNT_ID:user/alice"
user() { echo "ContextKeyName=aws:username,ContextKeyValues=$1,ContextKeyType=string"; }
mfa() { echo "ContextKeyName=aws:MultiFactorAuthPresent,ContextKeyValues=$1,ContextKeyType=boolean"; }

# Same idea as expect_sim, but in "principal" mode: the simulator evaluates the
# policy as if attached to the real user iam-policy-demo-user and fills in
# aws:username by itself (no context entry needed).
expect_sim_user() {
  local expected="$1" description="$2"
  shift 2
  local decision result
  decision=$(aws iam simulate-principal-policy --profile "$ADMIN_PROFILE" \
    --policy-source-arn "$MY_ARN" "$@" \
    --query 'EvaluationResults[0].EvalDecision' --output text 2>&1)
  case "$decision" in
    allowed) result=allow ;;
    explicitDeny | implicitDeny) result=deny ;;
    *) result=error ;;
  esac
  _report "$expected" "$result" "$description ($decision)" "$decision"
}

echo
echo "🧮 Custom mode: we provide aws:username=$ME ourselves"
expect_sim allow "CreateAccessKey on MY user" \
  --policy-input-list "file://$POLICY" \
  --action-names iam:CreateAccessKey --resource-arns "$MY_ARN" \
  --context-entries "$(user "$ME")"
expect_sim deny "CreateAccessKey on alice (someone else)" \
  --policy-input-list "file://$POLICY" \
  --action-names iam:CreateAccessKey --resource-arns "$ALICE_ARN" \
  --context-entries "$(user "$ME")"
expect_sim allow "ChangePassword on MY user" \
  --policy-input-list "file://$POLICY" \
  --action-names iam:ChangePassword --resource-arns "$MY_ARN" \
  --context-entries "$(user "$ME")"
expect_sim deny "DeactivateMFADevice on alice (disable someone else's MFA)" \
  --policy-input-list "file://$POLICY" \
  --action-names iam:DeactivateMFADevice --resource-arns "$ALICE_ARN" \
  --context-entries "$(user "$ME")"
expect_sim allow "CreateVirtualMFADevice with any device name (mfa/*)" \
  --policy-input-list "file://$POLICY" \
  --action-names iam:CreateVirtualMFADevice \
  --resource-arns "arn:aws:iam::$ACCOUNT_ID:mfa/my-phone" \
  --context-entries "$(user "$ME")"
expect_sim deny "DeleteUser on MY user (not in the policy)" \
  --policy-input-list "file://$POLICY" \
  --action-names iam:DeleteUser --resource-arns "$MY_ARN" \
  --context-entries "$(user "$ME")"
expect_sim deny "CreateAccessKey with NO aws:username (what a role session looks like)" \
  --policy-input-list "file://$POLICY" \
  --action-names iam:CreateAccessKey --resource-arns "$MY_ARN"

echo
echo "🧮 Principal mode: the simulator plays the real user $ME"
expect_sim_user allow "CreateAccessKey on MY user" \
  --policy-input-list "file://$POLICY" \
  --action-names iam:CreateAccessKey --resource-arns "$MY_ARN"
expect_sim_user deny "CreateAccessKey on alice" \
  --policy-input-list "file://$POLICY" \
  --action-names iam:CreateAccessKey --resource-arns "$ALICE_ARN"

echo
echo "🧮 MFA-required version ($POLICY_MFA)"
expect_sim allow "EnableMFADevice on MY user, no MFA yet (enrolment must stay possible)" \
  --policy-input-list "file://$POLICY_MFA" \
  --action-names iam:EnableMFADevice --resource-arns "$MY_ARN" \
  --context-entries "$(user "$ME")" "$(mfa false)"
expect_sim deny "CreateAccessKey on MY user, signed in WITHOUT MFA" \
  --policy-input-list "file://$POLICY_MFA" \
  --action-names iam:CreateAccessKey --resource-arns "$MY_ARN" \
  --context-entries "$(user "$ME")" "$(mfa false)"
expect_sim deny "CreateAccessKey on MY user, long-term access key (MFA key absent)" \
  --policy-input-list "file://$POLICY_MFA" \
  --action-names iam:CreateAccessKey --resource-arns "$MY_ARN" \
  --context-entries "$(user "$ME")"
expect_sim allow "CreateAccessKey on MY user, signed in WITH MFA" \
  --policy-input-list "file://$POLICY_MFA" \
  --action-names iam:CreateAccessKey --resource-arns "$MY_ARN" \
  --context-entries "$(user "$ME")" "$(mfa true)"

summary
