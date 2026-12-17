#!/usr/bin/env bash
# Example 04 - protect governance tags (team, project, environment, cost-center) after creation.
# Attaches the policy to IamPolicyDemo-DataTeam (for the optional real calls and your own tries),
# then checks the tagging scenarios with the policy simulator (aws:TagKeys is easy to fake there).
set -uo pipefail
cd "$(dirname "$0")"
. ../scripts/lib.sh

POLICY=protect-governance-tags.json
TRAP=trap-forallvalues.json
../scripts/apply-policy.sh "$POLICY"

INSTANCE_ARN="arn:aws:ec2:$REGION:$ACCOUNT_ID:instance/i-0123456789abcdef0"

# Context entry (JSON) for aws:TagKeys, a multivalued key: tagkeys environment owner-nickname
tagkeys() {
  local list="" k
  for k in "$@"; do list="$list${list:+,}\"$k\""; done
  echo "{\"ContextKeyName\":\"aws:TagKeys\",\"ContextKeyValues\":[$list],\"ContextKeyType\":\"stringList\"}"
}
CREATED_BY_RUNINSTANCES='{"ContextKeyName":"ec2:CreateAction","ContextKeyValues":["RunInstances"],"ContextKeyType":"string"}'

# sim <allow|deny> "<description>" <policy file> <action> [context entry JSON...]
sim() {
  local expected="$1" description="$2" policy="$3" action="$4"
  shift 4
  local entries
  entries=$(IFS=,; echo "$*")
  if [ -n "$entries" ]; then
    expect_sim "$expected" "$description" --policy-input-list "file://$policy" \
      --action-names "$action" --resource-arns "$INSTANCE_ARN" --context-entries "[$entries]"
  else
    expect_sim "$expected" "$description" --policy-input-list "file://$policy" \
      --action-names "$action" --resource-arns "$INSTANCE_ARN"
  fi
}

echo
echo "🧮 Policy simulator: $POLICY"
sim allow "CreateTags {owner-nickname}" \
  "$POLICY" ec2:CreateTags "$(tagkeys owner-nickname)"
sim deny "CreateTags {environment} (prod -> dev retagging)" \
  "$POLICY" ec2:CreateTags "$(tagkeys environment)"
sim deny "CreateTags {owner-nickname, environment} (hiding it among harmless keys)" \
  "$POLICY" ec2:CreateTags "$(tagkeys owner-nickname environment)"
sim deny "DeleteTags {cost-center}" \
  "$POLICY" ec2:DeleteTags "$(tagkeys cost-center)"
sim allow "DeleteTags {owner-nickname}" \
  "$POLICY" ec2:DeleteTags "$(tagkeys owner-nickname)"
sim deny "DeleteTags with no tag keys (delete-tags without --tags = delete ALL tags)" \
  "$POLICY" ec2:DeleteTags
sim allow "CreateTags {environment} at creation time (ec2:CreateAction = RunInstances)" \
  "$POLICY" ec2:CreateTags "$(tagkeys environment)" "$CREATED_BY_RUNINSTANCES"

echo
echo "🪤 Policy simulator: $TRAP (the ForAllValues trap)"
sim allow "trap: DeleteTags {owner-nickname} (as intended)" \
  "$TRAP" ec2:DeleteTags "$(tagkeys owner-nickname)"
sim deny "trap: DeleteTags {environment} (as intended)" \
  "$TRAP" ec2:DeleteTags "$(tagkeys environment)"
sim allow "trap: DeleteTags with NO tag keys is ALLOWED (vacuous truth!)" \
  "$TRAP" ec2:DeleteTags

if [ -n "${INSTANCE_ID:-}" ]; then
  echo
  echo "🧪 Real calls (aws ec2 create-tags --dry-run) on $INSTANCE_ID as IamPolicyDemo-DataTeam"
  tag() {
    aws ec2 create-tags --dry-run --profile "$DATA_PROFILE" --region "$REGION" \
      --resources "$INSTANCE_ID" --tags "$@"
  }
  expect allow "create-tags owner-nickname=gandalf" tag Key=owner-nickname,Value=gandalf
  expect deny "create-tags environment=dev" tag Key=environment,Value=dev
  expect deny "delete-tags cost-center" \
    aws ec2 delete-tags --dry-run --profile "$DATA_PROFILE" --region "$REGION" \
    --resources "$INSTANCE_ID" --tags Key=cost-center
else
  echo
  echo "ℹ️  Set INSTANCE_ID=i-... (an existing instance) to also run real create-tags --dry-run calls."
fi

summary
