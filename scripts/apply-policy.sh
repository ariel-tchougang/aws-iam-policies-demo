#!/usr/bin/env bash
# Attach a policy file as the inline policy "demo-policy" of a demo role
# (replaces the previous one), then wait for IAM propagation.
# Usage: scripts/apply-policy.sh <policy.json> [role-name]
set -euo pipefail

POLICY_FILE="${1:?Usage: $0 <policy.json> [role-name]}"
ROLE_NAME="${2:-IamPolicyDemo-DataTeam}"
ADMIN_PROFILE="${ADMIN_PROFILE:-default}"

aws iam put-role-policy --profile "$ADMIN_PROFILE" \
  --role-name "$ROLE_NAME" \
  --policy-name demo-policy \
  --policy-document "file://$POLICY_FILE"

echo "📎 $POLICY_FILE attached to $ROLE_NAME as inline policy demo-policy"
echo "⏳ Waiting 15 seconds for IAM propagation..."
sleep 15
