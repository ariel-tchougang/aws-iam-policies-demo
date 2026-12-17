#!/usr/bin/env bash
# Remove the inline policy "demo-policy" from both demo roles (back to zero permissions).
# Usage: scripts/remove-policies.sh
set -uo pipefail

ADMIN_PROFILE="${ADMIN_PROFILE:-default}"

for role in IamPolicyDemo-DataTeam IamPolicyDemo-PlatformTeam; do
  if aws iam delete-role-policy --profile "$ADMIN_PROFILE" \
    --role-name "$role" --policy-name demo-policy 2>/dev/null; then
    echo "🧹 demo-policy removed from $role"
  else
    echo "ℹ️  $role has no demo-policy"
  fi
done
