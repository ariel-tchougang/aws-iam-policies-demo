#!/usr/bin/env bash
# Shared helpers for the test scripts of each example.
# Usage (from an example folder):  . ../scripts/lib.sh
#
# Two ways to test a policy:
#   expect      runs a REAL AWS CLI call (usually with --dry-run) as a demo role
#   expect_sim  asks the IAM policy simulator (no call is made, any context can be faked)
#
# Do not use "set -e" in test scripts: denied calls are expected to fail.

ADMIN_PROFILE="${ADMIN_PROFILE:-default}"
DATA_PROFILE="${DATA_PROFILE:-iam-demo-data}"
PLATFORM_PROFILE="${PLATFORM_PROFILE:-iam-demo-platform}"
REGION="${AWS_REGION:-$(aws configure get region --profile "$ADMIN_PROFILE")}"
ACCOUNT_ID="${ACCOUNT_ID:-$(aws sts get-caller-identity --profile "$ADMIN_PROFILE" --query Account --output text)}"
PASS=0
FAIL=0

# Latest Amazon Linux 2023 AMI, resolved with the admin profile
latest_al2023_ami() {
  aws ssm get-parameter --profile "$ADMIN_PROFILE" --region "$REGION" \
    --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 \
    --query Parameter.Value --output text
}

_report() {
  local expected="$1" result="$2" description="$3" detail="$4"
  if [ "$result" = "$expected" ]; then
    PASS=$((PASS + 1))
    echo "  ✅ PASS  [$expected] $description"
  else
    FAIL=$((FAIL + 1))
    echo "  ❌ FAIL  expected $expected, got $result: $description"
    printf '%s\n' "$detail" | head -3 | sed 's/^/          /'
  fi
}

# expect <allow|deny> "<description>" <command...>
# allow = exit code 0 or DryRunOperation; deny = UnauthorizedOperation / AccessDenied
expect() {
  local expected="$1" description="$2"
  shift 2
  local output rc result
  output=$("$@" 2>&1)
  rc=$?
  if [ "$rc" -eq 0 ] || grep -q "DryRunOperation" <<<"$output"; then
    result=allow
  elif grep -qE "UnauthorizedOperation|AccessDenied|not authorized" <<<"$output"; then
    result=deny
  else
    result=error
  fi
  _report "$expected" "$result" "$description" "$output"
}

# expect_sim <allow|deny> "<description>" <simulate-custom-policy arguments...>
# Prints the simulator decision: allowed, explicitDeny or implicitDeny
expect_sim() {
  local expected="$1" description="$2"
  shift 2
  local decision result
  decision=$(aws iam simulate-custom-policy --profile "$ADMIN_PROFILE" "$@" \
    --query 'EvaluationResults[0].EvalDecision' --output text 2>&1)
  case "$decision" in
    allowed) result=allow ;;
    explicitDeny | implicitDeny) result=deny ;;
    *) result=error ;;
  esac
  _report "$expected" "$result" "$description ($decision)" "$decision"
}

summary() {
  echo
  echo "Result: $PASS passed, $FAIL failed"
  [ "$FAIL" -eq 0 ]
}
