#!/usr/bin/env bash
# Example 10 - organization-level tag governance.
# SCPs and tag policies need AWS Organizations (management account), so this
# script does NOT deploy anything. By default it only runs LOCAL checks:
#   - every JSON file is valid, the SCP has no Allow and fits the SCP size limit
#   - the SCP, the tag policy and the Config rule use the SAME tag values as example 01
#   - cfn-lint on the Config template (if cfn-lint is installed)
# With ONLINE=1 it also uses your admin profile (read-only, nothing is created):
#   - IAM Access Analyzer validate-policy on the SCP
#   - the policy simulator on the SCP logic (SCP + an allow-all identity policy)
set -uo pipefail
cd "$(dirname "$0")"

PY=python3; "$PY" -c pass 2>/dev/null || PY=python
PASS=0
FAIL=0
check() {
  local description="$1"
  shift
  local output
  if output=$("$@" 2>&1); then
    PASS=$((PASS + 1)); echo "  ✅ PASS  $description"
  else
    FAIL=$((FAIL + 1)); echo "  ❌ FAIL  $description"
    printf '%s\n' "$output" | head -5 | sed 's/^/          /'
  fi
}

echo "🔎 Local checks"
for f in scp-require-tags.json tag-policy.json; do
  check "$f is valid JSON" "$PY" -m json.tool "$f"
done

check "SCP: Version 2012-10-17, Deny statements only, no Principal, under 5120 characters" \
  "$PY" - <<'EOF'
import json, sys
text = open("scp-require-tags.json").read()
scp = json.loads(text)
assert scp["Version"] == "2012-10-17", "Version must be 2012-10-17"
for s in scp["Statement"]:
    assert s["Effect"] == "Deny", f"{s.get('Sid')}: SCPs never grant, keep Deny statements"
    assert "Principal" not in s and "NotPrincipal" not in s, "Principal is not supported in SCPs"
size = len(json.dumps(scp, separators=(",", ":")))
assert size <= 5120, f"minified size {size} > 5120"
print(f"minified size: {size} characters")
EOF

check "Same tag values in example 01, the SCP, the tag policy and the Config rule" \
  "$PY" - <<'EOF'
import json, re
def from_iam(path):
    out = {}
    for s in json.load(open(path))["Statement"]:
        for k, v in s.get("Condition", {}).get("StringNotEquals", {}).items():
            if k.startswith("aws:RequestTag/"):
                out[k.split("/", 1)[1]] = sorted(v)
    return out
ex01 = from_iam("../01-ec2-launch-tag-enforcement/apply-tags-restrictions-on-ec2-run-instances.json")
scp = from_iam("scp-require-tags.json")
tag_policy = {k: sorted(v["tag_value"]["@@assign"]) for k, v in json.load(open("tag-policy.json"))["tags"].items()}
cfn = open("config-required-tags.yaml").read()
config = {}
for key, param in re.findall(r"tag\dKey: (\w+)\s+tag\dValue: !Ref (\w+)", cfn):
    default = re.search(param + r":\s+Type: String\s+Default: (\S+)", cfn).group(1)
    config[key] = sorted(default.split(","))
for name, values in [("SCP", scp), ("tag policy", tag_policy), ("Config rule", config)]:
    assert values == ex01, f"{name} differs from example 01: {values} != {ex01}"
print(ex01)
EOF

CFN_LINT="${CFN_LINT:-$(command -v cfn-lint || true)}"
if [ -n "$CFN_LINT" ]; then
  check "cfn-lint config-required-tags.yaml" "$CFN_LINT" config-required-tags.yaml
else
  echo "  ⏭️  cfn-lint not found, template lint skipped (pip install cfn-lint)"
fi

if [ "${ONLINE:-0}" = "1" ]; then
  LOCAL_PASS=$PASS LOCAL_FAIL=$FAIL
  . ../scripts/lib.sh              # resets the counters: restore them
  PASS=$LOCAL_PASS FAIL=$LOCAL_FAIL

  echo
  echo "🔎 IAM Access Analyzer (validate-policy --policy-type SERVICE_CONTROL_POLICY)"
  errors=$(aws accessanalyzer validate-policy --profile "$ADMIN_PROFILE" --region "$REGION" \
    --policy-type SERVICE_CONTROL_POLICY --policy-document file://scp-require-tags.json \
    --query 'length(findings[?findingType==`ERROR` || findingType==`SECURITY_WARNING`])' --output text 2>&1)
  check "no ERROR or SECURITY_WARNING finding (got: $errors)" test "$errors" = "0"

  echo
  echo "🧮 Policy simulator: SCP logic on top of an allow-all identity policy"
  ALLOW_ALL='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'
  INSTANCE_ARN="arn:aws:ec2:$REGION:$ACCOUNT_ID:instance/i-0123456789abcdef0"
  tag() { echo "ContextKeyName=aws:RequestTag/$1,ContextKeyValues=$2,ContextKeyType=string"; }
  GOOD=("$(tag team data)" "$(tag project apollo)" "$(tag environment dev)")
  expect_sim allow "RunInstances with the 3 approved tags (even for an 'admin')" \
    --policy-input-list "$ALLOW_ALL" "file://scp-require-tags.json" \
    --action-names ec2:RunInstances --resource-arns "$INSTANCE_ARN" \
    --context-entries "${GOOD[@]}"
  expect_sim deny "RunInstances without the environment tag" \
    --policy-input-list "$ALLOW_ALL" "file://scp-require-tags.json" \
    --action-names ec2:RunInstances --resource-arns "$INSTANCE_ARN" \
    --context-entries "$(tag team data)" "$(tag project apollo)"
  expect_sim allow "RunInstances without tags by the BreakGlassAdmin role" \
    --policy-input-list "$ALLOW_ALL" "file://scp-require-tags.json" \
    --action-names ec2:RunInstances --resource-arns "$INSTANCE_ARN" \
    --context-entries "ContextKeyName=aws:PrincipalArn,ContextKeyValues=arn:aws:iam::$ACCOUNT_ID:role/BreakGlassAdmin,ContextKeyType=string"
  expect_sim deny "DeleteTags of the team tag on an instance" \
    --policy-input-list "$ALLOW_ALL" "file://scp-require-tags.json" \
    --action-names ec2:DeleteTags --resource-arns "$INSTANCE_ARN" \
    --context-entries "ContextKeyName=aws:TagKeys,ContextKeyValues=team,ContextKeyType=stringList"
else
  echo
  echo "ℹ️  ONLINE=1 ./test.sh also validates the SCP with IAM Access Analyzer and the policy simulator."
fi

echo
echo "Result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
