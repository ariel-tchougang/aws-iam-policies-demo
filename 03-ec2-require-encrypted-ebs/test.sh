#!/usr/bin/env bash
# Example 03 - only encrypted EBS volumes, at launch and with CreateVolume.
# Attaches the policy to IamPolicyDemo-DataTeam, then runs dry-run calls as that role.
set -uo pipefail
cd "$(dirname "$0")"
. ../scripts/lib.sh

POLICY=require-encrypted-ebs.json
../scripts/apply-policy.sh "$POLICY"

AMI=$(latest_al2023_ami)
ROOT_DEVICE=$(aws ec2 describe-images --profile "$ADMIN_PROFILE" --region "$REGION" \
  --image-ids "$AMI" --query 'Images[0].RootDeviceName' --output text)
AZ=$(aws ec2 describe-availability-zones --profile "$ADMIN_PROFILE" --region "$REGION" \
  --query 'AvailabilityZones[0].ZoneName' --output text)
EBS_DEFAULT=$(aws ec2 get-ebs-encryption-by-default --profile "$ADMIN_PROFILE" --region "$REGION" \
  --query EbsEncryptionByDefault --output text)

run() {
  aws ec2 run-instances --dry-run --profile "$DATA_PROFILE" --region "$REGION" \
    --image-id "$AMI" --instance-type t3.micro ${SUBNET_ID:+--subnet-id "$SUBNET_ID"} "$@"
}
create_volume() {
  aws ec2 create-volume --dry-run --profile "$DATA_PROFILE" --region "$REGION" \
    --availability-zone "$AZ" --size 1 --volume-type gp3 "$@"
}
# JSON block device mapping for the root volume, optionally followed by an extra empty volume
root_bdm() { echo "[{\"DeviceName\":\"$ROOT_DEVICE\",\"Ebs\":{\"Encrypted\":$1}}$2]"; }
EXTRA_UNENCRYPTED=',{"DeviceName":"/dev/sdf","Ebs":{"VolumeSize":1,"VolumeType":"gp3","Encrypted":false}}'

# observe "<description>" <command...>: runs the call and shows the outcome, without counting it.
# Used for the cases whose result depends on EBS encryption by default (see README).
observe() {
  local description="$1" output result
  shift
  output=$("$@" 2>&1)
  if [ $? -eq 0 ] || grep -q "DryRunOperation" <<<"$output"; then
    result=allow
  elif grep -qE "UnauthorizedOperation|AccessDenied|not authorized" <<<"$output"; then
    result=deny
  else
    result="error: $(head -1 <<<"$output")"
  fi
  echo "  🔎 OBSERVE [$result] $description"
}

# Cases that depend on the account setting: a real test when encryption by default is OFF,
# an observation when it is ON (the evaluation of ec2:Encrypted is not documented for that case)
if [ "$EBS_DEFAULT" = "False" ]; then
  depends() { expect deny "$@"; }
else
  depends() { observe "$@"; }
fi

echo
echo "ℹ️  AMI $AMI, root device $ROOT_DEVICE, AZ $AZ"
echo "ℹ️  EBS encryption by default in $REGION: $EBS_DEFAULT"

echo
echo "🧪 Real calls (aws ec2 run-instances --dry-run) as IamPolicyDemo-DataTeam"
expect allow "root volume forced to Encrypted=true" \
  run --block-device-mappings "$(root_bdm true '')"
expect allow "encrypted root volume, tagged at launch (instance + volume)" \
  run --block-device-mappings "$(root_bdm true '')" \
  --tag-specifications 'ResourceType=instance,Tags=[{Key=team,Value=data}]' \
  'ResourceType=volume,Tags=[{Key=team,Value=data}]'
depends "root volume forced to Encrypted=false" \
  run --block-device-mappings "$(root_bdm false '')"
depends "encrypted root volume + one extra UNENCRYPTED volume" \
  run --block-device-mappings "$(root_bdm true "$EXTRA_UNENCRYPTED")"
depends "no block device mapping (root volume from the AMI's unencrypted snapshot)" \
  run

echo
echo "🧪 Real calls (aws ec2 create-volume --dry-run) as IamPolicyDemo-DataTeam"
expect allow "create-volume --encrypted" \
  create_volume --encrypted
expect allow "create-volume --encrypted, tagged at creation" \
  create_volume --encrypted --tag-specifications 'ResourceType=volume,Tags=[{Key=team,Value=data}]'
depends "create-volume --no-encrypted" \
  create_volume --no-encrypted
depends "create-volume without any encryption flag" \
  create_volume

echo
echo "🧮 Policy simulator: the condition lives on the VOLUME resource"
sim_run() {
  expect_sim "$1" "$2" \
    --policy-input-list "file://$POLICY" --action-names ec2:RunInstances \
    --resource-arns "$3" \
    --context-entries "ContextKeyName=ec2:Encrypted,ContextKeyValues=$4,ContextKeyType=boolean"
}
sim_run deny "RunInstances, volume resource, ec2:Encrypted=false" \
  "arn:aws:ec2:$REGION:$ACCOUNT_ID:volume/vol-0123456789abcdef0" false
sim_run allow "RunInstances, volume resource, ec2:Encrypted=true" \
  "arn:aws:ec2:$REGION:$ACCOUNT_ID:volume/vol-0123456789abcdef0" true
sim_run allow "RunInstances, INSTANCE resource, ec2:Encrypted=false (the deny doesn't target it)" \
  "arn:aws:ec2:$REGION:$ACCOUNT_ID:instance/i-0123456789abcdef0" false

summary
