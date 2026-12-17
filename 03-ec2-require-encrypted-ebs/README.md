# 03 · Encrypted Volumes Only 🔒

**Scenario:** The auditor's report lands on your desk: "37 unencrypted EBS volumes, including two holding customer data". Snapshots of those volumes can be copied and shared in clear. New rule: nobody creates an unencrypted volume, neither when launching an instance nor with `CreateVolume`.

**Policy:** [require-encrypted-ebs.json](require-encrypted-ebs.json)

## How the policy works

| Sid | Effect | What it does |
|---|---|---|
| `AllowRunInstances` | Allow | Lets the user call `RunInstances` on all the resources it touches |
| `AllowCreateVolume` | Allow | Lets the user create standalone volumes |
| `AllowTaggingOnlyAtCreation` | Allow | Tagging only as part of `RunInstances` or `CreateVolume` (`ec2:CreateAction`) |
| `AllowReadForConsole` | Allow | `ec2:Describe*`, needed by the console wizards |
| `DenyUnencryptedVolumes` | Deny | `RunInstances` and `CreateVolume` when a **volume** of the request has `ec2:Encrypted = false` |

### 🔑 Key point 1: the condition sits on the *volume*, not on the instance
One `RunInstances` call is authorized against **several resources**: the instance, the AMI, the subnet, the security group, the network interface... and **every volume** it creates. IAM evaluates the policy once per resource, each with its own condition keys. `ec2:Encrypted` exists on the `volume` resource, not on the `instance` one.

So the deny targets `arn:aws:ec2:*:*:volume/*`. Compare with [example 01](../01-ec2-launch-tag-enforcement/), whose denies target `instance/*` because the instance type and the instance tags live there. Same API call, different resource, different keys. One unencrypted volume in the request (the root volume or an extra data volume) and the whole launch is denied. The simulator checks in `test.sh` show it: same context `ec2:Encrypted=false`, denied on a volume ARN, allowed on an instance ARN.

### 🔑 Key point 2: what if the request says nothing about encryption?
A plain `aws ec2 run-instances --image-id <AL2023>` has no block device mapping. The root volume is then created from the **AMI's snapshot**, which is unencrypted for the public Amazon Linux AMIs. AWS's own examples say so: to satisfy an "encrypted volumes only" policy, *"the user must launch an instance from an AMI that was created with encrypted snapshots"*, and an AWS Managed Services SCP built on this exact condition notes that it *"includes denying an EC2 launch from unencrypted AMIs because this SCP also applies to root volumes"*. The fix for the user is to encrypt the root volume at launch:
```bash
--block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"Encrypted":true}}]'
```
(the root device name comes from the AMI: `aws ec2 describe-images --query 'Images[0].RootDeviceName'`).

### 🔑 Key point 3: `Bool false` only matches when the key is present
`"Bool": {"ec2:Encrypted": "false"}` denies when the key is there **and** is `false`. If the key were absent from a request, this deny would not apply. AWS's documented examples are written the other way round: an **Allow** on `volume/*` with `"Bool": {"ec2:Encrypted": "true"}`, so a missing key falls into the implicit deny. Both patterns are valid; the deny form here has the advantage of working even when another policy grants `ec2:*` (explicit deny wins), which is why it is the usual SCP pattern.

### Encryption by default: the simpler preventive control
```bash
aws ec2 enable-ebs-encryption-by-default          # per Region!
aws ec2 get-ebs-encryption-by-default
```
Once enabled, **every new volume** in the Region is encrypted (with the `aws/ebs` key or the key you choose with `modify-ebs-default-kms-key-id`), even if the request asks for nothing or for an unencrypted volume. It's the first thing to switch on. The two controls complement each other:

| | Encryption by default | IAM deny / SCP |
|---|---|---|
| Effect | Fixes the request silently | Rejects the request |
| Scope | One account, one Region | Every principal the policy applies to, all Regions |
| Weak spot | Anyone allowed to call `ec2:DisableEbsEncryptionByDefault` can switch it off | Users must remember to ask for encryption |

A common combination: encryption by default everywhere, plus an SCP that denies `ec2:DisableEbsEncryptionByDefault`.

> ⚠️ **To verify in your account.** How `ec2:Encrypted` is evaluated when encryption by default is **ON** and the request asks for an unencrypted volume (or says nothing) is not described in the AWS documentation we found. So `test.sh` reads the setting first: when it is **OFF**, these cases are real tests (expected: denied); when it is **ON**, they are printed as `🔎 OBSERVE` lines, not counted. Run the demo once in each state and compare: it's a great discussion with learners.

### Other things to know
- **Require *your* key:** add a deny on `volume/*` with `"StringNotEquals": {"ec2:KmsKeyId": "<key ARN>"}` (key ID provided in the request). Be careful: when the request doesn't name a key (encryption with the default key), the negated operator denies it too, so test it before enforcing.
- **KMS permissions:** dry-run only checks EC2 permissions. A real launch with a customer managed key also needs KMS permissions (`kms:CreateGrant`, `kms:GenerateDataKeyWithoutPlaintext`, `kms:Decrypt`...) on that key.
- **Other doors:** unencrypted data can also appear through `CopySnapshot`, `CreateImage`, `RegisterImage`, or instances launched by Auto Scaling (which checks your permissions on the launch template differently, see example 02). A deny is only as good as the list of actions it covers; encryption by default covers every new volume.
- **Detect what already exists:** the AWS Config managed rule `encrypted-volumes` flags unencrypted volumes. Preventive controls do nothing for the 37 volumes from the audit.

## Run the demo

Prerequisites: the common [setup](../README.md#setup) (demo roles and CLI profiles). The region needs a default VPC, or set `SUBNET_ID`.

```bash
./test.sh
```

Expected output: every counted line `✅ PASS`, plus `🔎 OBSERVE` lines if encryption by default is ON in the Region. The `--dry-run` calls create nothing.

### Try it by hand
```bash
AMI=$(aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --query Parameter.Value --output text)
AZ=$(aws ec2 describe-availability-zones --query 'AvailabilityZones[0].ZoneName' --output text)

# Allowed: encrypted root volume
aws ec2 run-instances --dry-run --profile iam-demo-data --image-id "$AMI" --instance-type t3.micro \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"Encrypted":true}}]'

# Denied (when encryption by default is OFF): unencrypted volume
aws ec2 create-volume --dry-run --profile iam-demo-data --availability-zone "$AZ" --size 1 --no-encrypted
```

## Cleanup
```bash
../scripts/remove-policies.sh
```
If you toggled encryption by default for the demo, put it back as it was (`enable-` / `disable-ebs-encryption-by-default`).
