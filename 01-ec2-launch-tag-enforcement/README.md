# 01 · No Tags, No Launch 🏷️

**Scenario:** Finance can't allocate the EC2 bill because half the instances have no owner. New rule: every instance must be launched with the tags `team`, `project` and `environment` (from an approved list of values), and only small instance types are allowed.

**Policy:** [apply-tags-restrictions-on-ec2-run-instances.json](apply-tags-restrictions-on-ec2-run-instances.json)

## How the policy works

| Sid | Effect | What it does |
|---|---|---|
| `AllowRunInstances` | Allow | Lets the user call `RunInstances` on all the resources it touches (instance, AMI, subnet, security group, volume, network interface...) |
| `AllowTaggingOnlyAtLaunch` | Allow | Lets the user tag resources **only as part of** `RunInstances` (`ec2:CreateAction`) |
| `AllowReadForConsole` | Allow | `ec2:Describe*`, needed by the console launch wizard |
| `DenyNonApprovedInstanceTypes` | Deny | Any type other than `t3.nano`, `t3.micro`, `t3.small` |
| `DenyMissingOrInvalidTeamTag` (and Project, Environment) | Deny | Tag missing **or** value not in the list |

### 🔑 Key point 1: tagging at launch needs `ec2:CreateTags`
When `RunInstances` carries tags (`--tag-specifications`), EC2 performs a **second authorization check on `ec2:CreateTags`**. Without `AllowTaggingOnlyAtLaunch`, even a perfectly tagged launch fails with `UnauthorizedOperation`.

The condition `ec2:CreateAction = RunInstances` has a nice side effect: the user can tag **during** the launch, but cannot change the tags **afterwards** (no `environment=dev` at launch, then `prod` later).

### 🔑 Key point 2: why is there no `Null` check?
To deny a missing tag, you often see:
```json
"Condition": { "Null": { "aws:RequestTag/team": "true" } }
```
It's not needed here. A **negated** operator (`StringNotEquals`, `StringNotLike`...) evaluates to **true when the key is absent** from the request. So `DenyMissingOrInvalidTeamTag` already denies a launch without a `team` tag. One statement per tag covers both cases.

### 🔑 Key point 3: the denies target `instance/*` only
`RunInstances` authorizes several resources (instance, volume, network interface, AMI...). The tag and type conditions are evaluated on the **instance** resource, which is where `ec2:InstanceType` and the instance tags live. If the denies targeted `*`, the condition would also be evaluated on the AMI, the subnet and so on, and every launch would be denied.

### Other things to know
- **Values are case-sensitive:** `environment=Prod` is denied. Use `StringNotEqualsIgnoreCase` if you want to be lenient.
- **Keys are not:** in a condition, the key name in `aws:RequestTag/team` is case-insensitive, so a tag `Team=data` satisfies the policy, while EC2 stores `Team` and `team` as two different keys. To enforce the exact spelling of the keys, use an AWS Organizations **tag policy** (see [example 10](../10-org-level-tag-governance/)).
- **Extra tag keys are allowed.** To accept *only* the three keys, add a deny with `"ForAnyValue:StringNotEquals": {"aws:TagKeys": ["team","project","environment"]}`.
- **Explicit deny always wins:** even if another policy (an admin one) allows `RunInstances`, these denies still apply. That's why this pattern is often deployed as an **SCP** (see [example 10](../10-org-level-tag-governance/)).

## Run the demo

Prerequisites: the common [setup](../README.md#setup) (demo roles and CLI profiles). The region needs a default VPC, or set `SUBNET_ID`.

```bash
./test.sh
```

Expected output: every line `✅ PASS`. The `--dry-run` launches create nothing: EC2 answers `DryRunOperation` (would be allowed) or `UnauthorizedOperation` (denied).

### Try it by hand
```bash
AMI=$(aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --query Parameter.Value --output text)

aws ec2 run-instances --dry-run --profile iam-demo-data --image-id "$AMI" --instance-type t3.micro \
  --tag-specifications 'ResourceType=instance,Tags=[{Key=team,Value=data},{Key=project,Value=apollo},{Key=environment,Value=Prod}]'
# An error occurred (UnauthorizedOperation) ... Encoded authorization failure message: <long string>
```

Decode the message (with your admin profile) to see **which statement** denied the call:
```bash
aws sts decode-authorization-message --encoded-message '<long string>' \
  --query DecodedMessage --output text | python -m json.tool
```

## Cleanup
```bash
../scripts/remove-policies.sh
```
