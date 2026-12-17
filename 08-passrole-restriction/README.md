# 08 · PassRole Under Control 🎭

**Scenario:** Developers launch their own EC2 instances, and their apps need AWS credentials, so they attach an IAM role (through an instance profile). Fine. But one day, a developer with "just EC2 rights" launches an instance with the **admin role** attached, connects to it, and reads the admin credentials from the instance metadata. Congratulations: they are now admin. New rule: developers may attach **only the application roles**, and **only to EC2**.

**Policy:** [passrole-app-roles-to-ec2-only.json](passrole-app-roles-to-ec2-only.json)
**Demo roles:** [passrole-roles.yaml](passrole-roles.yaml) (CloudFormation)

## How the policy works

| Sid | Effect | What it does |
|---|---|---|
| `AllowLaunchAndManageInstanceProfiles` | Allow | `RunInstances`, and attach / replace / detach an instance profile on an instance |
| `AllowReadForConsole` | Allow | `ec2:Describe*` and `iam:ListInstanceProfiles` (the console launch wizard needs it to list the profiles) |
| `AllowPassOnlyAppRolesOnlyToEc2` | Allow | `iam:PassRole` **only** on roles named `IamPolicyDemo-app-*`, and **only** when the role is passed to `ec2.amazonaws.com` |

The CloudFormation template creates two roles, each with an instance profile of the same name:

| Role / instance profile | Permissions | Matches `IamPolicyDemo-app-*`? |
|---|---|---|
| `IamPolicyDemo-app-reader` | `AmazonS3ReadOnlyAccess` | ✅ yes: developers may attach it |
| `IamPolicyDemo-admin-ec2` | `AdministratorAccess` ⚠️ | ❌ no: the "forbidden" role, it must never reach an instance |

The demo only uses `--dry-run` launches: no instance ever runs with these roles.

### 🔑 Key point 1: PassRole is a permission, not an API call
There is no `PassRole` API. `iam:PassRole` is a permission that AWS checks **when you hand a role to a service** that will later act with it: an instance profile in `RunInstances`, an execution role in `lambda:CreateFunction`, a service role for CloudFormation, ECS, Glue...

So `RunInstances` with `--iam-instance-profile` triggers **two** authorization checks: `ec2:RunInstances` on the launch, and `iam:PassRole` on the **role inside** the instance profile. Without the second one, the launch fails with `UnauthorizedOperation`, even though the user "has EC2 rights". Same for `AssociateIamInstanceProfile` and `ReplaceIamInstanceProfileAssociation` on a running instance: they also pass a role.

Note that the `Resource` of PassRole is the **role** ARN (`arn:aws:iam::...:role/...`), not the instance profile ARN. And if your roles use a path, the path is part of the ARN (`role/app/my-role`), adjust the pattern.

### 🔑 Key point 2: `"iam:PassRole"` on `"*"` = privilege escalation
`"Action": "iam:PassRole", "Resource": "*"` is one of the most common privilege escalation paths in AWS. If any admin-like role exists in the account with a trust policy for EC2 (or Lambda, or CloudFormation...), a user who can pass it and run the service effectively **is** that role: launch an instance with the role, read the credentials from the instance metadata, done. A user's real power is their own permissions **plus** the permissions of every role they can pass.

The fix is in the `Resource`: a naming convention (`IamPolicyDemo-app-*`) that is never used for privileged roles. It only works if users **can't create or modify roles** with that name themselves (no `iam:CreateRole`, `iam:PutRolePolicy`, `iam:AttachRolePolicy` on `IamPolicyDemo-app-*`), otherwise they create an "app" role with admin permissions and pass it. A permissions boundary on role creation closes that door (see the permissions boundaries demo).

The privilege escalation demo in this collection (`aws-security-priviledge-escalation`) shows what an attacker does with such a gap.

### 🔑 Key point 3: `iam:PassedToService` pins the receiving service
Without the condition, the same application role could be passed to **Lambda**, **Glue**, **CloudFormation**... any service the user can use and that the role's trust policy accepts. `iam:PassedToService = ec2.amazonaws.com` limits the permission to EC2. The simulator test shows it: same role, passed to `lambda.amazonaws.com`, denied.

In practice the role's trust policy is a second barrier (our app role only trusts `ec2.amazonaws.com`), but trust policies get broadened over time, and defense in depth is cheap here.

### Other things to know
- **PassRole is checked when the role is handed over.** CloudFormation using a service role you give it, Auto Scaling launching from a launch template with an instance profile: the PassRole check is done on the identity that creates the stack or the Auto Scaling group, at the time it hands over the role.
- **Dry-run and PassRole:** in our tests, `run-instances --dry-run` with the admin instance profile is expected to return `UnauthorizedOperation`, the dry run evaluating the PassRole check as part of the request authorization. If your result differs, decode the authorization message (see [example 01](../01-ec2-launch-tag-enforcement/README.md#try-it-by-hand)) to see which action was denied, and rely on the simulator lines that test PassRole directly.

## Run the demo

Prerequisites: the common [setup](../README.md#setup) (demo roles and CLI profiles). The region needs a default VPC, or set `SUBNET_ID`.

1. Deploy the two demo roles (admin profile):
```bash
aws cloudformation deploy \
  --template-file passrole-roles.yaml \
  --stack-name iam-policies-demo-08-passrole \
  --capabilities CAPABILITY_NAMED_IAM
```

2. Run the tests:
```bash
./test.sh
```

Expected output: every line `✅ PASS`. The launches use `--dry-run`: nothing is created, nothing is billed.

### Try it by hand
```bash
AMI=$(aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --query Parameter.Value --output text)

aws ec2 run-instances --dry-run --profile iam-demo-data --image-id "$AMI" --instance-type t3.micro \
  --iam-instance-profile Name=IamPolicyDemo-app-reader
# An error occurred (DryRunOperation) ... Request would have succeeded, but DryRun flag is set.

aws ec2 run-instances --dry-run --profile iam-demo-data --image-id "$AMI" --instance-type t3.micro \
  --iam-instance-profile Name=IamPolicyDemo-admin-ec2
# An error occurred (UnauthorizedOperation) ... Encoded authorization failure message: <long string>
```

Decode the message with your admin profile: the denied action is `iam:PassRole` on `role/IamPolicyDemo-admin-ec2`, not `ec2:RunInstances`.
```bash
aws sts decode-authorization-message --encoded-message '<long string>' \
  --query DecodedMessage --output text | python -m json.tool
```

## Cleanup
```bash
../scripts/remove-policies.sh
aws cloudformation delete-stack --stack-name iam-policies-demo-08-passrole
```
