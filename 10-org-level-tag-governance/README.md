# 10 · Tag Governance at Organization Scale 🏛️

**Scenario:** [Example 01](../01-ec2-launch-tag-enforcement/) works great... for the one role it's attached to. The company now has 60 accounts, admins in each of them, CloudFormation stacks, Auto Scaling groups, and a CFO who still can't allocate the bill. How do you enforce the `team` / `project` / `environment` tags **everywhere**, including for the people who write the IAM policies?

AWS gives you four tools that look alike but don't do the same job. This example puts them side by side, with the same tag rules as example 01.

**Files:**
- [scp-require-tags.json](scp-require-tags.json): Service Control Policy, the example 01 Denies at organization level
- [tag-policy.json](tag-policy.json): AWS Organizations tag policy (key case, allowed values, enforcement, required keys reporting)
- [config-required-tags.yaml](config-required-tags.yaml): CloudFormation template for the AWS Config managed rule `REQUIRED_TAGS`

⚠️ SCPs and tag policies need **AWS Organizations** with all features enabled, and are managed from the **management account** (or a delegated administrator). There is no `./test.sh` that deploys them: the deployment commands are below, to run on a **sandbox OU**.

## The four tools at a glance

| | Identity policy ([ex. 01](../01-ec2-launch-tag-enforcement/)) | SCP ([scp-require-tags.json](scp-require-tags.json)) | Tag policy ([tag-policy.json](tag-policy.json)) | Config rule ([config-required-tags.yaml](config-required-tags.yaml)) |
|---|---|---|---|---|
| **Scope** | The users / roles it's attached to | Every principal of the accounts in the OU / org (except the management account and service-linked roles) | Accounts in the OU / org | One account and Region (org-wide with an organization Config rule or StackSets) |
| **Type** | Preventive | Preventive | Preventive on tagging operations (`enforced_for`) + reporting | **Detective** (flags, never blocks) |
| **Missing tag at creation** | ✅ blocked | ✅ blocked | ❌ not blocked (only reported; IaC hook option, see below) | ⚠️ flagged after creation |
| **Value not in the list** | ✅ blocked | ✅ blocked | ✅ blocked for `enforced_for` resource types | ⚠️ flagged |
| **Wrong key case** (`Team` vs `team`) | ❌ not detected: `aws:RequestTag/<key>` key names are case-insensitive | ❌ same | ✅ blocked / reported | ⚠️ expected to be flagged as a missing key (the rule looks for the exact key: check it in your account) |
| **Tag changed or removed later** | Only if you also control `CreateTags` / `DeleteTags` ([ex. 04](../04-protect-governance-tags/)) | Removal blocked by `DenyRemovingRequiredTagsFromInstances`, value changes not | ✅ a noncompliant new value is blocked, a removal is not | ⚠️ flagged |
| **Existing resources** | Not covered | Not covered | Reported as noncompliant (if they carry the tag) | ✅ evaluated |
| **Who can bypass it** | Anyone with another policy | Management account, service-linked roles, the break-glass role you exempt | Resources created without the tag, resource types not in `enforced_for` | Nobody (it sees everything recorded), but it only reports |

### 🔑 Key point 1: the SCP is example 01 without the Allows
An SCP **never grants** anything: it sets the maximum permissions of the accounts it's attached to. So the SCP keeps only the **Deny** statements of example 01. The users still need an identity policy that allows `RunInstances` and `CreateTags`, exactly as before.

What changes is the reach: the Deny applies to **every** IAM user and role of the member accounts, including the account's own administrators, who can't remove it (they can't touch SCPs). Two exceptions to remember: SCPs don't apply to the **management account**, and they don't apply to **service-linked roles** (actions AWS services perform on your behalf with a service-linked role).

Two additions compared to example 01:
- an `ArnNotLike` on `aws:PrincipalArn` exempts a `BreakGlassAdmin` role in every statement (conditions in one statement are ANDed: deny if the tag is wrong **and** the caller is not the break-glass role). Adapt or remove it.
- `DenyRemovingRequiredTagsFromInstances` stops someone from launching correctly, then deleting the tags (`aws:TagKeys` lists the keys of the `DeleteTags` request).

SCP language: the current documentation lists `Condition`, `NotAction`, `Resource` and `NotResource` for both Allow and Deny statements, but `Principal` and `NotPrincipal` are not supported. This SCP only uses Deny statements, which work everywhere. Size limit: 5,120 characters (the test checks it).

### 🔑 Key point 2: a tag policy does not require tags (when enforcing)
This is the most common misunderstanding. A tag policy with `enforced_for` **prevents noncompliant tagging operations**: wrong key case, value not in the list. But AWS is explicit: enforcement **does not apply to resources created without tags**. An instance launched with no `team` tag at all is created, and doesn't even appear as noncompliant in the compliance report (untagged resources are not evaluated).

So the tag policy is great for **consistency** (`team`, not `Team` or `TEAM`; `prod`, not `production`), and the SCP is what enforces **presence**.

The newer `report_required_tag_for` field (used in [tag-policy.json](tag-policy.json)) adds "required tag key" **reporting**, and can be turned into blocking for **infrastructure as code** deployments: the AWS-managed CloudFormation hook `AWS::TagPolicies::TaggingComplianceValidator` (warn or fail mode), or the Terraform and Pulumi integrations. It checks the template before deployment, not CLI or console calls.

Syntax reminders for [tag-policy.json](tag-policy.json):
- `tag_key` with `@@assign` sets the **exact case** of the key. `@@operators_allowed_for_child_policies: ["@@none"]` stops policies attached lower in the tree (OU, account) from changing it.
- `tag_value` lists the allowed values (one `*` wildcard per value is allowed, like `300*`).
- `enforced_for` lists resource types (`ec2:instance`) or a whole service (`ec2:ALL_SUPPORTED`). Not every resource type supports enforcement: check the [supported list](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_supported-resources-enforcement.html).
- Tag policies from the root, OUs and the account are **merged** into an effective policy (`aws organizations describe-effective-policy`).

### 🔑 Key point 3: Config sees what slipped through
Preventive controls only see **new requests** from principals they apply to. The Config rule `REQUIRED_TAGS` evaluates the **recorded configuration** of resources: instances created before the SCP, by the management account, by a service-linked role, by the break-glass role... It checks up to 6 keys, each with an optional comma-separated list of allowed values.

It's **detective**: it marks resources `NON_COMPLIANT`, it never blocks. Prerequisite: AWS Config must be **recording** (configuration recorder + delivery channel) in the account and Region, at least for `AWS::EC2::Instance`. The template doesn't create the recorder.

Remediation: Config can trigger an SSM Automation document on noncompliant resources (manually or automatically). Careful: AWS documents that the managed document `AWS-SetRequiredTags` **does not work** as a remediation for this rule, you need your own Automation document. In practice many teams prefer a notification to the owner (EventBridge on the compliance change), because guessing the right `team` value automatically is hard.

### 🔑 Key point 4: the recommended combination
1. **SCP** on the workload OUs: no tags, no launch, for everyone (presence + values at creation, removal blocked).
2. **Tag policy** on the root: one spelling for keys and values, enforced on later tagging operations, plus the compliance report (and the CloudFormation hook for IaC pipelines).
3. **Config rule** (organization rule or conformance pack): detect everything that escaped the first two, including existing resources, and remediate or notify.
4. **Identity policies** like example 01 for what differs per team (allowed instance types, a team can only use its own `team` value, see [example 05](../05-abac-team-instances/)).

### Other things to know
- **Values:** `aws:RequestTag` **values** are case-sensitive in IAM conditions (`Prod` is denied), only the **key names** are case-insensitive. That's why the tag policy is needed for key case.
- **Test SCPs on a sandbox OU first.** A wrong SCP on the root can block every account at once, including the pipelines that would fix it.
- **The policy simulator evaluates SCPs** for real principals (`simulate-principal-policy` includes the SCPs that apply to the account). `ONLINE=1 ./test.sh` uses a simpler trick: it simulates the SCP statements next to an allow-all identity policy, which shows the Deny logic without needing an organization.

## Deploy (management account only, sandbox OU first)

```bash
ROOT_ID=$(aws organizations list-roots --query 'Roots[0].Id' --output text)
OU_ID=ou-xxxx-xxxxxxxx      # your SANDBOX OU

# 1. Enable the policy types (once per organization)
aws organizations enable-policy-type --root-id "$ROOT_ID" --policy-type SERVICE_CONTROL_POLICY
aws organizations enable-policy-type --root-id "$ROOT_ID" --policy-type TAG_POLICY

# 2. SCP
SCP_ID=$(aws organizations create-policy --name iam-policies-demo-require-ec2-tags \
  --type SERVICE_CONTROL_POLICY --description "EC2 instances need team/project/environment tags" \
  --content file://scp-require-tags.json --query 'Policy.PolicySummary.Id' --output text)
aws organizations attach-policy --policy-id "$SCP_ID" --target-id "$OU_ID"

# 3. Tag policy
TAG_POLICY_ID=$(aws organizations create-policy --name iam-policies-demo-ec2-tags \
  --type TAG_POLICY --description "team/project/environment: case and values" \
  --content file://tag-policy.json --query 'Policy.PolicySummary.Id' --output text)
aws organizations attach-policy --policy-id "$TAG_POLICY_ID" --target-id "$OU_ID"

# Effective tag policy for a member account of the OU
aws organizations describe-effective-policy --policy-type TAG_POLICY --target-id 111122223333
```

4. Config rule, **in a member account** and Region where AWS Config is recording:
```bash
aws cloudformation deploy --template-file config-required-tags.yaml --stack-name iam-policies-demo-10-config
aws configservice get-compliance-details-by-config-rule \
  --config-rule-name iam-policies-demo-ec2-required-tags --compliance-types NON_COMPLIANT
```
For the whole organization, deploy the same rule as an `AWS::Config::OrganizationConfigRule` (management account or Config delegated administrator) or through CloudFormation StackSets.

### Try it (in a member account of the sandbox OU, as an admin)
```bash
AMI=$(aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --query Parameter.Value --output text)
aws ec2 run-instances --dry-run --image-id "$AMI" --instance-type t3.micro
# UnauthorizedOperation: even an administrator is blocked by the SCP

aws ec2 run-instances --dry-run --image-id "$AMI" --instance-type t3.micro \
  --tag-specifications 'ResourceType=instance,Tags=[{Key=team,Value=data},{Key=project,Value=apollo},{Key=environment,Value=dev}]'
# DryRunOperation
```

## Local checks

```bash
./test.sh            # JSON validity, SCP rules and size, same tag values as example 01, cfn-lint
ONLINE=1 ./test.sh   # + IAM Access Analyzer validate-policy on the SCP + simulator (read-only, admin profile)
```

## Cleanup
```bash
aws organizations detach-policy --policy-id "$SCP_ID" --target-id "$OU_ID"
aws organizations delete-policy --policy-id "$SCP_ID"
aws organizations detach-policy --policy-id "$TAG_POLICY_ID" --target-id "$OU_ID"
aws organizations delete-policy --policy-id "$TAG_POLICY_ID"
aws cloudformation delete-stack --stack-name iam-policies-demo-10-config    # in the member account
```
