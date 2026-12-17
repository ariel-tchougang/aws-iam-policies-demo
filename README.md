# 🛂 IAM Policies Lab: Ten Policies Every Cloud Admin Should Know

Ten small, testable IAM policy examples, from "no tags, no launch" to attribute-based access control. Every example has:
- a **policy** (JSON) you can read in two minutes
- a **README** with the scenario, how the policy works and the traps to avoid
- a **`test.sh`** that proves what is allowed and what is denied, without launching anything billable

## 🧠 The one rule to remember: policy evaluation

```
Explicit Deny  >  Explicit Allow  >  Implicit Deny (default)
```
1. Everything starts **denied** (implicit deny).
2. An **Allow** opens a door.
3. An explicit **Deny** closes it, whatever the other policies say.

Most examples below combine a broad Allow with targeted Denies, or rely on conditions (`Condition`) to decide.

## 📚 The examples

| # | Example | Main concepts |
|---|---|---|
| 01 | [No tags, no launch](01-ec2-launch-tag-enforcement/) | `aws:RequestTag`, `ec2:InstanceType`, `ec2:CreateAction`, negated operators and missing keys |
| 02 | [IMDSv2 or nothing](02-ec2-require-imdsv2/) | `ec2:MetadataHttpTokens`, securing instance metadata |
| 03 | [Encrypted volumes only](03-ec2-require-encrypted-ebs/) | `ec2:Encrypted`, conditions on another resource of the same request |
| 04 | [Hands off the governance tags](04-protect-governance-tags/) | `aws:TagKeys`, `ForAnyValue`, protecting tags after creation |
| 05 | [ABAC: my team, my instances](05-abac-team-instances/) | `aws:PrincipalTag`, `ec2:ResourceTag`, policy variables |
| 06 | [Stay in our regions](06-restrict-regions/) | `aws:RequestedRegion`, `NotAction` for global services |
| 07 | [MFA for the dangerous stuff](07-require-mfa/) | `aws:MultiFactorAuthPresent`, `Bool` vs `BoolIfExists` |
| 08 | [PassRole under control](08-passrole-restriction/) | `iam:PassRole`, `iam:PassedToService` |
| 09 | [Manage your own credentials](09-self-manage-credentials/) | `${aws:username}` policy variable |
| 10 | [Tag governance at organization scale](10-org-level-tag-governance/) | SCP vs tag policy vs AWS Config rule |

Related demos in this collection: permissions boundaries, session policies and privilege escalation have their own repositories.

## 🛠️ Setup

### 1. Deploy the demo principals
```bash
aws cloudformation deploy \
  --template-file setup/demo-principals.yaml \
  --stack-name iam-policies-demo \
  --capabilities CAPABILITY_NAMED_IAM
```
This creates two roles **with no permissions**, `IamPolicyDemo-DataTeam` (tag `team=data`) and `IamPolicyDemo-PlatformTeam` (tag `team=platform`), plus an IAM user `iam-policy-demo-user` without credentials (used with the policy simulator). Each example attaches its own inline policy, `demo-policy`, to a role.

### 2. Add two CLI profiles
In `~/.aws/config` (replace the account ID and region):
```ini
[profile iam-demo-data]
role_arn = arn:aws:iam::111122223333:role/IamPolicyDemo-DataTeam
source_profile = default
region = eu-west-3

[profile iam-demo-platform]
role_arn = arn:aws:iam::111122223333:role/IamPolicyDemo-PlatformTeam
source_profile = default
region = eu-west-3
```
`source_profile` is your admin profile. If it isn't called `default`, also export `ADMIN_PROFILE=<name>` before running the tests.

### 3. Run an example
```bash
cd 01-ec2-launch-tag-enforcement
./test.sh
```
Each `test.sh` attaches the example policy to the demo role, waits for IAM propagation, then prints `✅ PASS` or `❌ FAIL` for every scenario.

## 🔬 Three tools to test a policy without breaking anything

| Tool | What it does | Used for |
|---|---|---|
| `--dry-run` (EC2) | Checks permissions without doing anything: `DryRunOperation` = would be allowed, `UnauthorizedOperation` = denied | Real calls, as the real principal |
| `aws iam simulate-custom-policy` / `simulate-principal-policy` | Evaluates a policy for an action, a resource and any **context** you fake (tags, MFA, region...). Returns `allowed`, `explicitDeny` or `implicitDeny` | Conditions that are hard to reproduce (MFA, other users) |
| `aws sts decode-authorization-message` | Decodes the "Encoded authorization failure message" of an EC2 error and shows the matching statement | Understanding *why* a call was denied |

The helpers are in [scripts/lib.sh](scripts/lib.sh): `expect allow|deny "<description>" <command>` for real calls, `expect_sim allow|deny "<description>" <simulator args>` for the simulator.

## 🧹 Cleanup
```bash
scripts/remove-policies.sh                         # remove demo-policy from both roles
aws cloudformation delete-stack --stack-name iam-policies-demo
```
Some examples create extra resources (instances, roles); their README has a Cleanup section.

## ⚠️ Disclaimer
These policies are teaching examples. Test them in a sandbox account and adapt them before any production use.
