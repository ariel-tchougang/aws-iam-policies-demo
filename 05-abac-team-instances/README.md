# 05 · ABAC: My Team, My Instances 🏷️🤝

**Scenario:** Twelve teams share one account. The RBAC way means twelve roles and twelve policies listing instance IDs, updated every time someone launches something. The ABAC way: **one** policy for everybody. You can start, stop, reboot and terminate an instance only if its `team` tag equals **your** `team` tag. You can launch instances only for your own team, and nobody moves an instance to another team by retagging it.

**Policy:** [abac-team-instances.json](abac-team-instances.json) · **Demo instances:** [abac-instances.yaml](abac-instances.yaml)

## How the policy works

| Sid | Effect | What it does |
|---|---|---|
| `AllowManageOwnTeamInstances` | Allow | Start/Stop/Reboot/Terminate when `ec2:ResourceTag/team` = `${aws:PrincipalTag/team}` |
| `AllowLaunchOnlyForOwnTeam` | Allow | `RunInstances` on the **instance** only if the request tags it `team` = `${aws:PrincipalTag/team}` |
| `AllowLaunchSupportingResources` | Allow | `RunInstances` on the other resources of a launch (AMI, snapshot, subnet, network interface, security group, volume, key pair, launch template) |
| `AllowTaggingAtLaunch` | Allow | Tagging as part of `RunInstances` (`ec2:CreateAction`) |
| `AllowTaggingOwnTeamInstances` | Allow | Adding tags later, only on your team's instances |
| `AllowReadForConsole` | Allow | `ec2:Describe*` (see "Other things to know") |
| `DenyTeamTagChangesAfterLaunch` | Deny | Changing or removing the `team` tag after launch, by anyone |

### 🔑 Key point 1: policy variables, one policy for N teams
```json
"StringEquals": { "ec2:ResourceTag/team": "${aws:PrincipalTag/team}" }
```
`${aws:PrincipalTag/team}` is replaced, **at evaluation time**, by the `team` tag of whoever makes the call. For `IamPolicyDemo-DataTeam` it reads `"ec2:ResourceTag/team": "data"`; for `IamPolicyDemo-PlatformTeam`, `"platform"`. `test.sh` attaches **the same file** to both roles and gets opposite results on the same two instances. A thirteenth team? Tag its role `team=security`: no policy to write (the simulator checks in `test.sh` prove it with a team that doesn't even exist).

For EC2, `ec2:ResourceTag/team` and the global `aws:ResourceTag/team` both work here; the global `aws:` key is the portable choice when you write ABAC policies for several services.

### 🔑 Key point 2: where do principal tags come from?
`aws:PrincipalTag/<key>` holds the tags of the calling principal:
- **IAM role** (this demo): the tags of the role (`team=data` in [setup/demo-principals.yaml](../setup/demo-principals.yaml)), plus any **session tags** passed when assuming it. Session tags take precedence over role tags with the same key. Passing session tags needs `sts:TagSession` in the role's trust policy, which the demo roles have.
- **IAM user:** the tags of the user.
- **Federation (IAM Identity Center, SAML, OIDC):** the identity provider passes attributes (department, cost center...) as session tags. This is where ABAC shines: HR changes your team in the directory, your AWS permissions follow, no IAM change.

⚠️ This makes **tagging a principal a security operation**. Whoever can call `iam:TagRole`, `iam:TagUser`, or choose session tags (`sts:TagSession`) can pick their team. Lock those down.

If the caller has **no** `team` tag, the variable has no value and, per the IAM docs, `StringEquals` doesn't match: no access. A safe default for **Allow** statements. Careful with **Deny** statements written with `StringNotEquals` and a variable: an inverted operator *does* match a missing value, so the deny applies to everyone untagged (often what you want, but know it).

### 🔑 Key point 3: protect the tag that carries the permission
In ABAC, the `team` tag of a resource **is** the access control list. If a member of the data team could retag a platform instance `team=data`, they would take it over. Three layers here:
1. **At launch:** `aws:RequestTag/team` must be your own team, so you can't create instances for (or as) another team, and a launch without a `team` tag is denied (the `StringEquals` of an Allow is false when the tag is missing).
2. **After launch:** `AllowTaggingOwnTeamInstances` only lets you tag your team's instances.
3. **The `team` key itself:** `DenyTeamTagChangesAfterLaunch` blocks `CreateTags`/`DeleteTags` on the `team` key outside of a launch, even on your own instance (otherwise you could "give" an instance to another team, or strip its tag). See [example 04](../04-protect-governance-tags/) for the full story on `aws:TagKeys`, `ForAnyValue` and `Null` on `ec2:CreateAction`.

### ABAC vs RBAC in one table

| | RBAC (role-based) | ABAC (attribute-based) |
|---|---|---|
| Permissions defined by | Role + list of resources (ARNs, IDs) | Attributes: principal tags vs resource tags |
| New resource | Update the policy | Nothing to do, if it's tagged correctly |
| New team | New role + new policy | Tag the new role |
| Main risk | Policy sprawl, stale ARNs | Who can set tags (principals and resources) |
| Auditing "who can access X?" | Read the policy | Read the policy **and** the tags |

In practice you mix both: RBAC for job functions (what actions), ABAC for scoping (on which resources).

### Other things to know
- **Not every action supports resource tags.** `Describe*` calls don't support resource-level permissions, so everyone sees every instance. ABAC limits what you can **do**, not what you can **see**. Check each action in the Service Authorization Reference.
- **Volumes of an instance aren't covered** by the instance tag: `AttachVolume`, `DeleteVolume`... need their own statements, on volume tags.
- **Dry-run on a running instance:** `stop-instances --dry-run` answers `DryRunOperation` when allowed, and nothing happens to the instance.

## Run the demo

Prerequisites: the common [setup](../README.md#setup) (demo roles and CLI profiles), and the two demo instances:

```bash
aws cloudformation deploy --template-file abac-instances.yaml --stack-name iam-policies-demo-abac
```
This creates two **t3.micro** instances (Amazon Linux 2023, default VPC, IMDSv2 required, security group without any inbound rule), one tagged `team=data`, one tagged `team=platform`. 💰 **Cost:** roughly 2 to 3 cents per hour for both, depending on the Region. They can't be created in the stopped state with CloudFormation, so delete the stack right after the demo.

```bash
./test.sh
```
Expected output: every line `✅ PASS`. The script reads the instance IDs from the stack outputs (set `ABAC_STACK` if you used another stack name), attaches the same policy to **both** roles, then runs the dry-run calls as each role.

### Try it by hand
```bash
DATA_I=$(aws cloudformation describe-stacks --stack-name iam-policies-demo-abac --query "Stacks[0].Outputs[?OutputKey=='DataInstanceId'].OutputValue" --output text)

aws ec2 stop-instances --dry-run --profile iam-demo-data --instance-ids "$DATA_I"       # DryRunOperation
aws ec2 stop-instances --dry-run --profile iam-demo-platform --instance-ids "$DATA_I"   # UnauthorizedOperation
```
Bonus: assume the data role with a session tag and watch the permissions follow it:
```bash
aws sts assume-role --role-arn arn:aws:iam::111122223333:role/IamPolicyDemo-DataTeam \
  --role-session-name abac-demo --tags Key=team,Value=platform
```
With these credentials, the session tag `team=platform` overrides the role tag `team=data`: the platform instance becomes yours. That's why `sts:TagSession` must be granted carefully.

## Cleanup
```bash
aws cloudformation delete-stack --stack-name iam-policies-demo-abac
../scripts/remove-policies.sh
```
