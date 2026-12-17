# 04 · Hands Off the Governance Tags 🙅

**Scenario:** Production instances get stricter controls: change windows, no SSH, mandatory backups. Someone finds the shortcut: `aws ec2 create-tags --tags Key=environment,Value=dev` on their prod instance, and the controls that rely on that tag stop applying. New rule: users may add and remove their own tags (`owner-nickname`, `description`...), but the **governance tags** `team`, `project`, `environment` and `cost-center` are set at creation and never touched afterwards.

**Policies:** [protect-governance-tags.json](protect-governance-tags.json) (the right way) and [trap-forallvalues.json](trap-forallvalues.json) (a classic mistake, for the demo)

## How the policy works

| Sid | Effect | What it does |
|---|---|---|
| `AllowTaggingInstances` | Allow | `CreateTags` and `DeleteTags` on instances, any key |
| `AllowReadForConsole` | Allow | `ec2:Describe*`, to see the tags in the console |
| `DenyGovernanceTagChangesAfterCreation` | Deny | `CreateTags`/`DeleteTags` when **any** key of the request is a governance key, **unless** the tagging is part of a resource creation |
| `DenyDeleteTagsWithoutTagKeys` | Deny | `DeleteTags` without a list of keys (which deletes **all** the tags) |

### 🔑 Key point 1: `aws:TagKeys` is a *set*, so pick your set operator carefully
`aws:TagKeys` holds **all** the tag keys of the request, e.g. `{owner-nickname, environment}`. A multivalued key needs a set operator:

| Operator | Is true when... | With no keys at all |
|---|---|---|
| `ForAnyValue:StringEquals` | **at least one** key of the request is in the policy list | **false** |
| `ForAllValues:StringEquals` | **every** key of the request is in the policy list | **true** (!) |

For a deny that must catch a governance key **wherever it hides** in the request, `ForAnyValue` is the right one: `{owner-nickname, environment}` contains `environment`, denied. Writing the same deny with `ForAllValues` opens a bypass: `{owner-nickname, environment}` is not *entirely* made of governance keys, so the deny doesn't match, and the prod tag is changed anyway. Just add a harmless key to the request.

### 🔑 Key point 2: the `ForAllValues` trap (vacuous truth)
"Every key of the request is in my list" is **true for an empty request**: there is no key to break the rule. Logicians call it a vacuous truth; IAM calls it a bug in your policy. [trap-forallvalues.json](trap-forallvalues.json) tries to say "you may only touch the cosmetic tags":
```json
"Effect": "Allow",
"Action": ["ec2:CreateTags", "ec2:DeleteTags"],
"Condition": { "ForAllValues:StringEquals": { "aws:TagKeys": ["owner-nickname", "description"] } }
```
`test.sh` shows the result: `DeleteTags {environment}` is denied as intended, but `DeleteTags` **with no tag keys** is **allowed**. And `aws ec2 delete-tags --resources i-xxx` without `--tags` deletes **all** the user tags of the instance, governance tags included. The AWS documentation's fix for `ForAllValues` with `Allow`: add `"Null": {"aws:TagKeys": "false"}` ("the key must be present").

> 💡 The simulator proves how IAM evaluates a request *without* `aws:TagKeys`. Whether EC2 sends `aws:TagKeys` (and with which keys) for a real `delete-tags` without `--tags` is not documented, so the main policy doesn't bet on it: `DenyDeleteTagsWithoutTagKeys` denies that case explicitly.

### 🔑 Key point 3: allowing tags at creation with `Null` on `ec2:CreateAction`
Governance tags must still be set when the instance is launched (see [example 01](../01-ec2-launch-tag-enforcement/), which *requires* them). Tagging at launch is authorized as `ec2:CreateTags` too, with the extra key `ec2:CreateAction` (`RunInstances`, `CreateVolume`...). Tagging an existing resource doesn't have that key. Hence:
```json
"Null": { "ec2:CreateAction": "true" }
```
"`ec2:CreateAction` is absent", i.e. "this is a change after creation". It exempts **every** creation action at once. `"StringNotEquals": {"ec2:CreateAction": "RunInstances"}` would also be true when the key is absent, but it would also deny the tags of `CreateVolume`, `CreateSnapshot` and so on, unless you list them all. `DeleteTags` never carries `ec2:CreateAction`, so the deny always applies to it.

The two conditions of the statement (`ForAnyValue...` and `Null`) are combined with **AND**: governance key **and** after creation.

### Other things to know
- **This policy only protects the keys, not who can set which value.** At creation, nothing here stops `environment=dev` on a prod workload. Combine with example 01 (allowed values at launch) or with ABAC ([example 05](../05-abac-team-instances/)).
- **Tag keys are case-sensitive in EC2**: `Environment` is a different key from `environment`, and is not protected by `StringEquals`. Use `ForAnyValue:StringEqualsIgnoreCase` if your organization mixes cases, and enforce key spelling with a tag policy ([example 10](../10-org-level-tag-governance/)).
- **Who can still change them?** Typically an automation or admin role. Exempt it with `"StringNotEquals": {"aws:PrincipalArn": "arn:aws:iam::<account>:role/TagAdmin"}` in the deny, and deploy the deny as an SCP so that no account admin can bypass it.
- **Other services:** the same pattern works for any service that supports `aws:TagKeys` (`rds:AddTagsToResource`, `iam:TagRole`...; check the service's page in the Service Authorization Reference), each with its own tagging actions.

## Run the demo

Prerequisites: the common [setup](../README.md#setup) (demo roles and CLI profiles).

```bash
./test.sh
```

Expected output: every line `✅ PASS`. All the scenarios run in the **policy simulator** (`aws iam simulate-custom-policy`), which lets you fake `aws:TagKeys` and `ec2:CreateAction` without any instance. Real `create-tags --dry-run` calls need an existing instance ID (with a fake ID, EC2 may answer `InvalidInstanceID` instead of evaluating permissions). If you have an instance, for example one from [example 05](../05-abac-team-instances/)'s stack, add a few real calls:
```bash
INSTANCE_ID=i-0123456789abcdef0 ./test.sh
```

### Try it by hand
A multivalued key in the simulator is passed as `stringList` (JSON is the easiest syntax):
```bash
aws iam simulate-custom-policy --policy-input-list file://protect-governance-tags.json \
  --action-names ec2:CreateTags --resource-arns arn:aws:ec2:eu-west-3:111122223333:instance/i-0123456789abcdef0 \
  --context-entries '[{"ContextKeyName":"aws:TagKeys","ContextKeyValues":["owner-nickname","environment"],"ContextKeyType":"stringList"}]' \
  --query 'EvaluationResults[0].EvalDecision'
```
Swap `protect-governance-tags.json` for `trap-forallvalues.json`, change the action to `ec2:DeleteTags`, remove `--context-entries` entirely, and compare.

## Cleanup
```bash
../scripts/remove-policies.sh
```
