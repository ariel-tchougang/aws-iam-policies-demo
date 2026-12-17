# 07 · MFA for the Dangerous Stuff 🔐

**Scenario:** An access key leaked in a public Git repository. Within minutes, someone terminated production instances and emptied a bucket. Post-mortem decision: reading stays easy, but **stopping, terminating and deleting require MFA**. A stolen password or access key alone must not be enough to break things.

**Policy:** [require-mfa-for-dangerous-actions.json](require-mfa-for-dangerous-actions.json) (and the trap version [trap-bool.json](trap-bool.json))

## How the policy works

| Sid | Effect | What it does |
|---|---|---|
| `AllowEc2ReadAndLifecycle` | Allow | `ec2:Describe*` plus start, stop, reboot and terminate |
| `AllowS3ReadAndDelete` | Allow | List and read buckets and objects, delete objects and buckets |
| `DenyDestructiveActionsWithoutMfa` | Deny | Stop, terminate, `s3:DeleteObject` and `s3:DeleteBucket` when `aws:MultiFactorAuthPresent` is `false` **or absent** (`BoolIfExists`) |

Start, reboot and every read stay available without MFA. Only the destructive actions ask for the second factor.

### 🔑 Key point 1: the key has three states, not two
`aws:MultiFactorAuthPresent` depends on **how the caller got its credentials**:

| How the request is signed | `aws:MultiFactorAuthPresent` |
|---|---|
| Temporary credentials obtained **with** MFA (console sign-in with MFA, `AssumeRole` or `GetSessionToken` with an MFA code) | `true` |
| Temporary credentials obtained **without** MFA (a role assumed without MFA, like our demo profile, console sign-in without MFA) | `false` |
| **Long-term access keys** of an IAM user (`AKIA...`) | **absent**: the key is not in the request at all |

### 🔑 Key point 2: `Bool` vs `BoolIfExists`, the MFA bypass
The intuitive version (in [trap-bool.json](trap-bool.json)):
```json
"Effect": "Deny",
"Condition": { "Bool": { "aws:MultiFactorAuthPresent": "false" } }
```
With long-term access keys, the key is **absent**. A condition on an absent key evaluates to **false**, so the Deny **does not apply**: the leaked access key from our scenario terminates instances without any MFA. Exactly the attack we wanted to stop.

`BoolIfExists` adds a rule: *if the key is absent, the condition is true*. So the Deny applies to `false` **and** to absent, and only real MFA sessions (`true`) get through:

| Situation | `Bool` (trap) | `BoolIfExists` |
|---|---|---|
| MFA used (`true`) | ✅ allowed | ✅ allowed |
| Temporary credentials without MFA (`false`) | ⛔ denied | ⛔ denied |
| Long-term access keys (absent) | ✅ **allowed (bypass!)** | ⛔ denied |

The test proves all three rows with the policy simulator. AWS's own documentation flags the `Deny` + `Bool` + `false` combination as *not recommended* and recommends `BoolIfExists`. Building the same thing with `Null` checks is possible but harder to read: stick to `BoolIfExists`.

### 🔑 Key point 3: how to "bring" MFA from the CLI
Two ways to get temporary credentials that carry `MultiFactorAuthPresent = true`:

**A role profile with `mfa_serial`** (the CLI asks for the code when it assumes the role):
```ini
[profile iam-demo-data-mfa]
role_arn = arn:aws:iam::111122223333:role/IamPolicyDemo-DataTeam
source_profile = default
mfa_serial = arn:aws:iam::111122223333:mfa/my-device-name
region = eu-west-3
```
`source_profile` must be an **IAM user** that owns this MFA device (find the ARN with `aws iam list-mfa-devices`). If your admin profile is itself a role or an IAM Identity Center session, this doesn't work.

**`GetSessionToken`** for an IAM user with access keys:
```bash
aws sts get-session-token --serial-number arn:aws:iam::111122223333:mfa/my-device-name --token-code 123456
# returns AccessKeyId / SecretAccessKey / SessionToken, to export as AWS_* variables
```
Those session credentials carry MFA; the original access keys don't. That's the whole point.

### 🔑 Key point 4: MFA freshness with `aws:MultiFactorAuthAge`
`MultiFactorAuthPresent = true` stays true for the whole session (a console session lasts up to 12 hours, a `GetSessionToken` session up to 36 hours). To require a **recent** MFA for the scariest actions, add:
```json
{
  "Sid": "DenyTerminateIfMfaOlderThanOneHour",
  "Effect": "Deny",
  "Action": "ec2:TerminateInstances",
  "Resource": "*",
  "Condition": { "NumericGreaterThanIfExists": { "aws:MultiFactorAuthAge": "3600" } }
}
```
`aws:MultiFactorAuthAge` is the number of seconds since the MFA authentication. Same trap as before, same fix: it's absent with long-term keys, hence `...IfExists` (a request without the key is denied too). Add it **on top of** the main Deny, for the few actions that deserve a fresh MFA.

### Other things to know
- **Federated users are a special case.** AWS documents that the MFA keys are **not present** for federated identities (SAML, OIDC, IAM Identity Center). With `BoolIfExists`, they are always denied, even if they did MFA at their identity provider. For them, enforce MFA at the identity provider, or pass the authentication method as a session tag.
- **The opposite pattern** `"Effect": "Allow"` + `"BoolIfExists": {"aws:MultiFactorAuthPresent": "true"}` (what the console visual editor generates for "MFA required") allows MFA sessions **and** long-term access keys. Fine for console users, not a protection against leaked keys.
- **Protecting a role instead of actions:** put `"Bool": {"aws:MultiFactorAuthPresent": "true"}` in the **trust policy** of an admin role, so it can only be assumed with MFA. Here `Bool` is fine: it's an Allow, an absent key simply doesn't match.
- **S3 has its own feature, MFA Delete**, on versioned buckets (protects version deletion and versioning changes, root user only). It's complementary to this policy, not a replacement.

## Run the demo

Prerequisites: the common [setup](../README.md#setup) (demo roles and CLI profiles). The `iam-demo-data` profile assumes the role **without** MFA, so its session has `aws:MultiFactorAuthPresent = false`.

```bash
./test.sh
INSTANCE_ID=i-0abc... ./test.sh      # optional: also a real stop-instances --dry-run on one of your instances
```

Expected output: every line `✅ PASS`, including the trap line `TerminateInstances, key ABSENT: ...but access keys bypass MFA!` which is **expected to be allowed** (that's the bug the trap demonstrates).

### Try it by hand
In the simulator, change only the context and watch the decision flip:
```bash
for ctx in true false; do
  aws iam simulate-custom-policy --policy-input-list file://require-mfa-for-dangerous-actions.json \
    --action-names ec2:TerminateInstances \
    --context-entries "ContextKeyName=aws:MultiFactorAuthPresent,ContextKeyValues=$ctx,ContextKeyType=boolean" \
    --query 'EvaluationResults[0].EvalDecision' --output text
done
# allowed
# explicitDeny

# No context at all = long-term access keys. Compare the two policies:
for p in require-mfa-for-dangerous-actions.json trap-bool.json; do
  aws iam simulate-custom-policy --policy-input-list file://$p --action-names ec2:TerminateInstances \
    --query 'EvaluationResults[0].EvalDecision' --output text
done
# explicitDeny
# allowed    <- the Bool trap
```

With a real instance and the MFA profile above (`iam-demo-data-mfa`), the same `stop-instances --dry-run` answers `DryRunOperation` instead of `UnauthorizedOperation`.

## Cleanup
```bash
../scripts/remove-policies.sh
```
