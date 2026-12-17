# 09 · Manage Your Own Credentials 🪪

**Scenario:** The IAM admin spends half the day resetting passwords, rotating access keys and enrolling MFA devices for 200 IAM users. Let them do it themselves! But "manage credentials" must mean **their own** credentials: Bob creating an access key for Alice, or disabling her MFA, would be a perfect impersonation kit.

**Policy:** [self-manage-credentials.json](self-manage-credentials.json), and the stricter version [self-manage-credentials-mfa-required.json](self-manage-credentials-mfa-required.json)

Both are simplified from the AWS documented example [*Allows MFA-authenticated IAM users to manage their own credentials on the Security credentials page*](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_examples_aws_my-sec-creds-self-manage.html) (we left out signing certificates, SSH keys and Git credentials for CodeCommit, same pattern).

## How the policy works

| Sid | Effect | What it does |
|---|---|---|
| `AllowViewAccountInfo` | Allow | Read the account password policy and the list of virtual MFA devices. These actions don't support a user ARN, hence `"Resource": "*"` |
| `AllowManageOwnPassword` | Allow | `ChangePassword` and `GetUser` on `user/${aws:username}`: **my** user only |
| `AllowManageOwnAccessKeys` | Allow | Create, list, activate/deactivate, delete my access keys, see when they were last used |
| `AllowCreateVirtualMfaDevice` | Allow | Create a virtual MFA device with **any name** (`mfa/*`) |
| `AllowManageOwnUserMfa` | Allow | Enable, deactivate, list, resync the MFA devices **of my user** |
| `DenyAllExceptListedIfNoMfa` (MFA-required version only) | Deny | Without MFA, deny everything except what's needed to enroll an MFA device |

Attach it to a **group** (for example `AllUsers`), not to each user: the same policy works for everyone, which is the point of the next section.

### 🔑 Key point 1: one policy, every user, thanks to `${aws:username}`
`${aws:username}` is a **policy variable**: at evaluation time, AWS replaces it with the name of the IAM user making the request. For Bob, the resource becomes `arn:aws:iam::*:user/bob`; for Alice, `arn:aws:iam::*:user/alice`. One policy, attached to a group, and nobody can touch someone else's user.

Two rules to know:
- **`"Version": "2012-10-17"` is mandatory.** Without it (or with the old `2008-10-17`), `${aws:username}` is treated as a literal string, and the policy matches a user literally named `${aws:username}`.
- Variables are allowed in the **resource part** of an ARN (after the 5th colon) and in **string or ARN conditions**, not in the `Action`, and not in numeric or boolean conditions.

### 🔑 Key point 2: `${aws:username}` only exists for IAM users
| Principal | `aws:username` | `aws:userid` |
|---|---|---|
| IAM user `bob` | `bob` | the user's unique ID (`AIDA...`) |
| Assumed role (our demo roles, IAM Identity Center, EC2...) | **not present** | `AROA...:session-name` |
| Root user | **not present** | the account ID |

When the variable has no value, AWS documents that a `Resource` containing it **matches nothing**: for a role session, this policy simply grants nothing. That's safe, but don't expect it to work for roles. For role-based access (Identity Center users), use `${aws:userid}`, a session tag or a principal tag instead (see [example 05](../05-abac-team-instances/) for ABAC).

The test proves it: the same `CreateAccessKey` call without an `aws:username` in the context is denied.

### 🔑 Key point 3: why `mfa/*` and not `mfa/${aws:username}`?
Older versions of this AWS example scoped the virtual MFA device to `mfa/${aws:username}`, because the console named the device after the user. Since IAM supports **several MFA devices per user** (2022), the device name is chosen freely ("my-phone", "yubikey-backup"...), so there is no ARN pattern that means "my device".

The current AWS example therefore allows `CreateVirtualMFADevice` on `mfa/*`, and puts the security on the step that matters: **attaching** a device to a user (`EnableMFADevice`) or removing it (`DeactivateMFADevice`) is only allowed on `user/${aws:username}`. Creating an unattached device protects nobody's account and harms nobody's either.

Note: the current AWS example doesn't grant `iam:DeleteVirtualMFADevice`. With free device names, it could only be scoped to `mfa/*`, that is every virtual device of the account. Leave that to the admins.

### 🔑 Key point 4: "no MFA, no service" (the stricter version)
[self-manage-credentials-mfa-required.json](self-manage-credentials-mfa-required.json) adds the famous statement:
```json
{
  "Sid": "DenyAllExceptListedIfNoMfa",
  "Effect": "Deny",
  "NotAction": ["iam:CreateVirtualMFADevice", "iam:EnableMFADevice", "iam:GetUser", "iam:GetMFADevice",
                "iam:ListMFADevices", "iam:ListVirtualMFADevices", "iam:ResyncMFADevice", "sts:GetSessionToken"],
  "Resource": "*",
  "Condition": { "BoolIfExists": { "aws:MultiFactorAuthPresent": "false" } }
}
```
Read it as: *if you are not signed in with MFA, you can do nothing except set up your MFA device*. Once the user signs in again with MFA, the Deny no longer applies and their other policies (this one and any other) take effect. It's the same `Deny` + `NotAction` construction as [example 06](../06-restrict-regions/), and the same `BoolIfExists` as [example 07](../07-require-mfa/): with an access key (MFA key absent), everything outside the list is denied too.

Side effects to explain to users:
- **Access keys become useless** for anything else, unless the user calls `sts get-session-token` with an MFA code first (that's why `sts:GetSessionToken` is in the list).
- **A user can't change a password at sign-in without MFA** (`ChangePassword` isn't in the list): no forced reset at first sign-in, no reset of an expired password. Adding `iam:ChangePassword` and `iam:GetAccountPasswordPolicy` to `NotAction` makes it possible, but AWS doesn't recommend it (changing a password without MFA is a risk).

### Other things to know
- **IAM users are not the recommended way** to give humans access anymore: IAM Identity Center (temporary credentials, MFA at the identity provider) is. This policy is for the IAM users you still have.
- The policy doesn't include the actions behind the console's **Users** page (`iam:ListUsers`) or the "Manage console password" button (`iam:GetLoginProfile`, `iam:UpdateLoginProfile`). The AWS example explains how to add them.
- `iam:CreateAccessKey` on your own user lets you create a **second** key (the limit is 2 per user). That's what makes rotation possible: create the new key, switch, deactivate then delete the old one.

## Run the demo

Prerequisites: the common [setup](../README.md#setup) (the IAM user `iam-policy-demo-user` is created there, without credentials). No policy is attached: everything happens in the IAM policy simulator.

```bash
./test.sh
```

Expected output: every line `✅ PASS`. The test uses the simulator two ways:
- **Custom mode** (`simulate-custom-policy`, through `expect_sim`): we provide `aws:username` ourselves as a context entry. That's how you test a policy with variables before attaching it to anyone.
- **Principal mode** (`simulate-principal-policy --policy-source-arn <user> --policy-input-list <policy>`): the simulator plays the real user `iam-policy-demo-user`, as if the policy were attached, and fills in `aws:username` on its own.

### Try it by hand
```bash
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
for target in iam-policy-demo-user alice; do
  aws iam simulate-custom-policy --policy-input-list file://self-manage-credentials.json \
    --action-names iam:CreateAccessKey --resource-arns "arn:aws:iam::$ACCOUNT_ID:user/$target" \
    --context-entries "ContextKeyName=aws:username,ContextKeyValues=iam-policy-demo-user,ContextKeyType=string" \
    --query 'EvaluationResults[0].EvalDecision' --output text
done
# allowed
# implicitDeny
```

Remove the `--context-entries` line: the first call becomes `implicitDeny` too, and the full output should list `aws:username` under `MissingContextValues`. That's exactly the situation of a role session.

## Cleanup
Nothing to clean up: the test only uses the simulator.
