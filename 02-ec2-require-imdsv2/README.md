# 02 · IMDSv2 or Nothing 🔐

**Scenario:** A web app has a Server-Side Request Forgery (SSRF) bug. An attacker makes the server fetch `http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>` and walks away with the instance role's temporary credentials. With **IMDSv1**, a single `GET` is enough. With **IMDSv2**, the caller must first obtain a session token with a `PUT` request carrying a special header, which a typical SSRF cannot do. New rule: no instance is launched without IMDSv2, and nobody switches an instance back to IMDSv1.

**Policy:** [require-imdsv2.json](require-imdsv2.json)

## How the policy works

| Sid | Effect | What it does |
|---|---|---|
| `AllowRunInstances` | Allow | Lets the user call `RunInstances` on all the resources it touches |
| `AllowTaggingOnlyAtLaunch` | Allow | Tagging only as part of `RunInstances` (same as [example 01](../01-ec2-launch-tag-enforcement/)) |
| `AllowReadForConsole` | Allow | `ec2:Describe*`, needed by the console launch wizard |
| `AllowMetadataOptionsChanges` | Allow | Lets the user change the metadata options of existing instances... |
| `DenyLaunchWithoutImdsv2` | Deny | Any launch where `ec2:MetadataHttpTokens` is not `required` |
| `DenyHopLimitAboveTwo` | Deny | Any launch with a PUT response hop limit greater than 2 |
| `DenyDowngradeToImdsv1` | Deny | ...but not to set `HttpTokens` to anything other than `required` |

### 🔑 Key point 1: `StringNotEquals` also denies when the option is *not specified*
```json
"StringNotEquals": { "ec2:MetadataHttpTokens": "required" }
```
As in example 01, a negated operator is **true when the key is missing**. So this deny catches two cases: `HttpTokens=optional` **and** a launch that doesn't mention `HttpTokens` at all. The AWS documentation for this exact policy says it plainly: *"If you do not specify that the instance requires IMDSv2, you get an `UnauthorizedOperation` error."* In practice, users (and their scripts, Terraform modules, launch templates) must **explicitly** pass `--metadata-options HttpTokens=required`.

> ⚠️ **To verify in your account.** Amazon Linux 2023 AMIs are flagged `ImdsSupport: v2.0`, and an account can have an IMDS default (`aws ec2 modify-instance-metadata-defaults --http-tokens required`). Both make a launch *without* `HttpTokens` end up as IMDSv2-only. The AWS docs quoted above don't say whether these defaults are taken into account when evaluating `ec2:MetadataHttpTokens`, so `test.sh` follows the documented sentence and expects the "no `--metadata-options`" launch to be **denied**. If it shows `FAIL (got allow)` in your account, the defaults are being taken into account: tell us, and adapt the expectation.

### 🔑 Key point 2: for an existing instance, look at the attribute being set
For `RunInstances`, `ec2:MetadataHttpTokens` describes the instance being created. For `ModifyInstanceMetadataOptions`, the instance already exists, and what you care about is the **new** value in the request. AWS's own "deny opt-out of IMDSv2" example uses `ec2:Attribute/HttpTokens` for that (the `ec2:Attribute/${AttributeName}` family describes an attribute being set by the request):
```json
"StringNotEquals": { "ec2:Attribute/HttpTokens": "required" },
"Null":            { "ec2:Attribute/HttpTokens": "false" }
```
The `Null: false` part means "only if `HttpTokens` is in the request". Without it, the negated operator would also match a request that only changes the hop limit, and block it for nothing. Two conditions in one statement are combined with a logical **AND**.

### 🔑 Key point 3: the hop limit, and why it isn't checked when absent
The hop limit is the number of network hops the IMDSv2 token response can travel. `1` keeps it on the instance itself; `2` is needed when containers (with bridge networking) call the IMDS. A large value lets the token travel further than you want. `NumericGreaterThan` is **not** negated: when the key is absent, the condition is false and the launch is not denied by this statement. The instance then gets the default (1, or 2 for an AMI flagged `ImdsSupport: v2.0`), which is below the limit anyway.

### Other things to know
- **A policy isn't the only lever.** The simplest preventive control is the account default: `aws ec2 modify-instance-metadata-defaults --http-tokens required --http-put-response-hop-limit 2` (per Region). You can even add `--http-tokens-enforced enabled`, which makes any IMDSv1 launch fail whatever the request says. Defaults help the well-behaved; the IAM deny (or an SCP, see [example 10](../10-org-level-tag-governance/)) stops the others. If IMDSv2 enforcement is on in your test account, the `HttpTokens=optional` call may fail with a different error than `UnauthorizedOperation`, and `test.sh` reports it as `error`.
- **Protect the defaults too:** a principal allowed to call `ec2:ModifyInstanceMetadataDefaults` can switch the account back. The demo role doesn't have it (implicit deny); in a real account, deny it to everyone but an admin role.
- **Auto Scaling:** IMDS restrictions on `RunInstances` are checked when a group using a launch template is created or updated, and only with a **specific** launch template version (not `$Latest`/`$Default`). See the AWS docs.
- **Credentials theft after the fact:** AWS also offers `ec2:RoleDelivery`. A `Deny *` with `NumericLessThan: {"ec2:RoleDelivery": "2.0"}` rejects any API call signed with role credentials that were fetched through IMDSv1. Nice as an SCP.
- **Test before you enforce:** applications or agents that still use IMDSv1 will break. The CloudWatch metric `MetadataNoToken` shows instances still receiving IMDSv1 calls.

## Run the demo

Prerequisites: the common [setup](../README.md#setup) (demo roles and CLI profiles). The region needs a default VPC, or set `SUBNET_ID`.

```bash
./test.sh
```

Expected output: every line `✅ PASS`. The script first prints the AMI's `ImdsSupport` and your account's IMDS defaults, for context. The `--dry-run` launches create nothing. The `ModifyInstanceMetadataOptions` checks use the policy simulator, so no instance is needed.

### Try it by hand
```bash
AMI=$(aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --query Parameter.Value --output text)

# Denied: IMDSv1 still possible
aws ec2 run-instances --dry-run --profile iam-demo-data --image-id "$AMI" --instance-type t3.micro \
  --metadata-options "HttpEndpoint=enabled,HttpTokens=optional"

# Allowed: IMDSv2 only
aws ec2 run-instances --dry-run --profile iam-demo-data --image-id "$AMI" --instance-type t3.micro \
  --metadata-options "HttpEndpoint=enabled,HttpTokens=required"
```

On a real instance, compare the two versions of the IMDS:
```bash
# IMDSv1: a plain GET (returns 401 Unauthorized when IMDSv2 is required)
curl -s -o /dev/null -w '%{http_code}\n' http://169.254.169.254/latest/meta-data/

# IMDSv2: get a token with PUT, then send it in a header
TOKEN=$(curl -s -X PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 300")
curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/instance-id
```

## Cleanup
```bash
../scripts/remove-policies.sh
```
If you changed the account IMDS defaults for the demo, review them with `aws ec2 get-instance-metadata-defaults`.
