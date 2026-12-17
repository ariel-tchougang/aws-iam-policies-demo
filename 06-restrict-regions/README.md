# 06 · Stay in Our Regions 🌍

**Scenario:** Monday morning, the bill shows 40 GPU instances mining crypto in `sa-east-1` (São Paulo), a Region nobody in the company uses. On top of that, the data protection officer wants all customer data to stay in the EU. New rule: everything happens in **Paris (`eu-west-3`) and Ireland (`eu-west-1`)**, nowhere else.

**Policy:** [restrict-regions.json](restrict-regions.json) (and the trap version [trap-deny-all-actions.json](trap-deny-all-actions.json))

## How the policy works

| Sid | Effect | What it does |
|---|---|---|
| `AllowDemoReadAccess` | Allow | Some read access for the demo: `ec2:Describe*`, `s3:ListAllMyBuckets`, `s3:GetBucketLocation` |
| `AllowReadDemoRoles` | Allow | `iam:GetRole` on the demo roles, to show that a global service keeps working |
| `DenyAllOutsideApprovedRegions` | Deny | Denies **every action except** the global services listed in `NotAction`, when `aws:RequestedRegion` is not `eu-west-3` or `eu-west-1` |

The guardrail is the third statement. The two Allows only exist so that the demo role can do *something* (the demo roles start with no permissions). In real life, the Deny statement is attached next to whatever policies grant the actual permissions, and it caps them all.

**To use other Regions**, edit the `aws:RequestedRegion` list in the policy, then run the test with matching variables, for example `ALLOWED_REGION=eu-central-1 DENIED_REGION=us-west-2 ./test.sh` (the script refuses to run if they don't match the policy).

### 🔑 Key point 1: `Deny` + `NotAction`, never `Allow` + `NotAction`
`NotAction` means "every action in AWS **except** these". Combined with `Deny`, it is a precise guardrail: *deny everything except IAM, STS, CloudFront... outside our Regions*. It grants nothing.

Combined with `Allow`, it's the classic trap:
```json
{ "Effect": "Allow", "NotAction": "iam:*", "Resource": "*" }
```
This does **not** mean "no IAM". It means "**allow everything else in AWS**", every current and future service, every action. Someone wanted to block IAM and handed out near-admin rights instead. If you see `Allow` + `NotAction` in a review, read it twice.

### 🔑 Key point 2: global services live in `us-east-1`
`aws:RequestedRegion` is the Region of the **endpoint** the request is sent to. Some services have a single global endpoint, physically in US East (N. Virginia): IAM, Organizations, CloudFront, Route 53, Support... Their requests always carry `aws:RequestedRegion = us-east-1`, wherever you are.

Without the `NotAction` exclusion, the Deny would hit them: no more IAM, no more Route 53, no more support cases. The trap version proves it in the simulator: `iam:GetRole` is denied because `us-east-1` isn't in the list.

The opposite mistake is also worth a sentence: **excluding a service from the Deny doesn't make it regional-proof**. EC2 called in `us-east-1` is still denied (see the test), only the listed global services get a free pass.

The exclusion list in this demo is a reasonable starting point (from the [IAM documentation example](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_examples_aws_deny-requested-region.html), which lists CloudFront, IAM, Organizations, Route 53 and Support, and suggests adding the global services you use, like Budgets, Global Accelerator or WAF). Some global services even have their endpoint in `us-west-2` (Global Accelerator, AWS Device Farm...), the request then carries `us-west-2` and the exclusion is what saves it.

### 🔑 Key point 3: the S3 bucket list is account-wide
`s3:ListAllMyBuckets` returns **all** your buckets, in every Region. It's excluded from the Deny (AWS Control Tower's Region deny control does the same), because the S3 console and many tools need it and may send it to an endpoint outside your Regions (the global endpoint `s3.amazonaws.com` is `us-east-1`). The test sends it to `sa-east-1` to show the exclusion: allowed. It reveals bucket **names** only, not their content: `s3:GetObject` and friends stay regional and stay denied.

Related subtlety: `aws:RequestedRegion` controls **which endpoint** you call, not where the effect happens. `s3:CreateBucket` sent to `eu-west-3` can still create a bucket in another Region (`LocationConstraint`); use the `s3:LocationConstraint` condition key to control that. Same idea for S3 replication.

### 🔑 Key point 4: why `sts:*` is excluded (and why `get-caller-identity` proves nothing)
STS has a global endpoint (`sts.amazonaws.com`, `us-east-1`) and regional endpoints. Recent CLIs and SDKs use the regional one, older tools and some SDK configurations still use the global one. Excluding `sts:*` keeps role chaining and `GetSessionToken` working whatever the endpoint.

Don't use `aws sts get-caller-identity` to test this policy: **it never needs a permission**, AWS documents that it works even with an explicit Deny. Also note that assuming *this* demo role is done by your admin profile, not by the restricted role, so the policy never blocks the `AssumeRole` itself.

### Other things to know
- **The SCP version is the common one.** This guardrail is usually a Service Control Policy on an OU, so it applies to every principal of every account, including admins (but not the management account and not service-linked roles). Same statement, without the Allows. AWS Control Tower ships it as the [Region deny control](https://docs.aws.amazon.com/controltower/latest/controlreference/primary-region-deny-policy.html) with about 90 exclusions, including some regional services like `kms:*` or `config:*` that they chose to keep usable everywhere. Read that list before copying it: every exclusion is a hole in your data residency story.
- **Leave yourself an emergency exit** in the SCP version: an extra condition like `"ArnNotLike": {"aws:PrincipalARN": "arn:aws:iam::*:role/BreakGlassAdmin"}` exempts a break-glass role.
- **Opt-in Regions** (Milan, Cape Town, Hong Kong...) are disabled by default, which is another layer. The default Regions, like `sa-east-1`, are always enabled: that's why this policy matters.
- **The console still lets you select any Region.** The user sees the Region in the menu, every page just shows authorization errors.
- `ec2:Describe*` in the Allow is a convenience for the demo. Global read-only actions like `ec2:DescribeRegions` are denied outside the approved Regions too; add them to `NotAction` if a tool needs them.

## Run the demo

Prerequisites: the common [setup](../README.md#setup) (demo roles and CLI profiles).

```bash
./test.sh                                              # eu-west-3 allowed, sa-east-1 denied
ALLOWED_REGION=eu-west-1 DENIED_REGION=us-west-2 ./test.sh
```

Expected output: every line `✅ PASS`. All the real calls are read-only (`describe-instances`, `get-role`, `list-buckets`).

### Try it by hand
```bash
aws ec2 describe-instances --profile iam-demo-data --region eu-west-3 --query 'Reservations[].Instances[].InstanceId'
# []   (or your instance IDs)

aws ec2 describe-instances --profile iam-demo-data --region sa-east-1
# An error occurred (UnauthorizedOperation) when calling the DescribeInstances operation:
# You are not authorized to perform this operation. ...
```

`ec2:Describe*` is allowed, so this is not a missing Allow: it's the Deny statement. If the message contains an encoded authorization failure message, decode it as in [example 01](../01-ec2-launch-tag-enforcement/README.md#try-it-by-hand) to see the matching statement.

To see the trap fail, attach the trap version and call IAM:
```bash
../scripts/apply-policy.sh trap-deny-all-actions.json
aws iam get-role --profile iam-demo-data --role-name IamPolicyDemo-DataTeam
# An error occurred (AccessDenied) ... with an explicit deny in an identity-based policy
# (IAM is served from us-east-1, which is not in the list)
```

## Cleanup
```bash
../scripts/remove-policies.sh
```
