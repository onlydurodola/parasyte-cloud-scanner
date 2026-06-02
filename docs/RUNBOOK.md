# Runbook — testing parasyte-cloud-scanner against a real AWS account

A step-by-step guide to deploy, exercise, and tear down the refactored scanner
in your own account, and to confirm it behaves like the original monolith.

> **Use a sandbox / non-production account for the first run.** Everything is
> read-only **except** the optional security-group remediation, which only runs
> when you explicitly pass `remediate: true` (default is `false`).

---

## 0. Prerequisites

| Need | Check |
|---|---|
| AWS credentials | `aws sts get-caller-identity` |
| Python 3.12 | `python3 --version` |
| Node.js + CDK CLI | `npm install -g aws-cdk` → `cdk --version` |
| Docker running | `docker info` (CDK bundles each function in a container) |
| Cost Explorer enabled | Billing console → Cost Explorer → "Enable". **First enable takes up to 24 h to return data.** |
| Telegram bot | token from [@BotFather](https://t.me/BotFather) + your chat ID |
| Reports S3 bucket | an existing bucket name; the stack imports it (does not create it) |

Set convenient shell vars (adjust values):

```bash
export AWS_REGION=us-east-1
export ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
export REPORT_BUCKET=parasyte-scanner-reports-$ACCOUNT_ID      # must already exist
export TG_TOKEN=123456:your-bot-token
export TG_CHAT=987654321
export STACK=ParasyteScannerStack
```

Create the reports bucket if you don't have one yet:

```bash
aws s3 mb "s3://$REPORT_BUCKET" --region "$AWS_REGION"
```

---

## 1. Pre-deploy validation (no AWS changes)

```bash
# Unit tests — pure logic, incl. byte-exact Telegram message parity
python3 -m venv .venv && source .venv/bin/activate
pip install -r tests/requirements-dev.txt
python -m pytest -q tests/
deactivate

# Synthesize the CloudFormation (needs Docker; bundles all 5 functions)
cd infra
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export CDK_DEFAULT_ACCOUNT=$ACCOUNT_ID CDK_DEFAULT_REGION=$AWS_REGION
cdk synth >/dev/null && echo "synth OK"
```

---

## 2. Deploy

```bash
# First time in this account/region only:
cdk bootstrap "aws://$ACCOUNT_ID/$AWS_REGION"

cdk deploy \
  --parameters TelegramToken="$TG_TOKEN" \
  --parameters TelegramChatId="$TG_CHAT" \
  --parameters ReportBucketName="$REPORT_BUCKET" \
  --parameters ScanRegion="$AWS_REGION"
```

Capture the outputs:

```bash
export SM_ARN=$(aws cloudformation describe-stacks --stack-name "$STACK" \
  --query "Stacks[0].Outputs[?OutputKey=='StateMachineArn'].OutputValue" --output text)
echo "State machine: $SM_ARN"
```

---

## 3. Functional test — run a scan (read-only)

```bash
EXEC_ARN=$(aws stepfunctions start-execution \
  --state-machine-arn "$SM_ARN" \
  --input '{"scan":["ec2","s3","rds","sg","billing","leaks"],"region":"'"$AWS_REGION"'","remediate":false}' \
  --query executionArn --output text)

# Poll until it leaves RUNNING
watch -n 3 "aws stepfunctions describe-execution --execution-arn $EXEC_ARN --query status --output text"
```

Expect `SUCCEEDED`. Then verify the three signals:

**a) CloudWatch logs (structured JSON from Powertools)**
```bash
for fn in SecurityScanner CostScanner InventoryScanner ReportGenerator TelegramNotifier; do
  lg=$(aws logs describe-log-groups --log-group-name-prefix "/aws/lambda/$STACK-$fn" \
       --query "logGroups[0].logGroupName" --output text)
  echo "== $fn =="; aws logs tail "$lg" --since 10m --format short | tail -5
done
```

**b) S3 report written**
```bash
aws s3 ls "s3://$REPORT_BUCKET/reports/" --recursive | tail -3
# Pull the latest report locally
KEY=$(aws s3 ls "s3://$REPORT_BUCKET/reports/" --recursive | sort | tail -1 | awk '{print $4}')
aws s3 cp "s3://$REPORT_BUCKET/$KEY" /tmp/new-report.json
jq 'keys, .summary' /tmp/new-report.json
```

**c) Telegram** — confirm the daily report message arrived on your phone.

---

## 4. Parity check vs the original monolith

The new report must keep the same structure as `legacy/lambda_function.py`. The
**values** differ per run (timestamps, account, live resources), so compare the
**shape**: top-level keys, summary keys, and the set of finding types.

Generate an old-style report for comparison (run the legacy handler once):

```bash
# Quick throwaway Lambda from the archived monolith (or run it locally with creds)
cd /tmp && cp <repo>/legacy/lambda_function.py . 
python3 - <<'PY'
import os, json, lambda_function as m
os.environ.setdefault("REPORT_BUCKET", os.environ["REPORT_BUCKET"])
out = m.handler({"scan":["ec2","s3","rds","sg","billing","leaks"],"remediate":False}, None)
open("/tmp/old-report.json","w").write(json.loads(out["body"]) if isinstance(out["body"],str) else out["body"])
PY
```

> Note: running the monolith locally needs broad read perms in your shell creds
> and will also write to S3 / send Telegram. If you prefer, skip the live old run
> and just assert the new report's structure below.

Structural diff (keys + finding types, ignoring values):

```bash
jq -S 'keys' /tmp/new-report.json > /tmp/new-keys.json
# Expected top-level keys:
echo '["account_id","billing","findings","generated_at","region","remediations","report_saved_to","resources","summary"]' | jq -S . > /tmp/expected-keys.json
diff /tmp/new-keys.json /tmp/expected-keys.json && echo "TOP-LEVEL KEYS MATCH"

# Finding types present:
jq -r '[.findings[].type] | unique | sort | .[]' /tmp/new-report.json
# Should be a subset of:
#   HIGH_BILLING ELEVATED_BILLING UNATTACHED_ELASTIC_IP RUNNING_NAT_GATEWAY
#   UNATTACHED_EBS_VOLUMES UNTAGGED_INSTANCE OPEN_DANGEROUS_PORT
#   PUBLIC_S3_BUCKET PUBLIC_RDS NO_RDS_BACKUP
```

The Telegram message format is already locked byte-for-byte by
`tests/test_schemas.py::test_build_telegram_message_clean_account_is_byte_exact`.

---

## 5. Remediation test (optional — mutates a resource)

Create a deliberately bad rule in a **throwaway** security group, then let the
scanner fix it (mirrors the author's "fixed it in under 5 seconds" demo).

```bash
VPC=$(aws ec2 describe-vpcs --query "Vpcs[0].VpcId" --output text)
SG=$(aws ec2 create-security-group --group-name parasyte-test-bad --description "DELETE ME" \
     --vpc-id "$VPC" --query GroupId --output text)
aws ec2 authorize-security-group-ingress --group-id "$SG" \
  --protocol tcp --port 22 --cidr 0.0.0.0/0

# Run WITH remediation on:
aws stepfunctions start-execution --state-machine-arn "$SM_ARN" \
  --input '{"scan":["sg"],"region":"'"$AWS_REGION"'","remediate":true}'

# After it succeeds, confirm the rule was revoked (should return no ingress):
aws ec2 describe-security-groups --group-ids "$SG" \
  --query "SecurityGroups[0].IpPermissions"

# Telegram should show an "Auto-Fixed" line. Clean up:
aws ec2 delete-security-group --group-id "$SG"
```

---

## 6. Idempotency test (optional)

Re-publish the same report to SNS; the notifier should **not** double-send.

```bash
TOPIC=$(aws cloudformation describe-stacks --stack-name "$STACK" \
  --query "Stacks[0].Outputs[?OutputKey=='NotificationsTopicArn'].OutputValue" --output text)
MSG=$(jq -c '{bucket:env.REPORT_BUCKET, report_key:"reports/dup-test/parasyte-scan.json", report:.}' /tmp/new-report.json)
aws sns publish --topic-arn "$TOPIC" --message "$MSG"   # 1st: sends
aws sns publish --topic-arn "$TOPIC" --message "$MSG"   # 2nd: idempotent, no resend
```

You should receive the Telegram message **once**. Check the DynamoDB table has a
record for that `report_key`.

---

## 7. Teardown

```bash
cdk destroy --force            # removes Lambdas, roles, SFN, SNS, DynamoDB, rule
# The reports S3 bucket is IMPORTED, so cdk does NOT delete it. Remove manually if desired:
# aws s3 rb "s3://$REPORT_BUCKET" --force
```

---

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `cdk deploy` fails bundling | Docker not running → start Docker Desktop / daemon |
| `Need to perform AWS calls ... but no credentials` on synth | Set `CDK_DEFAULT_ACCOUNT`/`CDK_DEFAULT_REGION` or run `aws configure` |
| `... is not bootstrapped` | Run `cdk bootstrap aws://$ACCOUNT_ID/$AWS_REGION` |
| Cost scanner logs `AccessDenied` / empty billing | Cost Explorer not enabled, or enabled <24 h ago |
| Telegram silent, logs say "Telegram not configured" | `TelegramToken` / `TelegramChatId` params not set |
| Notifier error on very large account | Report exceeded SNS 256 KB; switch notifier to read from S3 by `report_key` (roadmap item) |
| A scanner errors but execution still SUCCEEDS | By design — each `*_check failed` is logged and isolated; other scanners and the report still run |
