# parasyte-cloud-scanner

> Automated AWS security, compliance, and cost intelligence — now a modern,
> CDK-deployed serverless application.

parasyte-cloud-scanner runs daily inside your AWS account and sends a full
report to your phone every morning. No dashboards to check, no portals to log
into. This repository was refactored from a single monolithic Lambda into a set
of small, single-responsibility functions orchestrated by Step Functions and
defined with the AWS CDK.

## What it does

**Security scanning**
- Detects dangerous ports exposed to the internet (SSH, RDP, MySQL, PostgreSQL, Redis, MongoDB, Elasticsearch)
- Flags publicly accessible S3 buckets (ACL `AllUsers` grants)
- Catches publicly accessible RDS instances and disabled automated backups
- Flags untagged EC2 instances
- Optional auto-remediation: revokes dangerous `0.0.0.0/0` security-group rules when `remediate=true`

**Cost intelligence**
- Current-month spend broken down by AWS service (Cost Explorer)
- Month-end forecast based on the current usage rate
- Unattached Elastic IPs ($3.60/month each)
- Forgotten NAT Gateways (~$32/month each)
- Unattached EBS volumes accumulating charges silently

**Reporting**
- Timestamped JSON reports saved to S3 on every run (identical structure to the original)
- Telegram notification delivered daily (identical message format to the original)

## Architecture

```
EventBridge (daily cron, 07:00 UTC)
        │
        ▼
Step Functions state machine
   ├─ Parallel
   │    ├─ security_scanner    (Security Groups, S3 public ACLs, RDS public/backup)
   │    ├─ cost_scanner        (billing + forecast, EIPs, NAT GWs, EBS volumes)
   │    └─ inventory_scanner   (EC2 / RDS / S3 metadata listing)
   ├─ report_generator         (merge fragments → canonical report → save to S3)
   └─ SNS publish ──► telegram_notifier  (subscriber → formats & sends to Telegram)
```

- Each Lambda has its **own least-privilege IAM role**.
- Shared code (`telegram`, `dates`, `schemas`) ships as a **Lambda Layer** (`parasyte_common`).
- The reports **S3 bucket already exists** and is imported by name as a CDK parameter.
- An **SNS topic** is the notification backbone: `report_generator`'s output is
  published to it and `telegram_notifier` subscribes. This reconciles the spec's
  "notifier subscribes to SNS" with "Step Functions ends in the notifier" — the
  final orchestration step publishes to SNS, which fans out to the subscriber.

## Repository layout

```
functions/
  security_scanner/      # hexagonal architecture (see below)
    core/                #   entities.py, use_cases.py  (pure domain, no AWS)
    ports/               #   aws_client.py              (interface)
    adapters/            #   boto3_adapter.py           (concrete AWS calls)
    main.py              #   Lambda handler (composition root)
  cost_scanner/
  inventory_scanner/
  report_generator/
  telegram_notifier/
layers/
  common/python/parasyte_common/   # telegram.py, dates.py, schemas.py
infra/                   # AWS CDK app (Python)
  app.py
  parasyte_infra/parasyte_stack.py
tests/                   # pytest unit tests (pure logic, no AWS needed)
legacy/
  lambda_function.py     # the original monolith, archived for reference/rollback
```

### Hexagonal architecture (`security_scanner`)

The security scanner is structured so the business logic never touches AWS:

- **`core/entities.py`** — dataclasses for findings, remediations, and the
  dangerous-port rule set.
- **`core/use_cases.py`** — pure functions (e.g. "is this port dangerous?",
  "is this bucket public?"). No boto3, fully unit-testable.
- **`ports/aws_client.py`** — an abstract `SecurityAwsPort` the core depends on.
- **`adapters/boto3_adapter.py`** — the concrete boto3 implementation of that port.
- **`main.py`** — the composition root: wires the adapter to the use cases.

## Prerequisites

- An AWS account with credentials configured (`aws configure`)
- Python 3.12
- Node.js + the AWS CDK CLI: `npm install -g aws-cdk`
- **Docker** running (the CDK `PythonFunction` construct bundles each function's
  `requirements.txt` in a Lambda-compatible container at synth time)
- A Telegram bot token (from [@BotFather](https://t.me/BotFather)) and your chat ID

## Deploy

```bash
cd infra
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# First time in an account/region only:
cdk bootstrap

cdk deploy \
  --parameters TelegramToken=123456:ABC-your-bot-token \
  --parameters TelegramChatId=987654321 \
  --parameters ReportBucketName=parasyte-scanner-reports-311141522179 \
  --parameters ScanRegion=us-east-1
```

`cdk deploy` provisions: the shared layer, the five Lambdas (each with its own
role), the SNS topic + subscription, the DynamoDB idempotency table, the Step
Functions state machine, and the daily EventBridge rule.

Trigger an on-demand run from the console (Step Functions → start execution) or:

```bash
aws stepfunctions start-execution \
  --state-machine-arn <ScannerStateMachineArn> \
  --input '{"scan":["ec2","s3","rds","sg","billing","leaks"],"region":"us-east-1","remediate":false}'
```

## Environment variables / parameters

| Name | Where | Purpose |
|------|-------|---------|
| `TELEGRAM_TOKEN` | `telegram_notifier` env (CDK param `TelegramToken`, `noEcho`) | Telegram bot token |
| `TELEGRAM_CHAT_ID` | `telegram_notifier` env (CDK param `TelegramChatId`) | Destination chat ID |
| `REPORT_BUCKET` | `report_generator` env (CDK param `ReportBucketName`) | S3 bucket for reports |
| `IDEMPOTENCY_TABLE` | `telegram_notifier` env (set by CDK) | DynamoDB table for send-once idempotency |
| `AWS_REGION` | all functions (set by the Lambda runtime) | Region to scan; overridable per-invocation via the `region` event field |

> **Secrets note:** the token is passed as a `noEcho` CloudFormation parameter
> into the notifier's environment, matching the original's env-var approach. For
> production, consider sourcing it from AWS Secrets Manager / SSM SecureString.

## Test

For a full account-level test plan (deploy → run → parity check → remediation →
teardown), see **[docs/RUNBOOK.md](docs/RUNBOOK.md)**.

### Test locally

**Unit tests (no AWS, no credentials required):**

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r tests/requirements-dev.txt
python -m pytest -q tests/
```

These cover the security use cases and — importantly — assert the Telegram
message is **byte-for-byte identical** to the original monolith's output.

**Invoke a handler locally with SAM** (after `cdk synth`):

```bash
cd infra && cdk synth --no-staging
sam local invoke SecurityScanner -t cdk.out/ParasyteScannerStack.template.json
```

You can also exercise a handler directly in Python once its deps are installed
(`pip install -r functions/<fn>/requirements.txt`), pointing `PYTHONPATH` at the
layer: `PYTHONPATH=layers/common/python`.

## Operational best practices applied

- **Structured logging** via AWS Lambda Powertools (`Logger`) in every function.
- **Idempotency**: `telegram_notifier` keys deliveries on `report_key` via the
  Powertools idempotency utility + DynamoDB, so an SNS redelivery won't double-send.
- **Right-sized**: scanners/report 512 MB / 5 min; notifier 256 MB / 1 min.
- **Least privilege**: per-function IAM roles scoped to exactly the API calls each makes.

## Preserved functionality

The refactor is behavior-preserving:

- The S3 report JSON keeps the same top-level keys and structure
  (`generated_at`, `account_id`, `region`, `summary`, `findings`, `remediations`,
  `resources`, `billing`).
- Findings are re-ordered into the original canonical sequence in
  `report_generator` so the Telegram "top findings" slices match regardless of
  the order the parallel scanners finish.
- The Telegram message template is copied verbatim (locked by a unit test).

### Known notes / minor differences

- The SNS message carries the full report; AWS SNS has a 256 KB message limit.
  For very large accounts, raise this by having the notifier read the report from
  S3 by key instead of from the SNS payload (the `report_key` is already passed).
- `generated_at` is stamped by `report_generator` after the scanners run (a few
  seconds later than the monolith stamped it at start) — same semantics.

## Roadmap

- Read report from S3 in the notifier to remove the SNS size ceiling
- Multi-account scanning via AWS Organizations
- Multi-region fan-out
- Slack integration
- Cost anomaly detection / Reserved Instance recommendations

## License

MIT

---

Built by [Biola Lawal](https://linkedin.com/in/biolalawal) · [parasyte.cloud](https://parasyte.cloud)
