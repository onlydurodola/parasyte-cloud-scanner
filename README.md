# parasyte-cloud-scanner
<<<<<<< HEAD

> Automated AWS security, compliance, and cost intelligence.

## What it does

parasyte-cloud-scanner runs daily inside your AWS account and sends a full report to your phone every morning. No dashboards to check, no portals to log into.

**Security scanning:**
- Detects dangerous ports exposed to the internet (SSH, RDP, MySQL, PostgreSQL, Redis, MongoDB)
- Flags publicly accessible S3 buckets
- Catches publicly accessible RDS instances
- Identifies untagged resources

**Cost intelligence:**
- Current month spend broken down by AWS service
- Month-end forecast based on current usage rate
- Unattached Elastic IPs flagged (3.60 USD/month each)
- Forgotten NAT Gateways flagged (~32 USD/month each)
- Unattached EBS volumes accumulating charges silently

**Auto-remediation:**
- Dangerous security group rules revoked automatically when remediate=true
- Every remediation logged with timestamp and saved to S3
- Safe by default — remediation is opt-in

**Reporting:**
- Timestamped JSON reports saved to S3 on every run
- Telegram notification delivered daily at 08:00 Lagos time
- Full audit trail of every scan and remediation

## Architecture

EventBridge (daily cron 07:00 UTC) triggers Lambda which assumes an IAM Role with least privilege, scans EC2, S3, RDS, Security Groups and Cost Explorer, saves a timestamped JSON report to S3, and sends a Telegram summary to your phone.

## Why this exists

Cloud cost overruns and security misconfigurations are the two most common preventable problems in AWS accounts. Most tools that solve this cost thousands per month. This runs for effectively zero dollars. No agents. No third-party dependencies. No credentials in code.

Built on: AWS Lambda (Python 3.12), IAM Roles, Amazon EventBridge, Amazon S3, AWS Cost Explorer, Telegram Bot API via Python urllib.

## Deployment

### 1. Create the IAM Role

aws iam create-role --role-name parasyte-lambda-role --assume-role-policy-document file://trust-policy.json

### 2. Deploy Lambda

zip deployment.zip src/lambda_function.py

aws lambda create-function --function-name parasyte-scanner --runtime python3.12 --role arn:aws:iam::YOUR_ACCOUNT_ID:role/parasyte-lambda-role --handler lambda_function.handler --zip-file fileb://deployment.zip --timeout 60 --memory-size 256

### 3. Set environment variables

REPORT_BUCKET — S3 bucket name for reports
TELEGRAM_TOKEN — Bot token from @BotFather
TELEGRAM_CHAT_ID — Your Telegram chat ID

### 4. Schedule daily runs

aws events put-rule --name parasyte-daily-scan --schedule-expression "cron(0 7 * * ? *)" --state ENABLED

## Roadmap

- Multi-account scanning via AWS Organizations
- Multi-region support
- Slack integration
- Web dashboard (React + S3)
- Terraform deployment module
- Cost anomaly detection
- Reserved Instance recommendations

## License

MIT

---

Built by [Biola Lawal](https://linkedin.com/in/biolalawal) · [parasyte.cloud](https://parasyte.cloud)
=======
parasyte-scanner — AWS infrastructure monitor by parasyte.cloud.  Sends daily security and billing reports for your AWS account.
>>>>>>> 8aa1dc163772c9d0225ff3175f3b5603fee93404
