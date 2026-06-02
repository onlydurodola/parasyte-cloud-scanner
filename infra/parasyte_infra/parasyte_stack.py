"""ParasyteScannerStack — the full serverless infrastructure.

  EventBridge (daily) ─► Step Functions state machine
                           ├─ Parallel
                           │    ├─ security_scanner
                           │    ├─ cost_scanner
                           │    └─ inventory_scanner
                           ├─ report_generator   (compiles + saves to S3)
                           └─ SNS publish ──► telegram_notifier (subscriber)

Each Lambda has its own least-privilege role; shared code ships as a Lambda
Layer; the reports S3 bucket is imported by name (it already exists).
"""
from __future__ import annotations

from pathlib import Path

from aws_cdk import (
    CfnOutput,
    CfnParameter,
    Duration,
    RemovalPolicy,
    Stack,
)
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_events as events
from aws_cdk import aws_events_targets as targets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_lambda_python_alpha as lambda_python
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_sns as sns
from aws_cdk import aws_sns_subscriptions as subs
from aws_cdk import aws_stepfunctions as sfn
from aws_cdk import aws_stepfunctions_tasks as tasks
from constructs import Construct

# Repo root, so paths work regardless of the cwd cdk is invoked from.
_ROOT = Path(__file__).resolve().parents[2]
_FUNCTIONS = _ROOT / "functions"
_LAYER = _ROOT / "layers" / "common"

RUNTIME = lambda_.Runtime.PYTHON_3_12


class ParasyteStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # ── Parameters ──────────────────────────────────────────────────
        report_bucket_name = CfnParameter(
            self,
            "ReportBucketName",
            type="String",
            default="parasyte-scanner-reports-311141522179",
            description="Name of the existing S3 bucket reports are written to.",
        ).value_as_string

        telegram_token = CfnParameter(
            self,
            "TelegramToken",
            type="String",
            no_echo=True,
            description="Telegram bot token from @BotFather.",
        ).value_as_string

        telegram_chat_id = CfnParameter(
            self,
            "TelegramChatId",
            type="String",
            description="Telegram chat ID to deliver reports to.",
        ).value_as_string

        scan_region = CfnParameter(
            self,
            "ScanRegion",
            type="String",
            default="us-east-1",
            description="Region the scanners target.",
        ).value_as_string

        # ── Imported existing bucket ────────────────────────────────────
        report_bucket = s3.Bucket.from_bucket_name(
            self, "ReportBucket", report_bucket_name
        )

        # ── Shared code layer (stdlib only, no Docker bundling needed) ───
        common_layer = lambda_.LayerVersion(
            self,
            "CommonLayer",
            code=lambda_.Code.from_asset(str(_LAYER)),
            compatible_runtimes=[RUNTIME],
            description="parasyte_common: telegram, dates, schemas",
        )

        # ── Functions (each bundles its own requirements.txt via Docker) ─
        def make_fn(name: str, folder: str, *, timeout_min: int = 5, memory: int = 512,
                    environment: dict | None = None) -> lambda_python.PythonFunction:
            return lambda_python.PythonFunction(
                self,
                name,
                entry=str(_FUNCTIONS / folder),
                index="main.py",
                handler="handler",
                runtime=RUNTIME,
                layers=[common_layer],
                memory_size=memory,
                timeout=Duration.minutes(timeout_min),
                environment=environment or {},
                role=iam.Role(
                    self,
                    f"{name}Role",
                    assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
                    managed_policies=[
                        iam.ManagedPolicy.from_aws_managed_policy_name(
                            "service-role/AWSLambdaBasicExecutionRole"
                        )
                    ],
                ),
            )

        security_fn = make_fn("SecurityScanner", "security_scanner")
        security_fn.add_to_role_policy(
            iam.PolicyStatement(
                actions=[
                    "ec2:DescribeSecurityGroups",
                    "ec2:RevokeSecurityGroupIngress",
                    "rds:DescribeDBInstances",
                    "s3:ListAllMyBuckets",
                    "s3:GetBucketAcl",
                ],
                resources=["*"],
            )
        )

        cost_fn = make_fn("CostScanner", "cost_scanner")
        cost_fn.add_to_role_policy(
            iam.PolicyStatement(
                actions=[
                    "ce:GetCostAndUsage",
                    "ce:GetCostForecast",
                    "ec2:DescribeAddresses",
                    "ec2:DescribeNatGateways",
                    "ec2:DescribeVolumes",
                ],
                resources=["*"],
            )
        )

        inventory_fn = make_fn("InventoryScanner", "inventory_scanner")
        inventory_fn.add_to_role_policy(
            iam.PolicyStatement(
                actions=[
                    "ec2:DescribeInstances",
                    "rds:DescribeDBInstances",
                    "s3:ListAllMyBuckets",
                ],
                resources=["*"],
            )
        )

        report_fn = make_fn(
            "ReportGenerator",
            "report_generator",
            environment={"REPORT_BUCKET": report_bucket_name},
        )
        report_fn.add_to_role_policy(
            iam.PolicyStatement(actions=["sts:GetCallerIdentity"], resources=["*"])
        )
        report_bucket.grant_put(report_fn)

        # Idempotency table for the notifier (powertools).
        idem_table = dynamodb.Table(
            self,
            "NotifierIdempotency",
            partition_key=dynamodb.Attribute(
                name="id", type=dynamodb.AttributeType.STRING
            ),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            time_to_live_attribute="expiration",
            removal_policy=RemovalPolicy.DESTROY,
        )

        notifier_fn = make_fn(
            "TelegramNotifier",
            "telegram_notifier",
            timeout_min=1,
            memory=256,
            environment={
                "TELEGRAM_TOKEN": telegram_token,
                "TELEGRAM_CHAT_ID": telegram_chat_id,
                "IDEMPOTENCY_TABLE": idem_table.table_name,
            },
        )
        idem_table.grant_read_write_data(notifier_fn)

        # ── SNS topic: report_generator publishes, notifier subscribes ──
        topic = sns.Topic(self, "NotificationsTopic", display_name="parasyte-scanner notifications")
        topic.add_subscription(subs.LambdaSubscription(notifier_fn))

        # ── Step Functions orchestration ────────────────────────────────
        def invoke(fn: lambda_.IFunction, name: str, **kw) -> tasks.LambdaInvoke:
            return tasks.LambdaInvoke(
                self, name, lambda_function=fn, payload_response_only=True, **kw
            )

        parallel = sfn.Parallel(self, "Scan", result_path="$.fragments")
        parallel.branch(invoke(security_fn, "SecurityScan"))
        parallel.branch(invoke(cost_fn, "CostScan"))
        parallel.branch(invoke(inventory_fn, "InventoryScan"))

        compile_report = invoke(report_fn, "CompileReport")

        publish = tasks.SnsPublish(
            self,
            "PublishReport",
            topic=topic,
            message=sfn.TaskInput.from_json_path_at("$"),
        )

        definition = parallel.next(compile_report).next(publish)

        state_machine = sfn.StateMachine(
            self,
            "ScannerStateMachine",
            definition_body=sfn.DefinitionBody.from_chainable(definition),
            timeout=Duration.minutes(15),
        )

        # ── Daily EventBridge trigger (07:00 UTC, matching the original) ─
        events.Rule(
            self,
            "DailyScanRule",
            schedule=events.Schedule.cron(minute="0", hour="7"),
            targets=[
                targets.SfnStateMachine(
                    state_machine,
                    input=events.RuleTargetInput.from_object(
                        {
                            "scan": ["ec2", "s3", "rds", "sg", "billing", "leaks"],
                            "region": scan_region,
                            "remediate": False,
                        }
                    ),
                )
            ],
        )

        # ── Outputs (used by the testing runbook) ───────────────────────
        CfnOutput(self, "StateMachineArn", value=state_machine.state_machine_arn,
                  description="Start an on-demand scan against this ARN.")
        CfnOutput(self, "NotificationsTopicArn", value=topic.topic_arn,
                  description="SNS topic the report is published to.")
        CfnOutput(self, "IdempotencyTableName", value=idem_table.table_name,
                  description="DynamoDB table backing notifier idempotency.")
