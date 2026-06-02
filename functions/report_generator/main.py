"""report_generator Lambda handler.

Receives the parallel scanners' fragments (Step Functions injects them at
``$.fragments``), merges them into the single canonical report the original
monolith produced, reconciles S3 public flags, computes the summary totals,
saves a timestamped JSON report to S3, and returns the notification envelope
the SNS publish step / Telegram notifier consume.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List

import boto3
from aws_lambda_powertools import Logger
from aws_lambda_powertools.utilities.typing import LambdaContext

from parasyte_common import dates, schemas

logger = Logger(service="report_generator")

REPORT_BUCKET = os.environ.get("REPORT_BUCKET", "parasyte-scanner-reports-311141522179")


def _reconcile_s3(resources: Dict[str, Any], summary: Dict[str, Any]) -> None:
    """Apply security ACL results to the inventory bucket list, in place.

    Sets each bucket's ``public`` flag (and any access-error ``note``) from the
    security scanner's per-bucket ACL results, then recomputes ``s3_public``.
    The helper ``s3_acl_results`` key is popped so it never reaches the output.
    """
    acl_results = resources.pop("s3_acl_results", [])
    acl_by_name = {a["name"]: a for a in acl_results}

    buckets: List[Dict[str, Any]] = resources.get("s3_buckets", [])
    for bucket in buckets:
        acl = acl_by_name.get(bucket["name"])
        if acl is None:
            continue
        bucket["public"] = acl.get("public", False)
        if "note" in acl:
            bucket["note"] = acl["note"]

    if "s3_buckets" in resources:
        summary["s3_public"] = sum(1 for b in buckets if b.get("public"))


def _compile_report(fragments: List[Dict[str, Any]], region: str, now) -> Dict[str, Any]:
    merged = schemas.merge_fragments(fragments)

    resources = merged["resources"]
    summary = merged["summary"]
    _reconcile_s3(resources, summary)

    findings = schemas.order_findings(merged["findings"])
    high = [f for f in findings if f["severity"] == schemas.HIGH]
    medium = [f for f in findings if f["severity"] == schemas.MEDIUM]

    summary["total_findings"] = len(findings)
    summary["high_severity"] = len(high)
    summary["medium_severity"] = len(medium)
    summary["remediations_applied"] = len(merged["remediations"])

    account_id = boto3.client("sts").get_caller_identity()["Account"]

    # Key order matches the original report literal.
    return {
        "generated_at": dates.iso(now),
        "account_id": account_id,
        "region": region,
        "summary": summary,
        "findings": findings,
        "remediations": merged["remediations"],
        "resources": resources,
        "billing": merged["billing"],
    }


@logger.inject_lambda_context(log_event=True)
def handler(event: Dict[str, Any], context: LambdaContext) -> Dict[str, Any]:
    fragments = event.get("fragments", [])
    region = event.get("region", os.environ.get("AWS_REGION", "us-east-1"))
    now = dates.utc_now()

    report = _compile_report(fragments, region, now)

    # Save to S3. The saved body excludes report_saved_to (added afterwards),
    # matching the original behavior.
    report_key = f"reports/{dates.report_timestamp(now)}/parasyte-scan.json"
    try:
        boto3.client("s3").put_object(
            Bucket=REPORT_BUCKET,
            Key=report_key,
            Body=json.dumps(report, indent=2, default=str),
            ContentType="application/json",
        )
        report["report_saved_to"] = f"s3://{REPORT_BUCKET}/{report_key}"
        logger.info("Report saved", extra={"key": report_key, "bucket": REPORT_BUCKET})
    except Exception:  # noqa: BLE001 - mirror original best-effort save
        logger.exception("S3 save failed")

    logger.info(
        "Report compiled",
        extra={
            "total_findings": report["summary"].get("total_findings", 0),
            "high": report["summary"].get("high_severity", 0),
            "medium": report["summary"].get("medium_severity", 0),
        },
    )

    # Envelope consumed by the SNS publish step and the Telegram notifier.
    return {
        "bucket": REPORT_BUCKET,
        "report_key": report_key,
        "report": report,
    }
