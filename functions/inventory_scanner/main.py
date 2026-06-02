"""inventory_scanner Lambda handler.

Lists EC2 instances, RDS instances, and S3 buckets (metadata only) and flags
untagged EC2 instances. Public-bucket determination is the security scanner's
job; the report generator reconciles the ``public`` flag and the ``s3_public``
count from the security ACL results. Mirrors the original monolith's resource
listings and summary fields.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List

import boto3
from aws_lambda_powertools import Logger
from aws_lambda_powertools.utilities.typing import LambdaContext

logger = Logger(service="inventory_scanner")

DEFAULT_SCAN = ["ec2", "s3", "rds"]


def _scan_ec2(region: str) -> tuple[List[Dict[str, Any]], Dict[str, Any], List[Dict[str, str]]]:
    ec2 = boto3.client("ec2", region_name=region)
    paginator = ec2.get_paginator("describe_instances")
    instances: List[Dict[str, Any]] = []
    findings: List[Dict[str, str]] = []

    for page in paginator.paginate():
        for reservation in page["Reservations"]:
            for instance in reservation["Instances"]:
                if instance["State"]["Name"] == "terminated":
                    continue
                name = next(
                    (t["Value"] for t in instance.get("Tags", []) if t["Key"] == "Name"),
                    "NO NAME TAG",
                )
                instances.append(
                    {
                        "id": instance["InstanceId"],
                        "name": name,
                        "type": instance["InstanceType"],
                        "state": instance["State"]["Name"],
                        "az": instance["Placement"]["AvailabilityZone"],
                        "public_ip": instance.get("PublicIpAddress", "none"),
                        "launched": instance["LaunchTime"].isoformat(),
                    }
                )
                if name == "NO NAME TAG":
                    findings.append(
                        {
                            "severity": "MEDIUM",
                            "type": "UNTAGGED_INSTANCE",
                            "resource": instance["InstanceId"],
                            "detail": "Instance has no Name tag -- cannot track cost or ownership",
                        }
                    )

    summary = {
        "ec2_total": len(instances),
        "ec2_running": sum(1 for i in instances if i["state"] == "running"),
    }
    logger.info("EC2 scanned", extra={"instances": len(instances)})
    return instances, summary, findings


def _scan_s3() -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    s3 = boto3.client("s3")
    buckets: List[Dict[str, Any]] = []
    for bucket in s3.list_buckets()["Buckets"]:
        buckets.append(
            {
                "name": bucket["Name"],
                "created": bucket["CreationDate"].isoformat(),
                "public": False,  # reconciled by report_generator from ACL results
            }
        )
    logger.info("S3 scanned", extra={"buckets": len(buckets)})
    return buckets, {"s3_total": len(buckets)}


def _scan_rds(region: str) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    rds = boto3.client("rds", region_name=region)
    databases: List[Dict[str, Any]] = []
    try:
        for db in rds.describe_db_instances()["DBInstances"]:
            databases.append(
                {
                    "id": db["DBInstanceIdentifier"],
                    "engine": f"{db['Engine']} {db['EngineVersion']}",
                    "class": db["DBInstanceClass"],
                    "status": db["DBInstanceStatus"],
                    "multi_az": db["MultiAZ"],
                    "backup_days": db["BackupRetentionPeriod"],
                    "public": db["PubliclyAccessible"],
                }
            )
        logger.info("RDS scanned", extra={"instances": len(databases)})
        return databases, {"rds_total": len(databases)}
    except Exception as e:  # noqa: BLE001 - mirror original best-effort behavior
        logger.warning("RDS error", extra={"error": str(e)})
        return databases, {"rds_total": 0}


@logger.inject_lambda_context(log_event=True)
def handler(event: Dict[str, Any], context: LambdaContext) -> Dict[str, Any]:
    services = event.get("scan", DEFAULT_SCAN)
    region = event.get("region", os.environ.get("AWS_REGION", "us-east-1"))

    resources: Dict[str, Any] = {}
    summary: Dict[str, Any] = {}
    findings: List[Dict[str, str]] = []

    if "ec2" in services:
        instances, ec2_summary, ec2_findings = _scan_ec2(region)
        resources["ec2_instances"] = instances
        summary.update(ec2_summary)
        findings.extend(ec2_findings)

    if "s3" in services:
        buckets, s3_summary = _scan_s3()
        resources["s3_buckets"] = buckets
        summary.update(s3_summary)

    if "rds" in services:
        databases, rds_summary = _scan_rds(region)
        resources["rds_instances"] = databases
        summary.update(rds_summary)

    return {
        "findings": findings,
        "remediations": [],
        "resources": resources,
        "summary": summary,
    }
