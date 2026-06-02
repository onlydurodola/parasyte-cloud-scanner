"""security_scanner Lambda handler.

Wires the boto3 adapter to the pure use cases and returns a report *fragment*:
security findings (open ports, public S3 ACLs, public/unbacked RDS), any
remediations applied, the dangerous-SG count, and per-bucket ACL results the
report generator uses to flag public buckets.

Hexagonal layout:
    core/      pure domain (entities + use cases)
    ports/     the AwsClient interface the core depends on
    adapters/  the boto3 implementation of that interface
    main.py    this handler — composition root
"""
from __future__ import annotations

import os
from typing import Any, Dict, List

from aws_lambda_powertools import Logger
from aws_lambda_powertools.utilities.typing import LambdaContext

from adapters.boto3_adapter import Boto3SecurityAdapter
from core import use_cases
from core.entities import Remediation
from ports.aws_client import SecurityAwsPort

# Shared layer (mounted at /opt/python in Lambda).
from parasyte_common import dates

logger = Logger(service="security_scanner")

DEFAULT_SCAN = ["sg", "s3", "rds"]


def _scan_security_groups(
    aws: SecurityAwsPort, remediate: bool
) -> tuple[List[Dict[str, str]], List[Dict[str, str]], int]:
    findings: List[Dict[str, str]] = []
    remediations: List[Dict[str, str]] = []
    dangerous_sgs: set = set()

    for sg in aws.describe_security_groups():
        sg_findings, revokes = use_cases.evaluate_security_group(sg)
        for f in sg_findings:
            findings.append(f.to_dict())
            dangerous_sgs.add(f.resource)
        if remediate:
            for spec in revokes:
                try:
                    aws.revoke_security_group_ingress(
                        spec.group_id,
                        [
                            {
                                "IpProtocol": spec.ip_protocol,
                                "FromPort": spec.from_port,
                                "ToPort": spec.to_port,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            }
                        ],
                    )
                    remediations.append(
                        Remediation(
                            action="REVOKED_INGRESS_RULE",
                            resource=spec.group_id,
                            detail=f"Removed {spec.service} port {spec.port} open to 0.0.0.0/0",
                            timestamp=dates.iso(dates.utc_now()),
                        ).to_dict()
                    )
                    logger.info("Revoked rule", extra={"group_id": spec.group_id, "service": spec.service})
                except Exception as e:  # noqa: BLE001 - best-effort remediation
                    logger.warning("Remediation failed", extra={"group_id": spec.group_id, "error": str(e)})

    logger.info("Security groups scanned", extra={"dangerous": len(dangerous_sgs)})
    return findings, remediations, len(dangerous_sgs)


def _scan_s3_acls(aws: SecurityAwsPort) -> tuple[List[Dict[str, str]], List[Dict[str, Any]]]:
    """Return PUBLIC_S3_BUCKET findings and per-bucket ACL results.

    The ACL results ({name, public, [note]}) let the report generator set the
    ``public`` flag on the inventory's bucket list and preserve access-error
    notes exactly as the original did.
    """
    findings: List[Dict[str, str]] = []
    acl_results: List[Dict[str, Any]] = []

    for bucket in aws.list_buckets():
        name = bucket["Name"]
        entry: Dict[str, Any] = {"name": name, "public": False}
        try:
            grants = aws.get_bucket_acl(name)
            finding = use_cases.evaluate_s3_acl(name, grants)
            if finding is not None:
                entry["public"] = True
                findings.append(finding.to_dict())
        except Exception as e:  # noqa: BLE001 - preserve original per-bucket note
            entry["note"] = str(e)
        acl_results.append(entry)

    logger.info("S3 ACLs scanned", extra={"buckets": len(acl_results)})
    return findings, acl_results


def _scan_rds(aws: SecurityAwsPort) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    try:
        for db in aws.describe_db_instances():
            for f in use_cases.evaluate_rds_instance(db):
                findings.append(f.to_dict())
    except Exception as e:  # noqa: BLE001 - mirror original best-effort behavior
        logger.warning("RDS security scan failed", extra={"error": str(e)})
    return findings


@logger.inject_lambda_context(log_event=True)
def handler(event: Dict[str, Any], context: LambdaContext) -> Dict[str, Any]:
    services = event.get("scan", DEFAULT_SCAN)
    region = event.get("region", os.environ.get("AWS_REGION", "us-east-1"))
    remediate = bool(event.get("remediate", False))

    aws = Boto3SecurityAdapter(region)

    findings: List[Dict[str, str]] = []
    remediations: List[Dict[str, str]] = []
    summary: Dict[str, Any] = {}
    resources: Dict[str, Any] = {}

    if "sg" in services:
        sg_findings, sg_remediations, dangerous = _scan_security_groups(aws, remediate)
        findings.extend(sg_findings)
        remediations.extend(sg_remediations)
        summary["dangerous_security_groups"] = dangerous

    if "s3" in services:
        s3_findings, acl_results = _scan_s3_acls(aws)
        findings.extend(s3_findings)
        resources["s3_acl_results"] = acl_results

    if "rds" in services:
        findings.extend(_scan_rds(aws))

    return {
        "findings": findings,
        "remediations": remediations,
        "resources": resources,
        "summary": summary,
    }
