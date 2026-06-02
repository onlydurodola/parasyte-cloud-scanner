"""Pure business logic for the security scanner (hexagonal core).

These functions take plain dicts/values (already fetched by an adapter) and
return domain entities. They contain no AWS calls, so they are trivially
unit-testable and decide *what* is wrong and *what* should be remediated —
never how to talk to AWS.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .entities import (
    DANGEROUS_PORTS,
    HIGH,
    MEDIUM,
    Finding,
    RevokeIngressSpec,
)


def is_dangerous_port(port: int) -> bool:
    """True if the port is one we consider dangerous to expose to the internet."""
    return port in DANGEROUS_PORTS


def evaluate_security_group(
    sg: Dict[str, Any]
) -> Tuple[List[Finding], List[RevokeIngressSpec]]:
    """Inspect one security group dict (boto3 shape).

    Returns the findings for any dangerous port exposed to 0.0.0.0/0, plus a
    revoke spec per exposure (the caller applies them only if remediation is on).
    """
    findings: List[Finding] = []
    revokes: List[RevokeIngressSpec] = []

    group_id = sg["GroupId"]
    group_name = sg.get("GroupName", "")

    for rule in sg.get("IpPermissions", []):
        from_port = rule.get("FromPort", 0)
        to_port = rule.get("ToPort", 65535)
        protocol = rule.get("IpProtocol", "-1")

        for ip_range in rule.get("IpRanges", []):
            if ip_range.get("CidrIp") != "0.0.0.0/0":
                continue
            for port, service in DANGEROUS_PORTS.items():
                if from_port <= port <= to_port:
                    findings.append(
                        Finding(
                            severity=HIGH,
                            type="OPEN_DANGEROUS_PORT",
                            resource=group_id,
                            detail=f"{group_name} exposes {service} (port {port}) to entire internet",
                        )
                    )
                    revokes.append(
                        RevokeIngressSpec(
                            group_id=group_id,
                            ip_protocol=protocol,
                            from_port=from_port,
                            to_port=to_port,
                            service=service,
                            port=port,
                        )
                    )
    return findings, revokes


def evaluate_s3_acl(name: str, grants: List[Dict[str, Any]]) -> Optional[Finding]:
    """Return a PUBLIC_S3_BUCKET finding if any grant targets AllUsers."""
    for grant in grants:
        if "AllUsers" in grant.get("Grantee", {}).get("URI", ""):
            return Finding(
                severity=HIGH,
                type="PUBLIC_S3_BUCKET",
                resource=name,
                detail=f"Bucket {name} is publicly accessible",
            )
    return None


def evaluate_rds_instance(db: Dict[str, Any]) -> List[Finding]:
    """Return findings for a publicly accessible DB and/or disabled backups."""
    findings: List[Finding] = []
    identifier = db["DBInstanceIdentifier"]
    if db.get("PubliclyAccessible"):
        findings.append(
            Finding(
                severity=HIGH,
                type="PUBLIC_RDS",
                resource=identifier,
                detail="RDS instance is publicly accessible",
            )
        )
    if db.get("BackupRetentionPeriod") == 0:
        findings.append(
            Finding(
                severity=HIGH,
                type="NO_RDS_BACKUP",
                resource=identifier,
                detail="Automated backups disabled",
            )
        )
    return findings
