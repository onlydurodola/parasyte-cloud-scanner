"""Domain entities for the security scanner (hexagonal core).

Pure data — no boto3, no I/O, no AWS SDK types. These dataclasses describe
findings, remediations, and the security rules the use cases evaluate.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict

# Severities used across the report.
HIGH = "HIGH"
MEDIUM = "MEDIUM"

# Rule data: ports that are dangerous when exposed to 0.0.0.0/0, and the
# human-readable service each represents. Insertion order is preserved and
# matches the original monolith so findings are emitted in the same sequence.
DANGEROUS_PORTS: Dict[int, str] = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    9200: "Elasticsearch",
}


@dataclass(frozen=True)
class Finding:
    """A single security finding."""

    severity: str
    type: str
    resource: str
    detail: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "severity": self.severity,
            "type": self.type,
            "resource": self.resource,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class Remediation:
    """A remediation action that was applied."""

    action: str
    resource: str
    detail: str
    timestamp: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "action": self.action,
            "resource": self.resource,
            "detail": self.detail,
            "timestamp": self.timestamp,
        }


@dataclass(frozen=True)
class RevokeIngressSpec:
    """Describes an ingress rule the use case has decided should be revoked.

    The core produces this; an adapter performs the actual AWS call. ``service``
    and ``port`` are carried so the remediation log message matches the original.
    """

    group_id: str
    ip_protocol: str
    from_port: int
    to_port: int
    service: str
    port: int
