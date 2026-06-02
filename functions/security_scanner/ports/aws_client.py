"""Port (interface) the security use cases depend on.

The core depends on this abstraction, never on boto3 directly. Concrete
implementations live in ``adapters/`` (real boto3) or in tests (fakes).
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, List


class SecurityAwsPort(ABC):
    """Read/remediate operations the security scanner needs from AWS."""

    @abstractmethod
    def describe_security_groups(self) -> List[Dict[str, Any]]:
        """Return raw security group dicts (boto3 ``SecurityGroups`` shape)."""

    @abstractmethod
    def revoke_security_group_ingress(
        self, group_id: str, ip_permissions: List[Dict[str, Any]]
    ) -> None:
        """Revoke the given ingress permissions from a security group."""

    @abstractmethod
    def list_buckets(self) -> List[Dict[str, Any]]:
        """Return raw bucket dicts (boto3 ``Buckets`` shape)."""

    @abstractmethod
    def get_bucket_acl(self, name: str) -> List[Dict[str, Any]]:
        """Return the ACL grants for a bucket; may raise on access errors."""

    @abstractmethod
    def describe_db_instances(self) -> List[Dict[str, Any]]:
        """Return raw RDS instance dicts (boto3 ``DBInstances`` shape)."""
