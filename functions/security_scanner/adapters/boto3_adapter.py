"""Concrete boto3 implementation of :class:`SecurityAwsPort`."""
from __future__ import annotations

from typing import Any, Dict, List

import boto3

from ports.aws_client import SecurityAwsPort


class Boto3SecurityAdapter(SecurityAwsPort):
    """Talks to real AWS via boto3. EC2/RDS are region-scoped; S3/IAM are global."""

    def __init__(self, region: str) -> None:
        self._ec2 = boto3.client("ec2", region_name=region)
        self._s3 = boto3.client("s3")
        self._rds = boto3.client("rds", region_name=region)

    def describe_security_groups(self) -> List[Dict[str, Any]]:
        return self._ec2.describe_security_groups()["SecurityGroups"]

    def revoke_security_group_ingress(
        self, group_id: str, ip_permissions: List[Dict[str, Any]]
    ) -> None:
        self._ec2.revoke_security_group_ingress(
            GroupId=group_id, IpPermissions=ip_permissions
        )

    def list_buckets(self) -> List[Dict[str, Any]]:
        return self._s3.list_buckets()["Buckets"]

    def get_bucket_acl(self, name: str) -> List[Dict[str, Any]]:
        return self._s3.get_bucket_acl(Bucket=name)["Grants"]

    def describe_db_instances(self) -> List[Dict[str, Any]]:
        return self._rds.describe_db_instances()["DBInstances"]
