"""Unit tests for the security scanner's pure use cases (no AWS, no boto3)."""
from core import use_cases
from core.entities import HIGH


def _sg(group_id, name, from_port, to_port, cidr="0.0.0.0/0", protocol="tcp"):
    return {
        "GroupId": group_id,
        "GroupName": name,
        "IpPermissions": [
            {
                "FromPort": from_port,
                "ToPort": to_port,
                "IpProtocol": protocol,
                "IpRanges": [{"CidrIp": cidr}],
            }
        ],
    }


def test_is_dangerous_port():
    assert use_cases.is_dangerous_port(22)
    assert use_cases.is_dangerous_port(3306)
    assert not use_cases.is_dangerous_port(8080)


def test_ssh_open_to_world_flagged_and_revokable():
    findings, revokes = use_cases.evaluate_security_group(_sg("sg-1", "web", 22, 22))
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == HIGH
    assert f.type == "OPEN_DANGEROUS_PORT"
    assert f.resource == "sg-1"
    assert "SSH" in f.detail and "entire internet" in f.detail
    assert len(revokes) == 1 and revokes[0].port == 22 and revokes[0].service == "SSH"


def test_wide_port_range_flags_every_dangerous_port():
    findings, revokes = use_cases.evaluate_security_group(_sg("sg-2", "all", 0, 65535))
    types = {f.type for f in findings}
    assert types == {"OPEN_DANGEROUS_PORT"}
    # All 7 dangerous ports fall inside 0-65535.
    assert len(findings) == 7
    assert len(revokes) == 7


def test_non_world_cidr_is_ignored():
    findings, revokes = use_cases.evaluate_security_group(
        _sg("sg-3", "internal", 22, 22, cidr="10.0.0.0/8")
    )
    assert findings == [] and revokes == []


def test_s3_public_acl_flagged():
    grants = [{"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}}]
    finding = use_cases.evaluate_s3_acl("my-bucket", grants)
    assert finding is not None
    assert finding.type == "PUBLIC_S3_BUCKET" and finding.resource == "my-bucket"


def test_s3_private_acl_returns_none():
    grants = [{"Grantee": {"Type": "CanonicalUser", "ID": "abc"}}]
    assert use_cases.evaluate_s3_acl("private", grants) is None


def test_rds_public_and_no_backup():
    db = {"DBInstanceIdentifier": "db1", "PubliclyAccessible": True, "BackupRetentionPeriod": 0}
    findings = use_cases.evaluate_rds_instance(db)
    types = {f.type for f in findings}
    assert types == {"PUBLIC_RDS", "NO_RDS_BACKUP"}


def test_rds_healthy():
    db = {"DBInstanceIdentifier": "db2", "PubliclyAccessible": False, "BackupRetentionPeriod": 7}
    assert use_cases.evaluate_rds_instance(db) == []
