"""Unit tests for the shared fragment-merge, ordering, and Telegram rendering."""
from datetime import datetime, timezone

from parasyte_common import schemas


def test_merge_fragments_concatenates_and_updates():
    a = {"findings": [{"type": "A"}], "resources": {"x": 1}, "summary": {"p": 1}}
    b = {"findings": [{"type": "B"}], "resources": {"y": 2}, "summary": {"q": 2}}
    merged = schemas.merge_fragments([a, b, None])
    assert [f["type"] for f in merged["findings"]] == ["A", "B"]
    assert merged["resources"] == {"x": 1, "y": 2}
    assert merged["summary"] == {"p": 1, "q": 2}
    assert merged["remediations"] == []


def test_order_findings_matches_canonical_sequence():
    findings = [
        {"type": "PUBLIC_RDS"},
        {"type": "HIGH_BILLING"},
        {"type": "OPEN_DANGEROUS_PORT"},
        {"type": "UNATTACHED_ELASTIC_IP"},
    ]
    ordered = [f["type"] for f in schemas.order_findings(findings)]
    assert ordered == [
        "HIGH_BILLING",
        "UNATTACHED_ELASTIC_IP",
        "OPEN_DANGEROUS_PORT",
        "PUBLIC_RDS",
    ]


def test_build_telegram_message_clean_account_is_byte_exact():
    report = {
        "summary": {},
        "findings": [],
        "remediations": [],
        "resources": {},
        "billing": {
            "month": "June 2026",
            "spent_so_far_usd": 0,
            "forecasted_month_total_usd": 0,
            "top_services": [],
        },
    }
    now = datetime(2026, 6, 2, 7, 0, tzinfo=timezone.utc)
    msg = schemas.build_telegram_message(report, "my-bucket", "reports/x/parasyte-scan.json", now)

    expected = (
        "✅ <b>parasyte-scanner Daily Report</b>\n"
        "<code>2026-06-02 07:00 UTC</code>\n"
        "\n"
        "💰 <b>Billing — June 2026:</b>\n"
        "  Spent so far: <b>$0</b>\n"
        "  Forecasted total: <b>$0</b>\n"
        "\n"
        "🔍 <b>Resources:</b>\n"
        "  EC2: 0 instances (0 running)\n"
        "  S3: 0 buckets (0 public)\n"
        "  RDS: 0 instances\n"
        "  Dangerous SGs: 0\n"
        "\n"
        "⚠️ <b>Cost Leaks:</b>\n"
        "  Unattached Elastic IPs: 0 ✅\n"
        "  NAT Gateways: 0 ✅\n"
        "  Unattached EBS Volumes: 0 ✅\n"
        "\n"
        "🎯 <b>Security Findings:</b> 0 HIGH | 0 MEDIUM\n"
        "\n"
        "📁 Full report: <code>s3://my-bucket/reports/x/parasyte-scan.json</code>"
    )
    assert msg == expected


def test_build_telegram_message_with_findings_and_alarm_emoji():
    report = {
        "summary": {"ec2_total": 2, "ec2_running": 1, "dangerous_security_groups": 1},
        "findings": [
            {"severity": "HIGH", "type": "OPEN_DANGEROUS_PORT", "resource": "sg-1", "detail": "exposes SSH"},
            {"severity": "MEDIUM", "type": "UNATTACHED_ELASTIC_IP", "resource": "1.2.3.4", "detail": "idle EIP"},
        ],
        "remediations": [{"detail": "Removed SSH port 22 open to 0.0.0.0/0"}],
        "resources": {"unattached_elastic_ips": [{"ip": "1.2.3.4"}]},
        "billing": {"month": "June 2026", "spent_so_far_usd": 12.5, "forecasted_month_total_usd": 30.0, "top_services": []},
    }
    now = datetime(2026, 6, 2, 7, 0, tzinfo=timezone.utc)
    msg = schemas.build_telegram_message(report, "b", "k", now)

    assert msg.startswith("🚨 <b>parasyte-scanner Daily Report</b>")  # high finding present
    assert "🔴 <b>HIGH Severity:</b>" in msg
    assert "  • OPEN_DANGEROUS_PORT: exposes SSH" in msg
    assert "🟡 <b>MEDIUM Severity:</b>" in msg
    assert "🔧 <b>Auto-Fixed:</b>" in msg
    assert "Unattached Elastic IPs: 1 ($3.6/mo)" in msg
