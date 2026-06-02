"""Shared schemas, fragment-merging, and the Telegram message builder.

Every scanner returns a *fragment* with the same shape; the report generator
merges the fragments into the single canonical report the original monolith
produced, and the Telegram notifier renders it. Keeping the structure,
canonical finding order, and message template here (stdlib-only) means the
output stays byte-compatible with the original and is unit-testable in
isolation.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, Iterable, List

# ── severities ────────────────────────────────────────────────────────────
HIGH = "HIGH"
MEDIUM = "MEDIUM"

# Canonical ordering of finding types, matching the order the monolith appended
# them in. The report generator sorts merged findings by this so the Telegram
# "top N" slices (high[:5], medium[:3]) match the original output regardless of
# the order the parallel scanners happen to finish in.
FINDING_ORDER: tuple = (
    "HIGH_BILLING",
    "ELEVATED_BILLING",
    "UNATTACHED_ELASTIC_IP",
    "RUNNING_NAT_GATEWAY",
    "UNATTACHED_EBS_VOLUMES",
    "UNTAGGED_INSTANCE",
    "OPEN_DANGEROUS_PORT",
    "PUBLIC_S3_BUCKET",
    "PUBLIC_RDS",
    "NO_RDS_BACKUP",
)

# Keys a fragment may contribute to the merged report.
_LIST_KEYS = ("findings", "remediations")
_DICT_KEYS = ("resources", "billing", "summary")


@dataclass
class Finding:
    severity: str
    type: str
    resource: str
    detail: str

    def to_dict(self) -> Dict[str, str]:
        # Explicit key order matches the original dict literals.
        return {
            "severity": self.severity,
            "type": self.type,
            "resource": self.resource,
            "detail": self.detail,
        }


@dataclass
class Remediation:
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


def empty_fragment() -> Dict[str, Any]:
    """A blank fragment with every contributable key present."""
    return {
        "findings": [],
        "remediations": [],
        "resources": {},
        "billing": {},
        "summary": {},
    }


def merge_fragments(fragments: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Merge scanner fragments: concatenate the lists, shallow-update the dicts."""
    merged = empty_fragment()
    for frag in fragments:
        if not frag:
            continue
        for key in _LIST_KEYS:
            merged[key].extend(frag.get(key, []) or [])
        for key in _DICT_KEYS:
            merged[key].update(frag.get(key, {}) or {})
    return merged


def order_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Stable sort by canonical finding order; unknown types sort last."""
    order = {t: i for i, t in enumerate(FINDING_ORDER)}
    return sorted(findings, key=lambda f: order.get(f.get("type", ""), len(order)))


def build_telegram_message(
    report: Dict[str, Any], bucket: str, report_key: str, now: datetime
) -> str:
    """Render the daily Telegram message — identical layout to the monolith."""
    findings = report.get("findings", [])
    high = [f for f in findings if f["severity"] == HIGH]
    medium = [f for f in findings if f["severity"] == MEDIUM]

    status_emoji = "✅" if not high else "🚨"
    billing = report.get("billing", {})
    spent = billing.get("spent_so_far_usd", 0)
    forecasted = billing.get("forecasted_month_total_usd", 0)

    top_services = billing.get("top_services", [])
    billing_breakdown = ""
    for svc in top_services[:5]:
        billing_breakdown += f"\n  └ {svc['service']}: ${svc['cost_usd']}"

    resources = report.get("resources", {})
    eips = len(resources.get("unattached_elastic_ips", []))
    nats = len(resources.get("nat_gateways", []))
    vols = len(resources.get("unattached_ebs_volumes", []))

    summary = report.get("summary", {})

    message = f"""{status_emoji} <b>parasyte-scanner Daily Report</b>
<code>{now.strftime('%Y-%m-%d %H:%M')} UTC</code>

💰 <b>Billing — {billing.get('month', 'This Month')}:</b>
  Spent so far: <b>${round(spent, 2)}</b>
  Forecasted total: <b>${round(forecasted, 2)}</b>{billing_breakdown}

🔍 <b>Resources:</b>
  EC2: {summary.get('ec2_total', 0)} instances ({summary.get('ec2_running', 0)} running)
  S3: {summary.get('s3_total', 0)} buckets ({summary.get('s3_public', 0)} public)
  RDS: {summary.get('rds_total', 0)} instances
  Dangerous SGs: {summary.get('dangerous_security_groups', 0)}

⚠️ <b>Cost Leaks:</b>
  Unattached Elastic IPs: {eips} {'($' + str(round(eips * 3.60, 2)) + '/mo)' if eips else '✅'}
  NAT Gateways: {nats} {'(~$' + str(nats * 32) + '/mo)' if nats else '✅'}
  Unattached EBS Volumes: {vols} {'⚠' if vols else '✅'}

🎯 <b>Security Findings:</b> {len(high)} HIGH | {len(medium)} MEDIUM"""

    if high:
        message += "\n\n🔴 <b>HIGH Severity:</b>"
        for f in high[:5]:
            message += f"\n  • {f['type']}: {f['detail']}"

    if medium:
        message += "\n\n🟡 <b>MEDIUM Severity:</b>"
        for f in medium[:3]:
            message += f"\n  • {f['type']}: {f['detail']}"

    if report.get("remediations"):
        message += "\n\n🔧 <b>Auto-Fixed:</b>"
        for r in report["remediations"]:
            message += f"\n  • {r['detail']}"

    message += f"\n\n📁 Full report: <code>s3://{bucket}/{report_key}</code>"
    return message
