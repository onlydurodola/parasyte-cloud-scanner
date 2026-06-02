"""cost_scanner Lambda handler.

Cost Explorer billing + forecast and cost-leak detection (unattached Elastic
IPs, running NAT Gateways, unattached EBS volumes). Returns a report fragment
with ``billing``, the leaked ``resources``, billing ``findings``, and the
spend ``summary`` fields. Logic mirrors the original monolith exactly.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List

import boto3
from aws_lambda_powertools import Logger
from aws_lambda_powertools.utilities.typing import LambdaContext

from parasyte_common import dates

logger = Logger(service="cost_scanner")

DEFAULT_SCAN = ["billing", "leaks"]


def _scan_billing() -> tuple[Dict[str, Any], Dict[str, str], List[Dict[str, str]]]:
    """Return (billing, summary, findings). Cost Explorer is a us-east-1 service."""
    findings: List[Dict[str, str]] = []
    summary: Dict[str, str] = {}
    try:
        ce = boto3.client("ce", region_name="us-east-1")
        now = dates.utc_now()

        month_start, end_date = dates.billing_window(now)
        cost_response = ce.get_cost_and_usage(
            TimePeriod={"Start": month_start, "End": end_date},
            Granularity="MONTHLY",
            Metrics=["UnblendedCost"],
            GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}],
        )

        total_cost = 0.0
        service_costs: List[Dict[str, Any]] = []
        for group in cost_response["ResultsByTime"][0]["Groups"]:
            service = group["Keys"][0]
            cost = float(group["Metrics"]["UnblendedCost"]["Amount"])
            if cost > 0.001:  # skip zero-cost services
                service_costs.append({"service": service, "cost_usd": round(cost, 4)})
                total_cost += cost
        service_costs.sort(key=lambda x: x["cost_usd"], reverse=True)

        # Month-end forecast.
        try:
            window = dates.forecast_window(now)
            if window is not None:
                tomorrow, month_end = window
                forecast = ce.get_cost_forecast(
                    TimePeriod={"Start": tomorrow, "End": month_end},
                    Metric="UNBLENDED_COST",
                    Granularity="MONTHLY",
                )
                forecasted_total = float(forecast["Total"]["Amount"]) + total_cost
            else:
                forecasted_total = total_cost
        except Exception:  # noqa: BLE001 - forecast is best-effort
            forecasted_total = total_cost

        billing = {
            "month": now.strftime("%B %Y"),
            "spent_so_far_usd": round(total_cost, 4),
            "forecasted_month_total_usd": round(forecasted_total, 4),
            "top_services": service_costs[:10],
        }
        summary["current_month_spend"] = f"${round(total_cost, 2)}"
        summary["forecasted_spend"] = f"${round(forecasted_total, 2)}"

        if total_cost > 10:
            findings.append(
                {
                    "severity": "HIGH",
                    "type": "HIGH_BILLING",
                    "resource": "AWS Account",
                    "detail": f"Current month spend is ${round(total_cost, 2)} -- investigate immediately",
                }
            )
        elif total_cost > 5:
            findings.append(
                {
                    "severity": "MEDIUM",
                    "type": "ELEVATED_BILLING",
                    "resource": "AWS Account",
                    "detail": f"Current month spend is ${round(total_cost, 2)} -- review running resources",
                }
            )

        logger.info(
            "Billing scanned",
            extra={"spent": round(total_cost, 2), "forecasted": round(forecasted_total, 2)},
        )
        return billing, summary, findings
    except Exception as e:  # noqa: BLE001 - mirror original error envelope
        logger.exception("Billing check failed")
        return {"error": str(e)}, summary, findings


def _scan_leaks(region: str) -> tuple[Dict[str, Any], List[Dict[str, str]]]:
    """Return (resources, findings) for unattached EIPs, NAT gateways, EBS vols."""
    ec2 = boto3.client("ec2", region_name=region)
    resources: Dict[str, Any] = {}
    findings: List[Dict[str, str]] = []

    # Unattached Elastic IPs -- each costs $3.60/month when not attached.
    try:
        addresses = ec2.describe_addresses()["Addresses"]
        unattached_eips = [a for a in addresses if "AssociationId" not in a]
        resources["unattached_elastic_ips"] = [
            {"ip": a["PublicIp"], "allocation_id": a["AllocationId"]} for a in unattached_eips
        ]
        for eip in unattached_eips:
            findings.append(
                {
                    "severity": "MEDIUM",
                    "type": "UNATTACHED_ELASTIC_IP",
                    "resource": eip["PublicIp"],
                    "detail": f"Elastic IP {eip['PublicIp']} is not attached to anything -- costs $3.60/month",
                }
            )
        logger.info("EIPs scanned", extra={"unattached": len(unattached_eips)})
    except Exception as e:  # noqa: BLE001
        logger.warning("EIP check failed", extra={"error": str(e)})

    # NAT Gateways -- each costs ~$32/month + data transfer.
    try:
        nat_gateways = ec2.describe_nat_gateways(
            Filters=[{"Name": "state", "Values": ["available"]}]
        ).get("NatGateways", [])
        resources["nat_gateways"] = [
            {
                "id": n["NatGatewayId"],
                "state": n["State"],
                "subnet": n["SubnetId"],
                "created": n["CreateTime"].isoformat(),
            }
            for n in nat_gateways
        ]
        if nat_gateways:
            findings.append(
                {
                    "severity": "MEDIUM",
                    "type": "RUNNING_NAT_GATEWAY",
                    "resource": ", ".join(n["NatGatewayId"] for n in nat_gateways),
                    "detail": f"{len(nat_gateways)} NAT Gateway(s) running -- costs ~$32/month each. Delete if not needed.",
                }
            )
        logger.info("NAT gateways scanned", extra={"running": len(nat_gateways)})
    except Exception as e:  # noqa: BLE001
        logger.warning("NAT Gateway check failed", extra={"error": str(e)})

    # Unattached EBS Volumes -- charged even when not attached to an instance.
    try:
        unattached_vols = ec2.describe_volumes(
            Filters=[{"Name": "status", "Values": ["available"]}]
        ).get("Volumes", [])
        resources["unattached_ebs_volumes"] = [
            {
                "id": v["VolumeId"],
                "size_gb": v["Size"],
                "type": v["VolumeType"],
                "cost_estimate": f"~${round(v['Size'] * 0.08, 2)}/month",
            }
            for v in unattached_vols
        ]
        if unattached_vols:
            total_gb = sum(v["Size"] for v in unattached_vols)
            monthly_cost = round(total_gb * 0.08, 2)
            findings.append(
                {
                    "severity": "MEDIUM",
                    "type": "UNATTACHED_EBS_VOLUMES",
                    "resource": f"{len(unattached_vols)} volumes",
                    "detail": f"{len(unattached_vols)} EBS volume(s) unattached ({total_gb}GB) -- costing ~${monthly_cost}/month",
                }
            )
        logger.info("EBS volumes scanned", extra={"unattached": len(unattached_vols)})
    except Exception as e:  # noqa: BLE001
        logger.warning("EBS check failed", extra={"error": str(e)})

    return resources, findings


@logger.inject_lambda_context(log_event=True)
def handler(event: Dict[str, Any], context: LambdaContext) -> Dict[str, Any]:
    services = event.get("scan", DEFAULT_SCAN)
    region = event.get("region", os.environ.get("AWS_REGION", "us-east-1"))

    billing: Dict[str, Any] = {}
    summary: Dict[str, Any] = {}
    findings: List[Dict[str, str]] = []
    resources: Dict[str, Any] = {}

    if "billing" in services:
        billing, billing_summary, billing_findings = _scan_billing()
        summary.update(billing_summary)
        findings.extend(billing_findings)

    if "leaks" in services:
        leak_resources, leak_findings = _scan_leaks(region)
        resources.update(leak_resources)
        findings.extend(leak_findings)

    return {
        "findings": findings,
        "remediations": [],
        "resources": resources,
        "billing": billing,
        "summary": summary,
    }
