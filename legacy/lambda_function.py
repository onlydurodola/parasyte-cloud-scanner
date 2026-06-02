import boto3
import json
import os
import urllib.request
import urllib.parse
from datetime import datetime, timezone, timedelta

TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")
REPORT_BUCKET = os.environ.get("REPORT_BUCKET", "parasyte-scanner-reports-311141522179")

def send_telegram(message):
    """Send Telegram message using only built-in urllib -- no dependencies."""
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        print("Telegram not configured")
        return
    try:
        url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
        data = urllib.parse.urlencode({
            "chat_id": TELEGRAM_CHAT_ID,
            "text": message,
            "parse_mode": "HTML"
        }).encode("utf-8")
        req = urllib.request.Request(url, data=data, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            result = json.loads(resp.read())
            if result.get("ok"):
                print("Telegram sent")
            else:
                print(f"Telegram error: {result}")
    except Exception as e:
        print(f"Telegram failed: {e}")

def handler(event, context):
    """
    parasyte-scanner v5
    - EC2, S3, RDS, Security Group scanning
    - Billing: current month spend + forecast
    - Resource leak detection: unattached EIPs, NAT Gateways, idle resources
    - Telegram alerts
    - Daily S3 report
    """
    services_to_scan = event.get("scan", ["ec2", "s3", "rds", "sg", "billing", "leaks"])
    scan_region = event.get("region", os.environ.get("AWS_REGION", "us-east-1"))
    remediate = event.get("remediate", False)

    print(f"parasyte-scanner v5 starting...")
    print(f"Region: {scan_region} | Services: {services_to_scan} | Remediate: {remediate}")

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "account_id": boto3.client("sts").get_caller_identity()["Account"],
        "region": scan_region,
        "summary": {},
        "findings": [],
        "remediations": [],
        "resources": {},
        "billing": {}
    }

    ec2 = boto3.client("ec2", region_name=scan_region)

    # ── BILLING ───────────────────────────────────────────────────────────
    if "billing" in services_to_scan:
        print("Checking billing...")
        try:
            ce = boto3.client("ce", region_name="us-east-1")
            now = datetime.now(timezone.utc)

            # Current month spend
            month_start = now.replace(day=1).strftime("%Y-%m-%d")
            today = now.strftime("%Y-%m-%d")
            end_date = (now + timedelta(days=1)).strftime("%Y-%m-%d") if now.day == 1 else today

            cost_response = ce.get_cost_and_usage(
                TimePeriod={"Start": month_start, "End": end_date},
                Granularity="MONTHLY",
                Metrics=["UnblendedCost"],
                GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}]
            )

            total_cost = 0.0
            service_costs = []

            for group in cost_response["ResultsByTime"][0]["Groups"]:
                service = group["Keys"][0]
                cost = float(group["Metrics"]["UnblendedCost"]["Amount"])
                if cost > 0.001:  # skip zero-cost services
                    service_costs.append({
                        "service": service,
                        "cost_usd": round(cost, 4)
                    })
                    total_cost += cost

            # Sort by cost descending
            service_costs.sort(key=lambda x: x["cost_usd"], reverse=True)

            # Month-end forecast
            try:
                tomorrow = (now + timedelta(days=1)).strftime("%Y-%m-%d")
                month_end = now.replace(
                    day=28 if now.month == 2 else 30 if now.month in [4,6,9,11] else 31
                ).strftime("%Y-%m-%d")

                if tomorrow < month_end:
                    forecast = ce.get_cost_forecast(
                        TimePeriod={"Start": tomorrow, "End": month_end},
                        Metric="UNBLENDED_COST",
                        Granularity="MONTHLY"
                    )
                    forecasted_total = float(forecast["Total"]["Amount"]) + total_cost
                else:
                    forecasted_total = total_cost
            except Exception:
                forecasted_total = total_cost

            report["billing"] = {
                "month": now.strftime("%B %Y"),
                "spent_so_far_usd": round(total_cost, 4),
                "forecasted_month_total_usd": round(forecasted_total, 4),
                "top_services": service_costs[:10]
            }

            report["summary"]["current_month_spend"] = f"${round(total_cost, 2)}"
            report["summary"]["forecasted_spend"] = f"${round(forecasted_total, 2)}"

            # Alert if spend is high
            if total_cost > 10:
                report["findings"].append({
                    "severity": "HIGH",
                    "type": "HIGH_BILLING",
                    "resource": "AWS Account",
                    "detail": f"Current month spend is ${round(total_cost, 2)} -- investigate immediately"
                })
            elif total_cost > 5:
                report["findings"].append({
                    "severity": "MEDIUM",
                    "type": "ELEVATED_BILLING",
                    "resource": "AWS Account",
                    "detail": f"Current month spend is ${round(total_cost, 2)} -- review running resources"
                })

            print(f"Billing: ${round(total_cost, 2)} spent this month, ${round(forecasted_total, 2)} forecasted")

        except Exception as e:
            print(f"Billing check failed: {e}")
            report["billing"] = {"error": str(e)}

    # ── RESOURCE LEAK DETECTION ───────────────────────────────────────────
    if "leaks" in services_to_scan:
        print("Checking for resource leaks...")

        # Unattached Elastic IPs -- each costs $3.60/month when not attached
        try:
            eip_response = ec2.describe_addresses()
            unattached_eips = [
                addr for addr in eip_response["Addresses"]
                if "AssociationId" not in addr
            ]

            report["resources"]["unattached_elastic_ips"] = [
                {"ip": a["PublicIp"], "allocation_id": a["AllocationId"]}
                for a in unattached_eips
            ]

            if unattached_eips:
                for eip in unattached_eips:
                    report["findings"].append({
                        "severity": "MEDIUM",
                        "type": "UNATTACHED_ELASTIC_IP",
                        "resource": eip["PublicIp"],
                        "detail": f"Elastic IP {eip['PublicIp']} is not attached to anything -- costs $3.60/month"
                    })
                print(f"Found {len(unattached_eips)} unattached Elastic IPs")
            else:
                print("No unattached Elastic IPs")

        except Exception as e:
            print(f"EIP check failed: {e}")

        # NAT Gateways -- each costs ~$32/month + data transfer
        try:
            nat_response = ec2.describe_nat_gateways(
                Filters=[{"Name": "state", "Values": ["available"]}]
            )
            nat_gateways = nat_response.get("NatGateways", [])

            report["resources"]["nat_gateways"] = [
                {
                    "id": n["NatGatewayId"],
                    "state": n["State"],
                    "subnet": n["SubnetId"],
                    "created": n["CreateTime"].isoformat()
                }
                for n in nat_gateways
            ]

            if nat_gateways:
                report["findings"].append({
                    "severity": "MEDIUM",
                    "type": "RUNNING_NAT_GATEWAY",
                    "resource": ", ".join(n["NatGatewayId"] for n in nat_gateways),
                    "detail": f"{len(nat_gateways)} NAT Gateway(s) running -- costs ~$32/month each. Delete if not needed."
                })
                print(f"Found {len(nat_gateways)} NAT Gateways running")
            else:
                print("No NAT Gateways running")

        except Exception as e:
            print(f"NAT Gateway check failed: {e}")

        # Unattached EBS Volumes -- charged even when not attached to an instance
        try:
            vol_response = ec2.describe_volumes(
                Filters=[{"Name": "status", "Values": ["available"]}]
            )
            unattached_vols = vol_response.get("Volumes", [])

            report["resources"]["unattached_ebs_volumes"] = [
                {
                    "id": v["VolumeId"],
                    "size_gb": v["Size"],
                    "type": v["VolumeType"],
                    "cost_estimate": f"~${round(v['Size'] * 0.08, 2)}/month"
                }
                for v in unattached_vols
            ]

            if unattached_vols:
                total_gb = sum(v["Size"] for v in unattached_vols)
                monthly_cost = round(total_gb * 0.08, 2)
                report["findings"].append({
                    "severity": "MEDIUM",
                    "type": "UNATTACHED_EBS_VOLUMES",
                    "resource": f"{len(unattached_vols)} volumes",
                    "detail": f"{len(unattached_vols)} EBS volume(s) unattached ({total_gb}GB) -- costing ~${monthly_cost}/month"
                })
                print(f"Found {len(unattached_vols)} unattached EBS volumes ({total_gb}GB)")
            else:
                print("No unattached EBS volumes")

        except Exception as e:
            print(f"EBS check failed: {e}")

    # ── EC2 ───────────────────────────────────────────────────────────────
    if "ec2" in services_to_scan:
        print("Scanning EC2...")
        paginator = ec2.get_paginator("describe_instances")
        instances = []

        for page in paginator.paginate():
            for reservation in page["Reservations"]:
                for instance in reservation["Instances"]:
                    if instance["State"]["Name"] == "terminated":
                        continue

                    name = next(
                        (t["Value"] for t in instance.get("Tags", [])
                         if t["Key"] == "Name"),
                        "NO NAME TAG"
                    )

                    instances.append({
                        "id": instance["InstanceId"],
                        "name": name,
                        "type": instance["InstanceType"],
                        "state": instance["State"]["Name"],
                        "az": instance["Placement"]["AvailabilityZone"],
                        "public_ip": instance.get("PublicIpAddress", "none"),
                        "launched": instance["LaunchTime"].isoformat()
                    })

                    if name == "NO NAME TAG":
                        report["findings"].append({
                            "severity": "MEDIUM",
                            "type": "UNTAGGED_INSTANCE",
                            "resource": instance["InstanceId"],
                            "detail": "Instance has no Name tag -- cannot track cost or ownership"
                        })

        report["resources"]["ec2_instances"] = instances
        report["summary"]["ec2_total"] = len(instances)
        report["summary"]["ec2_running"] = sum(
            1 for i in instances if i["state"] == "running"
        )
        print(f"EC2: {len(instances)} instances")

    # ── SECURITY GROUPS ───────────────────────────────────────────────────
    if "sg" in services_to_scan:
        print("Scanning Security Groups...")
        sg_response = ec2.describe_security_groups()
        dangerous_sgs = []

        dangerous_ports = {
            22: "SSH", 3389: "RDP", 3306: "MySQL",
            5432: "PostgreSQL", 6379: "Redis",
            27017: "MongoDB", 9200: "Elasticsearch"
        }

        for sg in sg_response["SecurityGroups"]:
            for rule in sg.get("IpPermissions", []):
                from_port = rule.get("FromPort", 0)
                to_port = rule.get("ToPort", 65535)
                protocol = rule.get("IpProtocol", "-1")

                for ip_range in rule.get("IpRanges", []):
                    if ip_range.get("CidrIp") == "0.0.0.0/0":
                        for port, service in dangerous_ports.items():
                            if from_port <= port <= to_port:
                                report["findings"].append({
                                    "severity": "HIGH",
                                    "type": "OPEN_DANGEROUS_PORT",
                                    "resource": sg["GroupId"],
                                    "detail": f"{sg['GroupName']} exposes {service} (port {port}) to entire internet"
                                })
                                dangerous_sgs.append(sg["GroupId"])

                                if remediate:
                                    try:
                                        ec2.revoke_security_group_ingress(
                                            GroupId=sg["GroupId"],
                                            IpPermissions=[{
                                                "IpProtocol": protocol,
                                                "FromPort": from_port,
                                                "ToPort": to_port,
                                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
                                            }]
                                        )
                                        report["remediations"].append({
                                            "action": "REVOKED_INGRESS_RULE",
                                            "resource": sg["GroupId"],
                                            "detail": f"Removed {service} port {port} open to 0.0.0.0/0",
                                            "timestamp": datetime.now(timezone.utc).isoformat()
                                        })
                                        print(f"Revoked {service} on {sg['GroupId']}")
                                    except Exception as e:
                                        print(f"Remediation failed: {e}")

        report["summary"]["dangerous_security_groups"] = len(set(dangerous_sgs))
        print(f"Security Groups: {len(set(dangerous_sgs))} dangerous")

    # ── S3 ────────────────────────────────────────────────────────────────
    if "s3" in services_to_scan:
        print("Scanning S3...")
        s3 = boto3.client("s3")
        buckets = []

        for bucket in s3.list_buckets()["Buckets"]:
            name = bucket["Name"]
            bucket_data = {
                "name": name,
                "created": bucket["CreationDate"].isoformat(),
                "public": False
            }
            try:
                acl = s3.get_bucket_acl(Bucket=name)
                for grant in acl["Grants"]:
                    if "AllUsers" in grant.get("Grantee", {}).get("URI", ""):
                        bucket_data["public"] = True
                        report["findings"].append({
                            "severity": "HIGH",
                            "type": "PUBLIC_S3_BUCKET",
                            "resource": name,
                            "detail": f"Bucket {name} is publicly accessible"
                        })
            except Exception as e:
                bucket_data["note"] = str(e)
            buckets.append(bucket_data)

        report["resources"]["s3_buckets"] = buckets
        report["summary"]["s3_total"] = len(buckets)
        report["summary"]["s3_public"] = sum(1 for b in buckets if b["public"])
        print(f"S3: {len(buckets)} buckets")

    # ── RDS ───────────────────────────────────────────────────────────────
    if "rds" in services_to_scan:
        print("Scanning RDS...")
        rds = boto3.client("rds", region_name=scan_region)
        try:
            databases = []
            for db in rds.describe_db_instances()["DBInstances"]:
                databases.append({
                    "id": db["DBInstanceIdentifier"],
                    "engine": f"{db['Engine']} {db['EngineVersion']}",
                    "class": db["DBInstanceClass"],
                    "status": db["DBInstanceStatus"],
                    "multi_az": db["MultiAZ"],
                    "backup_days": db["BackupRetentionPeriod"],
                    "public": db["PubliclyAccessible"]
                })
                if db["PubliclyAccessible"]:
                    report["findings"].append({
                        "severity": "HIGH",
                        "type": "PUBLIC_RDS",
                        "resource": db["DBInstanceIdentifier"],
                        "detail": "RDS instance is publicly accessible"
                    })
                if db["BackupRetentionPeriod"] == 0:
                    report["findings"].append({
                        "severity": "HIGH",
                        "type": "NO_RDS_BACKUP",
                        "resource": db["DBInstanceIdentifier"],
                        "detail": "Automated backups disabled"
                    })
            report["resources"]["rds_instances"] = databases
            report["summary"]["rds_total"] = len(databases)
            print(f"RDS: {len(databases)} instances")
        except Exception as e:
            print(f"RDS error: {e}")
            report["summary"]["rds_total"] = 0

    # ── FINAL SUMMARY ─────────────────────────────────────────────────────
    high = [f for f in report["findings"] if f["severity"] == "HIGH"]
    medium = [f for f in report["findings"] if f["severity"] == "MEDIUM"]

    report["summary"]["total_findings"] = len(report["findings"])
    report["summary"]["high_severity"] = len(high)
    report["summary"]["medium_severity"] = len(medium)
    report["summary"]["remediations_applied"] = len(report["remediations"])

    # ── SAVE TO S3 ────────────────────────────────────────────────────────
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M-%S")
    report_key = f"reports/{timestamp}/parasyte-scan.json"

    try:
        boto3.client("s3").put_object(
            Bucket=REPORT_BUCKET,
            Key=report_key,
            Body=json.dumps(report, indent=2, default=str),
            ContentType="application/json"
        )
        report["report_saved_to"] = f"s3://{REPORT_BUCKET}/{report_key}"
        print(f"Report saved: s3://{REPORT_BUCKET}/{report_key}")
    except Exception as e:
        print(f"S3 save failed: {e}")

    # ── TELEGRAM ──────────────────────────────────────────────────────────
    status_emoji = "✅" if not high else "🚨"
    billing = report.get("billing", {})
    spent = billing.get("spent_so_far_usd", 0)
    forecasted = billing.get("forecasted_month_total_usd", 0)

    # Build top services billing string
    top_services = billing.get("top_services", [])
    billing_breakdown = ""
    for svc in top_services[:5]:
        billing_breakdown += f"\n  └ {svc['service']}: ${svc['cost_usd']}"

    # Build leak summary
    eips = len(report["resources"].get("unattached_elastic_ips", []))
    nats = len(report["resources"].get("nat_gateways", []))
    vols = len(report["resources"].get("unattached_ebs_volumes", []))

    message = f"""{status_emoji} <b>parasyte-scanner Daily Report</b>
<code>{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')} UTC</code>

💰 <b>Billing — {billing.get('month', 'This Month')}:</b>
  Spent so far: <b>${round(spent, 2)}</b>
  Forecasted total: <b>${round(forecasted, 2)}</b>{billing_breakdown}

🔍 <b>Resources:</b>
  EC2: {report['summary'].get('ec2_total', 0)} instances ({report['summary'].get('ec2_running', 0)} running)
  S3: {report['summary'].get('s3_total', 0)} buckets ({report['summary'].get('s3_public', 0)} public)
  RDS: {report['summary'].get('rds_total', 0)} instances
  Dangerous SGs: {report['summary'].get('dangerous_security_groups', 0)}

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

    if report["remediations"]:
        message += "\n\n🔧 <b>Auto-Fixed:</b>"
        for r in report["remediations"]:
            message += f"\n  • {r['detail']}"

    message += f"\n\n📁 Full report: <code>s3://{REPORT_BUCKET}/{report_key}</code>"

    send_telegram(message)

    status = "CLEAN" if not high else "ISSUES FOUND"
    print(f"\n=== SCAN COMPLETE: {status} ===")
    print(f"Billing: ${round(spent, 2)} spent, ${round(forecasted, 2)} forecasted")
    print(f"Findings: {len(high)} HIGH | {len(medium)} MEDIUM")
    print(f"Remediations: {len(report['remediations'])}")

    return {
        "statusCode": 200,
        "body": json.dumps(report, indent=2, default=str)
    }
