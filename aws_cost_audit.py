#!/usr/bin/env python3
"""
AWS Cost & Hygiene Audit CLI (Read-Only)
Scans an AWS region for unattached EBS volumes, unassociated Elastic IPs,
stale EBS snapshots, and stopped EC2 instances, outputting a Markdown or JSON report.
"""

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone

import boto3
from botocore.exceptions import ClientError, NoCredentialsError

EBS_MONTHLY_RATES = {
    "gp3": 0.08,
    "gp2": 0.10,
    "io1": 0.125,
    "io2": 0.125,
    "st1": 0.045,
    "sc1": 0.015,
    "standard": 0.05,
}
EIP_MONTHLY_RATE = 3.65       # $0.005/hr * 730 hrs
SNAPSHOT_MONTHLY_RATE = 0.05  # $0.05/GB-month upper-bound estimate


def get_tag_name(tags: list[dict] | None) -> str:
    if not tags:
        return "-"
    for tag in tags:
        if tag.get("Key") == "Name":
            return tag.get("Value") or "-"
    return "-"


def audit_unattached_volumes(ec2) -> list[dict]:
    findings = []
    paginator = ec2.get_paginator("describe_volumes")
    for page in paginator.paginate(Filters=[{"Name": "status", "Values": ["available"]}]):
        for vol in page.get("Volumes", []):
            size_gb = vol.get("Size", 0)
            vol_type = vol.get("VolumeType", "gp3")
            rate = EBS_MONTHLY_RATES.get(vol_type, 0.08)
            est_monthly = round(size_gb * rate, 2)
            findings.append({
                "volume_id": vol["VolumeId"],
                "name": get_tag_name(vol.get("Tags")),
                "type": vol_type,
                "size_gb": size_gb,
                "az": vol.get("AvailabilityZone", "-"),
                "created": vol["CreateTime"].strftime("%Y-%m-%d"),
                "est_monthly_usd": est_monthly,
            })
    return findings


def audit_unassociated_eips(ec2) -> list[dict]:
    findings = []
    resp = ec2.describe_addresses()
    for addr in resp.get("Addresses", []):
        if "AssociationId" not in addr:
            findings.append({
                "allocation_id": addr.get("AllocationId", "-"),
                "public_ip": addr.get("PublicIp", "-"),
                "name": get_tag_name(addr.get("Tags")),
                "est_monthly_usd": EIP_MONTHLY_RATE,
            })
    return findings


def audit_stale_snapshots(ec2, older_than_days: int) -> list[dict]:
    # Collect snapshot IDs actively backing custom AMIs to avoid false positives
    ami_snapshot_ids = set()
    images = ec2.describe_images(Owners=["self"]).get("Images", [])
    for img in images:
        for bdm in img.get("BlockDeviceMappings", []):
            ebs = bdm.get("Ebs")
            if ebs and ebs.get("SnapshotId"):
                ami_snapshot_ids.add(ebs["SnapshotId"])

    cutoff = datetime.now(timezone.utc) - timedelta(days=older_than_days)
    findings = []
    paginator = ec2.get_paginator("describe_snapshots")
    for page in paginator.paginate(OwnerIds=["self"]):
        for snap in page.get("Snapshots", []):
            snap_id = snap["SnapshotId"]
            start_time = snap["StartTime"]
            if start_time < cutoff and snap_id not in ami_snapshot_ids:
                size_gb = snap.get("VolumeSize", 0)
                age_days = (datetime.now(timezone.utc) - start_time).days
                findings.append({
                    "snapshot_id": snap_id,
                    "volume_id": snap.get("VolumeId", "-"),
                    "name": get_tag_name(snap.get("Tags")),
                    "size_gb": size_gb,
                    "age_days": age_days,
                    "est_max_monthly_usd": round(size_gb * SNAPSHOT_MONTHLY_RATE, 2),
                })
    return findings


def audit_stopped_instances(ec2) -> list[dict]:
    findings = []
    paginator = ec2.get_paginator("describe_instances")
    for page in paginator.paginate(
        Filters=[{"Name": "instance-state-name", "Values": ["stopped"]}]
    ):
        for res in page.get("Reservations", []):
            for inst in res.get("Instances", []):
                findings.append({
                    "instance_id": inst["InstanceId"],
                    "name": get_tag_name(inst.get("Tags")),
                    "instance_type": inst.get("InstanceType", "-"),
                    "az": inst.get("Placement", {}).get("AvailabilityZone", "-"),
                    "attached_volumes": len(inst.get("BlockDeviceMappings", [])),
                })
    return findings


def render_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        f"# AWS Cost & Hygiene Audit Report (`{report['region']}`)",
        "",
        f"- **AWS Account:** `{report['account_id']}`",
        f"- **Generated (UTC):** {report['generated_at']}",
        f"- **Snapshot Age Threshold:** > {report['snapshot_threshold_days']} days",
        "",
        "## Executive Savings Summary",
        "| Finding Category | Count | Est. Monthly Waste (USD) |",
        "| :--- | :---: | :---: |",
        f"| Unattached EBS Volumes | {s['unattached_volumes_count']} | ${s['unattached_volumes_usd']:.2f} |",
        f"| Unassociated Elastic IPs | {s['unassociated_eips_count']} | ${s['unassociated_eips_usd']:.2f} |",
        f"| Stale EBS Snapshots (Upper Bound) | {s['stale_snapshots_count']} | ${s['stale_snapshots_usd']:.2f} |",
        f"| Stopped EC2 Instances (Review Storage) | {s['stopped_instances_count']} | Review Attached EBS |",
        f"| **Total Estimated Monthly Waste** | **{s['total_findings']}** | **${s['total_est_monthly_usd']:.2f} / mo** |",
        "",
    ]

    if report["unattached_volumes"]:
        lines += [
            "## 1. Unattached EBS Volumes",
            "| Volume ID | Name | Type | Size (GB) | AZ | Created | Est. Monthly (USD) |",
            "| :--- | :--- | :--- | :---: | :--- | :--- | :---: |",
        ]
        for v in report["unattached_volumes"]:
            lines.append(
                f"| `{v['volume_id']}` | {v['name']} | {v['type']} | {v['size_gb']} | {v['az']} | {v['created']} | ${v['est_monthly_usd']:.2f} |"
            )
        lines.append("")

    if report["unassociated_eips"]:
        lines += [
            "## 2. Unassociated Elastic IPs",
            "| Allocation ID | Public IP | Name | Est. Monthly (USD) |",
            "| :--- | :--- | :--- | :---: |",
        ]
        for e in report["unassociated_eips"]:
            lines.append(
                f"| `{e['allocation_id']}` | `{e['public_ip']}` | {e['name']} | ${e['est_monthly_usd']:.2f} |"
            )
        lines.append("")

    if report["stale_snapshots"]:
        lines += [
            "## 3. Stale EBS Snapshots (Not Backing Active AMIs)",
            "| Snapshot ID | Source Volume | Name | Volume Size (GB) | Age (Days) | Est. Max Monthly (USD) |",
            "| :--- | :--- | :--- | :---: | :---: | :---: |",
        ]
        for sn in report["stale_snapshots"]:
            lines.append(
                f"| `{sn['snapshot_id']}` | `{sn['volume_id']}` | {sn['name']} | {sn['size_gb']} | {sn['age_days']} | ${sn['est_max_monthly_usd']:.2f} |"
            )
        lines.append("")

    if report["stopped_instances"]:
        lines += [
            "## 4. Stopped EC2 Instances",
            "| Instance ID | Name | Type | AZ | Attached Volumes |",
            "| :--- | :--- | :--- | :--- | :---: |",
        ]
        for i in report["stopped_instances"]:
            lines.append(
                f"| `{i['instance_id']}` | {i['name']} | {i['instance_type']} | {i['az']} | {i['attached_volumes']} |"
            )
        lines.append("")

    if s["total_findings"] == 0:
        lines.append("> **Result:** Zero orphaned EBS volumes, idle Elastic IPs, stale snapshots, or stopped instances detected in this region.")

    return "\n".join(lines)


def render_ai_brief(report: dict) -> str:
    s = report["summary"]
    annual_savings = s["total_est_monthly_usd"] * 12
    return (
        "\n--- EXECUTIVE CLIENT BRIEF (READY FOR CTO / UPWORK PROPOSAL) ---\n"
        f"During a non-invasive, read-only audit of AWS account {report['account_id']} ({report['region']}), "
        f"I identified {s['total_findings']} underutilized or orphaned infrastructure items costing approximately "
        f"${s['total_est_monthly_usd']:.2f}/month (~${annual_savings:.2f}/year):\n"
        f"- {s['unattached_volumes_count']} unattached EBS volumes (${s['unattached_volumes_usd']:.2f}/mo)\n"
        f"- {s['unassociated_eips_count']} idle Elastic IPv4 addresses (${s['unassociated_eips_usd']:.2f}/mo)\n"
        f"- {s['stale_snapshots_count']} unreferenced snapshots older than {report['snapshot_threshold_days']} days (up to ${s['stale_snapshots_usd']:.2f}/mo)\n"
        f"- {s['stopped_instances_count']} stopped EC2 instances still incurring attached EBS storage charges\n\n"
        "Recommended Next Step: Snapshot/tag any questionable volumes for a 7-day quarantine window, "
        "release unassociated Elastic IPs immediately, and implement automated AWS Backup lifecycle policies.\n"
    )


def main():
    parser = argparse.ArgumentParser(description="Read-Only AWS Cost & Hygiene Audit CLI")
    parser.add_argument("--region", default="ap-south-1", help="AWS region to scan (default: ap-south-1)")
    parser.add_argument("--snapshot-days", type=int, default=90, help="Flag snapshots older than N days (default: 90)")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown", help="Output format")
    parser.add_argument("--output", help="Optional file path to save the report (e.g., reports/audit.md)")
    parser.add_argument("--ai-brief", action="store_true", help="Append a client-ready executive summary brief")
    args = parser.parse_args()

    try:
        session = boto3.Session(region_name=args.region)
        account_id = session.client("sts").get_caller_identity()["Account"]
        ec2 = session.client("ec2")

        volumes = audit_unattached_volumes(ec2)
        eips = audit_unassociated_eips(ec2)
        snapshots = audit_stale_snapshots(ec2, args.snapshot_days)
        stopped = audit_stopped_instances(ec2)

    except NoCredentialsError:
        print("Error: AWS credentials not configured. Run 'aws configure' first.", file=sys.stderr)
        sys.exit(1)
    except ClientError as exc:
        print(f"AWS API Error: {exc}", file=sys.stderr)
        sys.exit(1)

    vol_usd = round(sum(v["est_monthly_usd"] for v in volumes), 2)
    eip_usd = round(sum(e["est_monthly_usd"] for e in eips), 2)
    snap_usd = round(sum(sn["est_max_monthly_usd"] for sn in snapshots), 2)
    total_usd = round(vol_usd + eip_usd + snap_usd, 2)
    total_count = len(volumes) + len(eips) + len(snapshots) + len(stopped)

    report = {
        "account_id": account_id,
        "region": args.region,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "snapshot_threshold_days": args.snapshot_days,
        "summary": {
            "unattached_volumes_count": len(volumes),
            "unattached_volumes_usd": vol_usd,
            "unassociated_eips_count": len(eips),
            "unassociated_eips_usd": eip_usd,
            "stale_snapshots_count": len(snapshots),
            "stale_snapshots_usd": snap_usd,
            "stopped_instances_count": len(stopped),
            "total_findings": total_count,
            "total_est_monthly_usd": total_usd,
        },
        "unattached_volumes": volumes,
        "unassociated_eips": eips,
        "stale_snapshots": snapshots,
        "stopped_instances": stopped,
    }

    output_text = (
        json.dumps(report, indent=2)
        if args.format == "json"
        else render_markdown(report)
    )

    if args.ai_brief:
        output_text += "\n" + render_ai_brief(report)

    if args.output:
        import os
        os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output_text + "\n")
        print(f"Audit report saved to {args.output}")
    else:
        print(output_text)


if __name__ == "__main__":
    main()
