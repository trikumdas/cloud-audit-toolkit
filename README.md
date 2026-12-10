# Cloud Audit & Reliability Toolkit (Python / Boto3)

[![Python Audit Toolkit CI](https://github.com/trikumdas/cloud-audit-toolkit/actions/workflows/python-ci.yml/badge.svg)](https://github.com/trikumdas/cloud-audit-toolkit/actions/workflows/python-ci.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![AWS Boto3](https://img.shields.io/badge/AWS-Boto3-FF9900?logo=amazonwebservices&logoColor=white)
![Safety Mode](https://img.shields.io/badge/Mode-Read--Only%20Safe-2EA043)

Lightweight, strictly **read-only** operational CLI scripts for auditing AWS infrastructure waste and monitoring HTTPS/SSL certificate health—designed for fast client discovery audits without modifying live resources.

## Tools Included

### 1. AWS Cost & Hygiene Audit CLI (`aws_cost_audit.py`)
Scans an AWS region using read-only EC2/STS APIs (`iam-readonly-policy.json`) to uncover silent monthly cloud spend:
- **Unattached EBS Volumes:** Calculates monthly storage waste by volume type (`gp3`, `gp2`, `io1/io2`, etc.).
- **Unassociated Elastic IPs:** Flags idle IPv4 addresses incurring hourly charges.
- **Stale EBS Snapshots:** Cross-references active custom AMIs before flagging snapshots older than a configurable threshold.
- **Stopped EC2 Instances:** Highlights stopped compute nodes still incurring attached EBS volume charges.

```bash
python3 aws_cost_audit.py --region ap-south-1 --ai-brief
