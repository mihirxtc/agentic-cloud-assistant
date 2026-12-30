"""Deterministic remediation playbooks and target-specific post-fix verification (Phase 3.2).

Playbooks generate policy-compliant Terraform HCL or direct AWS API proposals
without relying on LLM syntax generation, and always flow through the existing
Step 6-8 review-bound approval digest, target lock, and runner policy pipeline.
"""
from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
from typing import Any

from botocore.exceptions import ClientError

from runner.policy import policy_config, validate_source
from services import aws_scanner as scanner
from services.aws_connection import get_connection, require_record_connection
from services.security_analyzer import (
    check_cloudtrail_management_events,
    check_cloudtrail_multi_region,
    check_default_vpc,
    check_ebs_volumes_unencrypted,
    check_eks_audit_logging_disabled,
    check_eks_public_endpoint_unrestricted,
    check_eks_secrets_not_encrypted,
    check_guardduty_not_enabled,
    check_iam_access_keys_stale,
    check_iam_password_policy,
    check_iam_root_no_mfa,
    check_iam_user_no_mfa,
    check_kms_key_rotation_disabled,
    check_lambda_execution_role_overprivileged,
    check_lambda_function_url_public,
    check_lambda_public_policy,
    check_lambda_runtime_deprecated,
    check_rdp_port_open,
    check_rds_cluster_snapshots_public,
    check_rds_instances_public,
    check_rds_snapshots_public,
    check_s3_bucket_public,
    check_s3_bucket_unencrypted,
    check_s3_bucket_versioning_disabled,
    check_secrets_manager_rotation_disabled,
    check_ssh_port_open,
    check_unrestricted_traffic,
)
from services.storage import get_execution_store

BACKEND_DIR = Path(__file__).resolve().parent.parent
DEFAULT_RUNNER_CONFIG = BACKEND_DIR / "runner" / "config.json"

BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")
SG_ID_RE = re.compile(r"^sg-[A-Za-z0-9_-]{1,64}$")
VPC_ID_RE = re.compile(r"^vpc-[A-Za-z0-9_-]{1,64}$")
KMS_KEY_ID_RE = re.compile(r"^[A-Za-z0-9:_-]{8,128}$")
SNAPSHOT_ID_RE = re.compile(r"^[A-Za-z0-9:_-]{1,255}$")
LAMBDA_NAME_RE = re.compile(r"^[A-Za-z0-9:_-]{1,140}$")
EKS_CLUSTER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")
IAM_KEY_TARGET_RE = re.compile(r"^[A-Za-z0-9_+=,.@-]{1,64}/[A-Za-z0-9]{12,128}(?:\.\.\.)?$")
PREFIX_RE = re.compile(r"^[a-z][a-z0-9-]{1,24}$")

_SG_PORT_TO_RULE = {
    22: "SSH_PORT_OPEN",
    3389: "RDP_PORT_OPEN",
    -1: "UNRESTRICTED_ALL_TRAFFIC",
}
_SG_RULE_TO_PORT = {
    "SSH_PORT_OPEN": 22,
    "RDP_PORT_OPEN": 3389,
    "UNRESTRICTED_ALL_TRAFFIC": -1,
}

PLAYBOOKS: dict[str, dict[str, Any]] = {
    "sg_revoke_public_ingress": {
        "playbook_id": "sg_revoke_public_ingress",
        "title": "Revoke public security group ingress",
        "mode": "direct_api",
        "action_type": "sg_revoke",
        "rules": ["SSH_PORT_OPEN", "RDP_PORT_OPEN", "UNRESTRICTED_ALL_TRAFFIC"],
        "resource_type": "EC2_SECURITY_GROUP",
        "description": "Revoke exact world-open (0.0.0.0/0 and ::/0) ingress rules matching the exposed port/protocol while preserving private CIDR rules.",
        "required_params": ["resource_id", "port", "scan_id"],
        "optional_params": [],
    },
    "sg_restrict_to_admin_cidrs": {
        "playbook_id": "sg_restrict_to_admin_cidrs",
        "title": "Restrict SSH/RDP ingress to admin CIDRs",
        "mode": "direct_api",
        "action_type": "sg_restrict",
        "rules": ["SSH_PORT_OPEN", "RDP_PORT_OPEN"],
        "resource_type": "EC2_SECURITY_GROUP",
        "description": "Revoke world-open (0.0.0.0/0 and ::/0) SSH/RDP rules and authorize explicit non-public admin CIDRs.",
        "required_params": ["resource_id", "port", "scan_id"],
        "optional_params": ["admin_cidrs"],
    },
    "s3_harden_bucket": {
        "playbook_id": "s3_harden_bucket",
        "title": "Harden S3 bucket (Public Access Block + AES256 + Versioning)",
        "mode": "terraform",
        "action_type": "terraform_apply",
        "rules": ["S3_BUCKET_PUBLIC", "S3_BUCKET_UNENCRYPTED", "S3_BUCKET_VERSIONING_DISABLED"],
        "resource_type": "S3_BUCKET",
        "description": "Generate policy-compliant Terraform HCL enforcing all four S3 Public Access Block flags, AES256 default encryption, and bucket versioning.",
        "required_params": ["resource_id"],
        "optional_params": [],
    },
    "vpc_create_private_network": {
        "playbook_id": "vpc_create_private_network",
        "title": "Create private RFC1918 VPC with two private subnets",
        "mode": "terraform",
        "action_type": "terraform_apply",
        "rules": ["DEFAULT_VPC_IN_USE"],
        "resource_type": "VPC",
        "description": "Generate policy-compliant Terraform HCL creating a dedicated private RFC1918 VPC and two private subnets (map_public_ip_on_launch = false) to migrate workloads off the default VPC.",
        "required_params": [],
        "optional_params": ["cidr_block", "name_prefix"],
    },
    "sg_create_restricted_terraform": {
        "playbook_id": "sg_create_restricted_terraform",
        "title": "Create restricted replacement security group (Terraform)",
        "mode": "terraform",
        "action_type": "terraform_apply",
        "rules": ["SSH_PORT_OPEN", "RDP_PORT_OPEN", "UNRESTRICTED_ALL_TRAFFIC"],
        "resource_type": "EC2_SECURITY_GROUP",
        "description": "Generate policy-compliant Terraform HCL creating a replacement security group in an authorized VPC with explicit TCP ingress restricted to approved admin CIDRs.",
        "required_params": ["vpc_id", "port"],
        "optional_params": ["admin_cidrs", "name_prefix"],
    },
    "kms_enable_key_rotation": {
        "playbook_id": "kms_enable_key_rotation",
        "title": "Enable automatic annual KMS key rotation",
        "mode": "direct_api",
        "action_type": "kms_enable_rotation",
        "rules": ["KMS_KEY_ROTATION_DISABLED"],
        "resource_type": "KMS_KEY",
        "description": "Enable automatic annual rotation (kms:EnableKeyRotation) on an enabled customer-managed symmetric KMS key.",
        "required_params": ["resource_id", "scan_id"],
        "optional_params": [],
    },
    "ebs_enable_default_encryption": {
        "playbook_id": "ebs_enable_default_encryption",
        "title": "Enable regional EBS encryption by default",
        "mode": "direct_api",
        "action_type": "ebs_default_encryption",
        "rules": ["EBS_VOLUME_UNENCRYPTED"],
        "resource_type": "EBS_VOLUME",
        "description": "Enable regional EBS encryption by default (ec2:EnableEbsEncryptionByDefault) so all newly created volumes and snapshot copies are encrypted automatically (existing volumes still require snapshot-copy migration).",
        "required_params": ["scan_id"],
        "optional_params": ["resource_id"],
    },
    "rds_create_private_network": {
        "playbook_id": "rds_create_private_network",
        "title": "Create private VPC, DB subnet group & restricted SG for RDS migration (Terraform)",
        "mode": "terraform",
        "action_type": "terraform_apply",
        "rules": ["RDS_INSTANCE_PUBLIC"],
        "resource_type": "RDS_INSTANCE",
        "description": "Generate policy-compliant Terraform HCL provisioning a private RFC1918 VPC, two private subnets (map_public_ip_on_launch = false), an aws_db_subnet_group, and a private-CIDR database security group for migrating a public RDS instance.",
        "required_params": [],
        "optional_params": ["cidr_block", "name_prefix", "port"],
    },
    "rds_make_snapshot_private": {
        "playbook_id": "rds_make_snapshot_private",
        "title": "Remove public 'all' restore permission from RDS/Aurora snapshot",
        "mode": "direct_api",
        "action_type": "rds_snapshot_private",
        "rules": ["RDS_SNAPSHOT_PUBLIC", "RDS_CLUSTER_SNAPSHOT_PUBLIC"],
        "resource_type": "RDS_SNAPSHOT",
        "description": "Remove the public 'all' restore attribute from a manual RDS DB snapshot or Aurora DB cluster snapshot while preserving explicit private cross-account shares.",
        "required_params": ["resource_id", "scan_id"],
        "optional_params": ["snapshot_type"],
    },
    "lambda_revoke_public_policy": {
        "playbook_id": "lambda_revoke_public_policy",
        "title": "Revoke public wildcard Lambda resource-policy statement(s)",
        "mode": "direct_api",
        "action_type": "lambda_revoke_public",
        "rules": ["LAMBDA_PUBLIC_POLICY"],
        "resource_type": "LAMBDA_FUNCTION",
        "description": "Remove reviewed unrestricted wildcard Principal '*' statements from a Lambda function resource policy via lambda:RemovePermission (requires explicit Sid and live RevisionId drift check).",
        "required_params": ["resource_id", "scan_id"],
        "optional_params": [],
    },
    "eks_restrict_public_endpoint": {
        "playbook_id": "eks_restrict_public_endpoint",
        "title": "Restrict EKS public Kubernetes API endpoint to admin CIDRs",
        "mode": "direct_api",
        "action_type": "eks_restrict_endpoint",
        "rules": ["EKS_PUBLIC_ENDPOINT_UNRESTRICTED"],
        "resource_type": "EKS_CLUSTER",
        "description": "Narrow an active EKS cluster's publicAccessCidrs from 0.0.0.0/0 to explicitly approved IPv4 admin CIDRs while preserving endpointPrivateAccess.",
        "required_params": ["resource_id", "scan_id"],
        "optional_params": ["admin_cidrs"],
    },
    "iam_enforce_password_policy": {
        "playbook_id": "iam_enforce_password_policy",
        "title": "Enforce CIS baseline IAM account password policy",
        "mode": "direct_api",
        "action_type": "iam_password_policy",
        "rules": ["IAM_PASSWORD_POLICY_WEAK"],
        "resource_type": "IAM_ACCOUNT",
        "description": "Update the IAM account password policy to require at least 14 characters, uppercase, lowercase, numbers, symbols, 24-password reuse prevention, and <=90-day rotation.",
        "required_params": ["scan_id"],
        "optional_params": ["resource_id"],
    },
    "iam_deactivate_stale_key": {
        "playbook_id": "iam_deactivate_stale_key",
        "title": "Deactivate stale IAM access key (reversible)",
        "mode": "direct_api",
        "action_type": "iam_deactivate_key",
        "rules": ["IAM_ACCESS_KEY_STALE"],
        "resource_type": "IAM_ACCESS_KEY",
        "description": "Reversibly set an active IAM access key unused for 90+ days to Inactive (iam:UpdateAccessKey) after live staleness verification without deleting the key.",
        "required_params": ["resource_id", "scan_id"],
        "optional_params": [],
    },
}


def load_server_resource_policy(config_path: Path | None = None) -> dict[str, Any]:
    """Load and validate server runner resource_policy without exposing secrets."""
    raw_path = config_path
    if raw_path is None:
        env_path = (os.getenv("ACA_RUNNER_CONFIG") or "").strip()
        raw_path = Path(env_path) if env_path else DEFAULT_RUNNER_CONFIG
    if not raw_path.is_file():
        return policy_config({})
    data = json.loads(raw_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Invalid runner configuration format")
    return policy_config(data.get("resource_policy") or {})


def validate_admin_cidrs(
    cidrs: list[str] | None,
    *,
    server_policy: dict[str, Any] | None = None,
) -> list[str]:
    """Validate explicit non-world-open CIDRs against server resource_policy.admin_cidrs."""
    policy = policy_config(server_policy) if server_policy is not None else load_server_resource_policy()
    configured = [ipaddress.ip_network(item, strict=False) for item in policy.get("admin_cidrs", [])]

    raw_list = cidrs if cidrs else list(policy.get("admin_cidrs", []))
    if not isinstance(raw_list, list) or not raw_list:
        raise ValueError(
            "No admin CIDRs were supplied or configured in runner resource_policy.admin_cidrs; "
            "configure admin_cidrs or use sg_revoke_public_ingress."
        )

    normalized: list[str] = []
    seen: set[str] = set()
    for item in raw_list:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("Each admin CIDR must be a non-empty CIDR string")
        try:
            network = ipaddress.ip_network(item.strip(), strict=False)
        except ValueError:
            raise ValueError(f"Invalid CIDR network: {item}") from None
        if network.prefixlen == 0:
            raise ValueError("World-open administrative access (0.0.0.0/0 or ::/0) is not permitted")
        if configured and not any(
            network.version == allowed.version and network.subnet_of(allowed)
            for allowed in configured
        ):
            raise ValueError(
                f"CIDR {network.with_prefixlen} is outside server-approved resource_policy.admin_cidrs"
            )
        text = network.with_prefixlen
        if text not in seen:
            seen.add(text)
            normalized.append(text)
    if len(normalized) > 8:
        raise ValueError("At most 8 admin CIDRs may be authorized in a single playbook")
    return normalized


def resolve_eks_admin_cidrs(
    cidrs: list[str] | None,
    *,
    server_policy: dict[str, Any] | None = None,
) -> list[str]:
    """Resolve IPv4 admin CIDRs for EKS publicAccessCidrs.

    Explicit caller-supplied CIDRs must be IPv4-only. When the caller omits
    admin_cidrs, fall back to server resource_policy.admin_cidrs and keep only
    IPv4 entries so mixed IPv4/IPv6 policy does not block the EKS playbook.
    """
    explicit = bool(cidrs)
    validated = validate_admin_cidrs(cidrs, server_policy=server_policy)
    ipv4_cidrs = [c for c in validated if ipaddress.ip_network(c).version == 4]
    if explicit:
        if not ipv4_cidrs or len(ipv4_cidrs) != len(validated):
            raise ValueError("EKS publicAccessCidrs requires explicit non-world-open IPv4 admin CIDRs only")
        return ipv4_cidrs
    if not ipv4_cidrs:
        raise ValueError(
            "EKS publicAccessCidrs requires at least one IPv4 admin CIDR in runner resource_policy.admin_cidrs"
        )
    return ipv4_cidrs


def list_playbooks(rule: str = "", *, policy: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Return deterministic remediation playbook metadata, optionally filtered by rule."""
    effective_policy = policy_config(policy) if policy is not None else load_server_resource_policy()
    filter_rule = (rule or "").strip().upper()
    items = []
    for entry in PLAYBOOKS.values():
        if filter_rule and filter_rule not in entry["rules"]:
            continue
        items.append({
            **entry,
            "server_admin_cidrs_configured": bool(effective_policy.get("admin_cidrs")),
            "authorized_s3_targets_count": len(effective_policy.get("authorized_targets", {}).get("aws_s3_bucket", [])),
        })
    return items


def _validate_region(region: str) -> str:
    clean = (region or "").strip()
    if not REGION_RE.fullmatch(clean):
        raise ValueError("A valid AWS region is required for deterministic playbook rendering")
    return clean


def _render_s3_harden_hcl(bucket_name: str, region: str) -> str:
    return (
        f'provider "aws" {{\n'
        f'  region = "{region}"\n'
        f'}}\n\n'
        f'resource "aws_s3_bucket_public_access_block" "remediated_bucket" {{\n'
        f'  bucket                  = "{bucket_name}"\n'
        f'  block_public_acls       = true\n'
        f'  ignore_public_acls      = true\n'
        f'  block_public_policy     = true\n'
        f'  restrict_public_buckets = true\n'
        f'}}\n\n'
        f'resource "aws_s3_bucket_versioning" "remediated_bucket" {{\n'
        f'  bucket = "{bucket_name}"\n'
        f'  versioning_configuration {{\n'
        f'    status = "Enabled"\n'
        f'  }}\n'
        f'}}\n\n'
        f'resource "aws_s3_bucket_server_side_encryption_configuration" "remediated_bucket" {{\n'
        f'  bucket = "{bucket_name}"\n'
        f'  rule {{\n'
        f'    apply_server_side_encryption_by_default {{\n'
        f'      sse_algorithm = "AES256"\n'
        f'    }}\n'
        f'  }}\n'
        f'}}\n'
    )


def _render_private_vpc_hcl(region: str, cidr_block: str, name_prefix: str) -> str:
    network = ipaddress.ip_network(cidr_block, strict=True)
    private_ranges = (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
    )
    if network.version != 4 or not 16 <= network.prefixlen <= 24 or not any(network.subnet_of(p) for p in private_ranges):
        raise ValueError("VPC cidr_block must be an RFC1918 IPv4 network between /16 and /24")
    subnet_prefix = max(24, network.prefixlen + 1)
    if subnet_prefix > 28:
        raise ValueError("VPC cidr_block is too narrow to derive two /24-/28 private subnets")
    subnets = list(network.subnets(new_prefix=subnet_prefix))
    if len(subnets) < 2:
        raise ValueError("VPC cidr_block must allow at least two private subnets")
    subnet_a, subnet_b = subnets[0].with_prefixlen, subnets[1].with_prefixlen
    az_a, az_b = f"{region}a", f"{region}b"
    return (
        f'provider "aws" {{\n'
        f'  region = "{region}"\n'
        f'}}\n\n'
        f'resource "aws_vpc" "private_replacement" {{\n'
        f'  cidr_block           = "{network.with_prefixlen}"\n'
        f'  enable_dns_support   = true\n'
        f'  enable_dns_hostnames = true\n'
        f'  tags = {{\n'
        f'    Name = "{name_prefix}-vpc"\n'
        f'  }}\n'
        f'}}\n\n'
        f'resource "aws_subnet" "private_a" {{\n'
        f'  vpc_id                  = aws_vpc.private_replacement.id\n'
        f'  cidr_block              = "{subnet_a}"\n'
        f'  availability_zone       = "{az_a}"\n'
        f'  map_public_ip_on_launch = false\n'
        f'  tags = {{\n'
        f'    Name = "{name_prefix}-private-a"\n'
        f'  }}\n'
        f'}}\n\n'
        f'resource "aws_subnet" "private_b" {{\n'
        f'  vpc_id                  = aws_vpc.private_replacement.id\n'
        f'  cidr_block              = "{subnet_b}"\n'
        f'  availability_zone       = "{az_b}"\n'
        f'  map_public_ip_on_launch = false\n'
        f'  tags = {{\n'
        f'    Name = "{name_prefix}-private-b"\n'
        f'  }}\n'
        f'}}\n'
    )


def _render_restricted_sg_hcl(region: str, vpc_id: str, port: int, admin_cidrs: list[str], name_prefix: str) -> str:
    ipv4 = [c for c in admin_cidrs if ipaddress.ip_network(c).version == 4]
    ipv6 = [c for c in admin_cidrs if ipaddress.ip_network(c).version == 6]
    cidr_lines = []
    if ipv4:
        formatted = ", ".join(f'"{c}"' for c in ipv4)
        cidr_lines.append(f"    cidr_blocks      = [{formatted}]")
    if ipv6:
        formatted = ", ".join(f'"{c}"' for c in ipv6)
        cidr_lines.append(f"    ipv6_cidr_blocks = [{formatted}]")
    cidr_block_str = "\n".join(cidr_lines)
    return (
        f'provider "aws" {{\n'
        f'  region = "{region}"\n'
        f'}}\n\n'
        f'resource "aws_security_group" "restricted_replacement" {{\n'
        f'  name        = "{name_prefix}-sg-p{port}"\n'
        f'  description = "Restricted security group replacing world-open ingress on TCP port {port}"\n'
        f'  vpc_id      = "{vpc_id}"\n\n'
        f'  ingress {{\n'
        f'    from_port        = {port}\n'
        f'    to_port          = {port}\n'
        f'    protocol         = "tcp"\n'
        f'{cidr_block_str}\n'
        f'  }}\n\n'
        f'  egress {{\n'
        f'    from_port   = 443\n'
        f'    to_port     = 443\n'
        f'    protocol    = "tcp"\n'
        f'    cidr_blocks = ["0.0.0.0/0"]\n'
        f'  }}\n\n'
        f'  tags = {{\n'
        f'    Name = "{name_prefix}-sg-p{port}"\n'
        f'  }}\n'
        f'}}\n'
    )


def _render_rds_private_network_hcl(region: str, cidr_block: str, name_prefix: str, db_port: int) -> str:
    network = ipaddress.ip_network(cidr_block, strict=True)
    private_ranges = (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
    )
    if network.version != 4 or not 16 <= network.prefixlen <= 24 or not any(network.subnet_of(p) for p in private_ranges):
        raise ValueError("RDS private VPC cidr_block must be an RFC1918 IPv4 network between /16 and /24")
    subnet_prefix = max(24, network.prefixlen + 1)
    if subnet_prefix > 28:
        raise ValueError("RDS private VPC cidr_block is too narrow to derive two /24-/28 private subnets")
    subnets = list(network.subnets(new_prefix=subnet_prefix))
    if len(subnets) < 2:
        raise ValueError("RDS private VPC cidr_block must allow at least two private subnets")
    subnet_a, subnet_b = subnets[0].with_prefixlen, subnets[1].with_prefixlen
    az_a, az_b = f"{region}a", f"{region}b"
    vpc_cidr = network.with_prefixlen
    return (
        f'provider "aws" {{\n'
        f'  region = "{region}"\n'
        f'}}\n\n'
        f'resource "aws_vpc" "rds_private" {{\n'
        f'  cidr_block           = "{vpc_cidr}"\n'
        f'  enable_dns_support   = true\n'
        f'  enable_dns_hostnames = true\n'
        f'  tags = {{\n'
        f'    Name = "{name_prefix}-rds-vpc"\n'
        f'  }}\n'
        f'}}\n\n'
        f'resource "aws_subnet" "rds_private_a" {{\n'
        f'  vpc_id                  = aws_vpc.rds_private.id\n'
        f'  cidr_block              = "{subnet_a}"\n'
        f'  availability_zone       = "{az_a}"\n'
        f'  map_public_ip_on_launch = false\n'
        f'  tags = {{\n'
        f'    Name = "{name_prefix}-rds-private-a"\n'
        f'  }}\n'
        f'}}\n\n'
        f'resource "aws_subnet" "rds_private_b" {{\n'
        f'  vpc_id                  = aws_vpc.rds_private.id\n'
        f'  cidr_block              = "{subnet_b}"\n'
        f'  availability_zone       = "{az_b}"\n'
        f'  map_public_ip_on_launch = false\n'
        f'  tags = {{\n'
        f'    Name = "{name_prefix}-rds-private-b"\n'
        f'  }}\n'
        f'}}\n\n'
        f'resource "aws_db_subnet_group" "rds_private" {{\n'
        f'  name        = "{name_prefix}-rds-private"\n'
        f'  description = "Private DB subnet group for migrating public RDS instances"\n'
        f'  subnet_ids  = [aws_subnet.rds_private_a.id, aws_subnet.rds_private_b.id]\n'
        f'  tags = {{\n'
        f'    Name = "{name_prefix}-rds-private"\n'
        f'  }}\n'
        f'}}\n\n'
        f'resource "aws_security_group" "rds_private" {{\n'
        f'  name        = "{name_prefix}-rds-private-sg"\n'
        f'  description = "Private VPC-only database security group on TCP port {db_port}"\n'
        f'  vpc_id      = aws_vpc.rds_private.id\n\n'
        f'  ingress {{\n'
        f'    from_port   = {db_port}\n'
        f'    to_port     = {db_port}\n'
        f'    protocol    = "tcp"\n'
        f'    cidr_blocks = ["{vpc_cidr}"]\n'
        f'  }}\n\n'
        f'  egress {{\n'
        f'    from_port   = 443\n'
        f'    to_port     = 443\n'
        f'    protocol    = "tcp"\n'
        f'    cidr_blocks = ["{vpc_cidr}"]\n'
        f'  }}\n\n'
        f'  tags = {{\n'
        f'    Name = "{name_prefix}-rds-private-sg"\n'
        f'  }}\n'
        f'}}\n'
    )


def render_playbook(
    playbook_id: str,
    *,
    resource_id: str = "",
    region: str = "",
    identity: dict[str, Any] | None = None,
    port: int | None = None,
    admin_cidrs: list[str] | None = None,
    vpc_id: str = "",
    cidr_block: str = "",
    name_prefix: str = "",
    rule: str = "",
    snapshot_type: str = "",
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Deterministically build and policy-validate a remediation playbook payload."""
    pid = (playbook_id or "").strip()
    if pid not in PLAYBOOKS:
        raise ValueError(f"Unknown remediation playbook: {pid or '(empty)'}")
    meta = PLAYBOOKS[pid]
    effective_policy = policy_config(policy) if policy is not None else load_server_resource_policy()
    resolved_region = (region or (identity or {}).get("region") or "").strip()

    if pid == "sg_revoke_public_ingress":
        sg_id = (resource_id or "").strip()
        if not SG_ID_RE.fullmatch(sg_id):
            raise ValueError("resource_id must be a valid security group ID (sg-...)")
        if port not in (22, 3389, -1):
            raise ValueError("port must be 22, 3389, or -1 for sg_revoke_public_ingress")
        return {
            "playbook_id": pid,
            "mode": "direct_api",
            "action_type": "sg_revoke",
            "resource_id": sg_id,
            "resource_type": "EC2_SECURITY_GROUP",
            "rule": _SG_PORT_TO_RULE[port],
            "description": f"Revoke public ingress on {sg_id} (port {port})",
            "hcl": None,
            "parameters": {"sg_id": sg_id, "port": port},
            "policy_requirements": [],
        }

    if pid == "sg_restrict_to_admin_cidrs":
        sg_id = (resource_id or "").strip()
        if not SG_ID_RE.fullmatch(sg_id):
            raise ValueError("resource_id must be a valid security group ID (sg-...)")
        if port not in (22, 3389):
            raise ValueError("sg_restrict_to_admin_cidrs supports SSH (22) or RDP (3389) only")
        validated_cidrs = validate_admin_cidrs(admin_cidrs, server_policy=effective_policy)
        return {
            "playbook_id": pid,
            "mode": "direct_api",
            "action_type": "sg_restrict",
            "resource_id": sg_id,
            "resource_type": "EC2_SECURITY_GROUP",
            "rule": _SG_PORT_TO_RULE[port],
            "description": f"Restrict public ingress on {sg_id} (port {port}) to {', '.join(validated_cidrs)}",
            "hcl": None,
            "parameters": {"sg_id": sg_id, "port": port, "admin_cidrs": validated_cidrs},
            "policy_requirements": [],
        }

    if pid == "s3_harden_bucket":
        bucket_name = (resource_id or "").strip()
        if not BUCKET_RE.fullmatch(bucket_name):
            raise ValueError("resource_id must be a valid S3 bucket name")
        clean_region = _validate_region(resolved_region)
        hcl = _render_s3_harden_hcl(bucket_name, clean_region)
        validate_source(hcl, identity, policy=effective_policy)
        authorized = bucket_name in effective_policy.get("authorized_targets", {}).get("aws_s3_bucket", [])
        requirements = [] if authorized else [
            f"Add '{bucket_name}' to runner config resource_policy.authorized_targets.aws_s3_bucket before planning against the isolated runner."
        ]
        return {
            "playbook_id": pid,
            "mode": "terraform",
            "action_type": "terraform_apply",
            "resource_id": bucket_name,
            "resource_type": "S3_BUCKET",
            "rule": "S3_BUCKET_PUBLIC",
            "description": f"Harden S3 bucket {bucket_name} with Public Access Block, AES256 encryption, and versioning",
            "hcl": hcl,
            "parameters": {"bucket_name": bucket_name, "region": clean_region},
            "authorized_target_configured": authorized,
            "policy_requirements": requirements,
        }

    if pid == "vpc_create_private_network":
        clean_region = _validate_region(resolved_region)
        clean_cidr = (cidr_block or "10.42.0.0/16").strip()
        clean_prefix = (name_prefix or "aca-private").strip().lower()
        if not PREFIX_RE.fullmatch(clean_prefix):
            raise ValueError("name_prefix must be 2-25 lowercase letters, digits, or hyphens starting with a letter")
        hcl = _render_private_vpc_hcl(clean_region, clean_cidr, clean_prefix)
        validate_source(hcl, identity, policy=effective_policy)
        return {
            "playbook_id": pid,
            "mode": "terraform",
            "action_type": "terraform_apply",
            "resource_id": (resource_id or clean_prefix).strip(),
            "resource_type": "VPC",
            "rule": "DEFAULT_VPC_IN_USE",
            "description": f"Create private replacement VPC ({clean_cidr}) with two private subnets in {clean_region}",
            "hcl": hcl,
            "parameters": {"region": clean_region, "cidr_block": clean_cidr, "name_prefix": clean_prefix},
            "policy_requirements": [],
        }

    if pid == "sg_create_restricted_terraform":
        clean_region = _validate_region(resolved_region)
        clean_vpc = (vpc_id or "").strip()
        if not VPC_ID_RE.fullmatch(clean_vpc):
            raise ValueError("vpc_id must be a valid VPC ID (vpc-...)")
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("port must be an explicit TCP port between 1 and 65535")
        validated_cidrs = validate_admin_cidrs(admin_cidrs, server_policy=effective_policy)
        clean_prefix = (name_prefix or "aca-restricted").strip().lower()
        if not PREFIX_RE.fullmatch(clean_prefix):
            raise ValueError("name_prefix must be 2-25 lowercase letters, digits, or hyphens starting with a letter")
        hcl = _render_restricted_sg_hcl(clean_region, clean_vpc, port, validated_cidrs, clean_prefix)
        # Validate source against a policy that includes the validated admin_cidrs
        check_policy = {**effective_policy, "admin_cidrs": effective_policy.get("admin_cidrs") or validated_cidrs}
        validate_source(hcl, identity, policy=check_policy)
        authorized_vpc = clean_vpc in effective_policy.get("authorized_targets", {}).get("aws_vpc", [])
        requirements = []
        if not authorized_vpc:
            requirements.append(
                f"Add '{clean_vpc}' to runner config resource_policy.authorized_targets.aws_vpc before planning against the isolated runner."
            )
        if port in (22, 3389) and not effective_policy.get("admin_cidrs"):
            requirements.append(
                "Add the admin CIDRs to runner config resource_policy.admin_cidrs so the isolated runner permits SSH/RDP ingress."
            )
        return {
            "playbook_id": pid,
            "mode": "terraform",
            "action_type": "terraform_apply",
            "resource_id": (resource_id or clean_vpc).strip(),
            "resource_type": "EC2_SECURITY_GROUP",
            "rule": _SG_PORT_TO_RULE.get(port, "UNRESTRICTED_ALL_TRAFFIC"),
            "description": f"Create restricted replacement SG in {clean_vpc} for TCP port {port} from {', '.join(validated_cidrs)}",
            "hcl": hcl,
            "parameters": {
                "region": clean_region,
                "vpc_id": clean_vpc,
                "port": port,
                "admin_cidrs": validated_cidrs,
                "name_prefix": clean_prefix,
            },
            "authorized_target_configured": authorized_vpc,
            "policy_requirements": requirements,
        }

    if pid == "kms_enable_key_rotation":
        key_id = (resource_id or "").strip()
        if not KMS_KEY_ID_RE.fullmatch(key_id):
            raise ValueError("resource_id must be a valid KMS key ID")
        return {
            "playbook_id": pid,
            "mode": "direct_api",
            "action_type": "kms_enable_rotation",
            "resource_id": key_id,
            "resource_type": "KMS_KEY",
            "rule": "KMS_KEY_ROTATION_DISABLED",
            "description": f"Enable automatic annual key rotation on KMS key {key_id}",
            "hcl": None,
            "parameters": {"key_id": key_id},
            "policy_requirements": [],
        }

    if pid == "ebs_enable_default_encryption":
        clean_region = _validate_region(resolved_region)
        target_res = (resource_id or f"ebs-default:{clean_region}").strip()
        return {
            "playbook_id": pid,
            "mode": "direct_api",
            "action_type": "ebs_default_encryption",
            "resource_id": target_res,
            "resource_type": "EBS_VOLUME",
            "rule": "EBS_VOLUME_UNENCRYPTED",
            "description": f"Enable regional EBS encryption by default in {clean_region}",
            "hcl": None,
            "parameters": {"region": clean_region},
            "policy_requirements": [],
        }

    if pid == "rds_create_private_network":
        clean_region = _validate_region(resolved_region)
        clean_cidr = (cidr_block or "10.44.0.0/16").strip()
        clean_prefix = (name_prefix or "aca-rds").strip().lower()
        if not PREFIX_RE.fullmatch(clean_prefix):
            raise ValueError("name_prefix must be 2-25 lowercase letters, digits, or hyphens starting with a letter")
        db_port = 5432 if port is None else port
        if not isinstance(db_port, int) or not 1 <= db_port <= 65535 or db_port in (22, 3389):
            raise ValueError("Database port must be an explicit non-admin TCP port (e.g., 5432, 3306, 1433)")
        hcl = _render_rds_private_network_hcl(clean_region, clean_cidr, clean_prefix, db_port)
        validate_source(hcl, identity, policy=effective_policy)
        return {
            "playbook_id": pid,
            "mode": "terraform",
            "action_type": "terraform_apply",
            "resource_id": (resource_id or clean_prefix).strip(),
            "resource_type": "RDS_INSTANCE",
            "rule": "RDS_INSTANCE_PUBLIC",
            "description": (
                f"Create private replacement VPC ({clean_cidr}), two private subnets, "
                f"aws_db_subnet_group, and private TCP/{db_port} security group in {clean_region}"
            ),
            "hcl": hcl,
            "parameters": {
                "region": clean_region,
                "cidr_block": clean_cidr,
                "name_prefix": clean_prefix,
                "port": db_port,
            },
            "policy_requirements": [],
        }

    if pid == "rds_make_snapshot_private":
        snap_id = (resource_id or "").strip()
        if not SNAPSHOT_ID_RE.fullmatch(snap_id):
            raise ValueError("resource_id must be a valid RDS or Aurora snapshot identifier")
        clean_type = (snapshot_type or "").strip().lower()
        if clean_type and clean_type not in ("db", "cluster"):
            raise ValueError("snapshot_type must be 'db' or 'cluster'")
        resolved_type = clean_type or ("cluster" if (rule or "").strip() == "RDS_CLUSTER_SNAPSHOT_PUBLIC" else "db")
        resolved_rule = "RDS_CLUSTER_SNAPSHOT_PUBLIC" if resolved_type == "cluster" else "RDS_SNAPSHOT_PUBLIC"
        resolved_res_type = "RDS_CLUSTER_SNAPSHOT" if resolved_type == "cluster" else "RDS_SNAPSHOT"
        return {
            "playbook_id": pid,
            "mode": "direct_api",
            "action_type": "rds_snapshot_private",
            "resource_id": snap_id,
            "resource_type": resolved_res_type,
            "rule": resolved_rule,
            "description": f"Remove public 'all' restore permission from {'Aurora cluster' if resolved_type == 'cluster' else 'RDS'} snapshot {snap_id}",
            "hcl": None,
            "parameters": {"snapshot_id": snap_id, "snapshot_type": resolved_type},
            "policy_requirements": [],
        }

    if pid == "lambda_revoke_public_policy":
        fn_name = (resource_id or "").strip()
        if not LAMBDA_NAME_RE.fullmatch(fn_name):
            raise ValueError("resource_id must be a valid Lambda function name")
        return {
            "playbook_id": pid,
            "mode": "direct_api",
            "action_type": "lambda_revoke_public",
            "resource_id": fn_name,
            "resource_type": "LAMBDA_FUNCTION",
            "rule": "LAMBDA_PUBLIC_POLICY",
            "description": f"Revoke public wildcard resource-policy statement(s) on Lambda function {fn_name}",
            "hcl": None,
            "parameters": {"function_name": fn_name},
            "policy_requirements": [],
        }

    if pid == "eks_restrict_public_endpoint":
        cluster_name = (resource_id or "").strip()
        if not EKS_CLUSTER_RE.fullmatch(cluster_name):
            raise ValueError("resource_id must be a valid EKS cluster name")
        ipv4_cidrs = resolve_eks_admin_cidrs(admin_cidrs, server_policy=effective_policy)
        return {
            "playbook_id": pid,
            "mode": "direct_api",
            "action_type": "eks_restrict_endpoint",
            "resource_id": cluster_name,
            "resource_type": "EKS_CLUSTER",
            "rule": "EKS_PUBLIC_ENDPOINT_UNRESTRICTED",
            "description": f"Restrict EKS cluster {cluster_name} public endpoint to {', '.join(ipv4_cidrs)}",
            "hcl": None,
            "parameters": {"cluster_name": cluster_name, "admin_cidrs": ipv4_cidrs},
            "policy_requirements": [],
        }

    if pid == "iam_enforce_password_policy":
        account_id = str((identity or {}).get("account_id") or "")
        target_res = (resource_id or (f"account:{account_id}" if account_id else "account-password-policy")).strip()
        return {
            "playbook_id": pid,
            "mode": "direct_api",
            "action_type": "iam_password_policy",
            "resource_id": target_res,
            "resource_type": "IAM_ACCOUNT",
            "rule": "IAM_PASSWORD_POLICY_WEAK",
            "description": "Enforce CIS baseline IAM account password policy (14+ chars, complexity, reuse & rotation)",
            "hcl": None,
            "parameters": {"resource_id": target_res},
            "policy_requirements": [],
        }

    if pid == "iam_deactivate_stale_key":
        target = (resource_id or "").strip()
        if not IAM_KEY_TARGET_RE.fullmatch(target):
            raise ValueError("resource_id must be '<username>/<key_id>' (for example, alice/AKIA...)")
        return {
            "playbook_id": pid,
            "mode": "direct_api",
            "action_type": "iam_deactivate_key",
            "resource_id": target,
            "resource_type": "IAM_ACCESS_KEY",
            "rule": "IAM_ACCESS_KEY_STALE",
            "description": f"Reversibly deactivate stale IAM access key {target}",
            "hcl": None,
            "parameters": {"resource_id": target},
            "policy_requirements": [],
        }

    raise ValueError(f"Unsupported playbook: {meta['playbook_id']}")


def select_auto_playbook_for_finding(
    finding: dict[str, Any],
    *,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Choose a safe deterministic playbook for agent_run when runner policy supports it."""
    if not isinstance(finding, dict):
        return None
    rule = str(finding.get("rule") or "").strip()
    resource_id = str(finding.get("resource_id") or "").strip()
    meta = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
    effective_policy = policy_config(policy) if policy is not None else load_server_resource_policy()

    if rule in _SG_RULE_TO_PORT and SG_ID_RE.fullmatch(resource_id):
        return {
            "playbook_id": "sg_revoke_public_ingress",
            "resource_id": resource_id,
            "port": meta.get("port", _SG_RULE_TO_PORT[rule]),
        }
    if rule == "S3_BUCKET_PUBLIC" and BUCKET_RE.fullmatch(resource_id):
        authorized_buckets = effective_policy.get("authorized_targets", {}).get("aws_s3_bucket", [])
        if resource_id in authorized_buckets:
            return {
                "playbook_id": "s3_harden_bucket",
                "resource_id": resource_id,
            }
    if rule == "DEFAULT_VPC_IN_USE":
        return {
            "playbook_id": "vpc_create_private_network",
            "resource_id": resource_id,
        }
    if rule == "KMS_KEY_ROTATION_DISABLED" and KMS_KEY_ID_RE.fullmatch(resource_id):
        return {
            "playbook_id": "kms_enable_key_rotation",
            "resource_id": resource_id,
        }
    if rule in ("RDS_SNAPSHOT_PUBLIC", "RDS_CLUSTER_SNAPSHOT_PUBLIC") and SNAPSHOT_ID_RE.fullmatch(resource_id):
        return {
            "playbook_id": "rds_make_snapshot_private",
            "resource_id": resource_id,
            "snapshot_type": "cluster" if rule == "RDS_CLUSTER_SNAPSHOT_PUBLIC" else "db",
        }
    if rule == "LAMBDA_PUBLIC_POLICY" and LAMBDA_NAME_RE.fullmatch(resource_id):
        return {
            "playbook_id": "lambda_revoke_public_policy",
            "resource_id": resource_id,
        }
    if rule == "EKS_PUBLIC_ENDPOINT_UNRESTRICTED" and EKS_CLUSTER_RE.fullmatch(resource_id):
        ipv4_admin = [
            c for c in effective_policy.get("admin_cidrs", [])
            if ipaddress.ip_network(c, strict=False).version == 4
        ]
        if ipv4_admin:
            return {
                "playbook_id": "eks_restrict_public_endpoint",
                "resource_id": resource_id,
                "admin_cidrs": ipv4_admin,
            }
    if rule == "IAM_PASSWORD_POLICY_WEAK":
        return {
            "playbook_id": "iam_enforce_password_policy",
            "resource_id": resource_id,
        }
    if rule == "IAM_ACCESS_KEY_STALE" and IAM_KEY_TARGET_RE.fullmatch(resource_id):
        return {
            "playbook_id": "iam_deactivate_stale_key",
            "resource_id": resource_id,
        }
    return None


# ---------------------------------------------------------------------------
# Target-Specific Post-Fix Verification
# ---------------------------------------------------------------------------

def _inspect_single_sg(connection, sg_id: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    client = connection.client("ec2", region_name=connection.region)
    try:
        response = client.describe_security_groups(GroupIds=[sg_id])
        groups = response.get("SecurityGroups", [])
        if len(groups) != 1:
            return {}, [{"operation": "describe_security_groups", "code": "NotFound",
                         "message": "Target security group was not found."}]
    except Exception as error:
        return {}, [{"operation": "describe_security_groups", **scanner._error(error)}]

    sg = groups[0]
    rules, public = [], []
    for rule in sg.get("IpPermissions", []):
        entry = {
            "port": rule.get("FromPort"),
            "to_port": rule.get("ToPort"),
            "protocol": str(rule.get("IpProtocol", "unknown")),
            "ipv4_cidrs": [r["CidrIp"] for r in rule.get("IpRanges", [])],
            "ipv6_cidrs": [r["CidrIpv6"] for r in rule.get("Ipv6Ranges", [])],
            "prefix_list_ids": [r["PrefixListId"] for r in rule.get("PrefixListIds", [])],
            "source_security_groups": rule.get("UserIdGroupPairs", []),
        }
        rules.append(entry)
        sources = [cidr for cidr in entry["ipv4_cidrs"] + entry["ipv6_cidrs"] if cidr in ("0.0.0.0/0", "::/0")]
        if sources:
            public.append({**entry, "sources": sources})
    sg_data = {
        "status": "ok",
        "coverage": "complete",
        "security_groups": [{
            "id": sg.get("GroupId", sg_id),
            "name": sg.get("GroupName", ""),
            "description": sg.get("Description", ""),
            "vpc_id": sg.get("VpcId"),
            "ingress_rules": rules,
            "open_to_internet": public,
            "is_dangerous": bool(public),
        }],
    }
    return sg_data, []


def _inspect_single_s3_bucket(connection, bucket_name: str) -> tuple[dict[str, Any], list[dict[str, Any]], bool]:
    client = connection.client("s3")
    errors: list[dict[str, Any]] = []
    account_block, account_error = scanner._public_block(
        connection.client("s3control"),
        "get_public_access_block",
        AccountId=connection.account_id,
    )
    if account_error:
        errors.append({"operation": "get_account_public_access_block", **account_error})
    block, block_error = scanner._public_block(client, "get_public_access_block", Bucket=bucket_name)
    if block_error:
        errors.append({"operation": "get_public_access_block", **block_error})

    acl_public = None
    try:
        grants = client.get_bucket_acl(Bucket=bucket_name)["Grants"]
        acl_public = any(
            g.get("Grantee", {}).get("URI") in (
                "http://acs.amazonaws.com/groups/global/AllUsers",
                "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
            )
            for g in grants
        )
    except Exception as error:
        errors.append({"operation": "get_bucket_acl", **scanner._error(error)})

    policy_public = None
    try:
        policy_public = client.get_bucket_policy_status(Bucket=bucket_name)["PolicyStatus"]["IsPublic"]
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") == "NoSuchBucketPolicy":
            policy_public = False
        else:
            errors.append({"operation": "get_bucket_policy_status", **scanner._error(error)})
    except Exception as error:
        errors.append({"operation": "get_bucket_policy_status", **scanner._error(error)})

    ignore_acl = scanner._effective_flag(block, account_block, "IgnorePublicAcls")
    restrict_policy = scanner._effective_flag(block, account_block, "RestrictPublicBuckets")
    acl_exposed = False if ignore_acl is True or acl_public is False else True if ignore_acl is False and acl_public is True else None
    policy_exposed = False if restrict_policy is True or policy_public is False else True if restrict_policy is False and policy_public is True else None
    is_public = True if True in (acl_exposed, policy_exposed) else False if acl_exposed is False and policy_exposed is False else None
    flags = [
        scanner._effective_flag(block, account_block, flag)
        for flag in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    ]
    all_blocked = False if False in flags else True if all(f is True for f in flags) else None
    complete = is_public is not None and not errors
    s3_data = {
        "status": "ok" if not errors else "partial",
        "coverage": "complete" if complete else "partial",
        "buckets": [{
            "name": bucket_name,
            "is_public": is_public,
            "block_public_access": all_blocked,
            "acl_public": acl_public,
            "policy_public": policy_public,
        }],
    }
    return s3_data, errors, complete


def _verify_target_rule(
    connection,
    *,
    rule: str,
    resource_id: str,
    finding_id: str = "",
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]], str]:
    """Inspect only the target resource for the given rule.

    Returns (verification_status, remaining_findings, errors, message).
    """
    account_id = connection.account_id
    region = connection.region

    if rule in ("SSH_PORT_OPEN", "RDP_PORT_OPEN", "UNRESTRICTED_ALL_TRAFFIC"):
        sg_data, errors = _inspect_single_sg(connection, resource_id)
        if errors or not sg_data:
            return (
                "verification_incomplete",
                [],
                errors,
                f"Could not inspect security group {resource_id}; remediation cannot be verified.",
            )
        checker = {
            "SSH_PORT_OPEN": check_ssh_port_open,
            "RDP_PORT_OPEN": check_rdp_port_open,
            "UNRESTRICTED_ALL_TRAFFIC": check_unrestricted_traffic,
        }[rule]
        remaining = checker(sg_data, account_id=account_id, region=region)
        if remaining:
            return (
                "still_vulnerable",
                remaining,
                [],
                f"Security group {resource_id} still triggers {rule} ({len(remaining)} matching finding(s)).",
            )
        return (
            "verified_fixed",
            [],
            [],
            f"Verified fixed: {rule} is no longer present on security group {resource_id}.",
        )

    if rule == "S3_BUCKET_PUBLIC":
        s3_data, errors, complete = _inspect_single_s3_bucket(connection, resource_id)
        remaining = check_s3_bucket_public(s3_data, account_id=account_id, region=region)
        if remaining:
            return (
                "still_vulnerable",
                remaining,
                errors,
                f"S3 bucket {resource_id} still has public access exposure ({rule}).",
            )
        if not complete:
            return (
                "verification_incomplete",
                [],
                errors,
                f"S3 inspection for {resource_id} was incomplete; cannot confirm bucket is non-public.",
            )
        return (
            "verified_fixed",
            [],
            [],
            f"Verified fixed: S3 bucket {resource_id} no longer reports public ACL/policy exposure.",
        )

    if rule == "EBS_VOLUME_UNENCRYPTED":
        client = connection.client("ec2", region_name=region)
        try:
            volumes = client.describe_volumes(VolumeIds=[resource_id]).get("Volumes", [])
            if len(volumes) != 1 or not isinstance(volumes[0].get("Encrypted"), bool):
                return (
                    "verification_incomplete",
                    [],
                    [{"operation": "describe_volumes", "code": "InvalidResponse",
                      "message": "Target EBS volume status could not be confirmed."}],
                    f"Could not confirm encryption status for EBS volume {resource_id}.",
                )
        except Exception as error:
            return (
                "verification_incomplete",
                [],
                [{"operation": "describe_volumes", **scanner._error(error)}],
                f"EBS volume inspection failed for {resource_id}.",
            )
        vol = volumes[0]
        ebs_data = {
            "status": "ok",
            "volumes": [{
                "id": vol.get("VolumeId", resource_id),
                "size_gb": vol.get("Size"),
                "volume_type": vol.get("VolumeType", ""),
                "state": vol.get("State", ""),
                "encrypted": vol.get("Encrypted"),
                "availability_zone": vol.get("AvailabilityZone", ""),
            }],
        }
        remaining = check_ebs_volumes_unencrypted(ebs_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, [], f"EBS volume {resource_id} is still unencrypted.")
        return ("verified_fixed", [], [], f"Verified fixed: EBS volume {resource_id} is encrypted at rest.")

    if rule == "RDS_INSTANCE_PUBLIC":
        client = connection.client("rds", region_name=region)
        try:
            instances = client.describe_db_instances(DBInstanceIdentifier=resource_id).get("DBInstances", [])
            if len(instances) != 1 or not isinstance(instances[0].get("PubliclyAccessible"), bool):
                return (
                    "verification_incomplete",
                    [],
                    [{"operation": "describe_db_instances", "code": "InvalidResponse",
                      "message": "Target RDS instance status could not be confirmed."}],
                    f"Could not confirm public accessibility for RDS instance {resource_id}.",
                )
        except Exception as error:
            return (
                "verification_incomplete",
                [],
                [{"operation": "describe_db_instances", **scanner._error(error)}],
                f"RDS instance inspection failed for {resource_id}.",
            )
        db = instances[0]
        rds_data = {
            "status": "ok",
            "instances": [{
                "id": db.get("DBInstanceIdentifier", resource_id),
                "engine": db.get("Engine", ""),
                "instance_class": db.get("DBInstanceClass", ""),
                "publicly_accessible": db.get("PubliclyAccessible"),
                "storage_encrypted": db.get("StorageEncrypted"),
            }],
        }
        remaining = check_rds_instances_public(rds_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, [], f"RDS instance {resource_id} is still publicly accessible.")
        return ("verified_fixed", [], [], f"Verified fixed: RDS instance {resource_id} is no longer publicly accessible.")

    if rule == "RDS_SNAPSHOT_PUBLIC":
        client = connection.client("rds", region_name=region)
        try:
            attrs = client.describe_db_snapshot_attributes(DBSnapshotIdentifier=resource_id)
            result_obj = attrs.get("DBSnapshotAttributesResult")
            attr_list = result_obj.get("DBSnapshotAttributes") if isinstance(result_obj, dict) else None
            if not isinstance(attr_list, list):
                raise ValueError("Invalid snapshot attributes")
            restore_values = [
                val
                for attr in attr_list
                if isinstance(attr, dict) and attr.get("AttributeName") == "restore"
                for val in (attr.get("AttributeValues") or [])
            ]
            is_public = "all" in restore_values
        except Exception as error:
            return (
                "verification_incomplete",
                [],
                [{"operation": "describe_db_snapshot_attributes", **scanner._error(error)}],
                f"RDS snapshot attribute inspection failed for {resource_id}.",
            )
        rds_data = {"status": "ok", "snapshots": [{"id": resource_id, "is_public": is_public}]}
        remaining = check_rds_snapshots_public(rds_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, [], f"RDS snapshot {resource_id} is still shared publicly.")
        return ("verified_fixed", [], [], f"Verified fixed: RDS snapshot {resource_id} is no longer shared publicly.")

    if rule == "IAM_USER_NO_MFA":
        iam = connection.client("iam")
        devices, errors = scanner._pages(iam, "list_mfa_devices", "MFADevices", UserName=resource_id)
        if errors:
            return ("verification_incomplete", [], errors, f"Could not inspect MFA devices for IAM user {resource_id}.")
        iam_data = {"status": "ok", "users": [{"username": resource_id, "has_mfa": bool(devices)}]}
        remaining = check_iam_user_no_mfa(iam_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, [], f"IAM user {resource_id} still has no MFA device enabled.")
        return ("verified_fixed", [], [], f"Verified fixed: IAM user {resource_id} now has MFA enabled.")

    if rule == "IAM_ACCESS_KEY_STALE":
        username = resource_id.split("/", 1)[0]
        iam = connection.client("iam")
        keys, errors = scanner._pages(iam, "list_access_keys", "AccessKeyMetadata", UserName=username)
        if errors:
            return ("verification_incomplete", [], errors, f"Could not list access keys for IAM user {username}.")
        access_keys = []
        key_errors = []
        for key in keys:
            last_used = None
            try:
                date = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])["AccessKeyLastUsed"].get("LastUsedDate")
                last_used = str(date) if date else "Never"
            except Exception as error:
                key_errors.append({"operation": "get_access_key_last_used", **scanner._error(error)})
            access_keys.append({
                "key_id": key["AccessKeyId"][:12] + "...",
                "status": key["Status"],
                "created": str(key.get("CreateDate", "Unknown")),
                "last_used": last_used,
                "last_used_status": "unknown" if last_used is None else "complete",
            })
        iam_data = {"status": "ok" if not key_errors else "partial", "users": [{"username": username, "access_keys": access_keys}]}
        remaining = check_iam_access_keys_stale(iam_data, account_id=account_id, region=region)
        if finding_id:
            matching = [f for f in remaining if f.get("finding_id") == finding_id]
        else:
            matching = remaining
        if matching:
            return ("still_vulnerable", matching, key_errors, f"Stale active IAM access key still exists for {resource_id}.")
        if key_errors:
            return ("verification_incomplete", [], key_errors, f"Could not inspect all access key usage dates for {username}.")
        return ("verified_fixed", [], [], f"Verified fixed: stale active IAM access key finding for {resource_id} is resolved.")

    if rule == "IAM_ROOT_NO_MFA":
        iam = connection.client("iam")
        root_mfa, error = scanner._fetch_iam_root_mfa(iam)
        if error or not isinstance(root_mfa, bool):
            return ("verification_incomplete", [], [error] if error else [], "Could not verify root account MFA status.")
        remaining = check_iam_root_no_mfa({"status": "ok", "root_mfa_enabled": root_mfa}, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, [], "AWS root account still does not have MFA enabled.")
        return ("verified_fixed", [], [], "Verified fixed: AWS root account MFA is enabled.")

    if rule == "IAM_PASSWORD_POLICY_WEAK":
        iam = connection.client("iam")
        policy_data, error = scanner._fetch_iam_password_policy(iam)
        if error or not isinstance(policy_data, dict):
            return ("verification_incomplete", [], [error] if error else [], "Could not verify IAM account password policy.")
        remaining = check_iam_password_policy({"status": "ok", "password_policy": policy_data}, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, [], "IAM account password policy still fails baseline requirements.")
        return ("verified_fixed", [], [], "Verified fixed: IAM account password policy meets baseline requirements.")

    if rule == "CLOUDTRAIL_NOT_MULTI_REGION":
        ct_data = scanner.scan_cloudtrail(region=region)
        remaining = check_cloudtrail_multi_region(ct_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, ct_data.get("errors", []), "No active multi-region CloudTrail trail is logging.")
        if ct_data.get("has_active_multi_region_trail") is not True:
            return ("verification_incomplete", [], ct_data.get("errors", []), "CloudTrail multi-region status could not be confirmed.")
        return ("verified_fixed", [], [], "Verified fixed: an active multi-region CloudTrail trail is logging.")

    if rule == "DEFAULT_VPC_IN_USE":
        client = connection.client("ec2", region_name=region)
        try:
            vpcs = client.describe_vpcs(VpcIds=[resource_id]).get("Vpcs", [])
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") == "InvalidVpcID.NotFound":
                return ("verified_fixed", [], [], f"Verified fixed: default VPC {resource_id} no longer exists.")
            return (
                "verification_incomplete",
                [],
                [{"operation": "describe_vpcs", **scanner._error(error)}],
                f"Could not inspect VPC {resource_id}.",
            )
        except Exception as error:
            return (
                "verification_incomplete",
                [],
                [{"operation": "describe_vpcs", **scanner._error(error)}],
                f"Could not inspect VPC {resource_id}.",
            )
        if not vpcs:
            return ("verified_fixed", [], [], f"Verified fixed: default VPC {resource_id} is no longer present.")
        vpc = vpcs[0]
        if not vpc.get("IsDefault", False):
            return ("verified_fixed", [], [], f"Verified fixed: VPC {resource_id} is not a default VPC.")
        vpc_data = {"status": "ok", "vpcs": [{"id": resource_id, "is_default": True, "cidr": vpc.get("CidrBlock", ""), "state": vpc.get("State", "")}]}
        remaining = check_default_vpc(vpc_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, [], f"Default VPC {resource_id} is still present; migrate workloads and retire the default VPC when ready.")
        return ("verified_fixed", [], [], f"Verified fixed: default VPC finding for {resource_id} is cleared.")

    if rule == "RDS_CLUSTER_SNAPSHOT_PUBLIC":
        client = connection.client("rds", region_name=region)
        try:
            attrs = client.describe_db_cluster_snapshot_attributes(DBClusterSnapshotIdentifier=resource_id)
            result_obj = attrs.get("DBClusterSnapshotAttributesResult")
            attr_list = result_obj.get("DBClusterSnapshotAttributes") if isinstance(result_obj, dict) else None
            if not isinstance(attr_list, list):
                raise ValueError("Invalid cluster snapshot attributes")
            restore_values = [
                val
                for attr in attr_list
                if isinstance(attr, dict) and attr.get("AttributeName") == "restore"
                for val in (attr.get("AttributeValues") or [])
            ]
            is_public = "all" in restore_values
        except Exception as error:
            return (
                "verification_incomplete",
                [],
                [{"operation": "describe_db_cluster_snapshot_attributes", **scanner._error(error)}],
                f"Aurora cluster snapshot attribute inspection failed for {resource_id}.",
            )
        rds_data = {"status": "ok", "cluster_snapshots": [{"id": resource_id, "is_public": is_public}]}
        remaining = check_rds_cluster_snapshots_public(rds_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, [], f"Aurora cluster snapshot {resource_id} is still shared publicly.")
        return ("verified_fixed", [], [], f"Verified fixed: Aurora cluster snapshot {resource_id} is no longer shared publicly.")

    if rule == "CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE":
        ct_data = scanner.scan_cloudtrail(region=region)
        remaining = check_cloudtrail_management_events(ct_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, ct_data.get("errors", []), "Active multi-region CloudTrail still does not log all management events.")
        if ct_data.get("has_active_management_event_trail") is not True:
            return ("verification_incomplete", [], ct_data.get("errors", []), "CloudTrail management event selector coverage could not be confirmed.")
        return ("verified_fixed", [], [], "Verified fixed: an active multi-region CloudTrail trail logs all management events.")

    if rule == "KMS_KEY_ROTATION_DISABLED":
        client = connection.client("kms", region_name=region)
        try:
            desc = client.describe_key(KeyId=resource_id)
            meta = desc.get("KeyMetadata") if isinstance(desc, dict) else None
            if not isinstance(meta, dict):
                raise ValueError("Invalid KMS describe_key response")
            applicable = (
                meta.get("KeyManager") == "CUSTOMER"
                and meta.get("KeyState") == "Enabled"
                and (meta.get("KeySpec") or meta.get("CustomerMasterKeySpec") or "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT"
                and (meta.get("Origin") or "AWS_KMS") == "AWS_KMS"
            )
            if not applicable:
                return ("verified_fixed", [], [], f"Verified fixed: KMS key {resource_id} no longer requires automatic rotation.")
            rot = client.get_key_rotation_status(KeyId=resource_id)
            rot_enabled = rot.get("KeyRotationEnabled") if isinstance(rot, dict) else None
            if not isinstance(rot_enabled, bool):
                raise ValueError("Invalid KMS get_key_rotation_status response")
        except Exception as error:
            return (
                "verification_incomplete",
                [],
                [{"operation": "get_key_rotation_status", **scanner._error(error)}],
                f"KMS key rotation inspection failed for {resource_id}.",
            )
        kms_data = {"status": "ok", "keys": [{"id": resource_id, "rotation_applicable": True, "key_rotation_enabled": rot_enabled}]}
        remaining = check_kms_key_rotation_disabled(kms_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, [], f"KMS key {resource_id} still has automatic rotation disabled.")
        return ("verified_fixed", [], [], f"Verified fixed: KMS key {resource_id} has automatic rotation enabled.")

    if rule == "LAMBDA_PUBLIC_POLICY":
        client = connection.client("lambda", region_name=region)
        try:
            resp = client.get_policy(FunctionName=resource_id)
            public_stmts = scanner._lambda_policy_public_statements(resp.get("Policy") if isinstance(resp, dict) else None)
            has_public = bool(public_stmts)
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
                has_public = False
                public_stmts = []
            else:
                return (
                    "verification_incomplete",
                    [],
                    [{"operation": "get_policy", **scanner._error(error)}],
                    f"Lambda policy inspection failed for {resource_id}.",
                )
        except Exception as error:
            return (
                "verification_incomplete",
                [],
                [{"operation": "get_policy", **scanner._error(error)}],
                f"Lambda policy inspection failed for {resource_id}.",
            )
        lambda_data = {"status": "ok", "functions": [{"name": resource_id, "has_public_policy": has_public, "public_statements": public_stmts}]}
        remaining = check_lambda_public_policy(lambda_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, [], f"Lambda function {resource_id} still has a public resource policy.")
        return ("verified_fixed", [], [], f"Verified fixed: Lambda function {resource_id} no longer allows unrestricted public invocation.")

    if rule == "LAMBDA_RUNTIME_DEPRECATED":
        client = connection.client("lambda", region_name=region)
        try:
            cfg = client.get_function_configuration(FunctionName=resource_id)
            if not isinstance(cfg, dict):
                raise ValueError("Invalid Lambda get_function_configuration response")
        except Exception as error:
            return (
                "verification_incomplete",
                [],
                [{"operation": "get_function_configuration", **scanner._error(error)}],
                f"Lambda configuration inspection failed for {resource_id}.",
            )
        lambda_data = {"status": "ok", "functions": [{
            "name": resource_id,
            "package_type": cfg.get("PackageType") or "Zip",
            "runtime": cfg.get("Runtime") or "",
        }]}
        remaining = check_lambda_runtime_deprecated(lambda_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, [], f"Lambda function {resource_id} still uses deprecated runtime '{cfg.get('Runtime', '')}'.")
        return ("verified_fixed", [], [], f"Verified fixed: Lambda function {resource_id} uses a supported runtime.")

    if rule == "EKS_PUBLIC_ENDPOINT_UNRESTRICTED":
        client = connection.client("eks", region_name=region)
        try:
            resp = client.describe_cluster(name=resource_id)
            cluster = resp.get("cluster") if isinstance(resp, dict) else None
            vpc_cfg = cluster.get("resourcesVpcConfig") if isinstance(cluster, dict) else None
            if not isinstance(vpc_cfg, dict):
                raise ValueError("Invalid EKS describe_cluster response")
            cluster_status = str(cluster.get("status") or "")
            if cluster_status and cluster_status.upper() != "ACTIVE":
                return (
                    "verification_incomplete",
                    [],
                    [],
                    f"EKS cluster {resource_id} is in '{cluster_status}' state; wait until ACTIVE before verifying endpoint restriction.",
                )
            endpoint_public = vpc_cfg.get("endpointPublicAccess")
            raw_cidrs = vpc_cfg.get("publicAccessCidrs")
            if endpoint_public is False:
                unrestricted = False
                cidrs = []
            elif endpoint_public is True and isinstance(raw_cidrs, list) and all(isinstance(c, str) for c in raw_cidrs):
                cidrs = [c.strip() for c in raw_cidrs]
                unrestricted = any(c in ("0.0.0.0/0", "::/0") for c in cidrs)
            else:
                raise ValueError("Incomplete EKS endpoint configuration")
        except Exception as error:
            return (
                "verification_incomplete",
                [],
                [{"operation": "describe_cluster", **scanner._error(error)}],
                f"EKS cluster inspection failed for {resource_id}.",
            )
        eks_data = {"status": "ok", "clusters": [{
            "name": resource_id,
            "endpoint_public_access": endpoint_public,
            "public_access_cidrs": cidrs,
            "public_endpoint_unrestricted": unrestricted,
        }]}
        remaining = check_eks_public_endpoint_unrestricted(eks_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, [], f"EKS cluster {resource_id} still exposes its public endpoint to 0.0.0.0/0 or ::/0.")
        return ("verified_fixed", [], [], f"Verified fixed: EKS cluster {resource_id} no longer exposes an unrestricted public API endpoint.")

    if rule == "S3_BUCKET_UNENCRYPTED":
        client = connection.client("s3")
        try:
            enc_resp = client.get_bucket_encryption(Bucket=resource_id)
            rules = (
                (enc_resp.get("ServerSideEncryptionConfiguration") or {}).get("Rules")
                if isinstance(enc_resp, dict)
                else None
            )
            if not isinstance(rules, list):
                raise ValueError("Invalid S3 get_bucket_encryption response")
            algos = [
                (r.get("ApplyServerSideEncryptionByDefault") or {}).get("SSEAlgorithm")
                for r in rules
                if isinstance(r, dict)
            ]
            enc_enabled = any(isinstance(a, str) and a.strip() for a in algos)
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") in (
                "ServerSideEncryptionConfigurationNotFoundError",
                "NoSuchServerSideEncryptionConfiguration",
            ):
                enc_enabled = False
            else:
                return (
                    "verification_incomplete",
                    [],
                    [{"operation": "get_bucket_encryption", **scanner._error(error)}],
                    f"S3 default encryption inspection failed for {resource_id}.",
                )
        except Exception as error:
            return (
                "verification_incomplete",
                [],
                [{"operation": "get_bucket_encryption", **scanner._error(error)}],
                f"S3 default encryption inspection failed for {resource_id}.",
            )
        s3_data = {"status": "ok", "buckets": [{"name": resource_id, "encryption_enabled": enc_enabled}]}
        remaining = check_s3_bucket_unencrypted(s3_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, [], f"S3 bucket {resource_id} still lacks default server-side encryption.")
        return ("verified_fixed", [], [], f"Verified fixed: S3 bucket {resource_id} has default server-side encryption enabled.")

    if rule == "S3_BUCKET_VERSIONING_DISABLED":
        client = connection.client("s3")
        try:
            ver_resp = client.get_bucket_versioning(Bucket=resource_id)
            if not isinstance(ver_resp, dict):
                raise ValueError("Invalid S3 get_bucket_versioning response")
            raw_status = ver_resp.get("Status")
            ver_status = "Disabled" if raw_status in (None, "") else raw_status
            if not isinstance(ver_status, str):
                raise ValueError("Invalid S3 versioning status")
            ver_enabled = ver_status == "Enabled"
        except Exception as error:
            return (
                "verification_incomplete",
                [],
                [{"operation": "get_bucket_versioning", **scanner._error(error)}],
                f"S3 versioning inspection failed for {resource_id}.",
            )
        s3_data = {"status": "ok", "buckets": [{"name": resource_id, "versioning_enabled": ver_enabled, "versioning_status": ver_status}]}
        remaining = check_s3_bucket_versioning_disabled(s3_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, [], f"S3 bucket {resource_id} still has versioning '{ver_status}'.")
        return ("verified_fixed", [], [], f"Verified fixed: S3 bucket {resource_id} has versioning enabled.")

    if rule == "LAMBDA_FUNCTION_URL_PUBLIC":
        client = connection.client("lambda", region_name=region)
        try:
            url_resp = client.get_function_url_config(FunctionName=resource_id)
            if not isinstance(url_resp, dict):
                raise ValueError("Invalid Lambda get_function_url_config response")
            auth_type = url_resp.get("AuthType")
            if not isinstance(auth_type, str) or not auth_type.strip():
                raise ValueError("Invalid Lambda Function URL AuthType")
            has_public_url = auth_type.strip().upper() == "NONE"
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
                has_public_url = False
                auth_type = None
            else:
                return (
                    "verification_incomplete",
                    [],
                    [{"operation": "get_function_url_config", **scanner._error(error)}],
                    f"Lambda Function URL inspection failed for {resource_id}.",
                )
        except Exception as error:
            return (
                "verification_incomplete",
                [],
                [{"operation": "get_function_url_config", **scanner._error(error)}],
                f"Lambda Function URL inspection failed for {resource_id}.",
            )
        lambda_data = {"status": "ok", "functions": [{
            "name": resource_id,
            "has_public_function_url": has_public_url,
            "function_url_auth_type": auth_type,
        }]}
        remaining = check_lambda_function_url_public(lambda_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, [], f"Lambda function {resource_id} still has a public Function URL (AuthType=NONE).")
        return ("verified_fixed", [], [], f"Verified fixed: Lambda function {resource_id} no longer exposes an unauthenticated Function URL.")

    if rule == "LAMBDA_EXECUTION_ROLE_OVERPRIVILEGED":
        lam = connection.client("lambda", region_name=region)
        try:
            cfg = lam.get_function_configuration(FunctionName=resource_id)
            role_arn = cfg.get("Role") if isinstance(cfg, dict) else None
            role_name = scanner._extract_iam_role_name(role_arn or "")
            if not role_name:
                raise ValueError("Could not extract Lambda execution role name")
        except Exception as error:
            return (
                "verification_incomplete",
                [],
                [{"operation": "get_function_configuration", **scanner._error(error)}],
                f"Lambda execution role lookup failed for {resource_id}.",
            )
        iam = connection.client("iam")
        overpriv, admin_policies, role_errors = scanner._inspect_lambda_execution_role(iam, role_name, {}, {})
        if overpriv is None:
            return (
                "verification_incomplete",
                [],
                role_errors,
                f"Could not inspect execution role '{role_name}' for Lambda function {resource_id}.",
            )
        lambda_data = {"status": "ok", "functions": [{
            "name": resource_id,
            "execution_role_name": role_name,
            "execution_role_overprivileged": overpriv,
            "overprivileged_policies": admin_policies,
        }]}
        remaining = check_lambda_execution_role_overprivileged(lambda_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, role_errors, f"Lambda function {resource_id} execution role '{role_name}' still grants administrative (*:*) permissions.")
        return ("verified_fixed", [], [], f"Verified fixed: Lambda function {resource_id} execution role '{role_name}' no longer grants wildcard administrative permissions.")

    if rule in ("EKS_AUDIT_LOGGING_DISABLED", "EKS_SECRETS_NOT_ENCRYPTED"):
        client = connection.client("eks", region_name=region)
        try:
            resp = client.describe_cluster(name=resource_id)
            cluster = resp.get("cluster") if isinstance(resp, dict) else None
            if not isinstance(cluster, dict):
                raise ValueError("Invalid EKS describe_cluster response")
            if rule == "EKS_AUDIT_LOGGING_DISABLED":
                logging_cfg = cluster.get("logging")
                if not isinstance(logging_cfg, dict) or not isinstance(logging_cfg.get("clusterLogging"), list):
                    raise ValueError("Incomplete EKS logging configuration")
                enabled_types = sorted({
                    str(t).strip()
                    for entry in logging_cfg["clusterLogging"]
                    if isinstance(entry, dict) and entry.get("enabled") is True
                    for t in (entry.get("types") or [])
                    if isinstance(t, str) and t.strip()
                })
                eks_data = {"status": "ok", "clusters": [{
                    "name": resource_id,
                    "enabled_log_types": enabled_types,
                    "audit_logging_enabled": "audit" in enabled_types,
                }]}
                remaining = check_eks_audit_logging_disabled(eks_data, account_id=account_id, region=region)
                if remaining:
                    return ("still_vulnerable", remaining, [], f"EKS cluster {resource_id} still has control-plane audit logging disabled.")
                return ("verified_fixed", [], [], f"Verified fixed: EKS cluster {resource_id} has control-plane audit logging enabled.")
            enc_cfg = cluster.get("encryptionConfig")
            if enc_cfg is None:
                secrets_enc = False
            elif isinstance(enc_cfg, list):
                secrets_enc = any(
                    isinstance(item, dict)
                    and isinstance(item.get("resources"), list)
                    and "secrets" in item["resources"]
                    and isinstance(item.get("provider"), dict)
                    and bool(str(item["provider"].get("keyArn") or "").strip())
                    for item in enc_cfg
                )
            else:
                raise ValueError("Invalid EKS encryptionConfig")
            eks_data = {"status": "ok", "clusters": [{"name": resource_id, "secrets_encrypted": secrets_enc}]}
            remaining = check_eks_secrets_not_encrypted(eks_data, account_id=account_id, region=region)
            if remaining:
                return ("still_vulnerable", remaining, [], f"EKS cluster {resource_id} still does not encrypt Kubernetes secrets with KMS.")
            return ("verified_fixed", [], [], f"Verified fixed: EKS cluster {resource_id} encrypts Kubernetes secrets with KMS.")
        except Exception as error:
            return (
                "verification_incomplete",
                [],
                [{"operation": "describe_cluster", **scanner._error(error)}],
                f"EKS cluster inspection failed for {resource_id}.",
            )

    if rule == "SECRETS_MANAGER_ROTATION_DISABLED":
        client = connection.client("secretsmanager", region_name=region)
        try:
            resp = client.describe_secret(SecretId=resource_id)
            if not isinstance(resp, dict):
                raise ValueError("Invalid Secrets Manager describe_secret response")
            raw_rot = resp.get("RotationEnabled")
            if isinstance(raw_rot, bool):
                rot_enabled = raw_rot
            elif raw_rot is None:
                rot_enabled = False
            else:
                raise ValueError("Invalid RotationEnabled value")
        except Exception as error:
            return (
                "verification_incomplete",
                [],
                [{"operation": "describe_secret", **scanner._error(error)}],
                f"Secrets Manager inspection failed for {resource_id}.",
            )
        sec_data = {"status": "ok", "secrets": [{"name": resource_id, "rotation_enabled": rot_enabled}]}
        remaining = check_secrets_manager_rotation_disabled(sec_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, [], f"Secrets Manager secret {resource_id} still has automatic rotation disabled.")
        return ("verified_fixed", [], [], f"Verified fixed: Secrets Manager secret {resource_id} has automatic rotation enabled.")

    if rule == "GUARDDUTY_NOT_ENABLED":
        gd_data = scanner.scan_guardduty(region=region)
        remaining = check_guardduty_not_enabled(gd_data, account_id=account_id, region=region)
        if remaining:
            return ("still_vulnerable", remaining, gd_data.get("errors", []), f"GuardDuty is still not enabled in {region}.")
        if gd_data.get("has_enabled_detector") is not True:
            return ("verification_incomplete", [], gd_data.get("errors", []), f"GuardDuty enablement could not be confirmed in {region}.")
        return ("verified_fixed", [], [], f"Verified fixed: AWS GuardDuty has an enabled detector in {region}.")

    return (
        "verification_incomplete",
        [],
        [],
        f"Target-specific verification is not supported for rule '{rule or 'unknown'}'.",
    )


def verify_remediation(execution_id: str, *, store=None) -> dict[str, Any]:
    """Re-inspect only the remediated target resource for a completed execution.

    Reports one of: 'verified_fixed', 'still_vulnerable', or 'verification_incomplete'.
    """
    active_store = store or get_execution_store()
    entry = active_store.get(execution_id)
    connection = require_record_connection(execution_id)
    verified_at = datetime.now(timezone.utc).isoformat()
    scope = "Targeted single-resource inspection only; does not audit other AWS resources or security rules."

    finding_id = str(entry.get("finding_id") or "")
    resource_id = str(entry.get("resource_id") or entry.get("sg_id") or entry.get("key_id") or "")
    resource_type = str(entry.get("resource_type") or ("EC2_SECURITY_GROUP" if entry.get("sg_id") else ""))
    rule = str(entry.get("rule") or _SG_PORT_TO_RULE.get(entry.get("port"), ""))

    base = {
        "execution_id": execution_id,
        "finding_id": finding_id or None,
        "rule": rule or None,
        "resource_id": resource_id or None,
        "resource_type": resource_type or None,
        "verified_at": verified_at,
        "aws_identity": connection.identity,
        "scope": scope,
    }

    if entry.get("status") != "complete":
        return {
            **base,
            "verification_status": "verification_incomplete",
            "message": (
                f"Execution status is '{entry.get('status', 'unknown')}'; target-specific verification "
                "requires a completed execution and cannot confirm unresolved or failed actions."
            ),
            "remaining_findings": [],
            "errors": [],
        }

    if not rule or not resource_id:
        return {
            **base,
            "verification_status": "verification_incomplete",
            "message": "Execution is not linked to a specific finding rule and target resource; run a scoped scan instead.",
            "remaining_findings": [],
            "errors": [],
        }

    if entry.get("action_type") == "ebs_default_encryption":
        try:
            resp = connection.client("ec2", region_name=connection.region).get_ebs_encryption_by_default()
            enabled = resp.get("EbsEncryptionByDefault")
            if not isinstance(enabled, bool):
                raise ValueError("Invalid EBS default encryption response")
        except Exception as error:
            status = "verification_incomplete"
            remaining = []
            errors = [{"operation": "get_ebs_encryption_by_default", **scanner._error(error)}]
            message = f"Could not inspect regional EBS default encryption in {connection.region}."
        else:
            errors = []
            remaining = []
            if enabled:
                status = "verified_fixed"
                message = (
                    f"Verified fixed: regional EBS encryption by default is enabled in {connection.region} "
                    "(new volumes are encrypted automatically; existing unencrypted volumes still require snapshot migration)."
                )
            else:
                status = "still_vulnerable"
                message = f"Regional EBS encryption by default is still disabled in {connection.region}."
    else:
        status, remaining, errors, message = _verify_target_rule(
            connection,
            rule=rule,
            resource_id=resource_id,
            finding_id=finding_id,
        )
    result = {
        **base,
        "verification_status": status,
        "message": message,
        "remaining_findings": remaining,
        "errors": errors,
    }
    try:
        active_store.update(execution_id, {"verification": {
            "verification_status": status,
            "verified_at": verified_at,
            "finding_id": finding_id or None,
            "rule": rule,
            "resource_id": resource_id,
            "message": message,
            "remaining_count": len(remaining),
            "error_count": len(errors),
        }})
    except Exception:
        pass
    return result
