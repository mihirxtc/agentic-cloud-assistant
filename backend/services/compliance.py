"""Deterministic compliance framework mapping and control rollups (Phase 5.2 / 6.1 / 6.3).

Maps all 28 built-in deterministic security rules to:
  - CIS AWS Foundations Benchmark v3.0 (``CIS_AWS_3_0``)
  - SOC 2 Trust Services Criteria (``SOC2``)
  - NIST SP 800-53 Rev. 5 (``NIST_800_53``)
  - PCI-DSS v4.0 (``PCI_DSS_4_0``)

Safety invariants:
  - Never mark a control ``pass`` if any mapped rule has incomplete or failed
    coverage (status != ``complete``) or missing coverage metadata.
  - Controls whose mapped rules all had ``evaluated_count == 0`` report
    ``not_applicable`` so empty resource types never inflate pass rates.
  - Framework ``pass_rate_pct`` is computed strictly from ``passed / (passed + failed)``
    and is ``None`` whenever any control is ``unknown`` or no controls are applicable.
  - Suppressed findings are excluded from failing counts while preserved in
    ``suppressed_finding_ids`` for audit transparency.
  - Empty per-framework tuples are intentional non-mappings, not missing catalog data.
"""
from __future__ import annotations

from typing import Any

from services.health_score import RULE_WEIGHTS

FRAMEWORKS: dict[str, dict[str, str]] = {
    "CIS_AWS_3_0": {
        "framework_id": "CIS_AWS_3_0",
        "name": "CIS AWS Foundations Benchmark",
        "short_name": "CIS AWS v3.0",
        "version": "3.0",
        "scope_note": (
            "Covers only the subset of CIS AWS Foundations Benchmark v3.0 controls "
            "backed by ACA's built-in deterministic checks; does not represent a full CIS audit."
        ),
    },
    "SOC2": {
        "framework_id": "SOC2",
        "name": "SOC 2 Trust Services Criteria",
        "short_name": "SOC 2",
        "version": "2017/2022",
        "scope_note": (
            "Covers only the technical AWS configuration controls mapped to ACA's "
            "built-in deterministic checks; does not represent a SOC 2 attestation."
        ),
    },
    "NIST_800_53": {
        "framework_id": "NIST_800_53",
        "name": "NIST SP 800-53",
        "short_name": "NIST 800-53 Rev. 5",
        "version": "Rev. 5",
        "scope_note": (
            "Covers only the NIST SP 800-53 Rev. 5 controls backed by ACA's built-in "
            "deterministic checks; does not represent a full NIST 800-53 assessment."
        ),
    },
    "PCI_DSS_4_0": {
        "framework_id": "PCI_DSS_4_0",
        "name": "PCI-DSS",
        "short_name": "PCI-DSS v4.0",
        "version": "4.0",
        "scope_note": (
            "Covers only the PCI-DSS v4.0 requirements backed by ACA's built-in "
            "deterministic checks; does not represent a PCI-DSS Report on Compliance."
        ),
    },
}

# Authoritative catalog of framework controls referenced by built-in rules.
CONTROLS: dict[str, dict[str, dict[str, str]]] = {
    "CIS_AWS_3_0": {
        "1.5": {
            "control_id": "1.5",
            "title": "Ensure MFA is enabled for the 'root' user account",
            "section": "Identity and Access Management",
        },
        "1.8": {
            "control_id": "1.8",
            "title": "Ensure IAM password policy requires minimum length of 14 or greater",
            "section": "Identity and Access Management",
        },
        "1.9": {
            "control_id": "1.9",
            "title": "Ensure IAM password policy prevents password reuse and enforces complexity",
            "section": "Identity and Access Management",
        },
        "1.10": {
            "control_id": "1.10",
            "title": "Ensure multi-factor authentication (MFA) is enabled for all IAM users with console access",
            "section": "Identity and Access Management",
        },
        "1.12": {
            "control_id": "1.12",
            "title": "Ensure credentials unused for 45 days or greater are disabled",
            "section": "Identity and Access Management",
        },
        "1.14": {
            "control_id": "1.14",
            "title": "Ensure access keys are rotated every 90 days or less",
            "section": "Identity and Access Management",
        },
        "1.16": {
            "control_id": "1.16",
            "title": "Ensure IAM and resource policies enforce least privilege without public wildcards",
            "section": "Identity and Access Management",
        },
        "2.1.4": {
            "control_id": "2.1.4",
            "title": "Ensure that S3 buckets are configured with Block Public Access",
            "section": "Storage",
        },
        "2.2.1": {
            "control_id": "2.2.1",
            "title": "Ensure EBS volume encryption is enabled",
            "section": "Storage",
        },
        "2.3.1": {
            "control_id": "2.3.1",
            "title": "Ensure RDS and Aurora snapshots are not publicly shared",
            "section": "Storage",
        },
        "2.3.2": {
            "control_id": "2.3.2",
            "title": "Ensure that public access is not given to RDS instances",
            "section": "Storage",
        },
        "3.1": {
            "control_id": "3.1",
            "title": "Ensure CloudTrail is enabled in all regions and logs all management events",
            "section": "Logging",
        },
        "3.6": {
            "control_id": "3.6",
            "title": "Ensure rotation for customer-created symmetric KMS keys is enabled",
            "section": "Logging",
        },
        "5.2": {
            "control_id": "5.2",
            "title": "Ensure no network ACLs, security groups, or control planes allow unrestricted remote administration ingress",
            "section": "Networking",
        },
        "5.3": {
            "control_id": "5.3",
            "title": "Ensure no security groups allow ingress from 0.0.0.0/0 or ::/0 to remote server administration port 3389",
            "section": "Networking",
        },
        "5.4": {
            "control_id": "5.4",
            "title": "Ensure no security groups allow unrestricted all-traffic ingress from the internet",
            "section": "Networking",
        },
        "5.5": {
            "control_id": "5.5",
            "title": "Ensure workloads do not rely on default VPC networking",
            "section": "Networking",
        },
    },
    "SOC2": {
        "CC6.1": {
            "control_id": "CC6.1",
            "title": "Logical access security software, infrastructure, and architectures restrict access to protected assets",
            "section": "Common Criteria — Logical and Physical Access",
        },
        "CC6.2": {
            "control_id": "CC6.2",
            "title": "Prior to issuing or retaining credentials, users and access keys are registered, authorized, and reviewed",
            "section": "Common Criteria — Logical and Physical Access",
        },
        "CC6.3": {
            "control_id": "CC6.3",
            "title": "Role-based access and least-privilege authorization limit permissions to what is required",
            "section": "Common Criteria — Logical and Physical Access",
        },
        "CC6.6": {
            "control_id": "CC6.6",
            "title": "Logical access security measures protect against threats outside system boundaries",
            "section": "Common Criteria — Logical and Physical Access",
        },
        "CC6.7": {
            "control_id": "CC6.7",
            "title": "Transmission, movement, and storage of information are protected using encryption and key management",
            "section": "Common Criteria — Logical and Physical Access",
        },
        "CC7.1": {
            "control_id": "CC7.1",
            "title": "Configuration and vulnerability management detect unsupported runtimes and security exposures",
            "section": "Common Criteria — System Operations",
        },
        "CC7.2": {
            "control_id": "CC7.2",
            "title": "System components are monitored continuously for anomalies and security events",
            "section": "Common Criteria — System Operations",
        },
        "A1.2": {
            "control_id": "A1.2",
            "title": "Recovery and data protection controls preserve data availability and guard against irreversible loss",
            "section": "Availability Criteria",
        },
    },
    "NIST_800_53": {
        "AC-2(1)": {
            "control_id": "AC-2(1)",
            "title": "Automated system account management",
            "section": "Access Control",
        },
        "AC-2(3)": {
            "control_id": "AC-2(3)",
            "title": "Disable accounts",
            "section": "Access Control",
        },
        "AC-3": {
            "control_id": "AC-3",
            "title": "Access enforcement",
            "section": "Access Control",
        },
        "AC-4": {
            "control_id": "AC-4",
            "title": "Information flow enforcement",
            "section": "Access Control",
        },
        "AC-6": {
            "control_id": "AC-6",
            "title": "Least privilege",
            "section": "Access Control",
        },
        "AU-2": {
            "control_id": "AU-2",
            "title": "Event logging",
            "section": "Audit and Accountability",
        },
        "AU-12": {
            "control_id": "AU-12",
            "title": "Audit record generation",
            "section": "Audit and Accountability",
        },
        "CM-6": {
            "control_id": "CM-6",
            "title": "Configuration settings",
            "section": "Configuration Management",
        },
        "CM-7": {
            "control_id": "CM-7",
            "title": "Least functionality",
            "section": "Configuration Management",
        },
        "CP-9": {
            "control_id": "CP-9",
            "title": "System backup",
            "section": "Contingency Planning",
        },
        "IA-2(1)": {
            "control_id": "IA-2(1)",
            "title": "Multi-factor authentication to privileged accounts",
            "section": "Identification and Authentication",
        },
        "IA-2(2)": {
            "control_id": "IA-2(2)",
            "title": "Multi-factor authentication to non-privileged accounts",
            "section": "Identification and Authentication",
        },
        "IA-5(1)": {
            "control_id": "IA-5(1)",
            "title": "Password-based authentication",
            "section": "Identification and Authentication",
        },
        "SC-7": {
            "control_id": "SC-7",
            "title": "Boundary protection",
            "section": "System and Communications Protection",
        },
        "SC-12": {
            "control_id": "SC-12",
            "title": "Cryptographic key establishment and management",
            "section": "System and Communications Protection",
        },
        "SC-28": {
            "control_id": "SC-28",
            "title": "Protection of information at rest",
            "section": "System and Communications Protection",
        },
        "SI-2": {
            "control_id": "SI-2",
            "title": "Flaw remediation",
            "section": "System and Information Integrity",
        },
        "SI-4": {
            "control_id": "SI-4",
            "title": "System monitoring",
            "section": "System and Information Integrity",
        },
    },
    "PCI_DSS_4_0": {
        "1.3.1": {
            "control_id": "1.3.1",
            "title": "Inbound traffic to the CDE is restricted to only that which is necessary",
            "section": "Requirement 1 — Network Security Controls",
        },
        "1.4.4": {
            "control_id": "1.4.4",
            "title": "System components that store cardholder data are not directly accessible from untrusted networks",
            "section": "Requirement 1 — Network Security Controls",
        },
        "3.5.1": {
            "control_id": "3.5.1",
            "title": "PAN is rendered unreadable anywhere it is stored",
            "section": "Requirement 3 — Protect Stored Account Data",
        },
        "3.7.4": {
            "control_id": "3.7.4",
            "title": "Key-management policies include cryptographic key changes for keys that have reached the end of their cryptoperiod",
            "section": "Requirement 3 — Protect Stored Account Data",
        },
        "7.2.1": {
            "control_id": "7.2.1",
            "title": "An access control model is defined and includes granting access based on job function and least privilege",
            "section": "Requirement 7 — Restrict Access",
        },
        "8.2.6": {
            "control_id": "8.2.6",
            "title": "Inactive user accounts are removed or disabled within 90 days of inactivity",
            "section": "Requirement 8 — Identify Users and Authenticate Access",
        },
        "8.3.6": {
            "control_id": "8.3.6",
            "title": "Passwords/passphrases meet a minimum level of complexity",
            "section": "Requirement 8 — Identify Users and Authenticate Access",
        },
        "8.3.7": {
            "control_id": "8.3.7",
            "title": "Individuals are not allowed to submit a new password/passphrase that is the same as any of the last four used",
            "section": "Requirement 8 — Identify Users and Authenticate Access",
        },
        "8.3.9": {
            "control_id": "8.3.9",
            "title": "Passwords/passphrases are changed at least once every 90 days when used as the only authentication factor",
            "section": "Requirement 8 — Identify Users and Authenticate Access",
        },
        "8.4.2": {
            "control_id": "8.4.2",
            "title": "MFA is implemented for all access into the CDE",
            "section": "Requirement 8 — Identify Users and Authenticate Access",
        },
        "8.6.3": {
            "control_id": "8.6.3",
            "title": "Passwords/passphrases for application and system accounts are changed periodically",
            "section": "Requirement 8 — Identify Users and Authenticate Access",
        },
        "10.2.1": {
            "control_id": "10.2.1",
            "title": "Audit logs are enabled and active for all system components and cardholder data",
            "section": "Requirement 10 — Log and Monitor Access",
        },
        "11.5.1": {
            "control_id": "11.5.1",
            "title": "Intrusion-detection and/or intrusion-prevention techniques detect and alert on intrusions into the network",
            "section": "Requirement 11 — Test Security of Systems and Networks Regularly",
        },
        "12.3.4": {
            "control_id": "12.3.4",
            "title": "Hardware and software technologies in use are reviewed to confirm they continue to receive vendor security fixes",
            "section": "Requirement 12 — Organizational Policies",
        },
    },
}

# Explicit mapping for all 28 built-in deterministic rules (validated against RULE_WEIGHTS).
# Empty tuples are intentional non-mappings. Do not fabricate control IDs.
#
# CIS AWS v3.0.0 2.1.2 is MFA Delete (S3.20), not bucket versioning.
# CIS AWS v3.0 has no dedicated controls for S3 default encryption, Lambda runtime
# EOL, EKS audit logging / secrets encryption, Secrets Manager rotation, or GuardDuty.
#
# PCI-DSS v4.0 intentional non-mappings:
#   - S3_BUCKET_VERSIONING_DISABLED: PCI-DSS v4.0 has no bucket-versioning requirement.
#   - EBS_VOLUME_UNENCRYPTED: Security Hub EC2.3 is not in the PCI DSS v4.0.1 set, and
#     ACA cannot prove a volume stores cardholder data (PCI 3.5.1).
#   - RDS_SNAPSHOT_PUBLIC / RDS_CLUSTER_SNAPSHOT_PUBLIC: Security Hub RDS.1 applies to
#     PCI DSS v3.2.1 only, not v4.0.1.
#   - CLOUDTRAIL_NOT_MULTI_REGION / CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE: PCI 10.2.1
#     requires audit logs, not a multi-region trail or complete management-event selectors.
#     Security Hub CloudTrail.1 is not in the PCI DSS v4.0.1 control list.
#   - DEFAULT_VPC_IN_USE: no genuine PCI-DSS v4.0 requirement for default VPC usage.
#   - EKS_SECRETS_NOT_ENCRYPTED: no PCI-DSS v4.0 requirement maps to EKS envelope encryption.
RULE_COMPLIANCE_MAP: dict[str, dict[str, tuple[str, ...]]] = {
    "IAM_ROOT_NO_MFA": {
        "CIS_AWS_3_0": ("1.5",),
        "SOC2": ("CC6.1",),
        "NIST_800_53": ("IA-2(1)",),
        "PCI_DSS_4_0": ("8.4.2",),
    },
    "IAM_PASSWORD_POLICY_WEAK": {
        "CIS_AWS_3_0": ("1.8", "1.9"),
        "SOC2": ("CC6.1",),
        "NIST_800_53": ("IA-5(1)",),
        "PCI_DSS_4_0": ("8.3.6", "8.3.7"),
    },
    "IAM_USER_NO_MFA": {
        "CIS_AWS_3_0": ("1.10",),
        "SOC2": ("CC6.1",),
        "NIST_800_53": ("IA-2(1)", "IA-2(2)"),
        "PCI_DSS_4_0": ("8.4.2",),
    },
    "IAM_USER_INACTIVE": {
        "CIS_AWS_3_0": ("1.12",),
        "SOC2": ("CC6.2",),
        "NIST_800_53": ("AC-2(3)",),
        "PCI_DSS_4_0": ("8.2.6",),
    },
    "IAM_ACCESS_KEY_STALE": {
        "CIS_AWS_3_0": ("1.14",),
        "SOC2": ("CC6.2",),
        "NIST_800_53": ("AC-2(1)",),
        "PCI_DSS_4_0": ("8.3.9", "8.6.3"),
    },
    "S3_BUCKET_PUBLIC": {
        "CIS_AWS_3_0": ("2.1.4",),
        "SOC2": ("CC6.6", "CC6.7"),
        "NIST_800_53": ("AC-3", "SC-7"),
        "PCI_DSS_4_0": ("1.4.4",),
    },
    "S3_BUCKET_UNENCRYPTED": {
        "CIS_AWS_3_0": (),
        "SOC2": ("CC6.7",),
        "NIST_800_53": ("SC-28",),
        "PCI_DSS_4_0": ("3.5.1",),
    },
    "S3_BUCKET_VERSIONING_DISABLED": {
        "CIS_AWS_3_0": (),
        "SOC2": ("A1.2",),
        "NIST_800_53": ("CP-9",),
        "PCI_DSS_4_0": (),
    },
    "EBS_VOLUME_UNENCRYPTED": {
        "CIS_AWS_3_0": ("2.2.1",),
        "SOC2": ("CC6.7",),
        "NIST_800_53": ("SC-28",),
        "PCI_DSS_4_0": (),
    },
    "RDS_INSTANCE_PUBLIC": {
        "CIS_AWS_3_0": ("2.3.2",),
        "SOC2": ("CC6.6",),
        "NIST_800_53": ("SC-7",),
        "PCI_DSS_4_0": ("1.4.4",),
    },
    "RDS_SNAPSHOT_PUBLIC": {
        "CIS_AWS_3_0": ("2.3.1",),
        "SOC2": ("CC6.6", "CC6.7"),
        "NIST_800_53": ("AC-3", "SC-7"),
        "PCI_DSS_4_0": (),
    },
    "RDS_CLUSTER_SNAPSHOT_PUBLIC": {
        "CIS_AWS_3_0": ("2.3.1",),
        "SOC2": ("CC6.6", "CC6.7"),
        "NIST_800_53": ("AC-3", "SC-7"),
        "PCI_DSS_4_0": (),
    },
    "CLOUDTRAIL_NOT_MULTI_REGION": {
        "CIS_AWS_3_0": ("3.1",),
        "SOC2": ("CC7.2",),
        "NIST_800_53": ("AU-2", "AU-12"),
        "PCI_DSS_4_0": (),
    },
    "CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE": {
        "CIS_AWS_3_0": ("3.1",),
        "SOC2": ("CC7.2",),
        "NIST_800_53": ("AU-2", "AU-12"),
        "PCI_DSS_4_0": (),
    },
    "KMS_KEY_ROTATION_DISABLED": {
        "CIS_AWS_3_0": ("3.6",),
        "SOC2": ("CC6.7",),
        "NIST_800_53": ("SC-12",),
        "PCI_DSS_4_0": ("3.7.4",),
    },
    "SSH_PORT_OPEN": {
        "CIS_AWS_3_0": ("5.2",),
        "SOC2": ("CC6.6",),
        "NIST_800_53": ("CM-7", "SC-7"),
        "PCI_DSS_4_0": ("1.3.1",),
    },
    "RDP_PORT_OPEN": {
        "CIS_AWS_3_0": ("5.3",),
        "SOC2": ("CC6.6",),
        "NIST_800_53": ("SC-7",),
        "PCI_DSS_4_0": ("1.3.1",),
    },
    "UNRESTRICTED_ALL_TRAFFIC": {
        "CIS_AWS_3_0": ("5.4",),
        "SOC2": ("CC6.6",),
        "NIST_800_53": ("AC-4", "SC-7"),
        "PCI_DSS_4_0": ("1.3.1",),
    },
    "DEFAULT_VPC_IN_USE": {
        "CIS_AWS_3_0": ("5.5",),
        "SOC2": ("CC6.6",),
        "NIST_800_53": ("CM-6",),
        "PCI_DSS_4_0": (),
    },
    "LAMBDA_PUBLIC_POLICY": {
        "CIS_AWS_3_0": ("1.16",),
        "SOC2": ("CC6.1", "CC6.6"),
        "NIST_800_53": ("AC-3", "SC-7"),
        "PCI_DSS_4_0": ("7.2.1",),
    },
    "LAMBDA_FUNCTION_URL_PUBLIC": {
        "CIS_AWS_3_0": ("1.16",),
        "SOC2": ("CC6.1", "CC6.6"),
        "NIST_800_53": ("AC-3", "SC-7"),
        "PCI_DSS_4_0": ("7.2.1",),
    },
    "LAMBDA_EXECUTION_ROLE_OVERPRIVILEGED": {
        "CIS_AWS_3_0": ("1.16",),
        "SOC2": ("CC6.1", "CC6.3"),
        "NIST_800_53": ("AC-6",),
        "PCI_DSS_4_0": ("7.2.1",),
    },
    "LAMBDA_RUNTIME_DEPRECATED": {
        "CIS_AWS_3_0": (),
        "SOC2": ("CC7.1",),
        "NIST_800_53": ("SI-2",),
        "PCI_DSS_4_0": ("12.3.4",),
    },
    "EKS_PUBLIC_ENDPOINT_UNRESTRICTED": {
        "CIS_AWS_3_0": ("5.2",),
        "SOC2": ("CC6.6",),
        "NIST_800_53": ("SC-7",),
        "PCI_DSS_4_0": ("1.4.4",),
    },
    "EKS_AUDIT_LOGGING_DISABLED": {
        "CIS_AWS_3_0": (),
        "SOC2": ("CC7.2",),
        "NIST_800_53": ("AU-2", "AU-12"),
        "PCI_DSS_4_0": ("10.2.1",),
    },
    "EKS_SECRETS_NOT_ENCRYPTED": {
        "CIS_AWS_3_0": (),
        "SOC2": ("CC6.7",),
        "NIST_800_53": ("SC-28",),
        "PCI_DSS_4_0": (),
    },
    "SECRETS_MANAGER_ROTATION_DISABLED": {
        "CIS_AWS_3_0": (),
        "SOC2": ("CC6.1", "CC6.7"),
        "NIST_800_53": ("AC-2(1)",),
        "PCI_DSS_4_0": ("8.3.9", "8.6.3"),
    },
    "GUARDDUTY_NOT_ENABLED": {
        "CIS_AWS_3_0": (),
        "SOC2": ("CC7.2",),
        "NIST_800_53": ("SI-4",),
        "PCI_DSS_4_0": ("11.5.1",),
    },
}

# Documented non-mappings used by tests and audit reports. Keys are rule IDs.
INTENTIONAL_NON_MAPPINGS: dict[str, dict[str, str]] = {
    "S3_BUCKET_UNENCRYPTED": {
        "CIS_AWS_3_0": "CIS AWS v3.0 2.1.1 requires TLS for S3, not default bucket encryption.",
    },
    "S3_BUCKET_VERSIONING_DISABLED": {
        "CIS_AWS_3_0": "CIS AWS v3.0.0 2.1.2 is MFA Delete, not bucket versioning.",
        "PCI_DSS_4_0": "PCI-DSS v4.0 has no S3 bucket versioning requirement.",
    },
    "EBS_VOLUME_UNENCRYPTED": {
        "PCI_DSS_4_0": "PCI-DSS v4.0 3.5.1 applies to stored PAN; ACA cannot prove an EBS volume stores cardholder data.",
    },
    "RDS_SNAPSHOT_PUBLIC": {
        "PCI_DSS_4_0": "Security Hub RDS.1 is mapped to PCI DSS v3.2.1 only, not PCI-DSS v4.0.",
    },
    "RDS_CLUSTER_SNAPSHOT_PUBLIC": {
        "PCI_DSS_4_0": "Security Hub RDS.1 is mapped to PCI DSS v3.2.1 only, not PCI-DSS v4.0.",
    },
    "CLOUDTRAIL_NOT_MULTI_REGION": {
        "PCI_DSS_4_0": "PCI-DSS v4.0 10.2.1 requires audit logs, not a multi-region CloudTrail trail.",
    },
    "CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE": {
        "PCI_DSS_4_0": "PCI-DSS v4.0 10.2.1 requires audit logs, not complete CloudTrail management-event selectors.",
    },
    "DEFAULT_VPC_IN_USE": {
        "PCI_DSS_4_0": "PCI-DSS v4.0 has no requirement that workloads avoid the default VPC.",
    },
    "LAMBDA_RUNTIME_DEPRECATED": {
        "CIS_AWS_3_0": "CIS AWS Foundations Benchmark v3.0 has no Lambda runtime control.",
    },
    "EKS_AUDIT_LOGGING_DISABLED": {
        "CIS_AWS_3_0": "CIS AWS Foundations Benchmark v3.0 has no EKS audit-logging control.",
    },
    "EKS_SECRETS_NOT_ENCRYPTED": {
        "CIS_AWS_3_0": "CIS AWS Foundations Benchmark v3.0 has no EKS secrets-encryption control.",
        "PCI_DSS_4_0": "PCI-DSS v4.0 has no EKS Kubernetes secrets envelope-encryption requirement.",
    },
    "SECRETS_MANAGER_ROTATION_DISABLED": {
        "CIS_AWS_3_0": "CIS AWS Foundations Benchmark v3.0 has no Secrets Manager rotation control.",
    },
    "GUARDDUTY_NOT_ENABLED": {
        "CIS_AWS_3_0": "CIS AWS Foundations Benchmark v3.0 has no GuardDuty control.",
    },
}


def _validate_catalog() -> None:
    missing = set(RULE_WEIGHTS) - set(RULE_COMPLIANCE_MAP)
    extra = set(RULE_COMPLIANCE_MAP) - set(RULE_WEIGHTS)
    if missing or extra:
        raise RuntimeError(
            f"Compliance mapping out of sync with RULE_WEIGHTS: missing={sorted(missing)}, extra={sorted(extra)}"
        )
    for fw_id in FRAMEWORKS:
        if fw_id not in CONTROLS:
            raise RuntimeError(f"Framework {fw_id} is missing a control catalog")
    for rule, mapping in RULE_COMPLIANCE_MAP.items():
        if set(mapping) != set(FRAMEWORKS):
            raise RuntimeError(f"Rule {rule} is missing framework keys: {sorted(set(FRAMEWORKS) - set(mapping))}")
        if not any(mapping.values()):
            raise RuntimeError(f"Rule {rule} has no compliance controls mapped")
        documented = INTENTIONAL_NON_MAPPINGS.get(rule, {})
        for fw_id, control_ids in mapping.items():
            if fw_id not in FRAMEWORKS:
                raise RuntimeError(f"Unknown framework {fw_id} for rule {rule}")
            if not control_ids and fw_id not in documented and fw_id in ("CIS_AWS_3_0", "PCI_DSS_4_0"):
                raise RuntimeError(f"Rule {rule} has an undocumented empty mapping for {fw_id}")
            for cid in control_ids:
                if cid not in CONTROLS[fw_id]:
                    raise RuntimeError(f"Unknown control {fw_id}:{cid} for rule {rule}")
    for rule, notes in INTENTIONAL_NON_MAPPINGS.items():
        mapping = RULE_COMPLIANCE_MAP.get(rule)
        if mapping is None:
            raise RuntimeError(f"Intentional non-mapping references unknown rule {rule}")
        for fw_id in notes:
            if mapping.get(fw_id):
                raise RuntimeError(f"Intentional non-mapping for {rule}/{fw_id} conflicts with mapped controls")


_validate_catalog()


def controls_for_rule(rule: str) -> list[dict[str, str]]:
    """Return ordered compliance control badges for a built-in rule."""
    mapping = RULE_COMPLIANCE_MAP.get(str(rule or "").strip())
    if not mapping:
        return []
    result: list[dict[str, str]] = []
    for fw_id in FRAMEWORKS:
        fw = FRAMEWORKS[fw_id]
        for cid in mapping.get(fw_id, ()):
            ctrl = CONTROLS[fw_id][cid]
            result.append({
                "framework": fw_id,
                "framework_name": fw["short_name"],
                "control_id": cid,
                "title": ctrl["title"],
                "section": ctrl["section"],
            })
    return result


def attach_compliance_to_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return finding dicts annotated with deterministic ``compliance`` control tags."""
    enriched: list[dict[str, Any]] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        enriched.append({
            **item,
            "compliance": controls_for_rule(str(item.get("rule") or "")),
        })
    return enriched


def get_compliance_catalog(framework: str = "") -> dict[str, Any]:
    """Return the static framework and rule-to-control mapping catalog."""
    clean_fw = (framework or "").strip().upper()
    if clean_fw and clean_fw not in FRAMEWORKS:
        raise ValueError(f"Unknown compliance framework '{framework}'. Supported: {', '.join(FRAMEWORKS)}")

    fw_ids = [clean_fw] if clean_fw else list(FRAMEWORKS)
    frameworks_out: dict[str, Any] = {}
    for fw_id in fw_ids:
        control_rules: dict[str, list[str]] = {cid: [] for cid in CONTROLS[fw_id]}
        for rule, mapping in RULE_COMPLIANCE_MAP.items():
            for cid in mapping.get(fw_id, ()):
                control_rules[cid].append(rule)
        frameworks_out[fw_id] = {
            **FRAMEWORKS[fw_id],
            "controls": [
                {
                    **CONTROLS[fw_id][cid],
                    "rules": sorted(control_rules[cid]),
                }
                for cid in CONTROLS[fw_id]
            ],
        }

    rules_out = {
        rule: [
            item for item in controls_for_rule(rule)
            if not clean_fw or item["framework"] == clean_fw
        ]
        for rule in sorted(RULE_COMPLIANCE_MAP)
    }
    non_mappings = {
        rule: {
            fw_id: reason
            for fw_id, reason in notes.items()
            if not clean_fw or fw_id == clean_fw
        }
        for rule, notes in INTENTIONAL_NON_MAPPINGS.items()
        if not clean_fw or clean_fw in notes
    }
    return {
        "frameworks": frameworks_out,
        "rules": rules_out,
        "mapped_rule_count": len(RULE_COMPLIANCE_MAP),
        "intentional_non_mappings": non_mappings,
    }


def _control_rules_index(framework_id: str) -> dict[str, list[str]]:
    index: dict[str, list[str]] = {cid: [] for cid in CONTROLS[framework_id]}
    for rule, mapping in RULE_COMPLIANCE_MAP.items():
        for cid in mapping.get(framework_id, ()):
            index[cid].append(rule)
    return {cid: sorted(rules) for cid, rules in index.items()}


def compliance_summary(
    coverage: dict[str, Any] | None,
    findings: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    """Compute per-framework and per-control compliance rollups from coverage & findings.

    Follows fail-closed assessment semantics:
      - ``fail``: at least one mapped rule produced an active (non-suppressed) finding.
      - ``unknown``: no active findings, but at least one mapped rule is incomplete/failed/missing.
      - ``not_applicable``: all mapped rules completed with ``evaluated_count == 0``.
      - ``pass``: all mapped rules completed with ``evaluated_count > 0`` and 0 active findings.
    """
    cov_rules = (coverage or {}).get("rules") if isinstance(coverage, dict) else {}
    if not isinstance(cov_rules, dict):
        cov_rules = {}
    items = findings if isinstance(findings, list) else []

    active_by_rule: dict[str, list[str]] = {}
    suppressed_by_rule: dict[str, list[str]] = {}
    for finding in items:
        if not isinstance(finding, dict):
            continue
        rule = str(finding.get("rule") or "")
        fid = str(finding.get("finding_id") or "")
        if finding.get("lifecycle_state") == "suppressed":
            suppressed_by_rule.setdefault(rule, []).append(fid)
        else:
            active_by_rule.setdefault(rule, []).append(fid)

    frameworks_result: dict[str, Any] = {}
    for fw_id, fw_meta in FRAMEWORKS.items():
        ctrl_rules_map = _control_rules_index(fw_id)
        control_results: list[dict[str, Any]] = []
        counts = {"pass": 0, "fail": 0, "unknown": 0, "not_applicable": 0}

        for cid, ctrl_meta in CONTROLS[fw_id].items():
            mapped_rules = ctrl_rules_map[cid]
            active_ids: list[str] = []
            suppressed_ids: list[str] = []
            unknown_rules: list[str] = []
            evaluated_total = 0

            for rule in mapped_rules:
                active_ids.extend(active_by_rule.get(rule, ()))
                suppressed_ids.extend(suppressed_by_rule.get(rule, ()))
                rule_cov = cov_rules.get(rule)
                if not isinstance(rule_cov, dict) or rule_cov.get("status") != "complete":
                    unknown_rules.append(rule)
                else:
                    ev = rule_cov.get("evaluated_count")
                    evaluated_total += ev if isinstance(ev, int) and ev > 0 else 0

            if active_ids:
                status = "fail"
            elif unknown_rules:
                status = "unknown"
            elif evaluated_total == 0:
                status = "not_applicable"
            else:
                status = "pass"

            counts[status] += 1
            control_results.append({
                "control_id": cid,
                "title": ctrl_meta["title"],
                "section": ctrl_meta["section"],
                "status": status,
                "rules": mapped_rules,
                "active_finding_count": len(active_ids),
                "active_finding_ids": sorted(fid for fid in active_ids if fid),
                "suppressed_finding_count": len(suppressed_ids),
                "evaluated_resources": evaluated_total,
                "unknown_rules": unknown_rules,
            })

        applicable = counts["pass"] + counts["fail"]
        if counts["unknown"] == 0 and applicable > 0:
            pass_rate_pct: int | None = round(counts["pass"] / applicable * 100)
        else:
            pass_rate_pct = None

        frameworks_result[fw_id] = {
            **fw_meta,
            "total_controls": len(control_results),
            "passed": counts["pass"],
            "failed": counts["fail"],
            "unknown": counts["unknown"],
            "not_applicable": counts["not_applicable"],
            "pass_rate_pct": pass_rate_pct,
            "controls": control_results,
        }

    return {
        "frameworks": frameworks_result,
        "mapped_rules_total": len(RULE_COMPLIANCE_MAP),
    }
