"""Deterministic compliance framework mapping and control rollups (Phase 5.2 / 6.1).

Maps all 28 built-in deterministic security rules to:
  - CIS AWS Foundations Benchmark v3.0 (``CIS_AWS_3_0``)
  - SOC 2 Trust Services Criteria (``SOC2``)

Safety invariants:
  - Never mark a control ``pass`` if any mapped rule has incomplete or failed
    coverage (status != ``complete``) or missing coverage metadata.
  - Controls whose mapped rules all had ``evaluated_count == 0`` report
    ``not_applicable`` so empty resource types never inflate pass rates.
  - Framework ``pass_rate_pct`` is computed strictly from ``passed / (passed + failed)``
    and is ``None`` whenever any control is ``unknown`` or no controls are applicable.
  - Suppressed findings are excluded from failing counts while preserved in
    ``suppressed_finding_ids`` for audit transparency.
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
        "2.1.2": {
            "control_id": "2.1.2",
            "title": "Ensure S3 bucket versioning and deletion protection are enabled",
            "section": "Storage",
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
}

# Explicit mapping for all 28 built-in deterministic rules (validated against RULE_WEIGHTS).
# Rules without a direct CIS AWS Foundations v3.0 control (e.g., Lambda runtime EOL,
# EKS cluster controls, S3 default encryption, Secrets Manager rotation, GuardDuty) are
# mapped honestly to SOC 2 without fabricating CIS AWS v3.0 control IDs.
RULE_COMPLIANCE_MAP: dict[str, dict[str, tuple[str, ...]]] = {
    "IAM_ROOT_NO_MFA": {
        "CIS_AWS_3_0": ("1.5",),
        "SOC2": ("CC6.1",),
    },
    "IAM_PASSWORD_POLICY_WEAK": {
        "CIS_AWS_3_0": ("1.8", "1.9"),
        "SOC2": ("CC6.1",),
    },
    "IAM_USER_NO_MFA": {
        "CIS_AWS_3_0": ("1.10",),
        "SOC2": ("CC6.1",),
    },
    "IAM_USER_INACTIVE": {
        "CIS_AWS_3_0": ("1.12",),
        "SOC2": ("CC6.2",),
    },
    "IAM_ACCESS_KEY_STALE": {
        "CIS_AWS_3_0": ("1.14",),
        "SOC2": ("CC6.2",),
    },
    "S3_BUCKET_PUBLIC": {
        "CIS_AWS_3_0": ("2.1.4",),
        "SOC2": ("CC6.6", "CC6.7"),
    },
    "S3_BUCKET_UNENCRYPTED": {
        "CIS_AWS_3_0": (),
        "SOC2": ("CC6.7",),
    },
    "S3_BUCKET_VERSIONING_DISABLED": {
        "CIS_AWS_3_0": ("2.1.2",),
        "SOC2": ("A1.2",),
    },
    "EBS_VOLUME_UNENCRYPTED": {
        "CIS_AWS_3_0": ("2.2.1",),
        "SOC2": ("CC6.7",),
    },
    "RDS_INSTANCE_PUBLIC": {
        "CIS_AWS_3_0": ("2.3.2",),
        "SOC2": ("CC6.6",),
    },
    "RDS_SNAPSHOT_PUBLIC": {
        "CIS_AWS_3_0": ("2.3.1",),
        "SOC2": ("CC6.6", "CC6.7"),
    },
    "RDS_CLUSTER_SNAPSHOT_PUBLIC": {
        "CIS_AWS_3_0": ("2.3.1",),
        "SOC2": ("CC6.6", "CC6.7"),
    },
    "CLOUDTRAIL_NOT_MULTI_REGION": {
        "CIS_AWS_3_0": ("3.1",),
        "SOC2": ("CC7.2",),
    },
    "CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE": {
        "CIS_AWS_3_0": ("3.1",),
        "SOC2": ("CC7.2",),
    },
    "KMS_KEY_ROTATION_DISABLED": {
        "CIS_AWS_3_0": ("3.6",),
        "SOC2": ("CC6.7",),
    },
    "SSH_PORT_OPEN": {
        "CIS_AWS_3_0": ("5.2",),
        "SOC2": ("CC6.6",),
    },
    "RDP_PORT_OPEN": {
        "CIS_AWS_3_0": ("5.3",),
        "SOC2": ("CC6.6",),
    },
    "UNRESTRICTED_ALL_TRAFFIC": {
        "CIS_AWS_3_0": ("5.4",),
        "SOC2": ("CC6.6",),
    },
    "DEFAULT_VPC_IN_USE": {
        "CIS_AWS_3_0": ("5.5",),
        "SOC2": ("CC6.6",),
    },
    "LAMBDA_PUBLIC_POLICY": {
        "CIS_AWS_3_0": ("1.16",),
        "SOC2": ("CC6.1", "CC6.6"),
    },
    "LAMBDA_FUNCTION_URL_PUBLIC": {
        "CIS_AWS_3_0": ("1.16",),
        "SOC2": ("CC6.1", "CC6.6"),
    },
    "LAMBDA_EXECUTION_ROLE_OVERPRIVILEGED": {
        "CIS_AWS_3_0": ("1.16",),
        "SOC2": ("CC6.1", "CC6.3"),
    },
    "LAMBDA_RUNTIME_DEPRECATED": {
        "CIS_AWS_3_0": (),
        "SOC2": ("CC7.1",),
    },
    "EKS_PUBLIC_ENDPOINT_UNRESTRICTED": {
        "CIS_AWS_3_0": ("5.2",),
        "SOC2": ("CC6.6",),
    },
    "EKS_AUDIT_LOGGING_DISABLED": {
        "CIS_AWS_3_0": (),
        "SOC2": ("CC7.2",),
    },
    "EKS_SECRETS_NOT_ENCRYPTED": {
        "CIS_AWS_3_0": (),
        "SOC2": ("CC6.7",),
    },
    "SECRETS_MANAGER_ROTATION_DISABLED": {
        "CIS_AWS_3_0": (),
        "SOC2": ("CC6.1", "CC6.7"),
    },
    "GUARDDUTY_NOT_ENABLED": {
        "CIS_AWS_3_0": (),
        "SOC2": ("CC7.2",),
    },
}


def _validate_catalog() -> None:
    missing = set(RULE_WEIGHTS) - set(RULE_COMPLIANCE_MAP)
    extra = set(RULE_COMPLIANCE_MAP) - set(RULE_WEIGHTS)
    if missing or extra:
        raise RuntimeError(
            f"Compliance mapping out of sync with RULE_WEIGHTS: missing={sorted(missing)}, extra={sorted(extra)}"
        )
    for rule, mapping in RULE_COMPLIANCE_MAP.items():
        if not any(mapping.values()):
            raise RuntimeError(f"Rule {rule} has no compliance controls mapped")
        for fw_id, control_ids in mapping.items():
            if fw_id not in FRAMEWORKS:
                raise RuntimeError(f"Unknown framework {fw_id} for rule {rule}")
            for cid in control_ids:
                if cid not in CONTROLS[fw_id]:
                    raise RuntimeError(f"Unknown control {fw_id}:{cid} for rule {rule}")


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
    return {
        "frameworks": frameworks_out,
        "rules": rules_out,
        "mapped_rule_count": len(RULE_COMPLIANCE_MAP),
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
