"""One coverage contract for inventory and security assessments."""
from datetime import datetime, timezone

SERVICE_ITEMS = {
    "ec2": "instances",
    "s3": "buckets",
    "iam": "users",
    "security_groups": "security_groups",
    "vpc": "vpcs",
    "ebs": "volumes",
    "rds": "instances",
    "cloudtrail": "trails",
    "kms": "keys",
    "lambda": "functions",
    "eks": "clusters",
    "secrets_manager": "secrets",
    "guardduty": "detectors",
}


def scan_coverage(scan):
    services = {}
    for name, key in SERVICE_ITEMS.items():
        data = scan.get(name, {})
        if not isinstance(data, dict):
            data = {}
        items = data.get(key)
        valid = isinstance(items, list) and all(isinstance(item, dict) for item in items)
        state = {"ok": "complete", "partial": "partial", "error": "failed"}.get(data.get("status"), "failed")
        if data.get("coverage", state) != state:
            state = "failed"
        if not valid or state not in ("complete", "partial", "failed"):
            state = "failed"
        services[name] = {
            "status": state,
            "observed_count": len(items) if valid else None,
            "inventory_complete": data.get("inventory_complete", state == "complete"),
            "errors": data.get("errors", []) or ([] if state == "complete" else [{"message": data.get("error") or "Service was not inspected"}]),
            "started_at": data.get("started_at"),
            "completed_at": data.get("completed_at"),
        }
        if data.get("scope"):
            services[name]["scope"] = data["scope"]
    rules = rule_coverage(scan, services)
    states = [service["status"] for service in services.values()] + [rule["status"] for rule in rules.values()]
    status = "complete" if all(s == "complete" for s in states) else "failed" if all(s == "failed" for s in states) else "partial"
    return {"status": status, "services": services, "rules": rules}


def assessment(scan, finding_states=None):
    from services.security_analyzer import run_security_analysis
    coverage = scan_coverage(scan)
    usable = {name: data for name, data in scan.items() if name in SERVICE_ITEMS and coverage["services"][name]["status"] != "failed"}
    if isinstance(scan.get("aws_identity"), dict):
        usable["aws_identity"] = scan["aws_identity"]
    # Invalid entries remain unknown in coverage, but cannot suppress valid peers.
    if "security_groups" in usable:
        usable["security_groups"] = {
            **usable["security_groups"],
            "security_groups": [
                {
                    **item,
                    "open_to_internet": [entry for entry in item.get("open_to_internet", []) if isinstance(entry, dict)]
                    if isinstance(item.get("open_to_internet"), list) else [],
                }
                for item in usable["security_groups"]["security_groups"]
            ],
        }
    from services.compliance import compliance_summary, controls_for_rule
    findings = run_security_analysis(usable)
    states_map = finding_states if isinstance(finding_states, dict) else {}
    for finding in findings:
        finding["compliance"] = controls_for_rule(finding.get("rule", ""))
        if scan.get("scan_id"):
            finding["scan_id"] = scan["scan_id"]
            finding["aws_identity"] = scan.get("aws_identity")
        state_rec = states_map.get(finding["finding_id"])
        if (
            isinstance(state_rec, dict)
            and state_rec.get("state") in ("acknowledged", "suppressed")
            and not state_rec.get("is_expired")
        ):
            finding["lifecycle_state"] = state_rec["state"]
            finding["state_detail"] = {
                "state": state_rec["state"],
                "reason": state_rec.get("reason", ""),
                "actor": state_rec.get("actor", ""),
                "updated_at": state_rec.get("updated_at"),
                "expires_at": state_rec.get("expires_at"),
            }
        else:
            finding["lifecycle_state"] = "active"
            finding["state_detail"] = None

    from services.health_score import health_score
    score = health_score(coverage, findings)
    compliance = compliance_summary(coverage, findings)
    counts = {level: sum(f["severity"] == level for f in findings) for level in ("HIGH", "MEDIUM", "LOW")}
    active_findings = [f for f in findings if f["lifecycle_state"] != "suppressed"]
    active_counts = {level: sum(f["severity"] == level for f in active_findings) for level in ("HIGH", "MEDIUM", "LOW")}
    suppressed_count = len(findings) - len(active_findings)
    acknowledged_count = sum(1 for f in findings if f["lifecycle_state"] == "acknowledged")
    errors = {name: service["errors"] for name, service in coverage["services"].items() if service["status"] != "complete"}
    if coverage["status"] != "complete":
        summary = f"Assessment {coverage['status']}: {len(findings)} confirmed finding(s) in inspected data. Uninspected resources and unknown details may contain additional issues."
    elif findings:
        suffix = f" ({suppressed_count} suppressed)" if suppressed_count else ""
        summary = f"The built-in checks found {len(findings)} issue(s) within the inspected scope{suffix}."
    else:
        summary = "No findings in the completed built-in checks. This limited assessment does not establish that the AWS account is secure."
    return {
        "status": coverage["status"],
        "coverage": coverage,
        "findings": findings,
        "total_findings": len(findings),
        "active_findings_count": len(active_findings),
        "suppressed_findings_count": suppressed_count,
        "acknowledged_findings_count": acknowledged_count,
        "severity_counts": counts,
        "active_severity_counts": active_counts,
        "health_score": score,
        "compliance": compliance,
        "errors": errors,
        "scan_id": scan.get("scan_id"),
        "aws_identity": scan.get("aws_identity"),
        "started_at": scan.get("started_at"),
        "completed_at": scan.get("completed_at") or datetime.now(timezone.utc).isoformat(),
        "llm_summary": summary,
    }


def _iso_valid(value):
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        datetime.fromisoformat(value.strip())
        return True
    except (ValueError, TypeError):
        return False


def rule_coverage(scan, services):
    """Expose field-level unknowns even when list/inventory operations succeeded."""
    def login_known(user):
        value = user.get("last_login")
        if value == "Never":
            value = user.get("created")
        return _iso_valid(value)

    def rules_known(item):
        entries = item.get("open_to_internet")
        if not isinstance(entries, list):
            return False
        for entry in entries:
            if not isinstance(entry, dict):
                return False
            protocol = str(entry.get("protocol"))
            if protocol in ("tcp", "6", "udp", "17"):
                start, end = entry.get("port"), entry.get("to_port", entry.get("port"))
                if not isinstance(start, int) or not isinstance(end, int) or not 0 <= start <= end <= 65535:
                    return False
            elif protocol not in ("-1", "icmp", "icmpv6") and not (protocol.isdigit() and 0 <= int(protocol) <= 255):
                return False
        return True

    checks = {
        "SSH_PORT_OPEN": ("security_groups", rules_known),
        "RDP_PORT_OPEN": ("security_groups", rules_known),
        "UNRESTRICTED_ALL_TRAFFIC": ("security_groups", rules_known),
        "S3_BUCKET_PUBLIC": ("s3", lambda item: isinstance(item.get("is_public"), bool)),
        "IAM_USER_NO_MFA": ("iam", lambda item: isinstance(item.get("has_mfa"), bool)),
        "IAM_USER_INACTIVE": ("iam", login_known),
        "DEFAULT_VPC_IN_USE": ("vpc", lambda item: isinstance(item.get("is_default"), bool)),
        "EBS_VOLUME_UNENCRYPTED": ("ebs", lambda item: isinstance(item.get("encrypted"), bool)),
        "RDS_INSTANCE_PUBLIC": ("rds", lambda item: isinstance(item.get("publicly_accessible"), bool)),
        "LAMBDA_PUBLIC_POLICY": ("lambda", lambda item: isinstance(item.get("has_public_policy"), bool)),
        "EKS_PUBLIC_ENDPOINT_UNRESTRICTED": ("eks", lambda item: isinstance(item.get("public_endpoint_unrestricted"), bool)),
        "SECRETS_MANAGER_ROTATION_DISABLED": ("secrets_manager", lambda item: isinstance(item.get("rotation_enabled"), bool)),
    }
    result = {}
    for rule, (service, known) in checks.items():
        data = scan.get(service, {})
        items = data.get(SERVICE_ITEMS[service], []) if isinstance(data, dict) else []
        if not isinstance(items, list):
            items = []
        unknown = [
            item.get("id") or item.get("name") or item.get("username") or "unknown"
            for item in items if isinstance(item, dict) and not known(item)
        ]
        state = services[service]["status"]
        result[rule] = {
            "status": "partial" if unknown and state != "failed" else state,
            "unknown_resources": unknown,
            "evaluated_count": sum(isinstance(item, dict) and known(item) for item in items) if state != "failed" else 0,
            "observed_count": len(items),
        }

    # Account-level IAM rules: root MFA and account password policy
    iam_data = scan.get("iam", {}) if isinstance(scan.get("iam"), dict) else {}
    iam_state = services["iam"]["status"]
    if iam_state == "failed":
        result["IAM_ROOT_NO_MFA"] = {"status": "failed", "unknown_resources": [], "evaluated_count": 0, "observed_count": 0}
        result["IAM_PASSWORD_POLICY_WEAK"] = {"status": "failed", "unknown_resources": [], "evaluated_count": 0, "observed_count": 0}
        result["IAM_ACCESS_KEY_STALE"] = {"status": "failed", "unknown_resources": [], "evaluated_count": 0, "observed_count": 0}
    else:
        if "root_mfa_enabled" not in iam_data:
            result["IAM_ROOT_NO_MFA"] = {"status": iam_state, "unknown_resources": [], "evaluated_count": 0, "observed_count": 0}
        elif isinstance(iam_data.get("root_mfa_enabled"), bool):
            result["IAM_ROOT_NO_MFA"] = {"status": iam_state, "unknown_resources": [], "evaluated_count": 1, "observed_count": 1}
        else:
            result["IAM_ROOT_NO_MFA"] = {"status": "partial", "unknown_resources": ["root-account"], "evaluated_count": 0, "observed_count": 1}

        if "password_policy" not in iam_data:
            result["IAM_PASSWORD_POLICY_WEAK"] = {"status": iam_state, "unknown_resources": [], "evaluated_count": 0, "observed_count": 0}
        elif isinstance(iam_data.get("password_policy"), dict) and isinstance(iam_data["password_policy"].get("exists"), bool):
            result["IAM_PASSWORD_POLICY_WEAK"] = {"status": iam_state, "unknown_resources": [], "evaluated_count": 1, "observed_count": 1}
        else:
            result["IAM_PASSWORD_POLICY_WEAK"] = {"status": "partial", "unknown_resources": ["account-password-policy"], "evaluated_count": 0, "observed_count": 1}

        # Stale active IAM access keys
        key_unknown = []
        key_observed = 0
        key_evaluated = 0
        for user in iam_data.get("users", []) if isinstance(iam_data.get("users"), list) else []:
            if not isinstance(user, dict) or "access_keys" not in user:
                continue
            username = user.get("username") or "unknown"
            keys = user.get("access_keys")
            if not isinstance(keys, list):
                key_observed += 1
                key_unknown.append(username)
                continue
            for key in keys:
                if not isinstance(key, dict):
                    key_observed += 1
                    key_unknown.append(username)
                    continue
                if key.get("status") != "Active":
                    continue
                key_observed += 1
                last_used = key.get("last_used")
                known = (
                    key.get("last_used_status") != "unknown"
                    and last_used is not None
                    and (_iso_valid(key.get("created")) if last_used == "Never" else _iso_valid(str(last_used)))
                )
                if known:
                    key_evaluated += 1
                else:
                    key_unknown.append(f"{username}/{key.get('key_id', 'unknown')}")
        result["IAM_ACCESS_KEY_STALE"] = {
            "status": "partial" if key_unknown else iam_state,
            "unknown_resources": key_unknown,
            "evaluated_count": key_evaluated,
            "observed_count": key_observed,
        }

    # Manual RDS snapshots & Aurora DB cluster snapshots
    rds_data = scan.get("rds", {}) if isinstance(scan.get("rds"), dict) else {}
    rds_state = services["rds"]["status"]
    if rds_state == "failed":
        result["RDS_SNAPSHOT_PUBLIC"] = {"status": "failed", "unknown_resources": [], "evaluated_count": 0, "observed_count": 0}
        result["RDS_CLUSTER_SNAPSHOT_PUBLIC"] = {"status": "failed", "unknown_resources": [], "evaluated_count": 0, "observed_count": 0}
    else:
        snapshots = rds_data.get("snapshots", []) if "snapshots" in rds_data else []
        if not isinstance(snapshots, list):
            result["RDS_SNAPSHOT_PUBLIC"] = {"status": "partial", "unknown_resources": ["rds-snapshots"], "evaluated_count": 0, "observed_count": 0}
        else:
            snap_unknown = [
                snap.get("id") or "unknown"
                for snap in snapshots if isinstance(snap, dict) and not isinstance(snap.get("is_public"), bool)
            ]
            snap_incomplete = rds_data.get("snapshots_inventory_complete") is False
            result["RDS_SNAPSHOT_PUBLIC"] = {
                "status": "partial" if (snap_unknown or snap_incomplete) else rds_state,
                "unknown_resources": snap_unknown,
                "evaluated_count": sum(isinstance(snap, dict) and isinstance(snap.get("is_public"), bool) for snap in snapshots),
                "observed_count": len(snapshots),
            }

        cluster_snaps = rds_data.get("cluster_snapshots", []) if "cluster_snapshots" in rds_data else []
        if not isinstance(cluster_snaps, list):
            result["RDS_CLUSTER_SNAPSHOT_PUBLIC"] = {"status": "partial", "unknown_resources": ["rds-cluster-snapshots"], "evaluated_count": 0, "observed_count": 0}
        else:
            csnap_unknown = [
                snap.get("id") or "unknown"
                for snap in cluster_snaps if isinstance(snap, dict) and not isinstance(snap.get("is_public"), bool)
            ]
            csnap_incomplete = rds_data.get("cluster_snapshots_inventory_complete") is False
            result["RDS_CLUSTER_SNAPSHOT_PUBLIC"] = {
                "status": "partial" if (csnap_unknown or csnap_incomplete) else rds_state,
                "unknown_resources": csnap_unknown,
                "evaluated_count": sum(isinstance(snap, dict) and isinstance(snap.get("is_public"), bool) for snap in cluster_snaps),
                "observed_count": len(cluster_snaps),
            }

    # Account-level CloudTrail rules (multi-region + management event selectors)
    ct_data = scan.get("cloudtrail", {}) if isinstance(scan.get("cloudtrail"), dict) else {}
    ct_state = services["cloudtrail"]["status"]
    if ct_state == "failed":
        result["CLOUDTRAIL_NOT_MULTI_REGION"] = {"status": "failed", "unknown_resources": [], "evaluated_count": 0, "observed_count": 0}
        result["CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE"] = {"status": "failed", "unknown_resources": [], "evaluated_count": 0, "observed_count": 0}
    else:
        if "has_active_multi_region_trail" not in ct_data:
            result["CLOUDTRAIL_NOT_MULTI_REGION"] = {"status": ct_state, "unknown_resources": [], "evaluated_count": 0, "observed_count": 0}
        elif isinstance(ct_data.get("has_active_multi_region_trail"), bool):
            result["CLOUDTRAIL_NOT_MULTI_REGION"] = {"status": ct_state, "unknown_resources": [], "evaluated_count": 1, "observed_count": 1}
        else:
            result["CLOUDTRAIL_NOT_MULTI_REGION"] = {"status": "partial", "unknown_resources": ["cloudtrail"], "evaluated_count": 0, "observed_count": 1}

        if "has_active_management_event_trail" not in ct_data or ct_data.get("has_active_multi_region_trail") is False:
            result["CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE"] = {"status": ct_state, "unknown_resources": [], "evaluated_count": 0, "observed_count": 0}
        elif isinstance(ct_data.get("has_active_management_event_trail"), bool):
            result["CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE"] = {"status": ct_state, "unknown_resources": [], "evaluated_count": 1, "observed_count": 1}
        else:
            result["CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE"] = {
                "status": "partial",
                "unknown_resources": ["cloudtrail-event-selectors"],
                "evaluated_count": 0,
                "observed_count": 1,
            }

    # KMS automatic rotation (applicable only to enabled customer-managed symmetric AWS_KMS keys)
    kms_data = scan.get("kms", {}) if isinstance(scan.get("kms"), dict) else {}
    kms_state = services["kms"]["status"]
    if kms_state == "failed":
        result["KMS_KEY_ROTATION_DISABLED"] = {"status": "failed", "unknown_resources": [], "evaluated_count": 0, "observed_count": 0}
    else:
        kms_keys = kms_data.get("keys", []) if isinstance(kms_data.get("keys"), list) else []
        kms_unknown = []
        kms_evaluated = 0
        kms_observed = 0
        for key in kms_keys:
            if not isinstance(key, dict):
                kms_observed += 1
                kms_unknown.append("unknown")
                continue
            applicable = key.get("rotation_applicable")
            if applicable is False:
                continue
            kms_observed += 1
            if applicable is True and isinstance(key.get("key_rotation_enabled"), bool):
                kms_evaluated += 1
            else:
                kms_unknown.append(key.get("id") or "unknown")
        result["KMS_KEY_ROTATION_DISABLED"] = {
            "status": "partial" if kms_unknown else kms_state,
            "unknown_resources": kms_unknown,
            "evaluated_count": kms_evaluated,
            "observed_count": kms_observed,
        }

    # Lambda deprecated managed runtimes (skip container-image functions)
    lambda_data = scan.get("lambda", {}) if isinstance(scan.get("lambda"), dict) else {}
    lambda_state = services["lambda"]["status"]
    if lambda_state == "failed":
        result["LAMBDA_RUNTIME_DEPRECATED"] = {"status": "failed", "unknown_resources": [], "evaluated_count": 0, "observed_count": 0}
    else:
        fns = lambda_data.get("functions", []) if isinstance(lambda_data.get("functions"), list) else []
        rt_unknown = []
        rt_evaluated = 0
        rt_observed = 0
        for fn in fns:
            if not isinstance(fn, dict):
                rt_observed += 1
                rt_unknown.append("unknown")
                continue
            if fn.get("package_type") == "Image":
                continue
            rt_observed += 1
            runtime = fn.get("runtime")
            if isinstance(runtime, str) and runtime.strip():
                rt_evaluated += 1
            else:
                rt_unknown.append(fn.get("name") or fn.get("id") or "unknown")
        result["LAMBDA_RUNTIME_DEPRECATED"] = {
            "status": "partial" if rt_unknown else lambda_state,
            "unknown_resources": rt_unknown,
            "evaluated_count": rt_evaluated,
            "observed_count": rt_observed,
        }

    # Extended field-level checks on S3, Lambda, and EKS.
    # Real scanners always populate these keys (True/False/None); skipping items where
    # the key is absent keeps legacy/minimal scan fixtures backwards-compatible while
    # strictly marking None/malformed fields as partial (unknown).
    optional_bool_checks = (
        ("S3_BUCKET_UNENCRYPTED", "s3", "encryption_enabled"),
        ("S3_BUCKET_VERSIONING_DISABLED", "s3", "versioning_enabled"),
        ("LAMBDA_FUNCTION_URL_PUBLIC", "lambda", "has_public_function_url"),
        ("LAMBDA_EXECUTION_ROLE_OVERPRIVILEGED", "lambda", "execution_role_overprivileged"),
        ("EKS_AUDIT_LOGGING_DISABLED", "eks", "audit_logging_enabled"),
        ("EKS_SECRETS_NOT_ENCRYPTED", "eks", "secrets_encrypted"),
    )
    for rule, service, field in optional_bool_checks:
        svc_state = services[service]["status"]
        if svc_state == "failed":
            result[rule] = {"status": "failed", "unknown_resources": [], "evaluated_count": 0, "observed_count": 0}
            continue
        svc_data = scan.get(service, {}) if isinstance(scan.get(service), dict) else {}
        svc_items = svc_data.get(SERVICE_ITEMS[service], [])
        if not isinstance(svc_items, list):
            svc_items = []
        opt_unknown = []
        opt_evaluated = 0
        opt_observed = 0
        for item in svc_items:
            if not isinstance(item, dict):
                opt_observed += 1
                opt_unknown.append("unknown")
                continue
            if field not in item:
                continue
            opt_observed += 1
            if isinstance(item.get(field), bool):
                opt_evaluated += 1
            else:
                opt_unknown.append(item.get("name") or item.get("id") or "unknown")
        result[rule] = {
            "status": "partial" if opt_unknown else svc_state,
            "unknown_resources": opt_unknown,
            "evaluated_count": opt_evaluated,
            "observed_count": opt_observed,
        }

    # Account/region-level GuardDuty detector enablement rule
    gd_data = scan.get("guardduty", {}) if isinstance(scan.get("guardduty"), dict) else {}
    gd_state = services["guardduty"]["status"]
    if gd_state == "failed":
        result["GUARDDUTY_NOT_ENABLED"] = {"status": "failed", "unknown_resources": [], "evaluated_count": 0, "observed_count": 0}
    elif "has_enabled_detector" not in gd_data:
        result["GUARDDUTY_NOT_ENABLED"] = {"status": gd_state, "unknown_resources": [], "evaluated_count": 0, "observed_count": 0}
    elif isinstance(gd_data.get("has_enabled_detector"), bool):
        result["GUARDDUTY_NOT_ENABLED"] = {"status": gd_state, "unknown_resources": [], "evaluated_count": 1, "observed_count": 1}
    else:
        result["GUARDDUTY_NOT_ENABLED"] = {
            "status": "partial",
            "unknown_resources": ["guardduty"],
            "evaluated_count": 0,
            "observed_count": 1,
        }

    return result
