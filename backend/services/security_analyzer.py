from datetime import datetime, timezone
import hashlib


NINETY_DAYS_SECONDS = 90 * 24 * 60 * 60

DEPRECATED_LAMBDA_RUNTIMES = frozenset({
    "python2.7",
    "python3.6",
    "python3.7",
    "python3.8",
    "python3.9",
    "nodejs10.x",
    "nodejs12.x",
    "nodejs14.x",
    "nodejs16.x",
    "nodejs18.x",
    "dotnetcore2.1",
    "dotnetcore3.1",
    "dotnet6",
    "java8",
    "ruby2.5",
    "ruby2.7",
    "go1.x",
    "provided",
})


def port_exposed(entry: dict, port: int) -> bool:
    if str(entry.get("protocol")) == "-1":
        return True
    protocols = ("tcp", "6", "udp", "17") if port == 3389 else ("tcp", "6")
    if str(entry.get("protocol")) not in protocols:
        return False
    start = entry.get("port")
    end = entry.get("to_port", start)
    return isinstance(start, int) and isinstance(end, int) and start <= port <= end


SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


def stable_finding_id(
    rule: str,
    resource_id: str,
    account_id: str = "",
    region: str = "",
    discriminator: str = "",
) -> str:
    """Deterministic content-addressed finding ID independent of list ordering."""
    canonical = "|".join((
        (account_id or "_").strip(),
        (region or "_").strip(),
        (rule or "_").strip(),
        (resource_id or "_").strip(),
        (discriminator or "").strip(),
    ))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"fnd_{digest}"


def _parse_iso_utc(value) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip())
    except (ValueError, TypeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def make_finding(
    finding_id: str,
    resource_id: str,
    resource_type: str,
    rule: str,
    severity: str,
    title: str,
    description: str,
    recommendation: str,
    metadata: dict,
) -> dict:
    """Create a security finding dict with the standard schema."""
    return {
        "finding_id": finding_id,
        "resource_id": resource_id,
        "resource_type": resource_type,
        "rule": rule,
        "severity": severity,
        "title": title,
        "description": description,
        "recommendation": recommendation,
        "metadata": metadata,
    }


def check_ssh_port_open(security_groups_data: dict, account_id: str = "", region: str = "") -> list:
    """Return HIGH findings for security groups with SSH (port 22) open to the internet."""
    findings = []

    try:
        if security_groups_data.get("status") not in ("ok", "partial"):
            return []

        security_groups = security_groups_data.get("security_groups", [])

        for sg in security_groups:
            sg_id = sg.get("id", "unknown")
            sg_name = sg.get("name", "unknown")

            for entry in sg.get("open_to_internet", []):
                if port_exposed(entry, 22):
                    finding_id = stable_finding_id("SSH_PORT_OPEN", sg_id, account_id=account_id, region=region)

                    findings.append(
                        make_finding(
                            finding_id=finding_id,
                            resource_id=sg_id,
                            resource_type="EC2_SECURITY_GROUP",
                            rule="SSH_PORT_OPEN",
                            severity="HIGH",
                            title="SSH port exposed to the internet",
                            description=(
                                f"Security group {sg_name} allows SSH (port 22) access "
                                f"from public IPv4 and/or IPv6 sources. This exposes the "
                                f"server to brute-force and credential attacks."
                            ),
                            recommendation=(
                                "Restrict port 22 to specific trusted IP addresses "
                                "only. Review and remove the public IPv4/IPv6 rules."
                            ),
                            metadata={
                                "port": 22,
                                "group_name": sg_name,
                                "protocol": entry.get("protocol"),
                                "from_port": entry.get("port"),
                                "to_port": entry.get("to_port", entry.get("port")),
                                "sources": entry.get("sources", []),
                            },
                        )
                    )
                    break

    except Exception:
        return []

    return findings


def check_rdp_port_open(security_groups_data: dict, account_id: str = "", region: str = "") -> list:
    """Return HIGH findings for security groups with RDP (port 3389) open to the internet."""
    findings = []

    try:
        if security_groups_data.get("status") not in ("ok", "partial"):
            return []

        security_groups = security_groups_data.get("security_groups", [])

        for sg in security_groups:
            sg_id = sg.get("id", "unknown")
            sg_name = sg.get("name", "unknown")

            for entry in sg.get("open_to_internet", []):
                if port_exposed(entry, 3389):
                    finding_id = stable_finding_id("RDP_PORT_OPEN", sg_id, account_id=account_id, region=region)

                    findings.append(
                        make_finding(
                            finding_id=finding_id,
                            resource_id=sg_id,
                            resource_type="EC2_SECURITY_GROUP",
                            rule="RDP_PORT_OPEN",
                            severity="HIGH",
                            title="RDP port exposed to the internet",
                            description=(
                                f"Security group {sg_name} allows RDP (port 3389) from "
                                f"any IP. This exposes Windows servers to attacks."
                            ),
                            recommendation=(
                                "Restrict port 3389 to specific trusted IP addresses. "
                                "Consider using AWS Systems Manager Session Manager "
                                "instead of RDP for remote access."
                            ),
                            metadata={
                                "port": 3389,
                                "group_name": sg_name,
                                "protocol": entry.get("protocol"),
                                "from_port": entry.get("port"),
                                "to_port": entry.get("to_port", entry.get("port")),
                                "sources": entry.get("sources", []),
                            },
                        )
                    )
                    break

    except Exception:
        return []

    return findings


def check_s3_bucket_public(s3_data: dict, account_id: str = "", region: str = "") -> list:
    """Return HIGH findings for S3 buckets where is_public is True."""
    findings = []

    try:
        if s3_data.get("status") not in ("ok", "partial"):
            return []

        buckets = s3_data.get("buckets", [])

        for bucket in buckets:
            bucket_name = bucket.get("name", "unknown")

            if bucket.get("is_public") is True:
                finding_id = stable_finding_id(
                    "S3_BUCKET_PUBLIC", bucket_name, account_id=account_id, region="global"
                )

                findings.append(
                    make_finding(
                        finding_id=finding_id,
                        resource_id=bucket_name,
                        resource_type="S3_BUCKET",
                        rule="S3_BUCKET_PUBLIC",
                        severity="HIGH",
                        title="S3 bucket configuration permits public grants",
                        description=(
                            f"Bucket {bucket_name} has public bucket ACL or policy grants "
                            f"not suppressed by inspected bucket/account access blocks. "
                            f"Actual object access also depends on other controls; "
                            f"anonymous object readability was not tested."
                        ),
                        recommendation=(
                            "Review and remove public bucket ACL/policy grants. "
                            "Enable S3 Block Public Access settings. Review "
                            "bucket contents for sensitive data."
                        ),
                        metadata={"bucket_name": bucket_name},
                    )
                )

    except Exception:
        return []

    return findings


def check_iam_user_no_mfa(iam_data: dict, account_id: str = "", region: str = "") -> list:
    """Return MEDIUM findings for IAM users with no MFA device enabled."""
    findings = []

    try:
        if iam_data.get("status") not in ("ok", "partial"):
            return []

        users = iam_data.get("users", [])

        for user in users:
            username = user.get("username", "unknown")

            if user.get("has_mfa") is False:
                finding_id = stable_finding_id(
                    "IAM_USER_NO_MFA", username, account_id=account_id, region="global"
                )

                findings.append(
                    make_finding(
                        finding_id=finding_id,
                        resource_id=username,
                        resource_type="IAM_USER",
                        rule="IAM_USER_NO_MFA",
                        severity="MEDIUM",
                        title="IAM user has no MFA enabled",
                        description=(
                            f"User {username} does not have multi-factor "
                            f"authentication enabled. A stolen password alone "
                            f"could allow access subject to the user permissions."
                        ),
                        recommendation=(
                            "Enable MFA for this user immediately. Use a "
                            "virtual MFA app or hardware security key."
                        ),
                        metadata={"username": username},
                    )
                )

    except Exception:
        return []

    return findings


def check_unrestricted_traffic(security_groups_data: dict, account_id: str = "", region: str = "") -> list:
    """Return HIGH findings for security groups allowing all traffic.

    boto3 represents allow-all protocol as the string '-1', not an integer.
    """
    findings = []

    try:
        if security_groups_data.get("status") not in ("ok", "partial"):
            return []

        security_groups = security_groups_data.get("security_groups", [])

        for sg in security_groups:
            sg_id = sg.get("id", "unknown")
            sg_name = sg.get("name", "unknown")

            for entry in sg.get("open_to_internet", []):
                if str(entry.get("protocol")) == "-1":
                    finding_id = stable_finding_id(
                        "UNRESTRICTED_ALL_TRAFFIC", sg_id, account_id=account_id, region=region
                    )

                    findings.append(
                        make_finding(
                            finding_id=finding_id,
                            resource_id=sg_id,
                            resource_type="EC2_SECURITY_GROUP",
                            rule="UNRESTRICTED_ALL_TRAFFIC",
                            severity="HIGH",
                            title="All traffic allowed from the internet",
                            description=(
                                f"Security group {sg_name} allows ALL traffic from any "
                                f"IP address. This completely removes network "
                                f"protection for attached resources."
                            ),
                            recommendation=(
                                "Remove this rule immediately. Define specific "
                                "inbound rules for only the ports and protocols "
                                "your application actually needs."
                            ),
                            metadata={"group_name": sg_name, "protocol": "all"},
                        )
                    )
                    break

    except Exception:
        return []

    return findings


def check_iam_user_inactive(iam_data: dict, account_id: str = "", region: str = "") -> list:
    """Return LOW findings for IAM users inactive for 90+ days.

    Console use only: a never-used user must also be older than 90 days.
    """
    findings = []

    try:
        if iam_data.get("status") not in ("ok", "partial"):
            return []

        users = iam_data.get("users", [])
        now_utc = datetime.now(timezone.utc)

        for user in users:
            username = user.get("username", "unknown")
            last_login = user.get("last_login")

            is_inactive = False

            if last_login == "Never":
                created = _parse_iso_utc(user.get("created", ""))
                if created is None:
                    continue
                is_inactive = (now_utc - created).total_seconds() > NINETY_DAYS_SECONDS
            elif last_login is not None:
                last_login_dt = _parse_iso_utc(str(last_login))
                if last_login_dt is None:
                    continue
                is_inactive = (now_utc - last_login_dt).total_seconds() > NINETY_DAYS_SECONDS

            if is_inactive:
                finding_id = stable_finding_id(
                    "IAM_USER_INACTIVE", username, account_id=account_id, region="global"
                )

                findings.append(
                    make_finding(
                        finding_id=finding_id,
                        resource_id=username,
                        resource_type="IAM_USER",
                        rule="IAM_USER_INACTIVE",
                        severity="LOW",
                        title="IAM user has no observed console login for 90+ days",
                        description=(
                            f"User {username} has not logged in for over 90 "
                            f"days (last console login: {last_login}). This does not "
                            f"establish inactivity of access keys or other programmatic access."
                        ),
                        recommendation=(
                            "Review whether this user still needs access. "
                            "If not, disable or delete the account. If yes, "
                            "ensure credentials are rotated."
                        ),
                        metadata={"username": username, "last_login": last_login},
                    )
                )

    except Exception:
        return []

    return findings


def check_default_vpc(vpc_data: dict, account_id: str = "", region: str = "") -> list:
    """Return LOW findings where the AWS-managed default VPC is present."""
    findings = []

    try:
        if vpc_data.get("status") not in ("ok", "partial"):
            return []

        vpcs = vpc_data.get("vpcs", [])

        for vpc in vpcs:
            vpc_id = vpc.get("id", "unknown")
            cidr = vpc.get("cidr", "unknown")

            if vpc.get("is_default") is True:
                finding_id = stable_finding_id(
                    "DEFAULT_VPC_IN_USE", vpc_id, account_id=account_id, region=region
                )

                findings.append(
                    make_finding(
                        finding_id=finding_id,
                        resource_id=vpc_id,
                        resource_type="VPC",
                        rule="DEFAULT_VPC_IN_USE",
                        severity="LOW",
                        title="Default VPC exists",
                        description=(
                            f"The default VPC ({vpc_id}) exists in this region. "
                            f"The default VPC has permissive settings and is not "
                            f"recommended for production workloads."
                        ),
                        recommendation=(
                            "Create a custom VPC with appropriate CIDR ranges, "
                            "subnet configuration, and security controls. "
                            "Migrate resources out of the default VPC."
                        ),
                        metadata={"vpc_id": vpc_id, "cidr": cidr},
                    )
                )

    except Exception:
        return []

    return findings


def check_iam_root_no_mfa(iam_data: dict, account_id: str = "", region: str = "") -> list:
    """Return HIGH finding when IAM account summary confirms root MFA is disabled."""
    try:
        if iam_data.get("status") not in ("ok", "partial"):
            return []
        if iam_data.get("root_mfa_enabled") is not False:
            return []
        resource_id = f"account:{account_id}" if account_id else "root-account"
        finding_id = stable_finding_id(
            "IAM_ROOT_NO_MFA", resource_id, account_id=account_id, region="global"
        )
        return [
            make_finding(
                finding_id=finding_id,
                resource_id=resource_id,
                resource_type="IAM_ACCOUNT",
                rule="IAM_ROOT_NO_MFA",
                severity="HIGH",
                title="AWS root account does not have MFA enabled",
                description=(
                    "The AWS account root user has unrestricted access to all resources "
                    "and billing settings, and IAM account summary confirms MFA is disabled."
                ),
                recommendation=(
                    "Enable a hardware or FIDO2 MFA device on the AWS root user immediately "
                    "and avoid using the root account for day-to-day operations."
                ),
                metadata={"root_mfa_enabled": False},
            )
        ]
    except Exception:
        return []


def check_iam_password_policy(iam_data: dict, account_id: str = "", region: str = "") -> list:
    """Return MEDIUM finding when IAM account password policy is missing or weak."""
    try:
        if iam_data.get("status") not in ("ok", "partial"):
            return []
        policy = iam_data.get("password_policy")
        if not isinstance(policy, dict) or not isinstance(policy.get("exists"), bool):
            return []

        weaknesses = []
        if policy["exists"] is False:
            weaknesses.append("no_custom_password_policy")
        else:
            min_len = policy.get("minimum_password_length")
            if not isinstance(min_len, int) or min_len < 14:
                weaknesses.append(f"minimum_length_below_14 ({min_len})")
            for field, label in (
                ("require_uppercase_characters", "missing_uppercase"),
                ("require_lowercase_characters", "missing_lowercase"),
                ("require_numbers", "missing_numbers"),
                ("require_symbols", "missing_symbols"),
            ):
                if policy.get(field) is not True:
                    weaknesses.append(label)

        if not weaknesses:
            return []

        resource_id = f"account:{account_id}" if account_id else "account-password-policy"
        finding_id = stable_finding_id(
            "IAM_PASSWORD_POLICY_WEAK", resource_id, account_id=account_id, region="global"
        )
        return [
            make_finding(
                finding_id=finding_id,
                resource_id=resource_id,
                resource_type="IAM_ACCOUNT",
                rule="IAM_PASSWORD_POLICY_WEAK",
                severity="MEDIUM",
                title="IAM account password policy is missing or weak",
                description=(
                    "The IAM account password policy does not meet baseline complexity "
                    f"and length standards (minimum 14 characters with uppercase, lowercase, "
                    f"numbers, and symbols). Detected gaps: {', '.join(weaknesses)}."
                ),
                recommendation=(
                    "Configure an IAM account password policy requiring at least 14 characters, "
                    "uppercase, lowercase, numeric, and symbol characters, and password reuse prevention."
                ),
                metadata={"policy_exists": policy["exists"], "weaknesses": weaknesses},
            )
        ]
    except Exception:
        return []


def check_iam_access_keys_stale(iam_data: dict, account_id: str = "", region: str = "") -> list:
    """Return MEDIUM findings for Active IAM access keys unused for 90+ days."""
    findings = []
    try:
        if iam_data.get("status") not in ("ok", "partial"):
            return []
        now_utc = datetime.now(timezone.utc)
        for user in iam_data.get("users", []):
            username = user.get("username", "unknown")
            keys = user.get("access_keys")
            if not isinstance(keys, list):
                continue
            for key in keys:
                if not isinstance(key, dict) or key.get("status") != "Active":
                    continue
                if key.get("last_used_status") == "unknown" or key.get("last_used") is None:
                    continue
                key_id = key.get("key_id", "unknown")
                last_used = key.get("last_used")
                is_stale = False
                age_days = None

                if last_used == "Never":
                    created_dt = _parse_iso_utc(key.get("created", ""))
                    if created_dt is None:
                        continue
                    age_seconds = (now_utc - created_dt).total_seconds()
                    is_stale = age_seconds > NINETY_DAYS_SECONDS
                    age_days = int(age_seconds // 86400)
                else:
                    used_dt = _parse_iso_utc(str(last_used))
                    if used_dt is None:
                        continue
                    age_seconds = (now_utc - used_dt).total_seconds()
                    is_stale = age_seconds > NINETY_DAYS_SECONDS
                    age_days = int(age_seconds // 86400)

                if is_stale:
                    resource_id = f"{username}/{key_id}"
                    finding_id = stable_finding_id(
                        "IAM_ACCESS_KEY_STALE", resource_id, account_id=account_id, region="global"
                    )
                    findings.append(
                        make_finding(
                            finding_id=finding_id,
                            resource_id=resource_id,
                            resource_type="IAM_ACCESS_KEY",
                            rule="IAM_ACCESS_KEY_STALE",
                            severity="MEDIUM",
                            title="Active IAM access key unused for 90+ days",
                            description=(
                                f"Active access key {key_id} for IAM user {username} has not "
                                f"been used in over 90 days (last used: {last_used}). Unused "
                                f"long-lived credentials increase blast radius if leaked."
                            ),
                            recommendation=(
                                "Deactivate and delete unused IAM access keys, or rotate "
                                "credentials and migrate workloads to short-lived IAM roles."
                            ),
                            metadata={
                                "username": username,
                                "key_id": key_id,
                                "last_used": last_used,
                                "inactive_days": age_days,
                            },
                        )
                    )
    except Exception:
        return []
    return findings


def check_ebs_volumes_unencrypted(ebs_data: dict, account_id: str = "", region: str = "") -> list:
    """Return MEDIUM findings for EBS volumes with encryption disabled."""
    findings = []
    try:
        if ebs_data.get("status") not in ("ok", "partial"):
            return []
        for vol in ebs_data.get("volumes", []):
            if not isinstance(vol, dict) or vol.get("encrypted") is not False:
                continue
            vol_id = vol.get("id", "unknown")
            finding_id = stable_finding_id(
                "EBS_VOLUME_UNENCRYPTED", vol_id, account_id=account_id, region=region
            )
            findings.append(
                make_finding(
                    finding_id=finding_id,
                    resource_id=vol_id,
                    resource_type="EBS_VOLUME",
                    rule="EBS_VOLUME_UNENCRYPTED",
                    severity="MEDIUM",
                    title="EBS volume is not encrypted at rest",
                    description=(
                        f"EBS volume {vol_id} ({vol.get('size_gb', '?')} GiB, "
                        f"state: {vol.get('state', 'unknown')}) does not have encryption at rest enabled."
                    ),
                    recommendation=(
                        "Enable EBS encryption by default in this region and migrate this "
                        "volume by creating an encrypted snapshot copy and replacing the volume."
                    ),
                    metadata={
                        "volume_id": vol_id,
                        "volume_type": vol.get("volume_type"),
                        "size_gb": vol.get("size_gb"),
                        "state": vol.get("state"),
                        "availability_zone": vol.get("availability_zone"),
                    },
                )
            )
    except Exception:
        return []
    return findings


def check_rds_instances_public(rds_data: dict, account_id: str = "", region: str = "") -> list:
    """Return HIGH findings for RDS DB instances marked publicly accessible."""
    findings = []
    try:
        if rds_data.get("status") not in ("ok", "partial"):
            return []
        for db in rds_data.get("instances", []):
            if not isinstance(db, dict) or db.get("publicly_accessible") is not True:
                continue
            db_id = db.get("id", "unknown")
            finding_id = stable_finding_id(
                "RDS_INSTANCE_PUBLIC", db_id, account_id=account_id, region=region
            )
            findings.append(
                make_finding(
                    finding_id=finding_id,
                    resource_id=db_id,
                    resource_type="RDS_INSTANCE",
                    rule="RDS_INSTANCE_PUBLIC",
                    severity="HIGH",
                    title="RDS database instance is publicly accessible",
                    description=(
                        f"RDS instance {db_id} (engine: {db.get('engine', 'unknown')}) has "
                        f"PubliclyAccessible enabled, assigning a public DNS endpoint that "
                        f"can expose the database if security groups permit external traffic."
                    ),
                    recommendation=(
                        "Disable PubliclyAccessible on the DB instance, place it in private "
                        "subnets, and restrict security group ingress to application subnets only."
                    ),
                    metadata={
                        "db_instance_id": db_id,
                        "engine": db.get("engine"),
                        "instance_class": db.get("instance_class"),
                        "storage_encrypted": db.get("storage_encrypted"),
                    },
                )
            )
    except Exception:
        return []
    return findings


def check_rds_snapshots_public(rds_data: dict, account_id: str = "", region: str = "") -> list:
    """Return HIGH findings for manual RDS snapshots shared with 'all' AWS accounts."""
    findings = []
    try:
        if rds_data.get("status") not in ("ok", "partial"):
            return []
        for snap in rds_data.get("snapshots", []):
            if not isinstance(snap, dict) or snap.get("is_public") is not True:
                continue
            snap_id = snap.get("id", "unknown")
            finding_id = stable_finding_id(
                "RDS_SNAPSHOT_PUBLIC", snap_id, account_id=account_id, region=region
            )
            findings.append(
                make_finding(
                    finding_id=finding_id,
                    resource_id=snap_id,
                    resource_type="RDS_SNAPSHOT",
                    rule="RDS_SNAPSHOT_PUBLIC",
                    severity="HIGH",
                    title="RDS manual snapshot is shared publicly",
                    description=(
                        f"Manual RDS snapshot {snap_id} (source DB: {snap.get('db_instance_id', 'unknown')}) "
                        f"grants restore permissions to 'all' AWS accounts, exposing its data publicly."
                    ),
                    recommendation=(
                        "Remove the 'all' value from the snapshot's restore attribute immediately "
                        "and review whether sensitive data was exposed."
                    ),
                    metadata={
                        "snapshot_id": snap_id,
                        "db_instance_id": snap.get("db_instance_id"),
                        "engine": snap.get("engine"),
                        "encrypted": snap.get("encrypted"),
                    },
                )
            )
    except Exception:
        return []
    return findings


def check_cloudtrail_multi_region(cloudtrail_data: dict, account_id: str = "", region: str = "") -> list:
    """Return HIGH finding when no active multi-region CloudTrail trail is logging."""
    try:
        if cloudtrail_data.get("status") not in ("ok", "partial"):
            return []
        if cloudtrail_data.get("has_active_multi_region_trail") is not False:
            return []
        resource_id = f"account:{account_id}" if account_id else "cloudtrail"
        finding_id = stable_finding_id(
            "CLOUDTRAIL_NOT_MULTI_REGION", resource_id, account_id=account_id, region="global"
        )
        trails = cloudtrail_data.get("trails", [])
        trail_count = len(trails) if isinstance(trails, list) else 0
        return [
            make_finding(
                finding_id=finding_id,
                resource_id=resource_id,
                resource_type="CLOUDTRAIL_ACCOUNT",
                rule="CLOUDTRAIL_NOT_MULTI_REGION",
                severity="HIGH",
                title="No active multi-region CloudTrail trail is logging",
                description=(
                    f"Inspected {trail_count} CloudTrail trail(s) and found no multi-region "
                    f"trail currently logging management events. Without multi-region logging, "
                    f"unauthorized activity in other regions can go unrecorded."
                ),
                recommendation=(
                    "Create or enable a multi-region CloudTrail trail with log file validation "
                    "delivering logs to a private, encrypted S3 bucket."
                ),
                metadata={"observed_trail_count": trail_count, "has_active_multi_region_trail": False},
            )
        ]
    except Exception:
        return []


def check_rds_cluster_snapshots_public(rds_data: dict, account_id: str = "", region: str = "") -> list:
    """Return HIGH findings for manual Aurora DB cluster snapshots shared with 'all' AWS accounts."""
    findings = []
    try:
        if rds_data.get("status") not in ("ok", "partial"):
            return []
        for snap in rds_data.get("cluster_snapshots", []):
            if not isinstance(snap, dict) or snap.get("is_public") is not True:
                continue
            snap_id = snap.get("id", "unknown")
            finding_id = stable_finding_id(
                "RDS_CLUSTER_SNAPSHOT_PUBLIC", snap_id, account_id=account_id, region=region
            )
            findings.append(
                make_finding(
                    finding_id=finding_id,
                    resource_id=snap_id,
                    resource_type="RDS_CLUSTER_SNAPSHOT",
                    rule="RDS_CLUSTER_SNAPSHOT_PUBLIC",
                    severity="HIGH",
                    title="Aurora DB cluster snapshot is shared publicly",
                    description=(
                        f"Manual Aurora DB cluster snapshot {snap_id} (cluster: {snap.get('db_cluster_id', 'unknown')}) "
                        f"grants restore permissions to 'all' AWS accounts, exposing its data publicly."
                    ),
                    recommendation=(
                        "Remove the 'all' value from the cluster snapshot's restore attribute immediately "
                        "and review whether sensitive data was exposed."
                    ),
                    metadata={
                        "snapshot_id": snap_id,
                        "db_cluster_id": snap.get("db_cluster_id"),
                        "engine": snap.get("engine"),
                        "encrypted": snap.get("encrypted"),
                    },
                )
            )
    except Exception:
        return []
    return findings


def check_cloudtrail_management_events(cloudtrail_data: dict, account_id: str = "", region: str = "") -> list:
    """Return MEDIUM finding when active multi-region trails do not capture all Read+Write management events."""
    try:
        if cloudtrail_data.get("status") not in ("ok", "partial"):
            return []
        if cloudtrail_data.get("has_active_multi_region_trail") is not True:
            return []
        if cloudtrail_data.get("has_active_management_event_trail") is not False:
            return []
        resource_id = f"account:{account_id}" if account_id else "cloudtrail"
        finding_id = stable_finding_id(
            "CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE", resource_id, account_id=account_id, region="global"
        )
        trails = cloudtrail_data.get("trails", [])
        trail_count = len(trails) if isinstance(trails, list) else 0
        return [
            make_finding(
                finding_id=finding_id,
                resource_id=resource_id,
                resource_type="CLOUDTRAIL_ACCOUNT",
                rule="CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE",
                severity="MEDIUM",
                title="Active multi-region CloudTrail does not log all management events",
                description=(
                    f"Inspected {trail_count} CloudTrail trail(s). Although a multi-region trail is logging, "
                    f"none of the active multi-region trails have event selectors capturing all Read and Write "
                    f"management events."
                ),
                recommendation=(
                    "Update the active multi-region CloudTrail trail's event selectors to log all Read and "
                    "Write management events without narrowing filters."
                ),
                metadata={
                    "observed_trail_count": trail_count,
                    "has_active_multi_region_trail": True,
                    "has_active_management_event_trail": False,
                },
            )
        ]
    except Exception:
        return []


def check_kms_key_rotation_disabled(kms_data: dict, account_id: str = "", region: str = "") -> list:
    """Return MEDIUM findings for enabled customer-managed symmetric KMS keys without automatic rotation."""
    findings = []
    try:
        if kms_data.get("status") not in ("ok", "partial"):
            return []
        for key in kms_data.get("keys", []):
            if not isinstance(key, dict):
                continue
            if key.get("rotation_applicable") is not True or key.get("key_rotation_enabled") is not False:
                continue
            key_id = key.get("id", "unknown")
            finding_id = stable_finding_id(
                "KMS_KEY_ROTATION_DISABLED", key_id, account_id=account_id, region=region
            )
            findings.append(
                make_finding(
                    finding_id=finding_id,
                    resource_id=key_id,
                    resource_type="KMS_KEY",
                    rule="KMS_KEY_ROTATION_DISABLED",
                    severity="MEDIUM",
                    title="Customer-managed KMS key does not have automatic rotation enabled",
                    description=(
                        f"Enabled customer-managed symmetric KMS key {key_id} does not have automatic "
                        f"key rotation enabled, increasing cryptographic exposure over time."
                    ),
                    recommendation=(
                        "Enable automatic annual key rotation on this customer-managed KMS key "
                        "(kms:EnableKeyRotation)."
                    ),
                    metadata={
                        "key_id": key_id,
                        "key_arn": key.get("arn"),
                        "key_spec": key.get("key_spec"),
                        "key_state": key.get("key_state"),
                    },
                )
            )
    except Exception:
        return []
    return findings


def check_lambda_public_policy(lambda_data: dict, account_id: str = "", region: str = "") -> list:
    """Return HIGH findings for Lambda functions with unrestricted wildcard resource policies."""
    findings = []
    try:
        if lambda_data.get("status") not in ("ok", "partial"):
            return []
        for fn in lambda_data.get("functions", []):
            if not isinstance(fn, dict) or fn.get("has_public_policy") is not True:
                continue
            fn_name = fn.get("name") or fn.get("id") or "unknown"
            finding_id = stable_finding_id(
                "LAMBDA_PUBLIC_POLICY", fn_name, account_id=account_id, region=region
            )
            public_stmts = fn.get("public_statements") if isinstance(fn.get("public_statements"), list) else []
            findings.append(
                make_finding(
                    finding_id=finding_id,
                    resource_id=fn_name,
                    resource_type="LAMBDA_FUNCTION",
                    rule="LAMBDA_PUBLIC_POLICY",
                    severity="HIGH",
                    title="Lambda function resource policy permits public invocation",
                    description=(
                        f"Lambda function {fn_name} has a resource-based policy allowing Principal '*' "
                        f"without an account, organization, ARN, VPC, or IP restriction condition."
                    ),
                    recommendation=(
                        "Remove wildcard public statements from the Lambda function policy or scope them "
                        "with aws:SourceAccount, aws:SourceArn, or aws:PrincipalOrgID conditions."
                    ),
                    metadata={
                        "function_name": fn_name,
                        "function_arn": fn.get("arn"),
                        "runtime": fn.get("runtime"),
                        "public_statement_count": len(public_stmts),
                        "public_sids": [s.get("sid", "") for s in public_stmts if isinstance(s, dict)],
                    },
                )
            )
    except Exception:
        return []
    return findings


def check_lambda_runtime_deprecated(lambda_data: dict, account_id: str = "", region: str = "") -> list:
    """Return MEDIUM findings for Lambda functions running deprecated/EOL managed runtimes."""
    findings = []
    try:
        if lambda_data.get("status") not in ("ok", "partial"):
            return []
        for fn in lambda_data.get("functions", []):
            if not isinstance(fn, dict) or fn.get("package_type") == "Image":
                continue
            runtime = fn.get("runtime")
            if not isinstance(runtime, str) or runtime.strip().lower() not in DEPRECATED_LAMBDA_RUNTIMES:
                continue
            fn_name = fn.get("name") or fn.get("id") or "unknown"
            finding_id = stable_finding_id(
                "LAMBDA_RUNTIME_DEPRECATED", fn_name, account_id=account_id, region=region
            )
            findings.append(
                make_finding(
                    finding_id=finding_id,
                    resource_id=fn_name,
                    resource_type="LAMBDA_FUNCTION",
                    rule="LAMBDA_RUNTIME_DEPRECATED",
                    severity="MEDIUM",
                    title="Lambda function uses a deprecated runtime",
                    description=(
                        f"Lambda function {fn_name} is configured with deprecated runtime '{runtime}', "
                        f"which no longer receives AWS security patches or runtime updates."
                    ),
                    recommendation=(
                        "Upgrade the Lambda function to a currently supported managed runtime (for example, "
                        "python3.12+, nodejs22.x, or java21) and re-test before deploying."
                    ),
                    metadata={
                        "function_name": fn_name,
                        "function_arn": fn.get("arn"),
                        "runtime": runtime,
                    },
                )
            )
    except Exception:
        return []
    return findings


def check_eks_public_endpoint_unrestricted(eks_data: dict, account_id: str = "", region: str = "") -> list:
    """Return HIGH findings for EKS clusters exposing the Kubernetes API to 0.0.0.0/0 or ::/0."""
    findings = []
    try:
        if eks_data.get("status") not in ("ok", "partial"):
            return []
        for cluster in eks_data.get("clusters", []):
            if not isinstance(cluster, dict) or cluster.get("public_endpoint_unrestricted") is not True:
                continue
            name = cluster.get("name") or cluster.get("id") or "unknown"
            finding_id = stable_finding_id(
                "EKS_PUBLIC_ENDPOINT_UNRESTRICTED", name, account_id=account_id, region=region
            )
            cidrs = cluster.get("public_access_cidrs") if isinstance(cluster.get("public_access_cidrs"), list) else []
            findings.append(
                make_finding(
                    finding_id=finding_id,
                    resource_id=name,
                    resource_type="EKS_CLUSTER",
                    rule="EKS_PUBLIC_ENDPOINT_UNRESTRICTED",
                    severity="HIGH",
                    title="EKS cluster Kubernetes API endpoint is publicly open to the internet",
                    description=(
                        f"EKS cluster {name} (v{cluster.get('version') or '?'}) has endpointPublicAccess enabled "
                        f"with unrestricted public CIDR(s) ({', '.join(cidrs) or '0.0.0.0/0'}), exposing the "
                        f"Kubernetes control plane API to the entire internet."
                    ),
                    recommendation=(
                        "Disable endpointPublicAccess (using private endpoint access) or restrict "
                        "publicAccessCidrs to specific trusted corporate/admin CIDR ranges."
                    ),
                    metadata={
                        "cluster_name": name,
                        "cluster_arn": cluster.get("arn"),
                        "version": cluster.get("version"),
                        "endpoint_public_access": cluster.get("endpoint_public_access"),
                        "endpoint_private_access": cluster.get("endpoint_private_access"),
                        "public_access_cidrs": cidrs,
                    },
                )
            )
    except Exception:
        return []
    return findings


def check_s3_bucket_unencrypted(s3_data: dict, account_id: str = "", region: str = "") -> list:
    """Return MEDIUM findings for S3 buckets without default server-side encryption."""
    findings = []
    try:
        if s3_data.get("status") not in ("ok", "partial"):
            return []
        for bucket in s3_data.get("buckets", []):
            if not isinstance(bucket, dict) or bucket.get("encryption_enabled") is not False:
                continue
            bucket_name = bucket.get("name", "unknown")
            finding_id = stable_finding_id(
                "S3_BUCKET_UNENCRYPTED", bucket_name, account_id=account_id, region="global"
            )
            findings.append(
                make_finding(
                    finding_id=finding_id,
                    resource_id=bucket_name,
                    resource_type="S3_BUCKET",
                    rule="S3_BUCKET_UNENCRYPTED",
                    severity="MEDIUM",
                    title="S3 bucket does not have explicit default encryption configured",
                    description=(
                        f"Bucket {bucket_name} has no default server-side encryption configuration "
                        f"returned by GetBucketEncryption."
                    ),
                    recommendation=(
                        "Configure explicit default server-side encryption (SSE-S3 AES256 or SSE-KMS) "
                        "on the S3 bucket."
                    ),
                    metadata={"bucket_name": bucket_name, "encryption_enabled": False},
                )
            )
    except Exception:
        return []
    return findings


def check_s3_bucket_versioning_disabled(s3_data: dict, account_id: str = "", region: str = "") -> list:
    """Return LOW findings for S3 buckets without versioning enabled."""
    findings = []
    try:
        if s3_data.get("status") not in ("ok", "partial"):
            return []
        for bucket in s3_data.get("buckets", []):
            if not isinstance(bucket, dict) or bucket.get("versioning_enabled") is not False:
                continue
            bucket_name = bucket.get("name", "unknown")
            ver_status = bucket.get("versioning_status") or "Disabled"
            finding_id = stable_finding_id(
                "S3_BUCKET_VERSIONING_DISABLED", bucket_name, account_id=account_id, region="global"
            )
            findings.append(
                make_finding(
                    finding_id=finding_id,
                    resource_id=bucket_name,
                    resource_type="S3_BUCKET",
                    rule="S3_BUCKET_VERSIONING_DISABLED",
                    severity="LOW",
                    title="S3 bucket versioning is not enabled",
                    description=(
                        f"Bucket {bucket_name} has versioning status '{ver_status}', leaving objects "
                        f"unprotected against accidental overwrite or deletion."
                    ),
                    recommendation=(
                        "Enable S3 bucket versioning (and lifecycle expiration rules for noncurrent versions) "
                        "to protect against accidental or malicious object deletion."
                    ),
                    metadata={"bucket_name": bucket_name, "versioning_status": ver_status},
                )
            )
    except Exception:
        return []
    return findings


def check_lambda_function_url_public(lambda_data: dict, account_id: str = "", region: str = "") -> list:
    """Return HIGH findings for Lambda functions exposing a public Function URL (AuthType=NONE)."""
    findings = []
    try:
        if lambda_data.get("status") not in ("ok", "partial"):
            return []
        for fn in lambda_data.get("functions", []):
            if not isinstance(fn, dict) or fn.get("has_public_function_url") is not True:
                continue
            fn_name = fn.get("name") or fn.get("id") or "unknown"
            finding_id = stable_finding_id(
                "LAMBDA_FUNCTION_URL_PUBLIC", fn_name, account_id=account_id, region=region
            )
            findings.append(
                make_finding(
                    finding_id=finding_id,
                    resource_id=fn_name,
                    resource_type="LAMBDA_FUNCTION",
                    rule="LAMBDA_FUNCTION_URL_PUBLIC",
                    severity="HIGH",
                    title="Lambda Function URL allows unauthenticated public access",
                    description=(
                        f"Lambda function {fn_name} has a Function URL configured with AuthType='NONE', "
                        f"allowing unauthenticated HTTP invocation from the internet."
                    ),
                    recommendation=(
                        "Set Function URL AuthType to AWS_IAM, front the function with an authenticated "
                        "API Gateway/CloudFront authorizer, or delete the unused Function URL."
                    ),
                    metadata={
                        "function_name": fn_name,
                        "function_arn": fn.get("arn"),
                        "function_url_auth_type": fn.get("function_url_auth_type") or "NONE",
                        "function_url_qualifiers": list(fn.get("function_url_qualifiers") or []),
                    },
                )
            )
    except Exception:
        return []
    return findings


def check_lambda_execution_role_overprivileged(lambda_data: dict, account_id: str = "", region: str = "") -> list:
    """Return HIGH findings for Lambda functions whose execution role grants wildcard admin (*:*) access."""
    findings = []
    try:
        if lambda_data.get("status") not in ("ok", "partial"):
            return []
        for fn in lambda_data.get("functions", []):
            if not isinstance(fn, dict) or fn.get("execution_role_overprivileged") is not True:
                continue
            fn_name = fn.get("name") or fn.get("id") or "unknown"
            role_name = fn.get("execution_role_name") or "unknown"
            policies = fn.get("overprivileged_policies") if isinstance(fn.get("overprivileged_policies"), list) else []
            finding_id = stable_finding_id(
                "LAMBDA_EXECUTION_ROLE_OVERPRIVILEGED", fn_name, account_id=account_id, region=region
            )
            findings.append(
                make_finding(
                    finding_id=finding_id,
                    resource_id=fn_name,
                    resource_type="LAMBDA_FUNCTION",
                    rule="LAMBDA_EXECUTION_ROLE_OVERPRIVILEGED",
                    severity="HIGH",
                    title="Lambda execution role grants wildcard administrative permissions",
                    description=(
                        f"Lambda function {fn_name} executes with IAM role '{role_name}' which grants "
                        f"unrestricted administrative permissions ({', '.join(policies) or 'Action:* on Resource:*'}). "
                        f"A code or dependency compromise would yield full AWS account control."
                    ),
                    recommendation=(
                        "Replace administrative policies on the Lambda execution role with a least-privilege "
                        "IAM policy scoped strictly to the actions and resource ARNs the function requires."
                    ),
                    metadata={
                        "function_name": fn_name,
                        "function_arn": fn.get("arn"),
                        "execution_role_name": role_name,
                        "overprivileged_policies": policies,
                    },
                )
            )
    except Exception:
        return []
    return findings


def check_eks_audit_logging_disabled(eks_data: dict, account_id: str = "", region: str = "") -> list:
    """Return MEDIUM findings for EKS clusters without control-plane audit logging enabled."""
    findings = []
    try:
        if eks_data.get("status") not in ("ok", "partial"):
            return []
        for cluster in eks_data.get("clusters", []):
            if not isinstance(cluster, dict) or cluster.get("audit_logging_enabled") is not False:
                continue
            name = cluster.get("name") or cluster.get("id") or "unknown"
            enabled = cluster.get("enabled_log_types") if isinstance(cluster.get("enabled_log_types"), list) else []
            finding_id = stable_finding_id(
                "EKS_AUDIT_LOGGING_DISABLED", name, account_id=account_id, region=region
            )
            findings.append(
                make_finding(
                    finding_id=finding_id,
                    resource_id=name,
                    resource_type="EKS_CLUSTER",
                    rule="EKS_AUDIT_LOGGING_DISABLED",
                    severity="MEDIUM",
                    title="EKS cluster control-plane audit logging is disabled",
                    description=(
                        f"EKS cluster {name} does not have Kubernetes 'audit' control-plane logs enabled "
                        f"(enabled log types: {', '.join(enabled) or 'none'}). Without audit logs, "
                        f"unauthorized Kubernetes API activity cannot be investigated."
                    ),
                    recommendation=(
                        "Enable EKS control-plane logging for at least 'audit' (and ideally 'api' and "
                        "'authenticator') delivering logs to CloudWatch Logs."
                    ),
                    metadata={
                        "cluster_name": name,
                        "cluster_arn": cluster.get("arn"),
                        "enabled_log_types": enabled,
                    },
                )
            )
    except Exception:
        return []
    return findings


def check_eks_secrets_not_encrypted(eks_data: dict, account_id: str = "", region: str = "") -> list:
    """Return MEDIUM findings for EKS clusters without KMS envelope encryption for Kubernetes secrets."""
    findings = []
    try:
        if eks_data.get("status") not in ("ok", "partial"):
            return []
        for cluster in eks_data.get("clusters", []):
            if not isinstance(cluster, dict) or cluster.get("secrets_encrypted") is not False:
                continue
            name = cluster.get("name") or cluster.get("id") or "unknown"
            finding_id = stable_finding_id(
                "EKS_SECRETS_NOT_ENCRYPTED", name, account_id=account_id, region=region
            )
            findings.append(
                make_finding(
                    finding_id=finding_id,
                    resource_id=name,
                    resource_type="EKS_CLUSTER",
                    rule="EKS_SECRETS_NOT_ENCRYPTED",
                    severity="MEDIUM",
                    title="EKS cluster Kubernetes secrets are not envelope-encrypted with KMS",
                    description=(
                        f"EKS cluster {name} has no encryptionConfig protecting Kubernetes 'secrets' "
                        f"in etcd with a customer-managed KMS key."
                    ),
                    recommendation=(
                        "Associate a customer-managed KMS key for Kubernetes 'secrets' envelope encryption "
                        "(eks:AssociateEncryptionConfig)."
                    ),
                    metadata={
                        "cluster_name": name,
                        "cluster_arn": cluster.get("arn"),
                        "secrets_encrypted": False,
                    },
                )
            )
    except Exception:
        return []
    return findings


def check_secrets_manager_rotation_disabled(secrets_data: dict, account_id: str = "", region: str = "") -> list:
    """Return MEDIUM findings for Secrets Manager secrets without automatic rotation enabled."""
    findings = []
    try:
        if secrets_data.get("status") not in ("ok", "partial"):
            return []
        for secret in secrets_data.get("secrets", []):
            if not isinstance(secret, dict) or secret.get("rotation_enabled") is not False:
                continue
            name = secret.get("name") or secret.get("id") or "unknown"
            finding_id = stable_finding_id(
                "SECRETS_MANAGER_ROTATION_DISABLED", name, account_id=account_id, region=region
            )
            findings.append(
                make_finding(
                    finding_id=finding_id,
                    resource_id=name,
                    resource_type="SECRETS_MANAGER_SECRET",
                    rule="SECRETS_MANAGER_ROTATION_DISABLED",
                    severity="MEDIUM",
                    title="Secrets Manager secret does not have automatic rotation enabled",
                    description=(
                        f"Secrets Manager secret '{name}' does not have automatic rotation configured, "
                        f"increasing exposure if stored credentials are leaked."
                    ),
                    recommendation=(
                        "Enable automatic secret rotation with a rotation Lambda or managed rotation schedule "
                        "(for example, every 30 to 90 days)."
                    ),
                    metadata={
                        "secret_name": name,
                        "secret_arn": secret.get("arn"),
                        "rotation_enabled": False,
                    },
                )
            )
    except Exception:
        return []
    return findings


def check_guardduty_not_enabled(guardduty_data: dict, account_id: str = "", region: str = "") -> list:
    """Return HIGH finding when no enabled GuardDuty detector exists in the inspected region."""
    try:
        if guardduty_data.get("status") not in ("ok", "partial"):
            return []
        if guardduty_data.get("has_enabled_detector") is not False:
            return []
        if account_id and region:
            resource_id = f"guardduty:{account_id}:{region}"
        elif region:
            resource_id = f"guardduty:{region}"
        else:
            resource_id = "guardduty"
        finding_id = stable_finding_id(
            "GUARDDUTY_NOT_ENABLED", resource_id, account_id=account_id, region=region
        )
        detectors = guardduty_data.get("detectors", [])
        detector_count = len(detectors) if isinstance(detectors, list) else 0
        return [
            make_finding(
                finding_id=finding_id,
                resource_id=resource_id,
                resource_type="GUARDDUTY_ACCOUNT",
                rule="GUARDDUTY_NOT_ENABLED",
                severity="HIGH",
                title="AWS GuardDuty threat detection is not enabled in this region",
                description=(
                    f"Inspected {detector_count} GuardDuty detector(s) in {region or 'the selected region'} "
                    f"and found none enabled. Without GuardDuty, malicious reconnaissance, compromised "
                    f"credentials, and anomalous API activity may go undetected."
                ),
                recommendation=(
                    "Enable AWS GuardDuty in all active AWS regions (or via AWS Organizations delegated "
                    "administrator) and route findings to alerting channels."
                ),
                metadata={
                    "observed_detector_count": detector_count,
                    "has_enabled_detector": False,
                    "region": region or None,
                },
            )
        ]
    except Exception:
        return []


def run_security_analysis(scan_data: dict) -> list:
    """Run all 28 deterministic security rules and return findings sorted HIGH → MEDIUM → LOW."""
    identity = scan_data.get("aws_identity") if isinstance(scan_data.get("aws_identity"), dict) else {}
    account_id = str(identity.get("account_id") or "")
    region = str(identity.get("region") or "")

    security_groups_data = scan_data.get("security_groups", {})
    s3_data = scan_data.get("s3", {})
    iam_data = scan_data.get("iam", {})
    vpc_data = scan_data.get("vpc", {})
    ebs_data = scan_data.get("ebs", {})
    rds_data = scan_data.get("rds", {})
    cloudtrail_data = scan_data.get("cloudtrail", {})
    kms_data = scan_data.get("kms", {})
    lambda_data = scan_data.get("lambda", {})
    eks_data = scan_data.get("eks", {})
    secrets_data = scan_data.get("secrets_manager", {})
    guardduty_data = scan_data.get("guardduty", {})

    all_findings = []

    all_findings.extend(check_ssh_port_open(security_groups_data, account_id=account_id, region=region))
    all_findings.extend(check_rdp_port_open(security_groups_data, account_id=account_id, region=region))
    all_findings.extend(check_s3_bucket_public(s3_data, account_id=account_id, region=region))
    all_findings.extend(check_s3_bucket_unencrypted(s3_data, account_id=account_id, region=region))
    all_findings.extend(check_s3_bucket_versioning_disabled(s3_data, account_id=account_id, region=region))
    all_findings.extend(check_iam_user_no_mfa(iam_data, account_id=account_id, region=region))
    all_findings.extend(check_unrestricted_traffic(security_groups_data, account_id=account_id, region=region))
    all_findings.extend(check_iam_user_inactive(iam_data, account_id=account_id, region=region))
    all_findings.extend(check_default_vpc(vpc_data, account_id=account_id, region=region))
    all_findings.extend(check_iam_root_no_mfa(iam_data, account_id=account_id, region=region))
    all_findings.extend(check_iam_password_policy(iam_data, account_id=account_id, region=region))
    all_findings.extend(check_iam_access_keys_stale(iam_data, account_id=account_id, region=region))
    all_findings.extend(check_ebs_volumes_unencrypted(ebs_data, account_id=account_id, region=region))
    all_findings.extend(check_rds_instances_public(rds_data, account_id=account_id, region=region))
    all_findings.extend(check_rds_snapshots_public(rds_data, account_id=account_id, region=region))
    all_findings.extend(check_rds_cluster_snapshots_public(rds_data, account_id=account_id, region=region))
    all_findings.extend(check_cloudtrail_multi_region(cloudtrail_data, account_id=account_id, region=region))
    all_findings.extend(check_cloudtrail_management_events(cloudtrail_data, account_id=account_id, region=region))
    all_findings.extend(check_kms_key_rotation_disabled(kms_data, account_id=account_id, region=region))
    all_findings.extend(check_lambda_public_policy(lambda_data, account_id=account_id, region=region))
    all_findings.extend(check_lambda_function_url_public(lambda_data, account_id=account_id, region=region))
    all_findings.extend(check_lambda_execution_role_overprivileged(lambda_data, account_id=account_id, region=region))
    all_findings.extend(check_lambda_runtime_deprecated(lambda_data, account_id=account_id, region=region))
    all_findings.extend(check_eks_public_endpoint_unrestricted(eks_data, account_id=account_id, region=region))
    all_findings.extend(check_eks_audit_logging_disabled(eks_data, account_id=account_id, region=region))
    all_findings.extend(check_eks_secrets_not_encrypted(eks_data, account_id=account_id, region=region))
    all_findings.extend(check_secrets_manager_rotation_disabled(secrets_data, account_id=account_id, region=region))
    all_findings.extend(check_guardduty_not_enabled(guardduty_data, account_id=account_id, region=region))

    return sorted(
        all_findings,
        key=lambda f: (SEVERITY_ORDER.get(f["severity"], 99), f["rule"], f["resource_id"], f["finding_id"]),
    )
