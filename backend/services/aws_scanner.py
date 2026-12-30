"""AWS inventory with explicit collection coverage and unknown detail values."""
import concurrent.futures
from functools import partial, wraps
from datetime import datetime, timezone
import json
from urllib.parse import unquote

from services.aws_connection import get_connection
from botocore.exceptions import ClientError


def _error(error):
    # Do not echo SDK messages, request parameters or credentials into responses.
    code = error.response.get("Error", {}).get("Code", "AWSAPIError") if isinstance(error, ClientError) else type(error).__name__
    return {"code": code, "message": "AWS inspection failed; check permissions and retry."}


def _pages(client, operation, key, **kwargs):
    items, errors = [], []
    try:
        for page in client.get_paginator(operation).paginate(**kwargs):
            items.extend(page[key])
    except Exception as error:
        errors.append({"operation": operation, **_error(error)})
    return items, errors


def _result(key, items, errors, inventory_complete=True):
    state = "complete" if not errors else "partial" if items or inventory_complete else "failed"
    return {"status": {"complete": "ok", "partial": "partial", "failed": "error"}[state],
            "coverage": state, "inventory_complete": inventory_complete,
            "errors": errors, "error": "Some AWS inspections failed" if errors else None,
            "user_count" if key == "users" else "count": len(items), key: items}


def _scan(key):
    def decorate(function):
        @wraps(function)
        def wrapped(*args, **kwargs):
            started = datetime.now(timezone.utc).isoformat()
            try:
                result = function(*args, **kwargs)
            except Exception as error:
                result = _result(key, [], [_error(error)], False)
            return {**result, "started_at": started, "completed_at": datetime.now(timezone.utc).isoformat()}
        return wrapped
    return decorate


@_scan("instances")
def scan_ec2(region: str = "") -> dict:
    client = get_connection(region).client("ec2", region_name=region)
    raw, errors = _pages(client, "describe_instances", "Reservations", Filters=[{
        "Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}])
    instances = [{"id": item.get("InstanceId", ""),
                  "name": next((t["Value"] for t in item.get("Tags", []) if t["Key"] == "Name"), ""),
                  "type": item.get("InstanceType", ""), "state": item.get("State", {}).get("Name", ""),
                  "public_ip": item.get("PublicIpAddress"), "private_ip": item.get("PrivateIpAddress"),
                  "launch_time": str(item.get("LaunchTime", "Unknown")),
                  "security_group_ids": [sg["GroupId"] for sg in item.get("SecurityGroups", [])]}
                 for reservation in raw for item in reservation.get("Instances", [])]
    return _result("instances", instances, errors, not errors)


def _public_block(client, operation, **kwargs):
    try:
        return getattr(client, operation)(**kwargs)["PublicAccessBlockConfiguration"], None
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") in ("NoSuchPublicAccessBlockConfiguration", "NoSuchPublicAccessBlock"):
            return {}, None
        return None, _error(error)
    except Exception as error:
        return None, _error(error)


def _effective_flag(bucket, account, key):
    if any(config is not None and config.get(key) is True for config in (bucket, account)):
        return True
    return False if bucket is not None and account is not None else None


@_scan("buckets")
def scan_s3() -> dict:
    """Inspect bucket ACL/policy configuration; object ACLs/access points are outside scope."""
    connection = get_connection()
    client = connection.client("s3")
    raw, errors = _pages(client, "list_buckets", "Buckets")
    inventory_complete = not errors
    account_block, account_error = _public_block(connection.client("s3control"), "get_public_access_block", AccountId=connection.account_id)
    if account_error:
        errors.append({"operation": "get_account_public_access_block", **account_error})
    buckets = []
    for item in raw:
        name = item["Name"]
        detail_errors = []
        block, error = _public_block(client, "get_public_access_block", Bucket=name)
        if error:
            detail_errors.append({"operation": "get_public_access_block", **error})
        acl_public = policy_public = None
        try:
            grants = client.get_bucket_acl(Bucket=name)["Grants"]
            acl_public = any(g.get("Grantee", {}).get("URI") in (
                "http://acs.amazonaws.com/groups/global/AllUsers",
                "http://acs.amazonaws.com/groups/global/AuthenticatedUsers") for g in grants)
        except Exception as error:
            detail_errors.append({"operation": "get_bucket_acl", **_error(error)})
        try:
            policy_public = client.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"]
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") == "NoSuchBucketPolicy":
                policy_public = False
            else:
                detail_errors.append({"operation": "get_bucket_policy_status", **_error(error)})
        except Exception as error:
            detail_errors.append({"operation": "get_bucket_policy_status", **_error(error)})
        encryption_enabled = None
        encryption_algorithm = None
        try:
            enc_resp = client.get_bucket_encryption(Bucket=name)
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
            valid_algos = [a.strip() for a in algos if isinstance(a, str) and a.strip()]
            encryption_enabled = bool(valid_algos)
            encryption_algorithm = valid_algos[0] if valid_algos else None
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") in (
                "ServerSideEncryptionConfigurationNotFoundError",
                "NoSuchServerSideEncryptionConfiguration",
            ):
                encryption_enabled = False
                encryption_algorithm = None
            else:
                detail_errors.append({"operation": "get_bucket_encryption", **_error(error)})
        except Exception as error:
            detail_errors.append({"operation": "get_bucket_encryption", **_error(error)})
        versioning_enabled = None
        versioning_status = None
        try:
            ver_resp = client.get_bucket_versioning(Bucket=name)
            if not isinstance(ver_resp, dict):
                raise ValueError("Invalid S3 get_bucket_versioning response")
            raw_status = ver_resp.get("Status")
            if raw_status is None or raw_status == "":
                versioning_status = "Disabled"
                versioning_enabled = False
            elif isinstance(raw_status, str):
                versioning_status = raw_status
                versioning_enabled = raw_status == "Enabled"
            else:
                raise ValueError("Invalid S3 get_bucket_versioning Status")
        except Exception as error:
            detail_errors.append({"operation": "get_bucket_versioning", **_error(error)})
        ignore_acl = _effective_flag(block, account_block, "IgnorePublicAcls")
        restrict_policy = _effective_flag(block, account_block, "RestrictPublicBuckets")
        acl_exposed = False if ignore_acl is True or acl_public is False else True if ignore_acl is False and acl_public is True else None
        policy_exposed = False if restrict_policy is True or policy_public is False else True if restrict_policy is False and policy_public is True else None
        is_public = True if True in (acl_exposed, policy_exposed) else False if acl_exposed is False and policy_exposed is False else None
        flags = [_effective_flag(block, account_block, flag) for flag in (
            "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")]
        all_blocked = False if False in flags else True if all(f is True for f in flags) else None
        buckets.append({"name": name, "created": str(item.get("CreationDate", "Unknown")),
                        "is_public": is_public, "block_public_access": all_blocked,
                        "acl_public": acl_public, "policy_public": policy_public,
                        "public_access_status": "unknown" if is_public is None else "public" if is_public else "not_public",
                        "encryption_enabled": encryption_enabled,
                        "encryption_algorithm": encryption_algorithm,
                        "versioning_enabled": versioning_enabled,
                        "versioning_status": versioning_status,
                        "errors": detail_errors, "coverage": "partial" if detail_errors or account_error else "complete"})
        errors.extend({"resource_id": name, **error} for error in detail_errors)
    result = _result("buckets", buckets, errors, inventory_complete)
    result["scope"] = "Bucket ACLs/policies, bucket/account public-access blocks, default encryption, and versioning status. Object ACLs, access points and organization controls are not assessed; public grants do not prove anonymous object readability."
    return result


def _fetch_user_details(iam_client, user: dict) -> dict:
    username = user["UserName"]
    errors, fields = [], {}
    def detail(operation, key):
        items, failures = _pages(iam_client, operation, key, UserName=username)
        fields[operation] = "unknown" if failures else "complete"
        errors.extend(failures)
        return items if not failures else None
    mfa = detail("list_mfa_devices", "MFADevices")
    attached = detail("list_attached_user_policies", "AttachedPolicies")
    inline = detail("list_user_policies", "PolicyNames")
    groups = detail("list_groups_for_user", "Groups")
    keys = detail("list_access_keys", "AccessKeyMetadata")
    access_keys = None if keys is None else []
    for key in keys or []:
        last_used = None
        try:
            date = iam_client.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])["AccessKeyLastUsed"].get("LastUsedDate")
            last_used = str(date) if date else "Never"
        except Exception as error:
            errors.append({"operation": "get_access_key_last_used", **_error(error)})
        access_keys.append({"key_id": key["AccessKeyId"][:12] + "...", "status": key["Status"],
                            "created": str(key.get("CreateDate", "Unknown")),
                            "last_used": last_used, "last_used_status": "unknown" if last_used is None else "complete"})
    return {"username": username, "user_id": user.get("UserId", ""),
            "created": str(user.get("CreateDate", "Unknown")),
            "has_mfa": None if mfa is None else bool(mfa),
            "last_login": str(user["PasswordLastUsed"]) if user.get("PasswordLastUsed") else "Never",
            "attached_policies": None if attached is None else [{"name": p["PolicyName"], "arn": p["PolicyArn"]} for p in attached],
            "inline_policies": inline, "groups": None if groups is None else [g["GroupName"] for g in groups],
            "access_keys": access_keys, "field_statuses": fields, "errors": errors,
            "coverage": "partial" if errors else "complete"}


def _fetch_iam_password_policy(iam_client):
    try:
        raw = iam_client.get_account_password_policy().get("PasswordPolicy")
        if not isinstance(raw, dict):
            return None, {"operation": "get_account_password_policy", "code": "InvalidResponse",
                          "message": "AWS inspection failed; check permissions and retry."}
        return {
            "exists": True,
            "minimum_password_length": raw.get("MinimumPasswordLength"),
            "require_symbols": raw.get("RequireSymbols"),
            "require_numbers": raw.get("RequireNumbers"),
            "require_uppercase_characters": raw.get("RequireUppercaseCharacters"),
            "require_lowercase_characters": raw.get("RequireLowercaseCharacters"),
            "allow_users_to_change_password": raw.get("AllowUsersToChangePassword"),
            "expire_passwords": raw.get("ExpirePasswords"),
            "max_password_age": raw.get("MaxPasswordAge"),
            "password_reuse_prevention": raw.get("PasswordReusePrevention"),
            "hard_expiry": raw.get("HardExpiry"),
        }, None
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") == "NoSuchEntity":
            return {"exists": False}, None
        return None, {"operation": "get_account_password_policy", **_error(error)}
    except Exception as error:
        return None, {"operation": "get_account_password_policy", **_error(error)}


def _fetch_iam_root_mfa(iam_client):
    try:
        summary = iam_client.get_account_summary().get("SummaryMap")
        if not isinstance(summary, dict) or "AccountMFAEnabled" not in summary:
            return None, {"operation": "get_account_summary", "code": "InvalidResponse",
                          "message": "AWS inspection failed; check permissions and retry."}
        value = summary["AccountMFAEnabled"]
        if not isinstance(value, (int, bool)):
            return None, {"operation": "get_account_summary", "code": "InvalidResponse",
                          "message": "AWS inspection failed; check permissions and retry."}
        return bool(value), None
    except Exception as error:
        return None, {"operation": "get_account_summary", **_error(error)}


@_scan("users")
def scan_iam() -> dict:
    client = get_connection().client("iam")
    raw, errors = _pages(client, "list_users", "Users")
    inventory_complete = not errors
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        users = list(executor.map(partial(_fetch_user_details, client), raw))
    errors.extend({"resource_id": user["username"], **error} for user in users for error in user["errors"])
    password_policy, policy_error = _fetch_iam_password_policy(client)
    if policy_error:
        errors.append(policy_error)
    root_mfa_enabled, summary_error = _fetch_iam_root_mfa(client)
    if summary_error:
        errors.append(summary_error)
    result = _result("users", users, errors, inventory_complete)
    result["password_policy"] = password_policy
    result["root_mfa_enabled"] = root_mfa_enabled
    result["account_checks_status"] = {
        "password_policy": "unknown" if password_policy is None else "complete",
        "root_mfa": "unknown" if root_mfa_enabled is None else "complete",
    }
    return result


@_scan("security_groups")
def scan_security_groups(region: str = "") -> dict:
    client = get_connection(region).client("ec2", region_name=region)
    raw, errors = _pages(client, "describe_security_groups", "SecurityGroups")
    groups = []
    for sg in raw:
        rules, public = [], []
        for rule in sg.get("IpPermissions", []):
            entry = {"port": rule.get("FromPort"), "to_port": rule.get("ToPort"),
                     "protocol": str(rule.get("IpProtocol", "unknown")),
                     "ipv4_cidrs": [r["CidrIp"] for r in rule.get("IpRanges", [])],
                     "ipv6_cidrs": [r["CidrIpv6"] for r in rule.get("Ipv6Ranges", [])],
                     "prefix_list_ids": [r["PrefixListId"] for r in rule.get("PrefixListIds", [])],
                     "source_security_groups": rule.get("UserIdGroupPairs", [])}
            rules.append(entry)
            sources = [cidr for cidr in entry["ipv4_cidrs"] + entry["ipv6_cidrs"] if cidr in ("0.0.0.0/0", "::/0")]
            if sources:
                public.append({**entry, "sources": sources})
        groups.append({"id": sg.get("GroupId", ""), "name": sg.get("GroupName", ""),
                       "description": sg.get("Description", ""), "vpc_id": sg.get("VpcId"),
                       "ingress_rules": rules, "open_to_internet": public, "is_dangerous": bool(public)})
    return _result("security_groups", groups, errors, not errors)


@_scan("vpcs")
def scan_vpc(region: str = "") -> dict:
    client = get_connection(region).client("ec2", region_name=region)
    raw, errors = _pages(client, "describe_vpcs", "Vpcs")
    inventory_complete = not errors
    subnets, failures = _pages(client, "describe_subnets", "Subnets")
    errors.extend(failures)
    vpcs = [{"id": vpc["VpcId"],
             "name": next((t["Value"] for t in vpc.get("Tags", []) if t["Key"] == "Name"), ""),
             "cidr": vpc.get("CidrBlock", ""), "is_default": vpc.get("IsDefault", False),
             "state": vpc.get("State", ""),
             "subnet_count": None if failures else sum(sn["VpcId"] == vpc["VpcId"] for sn in subnets),
             "subnet_count_status": "unknown" if failures else "complete"} for vpc in raw]
    return _result("vpcs", vpcs, errors, inventory_complete)


@_scan("volumes")
def scan_ebs(region: str = "") -> dict:
    """Inspect EBS volumes and encryption status in the selected region."""
    client = get_connection(region).client("ec2", region_name=region)
    raw, errors = _pages(client, "describe_volumes", "Volumes")
    volumes = [{
        "id": vol.get("VolumeId", ""),
        "name": next((t["Value"] for t in vol.get("Tags", []) if t["Key"] == "Name"), ""),
        "size_gb": vol.get("Size"),
        "volume_type": vol.get("VolumeType", ""),
        "state": vol.get("State", ""),
        "encrypted": vol.get("Encrypted") if isinstance(vol.get("Encrypted"), bool) else None,
        "kms_key_id": vol.get("KmsKeyId"),
        "availability_zone": vol.get("AvailabilityZone", ""),
        "attachments": [
            {"instance_id": att.get("InstanceId", ""), "device": att.get("Device", ""), "state": att.get("State", "")}
            for att in vol.get("Attachments", [])
        ],
    } for vol in raw]
    return _result("volumes", volumes, errors, not errors)


@_scan("instances")
def scan_rds(region: str = "") -> dict:
    """Inspect RDS DB instances, manual DB snapshots, and manual Aurora cluster snapshots."""
    client = get_connection(region).client("rds", region_name=region)
    raw_instances, inst_errors = _pages(client, "describe_db_instances", "DBInstances")
    raw_snapshots, snap_list_errors = _pages(client, "describe_db_snapshots", "DBSnapshots", SnapshotType="manual")
    raw_cluster_snapshots, cluster_snap_list_errors = _pages(
        client, "describe_db_cluster_snapshots", "DBClusterSnapshots", SnapshotType="manual"
    )
    errors = list(inst_errors) + list(snap_list_errors) + list(cluster_snap_list_errors)
    inventory_complete = not inst_errors and not snap_list_errors and not cluster_snap_list_errors

    instances = [{
        "id": db.get("DBInstanceIdentifier", ""),
        "engine": db.get("Engine", ""),
        "engine_version": db.get("EngineVersion", ""),
        "instance_class": db.get("DBInstanceClass", ""),
        "status": db.get("DBInstanceStatus", ""),
        "publicly_accessible": db.get("PubliclyAccessible") if isinstance(db.get("PubliclyAccessible"), bool) else None,
        "storage_encrypted": db.get("StorageEncrypted") if isinstance(db.get("StorageEncrypted"), bool) else None,
        "multi_az": db.get("MultiAZ") if isinstance(db.get("MultiAZ"), bool) else None,
        "vpc_id": (db.get("DBSubnetGroup") or {}).get("VpcId"),
    } for db in raw_instances]

    snapshots = []
    for snap in raw_snapshots:
        snap_id = snap.get("DBSnapshotIdentifier", "")
        snap_errors = []
        is_public = None
        try:
            attrs = client.describe_db_snapshot_attributes(DBSnapshotIdentifier=snap_id)
            result_obj = attrs.get("DBSnapshotAttributesResult")
            attr_list = result_obj.get("DBSnapshotAttributes") if isinstance(result_obj, dict) else None
            if not isinstance(attr_list, list):
                raise ValueError("Invalid snapshot attributes response")
            restore_values = [
                val
                for attr in attr_list
                if isinstance(attr, dict) and attr.get("AttributeName") == "restore"
                for val in (attr.get("AttributeValues") or [])
            ]
            is_public = "all" in restore_values
        except Exception as error:
            snap_errors.append({"operation": "describe_db_snapshot_attributes", **_error(error)})
        snapshots.append({
            "id": snap_id,
            "db_instance_id": snap.get("DBInstanceIdentifier", ""),
            "engine": snap.get("Engine", ""),
            "status": snap.get("Status", ""),
            "encrypted": snap.get("Encrypted") if isinstance(snap.get("Encrypted"), bool) else None,
            "is_public": is_public,
            "errors": snap_errors,
            "coverage": "partial" if snap_errors else "complete",
        })
        errors.extend({"resource_id": snap_id, **error} for error in snap_errors)

    cluster_snapshots = []
    for snap in raw_cluster_snapshots:
        snap_id = snap.get("DBClusterSnapshotIdentifier", "")
        snap_errors = []
        is_public = None
        try:
            attrs = client.describe_db_cluster_snapshot_attributes(DBClusterSnapshotIdentifier=snap_id)
            result_obj = attrs.get("DBClusterSnapshotAttributesResult")
            attr_list = result_obj.get("DBClusterSnapshotAttributes") if isinstance(result_obj, dict) else None
            if not isinstance(attr_list, list):
                raise ValueError("Invalid cluster snapshot attributes response")
            restore_values = [
                val
                for attr in attr_list
                if isinstance(attr, dict) and attr.get("AttributeName") == "restore"
                for val in (attr.get("AttributeValues") or [])
            ]
            is_public = "all" in restore_values
        except Exception as error:
            snap_errors.append({"operation": "describe_db_cluster_snapshot_attributes", **_error(error)})
        cluster_snapshots.append({
            "id": snap_id,
            "db_cluster_id": snap.get("DBClusterIdentifier", ""),
            "engine": snap.get("Engine", ""),
            "status": snap.get("Status", ""),
            "encrypted": snap.get("StorageEncrypted") if isinstance(snap.get("StorageEncrypted"), bool) else None,
            "is_public": is_public,
            "errors": snap_errors,
            "coverage": "partial" if snap_errors else "complete",
        })
        errors.extend({"resource_id": snap_id, **error} for error in snap_errors)

    result = _result("instances", instances, errors, inventory_complete)
    if (snapshots or cluster_snapshots) and result["coverage"] == "failed":
        result["coverage"] = "partial"
        result["status"] = "partial"
    result["snapshots"] = snapshots
    result["snapshot_count"] = len(snapshots)
    result["snapshots_inventory_complete"] = not snap_list_errors
    result["cluster_snapshots"] = cluster_snapshots
    result["cluster_snapshot_count"] = len(cluster_snapshots)
    result["cluster_snapshots_inventory_complete"] = not cluster_snap_list_errors
    result["scope"] = "RDS DB instances, manual DB snapshots, and manual Aurora DB cluster snapshots in the selected region."
    return result


def _trail_logs_all_management_events(selectors_resp: dict) -> bool:
    """Return True if legacy or advanced event selectors capture all Read+Write management events."""
    if not isinstance(selectors_resp, dict):
        raise ValueError("Invalid CloudTrail get_event_selectors response")
    legacy = selectors_resp.get("EventSelectors")
    advanced = selectors_resp.get("AdvancedEventSelectors")
    if not isinstance(legacy, list) and not isinstance(advanced, list):
        raise ValueError("Invalid CloudTrail get_event_selectors response")

    if isinstance(legacy, list):
        for sel in legacy:
            if (
                isinstance(sel, dict)
                and sel.get("IncludeManagementEvents") is True
                and sel.get("ReadWriteType") == "All"
            ):
                return True

    if isinstance(advanced, list):
        covered_read = False
        covered_write = False
        for sel in advanced:
            if not isinstance(sel, dict):
                continue
            fields = sel.get("FieldSelectors")
            if not isinstance(fields, list):
                continue
            is_mgmt = False
            narrowed = False
            read_only_values = None
            for fs in fields:
                if not isinstance(fs, dict):
                    narrowed = True
                    continue
                field_name = fs.get("Field")
                equals = fs.get("Equals")
                not_equals = fs.get("NotEquals")
                if field_name == "eventCategory":
                    if isinstance(equals, list) and "Management" in equals:
                        is_mgmt = True
                    if isinstance(not_equals, list) and "Management" in not_equals:
                        is_mgmt = False
                elif field_name == "readOnly":
                    if isinstance(equals, list) and equals:
                        read_only_values = {str(v).lower() for v in equals}
                    else:
                        narrowed = True
                else:
                    # Extra filter (eventSource, eventName, resources.type, etc.) narrows management coverage.
                    narrowed = True
            if is_mgmt and not narrowed:
                if read_only_values is None:
                    return True
                if "true" in read_only_values:
                    covered_read = True
                if "false" in read_only_values:
                    covered_write = True
        if covered_read and covered_write:
            return True

    return False


@_scan("trails")
def scan_cloudtrail(region: str = "") -> dict:
    """Inspect CloudTrail trails, multi-region logging status, and management event selectors."""
    client = get_connection(region).client("cloudtrail", region_name=region)
    errors = []
    raw_trails = []
    inventory_complete = True
    try:
        response = client.describe_trails(includeShadowTrails=True)
        trail_list = response.get("trailList") if isinstance(response, dict) else None
        if not isinstance(trail_list, list):
            raise ValueError("Invalid CloudTrail describe_trails response")
        raw_trails = trail_list
    except Exception as error:
        inventory_complete = False
        errors.append({"operation": "describe_trails", **_error(error)})

    trails = []
    for trail in raw_trails:
        name = trail.get("Name", "")
        arn = trail.get("TrailARN", "")
        is_multi_region = trail.get("IsMultiRegionTrail") if isinstance(trail.get("IsMultiRegionTrail"), bool) else None
        is_org_trail = trail.get("IsOrganizationTrail") if isinstance(trail.get("IsOrganizationTrail"), bool) else None
        log_validation = trail.get("LogFileValidationEnabled") if isinstance(trail.get("LogFileValidationEnabled"), bool) else None
        is_logging = None
        logs_all_management_events = None
        trail_errors = []
        try:
            status_resp = client.get_trail_status(Name=arn or name)
            logging_val = status_resp.get("IsLogging") if isinstance(status_resp, dict) else None
            if not isinstance(logging_val, bool):
                raise ValueError("Invalid CloudTrail get_trail_status response")
            is_logging = logging_val
        except Exception as error:
            trail_errors.append({"operation": "get_trail_status", **_error(error)})
        try:
            selectors_resp = client.get_event_selectors(TrailName=arn or name)
            logs_all_management_events = _trail_logs_all_management_events(selectors_resp)
        except Exception as error:
            trail_errors.append({"operation": "get_event_selectors", **_error(error)})
        trails.append({
            "name": name,
            "arn": arn,
            "home_region": trail.get("HomeRegion", ""),
            "s3_bucket": trail.get("S3BucketName", ""),
            "is_multi_region": is_multi_region,
            "is_organization_trail": is_org_trail,
            "is_logging": is_logging,
            "logs_all_management_events": logs_all_management_events,
            "log_file_validation_enabled": log_validation,
            "errors": trail_errors,
            "coverage": "partial" if trail_errors else "complete",
        })
        errors.extend({"resource_id": name or arn or "unknown", **error} for error in trail_errors)

    if any(t["is_multi_region"] is True and t["is_logging"] is True for t in trails):
        has_active_multi_region = True
    elif not inventory_complete or any(
        t["is_multi_region"] is None or (t["is_multi_region"] is True and t["is_logging"] is None)
        for t in trails
    ):
        has_active_multi_region = None
    else:
        has_active_multi_region = False

    if any(
        t["is_multi_region"] is True
        and t["is_logging"] is True
        and t["logs_all_management_events"] is True
        for t in trails
    ):
        has_active_mgmt_events = True
    elif not inventory_complete or any(
        t["is_multi_region"] is None
        or (t["is_multi_region"] is True and t["is_logging"] is None)
        or (t["is_multi_region"] is True and t["is_logging"] is True and t["logs_all_management_events"] is None)
        for t in trails
    ):
        has_active_mgmt_events = None
    else:
        has_active_mgmt_events = False

    result = _result("trails", trails, errors, inventory_complete)
    result["has_active_multi_region_trail"] = has_active_multi_region
    result["has_active_management_event_trail"] = has_active_mgmt_events
    result["scope"] = "CloudTrail trails visible in the selected region (including shadow trails), logging status, and management event selectors."
    return result


@_scan("keys")
def scan_kms(region: str = "") -> dict:
    """Inspect KMS keys and automatic rotation status for enabled customer-managed symmetric keys."""
    client = get_connection(region).client("kms", region_name=region)
    raw_keys, errors = _pages(client, "list_keys", "Keys")
    inventory_complete = not errors
    keys = []
    for item in raw_keys:
        key_id = item.get("KeyId", "")
        key_arn = item.get("KeyArn", "")
        key_errors = []
        key_manager = None
        key_state = None
        key_spec = None
        key_usage = None
        origin = None
        description = ""
        rotation_applicable = None
        key_rotation_enabled = None
        try:
            desc = client.describe_key(KeyId=key_id)
            meta = desc.get("KeyMetadata") if isinstance(desc, dict) else None
            if not isinstance(meta, dict):
                raise ValueError("Invalid KMS describe_key response")
            key_arn = meta.get("Arn") or key_arn
            key_manager = meta.get("KeyManager")
            key_state = meta.get("KeyState")
            key_spec = meta.get("KeySpec") or meta.get("CustomerMasterKeySpec") or "SYMMETRIC_DEFAULT"
            key_usage = meta.get("KeyUsage") or ""
            origin = meta.get("Origin") or "AWS_KMS"
            description = meta.get("Description") or ""
            rotation_applicable = (
                key_manager == "CUSTOMER"
                and key_state == "Enabled"
                and key_spec == "SYMMETRIC_DEFAULT"
                and origin == "AWS_KMS"
            )
            if rotation_applicable:
                try:
                    rot = client.get_key_rotation_status(KeyId=key_id)
                    rot_val = rot.get("KeyRotationEnabled") if isinstance(rot, dict) else None
                    if not isinstance(rot_val, bool):
                        raise ValueError("Invalid KMS get_key_rotation_status response")
                    key_rotation_enabled = rot_val
                except Exception as error:
                    key_errors.append({"operation": "get_key_rotation_status", **_error(error)})
        except Exception as error:
            key_errors.append({"operation": "describe_key", **_error(error)})
        keys.append({
            "id": key_id,
            "arn": key_arn,
            "key_manager": key_manager,
            "key_state": key_state,
            "key_spec": key_spec,
            "key_usage": key_usage,
            "origin": origin,
            "description": description,
            "rotation_applicable": rotation_applicable,
            "key_rotation_enabled": key_rotation_enabled,
            "errors": key_errors,
            "coverage": "partial" if key_errors else "complete",
        })
        errors.extend({"resource_id": key_id or "unknown", **error} for error in key_errors)

    result = _result("keys", keys, errors, inventory_complete)
    result["scope"] = (
        "Customer- and AWS-managed KMS keys in the selected region. "
        "Automatic key rotation is assessed on enabled customer-managed symmetric (AWS_KMS) keys."
    )
    return result


_RESTRICTING_CONDITION_KEYS = frozenset({
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:principalaccount",
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:sourceip",
})
_RESTRICTING_CONDITION_OPS = frozenset({
    "stringequals",
    "stringequalsignorecase",
    "stringlike",
    "arnequals",
    "arnlike",
    "ipaddress",
    "foranyvalue:stringequals",
    "forallvalues:stringequals",
    "foranyvalue:stringlike",
    "forallvalues:stringlike",
})


def _principal_is_wildcard(principal) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for val in principal.values():
            if val == "*":
                return True
            if isinstance(val, list) and any(item == "*" for item in val):
                return True
    return False


def _statement_has_restricting_condition(condition) -> bool:
    if not isinstance(condition, dict) or not condition:
        return False
    for op, pairs in condition.items():
        if not isinstance(op, str) or op.lower() not in _RESTRICTING_CONDITION_OPS:
            continue
        if not isinstance(pairs, dict):
            continue
        for key, value in pairs.items():
            if not isinstance(key, str) or key.lower() not in _RESTRICTING_CONDITION_KEYS:
                continue
            vals = value if isinstance(value, list) else [value]
            if vals and all(isinstance(v, str) and v.strip() and v.strip() != "*" for v in vals):
                return True
    return False


def _lambda_policy_public_statements(policy_raw: str) -> list:
    if not isinstance(policy_raw, str) or not policy_raw.strip():
        raise ValueError("Invalid Lambda policy document")
    doc = json.loads(policy_raw)
    if not isinstance(doc, dict):
        raise ValueError("Invalid Lambda policy document")
    raw_stmts = doc.get("Statement")
    if isinstance(raw_stmts, dict):
        stmts = [raw_stmts]
    elif isinstance(raw_stmts, list):
        stmts = raw_stmts
    else:
        raise ValueError("Invalid Lambda policy Statement field")
    public_stmts = []
    for stmt in stmts:
        if not isinstance(stmt, dict):
            continue
        if stmt.get("Effect") != "Allow":
            continue
        if not _principal_is_wildcard(stmt.get("Principal")):
            continue
        if _statement_has_restricting_condition(stmt.get("Condition")):
            continue
        public_stmts.append({
            "sid": stmt.get("Sid") or "",
            "action": stmt.get("Action"),
        })
    return public_stmts


def _extract_iam_role_name(role_arn: str) -> str | None:
    if not isinstance(role_arn, str) or ":role/" not in role_arn:
        return None
    suffix = role_arn.split(":role/", 1)[1].strip()
    if not suffix:
        return None
    name = suffix.rsplit("/", 1)[-1].strip()
    return name or None


def _policy_doc_is_admin(policy_doc) -> bool:
    """Return True if an IAM policy document grants unrestricted Allow Action:* on Resource:*."""
    if isinstance(policy_doc, str):
        text = unquote(policy_doc).strip()
        if not text:
            raise ValueError("Empty IAM policy document")
        doc = json.loads(text)
    elif isinstance(policy_doc, dict):
        doc = policy_doc
    else:
        raise ValueError("Invalid IAM policy document")
    if not isinstance(doc, dict):
        raise ValueError("Invalid IAM policy document")
    raw_stmts = doc.get("Statement")
    if isinstance(raw_stmts, dict):
        stmts = [raw_stmts]
    elif isinstance(raw_stmts, list):
        stmts = raw_stmts
    else:
        raise ValueError("Invalid IAM policy Statement field")
    for stmt in stmts:
        if not isinstance(stmt, dict):
            continue
        if stmt.get("Effect") != "Allow":
            continue
        if "NotAction" in stmt or "NotResource" in stmt:
            continue
        actions = stmt.get("Action")
        resources = stmt.get("Resource")
        action_list = [actions] if isinstance(actions, str) else actions if isinstance(actions, list) else []
        resource_list = [resources] if isinstance(resources, str) else resources if isinstance(resources, list) else []
        has_wild_action = any(isinstance(a, str) and a.strip() in ("*", "*:*") for a in action_list)
        has_wild_resource = any(isinstance(r, str) and r.strip() == "*" for r in resource_list)
        if has_wild_action and has_wild_resource and not _statement_has_restricting_condition(stmt.get("Condition")):
            return True
    return False


def _inspect_lambda_execution_role(iam_client, role_name: str, role_cache: dict, policy_doc_cache: dict):
    """Inspect attached and inline policies on a Lambda execution role (cached per role)."""
    if role_name in role_cache:
        return role_cache[role_name]

    role_errors = []
    admin_policies = []

    attached, att_errors = _pages(iam_client, "list_attached_role_policies", "AttachedPolicies", RoleName=role_name)
    role_errors.extend(att_errors)
    for pol in attached:
        if not isinstance(pol, dict):
            continue
        pol_arn = str(pol.get("PolicyArn") or "").strip()
        pol_name = str(pol.get("PolicyName") or pol_arn or "unknown")
        if not pol_arn:
            continue
        if pol_arn.endswith(":policy/AdministratorAccess"):
            admin_policies.append(pol_name)
            continue
        if pol_arn in policy_doc_cache:
            is_admin, cached_err = policy_doc_cache[pol_arn]
            if cached_err:
                role_errors.append(cached_err)
            elif is_admin:
                admin_policies.append(pol_name)
            continue
        try:
            pol_resp = iam_client.get_policy(PolicyArn=pol_arn)
            pol_meta = pol_resp.get("Policy") if isinstance(pol_resp, dict) else None
            ver_id = pol_meta.get("DefaultVersionId") if isinstance(pol_meta, dict) else None
            if not isinstance(ver_id, str) or not ver_id.strip():
                raise ValueError("Invalid IAM get_policy response")
            ver_resp = iam_client.get_policy_version(PolicyArn=pol_arn, VersionId=ver_id)
            ver_meta = ver_resp.get("PolicyVersion") if isinstance(ver_resp, dict) else None
            doc = ver_meta.get("Document") if isinstance(ver_meta, dict) else None
            is_admin = _policy_doc_is_admin(doc)
            policy_doc_cache[pol_arn] = (is_admin, None)
            if is_admin:
                admin_policies.append(pol_name)
        except Exception as error:
            err = {"operation": "get_policy_version", **_error(error)}
            policy_doc_cache[pol_arn] = (None, err)
            role_errors.append(err)

    inline_names, inline_errors = _pages(iam_client, "list_role_policies", "PolicyNames", RoleName=role_name)
    role_errors.extend(inline_errors)
    for pol_name in inline_names:
        if not isinstance(pol_name, str) or not pol_name.strip():
            continue
        try:
            inline_resp = iam_client.get_role_policy(RoleName=role_name, PolicyName=pol_name)
            doc = inline_resp.get("PolicyDocument") if isinstance(inline_resp, dict) else None
            if _policy_doc_is_admin(doc):
                admin_policies.append(f"inline:{pol_name}")
        except Exception as error:
            role_errors.append({"operation": "get_role_policy", **_error(error)})

    if admin_policies:
        overprivileged = True
    elif role_errors:
        overprivileged = None
    else:
        overprivileged = False

    outcome = (overprivileged, sorted(set(admin_policies)), role_errors)
    role_cache[role_name] = outcome
    return outcome


def _lambda_function_url_qualifier(function_arn) -> str:
    """Return the alias/version qualifier from a Function URL ARN, else ``$LATEST``."""
    if not isinstance(function_arn, str) or not function_arn.strip():
        return "$LATEST"
    parts = function_arn.strip().split(":")
    # arn:partition:lambda:region:account:function:name[:qualifier]
    if len(parts) >= 8 and parts[5] == "function" and parts[7]:
        return parts[7]
    return "$LATEST"


def inspect_lambda_function_urls(client, function_name: str) -> dict:
    """Inspect every Function URL on a Lambda function, including aliases and versions.

    ``GetFunctionUrlConfig`` without a qualifier only inspects ``$LATEST``. Listing
    configs is required to detect public (``AuthType=NONE``) URLs attached to aliases.
    ``ResourceNotFoundException`` means no Function URL configs exist for the function.
    Access-denied and malformed responses leave publicity unknown (``None``).
    """
    empty = {
        "has_public_function_url": False,
        "function_url": None,
        "function_url_auth_type": None,
        "function_url_configs": [],
        "function_url_qualifiers": [],
        "errors": [],
    }
    unknown = {
        "has_public_function_url": None,
        "function_url": None,
        "function_url_auth_type": None,
        "function_url_configs": [],
        "function_url_qualifiers": [],
        "errors": [],
    }
    raw_configs = []
    try:
        for page in client.get_paginator("list_function_url_configs").paginate(FunctionName=function_name):
            if not isinstance(page, dict):
                raise ValueError("Invalid Lambda list_function_url_configs response")
            page_configs = page.get("FunctionUrlConfigs")
            if page_configs is None:
                page_configs = []
            if not isinstance(page_configs, list):
                raise ValueError("Invalid Lambda FunctionUrlConfigs list")
            raw_configs.extend(page_configs)
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
            return empty
        unknown["errors"] = [{"operation": "list_function_url_configs", **_error(error)}]
        return unknown
    except Exception as error:
        unknown["errors"] = [{"operation": "list_function_url_configs", **_error(error)}]
        return unknown

    configs = []
    parse_errors = []
    for item in raw_configs:
        if not isinstance(item, dict):
            parse_errors.append({
                "operation": "list_function_url_configs",
                "code": "InvalidFunctionUrlConfig",
                "message": "AWS inspection failed; check permissions and retry.",
            })
            continue
        auth_type = item.get("AuthType")
        if not isinstance(auth_type, str) or not auth_type.strip():
            parse_errors.append({
                "operation": "list_function_url_configs",
                "code": "InvalidFunctionUrlAuthType",
                "message": "AWS inspection failed; check permissions and retry.",
            })
            continue
        function_arn = item.get("FunctionArn") if isinstance(item.get("FunctionArn"), str) else ""
        qualifier = _lambda_function_url_qualifier(function_arn)
        configs.append({
            "function_url": item.get("FunctionUrl") or None,
            "auth_type": auth_type.strip(),
            "qualifier": qualifier,
            "function_arn": function_arn or None,
        })

    public_configs = [cfg for cfg in configs if cfg["auth_type"].upper() == "NONE"]
    if parse_errors:
        # Incomplete inspection must not be recorded as safe.
        return {
            "has_public_function_url": True if public_configs else None,
            "function_url": (public_configs[0]["function_url"] if public_configs else None),
            "function_url_auth_type": (public_configs[0]["auth_type"] if public_configs else None),
            "function_url_configs": configs,
            "function_url_qualifiers": [cfg["qualifier"] for cfg in public_configs],
            "errors": parse_errors,
        }

    if public_configs:
        chosen = public_configs[0]
        has_public = True
    elif configs:
        chosen = configs[0]
        has_public = False
    else:
        chosen = None
        has_public = False

    return {
        "has_public_function_url": has_public,
        "function_url": chosen["function_url"] if chosen else None,
        "function_url_auth_type": chosen["auth_type"] if chosen else None,
        "function_url_configs": configs,
        "function_url_qualifiers": [cfg["qualifier"] for cfg in public_configs],
        "errors": [],
    }


@_scan("functions")
def scan_lambda(region: str = "") -> dict:
    """Inspect Lambda functions for public policies, function URLs, execution roles, and deprecated runtimes."""
    connection = get_connection(region)
    client = connection.client("lambda", region_name=region)
    raw_fns, errors = _pages(client, "list_functions", "Functions")
    inventory_complete = not errors
    iam_client = None
    role_cache = {}
    policy_doc_cache = {}
    functions = []
    for fn in raw_fns:
        name = fn.get("FunctionName", "")
        arn = fn.get("FunctionArn", "")
        package_type = fn.get("PackageType") or "Zip"
        runtime = fn.get("Runtime") or ""
        role_arn = fn.get("Role", "")
        role_name = _extract_iam_role_name(role_arn)
        fn_errors = []
        has_public_policy = None
        public_statements = []
        try:
            resp = client.get_policy(FunctionName=name)
            policy_raw = resp.get("Policy") if isinstance(resp, dict) else None
            public_statements = _lambda_policy_public_statements(policy_raw)
            has_public_policy = bool(public_statements)
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
                has_public_policy = False
                public_statements = []
            else:
                fn_errors.append({"operation": "get_policy", **_error(error)})
        except Exception as error:
            fn_errors.append({"operation": "get_policy", **_error(error)})

        url_inspection = inspect_lambda_function_urls(client, name)
        function_url = url_inspection["function_url"]
        function_url_auth_type = url_inspection["function_url_auth_type"]
        has_public_function_url = url_inspection["has_public_function_url"]
        function_url_configs = url_inspection["function_url_configs"]
        function_url_qualifiers = url_inspection["function_url_qualifiers"]
        fn_errors.extend(url_inspection["errors"])

        execution_role_overprivileged = None
        overprivileged_policies = []
        if role_name:
            if iam_client is None:
                iam_client = connection.client("iam")
            execution_role_overprivileged, overprivileged_policies, role_errors = _inspect_lambda_execution_role(
                iam_client, role_name, role_cache, policy_doc_cache
            )
            fn_errors.extend(role_errors)
        elif role_arn:
            fn_errors.append({
                "operation": "inspect_execution_role",
                "code": "InvalidRoleArn",
                "message": "AWS inspection failed; check permissions and retry.",
            })

        functions.append({
            "name": name,
            "id": name,
            "arn": arn,
            "package_type": package_type,
            "runtime": runtime,
            "role": role_arn,
            "execution_role_name": role_name,
            "last_modified": fn.get("LastModified", ""),
            "vpc_id": (fn.get("VpcConfig") or {}).get("VpcId") or None,
            "has_public_policy": has_public_policy,
            "public_statements": public_statements,
            "function_url": function_url,
            "function_url_auth_type": function_url_auth_type,
            "has_public_function_url": has_public_function_url,
            "function_url_configs": function_url_configs,
            "function_url_qualifiers": function_url_qualifiers,
            "execution_role_overprivileged": execution_role_overprivileged,
            "overprivileged_policies": overprivileged_policies,
            "errors": fn_errors,
            "coverage": "partial" if fn_errors else "complete",
        })
        errors.extend({"resource_id": name or "unknown", **error} for error in fn_errors)

    result = _result("functions", functions, errors, inventory_complete)
    result["scope"] = (
        "Lambda functions in the selected region. Resource-based policy exposure, Function URL AuthType "
        "for $LATEST and aliases, overly permissive (*:*) execution role policies, and deprecated managed "
        "runtimes are assessed."
    )
    return result


@_scan("clusters")
def scan_eks(region: str = "") -> dict:
    """Inspect EKS clusters for public endpoints, control-plane audit logging, and secrets encryption."""
    client = get_connection(region).client("eks", region_name=region)
    raw_names, errors = _pages(client, "list_clusters", "clusters")
    inventory_complete = not errors
    clusters = []
    for name in raw_names:
        cluster_errors = []
        arn = ""
        version = ""
        status = ""
        vpc_id = None
        endpoint_public = None
        endpoint_private = None
        public_cidrs = None
        public_endpoint_unrestricted = None
        enabled_log_types = None
        audit_logging_enabled = None
        secrets_encrypted = None
        try:
            resp = client.describe_cluster(name=name)
            cluster = resp.get("cluster") if isinstance(resp, dict) else None
            if not isinstance(cluster, dict):
                raise ValueError("Invalid EKS describe_cluster response")
            arn = cluster.get("arn", "")
            version = cluster.get("version", "")
            status = cluster.get("status", "")
            vpc_cfg = cluster.get("resourcesVpcConfig")
            if isinstance(vpc_cfg, dict):
                vpc_id = vpc_cfg.get("vpcId")
                if isinstance(vpc_cfg.get("endpointPublicAccess"), bool):
                    endpoint_public = vpc_cfg["endpointPublicAccess"]
                if isinstance(vpc_cfg.get("endpointPrivateAccess"), bool):
                    endpoint_private = vpc_cfg["endpointPrivateAccess"]
                raw_cidrs = vpc_cfg.get("publicAccessCidrs")
                if isinstance(raw_cidrs, list) and all(isinstance(c, str) for c in raw_cidrs):
                    public_cidrs = [c.strip() for c in raw_cidrs]
            if endpoint_public is False:
                public_endpoint_unrestricted = False
            elif endpoint_public is True and public_cidrs is not None:
                public_endpoint_unrestricted = any(c in ("0.0.0.0/0", "::/0") for c in public_cidrs)

            logging_cfg = cluster.get("logging")
            if isinstance(logging_cfg, dict) and isinstance(logging_cfg.get("clusterLogging"), list):
                collected = []
                valid_entries = True
                for entry in logging_cfg["clusterLogging"]:
                    if not isinstance(entry, dict) or not isinstance(entry.get("enabled"), bool):
                        valid_entries = False
                        break
                    if entry["enabled"]:
                        types = entry.get("types")
                        if isinstance(types, list):
                            collected.extend(str(t).strip() for t in types if isinstance(t, str) and t.strip())
                if valid_entries:
                    enabled_log_types = sorted(set(collected))
                    audit_logging_enabled = "audit" in enabled_log_types

            enc_cfg = cluster.get("encryptionConfig")
            if enc_cfg is None:
                secrets_encrypted = False
            elif isinstance(enc_cfg, list):
                secrets_encrypted = any(
                    isinstance(item, dict)
                    and isinstance(item.get("resources"), list)
                    and "secrets" in item["resources"]
                    and isinstance(item.get("provider"), dict)
                    and bool(str(item["provider"].get("keyArn") or "").strip())
                    for item in enc_cfg
                )
        except Exception as error:
            cluster_errors.append({"operation": "describe_cluster", **_error(error)})
        clusters.append({
            "name": name,
            "id": name,
            "arn": arn,
            "version": version,
            "status": status,
            "vpc_id": vpc_id,
            "endpoint_public_access": endpoint_public,
            "endpoint_private_access": endpoint_private,
            "public_access_cidrs": public_cidrs,
            "public_endpoint_unrestricted": public_endpoint_unrestricted,
            "enabled_log_types": enabled_log_types,
            "audit_logging_enabled": audit_logging_enabled,
            "secrets_encrypted": secrets_encrypted,
            "errors": cluster_errors,
            "coverage": "partial" if cluster_errors else "complete",
        })
        errors.extend({"resource_id": name or "unknown", **error} for error in cluster_errors)

    result = _result("clusters", clusters, errors, inventory_complete)
    result["scope"] = (
        "EKS clusters in the selected region. Kubernetes API endpoint public CIDR exposure, "
        "control-plane audit logging, and secrets KMS envelope encryption are assessed; "
        "node groups, Kubernetes RBAC, and pod security are not assessed."
    )
    return result


@_scan("secrets")
def scan_secrets_manager(region: str = "") -> dict:
    """Inspect Secrets Manager secret metadata (rotation status only; never reads secret values)."""
    client = get_connection(region).client("secretsmanager", region_name=region)
    raw_secrets, errors = _pages(client, "list_secrets", "SecretList")
    inventory_complete = not errors
    secrets = []
    for item in raw_secrets:
        if not isinstance(item, dict):
            continue
        name = item.get("Name", "")
        raw_rot = item.get("RotationEnabled")
        if isinstance(raw_rot, bool):
            rotation_enabled = raw_rot
        elif raw_rot is None:
            rotation_enabled = False
        else:
            rotation_enabled = None
        rot_rules = item.get("RotationRules") if isinstance(item.get("RotationRules"), dict) else {}
        secrets.append({
            "id": name,
            "name": name,
            "arn": item.get("ARN", ""),
            "kms_key_id": item.get("KmsKeyId"),
            "rotation_enabled": rotation_enabled,
            "rotation_rules_days": rot_rules.get("AutomaticallyAfterDays"),
            "last_rotated_date": str(item["LastRotatedDate"]) if item.get("LastRotatedDate") else None,
            "last_changed_date": str(item["LastChangedDate"]) if item.get("LastChangedDate") else None,
            "created_date": str(item["CreatedDate"]) if item.get("CreatedDate") else None,
        })
    result = _result("secrets", secrets, errors, inventory_complete)
    result["scope"] = (
        "Secrets Manager secret metadata in the selected region (automatic rotation status only; "
        "secret values are never read or logged)."
    )
    return result


@_scan("detectors")
def scan_guardduty(region: str = "") -> dict:
    """Inspect GuardDuty detector enablement status in the selected region."""
    client = get_connection(region).client("guardduty", region_name=region)
    raw_ids, errors = _pages(client, "list_detectors", "DetectorIds")
    inventory_complete = not errors
    detectors = []
    for detector_id in raw_ids:
        det_id = str(detector_id or "")
        det_errors = []
        det_status = None
        frequency = None
        created_at = None
        updated_at = None
        try:
            resp = client.get_detector(DetectorId=det_id)
            if not isinstance(resp, dict):
                raise ValueError("Invalid GuardDuty get_detector response")
            raw_status = resp.get("Status")
            if not isinstance(raw_status, str) or raw_status.upper() not in ("ENABLED", "DISABLED"):
                raise ValueError("Invalid GuardDuty detector Status")
            det_status = raw_status.upper()
            frequency = resp.get("FindingPublishingFrequency")
            created_at = resp.get("CreatedAt")
            updated_at = resp.get("UpdatedAt")
        except Exception as error:
            det_errors.append({"operation": "get_detector", **_error(error)})
        detectors.append({
            "id": det_id,
            "status": det_status,
            "finding_publishing_frequency": frequency,
            "created_at": created_at,
            "updated_at": updated_at,
            "errors": det_errors,
            "coverage": "partial" if det_errors else "complete",
        })
        errors.extend({"resource_id": det_id or "unknown", **error} for error in det_errors)

    if any(d["status"] == "ENABLED" for d in detectors):
        has_enabled_detector = True
    elif not inventory_complete or any(d["status"] is None for d in detectors):
        has_enabled_detector = None
    else:
        has_enabled_detector = False

    result = _result("detectors", detectors, errors, inventory_complete)
    result["has_enabled_detector"] = has_enabled_detector
    result["scope"] = (
        "GuardDuty detector enablement status in the selected region "
        "(does not ingest individual GuardDuty threat findings)."
    )
    return result


def scan_existing_infra_for_context(region: str = "") -> str:
    """Scan existing AWS resources and return a human-readable string of resource IDs for LLM context. Silently skips any service that fails."""
    lines = [f"EXISTING AWS INFRASTRUCTURE (region: {region}):"]
    lines.append("Reference these IDs directly in HCL — do NOT create duplicates.\n")

    try:
        ec2 = (
            get_connection(region).client("ec2", region_name=region)
        )

        try:
            sg_paginator = ec2.get_paginator("describe_security_groups")
            sgs = [sg for page in sg_paginator.paginate() for sg in page["SecurityGroups"]]
            if sgs:
                lines.append("SECURITY GROUPS:")
                for sg in sgs:
                    ports = []
                    for rule in sg.get("IpPermissions", []):
                        fp = rule.get("FromPort")
                        tp = rule.get("ToPort")
                        if fp is not None:
                            ports.append(str(fp) if fp == tp else f"{fp}-{tp}")
                    port_str = ",".join(ports) if ports else "none"
                    vpc = sg.get("VpcId", "no-vpc") or "no-vpc"
                    lines.append(
                        f'  {sg["GroupId"]} | "{sg["GroupName"]}" | vpc={vpc} | inbound-ports: {port_str}'
                    )
                lines.append("")
        except Exception:
            pass

        try:
            vpc_pag = ec2.get_paginator("describe_vpcs")
            vpcs = [v for page in vpc_pag.paginate() for v in page["Vpcs"]]
            if vpcs:
                lines.append("VPCS:")
                for vpc in vpcs:
                    name = next(
                        (t["Value"] for t in vpc.get("Tags", []) if t["Key"] == "Name"), ""
                    )
                    label = f' "{name}"' if name else ""
                    default = " [DEFAULT]" if vpc.get("IsDefault") else ""
                    lines.append(
                        f'  {vpc["VpcId"]}{label} | {vpc["CidrBlock"]}{default}'
                    )
                lines.append("")
        except Exception:
            pass

        try:
            sn_pag = ec2.get_paginator("describe_subnets")
            subnets = [sn for page in sn_pag.paginate() for sn in page["Subnets"]]
            if subnets:
                lines.append("SUBNETS:")
                for sn in subnets:
                    name = next(
                        (t["Value"] for t in sn.get("Tags", []) if t["Key"] == "Name"), ""
                    )
                    label = f' "{name}"' if name else ""
                    lines.append(
                        f'  {sn["SubnetId"]}{label} | {sn["CidrBlock"]} | az={sn["AvailabilityZone"]} | vpc={sn["VpcId"]}'
                    )
                lines.append("")
        except Exception:
            pass

    except Exception:
        lines.append("  (EC2/VPC scan unavailable)\n")

    try:
        iam = (
            get_connection().client("iam")
        )
        role_paginator = iam.get_paginator("list_roles")
        roles = [r for page in role_paginator.paginate() for r in page["Roles"]]
        if roles:
            lines.append("IAM ROLES:")
            for r in roles[:20]:  # cap at 20 to avoid token explosion
                lines.append(f'  {r["RoleName"]} | {r["Arn"]}')
            if len(roles) > 20:
                lines.append(f"  ... and {len(roles) - 20} more roles")
            lines.append("")
    except Exception:
        pass

    try:
        s3 = (
            get_connection().client("s3")
        )
        buckets = [b["Name"] for b in s3.list_buckets().get("Buckets", [])]
        if buckets:
            lines.append("S3 BUCKETS (names are globally unique — do not reuse):")
            for name in buckets:
                lines.append(f"  {name}")
            lines.append("")
    except Exception:
        pass

    if len(lines) <= 2:
        return "No existing infrastructure data available."

    return "\n".join(lines)


@_scan("security_groups")
def scan_sg_usage(region: str = "") -> dict:
    """Inspect ENI associations; absence of an ENI is not proof an SG can be deleted."""
    client = get_connection(region).client("ec2", region_name=region)
    groups, errors = _pages(client, "describe_security_groups", "SecurityGroups")
    inventory_complete = not errors
    interfaces, failures = _pages(client, "describe_network_interfaces", "NetworkInterfaces")
    errors.extend(failures)
    usage = {group["GroupId"]: [] for group in groups}
    for eni in interfaces:
        eni_id = eni["NetworkInterfaceId"]
        instance = eni.get("Attachment", {}).get("InstanceId")
        for group in eni.get("Groups", []):
            if group["GroupId"] in usage:
                usage[group["GroupId"]].append({"resource": instance or eni.get("Description") or eni_id,
                                              "resource_type": "EC2" if instance else "ENI", "eni_id": eni_id})
    unused = None if errors else [sg for sg, associations in usage.items() if not associations]
    return {**_result("security_groups", groups, errors, inventory_complete),
            "total_count": len(groups), "sg_usage": usage, "unused_sg_ids": unused,
            "unused_count": None if unused is None else len(unused),
            "scope": "ENI associations only. Other references and future service associations are not assessed; do not infer deletion safety."}
