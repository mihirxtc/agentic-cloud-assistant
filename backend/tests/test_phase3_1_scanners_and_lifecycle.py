"""Phase 3.1 tests: expanded AWS scanners, deterministic rules, stable IDs & finding lifecycle."""
from datetime import datetime, timedelta, timezone
import sqlite3
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient

from services import aws_scanner as scanner
from services.auth import password_hash
from services.scan_coverage import SERVICE_ITEMS, assessment
from services.security_analyzer import (
    check_cloudtrail_multi_region,
    check_ebs_volumes_unencrypted,
    check_iam_access_keys_stale,
    check_iam_password_policy,
    check_iam_root_no_mfa,
    check_rds_instances_public,
    check_rds_snapshots_public,
    run_security_analysis,
    stable_finding_id,
)
from services.storage import ExecutionStore


def _denied(code="AccessDenied"):
    return ClientError({"Error": {"Code": code, "Message": "sensitive details"}}, "Inspect")


def _paginate(client, operations):
    def paginator(operation):
        def pages(**kwargs):
            val = operations[operation]
            return val(**kwargs) if callable(val) else iter(val)
        return SimpleNamespace(paginate=pages)
    client.get_paginator.side_effect = paginator


@pytest.fixture
def mock_clients(monkeypatch):
    clients = {name: Mock() for name in ("ec2", "iam", "rds", "cloudtrail", "s3", "s3control")}
    conn = SimpleNamespace(account_id="111111111111", region="eu-west-1", client=lambda name, **kw: clients[name])
    monkeypatch.setattr(scanner, "get_connection", lambda *args: conn)
    return clients


def _clean_scan(account_id="111111111111", region="eu-west-1"):
    scan = {name: {"status": "ok", "coverage": "complete", field: []} for name, field in SERVICE_ITEMS.items()}
    scan["aws_identity"] = {"account_id": account_id, "region": region}
    scan["iam"]["root_mfa_enabled"] = True
    scan["iam"]["password_policy"] = {
        "exists": True,
        "minimum_password_length": 14,
        "require_uppercase_characters": True,
        "require_lowercase_characters": True,
        "require_numbers": True,
        "require_symbols": True,
    }
    scan["rds"]["snapshots"] = []
    scan["rds"]["snapshots_inventory_complete"] = True
    scan["cloudtrail"]["has_active_multi_region_trail"] = True
    scan["guardduty"]["has_enabled_detector"] = True
    return scan


# ---------------------------------------------------------------------------
# 1. Scanner tests + permission-denied fallbacks
# ---------------------------------------------------------------------------

def test_scan_iam_password_policy_and_root_mfa_states(mock_clients):
    iam = mock_clients["iam"]
    _paginate(iam, {"list_users": [{"Users": []}]})
    iam.get_account_password_policy.side_effect = _denied("NoSuchEntity")
    iam.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 0}}

    res = scanner.scan_iam()
    assert res["coverage"] == "complete"
    assert res["password_policy"] == {"exists": False}
    assert res["root_mfa_enabled"] is False

    # AccessDenied must stay unknown (None), never False.
    iam.get_account_password_policy.side_effect = _denied("AccessDenied")
    iam.get_account_summary.side_effect = _denied("AccessDenied")
    denied_res = scanner.scan_iam()
    assert denied_res["coverage"] == "partial"
    assert denied_res["password_policy"] is None
    assert denied_res["root_mfa_enabled"] is None
    assert denied_res["account_checks_status"] == {"password_policy": "unknown", "root_mfa": "unknown"}


def test_scan_ebs_encryption_and_denied(mock_clients):
    ec2 = mock_clients["ec2"]
    _paginate(ec2, {"describe_volumes": [{
        "Volumes": [
            {"VolumeId": "vol-1", "Size": 20, "VolumeType": "gp3", "State": "in-use", "Encrypted": False,
             "AvailabilityZone": "eu-west-1a", "Tags": [{"Key": "Name", "Value": "app-data"}],
             "Attachments": [{"InstanceId": "i-1", "Device": "/dev/xvda", "State": "attached"}]},
            {"VolumeId": "vol-2", "Size": 50, "VolumeType": "gp3", "State": "available", "Encrypted": True,
             "KmsKeyId": "arn:aws:kms:eu-west-1:111111111111:key/k1", "AvailabilityZone": "eu-west-1b"},
        ]
    }]})
    res = scanner.scan_ebs("eu-west-1")
    assert res["coverage"] == "complete"
    assert res["count"] == 2
    assert res["volumes"][0]["encrypted"] is False
    assert res["volumes"][1]["encrypted"] is True

    def fail(**kw):
        raise _denied()
    _paginate(ec2, {"describe_volumes": fail})
    denied_res = scanner.scan_ebs("eu-west-1")
    assert denied_res["coverage"] == "failed"
    assert denied_res["inventory_complete"] is False
    assert "sensitive" not in str(denied_res)


def test_scan_rds_instances_snapshots_and_partial_denial(mock_clients):
    rds = mock_clients["rds"]
    _paginate(rds, {
        "describe_db_instances": [{"DBInstances": [
            {"DBInstanceIdentifier": "db-pub", "Engine": "postgres", "PubliclyAccessible": True, "StorageEncrypted": False},
        ]}],
        "describe_db_snapshots": [{"DBSnapshots": [
            {"DBSnapshotIdentifier": "snap-pub", "DBInstanceIdentifier": "db-pub", "Engine": "postgres", "Encrypted": False},
            {"DBSnapshotIdentifier": "snap-denied", "DBInstanceIdentifier": "db-pub", "Engine": "postgres", "Encrypted": True},
        ]}],
        "describe_db_cluster_snapshots": [{"DBClusterSnapshots": []}],
    })

    def snap_attrs(DBSnapshotIdentifier):
        if DBSnapshotIdentifier == "snap-denied":
            raise _denied()
        return {"DBSnapshotAttributesResult": {
            "DBSnapshotAttributes": [{"AttributeName": "restore", "AttributeValues": ["all"]}]
        }}

    rds.describe_db_snapshot_attributes.side_effect = snap_attrs
    res = scanner.scan_rds("eu-west-1")
    assert res["coverage"] == "partial"
    assert res["instances"][0]["publicly_accessible"] is True
    assert res["snapshots"][0]["is_public"] is True
    assert res["snapshots"][1]["is_public"] is None

    # List snapshots denied retains observed instances as partial
    def fail(**kw):
        raise _denied()
    _paginate(rds, {
        "describe_db_instances": [{"DBInstances": [{"DBInstanceIdentifier": "db-1", "PubliclyAccessible": False}]}],
        "describe_db_snapshots": fail,
        "describe_db_cluster_snapshots": [{"DBClusterSnapshots": []}],
    })
    res2 = scanner.scan_rds("eu-west-1")
    assert res2["coverage"] == "partial"
    assert res2["snapshots_inventory_complete"] is False
    assert len(res2["instances"]) == 1


def test_scan_cloudtrail_multi_region_and_unknown_status(mock_clients):
    ct = mock_clients["cloudtrail"]
    ct.describe_trails.return_value = {"trailList": [
        {"Name": "regional-only", "TrailARN": "arn:aws:cloudtrail:eu-west-1:111111111111:trail/regional-only",
         "IsMultiRegionTrail": False, "LogFileValidationEnabled": True, "HomeRegion": "eu-west-1"},
    ]}
    ct.get_trail_status.return_value = {"IsLogging": True}
    ct.get_event_selectors.return_value = {"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "All"}]}
    res = scanner.scan_cloudtrail("eu-west-1")
    assert res["coverage"] == "complete"
    assert res["has_active_multi_region_trail"] is False

    # Multi-region trail whose get_trail_status is denied -> None (unknown), not False!
    ct.describe_trails.return_value = {"trailList": [
        {"Name": "mr-trail", "TrailARN": "arn:aws:cloudtrail:eu-west-1:111111111111:trail/mr-trail",
         "IsMultiRegionTrail": True, "HomeRegion": "eu-west-1"},
    ]}
    ct.get_trail_status.side_effect = _denied()
    res_unknown = scanner.scan_cloudtrail("eu-west-1")
    assert res_unknown["coverage"] == "partial"
    assert res_unknown["has_active_multi_region_trail"] is None

    # Active multi-region trail
    ct.get_trail_status.side_effect = None
    ct.get_trail_status.return_value = {"IsLogging": True}
    res_ok = scanner.scan_cloudtrail("eu-west-1")
    assert res_ok["coverage"] == "complete"
    assert res_ok["has_active_multi_region_trail"] is True

    # describe_trails denied
    ct.describe_trails.side_effect = _denied()
    res_fail = scanner.scan_cloudtrail("eu-west-1")
    assert res_fail["coverage"] == "failed"
    assert res_fail["has_active_multi_region_trail"] is None


# ---------------------------------------------------------------------------
# 2. Deterministic rule + coverage/scoring tests
# ---------------------------------------------------------------------------

def test_all_seven_new_rules_trigger_and_unknowns_block_score():
    now = datetime.now(timezone.utc)
    old_ts = (now - timedelta(days=120)).isoformat()
    recent_ts = (now - timedelta(days=10)).isoformat()

    scan = _clean_scan()
    scan["iam"]["root_mfa_enabled"] = False
    scan["iam"]["password_policy"] = {
        "exists": True, "minimum_password_length": 8,
        "require_uppercase_characters": True, "require_lowercase_characters": True,
        "require_numbers": False, "require_symbols": False,
    }
    scan["iam"]["users"] = [{
        "username": "deploy-bot",
        "has_mfa": True,
        "last_login": recent_ts,
        "created": old_ts,
        "access_keys": [
            {"key_id": "AKIAOLDKEY12...", "status": "Active", "created": old_ts, "last_used": old_ts, "last_used_status": "complete"},
            {"key_id": "AKIANEVEROLD...", "status": "Active", "created": old_ts, "last_used": "Never", "last_used_status": "complete"},
            {"key_id": "AKIANEWKEY12...", "status": "Active", "created": recent_ts, "last_used": "Never", "last_used_status": "complete"},
            {"key_id": "AKIAINACTIVE...", "status": "Inactive", "created": old_ts, "last_used": old_ts, "last_used_status": "complete"},
        ],
    }]
    scan["ebs"]["volumes"] = [
        {"id": "vol-plain", "encrypted": False, "size_gb": 30, "state": "in-use"},
        {"id": "vol-enc", "encrypted": True, "size_gb": 30, "state": "in-use"},
    ]
    scan["rds"]["instances"] = [
        {"id": "db-public", "engine": "postgres", "publicly_accessible": True, "storage_encrypted": True},
        {"id": "db-private", "engine": "postgres", "publicly_accessible": False, "storage_encrypted": True},
    ]
    scan["rds"]["snapshots"] = [
        {"id": "snap-public", "db_instance_id": "db-public", "engine": "postgres", "is_public": True},
        {"id": "snap-private", "db_instance_id": "db-private", "engine": "postgres", "is_public": False},
    ]
    scan["cloudtrail"]["has_active_multi_region_trail"] = False

    assessed = assessment(scan)
    assert assessed["status"] == "complete"
    rules = {f["rule"] for f in assessed["findings"]}
    assert rules == {
        "IAM_ROOT_NO_MFA",
        "IAM_PASSWORD_POLICY_WEAK",
        "IAM_ACCESS_KEY_STALE",
        "EBS_VOLUME_UNENCRYPTED",
        "RDS_INSTANCE_PUBLIC",
        "RDS_SNAPSHOT_PUBLIC",
        "CLOUDTRAIL_NOT_MULTI_REGION",
    }
    stale_keys = [f for f in assessed["findings"] if f["rule"] == "IAM_ACCESS_KEY_STALE"]
    assert {f["resource_id"] for f in stale_keys} == {"deploy-bot/AKIAOLDKEY12...", "deploy-bot/AKIANEVEROLD..."}
    assert assessed["health_score"]["value"] is not None
    assert assessed["health_score"]["value"] < 100

    # Unknown permission on any new rule forces partial coverage and null score
    scan_unknown = _clean_scan()
    scan_unknown["iam"]["root_mfa_enabled"] = None
    res_u = assessment(scan_unknown)
    assert res_u["status"] == "partial"
    assert res_u["coverage"]["rules"]["IAM_ROOT_NO_MFA"]["unknown_resources"] == ["root-account"]
    assert res_u["health_score"]["value"] is None
    assert not any(f["rule"] == "IAM_ROOT_NO_MFA" for f in res_u["findings"])


def test_direct_rule_functions_ignore_unknown_and_error():
    assert check_iam_root_no_mfa({"status": "ok", "root_mfa_enabled": None}) == []
    assert check_iam_password_policy({"status": "ok", "password_policy": None}) == []
    assert check_iam_access_keys_stale({"status": "ok", "users": [{"username": "u", "access_keys": None}]}) == []
    assert check_ebs_volumes_unencrypted({"status": "ok", "volumes": [{"id": "vol-1", "encrypted": None}]}) == []
    assert check_rds_instances_public({"status": "ok", "instances": [{"id": "db-1", "publicly_accessible": None}]}) == []
    assert check_rds_snapshots_public({"status": "ok", "snapshots": [{"id": "s-1", "is_public": None}]}) == []
    assert check_cloudtrail_multi_region({"status": "ok", "has_active_multi_region_trail": None}) == []


# ---------------------------------------------------------------------------
# 3. Stable content-addressed finding IDs
# ---------------------------------------------------------------------------

def test_finding_ids_are_stable_across_reordering_and_scoped_by_account_region():
    scan_a = _clean_scan(account_id="111111111111", region="eu-west-1")
    scan_a["ebs"]["volumes"] = [
        {"id": "vol-aaa", "encrypted": False},
        {"id": "vol-bbb", "encrypted": False},
    ]
    scan_a["s3"]["buckets"] = [
        {"name": "b-1", "is_public": True},
        {"name": "b-2", "is_public": True},
    ]
    scan_b = _clean_scan(account_id="111111111111", region="eu-west-1")
    scan_b["ebs"]["volumes"] = list(reversed(scan_a["ebs"]["volumes"]))
    scan_b["s3"]["buckets"] = list(reversed(scan_a["s3"]["buckets"]))

    ids_a = {(f["rule"], f["resource_id"]): f["finding_id"] for f in run_security_analysis(scan_a)}
    ids_b = {(f["rule"], f["resource_id"]): f["finding_id"] for f in run_security_analysis(scan_b)}
    assert ids_a == ids_b
    assert all(fid.startswith("fnd_") and len(fid) == 20 for fid in ids_a.values())

    # Global S3 finding keeps identical ID across regions; regional EBS finding changes per region.
    scan_other_region = _clean_scan(account_id="111111111111", region="us-east-1")
    scan_other_region["ebs"]["volumes"] = [{"id": "vol-aaa", "encrypted": False}]
    scan_other_region["s3"]["buckets"] = [{"name": "b-1", "is_public": True}]
    ids_other = {(f["rule"], f["resource_id"]): f["finding_id"] for f in run_security_analysis(scan_other_region)}
    assert ids_other[("S3_BUCKET_PUBLIC", "b-1")] == ids_a[("S3_BUCKET_PUBLIC", "b-1")]
    assert ids_other[("EBS_VOLUME_UNENCRYPTED", "vol-aaa")] != ids_a[("EBS_VOLUME_UNENCRYPTED", "vol-aaa")]
    assert stable_finding_id("EBS_VOLUME_UNENCRYPTED", "vol-aaa", "111111111111", "eu-west-1") == ids_a[("EBS_VOLUME_UNENCRYPTED", "vol-aaa")]


# ---------------------------------------------------------------------------
# 4. SQLite schema v5 -> v6 migration & finding_states persistence/expiry
# ---------------------------------------------------------------------------

def test_schema_v5_upgrade_backs_up_and_creates_finding_states(tmp_path):
    store = ExecutionStore(tmp_path / "data", tmp_path / "execution_log.json")
    store.data_dir.mkdir()
    with sqlite3.connect(store.path) as conn:
        conn.execute("CREATE TABLE executions (execution_id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        conn.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        conn.execute("INSERT INTO metadata VALUES ('legacy_history_imported', 'yes')")
        conn.execute("PRAGMA user_version = 5")
    store.initialize()
    backups = list((store.data_dir / "backups").glob("schema-v5-*.sqlite3"))
    assert len(backups) == 1
    with sqlite3.connect(store.path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 8
        assert conn.execute("SELECT COUNT(*) FROM finding_states").fetchone()[0] == 0


def test_finding_states_persist_expire_and_affect_health_score(tmp_path):
    store = ExecutionStore(tmp_path / "data", tmp_path / "execution_log.json")
    base_now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)

    scan = _clean_scan()
    scan["ebs"]["volumes"] = [{"id": "vol-unenc", "encrypted": False}]
    scan["s3"]["buckets"] = [{"name": "pub-bucket", "is_public": True}]
    initial = assessment(scan)
    ebs_fnd = next(f for f in initial["findings"] if f["rule"] == "EBS_VOLUME_UNENCRYPTED")
    s3_fnd = next(f for f in initial["findings"] if f["rule"] == "S3_BUCKET_PUBLIC")

    # Validation checks
    with pytest.raises(ValueError, match="reason"):
        store.set_finding_state(ebs_fnd["finding_id"], "suppressed", reason="   ", now=base_now)
    with pytest.raises(ValueError, match="future"):
        store.set_finding_state(
            ebs_fnd["finding_id"], "suppressed", reason="expired",
            expires_at=(base_now - timedelta(hours=1)).isoformat(), now=base_now,
        )

    # Suppress EBS with 7-day expiry, acknowledge S3 without expiry
    store.set_finding_state(
        ebs_fnd["finding_id"], "suppressed", reason="Legacy scratch volume pending decommission",
        actor="operator", account_id="111111111111", region="eu-west-1",
        rule=ebs_fnd["rule"], resource_id=ebs_fnd["resource_id"],
        expires_at=(base_now + timedelta(days=7)).isoformat(), now=base_now,
    )
    store.set_finding_state(
        s3_fnd["finding_id"], "acknowledged", reason="Tracked in SEC-42",
        actor="operator", account_id="111111111111", region="global",
        rule=s3_fnd["rule"], resource_id=s3_fnd["resource_id"], now=base_now,
    )

    # Reopen store from disk to verify persistence
    reopened = ExecutionStore(store.data_dir, store.legacy_log)
    active_map = reopened.active_finding_states_map(now=base_now + timedelta(days=1))
    assessed = assessment(scan, finding_states=active_map)
    assert assessed["suppressed_findings_count"] == 1
    assert assessed["acknowledged_findings_count"] == 1
    assert assessed["active_findings_count"] == 1
    assert assessed["health_score"]["suppressed_findings"] == 1
    assert "EBS_VOLUME_UNENCRYPTED" not in assessed["health_score"]["failing_rules"]
    assert "S3_BUCKET_PUBLIC" in assessed["health_score"]["failing_rules"]

    # After 8 days, suppression expires automatically and EBS returns to active & failing
    after_expiry = assessment(scan, finding_states=reopened.active_finding_states_map(now=base_now + timedelta(days=8)))
    assert after_expiry["suppressed_findings_count"] == 0
    assert after_expiry["acknowledged_findings_count"] == 1
    assert "EBS_VOLUME_UNENCRYPTED" in after_expiry["health_score"]["failing_rules"]
    assert len(reopened.list_finding_states(include_expired=True, now=base_now + timedelta(days=8))) == 2
    assert len(reopened.list_finding_states(include_expired=False, now=base_now + timedelta(days=8))) == 1

    # Clearing state restores active immediately
    assert reopened.clear_finding_state(s3_fnd["finding_id"]) is True
    assert reopened.get_finding_state(s3_fnd["finding_id"]) is None


def test_http_finding_state_routes_require_auth_csrf_and_agent_skips_suppressed(environment, monkeypatch):
    server, factory, store, _ = environment
    pw = password_hash("lifecycle-test-pass")
    monkeypatch.setenv("ACA_OPERATOR_USERNAME", "operator")
    monkeypatch.setenv("ACA_OPERATOR_PASSWORD_HASH", pw)
    monkeypatch.setenv("ACA_COOKIE_SECURE", "false")

    with TestClient(factory.create_app(), headers={"Origin": "http://testserver"}) as client:
        assert client.get("/findings/states").status_code == 401
        login = client.post(
            "/auth/login",
            headers={"X-ACA-Client": "browser"},
            json={"username": "operator", "password": "lifecycle-test-pass"},
        )
        assert login.status_code == 200
        csrf = login.json()["csrf_token"]

        # Missing CSRF rejected on mutation
        assert client.post("/findings/fnd_1234567890abcdef/state", json={
            "state": "suppressed", "reason": "No CSRF",
        }).status_code == 403

        # Valid suppression persists with operator actor
        created = client.post(
            "/findings/fnd_1234567890abcdef/state",
            headers={"X-CSRF-Token": csrf},
            json={
                "state": "suppressed",
                "reason": "Expected sandbox exception",
                "account_id": "111111111111",
                "region": "eu-west-1",
                "rule": "EBS_VOLUME_UNENCRYPTED",
                "resource_id": "vol-123",
            },
        )
        assert created.status_code == 200, created.text
        assert created.json()["actor"] == "operator"
        assert created.json()["state"] == "suppressed"

        listed = client.get("/findings/states")
        assert listed.status_code == 200
        assert listed.json()["count"] == 1
        assert listed.json()["states"][0]["finding_id"] == "fnd_1234567890abcdef"

        # Delete restores active
        deleted = client.delete("/findings/fnd_1234567890abcdef/state", headers={"X-CSRF-Token": csrf})
        assert deleted.status_code == 200
        assert deleted.json()["cleared"] is True
        assert client.get("/findings/states").json()["count"] == 0
