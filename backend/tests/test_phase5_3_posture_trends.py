"""Phase 5.3 tests: multi-region & multi-account posture trends and read-only multi-region scans."""
from __future__ import annotations

from fastapi.testclient import TestClient
import pytest

from services import posture_trends
from services.auth import password_hash
from services.rbac import TOOL_MIN_ROLE
from services.storage import ExecutionStore


def _services(*, ssh_open: bool = False, kms_error: bool = False):
    return {
        "ec2": {"status": "ok", "instances": [], "count": 0},
        "s3": {"status": "ok", "buckets": [{"name": "priv-bkt", "is_public": False}], "count": 1},
        "iam": {
            "status": "ok",
            "users": [{"username": "alice", "has_mfa": True, "last_login": "2026-12-20T00:00:00+00:00", "access_keys": []}],
            "user_count": 1,
            "root_mfa_enabled": True,
            "password_policy": {
                "exists": True,
                "minimum_password_length": 14,
                "require_uppercase_characters": True,
                "require_lowercase_characters": True,
                "require_numbers": True,
                "require_symbols": True,
            },
        },
        "security_groups": {
            "status": "ok",
            "security_groups": [
                {
                    "id": "sg-app",
                    "name": "app-sg",
                    "open_to_internet": (
                        [{"port": 22, "to_port": 22, "protocol": "tcp", "sources": ["0.0.0.0/0"]}]
                        if ssh_open
                        else []
                    ),
                }
            ],
            "count": 1,
        },
        "vpc": {"status": "ok", "vpcs": [{"id": "vpc-1", "is_default": False}], "count": 1},
        "ebs": {"status": "ok", "volumes": [{"id": "vol-1", "encrypted": True}], "count": 1},
        "rds": {"status": "ok", "instances": [{"id": "db-1", "publicly_accessible": False}], "snapshots": [], "cluster_snapshots": [], "count": 1},
        "cloudtrail": {
            "status": "ok",
            "trails": [{"name": "org-trail", "is_multi_region": True, "is_logging": True}],
            "count": 1,
            "has_active_multi_region_trail": True,
            "has_active_management_event_trail": True,
        },
        "kms": (
            {"status": "error", "error": "AccessDenied"}
            if kms_error
            else {"status": "ok", "keys": [{"id": "12345678-1234-1234-1234-1234567890ab", "rotation_applicable": True, "key_rotation_enabled": True}], "count": 1}
        ),
        "lambda": {"status": "ok", "functions": [{"name": "fn-1", "package_type": "Zip", "runtime": "python3.12", "has_public_policy": False}], "count": 1},
        "eks": {"status": "ok", "clusters": [{"name": "eks-1", "public_endpoint_unrestricted": False}], "count": 1},
    }


def _identity(account_id: str, region: str) -> dict:
    return {
        "account_id": account_id,
        "region": region,
        "partition": "aws",
        "arn": f"arn:aws:iam::{account_id}:role/aca-read",
        "verified_at": "2026-12-23T12:00:00+00:00",
    }


def test_posture_trends_aggregates_multi_account_multi_region_and_preserves_incomplete_nulls(tmp_path):
    store = ExecutionStore(tmp_path / "data", tmp_path / "legacy.json")
    store.initialize()

    # Register friendly display name for second account
    store.register_aws_account(
        account_id="222222222222",
        display_name="Sandbox EU",
        read_role_arn="arn:aws:iam::222222222222:role/aca-read",
        default_region="eu-west-1",
    )

    # Account 1 us-east-1: first scan has SSH open (lower score), second scan fixed it (score = 100)
    store.record_scan(_identity("111111111111", "us-east-1"), _services(ssh_open=True))
    store.record_scan(_identity("111111111111", "us-east-1"), _services(ssh_open=False))

    # Account 2 eu-west-1: partial scan (KMS denied) -> health_score MUST be None
    store.record_scan(_identity("222222222222", "eu-west-1"), _services(kms_error=True))

    trends = posture_trends.build_posture_trends(store, days=30)
    assert trends["summary"]["total_snapshots"] == 3
    assert trends["summary"]["total_scopes"] == 2
    assert trends["summary"]["complete_scopes"] == 1
    assert trends["summary"]["incomplete_scopes"] == 1
    assert trends["summary"]["all_scopes_complete"] is False
    assert trends["summary"]["complete_scopes_avg_score"] == 100

    scopes = {(s["account_id"], s["region"]): s for s in trends["latest_by_scope"]}
    s1 = scopes[("111111111111", "us-east-1")]
    assert s1["health_score"] == 100
    assert s1["score_delta"] is not None and s1["score_delta"] > 0
    assert s1["active_findings"] == 0
    assert s1["active_findings_delta"] == -1
    assert s1["scan_count"] == 2
    assert s1["compliance"]["CIS_AWS_3_0"]["pass_rate_pct"] == 100

    s2 = scopes[("222222222222", "eu-west-1")]
    assert s2["account_name"] == "Sandbox EU"
    assert s2["coverage_status"] == "partial"
    assert s2["health_score"] is None
    assert s2["score_delta"] is None

    # Filtering by account_id and region narrows series and latest_by_scope accurately
    filtered = posture_trends.build_posture_trends(store, account_id="111111111111", region="us-east-1")
    assert filtered["summary"]["total_snapshots"] == 2
    assert filtered["summary"]["all_scopes_complete"] is True
    assert len(filtered["latest_by_scope"]) == 1

    # Validation rejects malformed account/region filters
    with pytest.raises(ValueError, match="12-digit"):
        posture_trends.build_posture_trends(store, account_id="bad-acct")
    with pytest.raises(ValueError, match="AWS region"):
        posture_trends.build_posture_trends(store, region="not a region!")


def test_run_multi_region_scan_handles_partial_region_failure_without_aborting(tmp_path):
    store = ExecutionStore(tmp_path / "data", tmp_path / "legacy.json")
    store.initialize()

    seen = []

    def fake_collect(reg: str):
        seen.append(reg)
        if reg == "ap-southeast-1":
            raise RuntimeError("STS denied in ap-southeast-1")
        scan_id = store.record_scan(_identity("111111111111", reg), _services(ssh_open=(reg == "eu-west-1")))
        return {
            "scan_id": scan_id,
            "aws_identity": _identity("111111111111", reg),
            "coverage": {"status": "complete"},
            "completed_at": "2026-12-23T14:00:00+00:00",
        }

    stages = []
    res = posture_trends.run_multi_region_scan(
        ["us-east-1", "eu-west-1", "us-east-1", "ap-southeast-1"],
        account_id="111111111111",
        collect_region_scan=fake_collect,
        store=store,
        progress_cb=stages.append,
    )
    assert seen == ["us-east-1", "eu-west-1", "ap-southeast-1"]  # deduplicated
    assert res["status"] == "partial"
    assert res["completed_regions"] == 2
    assert res["failed_regions"] == 1
    assert len(stages) == 3
    assert res["trends"]["summary"]["total_scopes"] == 2

    # Rejects empty or oversized batches
    with pytest.raises(ValueError, match="at least one"):
        posture_trends.validate_regions_batch([])
    with pytest.raises(ValueError, match="At most"):
        posture_trends.validate_regions_batch([f"us-east-{i}" for i in range(1, 12)])

    assert TOOL_MIN_ROLE["get_posture_trends"] == "viewer"
    assert TOOL_MIN_ROLE["scan_multi_region_posture"] == "viewer"


def test_posture_trends_http_route_requires_auth_and_returns_trends(environment, monkeypatch):
    _, factory, store, _ = environment
    pw = "posture-trends-test-pw"
    monkeypatch.setenv("ACA_OPERATOR_USERNAME", "operator")
    monkeypatch.setenv("ACA_OPERATOR_PASSWORD_HASH", password_hash(pw))
    monkeypatch.setenv("ACA_COOKIE_SECURE", "false")

    store.record_scan(_identity("111111111111", "us-east-1"), _services(ssh_open=False))

    with TestClient(factory()) as client:
        assert client.get("/reports/posture/trends").status_code == 401

        login = client.post("/auth/login", json={"username": "operator", "password": pw})
        assert login.status_code == 200

        resp = client.get("/reports/posture/trends?days=30")
        assert resp.status_code == 200
        payload = resp.json()
        assert payload["summary"]["total_snapshots"] == 1
        assert payload["latest_by_scope"][0]["region"] == "us-east-1"

        bad = client.get("/reports/posture/trends?account_id=abc")
        assert bad.status_code == 400
