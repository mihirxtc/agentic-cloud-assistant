"""Phase 6.3 tests: NIST/PCI mappings, SARIF/CSV/compliance exports, RBAC, and coverage honesty."""
from __future__ import annotations

import json
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest

from services import audit_export, compliance
from services.auth import password_hash
from services.health_score import RULE_WEIGHTS
from services.rbac import TOOL_MIN_ROLE
from services.scan_coverage import assessment
from services.storage import ExecutionStore


ACCOUNT = "111111111111"
REGION = "eu-west-1"
PASSWORD = "phase63-audit-export-password"
IDENTITY = {
    "account_id": ACCOUNT,
    "region": REGION,
    "partition": "aws",
    "arn": f"arn:aws:iam::{ACCOUNT}:user/operator",
    "verified_at": "2026-12-31T12:00:00+00:00",
}


def _clean_services():
    return {
        "ec2": {"status": "ok", "instances": [], "count": 0},
        "s3": {
            "status": "ok",
            "buckets": [{
                "name": "priv-bkt",
                "is_public": False,
                "encryption_enabled": True,
                "versioning_enabled": True,
            }],
            "count": 1,
        },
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
        "security_groups": {"status": "ok", "security_groups": [{"id": "sg-1", "name": "app", "open_to_internet": []}], "count": 1},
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
        "kms": {
            "status": "ok",
            "keys": [{"id": "12345678-1234-1234-1234-1234567890ab", "rotation_applicable": True, "key_rotation_enabled": True}],
            "count": 1,
        },
        "lambda": {
            "status": "ok",
            "functions": [{
                "name": "fn-1",
                "package_type": "Zip",
                "runtime": "python3.12",
                "has_public_policy": False,
                "has_public_function_url": False,
                "execution_role_overprivileged": False,
            }],
            "count": 1,
        },
        "eks": {
            "status": "ok",
            "clusters": [{
                "name": "eks-1",
                "public_endpoint_unrestricted": False,
                "audit_logging_enabled": True,
                "secrets_encrypted": True,
            }],
            "count": 1,
        },
        "secrets_manager": {
            "status": "ok",
            "secrets": [{"name": "db-pass", "rotation_enabled": True}],
            "count": 1,
        },
        "guardduty": {
            "status": "ok",
            "detectors": [{"id": "det-1", "status": "ENABLED"}],
            "count": 1,
            "has_enabled_detector": True,
        },
    }


def _login(client):
    resp = client.post(
        "/auth/login",
        headers={"X-ACA-Client": "browser"},
        json={"username": "operator", "password": PASSWORD},
    )
    assert resp.status_code == 200, resp.text
    client.headers["X-CSRF-Token"] = resp.json()["csrf_token"]
    return resp.json()


@pytest.fixture
def phase63_env(environment, monkeypatch, tmp_path):
    server, factory, store, _ = environment
    monkeypatch.setenv("ACA_OPERATOR_USERNAME", "operator")
    monkeypatch.setenv("ACA_OPERATOR_PASSWORD_HASH", password_hash(PASSWORD))
    monkeypatch.setenv("ACA_COOKIE_SECURE", "false")
    scan_id = store.record_scan(IDENTITY, _clean_services())
    return SimpleNamespace(server=server, factory=factory, store=store, scan_id=scan_id, tmp_path=tmp_path)


def test_nist_and_pci_mappings_are_complete_and_honest():
    assert set(compliance.RULE_COMPLIANCE_MAP) == set(RULE_WEIGHTS)
    catalog = compliance.get_compliance_catalog()
    assert set(catalog["frameworks"]) == {"CIS_AWS_3_0", "SOC2", "NIST_800_53", "PCI_DSS_4_0"}
    assert catalog["mapped_rule_count"] == 28

    versioning = compliance.RULE_COMPLIANCE_MAP["S3_BUCKET_VERSIONING_DISABLED"]
    assert versioning["CIS_AWS_3_0"] == ()
    assert versioning["SOC2"] == ("A1.2",)
    assert versioning["NIST_800_53"] == ("CP-9",)
    assert versioning["PCI_DSS_4_0"] == ()
    versioning_controls = {(c["framework"], c["control_id"]) for c in compliance.controls_for_rule("S3_BUCKET_VERSIONING_DISABLED")}
    assert ("CIS_AWS_3_0", "2.1.2") not in versioning_controls
    assert ("PCI_DSS_4_0", "3.5.1") not in versioning_controls

    assert compliance.RULE_COMPLIANCE_MAP["EBS_VOLUME_UNENCRYPTED"]["PCI_DSS_4_0"] == ()
    assert compliance.RULE_COMPLIANCE_MAP["RDS_SNAPSHOT_PUBLIC"]["PCI_DSS_4_0"] == ()
    assert compliance.RULE_COMPLIANCE_MAP["CLOUDTRAIL_NOT_MULTI_REGION"]["PCI_DSS_4_0"] == ()
    assert compliance.RULE_COMPLIANCE_MAP["DEFAULT_VPC_IN_USE"]["PCI_DSS_4_0"] == ()
    assert "S3_BUCKET_VERSIONING_DISABLED" in catalog["intentional_non_mappings"]
    assert "PCI_DSS_4_0" in catalog["intentional_non_mappings"]["S3_BUCKET_VERSIONING_DISABLED"]

    kms_controls = {(c["framework"], c["control_id"]) for c in compliance.controls_for_rule("KMS_KEY_ROTATION_DISABLED")}
    assert kms_controls == {
        ("CIS_AWS_3_0", "3.6"),
        ("SOC2", "CC6.7"),
        ("NIST_800_53", "SC-12"),
        ("PCI_DSS_4_0", "3.7.4"),
    }
    assert TOOL_MIN_ROLE["export_findings_sarif"] == "viewer"
    assert TOOL_MIN_ROLE["export_findings_csv"] == "viewer"
    assert TOOL_MIN_ROLE["export_compliance_audit_report"] == "viewer"


def test_compliance_rollups_include_nist_pci_and_preserve_incomplete_coverage():
    clean = assessment({**_clean_services(), "scan_id": "scan_clean", "aws_identity": IDENTITY})
    for fw_id in ("NIST_800_53", "PCI_DSS_4_0"):
        fw = clean["compliance"]["frameworks"][fw_id]
        assert fw["failed"] == 0
        assert fw["unknown"] == 0
        assert fw["pass_rate_pct"] == 100

    partial = _clean_services()
    partial["kms"] = {"status": "error", "error": "AccessDenied"}
    partial_res = assessment({**partial, "scan_id": "scan_partial", "aws_identity": IDENTITY})
    nist = partial_res["compliance"]["frameworks"]["NIST_800_53"]
    pci = partial_res["compliance"]["frameworks"]["PCI_DSS_4_0"]
    assert nist["unknown"] >= 1
    assert nist["pass_rate_pct"] is None
    assert pci["pass_rate_pct"] is None
    sc12 = next(c for c in nist["controls"] if c["control_id"] == "SC-12")
    assert sc12["status"] == "unknown"


def test_sarif_schema_fingerprints_and_suppression(phase63_env):
    vuln = _clean_services()
    vuln["kms"]["keys"][0]["key_rotation_enabled"] = False
    scan_id = phase63_env.store.record_scan(IDENTITY, vuln)
    assessed = assessment({**vuln, "scan_id": scan_id, "aws_identity": IDENTITY})
    finding_id = assessed["findings"][0]["finding_id"]
    phase63_env.store.set_finding_state(
        finding_id=finding_id,
        state="suppressed",
        reason="Accepted residual risk",
        actor="operator",
        account_id=ACCOUNT,
        region=REGION,
        rule="KMS_KEY_ROTATION_DISABLED",
        resource_id=assessed["findings"][0]["resource_id"],
    )

    sarif = audit_export.export_sarif(phase63_env.store, scan_id=scan_id, account_id=ACCOUNT, region=REGION)
    assert sarif["$schema"].endswith("sarif-schema-2.1.0.json")
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "Agentic Cloud Assistant"
    assert {rule["id"] for rule in run["tool"]["driver"]["rules"]} == set(RULE_WEIGHTS)
    assert run["invocations"][0]["executionSuccessful"] is True
    result = run["results"][0]
    assert result["ruleId"] == "KMS_KEY_ROTATION_DISABLED"
    assert result["partialFingerprints"]["acaFindingId/v1"] == finding_id
    assert result["fingerprints"]["acaFindingId/v1"] == finding_id
    assert result["suppressions"][0]["kind"] == "external"
    assert result["suppressions"][0]["status"] == "accepted"
    assert "Accepted residual risk" in result["suppressions"][0]["justification"]
    assert result["properties"]["account_id"] == ACCOUNT
    assert result["properties"]["region"] == REGION
    assert any(tag.startswith("NIST_800_53/") for tag in next(r for r in run["tool"]["driver"]["rules"] if r["id"] == "KMS_KEY_ROTATION_DISABLED")["properties"]["tags"])
    payload = json.dumps(sarif)
    assert "SECRET_TEST" not in payload
    assert "AKIA" not in payload


def test_csv_formula_injection_is_neutralized(phase63_env):
    assert audit_export.csv_safe_cell("=CMD()") == "'=CMD()"
    assert audit_export.csv_safe_cell("+1+1") == "'+1+1"
    assert audit_export.csv_safe_cell("-2+3") == "'-2+3"
    assert audit_export.csv_safe_cell("@SUM(A1)") == "'@SUM(A1)"
    assert audit_export.csv_safe_cell("safe-bucket") == "safe-bucket"

    scan_id = phase63_env.scan_id
    record = phase63_env.store.get_scan(scan_id)
    record["findings"] = [{
        "finding_id": "fnd_formula",
        "rule": "S3_BUCKET_PUBLIC",
        "severity": "HIGH",
        "title": "=HYPERLINK(\"http://evil\")",
        "resource_type": "s3_bucket",
        "resource_id": "=1+1",
        "lifecycle_state": "active",
        "metadata": {},
    }]
    with phase63_env.store._connection() as connection:
        connection.execute("UPDATE scans SET payload = ? WHERE scan_id = ?", (json.dumps(record), scan_id))
        connection.commit()

    csv_text = audit_export.export_findings_csv(phase63_env.store, scan_id=scan_id)
    assert "'=HYPERLINK" in csv_text or "\"'=HYPERLINK" in csv_text
    assert "'=1+1" in csv_text or "\"'=1+1" in csv_text
    assert "\n=HYPERLINK" not in csv_text
    assert ",=1+1" not in csv_text


def test_compliance_audit_report_omits_pass_rate_on_partial_coverage(phase63_env):
    partial = _clean_services()
    partial["guardduty"] = {"status": "error", "error": "AccessDenied"}
    scan_id = phase63_env.store.record_scan(IDENTITY, partial)
    report = audit_export.export_compliance_audit(
        phase63_env.store, scan_id=scan_id, account_id=ACCOUNT, region=REGION, format="json"
    )
    assert report["schema"] == audit_export.AUDIT_SCHEMA
    assert report["incomplete_coverage"] is True
    assert report["clean_within_builtin_scope"] is False
    assert report["frameworks"]["NIST_800_53"]["pass_rate_pct"] is None
    assert report["frameworks"]["PCI_DSS_4_0"]["pass_rate_pct"] is None
    md = audit_export.export_compliance_audit(
        phase63_env.store, scan_id=scan_id, format="markdown"
    )
    assert "Pass rates are omitted" in md
    assert "NIST 800-53 Rev. 5" in md
    assert "PCI-DSS v4.0" in md


def test_http_and_mcp_exports_enforce_auth_rbac_and_scan_scope(phase63_env):
    factory = phase63_env.factory
    scan_id = phase63_env.scan_id
    with TestClient(factory.create_app(), headers={"Origin": "http://testserver"}) as client:
        assert client.get(f"/reports/sarif?scan_id={scan_id}").status_code == 401
        _login(client)

        sarif = client.get(f"/reports/sarif?scan_id={scan_id}&account_id={ACCOUNT}&region={REGION}&download=true")
        assert sarif.status_code == 200, sarif.text
        assert sarif.headers["cache-control"] == "no-store"
        assert sarif.headers["x-content-type-options"] == "nosniff"
        assert "attachment;" in sarif.headers["content-disposition"]
        assert sarif.headers["content-type"].startswith("application/sarif+json")
        body = sarif.json()
        assert body["version"] == "2.1.0"

        csv_resp = client.get(f"/reports/findings.csv?scan_id={scan_id}&download=true")
        assert csv_resp.status_code == 200
        assert csv_resp.headers["content-type"].startswith("text/csv")
        assert "finding_id,rule,severity" in csv_resp.text

        audit = client.get(f"/reports/compliance?scan_id={scan_id}&format=json")
        assert audit.status_code == 200
        payload = audit.json()
        assert payload["aws_identity"]["account_id"] == ACCOUNT
        assert "arn" not in payload["aws_identity"]
        assert set(payload["frameworks"]) == {"CIS_AWS_3_0", "SOC2", "NIST_800_53", "PCI_DSS_4_0"}

        mismatch = client.get(f"/reports/sarif?scan_id={scan_id}&account_id=222222222222")
        assert mismatch.status_code == 400
        missing = client.get("/reports/compliance?scan_id=scan_missing")
        assert missing.status_code == 404
        bad_fmt = client.get(f"/reports/compliance?scan_id={scan_id}&format=pdf")
        assert bad_fmt.status_code == 400

        tool = client.post("/tools/export_findings_sarif", json={"scan_id": scan_id, "account_id": ACCOUNT, "region": REGION})
        assert tool.status_code == 200, tool.text
        assert tool.json()["version"] == "2.1.0"
        csv_tool = client.post("/tools/export_findings_csv", json={"scan_id": scan_id})
        assert csv_tool.status_code == 200
        assert "csv" in csv_tool.json()
        audit_tool = client.post("/tools/export_compliance_audit_report", json={"scan_id": scan_id, "format": "json"})
        assert audit_tool.status_code == 200
        assert audit_tool.json()["report"]["scan_id"] == scan_id


def test_http_exports_require_scan_id(phase63_env):
    with TestClient(phase63_env.factory.create_app(), headers={"Origin": "http://testserver"}) as client:
        _login(client)
        assert client.get("/reports/sarif").status_code == 400
        assert client.get("/reports/findings.csv").status_code == 400
        assert client.get("/reports/compliance").status_code == 400
