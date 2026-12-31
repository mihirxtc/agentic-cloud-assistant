"""Phase 5.2 tests: CIS AWS v3.0 / SOC 2 compliance mapping and KMS/EBS/RDS remediation playbooks."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import Mock

from botocore.exceptions import ClientError
import pytest

from runner.policy import validate_plan, validate_source
from services import (
    action_service,
    aws_connection,
    compliance,
    evidence_report,
    jobs,
    reconciliation,
    remediation_playbooks as playbooks,
)
from services.health_score import RULE_WEIGHTS
from services.rbac import TOOL_MIN_ROLE
from services.scan_coverage import assessment
from services.storage import ExecutionStore


ACCOUNT = "111111111111"
REGION = "eu-west-1"
IDENTITY = {
    "account_id": ACCOUNT,
    "region": REGION,
    "partition": "aws",
    "arn": f"arn:aws:iam::{ACCOUNT}:user/operator",
    "verified_at": "2026-12-23T14:00:00+00:00",
}


def _clean_services():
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
            "functions": [{"name": "fn-1", "package_type": "Zip", "runtime": "python3.12", "has_public_policy": False}],
            "count": 1,
        },
        "eks": {
            "status": "ok",
            "clusters": [{"name": "eks-1", "public_endpoint_unrestricted": False}],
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


def _clean_scan():
    return {
        "scan_id": "scan_phase52",
        "aws_identity": IDENTITY,
        **_clean_services(),
    }


def _make_connection(clients):
    return aws_connection.AWSConnection(
        account_id=ACCOUNT,
        region=REGION,
        arn=IDENTITY["arn"],
        partition="aws",
        verified_at=IDENTITY["verified_at"],
        session=SimpleNamespace(client=lambda service, **kw: clients[service]),
        access_key="AKIA_TEST",
        secret_key="SECRET_TEST",
    )


@pytest.fixture
def phase52_env(tmp_path, monkeypatch):
    store = ExecutionStore(tmp_path / "data", tmp_path / "legacy.json")
    store.initialize()
    clients = {name: Mock() for name in ("ec2", "s3", "s3control", "iam", "rds", "cloudtrail", "kms", "lambda", "eks", "secretsmanager", "guardduty")}
    conn = _make_connection(clients)

    monkeypatch.setattr("services.storage.get_execution_store", lambda: store)
    monkeypatch.setattr("services.action_service.get_execution_store", lambda: store)
    monkeypatch.setattr("services.remediation_playbooks.get_execution_store", lambda: store)
    monkeypatch.setattr("services.reconciliation.get_execution_store", lambda: store)
    monkeypatch.setattr("services.aws_connection.verify_connection", lambda region="": conn)
    monkeypatch.setattr("services.action_service.get_connection", lambda region="": conn)
    monkeypatch.setattr("services.remediation_playbooks.get_connection", lambda region="": conn)
    monkeypatch.setattr("services.aws_scanner.get_connection", lambda region="": conn)

    scan_id = store.record_scan(conn.identity, _clean_services())
    return SimpleNamespace(store=store, clients=clients, conn=conn, scan_id=scan_id, tmp_path=tmp_path)


# ---------------------------------------------------------------------------
# 1. Compliance Framework Mapping & Rollup Semantics
# ---------------------------------------------------------------------------

def test_all_twenty_rules_mapped_to_compliance_controls():
    assert set(compliance.RULE_COMPLIANCE_MAP) == set(RULE_WEIGHTS)
    assert len(compliance.RULE_COMPLIANCE_MAP) == 28

    catalog = compliance.get_compliance_catalog()
    assert set(catalog["frameworks"]) == {"CIS_AWS_3_0", "SOC2", "NIST_800_53", "PCI_DSS_4_0"}
    assert catalog["mapped_rule_count"] == 28
    for rule in RULE_WEIGHTS:
        controls = compliance.controls_for_rule(rule)
        assert controls, f"Rule {rule} must have at least one compliance control"

    cis_only = compliance.get_compliance_catalog("CIS_AWS_3_0")
    assert list(cis_only["frameworks"]) == ["CIS_AWS_3_0"]
    assert all(
        c["framework"] == "CIS_AWS_3_0"
        for entries in cis_only["rules"].values()
        for c in entries
    )
    with pytest.raises(ValueError, match="Unknown compliance framework"):
        compliance.get_compliance_catalog("ISO_UNKNOWN")

    assert TOOL_MIN_ROLE["get_compliance_mapping"] == "viewer"

    versioning_map = compliance.RULE_COMPLIANCE_MAP["S3_BUCKET_VERSIONING_DISABLED"]
    assert versioning_map["CIS_AWS_3_0"] == ()
    assert versioning_map["SOC2"] == ("A1.2",)
    versioning_controls = compliance.controls_for_rule("S3_BUCKET_VERSIONING_DISABLED")
    assert {(c["framework"], c["control_id"]) for c in versioning_controls} == {
        ("SOC2", "A1.2"),
        ("NIST_800_53", "CP-9"),
    }
    cis_controls = {c["control_id"] for c in catalog["frameworks"]["CIS_AWS_3_0"]["controls"]}
    assert "2.1.2" not in cis_controls


def test_compliance_rollup_complete_partial_not_applicable_and_suppressed():
    # 1. Clean complete scan: applicable controls pass, empty resource rules are not_applicable
    clean_res = assessment(_clean_scan())
    comp = clean_res["compliance"]["frameworks"]
    assert comp["CIS_AWS_3_0"]["failed"] == 0
    assert comp["CIS_AWS_3_0"]["unknown"] == 0
    assert comp["CIS_AWS_3_0"]["not_applicable"] >= 1  # snapshots / access keys had 0 items
    assert comp["CIS_AWS_3_0"]["pass_rate_pct"] == 100
    assert comp["SOC2"]["failed"] == 0
    assert comp["SOC2"]["unknown"] == 0
    assert comp["SOC2"]["pass_rate_pct"] == 100

    # 2. Active finding fails mapped controls and attaches compliance badges to the finding
    vuln_scan = _clean_scan()
    vuln_scan["kms"]["keys"][0]["key_rotation_enabled"] = False
    vuln_res = assessment(vuln_scan)
    assert len(vuln_res["findings"]) == 1
    kms_finding = vuln_res["findings"][0]
    assert {c["control_id"] for c in kms_finding["compliance"]} == {"3.6", "CC6.7", "SC-12", "3.7.4"}
    cis_3_6 = next(c for c in vuln_res["compliance"]["frameworks"]["CIS_AWS_3_0"]["controls"] if c["control_id"] == "3.6")
    assert cis_3_6["status"] == "fail"
    assert kms_finding["finding_id"] in cis_3_6["active_finding_ids"]

    # 3. Suppressed finding does not fail the control but records suppressed_finding_count
    suppressed_res = assessment(
        vuln_scan,
        finding_states={
            kms_finding["finding_id"]: {
                "state": "suppressed",
                "reason": "Legacy key pending replacement",
                "actor": "admin",
                "is_expired": False,
            }
        },
    )
    cis_3_6_sup = next(c for c in suppressed_res["compliance"]["frameworks"]["CIS_AWS_3_0"]["controls"] if c["control_id"] == "3.6")
    assert cis_3_6_sup["status"] == "pass"
    assert cis_3_6_sup["suppressed_finding_count"] == 1

    # 4. Incomplete/failed service scan marks affected controls unknown and omits pass_rate_pct
    partial_scan = _clean_scan()
    partial_scan["kms"] = {"status": "error", "error": "AccessDenied"}
    partial_res = assessment(partial_scan)
    cis_partial = partial_res["compliance"]["frameworks"]["CIS_AWS_3_0"]
    assert cis_partial["unknown"] >= 1
    assert cis_partial["pass_rate_pct"] is None
    cis_3_6_unk = next(c for c in cis_partial["controls"] if c["control_id"] == "3.6")
    assert cis_3_6_unk["status"] == "unknown"
    assert "KMS_KEY_ROTATION_DISABLED" in cis_3_6_unk["unknown_rules"]


def test_evidence_report_surfaces_compliance_rollup_and_dynamic_scope(phase52_env):
    scan_data = _clean_services()
    scan_data["kms"]["keys"][0]["key_rotation_enabled"] = False
    scan_id = phase52_env.store.record_scan(phase52_env.conn.identity, scan_data)
    report = evidence_report.build_evidence_report(phase52_env.store, before_scan_id=scan_id)
    before = report["before_scan"]
    assert "13 AWS services and 28 built-in check families" in before["coverage_statement"]
    assert before["compliance"]["frameworks"]["CIS_AWS_3_0"]["failed"] == 1
    assert before["confirmed_findings"][0]["compliance"]
    md = evidence_report.render_markdown_report(report)
    assert "Compliance Control Rollup" in md
    assert "CIS AWS v3.0" in md
    assert "SOC 2" in md


# ---------------------------------------------------------------------------
# 2. KMS Key Rotation Direct Playbook (Propose -> Approve -> Execute -> Verify)
# ---------------------------------------------------------------------------

def test_kms_enable_key_rotation_lifecycle_drift_and_verification(phase52_env):
    key_id = "12345678-1234-1234-1234-1234567890ab"
    key_arn = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{key_id}"
    kms = phase52_env.clients["kms"]

    kms.describe_key.return_value = {
        "KeyMetadata": {
            "KeyId": key_id,
            "Arn": key_arn,
            "KeyManager": "CUSTOMER",
            "KeyState": "Enabled",
            "KeySpec": "SYMMETRIC_DEFAULT",
            "Origin": "AWS_KMS",
        }
    }
    state = {"rotated": False}
    kms.get_key_rotation_status.side_effect = lambda **kw: {"KeyRotationEnabled": state["rotated"]}

    def enable_rot(KeyId):
        assert KeyId == key_id
        state["rotated"] = True
        return {}

    kms.enable_key_rotation.side_effect = enable_rot

    # Auto-playbook selection picks kms_enable_key_rotation
    auto = playbooks.select_auto_playbook_for_finding({
        "rule": "KMS_KEY_ROTATION_DISABLED",
        "resource_id": key_id,
    })
    assert auto == {"playbook_id": "kms_enable_key_rotation", "resource_id": key_id}

    proposal = action_service.propose_kms_key_rotation(
        key_id,
        phase52_env.scan_id,
        idempotency_key="kms_rot_prop_01",
        finding_id="fnd_kms_1",
    )
    assert proposal["status"] == "awaiting_approval"
    assert proposal["action_type"] == "kms_enable_rotation"
    assert proposal["approval_digest"]
    assert "EnableKeyRotation" in proposal["plan_output"]

    # Approve and execute through claimed path (inline via active_job sentinel)
    tok = jobs.active_job.set(lambda stage, eid=None: None)
    try:
        result = action_service.decide(
            proposal["execution_id"],
            True,
            proposal["approval_digest"],
            "kms_rot_approve_01",
        )
    finally:
        jobs.active_job.reset(tok)
    assert result["status"] == "complete"
    kms.enable_key_rotation.assert_called_once_with(KeyId=key_id)

    # Target-specific verification confirms fix
    verified = playbooks.verify_remediation(proposal["execution_id"], store=phase52_env.store)
    assert verified["verification_status"] == "verified_fixed"

    # Rejects proposing again when rotation is already enabled
    already = action_service.propose_kms_key_rotation(
        key_id,
        phase52_env.scan_id,
        idempotency_key="kms_rot_prop_02",
    )
    assert already["status"] == "plan_failed"
    assert "already enabled" in already["error"]


def test_kms_enable_key_rotation_invalidates_on_drift_and_rejects_aws_managed(phase52_env):
    key_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    key_arn = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{key_id}"
    kms = phase52_env.clients["kms"]

    # Reject AWS-managed key during proposal
    kms.describe_key.return_value = {
        "KeyMetadata": {"KeyId": key_id, "Arn": key_arn, "KeyManager": "AWS", "KeyState": "Enabled"}
    }
    rejected = action_service.propose_kms_key_rotation(key_id, phase52_env.scan_id, idempotency_key="kms_aws_mgr_01")
    assert rejected["status"] == "plan_failed"
    assert "customer-managed" in rejected["error"]

    # Drift detection: key rotated out-of-band after proposal -> invalidated before mutation
    kms.describe_key.return_value = {
        "KeyMetadata": {
            "KeyId": key_id,
            "Arn": key_arn,
            "KeyManager": "CUSTOMER",
            "KeyState": "Enabled",
            "KeySpec": "SYMMETRIC_DEFAULT",
            "Origin": "AWS_KMS",
        }
    }
    kms.get_key_rotation_status.return_value = {"KeyRotationEnabled": False}
    prop = action_service.propose_kms_key_rotation(key_id, phase52_env.scan_id, idempotency_key="kms_drift_01")
    assert prop["status"] == "awaiting_approval"

    # Out-of-band drift
    kms.get_key_rotation_status.return_value = {"KeyRotationEnabled": True}
    tok = jobs.active_job.set(lambda stage, eid=None: None)
    try:
        inv = action_service.decide(prop["execution_id"], True, prop["approval_digest"], "kms_drift_app_01")
    finally:
        jobs.active_job.reset(tok)
    assert inv["status"] == "invalidated"
    kms.enable_key_rotation.assert_not_called()


# ---------------------------------------------------------------------------
# 3. Regional EBS Default Encryption Playbook
# ---------------------------------------------------------------------------

def test_ebs_default_encryption_playbook_and_reconciliation(phase52_env):
    ec2 = phase52_env.clients["ec2"]
    state = {"enabled": False}
    ec2.get_ebs_encryption_by_default.side_effect = lambda: {"EbsEncryptionByDefault": state["enabled"]}

    def enable_ebs():
        state["enabled"] = True
        return {"EbsEncryptionByDefault": True}

    ec2.enable_ebs_encryption_by_default.side_effect = enable_ebs

    prop = action_service.propose_ebs_default_encryption(
        phase52_env.scan_id,
        idempotency_key="ebs_def_prop_01",
        finding_id="fnd_ebs_1",
        resource_id="vol-0123456789abcdef0",
    )
    assert prop["status"] == "awaiting_approval"
    assert prop["action_type"] == "ebs_default_encryption"
    assert "EnableEbsEncryptionByDefault" in prop["plan_output"]

    tok = jobs.active_job.set(lambda stage, eid=None: None)
    try:
        res = action_service.decide(prop["execution_id"], True, prop["approval_digest"], "ebs_def_app_01")
    finally:
        jobs.active_job.reset(tok)
    assert res["status"] == "complete"
    ec2.enable_ebs_encryption_by_default.assert_called_once()

    ver = playbooks.verify_remediation(prop["execution_id"], store=phase52_env.store)
    assert ver["verification_status"] == "verified_fixed"
    assert "new volumes" in ver["message"]

    # Reconciliation inspect_action works read-only on uncertain EBS default encryption
    state["enabled"] = False
    ec2.enable_ebs_encryption_by_default.side_effect = TimeoutError("lost response")
    prop2 = action_service.propose_ebs_default_encryption(phase52_env.scan_id, idempotency_key="ebs_def_prop_02")
    tok = jobs.active_job.set(lambda stage, eid=None: None)
    try:
        unc = action_service.decide(prop2["execution_id"], True, prop2["approval_digest"], "ebs_def_app_02")
    finally:
        jobs.active_job.reset(tok)
    assert unc["status"] == "uncertain"
    evidence = reconciliation.inspect_action(prop2["execution_id"])
    assert evidence["recoverable"] is False
    assert evidence["ebs_encryption_by_default"] is False


# ---------------------------------------------------------------------------
# 4. RDS Private Network Terraform Playbook & Runner Policy
# ---------------------------------------------------------------------------

def test_rds_private_network_playbook_passes_runner_source_and_plan_policy():
    rendered = playbooks.render_playbook(
        "rds_create_private_network",
        resource_id="prod-postgres",
        region=REGION,
        identity=IDENTITY,
        cidr_block="10.48.0.0/16",
        name_prefix="aca-db",
        port=5432,
        policy={},
    )
    assert rendered["mode"] == "terraform"
    assert rendered["policy_requirements"] == []
    assert 'resource "aws_db_subnet_group" "rds_private"' in rendered["hcl"]
    assert "map_public_ip_on_launch = false" in rendered["hcl"]

    config = validate_source(rendered["hcl"], IDENTITY, policy={})
    workspace_id = "exec_20261223_140000_abcd1234"
    plan = {
        "resource_changes": [
            {
                "address": "aws_vpc.rds_private",
                "mode": "managed",
                "type": "aws_vpc",
                "provider_name": "registry.terraform.io/hashicorp/aws",
                "change": {
                    "actions": ["create"],
                    "before": None,
                    "after": {"cidr_block": "10.48.0.0/16", "tags": {"Name": "aca-db-rds-vpc", "ACAWorkspace": workspace_id}},
                    "after_unknown": {},
                },
            },
            {
                "address": "aws_subnet.rds_private_a",
                "mode": "managed",
                "type": "aws_subnet",
                "provider_name": "registry.terraform.io/hashicorp/aws",
                "change": {
                    "actions": ["create"],
                    "before": None,
                    "after": {
                        "vpc_id": None,
                        "cidr_block": "10.48.0.0/24",
                        "map_public_ip_on_launch": False,
                        "tags": {"Name": "aca-db-rds-private-a", "ACAWorkspace": workspace_id},
                    },
                    "after_unknown": {"vpc_id": True},
                },
            },
            {
                "address": "aws_subnet.rds_private_b",
                "mode": "managed",
                "type": "aws_subnet",
                "provider_name": "registry.terraform.io/hashicorp/aws",
                "change": {
                    "actions": ["create"],
                    "before": None,
                    "after": {
                        "vpc_id": None,
                        "cidr_block": "10.48.1.0/24",
                        "map_public_ip_on_launch": False,
                        "tags": {"Name": "aca-db-rds-private-b", "ACAWorkspace": workspace_id},
                    },
                    "after_unknown": {"vpc_id": True},
                },
            },
            {
                "address": "aws_db_subnet_group.rds_private",
                "mode": "managed",
                "type": "aws_db_subnet_group",
                "provider_name": "registry.terraform.io/hashicorp/aws",
                "change": {
                    "actions": ["create"],
                    "before": None,
                    "after": {
                        "name": "aca-db-rds-private",
                        "subnet_ids": ["subnet-a", "subnet-b"],
                        "tags": {"Name": "aca-db-rds-private", "ACAWorkspace": workspace_id},
                    },
                    "after_unknown": {},
                },
            },
            {
                "address": "aws_security_group.rds_private",
                "mode": "managed",
                "type": "aws_security_group",
                "provider_name": "registry.terraform.io/hashicorp/aws",
                "change": {
                    "actions": ["create"],
                    "before": None,
                    "after": {
                        "vpc_id": None,
                        "ingress": [{"from_port": 5432, "to_port": 5432, "protocol": "tcp", "cidr_blocks": ["10.48.0.0/16"]}],
                        "egress": [{"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["10.48.0.0/16"]}],
                        "tags": {"Name": "aca-db-rds-private-sg", "ACAWorkspace": workspace_id},
                    },
                    "after_unknown": {"vpc_id": True},
                },
            },
        ]
    }
    counts = validate_plan(plan, config, workspace_id, policy={})
    assert counts == {"resources_to_add": 5, "resources_to_change": 0, "resources_to_destroy": 0}

    # Rejects admin ports and non-RFC1918 CIDRs
    with pytest.raises(ValueError, match="non-admin TCP port"):
        playbooks.render_playbook("rds_create_private_network", region=REGION, identity=IDENTITY, port=22, policy={})
    with pytest.raises(ValueError, match="RFC1918"):
        playbooks.render_playbook("rds_create_private_network", region=REGION, identity=IDENTITY, cidr_block="8.8.0.0/16", policy={})
