"""Offline tests for Phase 5.1 extended AWS scanners (KMS, Lambda, EKS, Aurora, CloudTrail selectors)."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import Mock

from botocore.exceptions import ClientError
import pytest

from docs_generator import _TOOL_GROUPS
from services import aws_scanner as scanner
from services import remediation_playbooks as playbooks
from services.jobs import PRUNABLE_READ_OPERATIONS
from services.rbac import TOOL_MIN_ROLE
from services.scan_coverage import SERVICE_ITEMS, assessment
from services.security_analyzer import (
    check_cloudtrail_management_events,
    check_eks_public_endpoint_unrestricted,
    check_kms_key_rotation_disabled,
    check_lambda_public_policy,
    check_lambda_runtime_deprecated,
    check_rds_cluster_snapshots_public,
)
from services.storage import ExecutionStore

ACCOUNT = "111111111111"
REGION = "eu-west-1"
IDENTITY = {
    "account_id": ACCOUNT,
    "region": REGION,
    "arn": f"arn:aws:iam::{ACCOUNT}:user/tester",
    "partition": "aws",
    "verified_at": "2026-12-15T00:00:00+00:00",
}


def _denied(code="AccessDeniedException", op="Op"):
    return ClientError({"Error": {"Code": code, "Message": "sensitive-sdk-detail"}}, op)


def _paginate(client, mapping):
    def get_paginator(op):
        def paginate(**kwargs):
            val = mapping[op]
            if callable(val):
                return val(**kwargs)
            return iter(val)
        return SimpleNamespace(paginate=paginate)
    client.get_paginator.side_effect = get_paginator


@pytest.fixture
def mock_clients(monkeypatch):
    clients = {name: Mock() for name in ("kms", "lambda", "eks", "rds", "cloudtrail", "iam")}
    conn = SimpleNamespace(
        account_id=ACCOUNT,
        region=REGION,
        identity=IDENTITY,
        client=lambda svc, **kw: clients[svc],
    )
    monkeypatch.setattr(scanner, "get_connection", lambda region="": conn)
    return clients


def _base_complete_scan():
    scan = {name: {"status": "ok", "coverage": "complete", field: []} for name, field in SERVICE_ITEMS.items()}
    scan["aws_identity"] = dict(IDENTITY)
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
    scan["rds"]["cluster_snapshots"] = []
    scan["rds"]["cluster_snapshots_inventory_complete"] = True
    scan["cloudtrail"]["has_active_multi_region_trail"] = True
    scan["cloudtrail"]["has_active_management_event_trail"] = True
    scan["guardduty"]["has_enabled_detector"] = True
    return scan


# ---------------------------------------------------------------------------
# 1. KMS scanner
# ---------------------------------------------------------------------------

def test_scan_kms_rotation_scope_and_partial_denial(mock_clients):
    kms = mock_clients["kms"]
    _paginate(kms, {
        "list_keys": [{"Keys": [
            {"KeyId": "key-rot-off", "KeyArn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/key-rot-off"},
            {"KeyId": "key-rot-on", "KeyArn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/key-rot-on"},
            {"KeyId": "key-aws-managed", "KeyArn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/key-aws-managed"},
            {"KeyId": "key-asymmetric", "KeyArn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/key-asymmetric"},
            {"KeyId": "key-denied-rot", "KeyArn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/key-denied-rot"},
        ]}],
    })

    def describe_key(KeyId):
        metas = {
            "key-rot-off": {"KeyManager": "CUSTOMER", "KeyState": "Enabled", "KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS"},
            "key-rot-on": {"KeyManager": "CUSTOMER", "KeyState": "Enabled", "KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS"},
            "key-aws-managed": {"KeyManager": "AWS", "KeyState": "Enabled", "KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS"},
            "key-asymmetric": {"KeyManager": "CUSTOMER", "KeyState": "Enabled", "KeySpec": "RSA_2048", "Origin": "AWS_KMS"},
            "key-denied-rot": {"KeyManager": "CUSTOMER", "KeyState": "Enabled", "KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS"},
        }
        return {"KeyMetadata": {"Arn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{KeyId}", **metas[KeyId]}}

    def get_rot(KeyId):
        if KeyId == "key-denied-rot":
            raise _denied(op="GetKeyRotationStatus")
        return {"KeyRotationEnabled": KeyId == "key-rot-on"}

    kms.describe_key.side_effect = describe_key
    kms.get_key_rotation_status.side_effect = get_rot

    res = scanner.scan_kms(REGION)
    assert res["coverage"] == "partial"
    assert res["count"] == 5
    by_id = {k["id"]: k for k in res["keys"]}
    assert by_id["key-rot-off"]["rotation_applicable"] is True
    assert by_id["key-rot-off"]["key_rotation_enabled"] is False
    assert by_id["key-rot-on"]["key_rotation_enabled"] is True
    assert by_id["key-aws-managed"]["rotation_applicable"] is False
    assert by_id["key-aws-managed"]["key_rotation_enabled"] is None
    assert by_id["key-asymmetric"]["rotation_applicable"] is False
    assert by_id["key-denied-rot"]["rotation_applicable"] is True
    assert by_id["key-denied-rot"]["key_rotation_enabled"] is None
    assert "sensitive-sdk-detail" not in str(res)

    # list_keys denied -> failed
    _paginate(kms, {"list_keys": lambda **kw: (_ for _ in ()).throw(_denied(op="ListKeys"))})
    failed = scanner.scan_kms(REGION)
    assert failed["coverage"] == "failed"
    assert failed["keys"] == []


# ---------------------------------------------------------------------------
# 2. Lambda scanner
# ---------------------------------------------------------------------------

def test_scan_lambda_policies_conditions_and_runtimes(mock_clients):
    lam = mock_clients["lambda"]
    iam = mock_clients["iam"]
    role_arn = f"arn:aws:iam::{ACCOUNT}:role/service-role/lambda-basic"
    _paginate(lam, {
        "list_functions": [{"Functions": [
            {"FunctionName": "fn-public", "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-public", "Runtime": "python3.8", "PackageType": "Zip", "Role": role_arn},
            {"FunctionName": "fn-scoped", "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-scoped", "Runtime": "python3.12", "PackageType": "Zip", "Role": role_arn},
            {"FunctionName": "fn-nopolicy", "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-nopolicy", "Runtime": "nodejs22.x", "PackageType": "Zip", "Role": role_arn},
            {"FunctionName": "fn-image", "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-image", "PackageType": "Image", "Role": role_arn},
            {"FunctionName": "fn-denied", "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-denied", "Runtime": "python3.12", "PackageType": "Zip", "Role": role_arn},
        ]}],
    })
    _paginate(iam, {
        "list_attached_role_policies": lambda **kw: iter([{"AttachedPolicies": []}]),
        "list_role_policies": lambda **kw: iter([{"PolicyNames": []}]),
    })
    lam.get_function_url_config.side_effect = _denied("ResourceNotFoundException", "GetFunctionUrlConfig")

    def get_policy(FunctionName):
        if FunctionName == "fn-public":
            return {"Policy": json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Sid": "PublicInvoke", "Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction"}],
            })}
        if FunctionName == "fn-scoped":
            return {"Policy": json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Sid": "S3Invoke",
                    "Effect": "Allow",
                    "Principal": {"AWS": "*"},
                    "Action": "lambda:InvokeFunction",
                    "Condition": {"StringEquals": {"AWS:SourceAccount": ACCOUNT}},
                }],
            })}
        if FunctionName in ("fn-nopolicy", "fn-image"):
            raise _denied("ResourceNotFoundException", "GetPolicy")
        raise _denied("AccessDeniedException", "GetPolicy")

    lam.get_policy.side_effect = get_policy

    res = scanner.scan_lambda(REGION)
    assert res["coverage"] == "partial"
    by_name = {f["name"]: f for f in res["functions"]}
    assert by_name["fn-public"]["has_public_policy"] is True
    assert by_name["fn-scoped"]["has_public_policy"] is False
    assert by_name["fn-nopolicy"]["has_public_policy"] is False
    assert by_name["fn-image"]["has_public_policy"] is False
    assert by_name["fn-image"]["package_type"] == "Image"
    assert by_name["fn-denied"]["has_public_policy"] is None
    assert "sensitive-sdk-detail" not in str(res)


# ---------------------------------------------------------------------------
# 3. EKS scanner
# ---------------------------------------------------------------------------

def test_scan_eks_public_restricted_private_and_denied(mock_clients):
    eks = mock_clients["eks"]
    _paginate(eks, {
        "list_clusters": [{"clusters": ["eks-open", "eks-restricted", "eks-private", "eks-denied"]}],
    })

    def describe_cluster(name):
        if name == "eks-denied":
            raise _denied(op="DescribeCluster")
        cfgs = {
            "eks-open": {"endpointPublicAccess": True, "endpointPrivateAccess": False, "publicAccessCidrs": ["0.0.0.0/0"]},
            "eks-restricted": {"endpointPublicAccess": True, "endpointPrivateAccess": True, "publicAccessCidrs": ["203.0.113.0/24"]},
            "eks-private": {"endpointPublicAccess": False, "endpointPrivateAccess": True, "publicAccessCidrs": ["0.0.0.0/0"]},
        }
        return {"cluster": {
            "name": name,
            "arn": f"arn:aws:eks:{REGION}:{ACCOUNT}:cluster/{name}",
            "version": "1.31",
            "status": "ACTIVE",
            "resourcesVpcConfig": cfgs[name],
            "logging": {"clusterLogging": [{"types": ["audit"], "enabled": True}]},
            "encryptionConfig": [{"resources": ["secrets"], "provider": {"keyArn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/eks-k1"}}],
        }}

    eks.describe_cluster.side_effect = describe_cluster

    res = scanner.scan_eks(REGION)
    assert res["coverage"] == "partial"
    by_name = {c["name"]: c for c in res["clusters"]}
    assert by_name["eks-open"]["public_endpoint_unrestricted"] is True
    assert by_name["eks-restricted"]["public_endpoint_unrestricted"] is False
    assert by_name["eks-private"]["public_endpoint_unrestricted"] is False
    assert by_name["eks-denied"]["public_endpoint_unrestricted"] is None
    assert "sensitive-sdk-detail" not in str(res)


# ---------------------------------------------------------------------------
# 4. Aurora DB cluster snapshots in scan_rds
# ---------------------------------------------------------------------------

def test_scan_rds_aurora_cluster_snapshots_and_partial_denial(mock_clients):
    rds = mock_clients["rds"]
    _paginate(rds, {
        "describe_db_instances": [{"DBInstances": []}],
        "describe_db_snapshots": [{"DBSnapshots": []}],
        "describe_db_cluster_snapshots": [{"DBClusterSnapshots": [
            {"DBClusterSnapshotIdentifier": "aurora-pub", "DBClusterIdentifier": "aurora-prod", "Engine": "aurora-postgresql", "StorageEncrypted": False},
            {"DBClusterSnapshotIdentifier": "aurora-priv", "DBClusterIdentifier": "aurora-prod", "Engine": "aurora-postgresql", "StorageEncrypted": True},
            {"DBClusterSnapshotIdentifier": "aurora-denied", "DBClusterIdentifier": "aurora-prod", "Engine": "aurora-postgresql", "StorageEncrypted": True},
        ]}],
    })

    def cluster_attrs(DBClusterSnapshotIdentifier):
        if DBClusterSnapshotIdentifier == "aurora-denied":
            raise _denied(op="DescribeDBClusterSnapshotAttributes")
        vals = ["all"] if DBClusterSnapshotIdentifier == "aurora-pub" else [ACCOUNT]
        return {"DBClusterSnapshotAttributesResult": {
            "DBClusterSnapshotAttributes": [{"AttributeName": "restore", "AttributeValues": vals}]
        }}

    rds.describe_db_cluster_snapshot_attributes.side_effect = cluster_attrs

    res = scanner.scan_rds(REGION)
    assert res["coverage"] == "partial"
    assert res["cluster_snapshot_count"] == 3
    by_id = {s["id"]: s for s in res["cluster_snapshots"]}
    assert by_id["aurora-pub"]["is_public"] is True
    assert by_id["aurora-priv"]["is_public"] is False
    assert by_id["aurora-denied"]["is_public"] is None
    assert "sensitive-sdk-detail" not in str(res)


# ---------------------------------------------------------------------------
# 5. CloudTrail event selectors (legacy, advanced, narrowed, denied)
# ---------------------------------------------------------------------------

def test_scan_cloudtrail_event_selectors_variants(mock_clients):
    ct = mock_clients["cloudtrail"]
    ct.describe_trails.return_value = {"trailList": [{
        "Name": "mr-trail",
        "TrailARN": f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/mr-trail",
        "IsMultiRegionTrail": True,
        "IsOrganizationTrail": True,
        "LogFileValidationEnabled": True,
        "HomeRegion": REGION,
    }]}
    ct.get_trail_status.return_value = {"IsLogging": True}

    # WriteOnly legacy selector -> NOT all management events
    ct.get_event_selectors.return_value = {"EventSelectors": [
        {"IncludeManagementEvents": True, "ReadWriteType": "WriteOnly"}
    ]}
    res_wo = scanner.scan_cloudtrail(REGION)
    assert res_wo["coverage"] == "complete"
    assert res_wo["has_active_multi_region_trail"] is True
    assert res_wo["has_active_management_event_trail"] is False
    assert res_wo["trails"][0]["is_organization_trail"] is True

    # Advanced selector capturing all Management events
    ct.get_event_selectors.return_value = {"AdvancedEventSelectors": [
        {"Name": "AllMgmt", "FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]}
    ]}
    res_adv = scanner.scan_cloudtrail(REGION)
    assert res_adv["coverage"] == "complete"
    assert res_adv["has_active_management_event_trail"] is True

    # Narrowed advanced selector (filters by eventSource) -> False
    ct.get_event_selectors.return_value = {"AdvancedEventSelectors": [
        {"Name": "IamOnly", "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Management"]},
            {"Field": "eventSource", "Equals": ["iam.amazonaws.com"]},
        ]}
    ]}
    res_narrow = scanner.scan_cloudtrail(REGION)
    assert res_narrow["has_active_management_event_trail"] is False

    # Split readOnly=true + readOnly=false advanced selectors -> True
    ct.get_event_selectors.return_value = {"AdvancedEventSelectors": [
        {"Name": "Reads", "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Management"]},
            {"Field": "readOnly", "Equals": ["true"]},
        ]},
        {"Name": "Writes", "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Management"]},
            {"Field": "readOnly", "Equals": ["false"]},
        ]},
    ]}
    res_split = scanner.scan_cloudtrail(REGION)
    assert res_split["has_active_management_event_trail"] is True

    # get_event_selectors denied -> None (unknown), partial coverage
    ct.get_event_selectors.side_effect = _denied(op="GetEventSelectors")
    res_unknown = scanner.scan_cloudtrail(REGION)
    assert res_unknown["coverage"] == "partial"
    assert res_unknown["has_active_multi_region_trail"] is True
    assert res_unknown["has_active_management_event_trail"] is None


# ---------------------------------------------------------------------------
# 6. Rules, coverage & health_score invariants
# ---------------------------------------------------------------------------

def test_all_six_phase5_1_rules_trigger_score_and_unknown_guard():
    scan = _base_complete_scan()
    scan["kms"]["keys"] = [
        {"id": "key-no-rot", "arn": "arn:aws:kms:eu-west-1:111111111111:key/key-no-rot",
         "rotation_applicable": True, "key_rotation_enabled": False, "key_spec": "SYMMETRIC_DEFAULT", "key_state": "Enabled"},
        {"id": "key-aws-managed", "rotation_applicable": False, "key_rotation_enabled": None},
    ]
    scan["lambda"]["functions"] = [
        {"name": "fn-bad", "id": "fn-bad", "package_type": "Zip", "runtime": "python3.8",
         "has_public_policy": True, "public_statements": [{"sid": "Pub", "action": "lambda:InvokeFunction"}]},
        {"name": "fn-container", "id": "fn-container", "package_type": "Image", "runtime": "",
         "has_public_policy": False, "public_statements": []},
    ]
    scan["eks"]["clusters"] = [
        {"name": "eks-open", "id": "eks-open", "version": "1.31",
         "endpoint_public_access": True, "endpoint_private_access": False,
         "public_access_cidrs": ["0.0.0.0/0"], "public_endpoint_unrestricted": True},
    ]
    scan["rds"]["cluster_snapshots"] = [
        {"id": "aurora-pub", "db_cluster_id": "aurora-1", "engine": "aurora-postgresql",
         "encrypted": False, "is_public": True},
    ]
    scan["cloudtrail"]["has_active_multi_region_trail"] = True
    scan["cloudtrail"]["has_active_management_event_trail"] = False

    result = assessment(scan)
    assert result["status"] == "complete"
    rules_found = {f["rule"] for f in result["findings"]}
    expected = {
        "KMS_KEY_ROTATION_DISABLED",
        "LAMBDA_PUBLIC_POLICY",
        "LAMBDA_RUNTIME_DEPRECATED",
        "EKS_PUBLIC_ENDPOINT_UNRESTRICTED",
        "RDS_CLUSTER_SNAPSHOT_PUBLIC",
        "CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE",
    }
    assert expected == rules_found
    assert result["health_score"]["value"] is not None
    assert expected.issubset(set(result["health_score"]["applicable_rules"]))

    # Unknown field on any new rule blocks health score and does not fabricate findings
    unknown_scan = _base_complete_scan()
    unknown_scan["eks"]["clusters"] = [
        {"name": "eks-unk", "id": "eks-unk", "public_endpoint_unrestricted": None}
    ]
    unk_result = assessment(unknown_scan)
    assert unk_result["status"] == "partial"
    assert unk_result["findings"] == []
    assert unk_result["health_score"]["value"] is None
    assert "eks-unk" in unk_result["coverage"]["rules"]["EKS_PUBLIC_ENDPOINT_UNRESTRICTED"]["unknown_resources"]

    # When no active multi-region trail exists, CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE does not double-fire
    no_mr = _base_complete_scan()
    no_mr["cloudtrail"]["has_active_multi_region_trail"] = False
    no_mr["cloudtrail"]["has_active_management_event_trail"] = False
    no_mr_res = assessment(no_mr)
    assert {f["rule"] for f in no_mr_res["findings"]} == {"CLOUDTRAIL_NOT_MULTI_REGION"}
    assert no_mr_res["status"] == "complete"
    assert no_mr_res["health_score"]["value"] is not None

    # Direct unknown guards on all 6 check functions
    assert check_kms_key_rotation_disabled({"status": "ok", "keys": [{"id": "k", "rotation_applicable": True, "key_rotation_enabled": None}]}) == []
    assert check_lambda_public_policy({"status": "ok", "functions": [{"name": "f", "has_public_policy": None}]}) == []
    assert check_lambda_runtime_deprecated({"status": "ok", "functions": [{"name": "f", "package_type": "Image", "runtime": "python3.8"}]}) == []
    assert check_eks_public_endpoint_unrestricted({"status": "ok", "clusters": [{"name": "c", "public_endpoint_unrestricted": None}]}) == []
    assert check_rds_cluster_snapshots_public({"status": "ok", "cluster_snapshots": [{"id": "s", "is_public": None}]}) == []
    assert check_cloudtrail_management_events({"status": "ok", "has_active_multi_region_trail": True, "has_active_management_event_trail": None}) == []


# ---------------------------------------------------------------------------
# 7. RBAC / Jobs / Docs registration & target-specific verify_remediation
# ---------------------------------------------------------------------------

def test_new_scan_tools_registered_in_rbac_jobs_and_docs():
    for tool_name in ("scan_kms_keys", "scan_lambda_functions", "scan_eks_clusters"):
        assert TOOL_MIN_ROLE[tool_name] == "viewer"
        assert tool_name in PRUNABLE_READ_OPERATIONS
        assert _TOOL_GROUPS[tool_name] == "AWS Scanning"


def test_verify_remediation_supports_all_six_phase5_1_rules(tmp_path, monkeypatch):
    store = ExecutionStore(tmp_path / "data", tmp_path / "legacy.json")
    store.initialize()
    clients = {name: Mock() for name in ("kms", "lambda", "eks", "rds", "cloudtrail")}
    conn = SimpleNamespace(
        account_id=ACCOUNT,
        region=REGION,
        identity=IDENTITY,
        client=lambda svc, **kw: clients[svc],
    )
    monkeypatch.setattr(playbooks, "get_execution_store", lambda: store)
    monkeypatch.setattr(playbooks, "require_record_connection", lambda eid: conn)
    monkeypatch.setattr(scanner, "get_connection", lambda region="": conn)

    def _rec(eid, rule, resource_id):
        store.append({
            "execution_id": eid,
            "status": "complete",
            "action_type": "terraform_apply",
            "resource_id": resource_id,
            "rule": rule,
            "aws_identity": IDENTITY,
        })

    # KMS rotation
    _rec("e-kms", "KMS_KEY_ROTATION_DISABLED", "key-1")
    clients["kms"].describe_key.return_value = {"KeyMetadata": {
        "KeyManager": "CUSTOMER", "KeyState": "Enabled", "KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS"
    }}
    clients["kms"].get_key_rotation_status.return_value = {"KeyRotationEnabled": False}
    assert playbooks.verify_remediation("e-kms", store=store)["verification_status"] == "still_vulnerable"
    clients["kms"].get_key_rotation_status.return_value = {"KeyRotationEnabled": True}
    assert playbooks.verify_remediation("e-kms", store=store)["verification_status"] == "verified_fixed"

    # Lambda public policy
    _rec("e-lam-pol", "LAMBDA_PUBLIC_POLICY", "fn-1")
    clients["lambda"].get_policy.side_effect = _denied("ResourceNotFoundException", "GetPolicy")
    assert playbooks.verify_remediation("e-lam-pol", store=store)["verification_status"] == "verified_fixed"

    # Lambda deprecated runtime
    _rec("e-lam-rt", "LAMBDA_RUNTIME_DEPRECATED", "fn-1")
    clients["lambda"].get_function_configuration.return_value = {"PackageType": "Zip", "Runtime": "python3.8"}
    assert playbooks.verify_remediation("e-lam-rt", store=store)["verification_status"] == "still_vulnerable"
    clients["lambda"].get_function_configuration.return_value = {"PackageType": "Zip", "Runtime": "python3.12"}
    assert playbooks.verify_remediation("e-lam-rt", store=store)["verification_status"] == "verified_fixed"

    # EKS public endpoint
    _rec("e-eks", "EKS_PUBLIC_ENDPOINT_UNRESTRICTED", "eks-1")
    clients["eks"].describe_cluster.return_value = {"cluster": {
        "resourcesVpcConfig": {"endpointPublicAccess": True, "publicAccessCidrs": ["203.0.113.0/24"]}
    }}
    assert playbooks.verify_remediation("e-eks", store=store)["verification_status"] == "verified_fixed"
    clients["eks"].describe_cluster.side_effect = _denied(op="DescribeCluster")
    assert playbooks.verify_remediation("e-eks", store=store)["verification_status"] == "verification_incomplete"

    # Aurora cluster snapshot
    _rec("e-aurora", "RDS_CLUSTER_SNAPSHOT_PUBLIC", "aurora-snap-1")
    clients["rds"].describe_db_cluster_snapshot_attributes.return_value = {
        "DBClusterSnapshotAttributesResult": {
            "DBClusterSnapshotAttributes": [{"AttributeName": "restore", "AttributeValues": [ACCOUNT]}]
        }
    }
    assert playbooks.verify_remediation("e-aurora", store=store)["verification_status"] == "verified_fixed"

    # CloudTrail management event selectors
    _rec("e-ct-mgmt", "CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE", f"account:{ACCOUNT}")
    clients["cloudtrail"].describe_trails.return_value = {"trailList": [{
        "Name": "mr", "TrailARN": f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/mr", "IsMultiRegionTrail": True
    }]}
    clients["cloudtrail"].get_trail_status.return_value = {"IsLogging": True}
    clients["cloudtrail"].get_event_selectors.return_value = {"EventSelectors": [
        {"IncludeManagementEvents": True, "ReadWriteType": "All"}
    ]}
    assert playbooks.verify_remediation("e-ct-mgmt", store=store)["verification_status"] == "verified_fixed"
