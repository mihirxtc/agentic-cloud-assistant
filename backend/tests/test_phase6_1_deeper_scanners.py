"""Offline tests for Phase 6.1 deeper AWS scanners (Lambda URLs/roles, EKS logging/encryption, S3 enc/ver, Secrets Manager, GuardDuty)."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import Mock

from botocore.exceptions import ClientError
import pytest

from docs_generator import _TOOL_GROUPS
from services import aws_scanner as scanner
from services import compliance
from services import remediation_playbooks as playbooks
from services.health_score import RULE_WEIGHTS
from services.jobs import PRUNABLE_READ_OPERATIONS
from services.rbac import TOOL_MIN_ROLE
from services.scan_coverage import SERVICE_ITEMS, assessment
from services.security_analyzer import (
    check_eks_audit_logging_disabled,
    check_eks_secrets_not_encrypted,
    check_guardduty_not_enabled,
    check_lambda_execution_role_overprivileged,
    check_lambda_function_url_public,
    check_s3_bucket_unencrypted,
    check_s3_bucket_versioning_disabled,
    check_secrets_manager_rotation_disabled,
)
from services.storage import ExecutionStore

ACCOUNT = "111111111111"
REGION = "eu-west-1"
IDENTITY = {
    "account_id": ACCOUNT,
    "region": REGION,
    "arn": f"arn:aws:iam::{ACCOUNT}:user/tester",
    "partition": "aws",
    "verified_at": "2026-12-28T18:00:00+00:00",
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
    clients = {
        name: Mock()
        for name in ("s3", "s3control", "iam", "lambda", "eks", "secretsmanager", "guardduty")
    }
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
# 1. Extended S3 scanner: default encryption & versioning
# ---------------------------------------------------------------------------

def test_scan_s3_encryption_and_versioning_states_and_partial_denial(mock_clients):
    s3 = mock_clients["s3"]
    s3c = mock_clients["s3control"]
    _paginate(s3, {
        "list_buckets": [{"Buckets": [
            {"Name": "bkt-hardened"},
            {"Name": "bkt-unenc-nover"},
            {"Name": "bkt-suspended"},
            {"Name": "bkt-denied"},
        ]}],
    })
    s3c.get_public_access_block.return_value = {"PublicAccessBlockConfiguration": {}}
    s3.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    }
    s3.get_bucket_acl.return_value = {"Grants": []}
    s3.get_bucket_policy_status.return_value = {"PolicyStatus": {"IsPublic": False}}

    def get_enc(Bucket):
        if Bucket == "bkt-hardened":
            return {"ServerSideEncryptionConfiguration": {
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]
            }}
        if Bucket in ("bkt-unenc-nover", "bkt-suspended"):
            raise _denied("ServerSideEncryptionConfigurationNotFoundError", "GetBucketEncryption")
        raise _denied("AccessDenied", "GetBucketEncryption")

    def get_ver(Bucket):
        if Bucket == "bkt-hardened":
            return {"Status": "Enabled"}
        if Bucket == "bkt-unenc-nover":
            return {}
        if Bucket == "bkt-suspended":
            return {"Status": "Suspended"}
        raise _denied("AccessDenied", "GetBucketVersioning")

    s3.get_bucket_encryption.side_effect = get_enc
    s3.get_bucket_versioning.side_effect = get_ver

    res = scanner.scan_s3()
    assert res["coverage"] == "partial"
    by_name = {b["name"]: b for b in res["buckets"]}
    assert by_name["bkt-hardened"]["encryption_enabled"] is True
    assert by_name["bkt-hardened"]["encryption_algorithm"] == "aws:kms"
    assert by_name["bkt-hardened"]["versioning_enabled"] is True
    assert by_name["bkt-unenc-nover"]["encryption_enabled"] is False
    assert by_name["bkt-unenc-nover"]["versioning_enabled"] is False
    assert by_name["bkt-unenc-nover"]["versioning_status"] == "Disabled"
    assert by_name["bkt-suspended"]["versioning_enabled"] is False
    assert by_name["bkt-suspended"]["versioning_status"] == "Suspended"
    assert by_name["bkt-denied"]["encryption_enabled"] is None
    assert by_name["bkt-denied"]["versioning_enabled"] is None
    assert "sensitive-sdk-detail" not in str(res)


# ---------------------------------------------------------------------------
# 2. Extended Lambda scanner: Function URLs & execution role IAM policies
# ---------------------------------------------------------------------------

def test_scan_lambda_function_urls_and_execution_roles(mock_clients):
    lam = mock_clients["lambda"]
    iam = mock_clients["iam"]
    def list_url_configs(FunctionName):
        if FunctionName == "fn-open-url-admin":
            return iter([{"FunctionUrlConfigs": [{
                "FunctionUrl": "https://abc.lambda-url.eu-west-1.on.aws/",
                "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-open-url-admin",
                "AuthType": "NONE",
            }]}])
        if FunctionName == "fn-iam-url-inline-admin":
            return iter([{"FunctionUrlConfigs": [{
                "FunctionUrl": "https://def.lambda-url.eu-west-1.on.aws/",
                "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-iam-url-inline-admin",
                "AuthType": "AWS_IAM",
            }]}])
        if FunctionName == "fn-least-priv":
            raise _denied("ResourceNotFoundException", "ListFunctionUrlConfigs")
        raise _denied("AccessDeniedException", "ListFunctionUrlConfigs")

    _paginate(lam, {
        "list_functions": [{"Functions": [
            {
                "FunctionName": "fn-open-url-admin",
                "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-open-url-admin",
                "Runtime": "python3.12",
                "PackageType": "Zip",
                "Role": f"arn:aws:iam::{ACCOUNT}:role/service-role/admin-role",
            },
            {
                "FunctionName": "fn-iam-url-inline-admin",
                "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-iam-url-inline-admin",
                "Runtime": "python3.12",
                "PackageType": "Zip",
                "Role": f"arn:aws:iam::{ACCOUNT}:role/inline-admin-role",
            },
            {
                "FunctionName": "fn-least-priv",
                "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-least-priv",
                "Runtime": "python3.12",
                "PackageType": "Zip",
                "Role": f"arn:aws:iam::{ACCOUNT}:role/scoped-role",
            },
            {
                "FunctionName": "fn-denied",
                "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-denied",
                "Runtime": "python3.12",
                "PackageType": "Zip",
                "Role": f"arn:aws:iam::{ACCOUNT}:role/denied-role",
            },
        ]}],
        "list_function_url_configs": list_url_configs,
    })
    lam.get_policy.side_effect = _denied("ResourceNotFoundException", "GetPolicy")

    def list_attached(RoleName):
        if RoleName == "admin-role":
            return iter([{"AttachedPolicies": [
                {"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
            ]}])
        if RoleName == "scoped-role":
            return iter([{"AttachedPolicies": [
                {"PolicyName": "ScopedRead", "PolicyArn": f"arn:aws:iam::{ACCOUNT}:policy/ScopedRead"}
            ]}])
        if RoleName == "denied-role":
            raise _denied("AccessDenied", "ListAttachedRolePolicies")
        return iter([{"AttachedPolicies": []}])

    def list_inline(RoleName):
        if RoleName == "inline-admin-role":
            return iter([{"PolicyNames": ["WildcardInline"]}])
        if RoleName == "denied-role":
            raise _denied("AccessDenied", "ListRolePolicies")
        return iter([{"PolicyNames": []}])

    _paginate(iam, {
        "list_attached_role_policies": list_attached,
        "list_role_policies": list_inline,
    })
    iam.get_policy.return_value = {"Policy": {"DefaultVersionId": "v1"}}
    iam.get_policy_version.return_value = {
        "PolicyVersion": {
            "Document": {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::app-bucket/*"}],
            }
        }
    }
    iam.get_role_policy.return_value = {
        "PolicyDocument": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
        })
    }

    res = scanner.scan_lambda(REGION)
    assert res["coverage"] == "partial"
    by_name = {f["name"]: f for f in res["functions"]}

    assert by_name["fn-open-url-admin"]["has_public_function_url"] is True
    assert by_name["fn-open-url-admin"]["function_url_qualifiers"] == ["$LATEST"]
    assert by_name["fn-open-url-admin"]["execution_role_overprivileged"] is True
    assert "AdministratorAccess" in by_name["fn-open-url-admin"]["overprivileged_policies"]

    assert by_name["fn-iam-url-inline-admin"]["has_public_function_url"] is False
    assert by_name["fn-iam-url-inline-admin"]["execution_role_overprivileged"] is True
    assert "inline:WildcardInline" in by_name["fn-iam-url-inline-admin"]["overprivileged_policies"]

    assert by_name["fn-least-priv"]["has_public_function_url"] is False
    assert by_name["fn-least-priv"]["execution_role_overprivileged"] is False

    assert by_name["fn-denied"]["has_public_function_url"] is None
    assert by_name["fn-denied"]["execution_role_overprivileged"] is None
    assert "sensitive-sdk-detail" not in str(res)


def test_scan_lambda_alias_function_url_public_without_latest(mock_clients):
    """A public alias Function URL must be detected even when $LATEST has no URL."""
    lam = mock_clients["lambda"]
    iam = mock_clients["iam"]
    _paginate(iam, {
        "list_attached_role_policies": lambda **kw: iter([{"AttachedPolicies": []}]),
        "list_role_policies": lambda **kw: iter([{"PolicyNames": []}]),
    })
    lam.get_policy.side_effect = _denied("ResourceNotFoundException", "GetPolicy")

    def list_url_configs(FunctionName):
        if FunctionName == "fn-alias-public":
            # $LATEST has no URL; only the live alias is exposed with AuthType=NONE.
            return iter([
                {"FunctionUrlConfigs": [{
                    "FunctionUrl": "https://alias.lambda-url.eu-west-1.on.aws/",
                    "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-alias-public:live",
                    "AuthType": "NONE",
                }]},
            ])
        if FunctionName == "fn-alias-iam-paged":
            return iter([
                {"FunctionUrlConfigs": [{
                    "FunctionUrl": "https://latest.lambda-url.eu-west-1.on.aws/",
                    "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-alias-iam-paged",
                    "AuthType": "AWS_IAM",
                }]},
                {"FunctionUrlConfigs": [{
                    "FunctionUrl": "https://prod.lambda-url.eu-west-1.on.aws/",
                    "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-alias-iam-paged:prod",
                    "AuthType": "AWS_IAM",
                }]},
            ])
        return iter([{"FunctionUrlConfigs": []}])

    _paginate(lam, {
        "list_functions": [{"Functions": [
            {
                "FunctionName": "fn-alias-public",
                "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-alias-public",
                "Runtime": "python3.12",
                "PackageType": "Zip",
                "Role": f"arn:aws:iam::{ACCOUNT}:role/scoped-role",
            },
            {
                "FunctionName": "fn-alias-iam-paged",
                "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-alias-iam-paged",
                "Runtime": "python3.12",
                "PackageType": "Zip",
                "Role": f"arn:aws:iam::{ACCOUNT}:role/scoped-role",
            },
        ]}],
        "list_function_url_configs": list_url_configs,
    })

    res = scanner.scan_lambda(REGION)
    assert res["coverage"] == "complete"
    by_name = {f["name"]: f for f in res["functions"]}

    alias_fn = by_name["fn-alias-public"]
    assert alias_fn["has_public_function_url"] is True
    assert alias_fn["function_url_auth_type"] == "NONE"
    assert alias_fn["function_url"] == "https://alias.lambda-url.eu-west-1.on.aws/"
    assert alias_fn["function_url_qualifiers"] == ["live"]
    assert alias_fn["function_url_configs"] == [{
        "function_url": "https://alias.lambda-url.eu-west-1.on.aws/",
        "auth_type": "NONE",
        "qualifier": "live",
        "function_arn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-alias-public:live",
    }]
    findings = check_lambda_function_url_public(
        {"status": "ok", "functions": [alias_fn]}, account_id=ACCOUNT, region=REGION
    )
    assert len(findings) == 1
    assert findings[0]["metadata"]["function_url_qualifiers"] == ["live"]

    paged = by_name["fn-alias-iam-paged"]
    assert paged["has_public_function_url"] is False
    assert {cfg["qualifier"] for cfg in paged["function_url_configs"]} == {"$LATEST", "prod"}
    lam.get_function_url_config.assert_not_called()


# ---------------------------------------------------------------------------
# 3. Extended EKS scanner: control-plane audit logging & secrets encryption
# ---------------------------------------------------------------------------

def test_scan_eks_audit_logging_and_secrets_encryption(mock_clients):
    eks = mock_clients["eks"]
    _paginate(eks, {"list_clusters": [{"clusters": ["eks-hardened", "eks-unhardened", "eks-denied"]}]})

    def describe_cluster(name):
        if name == "eks-denied":
            raise _denied(op="DescribeCluster")
        if name == "eks-hardened":
            return {"cluster": {
                "name": name,
                "arn": f"arn:aws:eks:{REGION}:{ACCOUNT}:cluster/{name}",
                "version": "1.31",
                "status": "ACTIVE",
                "resourcesVpcConfig": {"endpointPublicAccess": False, "endpointPrivateAccess": True, "publicAccessCidrs": []},
                "logging": {"clusterLogging": [
                    {"types": ["api", "audit", "authenticator"], "enabled": True},
                    {"types": ["controllerManager", "scheduler"], "enabled": False},
                ]},
                "encryptionConfig": [{
                    "resources": ["secrets"],
                    "provider": {"keyArn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/eks-key"},
                }],
            }}
        return {"cluster": {
            "name": name,
            "arn": f"arn:aws:eks:{REGION}:{ACCOUNT}:cluster/{name}",
            "version": "1.31",
            "status": "ACTIVE",
            "resourcesVpcConfig": {"endpointPublicAccess": False, "endpointPrivateAccess": True, "publicAccessCidrs": []},
            "logging": {"clusterLogging": [{"types": ["api"], "enabled": True}, {"types": ["audit"], "enabled": False}]},
        }}

    eks.describe_cluster.side_effect = describe_cluster

    res = scanner.scan_eks(REGION)
    assert res["coverage"] == "partial"
    by_name = {c["name"]: c for c in res["clusters"]}
    assert by_name["eks-hardened"]["audit_logging_enabled"] is True
    assert by_name["eks-hardened"]["secrets_encrypted"] is True
    assert by_name["eks-unhardened"]["audit_logging_enabled"] is False
    assert by_name["eks-unhardened"]["secrets_encrypted"] is False
    assert by_name["eks-denied"]["audit_logging_enabled"] is None
    assert by_name["eks-denied"]["secrets_encrypted"] is None


# ---------------------------------------------------------------------------
# 4. Secrets Manager scanner (metadata only; never reads secret values)
# ---------------------------------------------------------------------------

def test_scan_secrets_manager_metadata_only_and_denied(mock_clients):
    sm = mock_clients["secretsmanager"]
    _paginate(sm, {
        "list_secrets": [{"SecretList": [
            {"Name": "prod/db", "ARN": f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:prod/db", "RotationEnabled": True, "RotationRules": {"AutomaticallyAfterDays": 30}},
            {"Name": "prod/api-token", "ARN": f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:prod/api-token"},
        ]}],
    })

    res = scanner.scan_secrets_manager(REGION)
    assert res["coverage"] == "complete"
    assert res["count"] == 2
    by_name = {s["name"]: s for s in res["secrets"]}
    assert by_name["prod/db"]["rotation_enabled"] is True
    assert by_name["prod/db"]["rotation_rules_days"] == 30
    assert by_name["prod/api-token"]["rotation_enabled"] is False
    sm.get_secret_value.assert_not_called()

    _paginate(sm, {"list_secrets": lambda **kw: (_ for _ in ()).throw(_denied(op="ListSecrets"))})
    failed = scanner.scan_secrets_manager(REGION)
    assert failed["coverage"] == "failed"
    assert failed["secrets"] == []
    assert "sensitive-sdk-detail" not in str(failed)


# ---------------------------------------------------------------------------
# 5. GuardDuty scanner
# ---------------------------------------------------------------------------

def test_scan_guardduty_enabled_disabled_empty_and_denied(mock_clients):
    gd = mock_clients["guardduty"]

    # No detectors -> complete, has_enabled_detector = False
    _paginate(gd, {"list_detectors": [{"DetectorIds": []}]})
    empty = scanner.scan_guardduty(REGION)
    assert empty["coverage"] == "complete"
    assert empty["has_enabled_detector"] is False

    # Disabled detector only -> False
    _paginate(gd, {"list_detectors": [{"DetectorIds": ["det-1"]}]})
    gd.get_detector.return_value = {"Status": "DISABLED", "FindingPublishingFrequency": "SIX_HOURS"}
    disabled = scanner.scan_guardduty(REGION)
    assert disabled["coverage"] == "complete"
    assert disabled["has_enabled_detector"] is False

    # Enabled detector -> True
    gd.get_detector.return_value = {"Status": "ENABLED", "FindingPublishingFrequency": "FIFTEEN_MINUTES"}
    enabled = scanner.scan_guardduty(REGION)
    assert enabled["coverage"] == "complete"
    assert enabled["has_enabled_detector"] is True

    # get_detector denied -> partial, has_enabled_detector = None
    gd.get_detector.side_effect = _denied(op="GetDetector")
    partial = scanner.scan_guardduty(REGION)
    assert partial["coverage"] == "partial"
    assert partial["has_enabled_detector"] is None

    # list_detectors denied -> failed, has_enabled_detector = None
    _paginate(gd, {"list_detectors": lambda **kw: (_ for _ in ()).throw(_denied(op="ListDetectors"))})
    failed = scanner.scan_guardduty(REGION)
    assert failed["coverage"] == "failed"
    assert failed["has_enabled_detector"] is None
    assert "sensitive-sdk-detail" not in str(failed)


# ---------------------------------------------------------------------------
# 6. Rules, coverage, health score & compliance catalog (all 28 rules)
# ---------------------------------------------------------------------------

def test_all_eight_phase6_1_rules_score_compliance_and_unknown_guards():
    assert len(RULE_WEIGHTS) == 28
    assert set(compliance.RULE_COMPLIANCE_MAP) == set(RULE_WEIGHTS)

    scan = _base_complete_scan()
    scan["s3"]["buckets"] = [{
        "name": "legacy-bucket",
        "is_public": False,
        "encryption_enabled": False,
        "versioning_enabled": False,
        "versioning_status": "Disabled",
    }]
    scan["lambda"]["functions"] = [{
        "name": "fn-risky",
        "id": "fn-risky",
        "package_type": "Zip",
        "runtime": "python3.12",
        "has_public_policy": False,
        "has_public_function_url": True,
        "function_url_auth_type": "NONE",
        "execution_role_name": "admin-role",
        "execution_role_overprivileged": True,
        "overprivileged_policies": ["AdministratorAccess"],
    }]
    scan["eks"]["clusters"] = [{
        "name": "eks-risky",
        "id": "eks-risky",
        "public_endpoint_unrestricted": False,
        "enabled_log_types": ["api"],
        "audit_logging_enabled": False,
        "secrets_encrypted": False,
    }]
    scan["secrets_manager"]["secrets"] = [{
        "id": "prod/token",
        "name": "prod/token",
        "rotation_enabled": False,
    }]
    scan["guardduty"]["has_enabled_detector"] = False

    res = assessment(scan)
    assert res["status"] == "complete"
    found_rules = {f["rule"] for f in res["findings"]}
    expected_rules = {
        "S3_BUCKET_UNENCRYPTED",
        "S3_BUCKET_VERSIONING_DISABLED",
        "LAMBDA_FUNCTION_URL_PUBLIC",
        "LAMBDA_EXECUTION_ROLE_OVERPRIVILEGED",
        "EKS_AUDIT_LOGGING_DISABLED",
        "EKS_SECRETS_NOT_ENCRYPTED",
        "SECRETS_MANAGER_ROTATION_DISABLED",
        "GUARDDUTY_NOT_ENABLED",
    }
    assert found_rules == expected_rules
    assert res["health_score"]["value"] is not None
    assert expected_rules.issubset(set(res["health_score"]["applicable_rules"]))
    assert all(f["compliance"] for f in res["findings"])
    versioning_finding = next(f for f in res["findings"] if f["rule"] == "S3_BUCKET_VERSIONING_DISABLED")
    versioning_controls = {(c["framework"], c["control_id"]) for c in versioning_finding["compliance"]}
    assert ("SOC2", "A1.2") in versioning_controls
    assert ("CIS_AWS_3_0", "2.1.2") not in versioning_controls

    # Unknown value on an extended field marks coverage partial and omits health score & pass_rate_pct
    unk_scan = _base_complete_scan()
    unk_scan["lambda"]["functions"] = [{
        "name": "fn-unk",
        "id": "fn-unk",
        "package_type": "Zip",
        "runtime": "python3.12",
        "has_public_policy": False,
        "has_public_function_url": None,
        "execution_role_overprivileged": False,
    }]
    unk_res = assessment(unk_scan)
    assert unk_res["status"] == "partial"
    assert unk_res["health_score"]["value"] is None
    assert unk_res["compliance"]["frameworks"]["SOC2"]["pass_rate_pct"] is None
    assert "fn-unk" in unk_res["coverage"]["rules"]["LAMBDA_FUNCTION_URL_PUBLIC"]["unknown_resources"]

    # Direct unknown guards on all 8 check functions
    assert check_s3_bucket_unencrypted({"status": "ok", "buckets": [{"name": "b", "encryption_enabled": None}]}) == []
    assert check_s3_bucket_versioning_disabled({"status": "ok", "buckets": [{"name": "b", "versioning_enabled": None}]}) == []
    assert check_lambda_function_url_public({"status": "ok", "functions": [{"name": "f", "has_public_function_url": None}]}) == []
    assert check_lambda_execution_role_overprivileged({"status": "ok", "functions": [{"name": "f", "execution_role_overprivileged": None}]}) == []
    assert check_eks_audit_logging_disabled({"status": "ok", "clusters": [{"name": "c", "audit_logging_enabled": None}]}) == []
    assert check_eks_secrets_not_encrypted({"status": "ok", "clusters": [{"name": "c", "secrets_encrypted": None}]}) == []
    assert check_secrets_manager_rotation_disabled({"status": "ok", "secrets": [{"name": "s", "rotation_enabled": None}]}) == []
    assert check_guardduty_not_enabled({"status": "ok", "has_enabled_detector": None}) == []


# ---------------------------------------------------------------------------
# 7. RBAC, Jobs, Docs, Playbook Matching & Target-Specific Verification
# ---------------------------------------------------------------------------

def test_phase6_1_tools_registered_and_s3_playbook_matches_new_rules():
    for tool_name in ("scan_secrets_manager_secrets", "scan_guardduty_detectors"):
        assert TOOL_MIN_ROLE[tool_name] == "viewer"
        assert tool_name in PRUNABLE_READ_OPERATIONS
        assert _TOOL_GROUPS[tool_name] == "AWS Scanning"

    for rule in ("S3_BUCKET_UNENCRYPTED", "S3_BUCKET_VERSIONING_DISABLED"):
        matched = playbooks.list_playbooks(rule=rule, policy={})
        assert [p["playbook_id"] for p in matched] == ["s3_harden_bucket"]


def test_verify_remediation_supports_all_eight_phase6_1_rules(tmp_path, monkeypatch):
    store = ExecutionStore(tmp_path / "data", tmp_path / "legacy.json")
    store.initialize()
    clients = {name: Mock() for name in ("s3", "lambda", "iam", "eks", "secretsmanager", "guardduty")}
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

    # S3_BUCKET_UNENCRYPTED
    _rec("e-s3-enc", "S3_BUCKET_UNENCRYPTED", "my-bkt")
    clients["s3"].get_bucket_encryption.side_effect = _denied("ServerSideEncryptionConfigurationNotFoundError", "GetBucketEncryption")
    assert playbooks.verify_remediation("e-s3-enc", store=store)["verification_status"] == "still_vulnerable"
    clients["s3"].get_bucket_encryption.side_effect = None
    clients["s3"].get_bucket_encryption.return_value = {
        "ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}
    }
    assert playbooks.verify_remediation("e-s3-enc", store=store)["verification_status"] == "verified_fixed"

    # S3_BUCKET_VERSIONING_DISABLED
    _rec("e-s3-ver", "S3_BUCKET_VERSIONING_DISABLED", "my-bkt")
    clients["s3"].get_bucket_versioning.return_value = {"Status": "Suspended"}
    assert playbooks.verify_remediation("e-s3-ver", store=store)["verification_status"] == "still_vulnerable"
    clients["s3"].get_bucket_versioning.return_value = {"Status": "Enabled"}
    assert playbooks.verify_remediation("e-s3-ver", store=store)["verification_status"] == "verified_fixed"

    # LAMBDA_FUNCTION_URL_PUBLIC
    _rec("e-lam-url", "LAMBDA_FUNCTION_URL_PUBLIC", "fn-1")
    _paginate(clients["lambda"], {
        "list_function_url_configs": lambda **kw: iter([{"FunctionUrlConfigs": [{
            "AuthType": "NONE",
            "FunctionUrl": "https://abc.lambda-url.eu-west-1.on.aws/",
            "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-1",
        }]}]),
    })
    assert playbooks.verify_remediation("e-lam-url", store=store)["verification_status"] == "still_vulnerable"
    _paginate(clients["lambda"], {
        "list_function_url_configs": lambda **kw: iter([{"FunctionUrlConfigs": [{
            "AuthType": "AWS_IAM",
            "FunctionUrl": "https://abc.lambda-url.eu-west-1.on.aws/",
            "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-1",
        }]}]),
    })
    assert playbooks.verify_remediation("e-lam-url", store=store)["verification_status"] == "verified_fixed"

    # Alias-only public Function URL: $LATEST has no URL, alias live is AuthType=NONE.
    _rec("e-lam-alias-url", "LAMBDA_FUNCTION_URL_PUBLIC", "fn-alias")
    _paginate(clients["lambda"], {
        "list_function_url_configs": lambda **kw: iter([{"FunctionUrlConfigs": [{
            "AuthType": "NONE",
            "FunctionUrl": "https://alias.lambda-url.eu-west-1.on.aws/",
            "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-alias:live",
        }]}]),
    })
    alias_still = playbooks.verify_remediation("e-lam-alias-url", store=store)
    assert alias_still["verification_status"] == "still_vulnerable"
    assert alias_still["remaining_findings"][0]["metadata"]["function_url_qualifiers"] == ["live"]
    _paginate(clients["lambda"], {
        "list_function_url_configs": lambda **kw: iter([{"FunctionUrlConfigs": [{
            "AuthType": "AWS_IAM",
            "FunctionUrl": "https://alias.lambda-url.eu-west-1.on.aws/",
            "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-alias:live",
        }]}]),
    })
    assert playbooks.verify_remediation("e-lam-alias-url", store=store)["verification_status"] == "verified_fixed"
    clients["lambda"].get_function_url_config.assert_not_called()

    # LAMBDA_EXECUTION_ROLE_OVERPRIVILEGED
    _rec("e-lam-role", "LAMBDA_EXECUTION_ROLE_OVERPRIVILEGED", "fn-1")
    clients["lambda"].get_function_configuration.return_value = {"Role": f"arn:aws:iam::{ACCOUNT}:role/fn-role"}
    _paginate(clients["iam"], {
        "list_attached_role_policies": lambda **kw: iter([{"AttachedPolicies": [
            {"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
        ]}]),
        "list_role_policies": lambda **kw: iter([{"PolicyNames": []}]),
    })
    assert playbooks.verify_remediation("e-lam-role", store=store)["verification_status"] == "still_vulnerable"
    _paginate(clients["iam"], {
        "list_attached_role_policies": lambda **kw: iter([{"AttachedPolicies": []}]),
        "list_role_policies": lambda **kw: iter([{"PolicyNames": []}]),
    })
    assert playbooks.verify_remediation("e-lam-role", store=store)["verification_status"] == "verified_fixed"

    # EKS_AUDIT_LOGGING_DISABLED & EKS_SECRETS_NOT_ENCRYPTED
    _rec("e-eks-log", "EKS_AUDIT_LOGGING_DISABLED", "eks-1")
    _rec("e-eks-sec", "EKS_SECRETS_NOT_ENCRYPTED", "eks-1")
    clients["eks"].describe_cluster.return_value = {"cluster": {
        "logging": {"clusterLogging": [{"types": ["audit"], "enabled": False}]},
    }}
    assert playbooks.verify_remediation("e-eks-log", store=store)["verification_status"] == "still_vulnerable"
    assert playbooks.verify_remediation("e-eks-sec", store=store)["verification_status"] == "still_vulnerable"
    clients["eks"].describe_cluster.return_value = {"cluster": {
        "logging": {"clusterLogging": [{"types": ["audit"], "enabled": True}]},
        "encryptionConfig": [{"resources": ["secrets"], "provider": {"keyArn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/k1"}}],
    }}
    assert playbooks.verify_remediation("e-eks-log", store=store)["verification_status"] == "verified_fixed"
    assert playbooks.verify_remediation("e-eks-sec", store=store)["verification_status"] == "verified_fixed"

    # SECRETS_MANAGER_ROTATION_DISABLED
    _rec("e-sm", "SECRETS_MANAGER_ROTATION_DISABLED", "prod/db")
    clients["secretsmanager"].describe_secret.return_value = {"RotationEnabled": False}
    assert playbooks.verify_remediation("e-sm", store=store)["verification_status"] == "still_vulnerable"
    clients["secretsmanager"].describe_secret.return_value = {"RotationEnabled": True}
    assert playbooks.verify_remediation("e-sm", store=store)["verification_status"] == "verified_fixed"

    # GUARDDUTY_NOT_ENABLED
    _rec("e-gd", "GUARDDUTY_NOT_ENABLED", f"guardduty:{ACCOUNT}:{REGION}")
    _paginate(clients["guardduty"], {"list_detectors": [{"DetectorIds": []}]})
    assert playbooks.verify_remediation("e-gd", store=store)["verification_status"] == "still_vulnerable"
    _paginate(clients["guardduty"], {"list_detectors": [{"DetectorIds": ["det-1"]}]})
    clients["guardduty"].get_detector.return_value = {"Status": "ENABLED"}
    assert playbooks.verify_remediation("e-gd", store=store)["verification_status"] == "verified_fixed"
