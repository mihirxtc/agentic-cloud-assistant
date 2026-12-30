"""Phase 6.2 tests: 5 guarded direct-API remediation playbooks (RDS/Aurora snapshots, Lambda, EKS, IAM policy, stale IAM keys)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace
from unittest.mock import Mock

from botocore.exceptions import ClientError
import pytest

from services import (
    action_service,
    aws_connection,
    jobs,
    reconciliation,
    remediation_playbooks as playbooks,
)
from services.storage import ExecutionStore

ACCOUNT = "111111111111"
REGION = "eu-west-1"
IDENTITY = {
    "account_id": ACCOUNT,
    "region": REGION,
    "partition": "aws",
    "arn": f"arn:aws:iam::{ACCOUNT}:user/operator",
    "verified_at": "2026-12-28T18:15:00+00:00",
}


def _denied(code="AccessDenied", op="Op"):
    return ClientError({"Error": {"Code": code, "Message": "sensitive-sdk-detail"}}, op)


def _paginate(client, mapping):
    def get_paginator(op):
        def paginate(**kwargs):
            val = mapping[op]
            return val(**kwargs) if callable(val) else iter(val)
        return SimpleNamespace(paginate=paginate)
    client.get_paginator.side_effect = get_paginator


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
def phase62_env(tmp_path, monkeypatch):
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

    scan_id = store.record_scan(
        conn.identity,
        {
            "ec2": {"status": "ok", "instances": [], "count": 0},
            "s3": {"status": "ok", "buckets": [], "count": 0},
            "iam": {"status": "ok", "users": [], "user_count": 0, "root_mfa_enabled": True},
            "security_groups": {"status": "ok", "security_groups": [], "count": 0},
            "vpc": {"status": "ok", "vpcs": [], "count": 0},
            "ebs": {"status": "ok", "volumes": [], "count": 0},
            "rds": {"status": "ok", "instances": [], "snapshots": [], "cluster_snapshots": [], "count": 0},
            "cloudtrail": {"status": "ok", "trails": [], "count": 0, "has_active_multi_region_trail": True},
            "kms": {"status": "ok", "keys": [], "count": 0},
            "lambda": {"status": "ok", "functions": [], "count": 0},
            "eks": {"status": "ok", "clusters": [], "count": 0},
            "secrets_manager": {"status": "ok", "secrets": [], "count": 0},
            "guardduty": {"status": "ok", "detectors": [], "count": 0, "has_enabled_detector": True},
        },
    )
    tok = jobs.active_job.set(lambda stage, eid=None: None)
    try:
        yield SimpleNamespace(store=store, clients=clients, conn=conn, scan_id=scan_id)
    finally:
        jobs.active_job.reset(tok)


# ---------------------------------------------------------------------------
# 1. Catalog, render_playbook validation & auto-selection
# ---------------------------------------------------------------------------

def test_phase62_catalog_validation_and_auto_selection():
    all_pb = playbooks.list_playbooks(policy={"admin_cidrs": ["203.0.113.10/32"]})
    assert len(all_pb) == 13
    ids = {p["playbook_id"] for p in all_pb}
    assert {
        "rds_make_snapshot_private",
        "lambda_revoke_public_policy",
        "eks_restrict_public_endpoint",
        "iam_enforce_password_policy",
        "iam_deactivate_stale_key",
    }.issubset(ids)

    # RDS snapshot type inferred from rule
    rendered_cluster = playbooks.render_playbook(
        "rds_make_snapshot_private",
        resource_id="aurora-snap-1",
        rule="RDS_CLUSTER_SNAPSHOT_PUBLIC",
        policy={},
    )
    assert rendered_cluster["parameters"]["snapshot_type"] == "cluster"
    assert rendered_cluster["resource_type"] == "RDS_CLUSTER_SNAPSHOT"

    # EKS playbook rejects IPv6 and world-open CIDRs
    with pytest.raises(ValueError, match="IPv4"):
        playbooks.render_playbook(
            "eks_restrict_public_endpoint",
            resource_id="eks-prod",
            admin_cidrs=["2001:db8::/32"],
            policy={"admin_cidrs": ["2001:db8::/32"]},
        )
    with pytest.raises(ValueError, match="World-open"):
        playbooks.render_playbook(
            "eks_restrict_public_endpoint",
            resource_id="eks-prod",
            admin_cidrs=["0.0.0.0/0"],
            policy={},
        )

    # Auto-playbook selection for all 5 playbooks
    assert playbooks.select_auto_playbook_for_finding(
        {"rule": "RDS_SNAPSHOT_PUBLIC", "resource_id": "snap-1"}, policy={}
    )["playbook_id"] == "rds_make_snapshot_private"
    assert playbooks.select_auto_playbook_for_finding(
        {"rule": "RDS_CLUSTER_SNAPSHOT_PUBLIC", "resource_id": "csnap-1"}, policy={}
    )["snapshot_type"] == "cluster"
    assert playbooks.select_auto_playbook_for_finding(
        {"rule": "LAMBDA_PUBLIC_POLICY", "resource_id": "fn-pub"}, policy={}
    )["playbook_id"] == "lambda_revoke_public_policy"
    assert playbooks.select_auto_playbook_for_finding(
        {"rule": "IAM_PASSWORD_POLICY_WEAK", "resource_id": f"account:{ACCOUNT}"}, policy={}
    )["playbook_id"] == "iam_enforce_password_policy"
    assert playbooks.select_auto_playbook_for_finding(
        {"rule": "IAM_ACCESS_KEY_STALE", "resource_id": "alice/AKIAIOSFODNN..."}, policy={}
    )["playbook_id"] == "iam_deactivate_stale_key"
    # EKS auto-selects only when server IPv4 admin_cidrs are configured
    assert playbooks.select_auto_playbook_for_finding(
        {"rule": "EKS_PUBLIC_ENDPOINT_UNRESTRICTED", "resource_id": "eks-1"}, policy={}
    ) is None
    assert playbooks.select_auto_playbook_for_finding(
        {"rule": "EKS_PUBLIC_ENDPOINT_UNRESTRICTED", "resource_id": "eks-1"},
        policy={"admin_cidrs": ["203.0.113.0/24"]},
    )["playbook_id"] == "eks_restrict_public_endpoint"


# ---------------------------------------------------------------------------
# 2. RDS & Aurora snapshot privacy playbook (lifecycle, drift & reconciliation)
# ---------------------------------------------------------------------------

def test_rds_and_aurora_snapshot_private_lifecycle_drift_and_reconciliation(phase62_env):
    rds = phase62_env.clients["rds"]
    db_state = {"values": ["all", "222222222222"]}
    rds.describe_db_snapshot_attributes.side_effect = lambda **kw: {
        "DBSnapshotAttributesResult": {
            "DBSnapshotAttributes": [{"AttributeName": "restore", "AttributeValues": list(db_state["values"])}]
        }
    }

    def mod_db(**kw):
        assert kw["AttributeName"] == "restore"
        assert kw["ValuesToRemove"] == ["all"]
        db_state["values"] = [v for v in db_state["values"] if v != "all"]
        return {}

    rds.modify_db_snapshot_attribute.side_effect = mod_db

    prop = action_service.propose_rds_snapshot_private(
        "snap-pub-1", phase62_env.scan_id, snapshot_type="db", idempotency_key="rds_snap_prop_01"
    )
    assert prop["status"] == "awaiting_approval"
    assert prop["approval_digest"]
    assert "222222222222" in prop["plan_output"]

    done = action_service.decide(
        prop["execution_id"], True, prop["approval_digest"], idempotency_key="rds_snap_app_01"
    )
    assert done["status"] == "complete"
    assert db_state["values"] == ["222222222222"]
    assert playbooks.verify_remediation(prop["execution_id"], store=phase62_env.store)["verification_status"] == "verified_fixed"

    # Aurora cluster snapshot drift invalidation + uncertain reconciliation
    cluster_state = {"values": ["all"]}
    rds.describe_db_cluster_snapshot_attributes.side_effect = lambda **kw: {
        "DBClusterSnapshotAttributesResult": {
            "DBClusterSnapshotAttributes": [{"AttributeName": "restore", "AttributeValues": list(cluster_state["values"])}]
        }
    }
    prop_c = action_service.propose_rds_snapshot_private(
        "aurora-pub-1", phase62_env.scan_id, snapshot_type="cluster", idempotency_key="aurora_prop_01"
    )
    assert prop_c["status"] == "awaiting_approval"
    # Mutate sharing before approval -> invalidated before mutation
    cluster_state["values"] = ["all", "333333333333"]
    invalidated = action_service.decide(
        prop_c["execution_id"], True, prop_c["approval_digest"], idempotency_key="aurora_app_01"
    )
    assert invalidated["status"] == "invalidated"
    rds.modify_db_cluster_snapshot_attribute.assert_not_called()

    # Uncertain outcome on cluster snapshot keeps lock held and exposes reconciliation evidence
    prop_u = action_service.propose_rds_snapshot_private(
        "aurora-pub-1", phase62_env.scan_id, snapshot_type="cluster", idempotency_key="aurora_prop_02"
    )
    rds.modify_db_cluster_snapshot_attribute.side_effect = TimeoutError("lost response")
    uncertain = action_service.decide(
        prop_u["execution_id"], True, prop_u["approval_digest"], idempotency_key="aurora_app_02"
    )
    assert uncertain["status"] == "uncertain"
    assert phase62_env.store.has_active_lock(prop_u["execution_id"]) is True
    ev = reconciliation.inspect_action(prop_u["execution_id"])
    assert ev["recoverable"] is False
    assert ev["snapshot_id"] == "aurora-pub-1"


# ---------------------------------------------------------------------------
# 3. Lambda public policy revocation playbook
# ---------------------------------------------------------------------------

def test_lambda_revoke_public_policy_lifecycle_unnamed_guard_and_drift(phase62_env):
    lam = phase62_env.clients["lambda"]
    state = {
        "rev": "rev-1",
        "stmts": [
            {"Sid": "PublicInvoke", "Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction"},
            {"Sid": "ScopedS3", "Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction",
             "Condition": {"StringEquals": {"aws:SourceAccount": ACCOUNT}}},
        ],
    }

    def get_pol(FunctionName):
        if not state["stmts"]:
            raise _denied("ResourceNotFoundException", "GetPolicy")
        return {"RevisionId": state["rev"], "Policy": json.dumps({"Version": "2012-10-17", "Statement": state["stmts"]})}

    def rem_perm(FunctionName, StatementId):
        state["stmts"] = [s for s in state["stmts"] if s.get("Sid") != StatementId]
        state["rev"] = "rev-2"
        return {}

    lam.get_policy.side_effect = get_pol
    lam.remove_permission.side_effect = rem_perm

    prop = action_service.propose_lambda_revoke_public("fn-pub", phase62_env.scan_id, idempotency_key="lam_prop_01")
    assert prop["status"] == "awaiting_approval"
    assert prop["statement_ids"] == ["PublicInvoke"]

    done = action_service.decide(prop["execution_id"], True, prop["approval_digest"], idempotency_key="lam_app_01")
    assert done["status"] == "complete"
    assert [s["Sid"] for s in state["stmts"]] == ["ScopedS3"]
    assert playbooks.verify_remediation(prop["execution_id"], store=phase62_env.store)["verification_status"] == "verified_fixed"

    # RevisionId drift invalidates before mutation
    state["stmts"].append({"Sid": "PublicAgain", "Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction"})
    prop2 = action_service.propose_lambda_revoke_public("fn-pub", phase62_env.scan_id, idempotency_key="lam_prop_02")
    state["rev"] = "rev-drifted"
    inv = action_service.decide(prop2["execution_id"], True, prop2["approval_digest"], idempotency_key="lam_app_02")
    assert inv["status"] == "invalidated"

    # Unnamed public statement (missing Sid) fails closed at plan time
    state["stmts"] = [{"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction"}]
    failed_prop = action_service.propose_lambda_revoke_public("fn-pub", phase62_env.scan_id, idempotency_key="lam_prop_03")
    assert failed_prop["status"] == "plan_failed"
    assert "no Sid" in failed_prop["error"]


# ---------------------------------------------------------------------------
# 4. EKS public endpoint restriction playbook
# ---------------------------------------------------------------------------

def test_eks_restrict_public_endpoint_lifecycle_and_drift(phase62_env, monkeypatch):
    monkeypatch.setattr(
        playbooks,
        "load_server_resource_policy",
        lambda: {"authorized_targets": {}, "allowed_amis": [], "admin_cidrs": ["203.0.113.0/24"]},
    )
    eks = phase62_env.clients["eks"]
    cluster_state = {
        "status": "ACTIVE",
        "cidrs": ["0.0.0.0/0"],
        "private": True,
    }
    eks.describe_cluster.side_effect = lambda name: {
        "cluster": {
            "name": name,
            "status": cluster_state["status"],
            "resourcesVpcConfig": {
                "endpointPublicAccess": True,
                "endpointPrivateAccess": cluster_state["private"],
                "publicAccessCidrs": list(cluster_state["cidrs"]),
            },
        }
    }

    def update_cfg(name, resourcesVpcConfig):
        assert resourcesVpcConfig["endpointPublicAccess"] is True
        assert resourcesVpcConfig["endpointPrivateAccess"] is True
        cluster_state["cidrs"] = list(resourcesVpcConfig["publicAccessCidrs"])
        return {"update": {"id": "upd-eks-1", "status": "InProgress", "type": "EndpointAccessUpdate"}}

    eks.update_cluster_config.side_effect = update_cfg
    eks.describe_update.side_effect = lambda name, updateId: {
        "update": {"id": updateId, "status": "Successful", "type": "EndpointAccessUpdate"}
    }

    # Outside server admin_cidrs -> rejected before locking
    with pytest.raises(ValueError, match="outside server-approved"):
        action_service.propose_eks_restrict_endpoint(
            "eks-prod", phase62_env.scan_id, admin_cidrs=["198.51.100.1/32"], idempotency_key="eks_bad_01"
        )

    prop = action_service.propose_eks_restrict_endpoint(
        "eks-prod", phase62_env.scan_id, admin_cidrs=["203.0.113.10/32"], idempotency_key="eks_prop_01"
    )
    assert prop["status"] == "awaiting_approval"

    done = action_service.decide(prop["execution_id"], True, prop["approval_digest"], idempotency_key="eks_app_01")
    assert done["status"] == "complete"
    assert cluster_state["cidrs"] == ["203.0.113.10/32"]
    assert playbooks.verify_remediation(prop["execution_id"], store=phase62_env.store)["verification_status"] == "verified_fixed"

    # Non-ACTIVE cluster fails closed
    cluster_state["cidrs"] = ["0.0.0.0/0"]
    cluster_state["status"] = "UPDATING"
    updating_prop = action_service.propose_eks_restrict_endpoint(
        "eks-prod", phase62_env.scan_id, admin_cidrs=["203.0.113.10/32"], idempotency_key="eks_prop_02"
    )
    assert updating_prop["status"] == "plan_failed"
    assert "UPDATING" in updating_prop["error"]


def test_eks_endpoint_private_access_drift_invalidates_before_mutation(phase62_env, monkeypatch):
    monkeypatch.setattr(
        playbooks,
        "load_server_resource_policy",
        lambda: {"authorized_targets": {}, "allowed_amis": [], "admin_cidrs": ["203.0.113.0/24"]},
    )
    eks = phase62_env.clients["eks"]
    cluster_state = {"status": "ACTIVE", "cidrs": ["0.0.0.0/0"], "private": True}
    eks.describe_cluster.side_effect = lambda name: {
        "cluster": {
            "name": name,
            "status": cluster_state["status"],
            "resourcesVpcConfig": {
                "endpointPublicAccess": True,
                "endpointPrivateAccess": cluster_state["private"],
                "publicAccessCidrs": list(cluster_state["cidrs"]),
            },
        }
    }

    prop = action_service.propose_eks_restrict_endpoint(
        "eks-prod", phase62_env.scan_id, admin_cidrs=["203.0.113.10/32"], idempotency_key="eks_priv_prop_01"
    )
    assert prop["status"] == "awaiting_approval"
    assert prop["endpoint_private_access"] is True

    cluster_state["private"] = False
    invalidated = action_service.decide(
        prop["execution_id"], True, prop["approval_digest"], idempotency_key="eks_priv_app_01"
    )
    assert invalidated["status"] == "invalidated"
    assert "endpointPrivateAccess" in invalidated["error"]
    eks.update_cluster_config.assert_not_called()


def test_eks_mixed_server_admin_cidrs_filter_to_ipv4(phase62_env, monkeypatch):
    mixed_policy = {
        "authorized_targets": {},
        "allowed_amis": [],
        "admin_cidrs": ["203.0.113.0/24", "2001:db8::/32"],
    }
    monkeypatch.setattr(playbooks, "load_server_resource_policy", lambda: mixed_policy)

    rendered = playbooks.render_playbook(
        "eks_restrict_public_endpoint",
        resource_id="eks-prod",
        policy=mixed_policy,
    )
    assert rendered["parameters"]["admin_cidrs"] == ["203.0.113.0/24"]

    with pytest.raises(ValueError, match="IPv4"):
        playbooks.render_playbook(
            "eks_restrict_public_endpoint",
            resource_id="eks-prod",
            admin_cidrs=["203.0.113.10/32", "2001:db8::1/128"],
            policy=mixed_policy,
        )
    with pytest.raises(ValueError, match="IPv4"):
        playbooks.render_playbook(
            "eks_restrict_public_endpoint",
            resource_id="eks-prod",
            policy={"admin_cidrs": ["2001:db8::/32"]},
        )

    eks = phase62_env.clients["eks"]
    eks.describe_cluster.side_effect = lambda name: {
        "cluster": {
            "name": name,
            "status": "ACTIVE",
            "resourcesVpcConfig": {
                "endpointPublicAccess": True,
                "endpointPrivateAccess": True,
                "publicAccessCidrs": ["0.0.0.0/0"],
            },
        }
    }
    prop = action_service.propose_eks_restrict_endpoint(
        "eks-prod", phase62_env.scan_id, idempotency_key="eks_mixed_prop_01"
    )
    assert prop["status"] == "awaiting_approval"
    assert prop["admin_cidrs"] == ["203.0.113.0/24"]

    with pytest.raises(ValueError, match="IPv4"):
        action_service.propose_eks_restrict_endpoint(
            "eks-prod",
            phase62_env.scan_id,
            admin_cidrs=["2001:db8::1/128"],
            idempotency_key="eks_mixed_bad_01",
        )


def test_eks_update_cluster_config_waits_for_async_completion(phase62_env, monkeypatch):
    monkeypatch.setattr(
        playbooks,
        "load_server_resource_policy",
        lambda: {"authorized_targets": {}, "allowed_amis": [], "admin_cidrs": ["203.0.113.0/24"]},
    )
    monkeypatch.setattr(action_service.time, "sleep", lambda _seconds: None)
    eks = phase62_env.clients["eks"]
    cluster_state = {
        "status": "ACTIVE",
        "cidrs": ["0.0.0.0/0"],
        "private": True,
        "update_status": None,
        "polls": 0,
    }
    eks.describe_cluster.side_effect = lambda name: {
        "cluster": {
            "name": name,
            "status": cluster_state["status"],
            "resourcesVpcConfig": {
                "endpointPublicAccess": True,
                "endpointPrivateAccess": cluster_state["private"],
                "publicAccessCidrs": list(cluster_state["cidrs"]),
            },
        }
    }

    def update_cfg(name, resourcesVpcConfig):
        cluster_state["status"] = "UPDATING"
        cluster_state["update_status"] = "InProgress"
        cluster_state["pending_cidrs"] = list(resourcesVpcConfig["publicAccessCidrs"])
        return {"update": {"id": "upd-async-1", "status": "InProgress", "type": "EndpointAccessUpdate"}}

    def describe_update(name, updateId):
        cluster_state["polls"] += 1
        if cluster_state["polls"] < 3:
            return {"update": {"id": updateId, "status": "InProgress", "type": "EndpointAccessUpdate"}}
        cluster_state["status"] = "ACTIVE"
        cluster_state["cidrs"] = list(cluster_state["pending_cidrs"])
        cluster_state["update_status"] = "Successful"
        return {"update": {"id": updateId, "status": "Successful", "type": "EndpointAccessUpdate"}}

    eks.update_cluster_config.side_effect = update_cfg
    eks.describe_update.side_effect = describe_update

    prop = action_service.propose_eks_restrict_endpoint(
        "eks-prod", phase62_env.scan_id, admin_cidrs=["203.0.113.10/32"], idempotency_key="eks_async_prop_01"
    )
    done = action_service.decide(prop["execution_id"], True, prop["approval_digest"], idempotency_key="eks_async_app_01")
    assert done["status"] == "complete"
    assert done["eks_update_id"] == "upd-async-1"
    assert cluster_state["polls"] >= 3
    assert cluster_state["cidrs"] == ["203.0.113.10/32"]
    assert playbooks.verify_remediation(prop["execution_id"], store=phase62_env.store)["verification_status"] == "verified_fixed"

    cluster_state["status"] = "UPDATING"
    incomplete = playbooks.verify_remediation(prop["execution_id"], store=phase62_env.store)
    assert incomplete["verification_status"] == "verification_incomplete"
    assert "UPDATING" in incomplete["message"]


def test_eks_async_update_failure_and_timeout_are_not_marked_complete(phase62_env, monkeypatch):
    monkeypatch.setattr(
        playbooks,
        "load_server_resource_policy",
        lambda: {"authorized_targets": {}, "allowed_amis": [], "admin_cidrs": ["203.0.113.0/24"]},
    )
    monkeypatch.setattr(action_service.time, "sleep", lambda _seconds: None)
    eks = phase62_env.clients["eks"]
    cluster_state = {"status": "ACTIVE", "cidrs": ["0.0.0.0/0"], "private": True}
    eks.describe_cluster.side_effect = lambda name: {
        "cluster": {
            "name": name,
            "status": cluster_state["status"],
            "resourcesVpcConfig": {
                "endpointPublicAccess": True,
                "endpointPrivateAccess": cluster_state["private"],
                "publicAccessCidrs": list(cluster_state["cidrs"]),
            },
        }
    }

    def start_update(name, resourcesVpcConfig):
        cluster_state["status"] = "UPDATING"
        return {"update": {"id": "upd-fail-1", "status": "InProgress", "type": "EndpointAccessUpdate"}}

    eks.update_cluster_config.side_effect = start_update
    eks.describe_update.side_effect = lambda name, updateId: {
        "update": {"id": updateId, "status": "Failed", "type": "EndpointAccessUpdate"}
    }

    prop = action_service.propose_eks_restrict_endpoint(
        "eks-prod", phase62_env.scan_id, admin_cidrs=["203.0.113.10/32"], idempotency_key="eks_fail_prop_01"
    )
    failed = action_service.decide(prop["execution_id"], True, prop["approval_digest"], idempotency_key="eks_fail_app_01")
    assert failed["status"] == "failed"
    assert "failed" in failed["error"]
    assert phase62_env.store.has_active_lock(prop["execution_id"]) is True

    cluster_state["status"] = "ACTIVE"
    cluster_state["cidrs"] = ["0.0.0.0/0"]
    monkeypatch.setattr(action_service, "EKS_UPDATE_TIMEOUT_SECONDS", 0)
    eks.describe_update.side_effect = lambda name, updateId: {
        "update": {"id": updateId, "status": "InProgress", "type": "EndpointAccessUpdate"}
    }
    timeout_prop = action_service.propose_eks_restrict_endpoint(
        "eks-timeout", phase62_env.scan_id, admin_cidrs=["203.0.113.10/32"], idempotency_key="eks_timeout_prop_01"
    )
    timed_out = action_service.decide(
        timeout_prop["execution_id"], True, timeout_prop["approval_digest"], idempotency_key="eks_timeout_app_01"
    )
    assert timed_out["status"] == "uncertain"
    assert timed_out["eks_update_id"] == "upd-fail-1"
    evidence = reconciliation.inspect_action(timeout_prop["execution_id"])
    assert evidence["cluster_status"] == "UPDATING"
    assert evidence["eks_update_status"] == "InProgress"
    assert evidence["endpoint_private_access"] is True


# ---------------------------------------------------------------------------
# 5. IAM password policy enforcement playbook
# ---------------------------------------------------------------------------

def test_iam_enforce_password_policy_lifecycle_and_drift(phase62_env):
    iam = phase62_env.clients["iam"]
    pw_state = {"policy": None}

    def get_pw():
        if pw_state["policy"] is None:
            raise _denied("NoSuchEntity", "GetAccountPasswordPolicy")
        return {"PasswordPolicy": dict(pw_state["policy"])}

    def update_pw(**kwargs):
        pw_state["policy"] = dict(kwargs)
        return {}

    iam.get_account_password_policy.side_effect = get_pw
    iam.update_account_password_policy.side_effect = update_pw

    prop = action_service.propose_iam_password_policy(phase62_env.scan_id, idempotency_key="iampw_prop_01")
    assert prop["status"] == "awaiting_approval"
    assert prop["target_policy"]["MinimumPasswordLength"] == 14
    assert prop["target_policy"]["RequireSymbols"] is True

    done = action_service.decide(prop["execution_id"], True, prop["approval_digest"], idempotency_key="iampw_app_01")
    assert done["status"] == "complete"
    assert playbooks.verify_remediation(prop["execution_id"], store=phase62_env.store)["verification_status"] == "verified_fixed"

    # Already-compliant policy refuses redundant proposal
    redundant = action_service.propose_iam_password_policy(phase62_env.scan_id, idempotency_key="iampw_prop_02")
    assert redundant["status"] == "plan_failed"
    assert "already meets baseline" in redundant["error"]


# ---------------------------------------------------------------------------
# 6. Stale IAM access key deactivation playbook (secret masking + drift + reversibility)
# ---------------------------------------------------------------------------

def test_iam_deactivate_stale_key_masks_id_checks_drift_and_verifies(phase62_env):
    iam = phase62_env.clients["iam"]
    full_key = "AKIAIOSFODNN7EXAMPLE"
    old_date = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
    fresh_date = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
    key_state = {"status": "Active", "last_used": old_date}

    _paginate(iam, {
        "list_access_keys": lambda **kw: iter([{"AccessKeyMetadata": [{
            "AccessKeyId": full_key,
            "Status": key_state["status"],
            "CreateDate": old_date,
        }]}]),
    })
    iam.get_access_key_last_used.side_effect = lambda AccessKeyId: {
        "AccessKeyLastUsed": {"LastUsedDate": key_state["last_used"]}
    }

    def update_key(UserName, AccessKeyId, Status):
        assert UserName == "alice"
        assert AccessKeyId == full_key
        assert Status == "Inactive"
        key_state["status"] = "Inactive"
        return {}

    iam.update_access_key.side_effect = update_key

    # Propose via masked prefix (exactly as surfaced by security_analyzer findings)
    prop = action_service.propose_iam_deactivate_key(
        "alice/AKIAIOSFODNN...", phase62_env.scan_id, idempotency_key="iamkey_prop_01"
    )
    assert prop["status"] == "awaiting_approval"
    assert "access_key_id" not in prop
    assert full_key not in json.dumps(prop)
    assert prop["masked_key_id"] == "AKIAIOSFODNN..."

    # If the key becomes recently used before approval, execute_claimed invalidates before mutation
    key_state["last_used"] = fresh_date
    inv = action_service.decide(prop["execution_id"], True, prop["approval_digest"], idempotency_key="iamkey_app_01")
    assert inv["status"] == "invalidated"
    iam.update_access_key.assert_not_called()

    # Stale again -> propose, approve, deactivate (never delete!), and verify_remediation
    key_state["last_used"] = old_date
    prop2 = action_service.propose_iam_deactivate_key(
        "alice/AKIAIOSFODNN...", phase62_env.scan_id, idempotency_key="iamkey_prop_02"
    )
    done = action_service.decide(prop2["execution_id"], True, prop2["approval_digest"], idempotency_key="iamkey_app_02")
    assert done["status"] == "complete"
    assert key_state["status"] == "Inactive"
    iam.delete_access_key.assert_not_called()
    assert playbooks.verify_remediation(prop2["execution_id"], store=phase62_env.store)["verification_status"] == "verified_fixed"
