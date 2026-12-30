"""Phase 3.2 tests: deterministic remediation playbooks and target-specific post-fix verification."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

from botocore.exceptions import ClientError
import pytest

from runner.policy import validate_source
from services import action_service, aws_connection, reconciliation, remediation_playbooks as playbooks
from services.storage import ExecutionStore


ACCOUNT = "111111111111"
REGION = "eu-west-1"
IDENTITY = {
    "account_id": ACCOUNT,
    "region": REGION,
    "partition": "aws",
    "arn": f"arn:aws:iam::{ACCOUNT}:user/operator",
    "verified_at": "2026-12-09T19:00:00+00:00",
}


def _denied(code="AccessDenied"):
    return ClientError({"Error": {"Code": code, "Message": "secret aws detail"}}, "Inspect")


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
def phase32_env(tmp_path, monkeypatch):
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

    # Record a valid scan for SG proposals
    scan_id = store.record_scan(
        conn.identity,
        {
            "ec2": {"status": "ok", "instances": [], "count": 0},
            "s3": {"status": "ok", "buckets": [], "count": 0},
            "iam": {"status": "ok", "users": [], "user_count": 0, "root_mfa_enabled": True,
                    "password_policy": {"exists": True, "minimum_password_length": 14,
                                        "require_uppercase_characters": True, "require_lowercase_characters": True,
                                        "require_numbers": True, "require_symbols": True}},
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
    return SimpleNamespace(store=store, clients=clients, conn=conn, scan_id=scan_id, tmp_path=tmp_path)


# ---------------------------------------------------------------------------
# 1. Deterministic playbook rendering & runner policy compliance
# ---------------------------------------------------------------------------

def test_playbook_catalog_and_deterministic_hcl_pass_runner_policy():
    all_pb = playbooks.list_playbooks(policy={"admin_cidrs": ["203.0.113.10/32"]})
    assert len(all_pb) == 13
    assert all(pb["server_admin_cidrs_configured"] is True for pb in all_pb)

    s3_pb = playbooks.list_playbooks(rule="S3_BUCKET_PUBLIC", policy={})
    assert [pb["playbook_id"] for pb in s3_pb] == ["s3_harden_bucket"]

    # S3 hardening playbook generates policy-compliant HCL without LLM
    s3_rendered = playbooks.render_playbook(
        "s3_harden_bucket",
        resource_id="acme-prod-logs",
        region=REGION,
        identity=IDENTITY,
        policy={"authorized_targets": {"aws_s3_bucket": ["acme-prod-logs"]}},
    )
    assert s3_rendered["authorized_target_configured"] is True
    assert s3_rendered["policy_requirements"] == []
    assert "aws_s3_bucket_public_access_block" in s3_rendered["hcl"]
    assert "aws_s3_bucket_versioning" in s3_rendered["hcl"]
    assert "aws_s3_bucket_server_side_encryption_configuration" in s3_rendered["hcl"]
    validate_source(s3_rendered["hcl"], IDENTITY, policy={"authorized_targets": {"aws_s3_bucket": ["acme-prod-logs"]}})

    # Unauthorized S3 bucket still flags policy requirement (never bypasses runner policy)
    s3_unauth = playbooks.render_playbook(
        "s3_harden_bucket",
        resource_id="other-bucket",
        region=REGION,
        identity=IDENTITY,
        policy={},
    )
    assert s3_unauth["authorized_target_configured"] is False
    assert any("authorized_targets.aws_s3_bucket" in req for req in s3_unauth["policy_requirements"])

    # Private VPC replacement playbook
    vpc_rendered = playbooks.render_playbook(
        "vpc_create_private_network",
        resource_id="vpc-0123456789abcdef0",
        region=REGION,
        identity=IDENTITY,
        cidr_block="10.55.0.0/16",
        policy={},
    )
    assert "map_public_ip_on_launch = false" in vpc_rendered["hcl"]
    validate_source(vpc_rendered["hcl"], IDENTITY, policy={})

    # Restricted replacement SG Terraform playbook
    sg_tf = playbooks.render_playbook(
        "sg_create_restricted_terraform",
        vpc_id="vpc-0123456789abcdef0",
        port=22,
        admin_cidrs=["203.0.113.10/32"],
        region=REGION,
        identity=IDENTITY,
        policy={"admin_cidrs": ["203.0.113.0/24"], "authorized_targets": {"aws_vpc": ["vpc-0123456789abcdef0"]}},
    )
    assert 'cidr_blocks      = ["203.0.113.10/32"]' in sg_tf["hcl"]
    assert sg_tf["policy_requirements"] == []


def test_playbook_rejects_world_open_unapproved_cidrs_and_injection_inputs():
    with pytest.raises(ValueError, match="World-open"):
        playbooks.validate_admin_cidrs(["0.0.0.0/0"], server_policy={})

    with pytest.raises(ValueError, match="World-open"):
        playbooks.validate_admin_cidrs(["::/0"], server_policy={})

    with pytest.raises(ValueError, match="outside server-approved"):
        playbooks.validate_admin_cidrs(["198.51.100.5/32"], server_policy={"admin_cidrs": ["203.0.113.0/24"]})

    with pytest.raises(ValueError, match="No admin CIDRs"):
        playbooks.validate_admin_cidrs([], server_policy={})

    with pytest.raises(ValueError, match="valid S3 bucket name"):
        playbooks.render_playbook(
            "s3_harden_bucket",
            resource_id='bad"bucket\nresource',
            region=REGION,
            identity=IDENTITY,
            policy={},
        )

    with pytest.raises(ValueError, match="RFC1918"):
        playbooks.render_playbook(
            "vpc_create_private_network",
            region=REGION,
            identity=IDENTITY,
            cidr_block="8.8.0.0/16",
            policy={},
        )

    with pytest.raises(ValueError, match="SSH \\(22\\) or RDP \\(3389\\)"):
        playbooks.render_playbook(
            "sg_restrict_to_admin_cidrs",
            resource_id="sg-0123456789abcdef0",
            port=-1,
            admin_cidrs=["203.0.113.10/32"],
            policy={},
        )


# ---------------------------------------------------------------------------
# 2. Transactional sg_restrict proposal -> approval digest -> drift -> execute
# ---------------------------------------------------------------------------

def test_sg_restrict_proposal_approval_drift_and_execution(phase32_env, monkeypatch):
    env = phase32_env
    cfg = env.tmp_path / "runner.json"
    cfg.write_text(json.dumps({"resource_policy": {"admin_cidrs": ["203.0.113.0/24"]}}), encoding="utf-8")
    monkeypatch.setenv("ACA_RUNNER_CONFIG", str(cfg))

    sg_id = "sg-0123456789abcdef0"
    live_sg = {
        "GroupId": sg_id,
        "GroupName": "web-sg",
        "IpPermissions": [
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}, {"CidrIp": "10.0.0.0/8"}],
                "Ipv6Ranges": [],
            }
        ],
    }
    env.clients["ec2"].describe_security_groups.side_effect = lambda **kw: {"SecurityGroups": [live_sg]}

    proposal = action_service.propose_ingress_restrict(
        sg_id,
        22,
        env.scan_id,
        ["203.0.113.10/32"],
        idempotency_key="restrict-ssh-001",
        finding_id="fnd_ssh_1234",
        rule="SSH_PORT_OPEN",
    )
    assert proposal["status"] == "awaiting_approval"
    assert proposal["action_type"] == "sg_restrict"
    assert proposal["finding_id"] == "fnd_ssh_1234"
    assert proposal["resource_id"] == sg_id
    assert proposal["rule"] == "SSH_PORT_OPEN"
    assert proposal["playbook_id"] == "sg_restrict_to_admin_cidrs"
    assert "authorize_permissions" not in proposal  # hidden from action_view; visible in plan_output
    plan_json = json.loads(proposal["plan_output"])
    assert plan_json["revoke_permissions"] == [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    assert plan_json["authorize_permissions"] == [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "203.0.113.10/32"}]}]

    # Wrong approval digest is rejected
    with pytest.raises(ValueError):
        action_service.decide(proposal["execution_id"], True, "bad-digest", "decide-bad-01")

    # Approve and execute once (in-thread via active_job sentinel)
    from services.jobs import active_job
    token = active_job.set(lambda stage, eid=None: None)
    try:
        completed = action_service.decide(
            proposal["execution_id"],
            True,
            proposal["approval_digest"],
            "decide-ok-01",
        )
    finally:
        active_job.reset(token)

    assert completed["status"] == "complete"
    env.clients["ec2"].revoke_security_group_ingress.assert_called_once_with(
        GroupId=sg_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
    )
    env.clients["ec2"].authorize_security_group_ingress.assert_called_once_with(
        GroupId=sg_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "203.0.113.10/32"}]}],
    )
    assert not env.store.has_active_lock(proposal["execution_id"])


def test_sg_restrict_drift_invalidates_and_partial_failure_locks_for_reconciliation(phase32_env, monkeypatch):
    env = phase32_env
    cfg = env.tmp_path / "runner.json"
    cfg.write_text(json.dumps({"resource_policy": {"admin_cidrs": ["203.0.113.0/24"]}}), encoding="utf-8")
    monkeypatch.setenv("ACA_RUNNER_CONFIG", str(cfg))

    sg_id = "sg-0abcdef1234567890"
    live_sg = {
        "GroupId": sg_id,
        "GroupName": "app-sg",
        "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []}
        ],
    }
    env.clients["ec2"].describe_security_groups.side_effect = lambda **kw: {"SecurityGroups": [live_sg]}

    # 1. Drift before approval invalidates without mutation
    p1 = action_service.propose_ingress_restrict(sg_id, 22, env.scan_id, ["203.0.113.10/32"], idempotency_key="drift-case-1")
    live_sg["IpPermissions"][0]["ToPort"] = 25  # drifted!
    from services.jobs import active_job
    tok = active_job.set(lambda stage, eid=None: None)
    try:
        res1 = action_service.decide(p1["execution_id"], True, p1["approval_digest"], "drift-approve-1")
    finally:
        active_job.reset(tok)
    assert res1["status"] == "invalidated"
    env.clients["ec2"].revoke_security_group_ingress.assert_not_called()
    assert not env.store.has_active_lock(p1["execution_id"])

    # 2. Failure during authorize after revoke leaves execution uncertain + locked + inspectable
    live_sg["IpPermissions"][0]["ToPort"] = 22
    p2 = action_service.propose_ingress_restrict(sg_id, 22, env.scan_id, ["203.0.113.10/32"], idempotency_key="uncertain-case-2")
    env.clients["ec2"].authorize_security_group_ingress.side_effect = RuntimeError("timeout after revoke")
    tok = active_job.set(lambda stage, eid=None: None)
    try:
        res2 = action_service.decide(p2["execution_id"], True, p2["approval_digest"], "uncertain-approve-2")
    finally:
        active_job.reset(tok)
    assert res2["status"] == "uncertain"
    assert env.store.has_active_lock(p2["execution_id"])

    evidence = reconciliation.inspect_action(p2["execution_id"])
    assert evidence["recoverable"] is False
    assert "authorize_permissions" in evidence
    assert "reviewed_permissions" in evidence


# ---------------------------------------------------------------------------
# 3. Target-specific post-fix verification (verified_fixed / still_vulnerable / incomplete)
# ---------------------------------------------------------------------------

def test_verify_remediation_sg_s3_and_expanded_rules(phase32_env):
    env = phase32_env
    sg_id = "sg-0123456789abcdef0"

    # Seed a completed SG execution linked to SSH_PORT_OPEN
    env.store.append({
        "execution_id": "exec-sg-1",
        "status": "complete",
        "action_type": "sg_restrict",
        "sg_id": sg_id,
        "port": 22,
        "finding_id": "fnd_sg_ssh",
        "resource_id": sg_id,
        "resource_type": "EC2_SECURITY_GROUP",
        "rule": "SSH_PORT_OPEN",
        "aws_identity": IDENTITY,
    })

    # Fixed (only private admin CIDR remains)
    env.clients["ec2"].describe_security_groups.return_value = {
        "SecurityGroups": [{
            "GroupId": sg_id,
            "GroupName": "web",
            "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "203.0.113.10/32"}], "Ipv6Ranges": []}],
        }]
    }
    fixed = playbooks.verify_remediation("exec-sg-1", store=env.store)
    assert fixed["verification_status"] == "verified_fixed"
    assert fixed["remaining_findings"] == []
    assert env.store.get("exec-sg-1")["verification"]["verification_status"] == "verified_fixed"

    # Still vulnerable (0.0.0.0/0 still present)
    env.clients["ec2"].describe_security_groups.return_value = {
        "SecurityGroups": [{
            "GroupId": sg_id,
            "GroupName": "web",
            "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []}],
        }]
    }
    vuln = playbooks.verify_remediation("exec-sg-1", store=env.store)
    assert vuln["verification_status"] == "still_vulnerable"
    assert len(vuln["remaining_findings"]) == 1

    # AccessDenied -> verification_incomplete (never false-clean)
    env.clients["ec2"].describe_security_groups.side_effect = _denied()
    incomplete = playbooks.verify_remediation("exec-sg-1", store=env.store)
    assert incomplete["verification_status"] == "verification_incomplete"
    assert "secret aws detail" not in json.dumps(incomplete)

    # S3_BUCKET_PUBLIC: fixed, still_vulnerable, and partial AccessDenied -> verification_incomplete
    env.store.append({
        "execution_id": "exec-s3-1",
        "status": "complete",
        "action_type": "terraform_apply",
        "finding_id": "fnd_s3_pub",
        "resource_id": "acme-bucket",
        "resource_type": "S3_BUCKET",
        "rule": "S3_BUCKET_PUBLIC",
        "aws_identity": IDENTITY,
    })
    env.clients["s3control"].get_public_access_block.return_value = {"PublicAccessBlockConfiguration": {}}
    env.clients["s3"].get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    }
    env.clients["s3"].get_bucket_acl.return_value = {"Grants": []}
    env.clients["s3"].get_bucket_policy_status.side_effect = _denied("NoSuchBucketPolicy")
    assert playbooks.verify_remediation("exec-s3-1", store=env.store)["verification_status"] == "verified_fixed"

    # Denied policy status with BPA off -> verification_incomplete (never false-clean)
    env.clients["s3"].get_public_access_block.side_effect = _denied("NoSuchPublicAccessBlockConfiguration")
    env.clients["s3"].get_bucket_policy_status.side_effect = _denied("AccessDenied")
    assert playbooks.verify_remediation("exec-s3-1", store=env.store)["verification_status"] == "verification_incomplete"

    # EBS volume encrypted vs unencrypted
    env.store.append({
        "execution_id": "exec-ebs-1",
        "status": "complete",
        "action_type": "terraform_apply",
        "resource_id": "vol-123",
        "resource_type": "EBS_VOLUME",
        "rule": "EBS_VOLUME_UNENCRYPTED",
        "aws_identity": IDENTITY,
    })
    env.clients["ec2"].describe_volumes.return_value = {"Volumes": [{"VolumeId": "vol-123", "Encrypted": True}]}
    assert playbooks.verify_remediation("exec-ebs-1", store=env.store)["verification_status"] == "verified_fixed"
    env.clients["ec2"].describe_volumes.return_value = {"Volumes": [{"VolumeId": "vol-123", "Encrypted": False}]}
    assert playbooks.verify_remediation("exec-ebs-1", store=env.store)["verification_status"] == "still_vulnerable"

    # RDS public instance
    env.store.append({
        "execution_id": "exec-rds-1",
        "status": "complete",
        "action_type": "terraform_apply",
        "resource_id": "prod-db",
        "resource_type": "RDS_INSTANCE",
        "rule": "RDS_INSTANCE_PUBLIC",
        "aws_identity": IDENTITY,
    })
    env.clients["rds"].describe_db_instances.return_value = {"DBInstances": [{"DBInstanceIdentifier": "prod-db", "PubliclyAccessible": False}]}
    assert playbooks.verify_remediation("exec-rds-1", store=env.store)["verification_status"] == "verified_fixed"


def test_verify_remediation_refuses_uncertain_or_unlinked_executions(phase32_env):
    env = phase32_env
    env.store.append({
        "execution_id": "exec-uncertain",
        "status": "uncertain",
        "action_type": "sg_revoke",
        "sg_id": "sg-0123456789abcdef0",
        "port": 22,
        "rule": "SSH_PORT_OPEN",
        "resource_id": "sg-0123456789abcdef0",
        "aws_identity": IDENTITY,
    })
    res = playbooks.verify_remediation("exec-uncertain", store=env.store)
    assert res["verification_status"] == "verification_incomplete"
    env.clients["ec2"].describe_security_groups.assert_not_called()

    env.store.append({
        "execution_id": "exec-unlinked",
        "status": "complete",
        "action_type": "terraform_apply",
        "aws_identity": IDENTITY,
    })
    res_unlinked = playbooks.verify_remediation("exec-unlinked", store=env.store)
    assert res_unlinked["verification_status"] == "verification_incomplete"


# ---------------------------------------------------------------------------
# 4. MCP tool integration: agent_run auto-playbook & propose_remediation_playbook
# ---------------------------------------------------------------------------

def test_agent_run_uses_deterministic_s3_playbook_when_authorized_without_llm(phase32_env, monkeypatch):
    import mcp_server as server

    env = phase32_env
    cfg = env.tmp_path / "runner.json"
    cfg.write_text(
        json.dumps({"resource_policy": {"authorized_targets": {"aws_s3_bucket": ["public-demo-bucket"]}}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("ACA_RUNNER_CONFIG", str(cfg))
    monkeypatch.setattr(server, "get_connection", lambda region="": env.conn)
    monkeypatch.setattr(server, "get_execution_store", lambda: env.store)
    monkeypatch.setattr(server, "_collect_scan", lambda region="": {
        "scan_id": env.scan_id,
        "aws_identity": IDENTITY,
        "ec2": {"status": "ok", "instances": [], "count": 0},
        "s3": {"status": "ok", "buckets": [{"name": "public-demo-bucket", "is_public": True}], "count": 1},
        "iam": {"status": "ok", "users": [], "user_count": 0, "root_mfa_enabled": True,
                "password_policy": {"exists": True, "minimum_password_length": 14,
                                    "require_uppercase_characters": True, "require_lowercase_characters": True,
                                    "require_numbers": True, "require_symbols": True}},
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
    })

    llm_spy = AsyncMock(side_effect=AssertionError("LLM must not be called when deterministic playbook applies"))
    monkeypatch.setattr(server, "generate_terraform", llm_spy)

    captured = {}

    def fake_propose(hcl, description="", idempotency_key="", scan_id="", **kwargs):
        captured.update(hcl=hcl, description=description, scan_id=scan_id, **kwargs)
        return {"status": "awaiting_approval", "execution_id": "exec-pb-1", "approval_digest": "dig-pb-1"}

    monkeypatch.setattr(server, "propose_terraform", fake_propose)

    from services.jobs import active_job
    tok = active_job.set(lambda stage, eid=None: None)
    try:
        result = asyncio.run(server.agent_run(region=REGION))
    finally:
        active_job.reset(tok)

    llm_spy.assert_not_called()
    assert result["status"] == "awaiting_approval"
    assert result["playbook_id"] == "s3_harden_bucket"
    assert captured["playbook_id"] == "s3_harden_bucket"
    assert captured["rule"] == "S3_BUCKET_PUBLIC"
    assert captured["resource_id"] == "public-demo-bucket"
    assert captured["finding_id"].startswith("fnd_")
    assert "aws_s3_bucket_public_access_block" in captured["hcl"]


def test_propose_remediation_playbook_and_verify_remediation_mcp_tools(phase32_env, monkeypatch):
    import mcp_server as server

    env = phase32_env
    cfg = env.tmp_path / "runner.json"
    cfg.write_text(json.dumps({"resource_policy": {"admin_cidrs": ["203.0.113.0/24"]}}), encoding="utf-8")
    monkeypatch.setenv("ACA_RUNNER_CONFIG", str(cfg))
    monkeypatch.setattr(server, "get_connection", lambda region="": env.conn)
    monkeypatch.setattr(server, "get_execution_store", lambda: env.store)

    sg_id = "sg-0123456789abcdef0"
    env.clients["ec2"].describe_security_groups.return_value = {
        "SecurityGroups": [{
            "GroupId": sg_id,
            "GroupName": "ssh-sg",
            "IpPermissions": [
                {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []}
            ],
        }]
    }

    pb_list = server.list_remediation_playbooks(rule="SSH_PORT_OPEN")
    assert pb_list["count"] == 3

    from services.jobs import active_job
    tok = active_job.set(lambda stage, eid=None: None)
    try:
        proposal = asyncio.run(server.propose_remediation_playbook(
            playbook_id="sg_restrict_to_admin_cidrs",
            resource_id=sg_id,
            scan_id=env.scan_id,
            finding_id="fnd_mcp_ssh",
            rule="SSH_PORT_OPEN",
            port=22,
            admin_cidrs=["203.0.113.42/32"],
            region=REGION,
            idempotency_key="pb-mcp-restrict-1",
        ))
        assert proposal["status"] == "awaiting_approval"
        assert proposal["playbook_id"] == "sg_restrict_to_admin_cidrs"
        assert proposal["finding_id"] == "fnd_mcp_ssh"

        # Approve and apply
        applied = server.agent_approve(
            proposal["execution_id"],
            True,
            aws_region=REGION,
            approval_digest=proposal["approval_digest"],
            idempotency_key="pb-mcp-approve-1",
        )
        assert applied["status"] == "complete"

        # Update mock SG state to restricted CIDR only, then run verify_remediation tool
        env.clients["ec2"].describe_security_groups.return_value = {
            "SecurityGroups": [{
                "GroupId": sg_id,
                "GroupName": "ssh-sg",
                "IpPermissions": [
                    {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "203.0.113.42/32"}], "Ipv6Ranges": []}
                ],
            }]
        }
        verified = server.verify_remediation(proposal["execution_id"], aws_region=REGION)
        assert verified["verification_status"] == "verified_fixed"
        assert verified["finding_id"] == "fnd_mcp_ssh"
        assert verified["resource_id"] == sg_id
        assert verified["rule"] == "SSH_PORT_OPEN"
    finally:
        active_job.reset(tok)


def test_verify_remediation_iam_rds_snapshot_cloudtrail_and_default_vpc(phase32_env):
    env = phase32_env

    # IAM root MFA
    env.store.append({
        "execution_id": "exec-root-mfa",
        "status": "complete",
        "action_type": "terraform_apply",
        "resource_id": f"root:{ACCOUNT}",
        "rule": "IAM_ROOT_NO_MFA",
        "aws_identity": IDENTITY,
    })
    env.clients["iam"].get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1}}
    assert playbooks.verify_remediation("exec-root-mfa", store=env.store)["verification_status"] == "verified_fixed"

    # IAM password policy weak -> fixed
    env.store.append({
        "execution_id": "exec-pw-policy",
        "status": "complete",
        "action_type": "terraform_apply",
        "resource_id": f"account:{ACCOUNT}",
        "rule": "IAM_PASSWORD_POLICY_WEAK",
        "aws_identity": IDENTITY,
    })
    env.clients["iam"].get_account_password_policy.return_value = {
        "PasswordPolicy": {
            "MinimumPasswordLength": 14,
            "RequireSymbols": True,
            "RequireNumbers": True,
            "RequireUppercaseCharacters": True,
            "RequireLowercaseCharacters": True,
        }
    }
    assert playbooks.verify_remediation("exec-pw-policy", store=env.store)["verification_status"] == "verified_fixed"

    # RDS manual snapshot unshared
    env.store.append({
        "execution_id": "exec-rds-snap",
        "status": "complete",
        "action_type": "terraform_apply",
        "resource_id": "snap-prod-01",
        "rule": "RDS_SNAPSHOT_PUBLIC",
        "aws_identity": IDENTITY,
    })
    env.clients["rds"].describe_db_snapshot_attributes.return_value = {
        "DBSnapshotAttributesResult": {"DBSnapshotAttributes": [{"AttributeName": "restore", "AttributeValues": []}]}
    }
    assert playbooks.verify_remediation("exec-rds-snap", store=env.store)["verification_status"] == "verified_fixed"

    # CloudTrail active multi-region trail
    env.store.append({
        "execution_id": "exec-ct",
        "status": "complete",
        "action_type": "terraform_apply",
        "resource_id": f"account:{ACCOUNT}",
        "rule": "CLOUDTRAIL_NOT_MULTI_REGION",
        "aws_identity": IDENTITY,
    })
    env.clients["cloudtrail"].describe_trails.return_value = {
        "trailList": [{"Name": "org-trail", "TrailARN": "arn:aws:cloudtrail:eu-west-1:111111111111:trail/org", "IsMultiRegionTrail": True}]
    }
    env.clients["cloudtrail"].get_trail_status.return_value = {"IsLogging": True}
    env.clients["cloudtrail"].get_event_selectors.return_value = {
        "EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "All"}]
    }
    assert playbooks.verify_remediation("exec-ct", store=env.store)["verification_status"] == "verified_fixed"

    # Default VPC deleted -> verified_fixed
    env.store.append({
        "execution_id": "exec-vpc",
        "status": "complete",
        "action_type": "terraform_apply",
        "resource_id": "vpc-default01",
        "rule": "DEFAULT_VPC_IN_USE",
        "aws_identity": IDENTITY,
    })
    env.clients["ec2"].describe_vpcs.side_effect = _denied("InvalidVpcID.NotFound")
    assert playbooks.verify_remediation("exec-vpc", store=env.store)["verification_status"] == "verified_fixed"

