"""Offline tests for P1.3 workflow evidence report export, partial scans, uncertain outcomes, and redaction."""
from __future__ import annotations

from contextvars import ContextVar
from copy import deepcopy
import json
import os
from types import SimpleNamespace
from unittest.mock import Mock

from botocore.exceptions import ClientError
from fastapi.testclient import TestClient
import pytest

from services import aws_connection as aws, evidence_report, job_worker, jobs
from services.auth import password_hash
from services.jobs import Jobs

REGION = "eu-west-1"
ACCOUNT = "111111111111"
PASSWORD = "evidence-report-test-password"


@pytest.fixture(scope="module")
def operator_pw_hash():
    return password_hash(PASSWORD)


@pytest.fixture
def env(environment, monkeypatch, operator_pw_hash):
    server, factory, store, _ = environment
    monkeypatch.setattr(jobs, "active_job", ContextVar("evidence_job", default=None))
    monkeypatch.setattr(job_worker, "active_job", jobs.active_job)
    monkeypatch.setenv("ACA_OPERATOR_USERNAME", "operator")
    monkeypatch.setenv("ACA_OPERATOR_PASSWORD_HASH", operator_pw_hash)
    monkeypatch.setenv("ACA_COOKIE_SECURE", "false")
    monkeypatch.delenv("TF_STATE_BUCKET", raising=False)

    group = {
        "GroupId": "sg-workflow",
        "GroupName": "workflow-sg",
        "IpPermissions": [
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}, {"CidrIp": "10.0.0.0/8"}],
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            }
        ],
    }
    state = {"group": group, "deny_s3": False, "deny_iam_mfa": False, "lose_response": False}
    sdk = Mock()

    def paginate(operation):
        def pages(**kwargs):
            if operation == "list_buckets" and state["deny_s3"]:
                raise ClientError(
                    {"Error": {"Code": "AccessDenied", "Message": "denied from 10.99.8.7 with AKIAIOSFODNN7EXAMPLE"}},
                    operation,
                )
            values = {
                "describe_instances": {
                    "Reservations": [
                        {
                            "Instances": [
                                {
                                    "InstanceId": "i-0secret999",
                                    "InstanceType": "t3.micro",
                                    "State": {"Name": "running"},
                                    "PrivateIpAddress": "10.42.1.88",
                                    "Tags": [{"Key": "Name", "Value": "payroll-db-host"}],
                                }
                            ]
                        }
                    ]
                },
                "list_buckets": {"Buckets": [{"Name": "payroll-private-2026"}]},
                "list_users": {"Users": [{"UserName": "finance-admin", "CreateDate": "2026-12-01T00:00:00+00:00"}]},
                "describe_security_groups": {"SecurityGroups": [deepcopy(group)]},
                "describe_vpcs": {"Vpcs": []},
                "describe_subnets": {"Subnets": []},
                "describe_volumes": {"Volumes": []},
                "describe_db_instances": {"DBInstances": []},
                "describe_db_snapshots": {"DBSnapshots": []},
                "describe_db_cluster_snapshots": {"DBClusterSnapshots": []},
                "list_keys": {"Keys": []},
                "list_functions": {"Functions": []},
                "list_clusters": {"clusters": []},
                "list_secrets": {"SecretList": []},
                "list_detectors": {"DetectorIds": ["det-evidence-1"]},
                "list_mfa_devices": {"MFADevices": [{"SerialNumber": "arn:aws:iam::111111111111:mfa/finance-admin"}]},
                "list_attached_user_policies": {"AttachedPolicies": []},
                "list_user_policies": {"PolicyNames": []},
                "list_groups_for_user": {"Groups": []},
                "list_access_keys": {"AccessKeyMetadata": []},
            }
            if operation == "list_mfa_devices" and state["deny_iam_mfa"]:
                raise ClientError({"Error": {"Code": "AccessDenied", "Message": "mfa denied"}}, operation)
            return iter([values[operation]])

        return SimpleNamespace(paginate=pages)

    sdk.get_paginator.side_effect = paginate
    sdk.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    }
    sdk.get_bucket_acl.return_value = {"Grants": []}
    sdk.get_bucket_policy_status.return_value = {"PolicyStatus": {"IsPublic": False}}
    sdk.get_bucket_encryption.return_value = {
        "ServerSideEncryptionConfiguration": {
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        }
    }
    sdk.get_bucket_versioning.return_value = {"Status": "Enabled"}
    sdk.get_detector.return_value = {"Status": "ENABLED", "FindingPublishingFrequency": "SIX_HOURS"}
    sdk.get_account_password_policy.return_value = {"PasswordPolicy": {
        "MinimumPasswordLength": 14,
        "RequireSymbols": True,
        "RequireNumbers": True,
        "RequireUppercaseCharacters": True,
        "RequireLowercaseCharacters": True,
    }}
    sdk.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1}}
    sdk.describe_trails.return_value = {"trailList": [{
        "Name": "org-trail",
        "TrailARN": "arn:aws:cloudtrail:eu-west-1:111111111111:trail/org-trail",
        "IsMultiRegionTrail": True,
        "LogFileValidationEnabled": True,
        "HomeRegion": REGION,
    }]}
    sdk.get_trail_status.return_value = {"IsLogging": True}
    sdk.get_event_selectors.return_value = {"EventSelectors": [{
        "IncludeManagementEvents": True, "ReadWriteType": "All",
    }]}
    sdk.describe_security_groups.side_effect = lambda **_: {"SecurityGroups": [deepcopy(group)]}

    def revoke(GroupId, IpPermissions):
        for reviewed in IpPermissions:
            for current in group["IpPermissions"]:
                if all(current[k] == reviewed[k] for k in ("IpProtocol", "FromPort", "ToPort")):
                    for key in ("IpRanges", "Ipv6Ranges"):
                        current[key] = [src for src in current.get(key, []) if src not in reviewed.get(key, [])]
        if state["lose_response"]:
            raise TimeoutError("lost response AKIAIOSFODNN7EXAMPLE from 10.42.1.88")
        return {}

    sdk.revoke_security_group_ingress.side_effect = revoke
    session = Mock()
    session.client.return_value = sdk
    connection = aws.AWSConnection(
        ACCOUNT,
        REGION,
        f"arn:aws:iam::{ACCOUNT}:user/workflow-operator-secret",
        "aws",
        "2026-12-05T00:00:00+00:00",
        session,
        "workflow-access-secret-1234",
        "workflow-key-secret-5678",
    )
    monkeypatch.setattr(aws, "verify_connection", Mock(return_value=connection))
    monkeypatch.setattr(job_worker, "verify_connection", aws.verify_connection)
    return SimpleNamespace(
        server=server,
        factory=factory,
        store=store,
        queue=Jobs(store),
        state=state,
        sdk=sdk,
        monkeypatch=monkeypatch,
    )


def _client(env):
    return TestClient(env.factory.create_app(), headers={"Origin": "http://testserver"})


def _login(client):
    resp = client.post(
        "/auth/login",
        headers={"X-ACA-Client": "browser"},
        json={"username": "operator", "password": PASSWORD},
    )
    assert resp.status_code == 200, resp.text
    client.headers["X-CSRF-Token"] = resp.json()["csrf_token"]


def _tool(client, name, **arguments):
    resp = client.post("/tools/" + name, json=arguments)
    assert resp.status_code == 200, resp.text
    payload = resp.json()
    assert "error" not in payload, payload
    return payload


def _run_job(env, client, descriptor):
    assert descriptor["status"] == "queued", descriptor
    assert job_worker.run_once(env.queue)
    resp = client.get("/jobs/" + descriptor["job_id"])
    assert resp.status_code == 200, resp.text
    return resp.json()["result"]


def test_completed_workflow_exports_before_after_report_and_redacts_inventory(env):
    with _client(env) as client:
        assert client.get("/reports/evidence?execution_id=any").status_code == 401
        _login(client)

        before_scan = _run_job(env, client, _tool(client, "full_aws_scan", region=REGION))
        proposal = _run_job(
            env,
            client,
            _tool(
                client,
                "revoke_open_ingress_rule",
                sg_id="sg-workflow",
                port=22,
                scan_id=before_scan["scan_id"],
                region=REGION,
            ),
        )
        assert proposal["status"] == "awaiting_approval"
        apply_job = _tool(
            client,
            "agent_approve",
            execution_id=proposal["execution_id"],
            approved=True,
            approval_digest=proposal["approval_digest"],
            idempotency_key="evidence-approval-01",
        )
        applied = _run_job(env, client, apply_job)
        assert applied["status"] == "complete"

        after_scan = _run_job(env, client, _tool(client, "full_aws_scan", region=REGION))

        # HTTP JSON export
        json_resp = client.get(f"/reports/evidence?execution_id={proposal['execution_id']}&format=json")
        assert json_resp.status_code == 200, json_resp.text
        assert json_resp.headers["cache-control"] == "no-store"
        assert json_resp.headers["x-content-type-options"] == "nosniff"
        report = json_resp.json()

        assert report["schema"] == evidence_report.REPORT_SCHEMA
        assert report["aws_identity"]["account_id"] == ACCOUNT
        assert report["aws_identity"]["region"] == REGION
        assert "arn" not in report["aws_identity"]
        assert report["before_scan"]["scan_id"] == before_scan["scan_id"]
        assert report["before_scan"]["coverage_status"] == "complete"
        assert report["before_scan"]["total_findings"] == 1
        assert report["before_scan"]["check_score"]["value"] < 100
        assert report["action"]["execution_id"] == proposal["execution_id"]
        assert report["action"]["approval_digest"] == proposal["approval_digest"]
        assert report["action"]["approver"]["operator"] == "operator"
        assert report["action"]["approver"]["kind"] == "session"
        assert report["action"]["status"] == "complete"
        assert report["action"]["target_locked"] is False
        assert report["after_scan"]["scan_id"] == after_scan["scan_id"]
        assert report["after_scan"]["coverage_status"] == "complete"
        assert report["after_scan"]["total_findings"] == 0
        assert report["after_scan"]["check_score"]["value"] == 100
        assert report["comparison"]["status"] == "verified_delta"
        assert len(report["comparison"]["resolved_findings"]) == 1
        assert len(report["comparison"]["remaining_findings"]) == 0
        assert report["comparison"]["score_delta"] > 0

        # HTTP Markdown download export
        md_resp = client.get(
            f"/reports/evidence?execution_id={proposal['execution_id']}&format=markdown&download=true"
        )
        assert md_resp.status_code == 200, md_resp.text
        assert "text/markdown" in md_resp.headers["content-type"]
        assert f'attachment; filename="aca-evidence-{proposal["execution_id"]}.md"' == md_resp.headers["content-disposition"]
        markdown = md_resp.text

        # MCP /tools/export_evidence_report parity
        tool_resp = _tool(client, "export_evidence_report", execution_id=proposal["execution_id"])
        assert tool_resp["report"]["action"]["execution_id"] == proposal["execution_id"]
        assert "# Agentic Cloud Assistant — Workflow Evidence Report" in tool_resp["markdown"]

        # Verify key sections in Markdown
        for expected in (
            ACCOUNT,
            REGION,
            proposal["approval_digest"],
            "SSH_PORT_OPEN",
            "`operator` (`session`)",
            "Before-Change Scan",
            "Post-Change Rescan",
            "Before vs. After Findings Diff",
            "0.0.0.0/0",
            "::/0",
        ):
            assert expected in markdown

        # Verify sensitive unflagged inventory, private CIDRs/IPs, ARN, and credentials never appear
        combined = json.dumps(report) + "\n" + markdown
        for forbidden in (
            "i-0secret999",
            "payroll-db-host",
            "10.42.1.88",
            "10.0.0.0/8",
            "payroll-private-2026",
            "finance-admin",
            "workflow-operator-secret",
            "workflow-access-secret-1234",
            "workflow-key-secret-5678",
        ):
            assert forbidden not in combined


def test_partial_scan_omits_score_lists_unknown_areas_and_never_claims_clean(env):
    env.state["deny_s3"] = True
    env.state["deny_iam_mfa"] = True
    with _client(env) as client:
        _login(client)
        partial_scan = _run_job(env, client, _tool(client, "full_aws_scan", region=REGION))
        assert partial_scan["status"] == "partial"

        resp = client.get(f"/reports/evidence?before_scan_id={partial_scan['scan_id']}&format=json")
        assert resp.status_code == 200, resp.text
        report = resp.json()

        before = report["before_scan"]
        assert before["coverage_status"] == "partial"
        assert before["check_score"]["value"] is None
        assert "Incomplete assessment" in before["check_score"]["reason"]
        assert report["comparison"]["status"] == "incomplete_coverage"

        unknown_names = {(a["kind"], a["name"]) for a in before["unknown_areas"]}
        assert ("service", "s3") in unknown_names
        assert ("check_family", "IAM_USER_NO_MFA") in unknown_names

        md = client.get(f"/reports/evidence?before_scan_id={partial_scan['scan_id']}&format=markdown").text
        assert "Partial (incomplete) scan coverage" in md
        assert "Not scored (`null`)" in md
        assert "Unknown / Uninspected Areas" in md
        assert "AKIAIOSFODNN7EXAMPLE" not in md
        assert "10.99.8.7" not in md
        assert "finance-admin" not in md

    # Partial post-change rescan after a complete apply must never confirm remediation
    env.state["deny_s3"] = False
    env.state["deny_iam_mfa"] = False
    with _client(env) as client:
        _login(client)
        clean_before = _run_job(env, client, _tool(client, "full_aws_scan", region=REGION))
        proposal = _run_job(
            env,
            client,
            _tool(
                client,
                "revoke_open_ingress_rule",
                sg_id="sg-workflow",
                port=22,
                scan_id=clean_before["scan_id"],
                region=REGION,
            ),
        )
        _run_job(
            env,
            client,
            _tool(
                client,
                "agent_approve",
                execution_id=proposal["execution_id"],
                approved=True,
                approval_digest=proposal["approval_digest"],
                idempotency_key="evidence-partial-after",
            ),
        )
        env.state["deny_s3"] = True
        partial_after = _run_job(env, client, _tool(client, "full_aws_scan", region=REGION))
        assert partial_after["status"] == "partial"

        report = evidence_report.build_evidence_report(env.store, execution_id=proposal["execution_id"])
        assert report["comparison"]["status"] == "incomplete_coverage"
        assert report["comparison"]["score_delta"] is None
        assert "does NOT confirm remediation" in report["comparison"]["summary"]


def test_uncertain_outcome_warns_clearly_and_keeps_lock_even_with_rescan(env):
    env.state["lose_response"] = True
    with _client(env) as client:
        _login(client)
        before_scan = _run_job(env, client, _tool(client, "full_aws_scan", region=REGION))
        proposal = _run_job(
            env,
            client,
            _tool(
                client,
                "revoke_open_ingress_rule",
                sg_id="sg-workflow",
                port=22,
                scan_id=before_scan["scan_id"],
                region=REGION,
            ),
        )
        apply_job = _tool(
            client,
            "agent_approve",
            execution_id=proposal["execution_id"],
            approved=True,
            approval_digest=proposal["approval_digest"],
            idempotency_key="evidence-uncertain-01",
        )
        uncertain = _run_job(env, client, apply_job)
        assert uncertain["status"] == "uncertain"

        # A follow-up rescan sees 0 findings, yet the execution remains uncertain and locked.
        rescan = _run_job(env, client, _tool(client, "full_aws_scan", region=REGION))
        assert rescan["status"] == "complete"

        report = evidence_report.build_evidence_report(env.store, execution_id=proposal["execution_id"])
        md = evidence_report.render_markdown_report(report)

        assert report["action"]["status"] == "uncertain"
        assert report["action"]["target_locked"] is True
        assert report["after_scan"]["scan_id"] == rescan["scan_id"]
        assert report["comparison"]["status"] == "uncertain_outcome"
        assert "UNCERTAIN" in report["action"]["outcome_statement"]
        assert "Automatic retry is blocked" in report["action"]["outcome_statement"]
        assert "remediation is NOT confirmed" in report["comparison"]["summary"]
        assert "do NOT prove the original operation terminated cleanly" in report["comparison"]["summary"]
        assert "Target Lock Held:** `yes`" in md
        assert "AKIAIOSFODNN7EXAMPLE" not in md
        assert "10.42.1.88" not in md


def test_rejected_action_legacy_scan_and_error_responses(env):
    with _client(env) as client:
        _login(client)
        before_scan = _run_job(env, client, _tool(client, "full_aws_scan", region=REGION))
        proposal = _run_job(
            env,
            client,
            _tool(
                client,
                "revoke_open_ingress_rule",
                sg_id="sg-workflow",
                port=22,
                scan_id=before_scan["scan_id"],
                region=REGION,
            ),
        )
        rejected = _tool(
            client,
            "agent_approve",
            execution_id=proposal["execution_id"],
            approved=False,
            idempotency_key="evidence-reject-01",
        )
        assert rejected["status"] == "rejected"

        # A subsequent scan should NOT be auto-attached as a post-change rescan for a rejected action.
        _run_job(env, client, _tool(client, "full_aws_scan", region=REGION))
        report = evidence_report.build_evidence_report(env.store, execution_id=proposal["execution_id"])
        assert report["action"]["status"] == "rejected"
        assert report["action"]["approver"] is None
        assert report["action"]["rejector"]["operator"] == "operator"
        assert report["after_scan"] is None
        assert report["comparison"]["status"] == "no_mutation"

        # Error cases over HTTP
        assert client.get("/reports/evidence").status_code == 400
        assert client.get("/reports/evidence?execution_id=does-not-exist").status_code == 404
        assert client.get(f"/reports/evidence?execution_id={proposal['execution_id']}&format=pdf").status_code == 400

    # Legacy scan row lacking findings/health_score degrades honestly without claiming 0 findings
    legacy_id = "scan_legacy_v4"
    with env.store._connection() as conn:
        conn.execute(
            "INSERT INTO scans VALUES (?, ?)",
            (
                legacy_id,
                json.dumps(
                    {
                        "scan_id": legacy_id,
                        "aws_identity": {"account_id": ACCOUNT, "region": REGION, "partition": "aws"},
                        "coverage": {"status": "complete", "services": {}, "rules": {}},
                        "service_statuses": {"ec2": "ok"},
                    }
                ),
            ),
        )
        conn.commit()
    legacy_report = evidence_report.build_evidence_report(env.store, before_scan_id=legacy_id)
    assert legacy_report["before_scan"]["findings_recorded"] is False
    assert legacy_report["before_scan"]["total_findings"] is None
    assert legacy_report["before_scan"]["check_score"]["value"] is None
    assert "not persisted on this legacy scan record" in evidence_report.render_markdown_report(legacy_report)

    # Cross-account scan mismatch is rejected
    other_scan_id = env.store.record_scan(
        {"account_id": "222222222222", "region": REGION, "partition": "aws"},
        {"ec2": {"status": "ok", "instances": []}},
    )
    with pytest.raises(ValueError, match="does not match"):
        evidence_report.build_evidence_report(
            env.store, execution_id=proposal["execution_id"], after_scan_id=other_scan_id
        )


def test_redaction_and_cli_private_file_output(env, tmp_path):
    raw = (
        "Public 0.0.0.0/0 and ::/0 vs private 10.0.0.0/8, 192.168.1.50, 172.16.5.4, "
        "100.64.1.9, fd12:3456:789a::1. Key AKIAIOSFODNN7EXAMPLE, "
        "Bearer secretTokenValue123, https://admin:superpass@db.internal/app, "
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyMaterialValueHere user@host, "
        "private_key_pem = \"secret-value\" and "
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
    )
    scrubbed = evidence_report.redact_sensitive_text(raw)
    assert "0.0.0.0/0" in scrubbed
    assert "::/0" in scrubbed
    assert "[redacted-private-cidr]" in scrubbed
    assert "[redacted-private-ip]" in scrubbed
    for secret in (
        "10.0.0.0/8",
        "192.168.1.50",
        "172.16.5.4",
        "100.64.1.9",
        "fd12:3456:789a::1",
        "AKIAIOSFODNN7EXAMPLE",
        "secretTokenValue123",
        "superpass",
        "AAAAC3NzaC1lZDI1NTE5",
        "MIIEowIBAAKCAQEA",
        "secret-value",
    ):
        assert secret not in scrubbed

    # Exercise CLI export with 0600 file permissions
    env.store.append(
        {
            "execution_id": "exec_cli_test",
            "status": "complete",
            "action_type": "terraform_apply",
            "description": "Create private bucket",
            "approval_digest": "a" * 64,
            "aws_identity": {"account_id": ACCOUNT, "region": REGION, "partition": "aws"},
            "timestamp": "2026-12-05T01:00:00+00:00",
            "approved_at": "2026-12-05T01:01:00+00:00",
            "finished_at": "2026-12-05T01:02:00+00:00",
        }
    )
    out_file = tmp_path / "evidence.md"
    rc = evidence_report.main(["--latest", "--format", "markdown", "--output", str(out_file)])
    assert rc == 0
    assert out_file.exists()
    assert out_file.stat().st_mode & 0o777 == 0o600
    text = out_file.read_text(encoding="utf-8")
    assert "exec_cli_test" in text
    assert "a" * 64 in text
