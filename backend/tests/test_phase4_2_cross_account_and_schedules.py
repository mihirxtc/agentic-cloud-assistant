"""Phase 4.2 tests: cross-account AssumeRole registry, scheduled scans & webhook notifications."""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import time
from types import SimpleNamespace
from unittest.mock import Mock

from fastapi.testclient import TestClient
import httpx
import pytest

from services import aws_connection as aws, job_worker
from services.auth import password_hash
from services.deploy_check import validate_deployment
from services.jobs import Jobs
from services.logging_config import redact_text
from services.notifications import WebhookConfig, deliver_webhook, evaluate_schedule_notifications
from services.scheduler import process_due_schedules
from services.storage import ExecutionStore

ADMIN_PW = "admin-password-123456"
USER_PW = "member-password-123456"
LOGIN_HEADERS = {"X-ACA-Client": "browser"}
TARGET_ACCOUNT = "222222222222"
READ_ROLE = f"arn:aws:iam::{TARGET_ACCOUNT}:role/aca-readonly"
WRITE_ROLE = f"arn:aws:iam::{TARGET_ACCOUNT}:role/aca-remediate"


@pytest.fixture(scope="module")
def pw_hashes():
    return {"admin": password_hash(ADMIN_PW), "user": password_hash(USER_PW)}


def _login(client: TestClient, username: str, password: str) -> dict:
    resp = client.post("/auth/login", json={"username": username, "password": password}, headers=LOGIN_HEADERS)
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_schema_v7_upgrade_backs_up_and_creates_phase4_2_tables(tmp_path):
    store = ExecutionStore(tmp_path / "data", tmp_path / "execution_log.json")
    store.data_dir.mkdir(parents=True)
    with sqlite3.connect(store.path) as db:
        db.execute("CREATE TABLE executions (execution_id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        db.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        db.execute("INSERT INTO metadata VALUES ('legacy_history_imported', 'yes')")
        db.execute("PRAGMA user_version = 7")

    store.initialize()
    backup = next((store.data_dir / "backups").glob("schema-v7-*.sqlite3"))
    assert backup.stat().st_mode & 0o777 == 0o600
    with sqlite3.connect(backup) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 7
    with sqlite3.connect(store.path) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 8
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert {"aws_accounts", "scheduled_jobs", "notification_deliveries"}.issubset(tables)


def test_cross_account_registry_crud_validation_and_rbac(environment, monkeypatch, pw_hashes):
    _, factory, store, _ = environment
    monkeypatch.setenv("ACA_OPERATOR_USERNAME", "rootadmin")
    monkeypatch.setenv("ACA_OPERATOR_PASSWORD_HASH", pw_hashes["admin"])
    monkeypatch.setenv("ACA_COOKIE_SECURE", "false")
    store.create_user("alice", "viewer", password_hash=pw_hashes["user"])
    store.create_user("bob", "operator", password_hash=pw_hashes["user"])

    with TestClient(factory.create_app(), headers={"Origin": "http://testserver"}) as admin:
        csrf = {"X-CSRF-Token": _login(admin, "rootadmin", ADMIN_PW)["csrf_token"]}
        # Mismatched role ARN account ID is rejected
        bad = admin.post(
            "/aws/accounts",
            json={
                "account_id": TARGET_ACCOUNT,
                "display_name": "Wrong ARN",
                "read_role_arn": "arn:aws:iam::999999999999:role/wrong",
            },
            headers=csrf,
        )
        assert bad.status_code == 400

        # Valid registration auto-generates external_id and returns it ONCE
        created = admin.post(
            "/aws/accounts",
            json={
                "account_id": TARGET_ACCOUNT,
                "display_name": "Sandbox Account",
                "read_role_arn": READ_ROLE,
                "write_role_arn": WRITE_ROLE,
                "default_region": "eu-west-1",
            },
            headers=csrf,
        )
        assert created.status_code == 201, created.text
        acct = created.json()
        assert acct["account_id"] == TARGET_ACCOUNT
        assert acct["write_enabled"] is True
        assert acct["external_id"] and len(acct["external_id"]) >= 16
        ext_secret = acct["external_id"]

        # Listing accounts NEVER returns external_id
        listed = admin.get("/aws/accounts").json()
        assert listed["count"] == 1
        assert "external_id" not in listed["accounts"][0]
        assert listed["accounts"][0]["external_id_configured"] is True
        assert ext_secret not in json.dumps(listed)

        # Operator creates a schedule targeting this account -> blocks deleting account while enabled
        sched = admin.post(
            "/schedules",
            json={
                "name": "Sandbox Hourly Scan",
                "operation": "full_aws_scan",
                "account_id": TARGET_ACCOUNT,
                "region": "eu-west-1",
                "interval_minutes": 60,
            },
            headers=csrf,
        )
        assert sched.status_code == 201
        sched_id = sched.json()["schedule_id"]

        # Mutating schedule operation is rejected
        assert admin.post(
            "/schedules",
            json={"name": "Bad", "operation": "run_terraform_apply_mcp", "region": "eu-west-1"},
            headers=csrf,
        ).status_code == 400

        # Cannot delete account while active schedule references it
        assert admin.delete(f"/aws/accounts/{TARGET_ACCOUNT}", headers=csrf).status_code == 409

        # Deleting schedule allows deleting account
        assert admin.delete(f"/schedules/{sched_id}", headers=csrf).status_code == 200
        assert admin.delete(f"/aws/accounts/{TARGET_ACCOUNT}", headers=csrf).status_code == 200

    # RBAC: viewer & operator cannot manage aws_accounts; viewer cannot create schedules
    with TestClient(factory.create_app(), headers={"Origin": "http://testserver"}) as viewer:
        v_csrf = {"X-CSRF-Token": _login(viewer, "alice", USER_PW)["csrf_token"]}
        assert viewer.get("/aws/accounts").status_code == 200
        assert viewer.get("/schedules").status_code == 200
        assert viewer.post(
            "/aws/accounts",
            json={"account_id": TARGET_ACCOUNT, "display_name": "X", "read_role_arn": READ_ROLE},
            headers=v_csrf,
        ).status_code == 403
        assert viewer.post(
            "/schedules",
            json={"name": "S", "operation": "full_aws_scan", "region": "us-east-1"},
            headers=v_csrf,
        ).status_code == 403

    with TestClient(factory.create_app(), headers={"Origin": "http://testserver"}) as op:
        o_csrf = {"X-CSRF-Token": _login(op, "bob", USER_PW)["csrf_token"]}
        assert op.post(
            "/aws/accounts",
            json={"account_id": TARGET_ACCOUNT, "display_name": "X", "read_role_arn": READ_ROLE},
            headers=o_csrf,
        ).status_code == 403
        assert op.post(
            "/schedules",
            json={"name": "Op Scan", "operation": "full_aws_scan", "region": "us-east-1"},
            headers=o_csrf,
        ).status_code == 201


def test_cross_account_assume_role_separates_read_and_write_roles_and_enforces_external_id(environment, monkeypatch):
    _, _, store, _ = environment
    created = store.register_aws_account(
        TARGET_ACCOUNT,
        "Prod Target",
        READ_ROLE,
        write_role_arn=WRITE_ROLE,
        external_id="ext-id-cross-account-001",
        default_region="eu-west-1",
    )
    assert created["external_id"] == "ext-id-cross-account-001"

    assume_calls: list[dict] = []

    class FakeSTS:
        def __init__(self, creds):
            self.creds = creds

        def assume_role(self, **kwargs):
            assume_calls.append(kwargs)
            assert kwargs["ExternalId"] == "ext-id-cross-account-001"
            assert kwargs["DurationSeconds"] == 900
            role_name = kwargs["RoleArn"].split("/")[-1]
            return {
                "Credentials": {
                    "AccessKeyId": f"ASIA_{role_name}",
                    "SecretAccessKey": f"secret_{role_name}",
                    "SessionToken": f"token_{role_name}",
                }
            }

        def get_caller_identity(self):
            ak = self.creds.get("ak", "")
            if ak == "ASIA_aca-readonly":
                return {"Account": TARGET_ACCOUNT, "Arn": f"arn:aws:sts::{TARGET_ACCOUNT}:assumed-role/aca-readonly/sess"}
            if ak == "ASIA_aca-remediate":
                return {"Account": TARGET_ACCOUNT, "Arn": f"arn:aws:sts::{TARGET_ACCOUNT}:assumed-role/aca-remediate/sess"}
            return {"Account": "111111111111", "Arn": "arn:aws:iam::111111111111:role/hub-role"}

    class FakeSession:
        def __init__(self, aws_access_key_id=None, aws_secret_access_key=None, aws_session_token=None, region_name="us-east-1"):
            self.ak = aws_access_key_id or "HUB_AK"
            self.sk = aws_secret_access_key or "HUB_SK"
            self.st = aws_session_token
            self.region_name = region_name

        def get_credentials(self):
            return SimpleNamespace(
                get_frozen_credentials=lambda: SimpleNamespace(
                    access_key=self.ak, secret_key=self.sk, token=self.st
                )
            )

        def client(self, service, **kwargs):
            assert service == "sts"
            return FakeSTS({"ak": self.ak})

        def get_partition_for_region(self, region):
            return "aws"

    monkeypatch.setattr(aws.boto3, "Session", FakeSession)

    # Read access assumes read_role_arn
    read_conn = aws.verify_connection("eu-west-1", account_id=TARGET_ACCOUNT, access="read")
    assert read_conn.account_id == TARGET_ACCOUNT
    assert "aca-readonly" in read_conn.arn
    assert assume_calls[-1]["RoleArn"] == READ_ROLE

    # Write access assumes write_role_arn
    write_conn = aws.verify_connection("eu-west-1", account_id=TARGET_ACCOUNT, access="write")
    assert write_conn.account_id == TARGET_ACCOUNT
    assert "aca-remediate" in write_conn.arn
    assert assume_calls[-1]["RoleArn"] == WRITE_ROLE
    assert read_conn.cache_key != write_conn.cache_key

    # Read-only account (no write_role_arn) refuses write access
    store.update_aws_account(TARGET_ACCOUNT, write_role_arn="")
    with pytest.raises(aws.AWSIdentityError, match="read-only"):
        aws.verify_connection("eu-west-1", account_id=TARGET_ACCOUNT, access="write")

    # Disabled account refuses all access
    store.update_aws_account(TARGET_ACCOUNT, enabled=False)
    with pytest.raises(aws.AWSIdentityError, match="disabled"):
        aws.verify_connection("eu-west-1", account_id=TARGET_ACCOUNT, access="read")


def test_scheduled_scan_opt_in_deduplication_and_signed_webhook_notifications(environment, monkeypatch):
    mcp_server, _, store, _ = environment
    queue = Jobs(store)

    now = 1_700_000_000.0
    sched = store.create_schedule(
        "Hourly Security Watch",
        "full_aws_scan",
        account_id=TARGET_ACCOUNT,
        region="eu-west-1",
        interval_minutes=30,
        notify_on_new_high=True,
        run_immediately=True,
        now=now,
    )

    fake_conn = aws.AWSConnection(
        TARGET_ACCOUNT,
        "eu-west-1",
        f"arn:aws:sts::{TARGET_ACCOUNT}:assumed-role/aca-readonly/sched",
        "aws",
        "2026-12-14T20:00:00+00:00",
        Mock(),
        "fake-ak",
        "fake-sk",
        "fake-st",
    )

    # 1. Opt-in guardrail: scheduler does nothing when ACA_SCHEDULER_ENABLED is unset/false
    monkeypatch.delenv("ACA_SCHEDULER_ENABLED", raising=False)
    assert process_due_schedules(queue, now=now + 1, verifier=lambda r, **kw: fake_conn) == []

    # 2. When enabled, claims due schedule ONCE (second call claims nothing)
    monkeypatch.setenv("ACA_SCHEDULER_ENABLED", "true")
    enqueued = process_due_schedules(queue, now=now + 1, verifier=lambda r, **kw: fake_conn)
    assert len(enqueued) == 1
    assert enqueued[0]["schedule_id"] == sched["schedule_id"]
    assert process_due_schedules(queue, now=now + 2, verifier=lambda r, **kw: fake_conn) == []

    # 3. Webhook delivery with HMAC-SHA256 signature on NEW active HIGH finding only
    received_webhooks: list[dict] = []

    def webhook_handler(request: httpx.Request) -> httpx.Response:
        received_webhooks.append({
            "url": str(request.url),
            "sig": request.headers.get("x-aca-signature", ""),
            "body": request.content,
            "json": json.loads(request.content.decode("utf-8")),
        })
        return httpx.Response(200, json={"ok": True})

    mock_http = httpx.Client(transport=httpx.MockTransport(webhook_handler))
    wh_secret = "webhook-hmac-secret-xyz"
    wh_cfg = WebhookConfig(url="https://hooks.example.test/aca", format="slack", secret=wh_secret)

    scan_result = {
        "aws_identity": fake_conn.identity,
        "ec2": {"status": "ok", "instances": []},
        "s3": {"status": "ok", "buckets": []},
        "iam": {"status": "ok", "users": [], "account_summary": {"AccountMFAEnabled": 1}},
        "security_groups": {
            "status": "ok",
            "security_groups": [
                {
                    "id": "sg-public-ssh",
                    "name": "exposed",
                    "vpc_id": "vpc-1",
                    "open_to_internet": [{"protocol": "tcp", "port": 22, "to_port": 22, "sources": ["0.0.0.0/0"]}],
                }
            ],
        },
        "vpc": {"status": "ok", "vpcs": []},
        "ebs": {"status": "ok", "volumes": []},
        "rds": {"status": "ok", "instances": [], "snapshots": [], "cluster_snapshots": []},
        "cloudtrail": {"status": "ok", "trails": [{"name": "t", "is_multi_region": True, "is_logging": True}]},
        "kms": {"status": "ok", "keys": []},
        "lambda": {"status": "ok", "functions": []},
        "eks": {"status": "ok", "clusters": []},
        "secrets_manager": {"status": "ok", "secrets": []},
        "guardduty": {"status": "ok", "detectors": []},
    }

    job_record = queue.get(enqueued[0]["job_id"])
    # First run -> 1 new HIGH finding -> delivers signed Slack webhook!
    deliveries_1 = evaluate_schedule_notifications(
        store.get_schedule(sched["schedule_id"]),
        job_record,
        scan_result,
        store,
        http_client=mock_http,
        webhook_config=wh_cfg,
    )
    assert len(deliveries_1) == 1
    assert deliveries_1[0]["status"] == "delivered"
    assert deliveries_1[0]["http_status"] == 200
    assert len(received_webhooks) == 1
    expected_sig = "sha256=" + hmac.new(wh_secret.encode(), received_webhooks[0]["body"], hashlib.sha256).hexdigest()
    assert received_webhooks[0]["sig"] == expected_sig
    assert "new_high_findings" in received_webhooks[0]["json"]["text"]
    assert TARGET_ACCOUNT in received_webhooks[0]["json"]["text"]

    # Second run with the SAME HIGH finding -> deduplicated, zero new webhooks!
    deliveries_2 = evaluate_schedule_notifications(
        store.get_schedule(sched["schedule_id"]),
        job_record,
        scan_result,
        store,
        http_client=mock_http,
        webhook_config=wh_cfg,
    )
    assert deliveries_2 == []
    assert len(received_webhooks) == 1


def test_scheduled_cost_budget_and_anomaly_notifications(environment):
    _, _, store, _ = environment
    sched = store.create_schedule(
        "Daily FinOps Check",
        "estimate_costs",
        account_id=TARGET_ACCOUNT,
        region="us-east-1",
        interval_minutes=1440,
        notify_on_budget_alert=True,
        cost_anomaly_pct=25.0,
    )
    sent: list[dict] = []
    mock_http = httpx.Client(
        transport=httpx.MockTransport(lambda req: (sent.append(json.loads(req.content.decode())), httpx.Response(200))[1])
    )
    wh_cfg = WebhookConfig(url="https://hooks.example.test/finops", format="generic")
    cost_result = {
        "status": "complete",
        "aws_identity": {"account_id": TARGET_ACCOUNT, "region": "us-east-1"},
        "budgets": {
            "status": "ok",
            "budgets": [{"name": "monthly-cap", "status": "exceeded", "actual_percentage": 112.5, "forecasted_percentage": 130.0}],
        },
        "comparison": {"available": True, "percentage_change": 42.3},
    }
    deliveries = evaluate_schedule_notifications(
        sched,
        {"job_id": "job_cost_1", "aws_identity": {"account_id": TARGET_ACCOUNT, "region": "us-east-1"}},
        cost_result,
        store,
        http_client=mock_http,
        webhook_config=wh_cfg,
    )
    assert len(deliveries) == 2
    assert {e["event_type"] for e in sent} == {"budget_alert", "cost_anomaly"}
    assert len(store.list_notification_deliveries()) == 2


def test_deploy_check_and_log_redaction_cover_phase4_2(monkeypatch):
    env = {
        "ACA_ALLOWED_ORIGINS": "https://aca.example.test",
        "ACA_COOKIE_SECURE": "true",
        "ACA_MCP_TOKEN_SHA256": "a" * 64,
        "ACA_SCHEDULER_ENABLED": "true",
        "ACA_WEBHOOK_URL": "https://hooks.example.test/aca",
        "ACA_WEBHOOK_FORMAT": "slack",
        "ACA_WEBHOOK_SECRET": "wh-secret-value-12345",
        "AWS_DEFAULT_REGION": "us-east-1",
        "ACA_AWS_ACCOUNT_ID": "123456789012",
        "OLLAMA_BASE_URL": "http://localhost:11434",
        "ACA_JOB_IMAGE": "sha256:" + "b" * 64,
    }
    ok_report = validate_deployment(env, mode="production")
    assert ok_report["ok"] is True
    assert ok_report["checks"]["automation"] == "ok"

    bad_report = validate_deployment({**env, "ACA_WEBHOOK_ALLOW_INSECURE_HTTP": "true"}, mode="production")
    assert bad_report["ok"] is False
    assert any("ACA_WEBHOOK_ALLOW_INSECURE_HTTP" in e for e in bad_report["errors"])

    monkeypatch.setenv("ACA_WEBHOOK_SECRET", "wh-secret-value-12345")
    scrubbed = redact_text(
        "external_id=ext-secret-999 webhook_secret=wh-secret-value-12345 x-aca-signature=sha256=deadbeef"
    )
    assert "ext-secret-999" not in scrubbed
    assert "wh-secret-value-12345" not in scrubbed
    assert "deadbeef" not in scrubbed
