"""Offline tests for P1.2 deployment config validation, alerts, and proxy/compose hardening."""
from __future__ import annotations

import json
import os
from pathlib import Path
import time

from fastapi.testclient import TestClient
import pytest

from services import alerts, deploy_check, runner_client
from services.auth import password_hash
from services.jobs import Jobs

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNNER_EXAMPLE_CFG = REPO_ROOT / "backend" / "runner" / "config.example.json"
DIGEST = "sha256:" + "a" * 64


@pytest.fixture(scope="module")
def sample_pw_hash():
    return password_hash("deploy-check-test-password")


def _prod_env(pw_hash: str) -> dict[str, str]:
    return {
        "ACA_OPERATOR_USERNAME": "operator",
        "ACA_OPERATOR_PASSWORD_HASH": pw_hash,
        "ACA_ALLOWED_ORIGINS": "https://aca.example.com",
        "ACA_COOKIE_SECURE": "true",
        "ACA_SESSION_SECONDS": "28800",
        "DEBUG": "false",
        "AWS_DEFAULT_REGION": "eu-west-1",
        "ACA_AWS_ACCOUNT_ID": "123456789012",
        "GROQ_API_KEY": "gsk_super_secret_test_value_12345",
        "ACA_RUNNER_URL": "http://terraform-runner:8090",
        "ACA_JOB_IMAGE": DIGEST,
        "ACA_JOB_RETENTION_DAYS": "7",
        "ACA_MAX_STORED_JOBS": "200",
    }


def test_deploy_check_passes_valid_production_and_omits_secrets(sample_pw_hash):
    env = _prod_env(sample_pw_hash)
    report = deploy_check.validate_deployment(env, runner_config_path=RUNNER_EXAMPLE_CFG, mode="production")
    assert report["ok"] is True, report
    assert report["errors"] == []
    assert "groq" in report["providers_configured"]
    serialized = json.dumps(report)
    assert "gsk_super_secret_test_value_12345" not in serialized
    assert sample_pw_hash not in serialized


def test_deploy_check_rejects_production_misconfigurations(sample_pw_hash, tmp_path):
    env = _prod_env(sample_pw_hash)
    env.update({
        "ACA_COOKIE_SECURE": "false",
        "ACA_ALLOWED_ORIGINS": "http://aca.example.com",
        "DEBUG": "true",
        "ACA_AWS_ACCOUNT_ID": "",
        "GROQ_API_KEY": "your_groq_api_key_here",
        "ACA_RUNNER_URL": "http://remote-runner.example.com:8090",
        "ACA_JOB_IMAGE": "aca-terraform-job:latest",
        "TF_STATE_BUCKET": "my-tf-state-bucket",
        "TF_STATE_REGION": "eu-west-1",
        "ACA_JOB_RETENTION_DAYS": "0",
    })
    report = deploy_check.validate_deployment(env, runner_config_path=RUNNER_EXAMPLE_CFG, mode="production")
    assert report["ok"] is False
    joined = "\n".join(report["errors"])
    assert "ACA_COOKIE_SECURE" in joined
    assert "https://" in joined
    assert "DEBUG" in joined
    assert "ACA_AWS_ACCOUNT_ID" in joined
    assert "LLM provider" in joined
    assert "Remote ACA_RUNNER_URL" in joined
    assert "sha256" in joined
    assert "state_backend" in joined
    assert "ACA_JOB_RETENTION_DAYS" in joined

    # Runtime token permission check rejects world/group-readable token files.
    token_file = tmp_path / "token"
    token_file.write_text("a" * 64)
    os.chmod(token_file, 0o644)
    rt_env = {**_prod_env(sample_pw_hash), "ACA_RUNNER_TOKEN_FILE": str(token_file)}
    rt_report = deploy_check.validate_deployment(
        rt_env, runner_config_path=RUNNER_EXAMPLE_CFG, mode="production", check_runtime=True
    )
    assert rt_report["ok"] is False
    assert any("permissions" in e for e in rt_report["errors"])

    os.chmod(token_file, 0o400)
    ok_rt = deploy_check.validate_deployment(
        rt_env, runner_config_path=RUNNER_EXAMPLE_CFG, mode="production", check_runtime=True
    )
    assert ok_rt["ok"] is True, ok_rt


def test_deploy_check_state_backend_parity_and_local_mode(sample_pw_hash, tmp_path, capsys):
    cfg = tmp_path / "runner.json"
    cfg.write_text(json.dumps({
        "resource_policy": {"authorized_targets": {}, "allowed_amis": [], "admin_cidrs": []},
        "state_backend": {"bucket": "aca-tf-state-1234", "region": "eu-west-1"},
    }))
    env = {
        **_prod_env(sample_pw_hash),
        "TF_STATE_BUCKET": "aca-tf-state-1234",
        "TF_STATE_REGION": "eu-west-1",
    }
    assert deploy_check.validate_deployment(env, runner_config_path=cfg, mode="production")["ok"] is True

    # Local mode permits localhost HTTP + unset account pin with a warning.
    local_env = {
        "ACA_OPERATOR_USERNAME": "operator",
        "ACA_OPERATOR_PASSWORD_HASH": sample_pw_hash,
        "ACA_ALLOWED_ORIGINS": "http://localhost:5173",
        "ACA_COOKIE_SECURE": "false",
        "AWS_DEFAULT_REGION": "eu-west-1",
        "OLLAMA_BASE_URL": "http://localhost:11434",
    }
    local_rep = deploy_check.validate_deployment(local_env, runner_config_path=RUNNER_EXAMPLE_CFG, mode="local")
    assert local_rep["ok"] is True, local_rep
    assert any("ACA_AWS_ACCOUNT_ID" in w for w in local_rep["warnings"])

    env_file = tmp_path / ".env"
    env_file.write_text("\n".join(f"{k}={v}" for k, v in local_env.items()) + "\n")
    rc = deploy_check.main(["--mode", "local", "--env-file", str(env_file), "--runner-config", str(RUNNER_EXAMPLE_CFG)])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_alerts_detect_worker_runner_reconciliation_backup_and_storage(environment, tmp_path):
    _, _, store, _ = environment
    queue = Jobs(store)
    chroma = tmp_path / "chroma"
    chroma.mkdir()
    now = time.time()

    # 1. Fresh healthy stack: worker heartbeat + ready runner + recent ok backup.
    queue.worker_heartbeat("worker-1")
    alerts.record_backup_status(store, status="ok", now=now - 60)
    ok_report = alerts.evaluate_alerts(
        store, runner_readiness=lambda: {"ready": True}, chroma_dir=chroma, now=now
    )
    assert ok_report["status"] == "ok", ok_report
    assert ok_report["alerts"] == []

    # 2. Missing/expired worker + unavailable runner + failed backup + reconciliation_required + storage growth.
    with store._connection() as conn:
        conn.execute("UPDATE metadata SET value=? WHERE key='job_worker_heartbeat'", (str(now - 300),))
        conn.execute(
            "INSERT INTO jobs VALUES (?, 'reconciliation_required', NULL, NULL, ?)",
            ("job_stuck", json.dumps({"job_id": "job_stuck", "status": "reconciliation_required", "execution_id": "exec_uncertain_1"})),
        )
        conn.execute(
            "INSERT INTO executions VALUES (?, ?)",
            ("exec_uncertain_1", json.dumps({"execution_id": "exec_uncertain_1", "status": "uncertain"})),
        )
        conn.execute("INSERT INTO action_locks VALUES ('tf:exec_uncertain_1', 'exec_uncertain_1')")
        conn.commit()
    alerts.record_backup_status(store, status="failed", now=now - 10)
    (chroma / "blob.bin").write_bytes(b"x" * (2 * 1024 * 1024))

    crit_report = alerts.evaluate_alerts(
        store,
        runner_readiness=lambda: {"ready": False, "error": "down"},
        chroma_dir=chroma,
        now=now,
        storage_warn_mb=1.0,
        storage_crit_mb=1.5,
    )
    assert crit_report["status"] == "critical"
    codes = {a["code"] for a in crit_report["alerts"]}
    assert {"worker_missing", "runner_unavailable", "reconciliation_required", "backup_failed", "storage_growth"} <= codes
    assert crit_report["metrics"]["uncertain_executions"] == 1
    assert crit_report["metrics"]["active_action_locks"] == 1


def test_http_ready_alerts_requires_auth_and_reflects_critical_status(environment, monkeypatch, tmp_path):
    _, factory, store, _ = environment
    queue = Jobs(store)
    chroma = tmp_path / "chroma"
    chroma.mkdir()
    monkeypatch.setenv("CHROMA_DB_PATH", str(chroma))

    with TestClient(factory.create_app()) as client:
        assert client.get("/ready/alerts").status_code == 401
        headers = {"Authorization": "Bearer test-mcp-token"}

        # Worker heartbeat missing & runner down -> 503 critical.
        monkeypatch.setattr(runner_client, "readiness", lambda: {"ready": False})
        bad = client.get("/ready/alerts", headers=headers)
        assert bad.status_code == 503
        body = bad.json()
        assert body["status"] == "critical"
        assert any(a["code"] == "worker_missing" for a in body["alerts"])
        assert any(a["code"] == "runner_unavailable" for a in body["alerts"])

        # Worker healthy, runner healthy, backup ok -> 200 ok.
        queue.worker_heartbeat("worker-live")
        alerts.record_backup_status(store, status="ok")
        monkeypatch.setattr(runner_client, "readiness", lambda: {"ready": True})
        good = client.get("/ready/alerts", headers=headers)
        assert good.status_code == 200
        assert good.json()["status"] == "ok"


def test_compose_and_nginx_deployment_hardening_invariants():
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "ACA_RELEASE_VERSION" in compose
    assert "Jobs().worker_ready()" in compose
    assert "socket.create_connection(('127.0.0.1', 8090)" in compose
    assert (REPO_ROOT / "docker-compose.https.example.yml").is_file()

    nginx = (REPO_ROOT / "frontend" / "nginx.conf").read_text(encoding="utf-8")
    assert "server_tokens off;" in nginx
    assert 'X-Content-Type-Options "nosniff"' in nginx
    assert 'X-Frame-Options "DENY"' in nginx
    assert 'Referrer-Policy "no-referrer"' in nginx
    assert "location /ready" in nginx
