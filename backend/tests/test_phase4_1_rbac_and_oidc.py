"""Phase 4.1 tests: multi-user RBAC, SQLite schema v7 migration, two-person approval, and OIDC/SSO."""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import time
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import httpx
import jwt
from jwt.algorithms import RSAAlgorithm
import pytest

from services.auth import AuthConfig, password_hash
from services.deploy_check import validate_deployment
from services.evidence_report import build_evidence_report
from services.logging_config import redact_text
from services.oidc import OIDCConfig, OIDCService
from services.rbac import TOOL_MIN_ROLE, required_role_for_tool
from services.storage import ExecutionStore

ADMIN_PW = "admin-password-123456"
USER_PW = "member-password-123456"
LOGIN_HEADERS = {"X-ACA-Client": "browser"}


@pytest.fixture(scope="module")
def hashes():
    return {
        "admin": password_hash(ADMIN_PW),
        "user": password_hash(USER_PW),
    }


def _login_session(client: TestClient, username: str, password: str) -> dict:
    resp = client.post(
        "/auth/login",
        json={"username": username, "password": password},
        headers=LOGIN_HEADERS,
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _make_client(factory, **kwargs) -> TestClient:
    return TestClient(factory.create_app(), headers={"Origin": "http://testserver"}, **kwargs)


def test_every_registered_mcp_tool_has_explicit_rbac_mapping(environment):
    mcp_server, _, _, _ = environment
    components = mcp_server.mcp._local_provider._components
    registered = {v.name for k, v in components.items() if k.startswith("tool:")}
    assert registered, "Expected registered MCP tools"
    missing = registered - set(TOOL_MIN_ROLE)
    assert not missing, f"Unmapped MCP tools lack explicit RBAC policy: {sorted(missing)}"
    # Unknown tools must fail closed to admin.
    assert required_role_for_tool("unregistered_future_tool") == "admin"


def test_schema_v6_upgrade_backs_up_and_preserves_legacy_five_column_sessions(tmp_path):
    store = ExecutionStore(tmp_path / "data", tmp_path / "execution_log.json")
    store.data_dir.mkdir(parents=True)
    with sqlite3.connect(store.path) as db:
        db.execute("CREATE TABLE executions (execution_id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        db.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        db.execute(
            "CREATE TABLE sessions ("
            "token_hash TEXT PRIMARY KEY, csrf_token TEXT NOT NULL, "
            "operator TEXT NOT NULL, config_tag TEXT NOT NULL, expires REAL NOT NULL)"
        )
        db.execute("INSERT INTO metadata VALUES ('legacy_history_imported', 'yes')")
        db.execute("INSERT INTO sessions VALUES ('tok_hash', 'csrf_1', 'admin', 'cfg_tag', 9999999999.0)")
        db.execute("PRAGMA user_version = 6")

    store.initialize()
    backup = next((store.data_dir / "backups").glob("schema-v6-*.sqlite3"))
    assert backup.stat().st_mode & 0o777 == 0o600
    with sqlite3.connect(backup) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 6

    with sqlite3.connect(store.path) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 8
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert {"users", "audit_events", "oidc_states"}.issubset(tables)

    restored = store.session("tok_hash", "cfg_tag", 100.0)
    assert restored is not None
    assert restored["operator"] == "admin"
    assert restored["role"] == "admin"
    assert restored["auth_source"] == "env"


def test_rbac_enforcement_across_roles_http_tools_and_admin_endpoints(environment, monkeypatch, hashes):
    _, factory, store, _ = environment
    monkeypatch.setenv("ACA_OPERATOR_USERNAME", "rootadmin")
    monkeypatch.setenv("ACA_OPERATOR_PASSWORD_HASH", hashes["admin"])
    monkeypatch.setenv("ACA_COOKIE_SECURE", "false")

    # Seed users via admin API
    with _make_client(factory) as admin_client:
        sess = _login_session(admin_client, "rootadmin", ADMIN_PW)
        assert sess["role"] == "admin"
        assert "user_admin" in sess["permissions"]
        csrf = sess["csrf_token"]
        for uname, role in (("alice", "viewer"), ("bob", "operator"), ("carol", "approver"), ("dave", "admin")):
            resp = admin_client.post(
                "/auth/users",
                json={"username": uname, "password": USER_PW, "role": role, "email": f"{uname}@example.test"},
                headers={"X-CSRF-Token": csrf},
            )
            assert resp.status_code == 201, resp.text
            body = resp.json()
            assert body["username"] == uname
            assert body["role"] == role
            assert "password_hash" not in body
            assert "credential_tag" not in body
            assert USER_PW not in resp.text

    # 1. Viewer (alice): read-only allowed, mutations/proposals/approvals/admin denied
    with _make_client(factory) as alice:
        a_sess = _login_session(alice, "alice", USER_PW)
        assert a_sess["role"] == "viewer"
        assert a_sess["auth_source"] == "local"
        a_csrf = {"X-CSRF-Token": a_sess["csrf_token"]}
        assert alice.post("/tools/health_check", headers=a_csrf).status_code == 200
        assert alice.get("/findings/states").status_code == 200
        assert alice.get("/jobs").status_code == 200
        # Denied: finding state write, KB upload, proposal, approval, key download, admin
        assert alice.post(
            "/findings/fnd_123/state",
            json={"state": "acknowledged", "reason": "trying"},
            headers=a_csrf,
        ).status_code == 403
        assert alice.delete("/findings/fnd_123/state", headers=a_csrf).status_code == 403
        assert alice.post(
            "/tools/set_finding_state",
            json={"finding_id": "fnd_123", "state": "acknowledged", "reason": "trying"},
            headers=a_csrf,
        ).status_code == 403
        assert alice.post(
            "/tools/run_terraform_plan_mcp",
            json={"hcl_config": "resource {}", "description": "test"},
            headers=a_csrf,
        ).status_code == 403
        assert alice.post(
            "/tools/run_terraform_apply_mcp",
            json={"execution_id": "exec1", "approved": True},
            headers=a_csrf,
        ).status_code == 403
        assert alice.get("/terraform/keys/exec1/test.pem").status_code == 403
        assert alice.get("/auth/users").status_code == 403
        assert alice.get("/auth/audit-events").status_code == 403

    # 2. Operator (bob): finding state + proposals allowed, approvals + keys + admin denied
    with _make_client(factory) as bob:
        b_sess = _login_session(bob, "bob", USER_PW)
        assert b_sess["role"] == "operator"
        b_csrf = {"X-CSRF-Token": b_sess["csrf_token"]}
        assert bob.post(
            "/findings/fnd_abc/state",
            json={"state": "acknowledged", "reason": "triaged by operator"},
            headers=b_csrf,
        ).status_code == 200
        assert bob.post(
            "/tools/run_terraform_apply_mcp",
            json={"execution_id": "exec1", "approved": True},
            headers=b_csrf,
        ).status_code == 403
        assert bob.post(
            "/tools/agent_approve",
            json={"execution_id": "exec1", "approved": True},
            headers=b_csrf,
        ).status_code == 403
        assert bob.post(
            "/tools/reconcile_action",
            json={"execution_id": "exec1", "evidence_digest": "abc"},
            headers=b_csrf,
        ).status_code == 403
        assert bob.get("/terraform/keys/exec1/test.pem").status_code == 403
        assert bob.get("/auth/users").status_code == 403

    # 3. Approver (carol): cannot access admin routes, passes RBAC on key download (404/400, never 403)
    with _make_client(factory) as carol:
        c_sess = _login_session(carol, "carol", USER_PW)
        assert c_sess["role"] == "approver"
        assert carol.get("/terraform/keys/exec1/test.pem").status_code in (400, 404)
        assert carol.get("/auth/users").status_code == 403
        assert carol.get("/auth/audit-events").status_code == 403

    # 4. Admin (dave): audit events contain RBAC denials, role change revokes session, self-demote blocked
    with _make_client(factory) as dave, _make_client(factory) as alice_live:
        d_sess = _login_session(dave, "dave", USER_PW)
        d_csrf = {"X-CSRF-Token": d_sess["csrf_token"]}
        _login_session(alice_live, "alice", USER_PW)
        assert alice_live.get("/auth/session").status_code == 200

        # Admin cannot demote, disable, or delete themselves
        assert dave.patch("/auth/users/dave", json={"role": "viewer"}, headers=d_csrf).status_code == 400
        assert dave.patch("/auth/users/dave", json={"disabled": True}, headers=d_csrf).status_code == 400
        assert dave.delete("/auth/users/dave", headers=d_csrf).status_code == 400

        # Promoting alice revokes her old session immediately
        upd = dave.patch("/auth/users/alice", json={"role": "operator"}, headers=d_csrf)
        assert upd.status_code == 200
        assert upd.json()["role"] == "operator"
        assert alice_live.get("/auth/session").status_code == 401

        # Audit events recorded rbac_denied + user lifecycle
        audit = dave.get("/auth/audit-events?limit=100").json()
        event_types = {e["event_type"] for e in audit["events"]}
        assert {"login_success", "rbac_denied", "user_created", "user_updated"}.issubset(event_types)

        # Deleting alice works and prevents future login
        assert dave.delete("/auth/users/alice", headers=d_csrf).status_code == 200
        assert alice_live.post(
            "/auth/login",
            json={"username": "alice", "password": USER_PW},
            headers=LOGIN_HEADERS,
        ).status_code == 401


def test_last_active_admin_cannot_be_disabled_or_deleted(environment, monkeypatch, hashes):
    _, factory, store, _ = environment
    monkeypatch.setenv("ACA_OPERATOR_PASSWORD_HASH", "")
    monkeypatch.setenv("ACA_COOKIE_SECURE", "false")
    store.create_user("solo_admin", "admin", password_hash=hashes["admin"])

    with pytest.raises(ValueError, match="last active admin"):
        store.update_user("solo_admin", disabled=True, env_admin_active=False)
    with pytest.raises(ValueError, match="last active admin"):
        store.update_user("solo_admin", role="operator", env_admin_active=False)
    with pytest.raises(ValueError, match="last active admin"):
        store.delete_user("solo_admin", env_admin_active=False)

    # Local DB user alone makes authentication configured even without env hash
    with _make_client(factory) as client:
        assert client.get("/ready").status_code == 200
        sess = _login_session(client, "solo_admin", ADMIN_PW)
        assert sess["role"] == "admin"


def test_bearer_token_role_scoping(environment, monkeypatch):
    _, factory, _, _ = environment
    monkeypatch.setenv("ACA_MCP_TOKEN_ROLE", "viewer")
    headers = {"Authorization": "Bearer test-mcp-token"}
    with _make_client(factory) as client:
        assert client.get("/auth/session", headers=headers).json()["role"] == "viewer"
        assert client.post("/tools/health_check", headers=headers).status_code == 200
        assert client.post(
            "/tools/set_finding_state",
            json={"finding_id": "fnd_1", "state": "acknowledged", "reason": "x"},
            headers=headers,
        ).status_code == 403
        assert client.post(
            "/tools/run_terraform_apply_mcp",
            json={"execution_id": "exec1", "approved": True},
            headers=headers,
        ).status_code == 403


def test_mcp_middleware_blocks_viewer_tool_call_directly(environment, monkeypatch, hashes):
    mcp_server, _, store, _ = environment
    from fastmcp import Client
    from fastmcp.exceptions import ToolError
    from services.action_identity import actor
    import asyncio

    token = actor.set({"operator": "alice", "kind": "session", "role": "viewer"})
    try:
        async def _call():
            async with Client(mcp_server.mcp) as client:
                await client.call_tool(
                    "set_finding_state",
                    {"finding_id": "fnd_1", "state": "acknowledged", "reason": "x"},
                )

        with pytest.raises(ToolError, match="Forbidden"):
            asyncio.run(_call())
    finally:
        actor.reset(token)

    events = store.list_audit_events(event_type="rbac_denied", actor_name="alice")
    assert events and events[0]["resource"] == "tool:set_finding_state"


def test_two_person_approval_blocks_self_approval_and_allows_second_approver(environment, monkeypatch, hashes):
    _, factory, store, _ = environment
    monkeypatch.setenv("ACA_COOKIE_SECURE", "false")
    monkeypatch.setenv("ACA_REQUIRE_DISTINCT_APPROVER", "true")

    from types import SimpleNamespace
    from unittest.mock import Mock
    from services import aws_connection as aws

    session_mock = Mock()
    fake_conn = aws.AWSConnection(
        "123456789012",
        "us-east-1",
        "arn:aws:sts::123456789012:assumed-role/test/aca",
        "aws",
        "2026-12-14T19:00:00+00:00",
        session_mock,
        "fake-access",
        "fake-secret",
    )
    monkeypatch.setattr(aws, "verify_connection", Mock(return_value=fake_conn))
    monkeypatch.delenv("TF_STATE_BUCKET", raising=False)

    def fake_terraform(command, **kwargs):
        for part in command:
            if part.startswith("-out="):
                (kwargs["cwd"] / part.split("=", 1)[1]).write_bytes(("saved:" + part).encode())
        return SimpleNamespace(returncode=0, stdout="Plan: 1 to add, 0 to change, 0 to destroy.", stderr="")

    store.test_runner.run = Mock(side_effect=fake_terraform)

    store.create_user("carol", "approver", password_hash=hashes["user"])
    store.create_user("dave", "approver", password_hash=hashes["user"])

    with _make_client(factory) as carol_client, _make_client(factory) as dave_client:
        c_sess = _login_session(carol_client, "carol", USER_PW)
        assert c_sess["require_distinct_approver"] is True
        c_csrf = {"X-CSRF-Token": c_sess["csrf_token"]}

        d_sess = _login_session(dave_client, "dave", USER_PW)
        d_csrf = {"X-CSRF-Token": d_sess["csrf_token"]}

        # Carol proposes a policy-compliant Terraform plan
        valid_hcl = (
            'provider "aws" {\n'
            '  region = "us-east-1"\n'
            '}\n'
            'resource "aws_vpc" "private_net" {\n'
            '  cidr_block = "10.20.0.0/16"\n'
            '  enable_dns_hostnames = true\n'
            '  enable_dns_support = true\n'
            '}\n'
        )
        plan_resp = carol_client.post(
            "/tools/run_terraform_plan_mcp",
            json={
                "hcl_config": valid_hcl,
                "description": "Two-person approval test",
                "aws_region": "us-east-1",
                "expected_account_id": "123456789012",
                "idempotency_key": "proposal-2person-01",
            },
            headers=c_csrf,
        )
        assert plan_resp.status_code == 200, plan_resp.text
        proposal = plan_resp.json()
        assert proposal["status"] == "awaiting_approval"
        assert proposal["proposed_by"] == "carol"

        # Carol attempts to approve her own proposal -> 403 Forbidden
        self_approve = carol_client.post(
            "/tools/run_terraform_apply_mcp",
            json={
                "execution_id": proposal["execution_id"],
                "approved": True,
                "approval_digest": proposal["approval_digest"],
                "aws_region": "us-east-1",
                "expected_account_id": "123456789012",
                "idempotency_key": "self-approve-01",
            },
            headers=c_csrf,
        )
        assert self_approve.status_code == 403
        assert "Two-person approval" in self_approve.json()["detail"]
        assert store.get(proposal["execution_id"])["status"] == "awaiting_approval"
        denied_events = store.list_audit_events(event_type="distinct_approver_denied", actor_name="carol")
        assert len(denied_events) == 1

        # Dave (a different approver) approves the exact reviewed digest -> succeeds
        peer_approve = dave_client.post(
            "/tools/run_terraform_apply_mcp",
            json={
                "execution_id": proposal["execution_id"],
                "approved": True,
                "approval_digest": proposal["approval_digest"],
                "aws_region": "us-east-1",
                "expected_account_id": "123456789012",
                "idempotency_key": "peer-approve-01",
            },
            headers=d_csrf,
        )
        assert peer_approve.status_code == 200, peer_approve.text
        applied = peer_approve.json()
        assert applied["status"] == "complete"
        assert applied["approved_by"] == "dave"

        # Evidence report captures distinct proposer & approver with roles
        report = build_evidence_report(store, execution_id=proposal["execution_id"])
        assert report["action"]["proposer"]["operator"] == "carol"
        assert report["action"]["proposer"]["role"] == "approver"
        assert report["action"]["approver"]["operator"] == "dave"
        assert report["action"]["approver"]["role"] == "approver"


def _rsa_keypair_and_jwk(kid: str = "test-kid-1"):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = kid
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"
    return private_key, {"keys": [jwk_dict]}


def test_oidc_pkce_jwks_end_to_end_and_security_controls(environment, monkeypatch):
    _, factory, store, _ = environment
    issuer = "https://idp.example.test/realms/aca"
    client_id = "aca-web-client"
    client_secret = "oidc-super-secret-value-123"
    redirect_uri = "http://testserver/auth/oidc/callback"

    monkeypatch.setenv("ACA_OPERATOR_PASSWORD_HASH", "")
    monkeypatch.setenv("ACA_MCP_TOKEN_SHA256", "")
    monkeypatch.setenv("ACA_COOKIE_SECURE", "false")
    monkeypatch.setenv("ACA_ALLOWED_ORIGINS", "http://testserver")
    monkeypatch.setenv("ACA_OIDC_ENABLED", "true")
    monkeypatch.setenv("ACA_OIDC_ALLOW_INSECURE_HTTP", "true")
    monkeypatch.setenv("ACA_OIDC_ISSUER", issuer)
    monkeypatch.setenv("ACA_OIDC_CLIENT_ID", client_id)
    monkeypatch.setenv("ACA_OIDC_CLIENT_SECRET", client_secret)
    monkeypatch.setenv("ACA_OIDC_REDIRECT_URI", redirect_uri)
    monkeypatch.setenv("ACA_OIDC_ROLE_CLAIM", "realm_access.roles")
    monkeypatch.setenv("ACA_OIDC_ROLE_MAPPING", json.dumps({
        "cloud-viewers": "viewer",
        "cloud-approvers": "approver",
        "cloud-admins": "admin",
    }))
    monkeypatch.setenv("ACA_OIDC_DISPLAY_NAME", "Acme SSO")

    private_key, jwks_payload = _rsa_keypair_and_jwk()
    captured_auth: dict = {}
    next_claims_override: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == f"{issuer}/.well-known/openid-configuration":
            return httpx.Response(200, json={
                "issuer": issuer,
                "authorization_endpoint": f"{issuer}/protocol/openid-connect/auth",
                "token_endpoint": f"{issuer}/protocol/openid-connect/token",
                "jwks_uri": f"{issuer}/protocol/openid-connect/certs",
            })
        if url == f"{issuer}/protocol/openid-connect/certs":
            return httpx.Response(200, json=jwks_payload)
        if url == f"{issuer}/protocol/openid-connect/token":
            form = parse_qs(request.content.decode("utf-8"))
            assert form["grant_type"] == ["authorization_code"]
            assert form["client_id"] == [client_id]
            assert form["client_secret"] == [client_secret]
            assert form["redirect_uri"] == [redirect_uri]
            verifier = form["code_verifier"][0]
            challenge = base64.urlsafe_b64encode(
                hashlib.sha256(verifier.encode("ascii")).digest()
            ).rstrip(b"=").decode("ascii")
            assert challenge == captured_auth["code_challenge"]
            now = int(time.time())
            claims = {
                "iss": issuer,
                "sub": "oidc-sub-001",
                "aud": client_id,
                "iat": now,
                "exp": now + 300,
                "nonce": captured_auth["nonce"],
                "preferred_username": "sso.erin",
                "email": "erin@acme.test",
                "name": "Erin SSO",
                "realm_access": {"roles": ["cloud-viewers", "cloud-approvers"]},
            }
            claims.update(next_claims_override)
            alg = next_claims_override.pop("_alg", "RS256")
            if alg == "HS256":
                token = jwt.encode(claims, "symmetric-key-for-negative-algorithm-confusion-test", algorithm="HS256")
            else:
                token = jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "test-kid-1"})
            return httpx.Response(200, json={"id_token": token, "token_type": "Bearer"})
        return httpx.Response(404)

    mock_http = httpx.Client(transport=httpx.MockTransport(handler))
    app = factory.create_app()
    app.state.oidc_service = OIDCService(store, OIDCConfig.from_env(AuthConfig.from_env().origins), http_client=mock_http)

    with TestClient(app, headers={"Origin": "http://testserver"}) as client:
        # /ready is 200 because OIDC is configured
        assert client.get("/ready").status_code == 200
        providers = client.get("/auth/providers").json()
        assert providers["local"] is False
        assert providers["oidc"] == {
            "enabled": True,
            "display_name": "Acme SSO",
            "login_path": "/auth/oidc/login",
        }

        # Start OIDC login -> 302 redirect with PKCE S256 + state + nonce + HttpOnly Lax cookie
        start = client.get("/auth/oidc/login", follow_redirects=False)
        assert start.status_code == 302
        assert "httponly" in start.headers["set-cookie"].lower()
        assert "samesite=lax" in start.headers["set-cookie"].lower()
        loc = urlsplit(start.headers["location"])
        qs = parse_qs(loc.query)
        assert qs["code_challenge_method"] == ["S256"]
        captured_auth["state"] = qs["state"][0]
        captured_auth["nonce"] = qs["nonce"][0]
        captured_auth["code_challenge"] = qs["code_challenge"][0]

        # Complete callback -> provisions user with highest mapped role ('approver') and issues strict session cookie
        cb = client.get(
            f"/auth/oidc/callback?code=auth-code-1&state={captured_auth['state']}",
            follow_redirects=False,
        )
        assert cb.status_code == 302
        assert cb.headers["location"] == "/"
        assert "samesite=strict" in cb.headers["set-cookie"].lower()

        session = client.get("/auth/session").json()
        assert session["authenticated"] is True
        assert session["username"] == "sso.erin"
        assert session["role"] == "approver"
        assert session["auth_source"] == "oidc"

        # Replaying the same state fails closed
        replay = client.get(
            f"/auth/oidc/callback?code=auth-code-1&state={captured_auth['state']}",
            follow_redirects=False,
        )
        assert replay.status_code == 302
        assert "auth_error=oidc_verification_failed" in replay.headers["location"]

        # Unmapped role fails closed (oidc_role_denied)
        start2 = client.get("/auth/oidc/login", follow_redirects=False)
        qs2 = parse_qs(urlsplit(start2.headers["location"]).query)
        captured_auth.update(state=qs2["state"][0], nonce=qs2["nonce"][0], code_challenge=qs2["code_challenge"][0])
        next_claims_override.clear()
        next_claims_override.update({"sub": "oidc-sub-unmapped", "realm_access": {"roles": ["unmapped-group"]}})
        cb2 = client.get(f"/auth/oidc/callback?code=c2&state={qs2['state'][0]}", follow_redirects=False)
        assert cb2.status_code == 302
        assert "auth_error=oidc_role_denied" in cb2.headers["location"]

        # Symmetric HS256 algorithm confusion is rejected
        start3 = client.get("/auth/oidc/login", follow_redirects=False)
        qs3 = parse_qs(urlsplit(start3.headers["location"]).query)
        captured_auth.update(state=qs3["state"][0], nonce=qs3["nonce"][0], code_challenge=qs3["code_challenge"][0])
        next_claims_override.clear()
        next_claims_override.update({"_alg": "HS256"})
        cb3 = client.get(f"/auth/oidc/callback?code=c3&state={qs3['state'][0]}", follow_redirects=False)
        assert cb3.status_code == 302
        assert "auth_error=oidc_verification_failed" in cb3.headers["location"]

        # Disabled OIDC user cannot sign back in
        store.update_user("sso.erin", disabled=True, env_admin_active=True)
        assert client.get("/auth/session").status_code == 401
        start4 = client.get("/auth/oidc/login", follow_redirects=False)
        qs4 = parse_qs(urlsplit(start4.headers["location"]).query)
        captured_auth.update(state=qs4["state"][0], nonce=qs4["nonce"][0], code_challenge=qs4["code_challenge"][0])
        next_claims_override.clear()
        cb4 = client.get(f"/auth/oidc/callback?code=c4&state={qs4['state'][0]}", follow_redirects=False)
        assert cb4.status_code == 302
        assert "auth_error=oidc_account_disabled" in cb4.headers["location"]


def test_deploy_check_and_log_redaction_cover_oidc_and_rbac(monkeypatch):
    env = {
        "ACA_ALLOWED_ORIGINS": "https://aca.example.test",
        "ACA_COOKIE_SECURE": "true",
        "ACA_OIDC_ENABLED": "true",
        "ACA_OIDC_ISSUER": "https://idp.example.test",
        "ACA_OIDC_CLIENT_ID": "aca-prod",
        "ACA_OIDC_CLIENT_SECRET": "super-secret-oidc-val",
        "ACA_OIDC_REDIRECT_URI": "https://aca.example.test/auth/oidc/callback",
        "ACA_REQUIRE_DISTINCT_APPROVER": "true",
        "AWS_DEFAULT_REGION": "us-east-1",
        "ACA_AWS_ACCOUNT_ID": "123456789012",
        "OLLAMA_BASE_URL": "http://localhost:11434",
        "ACA_JOB_IMAGE": "sha256:" + "a" * 64,
    }
    report = validate_deployment(env, mode="production")
    assert report["ok"] is True
    assert report["checks"]["authentication"] == "ok"

    bad_env = {**env, "ACA_OIDC_ALLOW_INSECURE_HTTP": "true"}
    bad_report = validate_deployment(bad_env, mode="production")
    assert bad_report["ok"] is False
    assert any("ACA_OIDC_ALLOW_INSECURE_HTTP" in e for e in bad_report["errors"])

    monkeypatch.setenv("ACA_OIDC_CLIENT_SECRET", "super-secret-oidc-val")
    scrubbed = redact_text(
        "client_secret=super-secret-oidc-val code_verifier=pkce_secret_123 id_token=eyJhbGciOiJSUzI1NiJ9.abc.def"
    )
    assert "super-secret-oidc-val" not in scrubbed
    assert "pkce_secret_123" not in scrubbed
    assert "eyJhbGciOiJSUzI1NiJ9" not in scrubbed
