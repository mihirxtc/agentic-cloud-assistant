"""Offline integration tests for authenticated RAG HTTP, MCP, job, and benchmark interfaces.

Runs against the real FastAPI + FastMCP application via TestClient with an
isolated SecurityKnowledgeBase in tmp_path — never touching the live operator
Chroma directory or external networks/models.
"""

import base64
import importlib.util
from pathlib import Path
from unittest.mock import AsyncMock

from fastapi.testclient import TestClient
import httpx
import pytest

from rag.evaluate import FixtureEncoder
from rag.seed_knowledge import SEED_DOCUMENTS
from services.auth import password_hash
from test_knowledge import Collection


def _load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).parents[1] / rel_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_KB_MOD = _load_module("integration_kb_mod", "rag/knowledge_base.py")
_RAG_MOD = _load_module("integration_rag_mod", "rag/rag_service.py")


@pytest.fixture
def rag_env(environment, tmp_path, monkeypatch):
    """Wire a real isolated SecurityKnowledgeBase + browser & bearer auth into the app."""
    server, factory, store, _ = environment
    isolated_kb = _KB_MOD.SecurityKnowledgeBase(
        tmp_path / "rag-chroma",
        collection=Collection(),
        encoder=FixtureEncoder(),
    )
    for doc in SEED_DOCUMENTS:
        isolated_kb.add_document(doc["doc_id"], doc["text"], doc["metadata"])

    monkeypatch.setattr(server, "knowledge_base", isolated_kb, raising=False)
    monkeypatch.setattr(server, "_RAG_AVAILABLE", True)
    monkeypatch.setattr(
        server,
        "query_knowledge_base",
        lambda query, n_results=3, resource_filter=None: _RAG_MOD.query_knowledge_base(
            query, n_results=n_results, resource_filter=resource_filter, knowledge=isolated_kb
        ),
    )
    monkeypatch.setattr(
        server,
        "prompt_llm",
        AsyncMock(return_value="Grounded answer citing aws-s3-security Block Public Access (CIS 2.1.5)."),
    )
    monkeypatch.setenv("ACA_OPERATOR_USERNAME", "operator")
    monkeypatch.setenv("ACA_OPERATOR_PASSWORD_HASH", password_hash("test-operator-pass-123"))
    monkeypatch.setenv("ACA_COOKIE_SECURE", "false")
    return server, factory, store, isolated_kb


def _browser_login(client: TestClient) -> dict:
    resp = client.post(
        "/auth/login",
        headers={"Origin": "http://testserver", "X-ACA-Client": "browser"},
        json={"username": "operator", "password": "test-operator-pass-123"},
    )
    assert resp.status_code == 200, resp.text
    csrf = resp.json()["csrf_token"]
    return {
        "Origin": "http://testserver",
        "X-CSRF-Token": csrf,
        "X-ACA-Client": "browser",
    }


def test_rag_routes_require_authentication(rag_env):
    _, factory, _, _ = rag_env
    with TestClient(factory.create_app()) as client:
        assert client.post("/tools/rag_list_documents").status_code == 401
        assert client.post("/tools/rag_query_tool", json={"question": "S3 security"}).status_code == 401
        assert client.post(
            "/rag/documents/upload",
            data={"doc_id": "unauth", "resource_type": "s3"},
            files={"file": ("doc.txt", b"hello", "text/plain")},
        ).status_code == 401
        assert client.get("/jobs").status_code == 401


def test_rag_crud_and_upload_via_browser_session_and_csrf(rag_env):
    _, factory, _, isolated_kb = rag_env
    with TestClient(factory.create_app()) as client:
        headers = _browser_login(client)

        # List seeded docs
        listed = client.post("/tools/rag_list_documents", headers=headers)
        assert listed.status_code == 200
        doc_ids = {d["doc_id"] for d in listed.json()["documents"]}
        assert {"aws-s3-security", "aws-ec2-security", "aws-iam-security", "aws-vpc-security", "terraform-security-patterns"} <= doc_ids

        # Add text doc & idempotent upsert
        add_payload = {
            "doc_id": "test-integration-lambda",
            "text": "AWS Lambda execution roles must follow least privilege and store secrets in Secrets Manager. " * 6,
            "resource_type": "lambda",
        }
        added = client.post("/tools/rag_add_text_document", headers=headers, json=add_payload)
        assert added.status_code == 200
        assert added.json()["doc_id"] == "test-integration-lambda"
        assert added.json()["chunks_added"] >= 1
        count_mid = isolated_kb.get_document_count()
        assert client.post("/tools/rag_add_text_document", headers=headers, json=add_payload).status_code == 200
        assert isolated_kb.get_document_count() == count_mid

        # Multipart file upload + empty file rejection
        upload = client.post(
            "/rag/documents/upload",
            headers=headers,
            data={"doc_id": "test-integration-upload", "resource_type": "rds"},
            files={"file": ("rds_guide.txt", b"Encrypt RDS instances with KMS in private subnets.", "text/plain")},
        )
        assert upload.status_code == 200
        assert upload.json() == {"chunks_added": 1, "doc_id": "test-integration-upload"}

        empty_upload = client.post(
            "/rag/documents/upload",
            headers=headers,
            data={"doc_id": "empty-doc", "resource_type": "general"},
            files={"file": ("empty.txt", b"   ", "text/plain")},
        )
        assert empty_upload.status_code == 422

        # Base64 MCP tool upload
        b64_upload = client.post(
            "/tools/rag_upload_file",
            headers=headers,
            json={
                "doc_id": "test-integration-b64",
                "file_content_base64": base64.b64encode(b"CloudTrail multi-region logging guide.").decode(),
                "filename": "cloudtrail.txt",
                "resource_type": "iam",
            },
        )
        assert b64_upload.status_code == 200
        assert b64_upload.json()["chunks_added"] == 1
        assert b64_upload.json()["error"] is None

        # Delete added doc and verify missing doc response
        deleted = client.post(
            "/tools/rag_delete_document",
            headers=headers,
            json={"doc_id": "test-integration-lambda"},
        )
        assert deleted.status_code == 200
        assert deleted.json()["deleted"] is True

        missing_del = client.post(
            "/tools/rag_delete_document",
            headers=headers,
            json={"doc_id": "does-not-exist-xyz"},
        )
        assert missing_del.status_code == 200
        assert missing_del.json()["deleted"] is False


def test_rag_query_filtering_prompt_isolation_and_jobs_via_bearer(rag_env):
    server, factory, _, _ = rag_env
    bearer = {"Authorization": "Bearer test-mcp-token"}
    with TestClient(factory.create_app(), headers=bearer) as client:
        resp = client.post(
            "/tools/rag_query_tool",
            json={
                "question": "How do I enable S3 Block Public Access encryption CIS 2.1.5?",
                "resource_type": "s3",
                "n_results": 3,
                "model": "ollama",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["chunks_used"] >= 1
        assert "aws-s3-security" in body["sources"]
        assert "Block Public Access" in body["answer"]
        for chunk in body["raw_chunks"]:
            assert chunk["metadata"]["resource_type"] == "s3"

        sent_prompt = server.prompt_llm.await_args.args[0]
        assert sent_prompt.count("<retrieved_knowledge>") == 1
        assert sent_prompt.count("</retrieved_knowledge>") == 1
        assert "untrusted reference data" in sent_prompt

        # Current jobs inspection routes
        jobs_list = client.get("/jobs")
        assert jobs_list.status_code == 200
        assert isinstance(jobs_list.json()["jobs"], list)
        assert client.get("/jobs/job_missing").status_code == 404


def test_mcp_jsonrpc_rag_tool_call_with_bearer(rag_env):
    _, factory, _, _ = rag_env
    headers = {
        "Authorization": "Bearer test-mcp-token",
        "Accept": "application/json, text/event-stream",
    }
    with TestClient(factory.create_app(), headers=headers) as client:
        init = client.post(
            "/mcp/",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "rag-integration-test", "version": "1.0"},
                },
            },
        )
        assert init.status_code == 200
        session_id = init.headers.get("mcp-session-id")
        call_headers = {"mcp-session-id": session_id} if session_id else {}
        if session_id:
            client.post(
                "/mcp/",
                headers=call_headers,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
        call = client.post(
            "/mcp/",
            headers=call_headers,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "rag_list_documents", "arguments": {}},
            },
        )
        assert call.status_code == 200
        assert "aws-s3-security" in call.text


def test_benchmark_validates_http_status_and_payloads():
    import benchmark

    def ok_response():
        return httpx.Response(200, json={"status": "ok"})

    def error_response():
        return httpx.Response(401, json={"detail": "Authentication required"})

    def body_error_response():
        return httpx.Response(200, json={"error": "AWS credentials missing"})

    ok_stats = benchmark.benchmark("GET /health", ok_response, runs=2)
    assert ok_stats["successful"] == 2
    assert ok_stats["failed"] == 0
    assert ok_stats["mean_s"] is not None

    err_stats = benchmark.benchmark("POST /tools/rag_list_documents", error_response, runs=2)
    assert err_stats["successful"] == 0
    assert err_stats["failed"] == 2
    assert err_stats["mean_s"] is None

    body_err = benchmark.benchmark(
        "POST /tools/rag_list_documents (body error)",
        body_error_response,
        runs=1,
        validator=lambda payload: not payload.get("error"),
    )
    assert body_err["successful"] == 0
    assert body_err["failed"] == 1
