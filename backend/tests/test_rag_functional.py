"""Offline functional tests for the RAG system.

Uses an isolated SecurityKnowledgeBase in tmp_path with an in-memory collection
double and deterministic hashed-token encoder so tests never touch the live
operator Chroma directory or download embedding models.
"""

import importlib.util
from pathlib import Path
from types import SimpleNamespace
import sys

import pytest

from rag.evaluate import FixtureEncoder
from rag.seed_knowledge import SEED_DOCUMENTS
from test_knowledge import Collection


def _load_real_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).parents[1] / rel_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_KB_MOD = _load_real_module("functional_knowledge_base", "rag/knowledge_base.py")
_RAG_MOD = _load_real_module("functional_rag_service", "rag/rag_service.py")

SecurityKnowledgeBase = _KB_MOD.SecurityKnowledgeBase
CHUNK_SIZE = _KB_MOD.CHUNK_SIZE
CHUNK_OVERLAP = _KB_MOD.CHUNK_OVERLAP
build_augmented_prompt = _RAG_MOD.build_augmented_prompt
query_knowledge_base = _RAG_MOD.query_knowledge_base
handle_rag_tool_call = _RAG_MOD.handle_rag_tool_call
RELEVANCE_THRESHOLD = _RAG_MOD.RELEVANCE_THRESHOLD


@pytest.fixture
def kb(tmp_path, monkeypatch):
    """Isolated, seeded SecurityKnowledgeBase backed by tmp_path."""
    isolated = SecurityKnowledgeBase(
        tmp_path / "chroma",
        collection=Collection(),
        encoder=FixtureEncoder(),
    )
    for doc in SEED_DOCUMENTS:
        isolated.add_document(doc["doc_id"], doc["text"], doc["metadata"])
    monkeypatch.setitem(sys.modules, "rag.knowledge_base", SimpleNamespace(knowledge_base=isolated))
    return isolated


TEST_DOC_ID = "test-functional-temp-doc"
TEST_DOC_TEXT = """
AWS Lambda Security Best Practices

Function Permissions:
Always follow the principle of least privilege when creating Lambda execution
roles. Grant only the specific IAM actions the function needs to perform its
task. Avoid using wildcard actions such as s3:* in Lambda execution policies.
Instead, scope permissions to the exact S3 bucket ARN and the specific actions
like s3:GetObject or s3:PutObject that the function requires.

Environment Variables:
Never store secrets as plaintext environment variables in Lambda. Use AWS
Secrets Manager or AWS Systems Manager Parameter Store to retrieve secrets
at runtime. Environment variables set directly in the console or via
CloudFormation are visible to anyone with iam:GetFunction permissions on
the role.

VPC Configuration:
If a Lambda function needs access to private VPC resources such as RDS or
ElastiCache, deploy it inside a VPC subnet. Use a security group that allows
only the specific ports needed to reach those resources. Functions in a VPC
require a NAT Gateway for outbound internet access because they lose their
default public endpoint.

CIS Lambda Controls:
Ensure Lambda functions use execution roles with minimal required permissions.
Enable CloudTrail logging for Lambda API calls to detect unauthorised
invocations and configuration changes.
"""


class TestChunkText:

    def test_short_document_produces_one_chunk(self):
        short_text = " ".join(["word"] * 200)
        chunks = SecurityKnowledgeBase.chunk_text(None, short_text)
        assert len(chunks) == 1

    def test_long_document_produces_multiple_chunks(self):
        long_text = " ".join(["word"] * 800)
        chunks = SecurityKnowledgeBase.chunk_text(None, long_text)
        assert len(chunks) >= 2

    def test_empty_string_produces_no_chunks(self):
        assert SecurityKnowledgeBase.chunk_text(None, "") == []

    def test_whitespace_only_produces_no_chunks(self):
        assert SecurityKnowledgeBase.chunk_text(None, "   \n\n\t  ") == []

    def test_chunk_overlap_is_present(self):
        words = [f"word{i}" for i in range(CHUNK_SIZE + 100)]
        chunks = SecurityKnowledgeBase.chunk_text(None, " ".join(words))
        assert len(chunks) >= 2
        assert chunks[0].split()[-CHUNK_OVERLAP:] == chunks[1].split()[:CHUNK_OVERLAP]

    def test_chunk_size_does_not_exceed_limit(self):
        long_text = " ".join([f"w{i}" for i in range(2000)])
        chunks = SecurityKnowledgeBase.chunk_text(None, long_text)
        for i, chunk in enumerate(chunks):
            assert len(chunk.split()) <= CHUNK_SIZE, f"Chunk {i} exceeds CHUNK_SIZE"


class TestAddDocumentAndSearch:

    def test_add_document_returns_correct_chunk_count(self, kb):
        result = kb.add_document(TEST_DOC_ID, TEST_DOC_TEXT, {"resource_type": "lambda"})
        assert result["chunks_added"] >= 1
        assert result["doc_id"] == TEST_DOC_ID

    def test_add_document_upsert_is_idempotent(self, kb):
        kb.add_document(TEST_DOC_ID, TEST_DOC_TEXT, {"resource_type": "lambda"})
        count_before = kb.get_document_count()
        kb.add_document(TEST_DOC_ID, TEST_DOC_TEXT, {"resource_type": "lambda"})
        assert kb.get_document_count() == count_before

    def test_search_returns_relevant_result_for_known_topic(self, kb):
        results = kb.search("S3 bucket Block Public Access encryption CIS 2.1.5", n_results=3)
        assert len(results) > 0
        assert results[0]["relevance_score"] >= RELEVANCE_THRESHOLD

    def test_search_top_result_is_correct_document(self, kb):
        results = kb.search("S3 bucket Block Public Access settings encryption", n_results=3)
        assert len(results) > 0
        doc_ids = [r["metadata"]["doc_id"] for r in results]
        assert "aws-s3-security" in doc_ids

    def test_search_returns_relevance_score_field(self, kb):
        results = kb.search("IAM least privilege MFA root account", n_results=2)
        assert len(results) > 0
        for r in results:
            assert {"relevance_score", "text", "metadata", "distance"} <= set(r)

    def test_search_scores_are_bounded(self, kb):
        results = kb.search("VPC Flow Logs security", n_results=5)
        for r in results:
            assert 0.0 <= r["relevance_score"] <= 1.0

    def test_search_irrelevant_query_scores_low(self, kb):
        relevant = kb.search("S3 bucket encryption Block Public Access CIS", n_results=1)
        irrelevant = kb.search("sourdough bread recipe flour yeast baking", n_results=1)
        assert relevant and irrelevant
        assert relevant[0]["relevance_score"] > irrelevant[0]["relevance_score"]

    def test_add_then_search_finds_new_document(self, kb):
        kb.add_document(TEST_DOC_ID, TEST_DOC_TEXT, {"resource_type": "lambda"})
        results = kb.search("Lambda execution role least privilege Secrets Manager", n_results=3)
        doc_ids = [r["metadata"]["doc_id"] for r in results]
        assert TEST_DOC_ID in doc_ids


class TestDeleteAndList:

    def test_list_documents_contains_all_seeded_docs(self, kb):
        doc_ids = {d["doc_id"] for d in kb.list_documents()}
        expected = {
            "aws-s3-security",
            "aws-ec2-security",
            "aws-iam-security",
            "aws-vpc-security",
            "terraform-security-patterns",
        }
        assert not (expected - doc_ids)

    def test_list_documents_structure(self, kb):
        docs = kb.list_documents()
        assert len(docs) == len(SEED_DOCUMENTS)
        for doc in docs:
            assert {"doc_id", "source", "resource_type", "chunk_count"} <= set(doc)
            assert doc["chunk_count"] >= 1

    def test_delete_removes_chunks_from_list_and_search(self, kb):
        kb.add_document(TEST_DOC_ID, TEST_DOC_TEXT, {"resource_type": "lambda"})
        count_before = kb.get_document_count()
        result = kb.delete_document(TEST_DOC_ID)
        assert result["deleted_chunks"] >= 1
        assert kb.get_document_count() < count_before
        assert TEST_DOC_ID not in [d["doc_id"] for d in kb.list_documents()]
        results = kb.search("Lambda execution role VPC security group", n_results=5)
        assert TEST_DOC_ID not in [r["metadata"]["doc_id"] for r in results]

    def test_delete_nonexistent_returns_zero(self, kb):
        result = kb.delete_document("this-doc-does-not-exist-xyz")
        assert result["deleted_chunks"] == 0


class TestBuildAugmentedPrompt:

    MOCK_CHUNKS = [
        {
            "text": "Always enable Block Public Access on S3 buckets. CIS 2.1.5.",
            "metadata": {"doc_id": "aws-s3-security", "resource_type": "s3"},
            "relevance_score": 0.82,
            "distance": 0.18,
        },
        {
            "text": "Use SSE-KMS for fine-grained S3 encryption.",
            "metadata": {"doc_id": "aws-s3-security", "resource_type": "s3"},
            "relevance_score": 0.71,
            "distance": 0.29,
        },
    ]

    def test_prompt_with_chunks_includes_sources_scores_text_and_untrusted_boundary(self):
        question = "How do I secure S3?"
        prompt = build_augmented_prompt(question, self.MOCK_CHUNKS)
        assert prompt.count("<retrieved_knowledge>") == 1
        assert prompt.count("</retrieved_knowledge>") == 1
        assert "untrusted reference data" in prompt
        assert "[Source 1:" in prompt and "[Source 2:" in prompt
        assert "0.82" in prompt and "0.71" in prompt
        assert "aws-s3-security" in prompt
        assert "Block Public Access" in prompt and "SSE-KMS" in prompt
        assert question in prompt
        assert prompt.find("[Source 1:") < prompt.find("</retrieved_knowledge>") < prompt.find(question)

    def test_prompt_with_no_chunks_uses_fallback(self):
        question = "What is least privilege?"
        prompt = build_augmented_prompt(question, [])
        assert "No specific documentation" in prompt
        assert question in prompt
        assert "[Source 1:" not in prompt
        assert "<retrieved_knowledge>" not in prompt


class TestQueryKnowledgeBase:

    def test_returns_all_expected_keys_and_bounds(self, kb):
        result = query_knowledge_base("S3 bucket security encryption Block Public Access", knowledge=kb)
        for key in ["query", "chunks_found", "chunks_used", "sources", "augmented_prompt", "raw_chunks"]:
            assert key in result
        assert result["chunks_used"] <= result["chunks_found"]
        assert isinstance(result["augmented_prompt"], str) and result["augmented_prompt"]

    def test_resource_filter_restricts_results(self, kb):
        result = query_knowledge_base("S3 bucket encryption security", resource_filter="s3", knowledge=kb)
        assert result["chunks_used"] >= 1
        for chunk in result["raw_chunks"]:
            assert chunk["metadata"].get("resource_type") == "s3"

    def test_resource_filter_mismatched_type_returns_zero_or_only_filtered(self, kb):
        result = query_knowledge_base("sourdough yeast recipe", resource_filter="vpc", knowledge=kb)
        assert result["chunks_used"] == 0
        for chunk in result["raw_chunks"]:
            assert chunk["metadata"].get("resource_type") == "vpc"

    def test_sources_list_contains_doc_ids(self, kb):
        result = query_knowledge_base("IAM MFA root account least privilege", knowledge=kb)
        assert result["chunks_used"] >= 1
        assert "aws-iam-security" in result["sources"]


class TestHandleRagToolCall:

    def test_returns_required_keys_and_respects_filters_and_limits(self, kb):
        result = handle_rag_tool_call({"query": "EC2 security group SSH port 22"}, knowledge=kb)
        assert {"knowledge_retrieved", "sources_consulted", "chunks_retrieved", "context"} <= set(result)
        assert isinstance(result["knowledge_retrieved"], bool)
        assert result["chunks_retrieved"] <= 3
        assert isinstance(result["context"], str) and result["context"]

        filtered = handle_rag_tool_call(
            {"query": "IAM MFA root account", "resource_type": "iam", "n_results": 1},
            knowledge=kb,
        )
        assert filtered["chunks_retrieved"] <= 1
        if filtered["knowledge_retrieved"]:
            assert filtered["sources_consulted"] == ["aws-iam-security"]
