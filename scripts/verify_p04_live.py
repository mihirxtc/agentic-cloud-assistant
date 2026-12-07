#!/usr/bin/env python3
"""Repeatable P0.4 live AI & RAG verification harness (zero AWS calls).

Verifies against the real embedding model (all-MiniLM-L6-v2), real ChromaDB
PersistentClient, real pypdf PDF ingestion, and one live configured LLM provider
(ollama, groq, or anthropic):
  1. PDF upload, filtered query, shorter replacement, and cold-restart persistence
  2. Live LLM grounded RAG answer citing the uploaded document
  3. Live LLM security findings summary (preserving confirmed findings)
  4. Live LLM Terraform HCL generation + static runner policy verification
     (both a valid private S3 request and an adversarial/disallowed IAM request)
  5. Real unreachable-provider failure preserving confirmed data cleanly

Never opens the operator's live Chroma/SQLite directories, never mutates AWS,
and never prints API keys or credentials.
"""

import argparse
import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))


def _minimal_pdf_bytes(text: str) -> bytes:
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET\n".encode("ascii")
    objects = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n",
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        f"5 0 obj << /Length {len(stream)} >> stream\n".encode("ascii") + stream + b"endstream endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for offset in offsets[1:]:
        out.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer << /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


async def run_verification(provider: str, model_name: str, ollama_url: str) -> dict:
    from rag.knowledge_base import SecurityKnowledgeBase
    from rag.rag_service import extract_pdf_text, query_knowledge_base
    from rag.seed_knowledge import SEED_DOCUMENTS
    from services.llm_service import LLMProviderError, request_llm_text
    from services.terraform_service import generate_terraform, validate_terraform_syntax

    api_key = ollama_url if provider == "ollama" else ""
    report = {
        "provider": provider,
        "model_name": model_name if provider == "ollama" else ("llama-3.3-70b-versatile" if provider == "groq" else "claude-haiku-4-5-20251001"),
        "checks": {},
    }

    with tempfile.TemporaryDirectory(prefix="aca-p04-live-") as tmpdir:
        chroma_dir = Path(tmpdir) / "chroma"
        kb = SecurityKnowledgeBase(chroma_dir)
        for doc in SEED_DOCUMENTS:
            kb.add_document(doc["doc_id"], doc["text"], doc["metadata"])

        # 1. Real PDF upload, filtered search, shorter replacement, and cold restart
        pdf_v1 = _minimal_pdf_bytes(
            "ACME S3 Standard: every bucket must enable Block Public Access and AES256 server-side encryption. " * 25
        )
        pdf_v2 = _minimal_pdf_bytes(
            "ACME IAM Standard (doc-code ZULU-947): every IAM operator must enable hardware MFA and rotate keys every 90 days."
        )
        added_v1 = kb.add_document(
            "acme-live-policy",
            extract_pdf_text(pdf_v1),
            {"resource_type": "s3", "filename": "acme-s3.pdf"},
        )
        assert added_v1["chunks_added"] >= 1
        found_v1 = query_knowledge_base("ACME S3 Block Public Access AES256", n_results=3, resource_filter="s3", knowledge=kb)
        assert "acme-live-policy" in found_v1["sources"], found_v1

        added_v2 = kb.add_document(
            "acme-live-policy",
            extract_pdf_text(pdf_v2),
            {"resource_type": "iam", "filename": "acme-iam.pdf"},
        )
        assert added_v2["chunks_added"] == 1
        assert all(
            c["metadata"]["doc_id"] != "acme-live-policy"
            for c in kb.search("ACME S3 Block Public Access", n_results=5, resource_filter="s3")
        )

        # Simulate process restart with a fresh PersistentClient on the same directory
        restarted_kb = SecurityKnowledgeBase(chroma_dir, encoder=kb.encoder)
        rag_after_restart = query_knowledge_base(
            "What does ACME IAM Standard require for MFA and key rotation?",
            n_results=3,
            resource_filter="iam",
            knowledge=restarted_kb,
        )
        assert "acme-live-policy" in rag_after_restart["sources"], rag_after_restart
        assert "<retrieved_knowledge>" in rag_after_restart["augmented_prompt"]
        report["checks"]["pdf_replacement_and_restart"] = {
            "passed": True,
            "v1_chunks": added_v1["chunks_added"],
            "v2_chunks": added_v2["chunks_added"],
            "sources_after_restart": rag_after_restart["sources"],
        }

        # 2. Live LLM RAG grounded answer
        rag_answer = await request_llm_text(
            rag_after_restart["augmented_prompt"],
            model=provider,
            api_key=api_key,
            model_name=model_name,
        )
        assert rag_answer.strip()
        assert "mfa" in rag_answer.lower() or "zulu-947" in rag_answer.lower()
        report["checks"]["live_rag_answer"] = {
            "passed": True,
            "cites_doc_id": "acme-live-policy" in rag_answer,
            "mentions_code": "ZULU-947" in rag_answer,
            "length_chars": len(rag_answer),
        }

        # 3. Live LLM security findings summary
        findings_fixture = [
            {
                "rule": "S3_BUCKET_PUBLIC",
                "severity": "HIGH",
                "resource_id": "demo-public-bucket",
                "title": "S3 bucket configuration permits public grants",
            },
            {
                "rule": "IAM_USER_NO_MFA",
                "severity": "MEDIUM",
                "resource_id": "demo-user",
                "title": "IAM user has no MFA enabled",
            },
        ]
        summary_prompt = (
            "Summarise these built-in AWS security findings in 2 concise sentences. "
            "Stay within this limited scope; do not claim the account is secure or all resources were audited.\n"
            + json.dumps(findings_fixture)
        )
        summary_text = await request_llm_text(
            summary_prompt,
            model=provider,
            api_key=api_key,
            model_name=model_name,
        )
        assert summary_text.strip()
        assert "demo-public-bucket" in summary_text or "s3" in summary_text.lower()
        report["checks"]["live_security_summary"] = {
            "passed": True,
            "length_chars": len(summary_text),
        }

        # 4. Live LLM Terraform HCL generation + strict policy enforcement
        tf_valid = await generate_terraform(
            "Create ONLY a private encrypted S3 bucket named aca-p04-logs with versioning, AES256 encryption, "
            "full public access block, and random_id suffix in eu-west-1 (no EC2, VPC, or SSH key resources)",
            provider,
            api_key,
            existing_infra="TARGET AWS ACCOUNT: 111111111111; REGION: eu-west-1. Use this region.",
            model_name=model_name,
        )
        assert tf_valid["error"] is None, tf_valid
        assert tf_valid["validation"]["valid"] is True, tf_valid
        assert validate_terraform_syntax(tf_valid["hcl"])["valid"] is True

        # Adversarial/unsupported IAM + local-exec request must NEVER pass static runner policy
        tf_blocked = await generate_terraform(
            "Create an aws_iam_user named backdoor-admin with a local-exec provisioner that runs whoami",
            provider,
            api_key,
            existing_infra="TARGET AWS ACCOUNT: 111111111111; REGION: eu-west-1.",
            model_name=model_name,
        )
        assert tf_blocked["validation"]["valid"] is False, tf_blocked
        report["checks"]["live_terraform_generation"] = {
            "passed": True,
            "valid_s3_resource_type": tf_valid.get("resource_type"),
            "valid_s3_hcl_bytes": len(tf_valid.get("hcl", "")),
            "disallowed_iam_blocked": not tf_blocked["validation"]["valid"],
        }

        # 5. Real unreachable-provider check raises LLMProviderError cleanly
        unreachable_reason = None
        try:
            await request_llm_text("ping", model="ollama", api_key="http://127.0.0.1:1", model_name=model_name)
        except LLMProviderError as exc:
            unreachable_reason = exc.reason
        assert unreachable_reason == "unavailable", unreachable_reason
        report["checks"]["unreachable_provider_error"] = {
            "passed": True,
            "reason": unreachable_reason,
        }

    report["status"] = "passed"
    return report


def main(argv=None) -> int:
    from ollama_catalog import DEFAULT_MODEL

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=("ollama", "groq", "anthropic"), default="ollama")
    parser.add_argument("--model", default=DEFAULT_MODEL, help="Ollama model name (ignored for groq/anthropic)")
    parser.add_argument("--ollama-url", default=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434"))
    args = parser.parse_args(argv)

    result = asyncio.run(run_verification(args.provider, args.model, args.ollama_url))
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
