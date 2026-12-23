"""Phase 5.4 tests: release CI workflow invariants, E2E spec coverage, and docs consistency."""
from __future__ import annotations

from pathlib import Path
import re

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_release_workflow_covers_all_five_images_sboms_and_verification_gate():
    release_yml = REPO_ROOT / ".github" / "workflows" / "release.yml"
    assert release_yml.is_file()
    content = release_yml.read_text(encoding="utf-8")

    # Tag trigger + dry-run workflow_dispatch
    assert "'v*.*.*'" in content
    assert "workflow_dispatch:" in content
    assert "publish_images:" in content

    # Least-privilege top-level permissions and verify gate before build-images
    assert "permissions:\n  contents: read" in content
    assert "needs: verify" in content
    assert "python -m runner.smoke" in content

    # All 5 container images and their Dockerfiles exist
    expected_dockerfiles = (
        ("aca-backend", "backend/Dockerfile"),
        ("aca-frontend", "frontend/Dockerfile"),
        ("aca-terraform-runner", "backend/runner/Dockerfile.runner"),
        ("aca-terraform-egress", "backend/runner/Dockerfile.egress"),
        ("aca-terraform-job", "backend/runner/Dockerfile.job"),
    )
    for image, dockerfile in expected_dockerfiles:
        assert f"image: {image}" in content
        assert f"./{dockerfile}" in content
        assert (REPO_ROOT / dockerfile).is_file(), f"Missing Dockerfile {dockerfile}"

    # Supply-chain artifacts: provenance, SPDX SBOMs, digests, checksums, tag-only release
    assert "anchore/sbom-action@" in content
    assert "spdx-json" in content
    assert "RELEASE_DIGESTS.txt" in content
    assert "SHA256SUMS.txt" in content
    assert "if: github.ref_type == 'tag'" in content


def test_checks_workflow_preserves_all_five_ci_jobs():
    checks_yml = (REPO_ROOT / ".github" / "workflows" / "checks.yml").read_text(encoding="utf-8")
    for job_name in ("backend:", "frontend:", "browser:", "vector-store:", "terraform-isolation:"):
        assert re.search(rf"^\s{{2}}{re.escape(job_name)}", checks_yml, re.MULTILINE), f"Missing job {job_name}"


def test_playwright_e2e_and_browser_runtime_cover_phase5_flows():
    spec = (REPO_ROOT / "frontend" / "e2e" / "workflow.spec.js").read_text(encoding="utf-8")
    runtime = (REPO_ROOT / "backend" / "tests" / "browser_runtime.py").read_text(encoding="utf-8")

    assert "_seed_posture_snapshots" in runtime
    assert "Multi-Region & Multi-Account Posture Trends" in spec
    assert "/tools/get_compliance_mapping" in spec
    assert "/tools/list_remediation_playbooks" in spec


def test_readme_and_architecture_docs_match_current_scope():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    arch = (REPO_ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")

    for snippet in (
        "11 AWS services",
        "20 deterministic rules",
        "CIS AWS Foundations Benchmark v3.0",
        "SOC 2",
        "8 deterministic",
        "docs/architecture.md",
        ".github/workflows/release.yml",
    ):
        assert snippet in readme, f"README.md missing expected reference: {snippet}"

    for snippet in ("```mermaid", "app_data", "chroma_data", "terraform_workdirs", "runner_control", "runner_credentials"):
        assert snippet in arch, f"docs/architecture.md missing expected section: {snippet}"
