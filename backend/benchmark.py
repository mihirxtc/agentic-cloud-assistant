"""Authenticated endpoint benchmark against the current FastAPI + FastMCP API.

Authenticate with either:
  - ACA_MCP_TOKEN (Bearer token), or
  - ACA_OPERATOR_USERNAME + ACA_OPERATOR_PASSWORD (browser session + CSRF).

Failed HTTP responses (non-2xx) or invalid payloads are recorded as failures and
excluded from timing statistics.
"""

from datetime import datetime, timezone
import json
import os
import statistics
import time

import httpx

BASE_URL = os.getenv("ACA_BASE_URL", "http://localhost:8000").rstrip("/")
ORIGIN = os.getenv("ACA_ORIGIN", BASE_URL)
RUNS = int(os.getenv("ACA_BENCHMARK_RUNS", "3"))
TIMEOUT = float(os.getenv("ACA_BENCHMARK_TIMEOUT", "60"))
JOB_POLL_TIMEOUT = float(os.getenv("ACA_BENCHMARK_JOB_TIMEOUT", "120"))


def _authenticate(client: httpx.Client) -> dict:
    """Return request headers authenticated via Bearer token or browser session + CSRF."""
    token = os.getenv("ACA_MCP_TOKEN", "").strip()
    if token:
        return {"Authorization": f"Bearer {token}"}

    username = os.getenv("ACA_OPERATOR_USERNAME", "").strip()
    password = os.getenv("ACA_OPERATOR_PASSWORD", "")
    if username and password:
        resp = client.post(
            f"{BASE_URL}/auth/login",
            headers={"Origin": ORIGIN, "X-ACA-Client": "browser"},
            json={"username": username, "password": password},
        )
        if resp.status_code != 200:
            raise RuntimeError(f"Login failed with HTTP {resp.status_code}: {resp.text[:200]}")
        csrf = resp.json().get("csrf_token", "")
        return {
            "Origin": ORIGIN,
            "X-CSRF-Token": csrf,
            "X-ACA-Client": "browser",
        }

    raise RuntimeError(
        "Set ACA_MCP_TOKEN or ACA_OPERATOR_USERNAME + ACA_OPERATOR_PASSWORD before running benchmark.py"
    )


def _call(fn):
    """Call fn() once, return (elapsed_seconds, httpx.Response)."""
    t0 = time.perf_counter()
    resp = fn()
    elapsed = time.perf_counter() - t0
    return elapsed, resp


def _poll_job(client: httpx.Client, headers: dict, job_id: str, timeout: float = JOB_POLL_TIMEOUT) -> httpx.Response:
    """Poll GET /jobs/{job_id} until terminal status or timeout."""
    deadline = time.monotonic() + timeout
    terminal = {"complete", "failed", "interrupted", "cancelled", "reconciliation_required"}
    while time.monotonic() < deadline:
        resp = client.get(f"{BASE_URL}/jobs/{job_id}", headers=headers)
        if resp.status_code != 200:
            return resp
        status = resp.json().get("status")
        if status in terminal:
            return resp
        time.sleep(0.5)
    raise TimeoutError(f"Job {job_id} did not finish within {timeout}s")


def benchmark(label: str, fn, runs: int = RUNS, validator=None) -> dict:
    """Call fn() `runs` times, validating 2xx status + JSON payload, and return timing stats."""
    print(f"\n{'─' * 60}")
    print(f"  {label}")
    print(f"{'─' * 60}")

    times = []
    errors = []
    last_status = None
    last_body = None

    for i in range(1, runs + 1):
        try:
            elapsed, resp = _call(fn)
            last_status = resp.status_code
            try:
                body = resp.json()
                serialized = json.dumps(body)
                preview = serialized[:120] + ("…" if len(serialized) > 120 else "")
            except Exception:
                body = None
                preview = resp.text[:120]
            last_body = preview

            if not (200 <= resp.status_code < 300):
                msg = f"HTTP {resp.status_code}: {preview}"
                print(f"  run {i}/{runs}  FAILED ({msg})")
                errors.append(msg)
                times.append(None)
                continue

            if validator is not None and (body is None or not validator(body)):
                msg = f"Payload validation failed: {preview}"
                print(f"  run {i}/{runs}  FAILED ({msg})")
                errors.append(msg)
                times.append(None)
                continue

            times.append(elapsed)
            print(f"  run {i}/{runs}  {elapsed:6.3f}s  HTTP {last_status}")
        except Exception as exc:
            print(f"  run {i}/{runs}  ERROR: {exc}")
            errors.append(str(exc))
            times.append(None)

    good = [t for t in times if t is not None]
    failed = runs - len(good)

    if good:
        stats = {
            "min_s": round(min(good), 3),
            "max_s": round(max(good), 3),
            "mean_s": round(statistics.mean(good), 3),
            "median_s": round(statistics.median(good), 3),
        }
        print(
            f"\n  min={stats['min_s']}s  max={stats['max_s']}s  "
            f"mean={stats['mean_s']}s  median={stats['median_s']}s  (failed={failed})"
        )
        print(f"  last response preview: {last_body}")
    else:
        stats = {"min_s": None, "max_s": None, "mean_s": None, "median_s": None}
        print("  All runs failed — no timing stats available.")

    return {
        "endpoint": label,
        "runs": runs,
        "successful": len(good),
        "failed": failed,
        "status_code": last_status,
        "errors": errors,
        "raw_s": [round(t, 3) if t is not None else None for t in times],
        **stats,
    }


def run_all_benchmarks() -> list:
    """Authenticate and benchmark current REST, MCP tool, RAG, and job endpoints."""
    region = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
    model = os.getenv("ACA_BENCHMARK_MODEL", "ollama")

    with httpx.Client(timeout=TIMEOUT) as client:
        headers = _authenticate(client)
        results = []

        results.append(
            benchmark(
                "GET /health",
                lambda: client.get(f"{BASE_URL}/health"),
                validator=lambda body: body.get("status") == "ok",
            )
        )

        results.append(
            benchmark(
                "GET /ready",
                lambda: client.get(f"{BASE_URL}/ready", headers=headers),
                validator=lambda body: body.get("status") == "ready",
            )
        )

        results.append(
            benchmark(
                "POST /tools/health_check",
                lambda: client.post(f"{BASE_URL}/tools/health_check", headers=headers),
                validator=lambda body: body.get("status") == "ok",
            )
        )

        results.append(
            benchmark(
                "POST /tools/rag_list_documents",
                lambda: client.post(f"{BASE_URL}/tools/rag_list_documents", headers=headers),
                validator=lambda body: isinstance(body.get("documents"), list) and not body.get("error"),
            )
        )

        results.append(
            benchmark(
                f"POST /tools/rag_query_tool ({model})",
                lambda: client.post(
                    f"{BASE_URL}/tools/rag_query_tool",
                    headers=headers,
                    json={"question": "How should I secure an S3 bucket?", "model": model},
                ),
                validator=lambda body: isinstance(body.get("answer"), str) and bool(body["answer"]),
            )
        )

        results.append(
            benchmark(
                "GET /jobs",
                lambda: client.get(f"{BASE_URL}/jobs", headers=headers),
                validator=lambda body: isinstance(body.get("jobs"), list),
            )
        )

        if os.getenv("ACA_BENCHMARK_INCLUDE_AWS", "").lower() in ("1", "true", "yes"):
            identity_resp = client.get(
                f"{BASE_URL}/auth/aws-identity",
                headers=headers,
                params={"region": region},
            )
            identity_resp.raise_for_status()
            account_id = identity_resp.json()["aws_identity"]["account_id"]

            def _run_scan_job():
                submit = client.post(
                    f"{BASE_URL}/tools/full_aws_scan",
                    headers=headers,
                    json={"region": region, "expected_account_id": account_id},
                )
                if submit.status_code != 200:
                    return submit
                job_id = submit.json().get("job_id")
                return _poll_job(client, headers, job_id) if job_id else submit

            results.append(
                benchmark(
                    "POST /tools/full_aws_scan + /jobs/{id}",
                    _run_scan_job,
                    validator=lambda body: body.get("status") == "complete" or "ec2" in body,
                )
            )

    return results


def print_summary(results: list) -> None:
    """Print a compact summary table after all benchmarks complete."""
    print(f"\n{'═' * 72}")
    print("  BENCHMARK SUMMARY")
    print(f"{'═' * 72}")
    print(f"  {'Endpoint':<40} {'ok/run':>6}  {'mean':>7}  {'median':>7}  {'max':>7}")
    print(f"  {'-' * 40} {'-' * 6}  {'-' * 7}  {'-' * 7}  {'-' * 7}")

    for r in results:
        name = r["endpoint"]
        if len(name) > 40:
            name = name[:37] + "…"
        ratio = f"{r['successful']}/{r['runs']}"
        mean = f"{r['mean_s']:>6.3f}s" if r["mean_s"] is not None else "    N/A"
        median = f"{r['median_s']:>6.3f}s" if r["median_s"] is not None else "    N/A"
        hi = f"{r['max_s']:>6.3f}s" if r["max_s"] is not None else "    N/A"
        print(f"  {name:<40} {ratio:>6}  {mean}  {median}  {hi}")

    print(f"{'═' * 72}\n")


def save_results(results: list, path: str = "benchmark_results.json") -> None:
    """Write results + metadata to JSON."""
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "base_url": BASE_URL,
        "runs_per_endpoint": RUNS,
        "timeout_s": TIMEOUT,
        "results": results,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"  Results saved → {path}")


if __name__ == "__main__":
    print(f"\n{'═' * 60}")
    print("  Agentic Cloud Assistant — Endpoint Benchmark")
    print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Target: {BASE_URL}   Runs per endpoint: {RUNS}")
    print(f"{'═' * 60}")

    results = run_all_benchmarks()
    print_summary(results)
    save_results(results)
