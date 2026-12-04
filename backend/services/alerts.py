"""Operational health alerts for worker, runner, backups, storage and reconciliation (P1.2)."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
from typing import Any, Callable

from services.jobs import Jobs, LEASE_SECONDS, PRUNABLE_READ_OPERATIONS, PRUNABLE_STATUSES
from services.storage import chroma_directory, get_execution_store

DEFAULT_BACKUP_MAX_AGE_HOURS = 24.0
DEFAULT_STORAGE_WARN_MB = 250.0
DEFAULT_STORAGE_CRIT_MB = 1000.0


def _directory_bytes(path: Path) -> int:
    if not path.exists():
        return 0
    total = 0
    for item in path.rglob("*"):
        if item.is_file() and not item.is_symlink():
            try:
                total += item.stat().st_size
            except OSError:
                continue
    return total


def _float_env(name: str, default: float, minimum: float = 0.0) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if value >= minimum else default


def record_backup_status(store=None, *, status: str, now: float | None = None) -> dict[str, Any]:
    """Record the outcome of the latest operator backup in SQLite metadata."""
    if status not in ("ok", "failed"):
        raise ValueError("Backup status must be 'ok' or 'failed'")
    store = store or get_execution_store()
    store.initialize()
    ts = time.time() if now is None else float(now)
    iso = datetime.fromtimestamp(ts, timezone.utc).isoformat()
    with store._connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("INSERT OR REPLACE INTO metadata VALUES ('last_backup_status', ?)", (status,))
        conn.execute("INSERT OR REPLACE INTO metadata VALUES ('last_backup_at', ?)", (str(ts),))
        conn.commit()
    return {"status": status, "recorded_at": iso, "timestamp": ts}


def evaluate_alerts(
    store=None,
    *,
    runner_readiness: Callable[[], dict[str, Any]] | None = None,
    chroma_dir: Path | None = None,
    now: float | None = None,
    backup_max_age_hours: float | None = None,
    storage_warn_mb: float | None = None,
    storage_crit_mb: float | None = None,
) -> dict[str, Any]:
    """Evaluate all operational alert conditions without exposing secrets or raw payloads."""
    store = store or get_execution_store()
    store.initialize()
    queue = Jobs(store)
    ts = time.time() if now is None else float(now)
    max_backup_hours = _float_env("ACA_BACKUP_MAX_AGE_HOURS", DEFAULT_BACKUP_MAX_AGE_HOURS, 0.1) if backup_max_age_hours is None else float(backup_max_age_hours)
    warn_mb = _float_env("ACA_STORAGE_WARN_MB", DEFAULT_STORAGE_WARN_MB, 1.0) if storage_warn_mb is None else float(storage_warn_mb)
    crit_mb = _float_env("ACA_STORAGE_CRIT_MB", DEFAULT_STORAGE_CRIT_MB, warn_mb) if storage_crit_mb is None else float(storage_crit_mb)

    alerts: list[dict[str, Any]] = []

    with store._connection() as conn:
        meta = dict(conn.execute("SELECT key, value FROM metadata").fetchall())
        reconcile_jobs = conn.execute(
            "SELECT job_id, payload FROM jobs WHERE status='reconciliation_required'"
        ).fetchall()
        all_jobs = conn.execute("SELECT payload FROM jobs").fetchall()
        exec_rows = conn.execute("SELECT execution_id, payload FROM executions").fetchall()
        lock_rows = conn.execute("SELECT lock_key, execution_id FROM action_locks").fetchall()

    # 1. Worker heartbeat / liveness
    hb_raw = meta.get("job_worker_heartbeat")
    hb_age = None
    worker_ok = False
    if hb_raw is not None:
        try:
            delta = ts - float(hb_raw)
            hb_age = round(max(0.0, delta), 1)
            worker_ok = -5.0 <= delta < LEASE_SECONDS
        except ValueError:
            worker_ok = False
    if not worker_ok:
        alerts.append({
            "code": "worker_missing",
            "severity": "critical",
            "message": "Background job worker heartbeat is missing or expired.",
            "remediation": "Check job-worker logs and container health (`docker compose ps job-worker`), then restart job-worker.",
            "details": {"last_heartbeat_age_seconds": hb_age, "lease_seconds": LEASE_SECONDS},
        })

    # 2. Isolated Terraform runner availability
    if runner_readiness is None:
        from services.runner_client import readiness as default_runner_readiness
        runner_readiness = default_runner_readiness
    try:
        runner_state = runner_readiness()
    except Exception:
        runner_state = {"ready": False, "error": "Runner readiness probe failed"}
    runner_ok = bool(isinstance(runner_state, dict) and runner_state.get("ready"))
    if not runner_ok:
        alerts.append({
            "code": "runner_unavailable",
            "severity": "critical",
            "message": "Isolated Terraform runner is unavailable or misconfigured.",
            "remediation": "Inspect terraform-runner logs, ACA_JOB_IMAGE digest, runner_credentials/token, and aca_terraform_jobs network.",
            "details": {"ready": False},
        })

    # 3. Reconciliation-required jobs & uncertain executions
    uncertain_exec_ids: set[str] = set()
    for _, payload in reconcile_jobs:
        try:
            job = json.loads(payload)
            if job.get("execution_id"):
                uncertain_exec_ids.add(str(job["execution_id"]))
        except ValueError:
            continue
    for exec_id, payload in exec_rows:
        try:
            entry = json.loads(payload)
            if entry.get("status") == "uncertain":
                uncertain_exec_ids.add(str(exec_id))
        except ValueError:
            continue
    if reconcile_jobs or uncertain_exec_ids:
        alerts.append({
            "code": "reconciliation_required",
            "severity": "critical",
            "message": f"{len(reconcile_jobs)} job(s) / {len(uncertain_exec_ids)} uncertain execution(s) require manual inspection and reconciliation.",
            "remediation": "Run inspect_interrupted_action and reconcile_action after verifying runner evidence and AWS state; never bypass locks.",
            "details": {
                "reconciliation_jobs": len(reconcile_jobs),
                "uncertain_execution_ids": sorted(uncertain_exec_ids),
                "active_locks": len(lock_rows),
            },
        })

    # 4. Backup freshness and status
    backup_status = meta.get("last_backup_status")
    backup_at_raw = meta.get("last_backup_at")
    backup_age_hours = None
    if backup_at_raw is not None:
        try:
            backup_age_hours = round(max(0.0, (ts - float(backup_at_raw)) / 3600.0), 2)
        except ValueError:
            backup_age_hours = None
    if backup_status == "failed":
        alerts.append({
            "code": "backup_failed",
            "severity": "critical",
            "message": "The last recorded backup failed.",
            "remediation": "Inspect backup script logs, fix disk/encryption errors, re-run the stopped-stack five-volume backup, and record status.",
            "details": {"last_backup_status": "failed", "last_backup_age_hours": backup_age_hours},
        })
    elif backup_status != "ok" or backup_age_hours is None or backup_age_hours > max_backup_hours:
        alerts.append({
            "code": "backup_stale",
            "severity": "warning",
            "message": "No recent successful backup is recorded within the retention window.",
            "remediation": "Run the five-volume encrypted backup procedure in docs/operations.md and run `python -m services.alerts record-backup --status ok`.",
            "details": {
                "last_backup_status": backup_status or "never_recorded",
                "last_backup_age_hours": backup_age_hours,
                "max_age_hours": max_backup_hours,
            },
        })

    # 5. Storage growth & unpruned read-only job results
    sqlite_bytes = store.path.stat().st_size if store.path.exists() else 0
    data_bytes = _directory_bytes(store.data_dir)
    chroma_path = Path(chroma_dir) if chroma_dir is not None else chroma_directory()
    chroma_bytes = _directory_bytes(chroma_path)
    total_mb = round((data_bytes + chroma_bytes) / (1024 * 1024), 2)

    unpruned_read_jobs = 0
    for (payload,) in all_jobs:
        try:
            job = json.loads(payload)
        except ValueError:
            continue
        if (
            job.get("status") in PRUNABLE_STATUSES
            and job.get("operation") in PRUNABLE_READ_OPERATIONS
            and not job.get("execution_id")
            and "result" in job
            and not job.get("result_pruned_at")
        ):
            unpruned_read_jobs += 1

    if total_mb >= crit_mb:
        alerts.append({
            "code": "storage_growth",
            "severity": "critical",
            "message": f"Local persistent storage ({total_mb} MiB) exceeded critical threshold ({crit_mb} MiB).",
            "remediation": "Run `python -m services.jobs prune` and archive/compact old workspaces or expand volume capacity.",
            "details": {"total_mib": total_mb, "threshold_mib": crit_mb, "unpruned_read_jobs": unpruned_read_jobs},
        })
    elif total_mb >= warn_mb:
        alerts.append({
            "code": "storage_growth",
            "severity": "warning",
            "message": f"Local persistent storage ({total_mb} MiB) exceeded warning threshold ({warn_mb} MiB).",
            "remediation": "Run `python -m services.jobs prune` or review ACA_JOB_RETENTION_DAYS / ACA_MAX_STORED_JOBS.",
            "details": {"total_mib": total_mb, "threshold_mib": warn_mb, "unpruned_read_jobs": unpruned_read_jobs},
        })

    severities = {a["severity"] for a in alerts}
    overall = "critical" if "critical" in severities else "warning" if "warning" in severities else "ok"

    return {
        "status": overall,
        "evaluated_at": datetime.fromtimestamp(ts, timezone.utc).isoformat(),
        "alerts": alerts,
        "metrics": {
            "worker_ready": worker_ok,
            "worker_heartbeat_age_seconds": hb_age,
            "runner_ready": runner_ok,
            "reconciliation_required_jobs": len(reconcile_jobs),
            "uncertain_executions": len(uncertain_exec_ids),
            "active_action_locks": len(lock_rows),
            "last_backup_status": backup_status or "never_recorded",
            "last_backup_age_hours": backup_age_hours,
            "sqlite_bytes": sqlite_bytes,
            "data_dir_bytes": data_bytes,
            "chroma_dir_bytes": chroma_bytes,
            "total_storage_mib": total_mb,
            "unpruned_read_jobs": unpruned_read_jobs,
            "queue_depth": sum(1 for (p,) in all_jobs if '"status": "queued"' in p or '"status":"queued"' in p),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate operational health alerts or record backup status.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="Evaluate worker, runner, reconciliation, backup, and storage alerts")
    rec = sub.add_parser("record-backup", help="Record outcome of the latest operator backup in SQLite metadata")
    rec.add_argument("--status", choices=("ok", "failed"), required=True)
    args = parser.parse_args(argv)

    from dotenv import load_dotenv
    from services.logging_config import configure_logging

    load_dotenv()
    configure_logging()

    if args.command == "record-backup":
        result = record_backup_status(status=args.status)
        print(json.dumps(result, indent=2))
        return 0

    report = evaluate_alerts()
    print(json.dumps(report, indent=2))
    if report["status"] == "critical":
        return 2
    if report["status"] == "warning":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
