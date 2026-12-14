"""Opt-in lease-locked background scheduler for read-only AWS scan and cost jobs (Phase 4.2)."""
from __future__ import annotations

import os
from typing import Any

from services.action_identity import actor
from services.aws_connection import _call_verify, verify_connection
from services.notifications import evaluate_schedule_notifications


def scheduler_enabled() -> bool:
    raw = os.getenv("ACA_SCHEDULER_ENABLED", "false").strip().lower()
    if raw not in ("true", "false"):
        raise ValueError("ACA_SCHEDULER_ENABLED must be true or false")
    return raw == "true"


def process_due_schedules(
    queue,
    *,
    now: float | None = None,
    force: bool = False,
    max_per_tick: int = 10,
    verifier=None,
) -> list[dict[str, Any]]:
    """Claim due read-only schedules atomically and enqueue them onto the durable job queue."""
    if not force and not scheduler_enabled():
        return []
    store = queue.store
    enqueued: list[dict[str, Any]] = []
    verify_fn = verifier if verifier is not None else verify_connection

    for _ in range(max_per_tick):
        schedule = store.claim_due_schedule(now=now)
        if schedule is None:
            break
        schedule_id = schedule["schedule_id"]
        operation = schedule["operation"]
        if operation not in store.SCHEDULED_OPERATIONS:
            store.update_schedule_run(schedule_id, last_status="invalid_operation")
            continue
        try:
            connection = _call_verify(verify_fn, schedule["region"], schedule.get("account_id", ""), "read")
        except Exception:
            store.update_schedule_run(schedule_id, last_status="identity_error")
            continue

        arguments: dict[str, Any] = {
            "region": connection.region,
            "expected_account_id": connection.account_id,
        }
        token = actor.set({"operator": "scheduler", "kind": "schedule", "role": "viewer"})
        try:
            job = queue.submit(operation, arguments, connection.identity)
        finally:
            actor.reset(token)

        # Tag the durable job with its originating schedule_id for post-completion alerts.
        with store._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT payload FROM jobs WHERE job_id = ?", (job["job_id"],)).fetchone()
            if row:
                import json
                payload = json.loads(row[0])
                payload["schedule_id"] = schedule_id
                conn.execute("UPDATE jobs SET payload = ? WHERE job_id = ?", (json.dumps(payload), job["job_id"]))
            conn.commit()

        store.update_schedule_run(schedule_id, last_job_id=job["job_id"], last_status="queued")
        enqueued.append({"schedule_id": schedule_id, "job_id": job["job_id"], "operation": operation})

    return enqueued


def handle_scheduled_job_result(
    store,
    job: dict[str, Any],
    result: dict[str, Any] | None = None,
    *,
    error: str | None = None,
    http_client=None,
    webhook_config=None,
) -> list[dict[str, Any]]:
    schedule_id = job.get("schedule_id") if isinstance(job, dict) else None
    if not schedule_id:
        return []
    schedule = store.get_schedule(schedule_id)
    if schedule is None:
        return []
    if error:
        store.update_schedule_run(schedule_id, last_status="failed")
        return []
    return evaluate_schedule_notifications(
        schedule,
        job,
        result or {},
        store,
        http_client=http_client,
        webhook_config=webhook_config,
    )
