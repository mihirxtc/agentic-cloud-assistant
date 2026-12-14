"""Webhook notification delivery for scheduled scan HIGH findings and FinOps alerts (Phase 4.2)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from services.logging_config import redact_text

WEBHOOK_FORMATS = ("generic", "slack")


@dataclass(frozen=True)
class WebhookConfig:
    url: str = ""
    format: str = "generic"
    secret: str = ""
    timeout_seconds: int = 10
    allow_insecure_http: bool = False

    @property
    def configured(self) -> bool:
        return bool(self.url)

    @classmethod
    def from_env(cls) -> "WebhookConfig":
        raw_url = os.getenv("ACA_WEBHOOK_URL", "").strip()
        fmt = os.getenv("ACA_WEBHOOK_FORMAT", "generic").strip().lower() or "generic"
        if fmt not in WEBHOOK_FORMATS:
            raise ValueError(f"ACA_WEBHOOK_FORMAT must be one of: {', '.join(WEBHOOK_FORMATS)}")
        allow_raw = os.getenv("ACA_WEBHOOK_ALLOW_INSECURE_HTTP", "false").strip().lower()
        if allow_raw not in ("true", "false"):
            raise ValueError("ACA_WEBHOOK_ALLOW_INSECURE_HTTP must be true or false")
        allow_http = allow_raw == "true"
        timeout_raw = os.getenv("ACA_WEBHOOK_TIMEOUT_SECONDS", "10").strip()
        try:
            timeout = int(timeout_raw)
        except ValueError as exc:
            raise ValueError("ACA_WEBHOOK_TIMEOUT_SECONDS must be an integer between 2 and 30") from exc
        if not 2 <= timeout <= 30:
            raise ValueError("ACA_WEBHOOK_TIMEOUT_SECONDS must be between 2 and 30")
        if raw_url:
            parts = urlsplit(raw_url)
            local_host = parts.hostname in ("localhost", "127.0.0.1", "::1")
            allowed_schemes = ("https", "http") if (allow_http or local_host) else ("https",)
            if (
                parts.scheme not in allowed_schemes
                or not parts.hostname
                or parts.username
                or parts.password
            ):
                raise ValueError("ACA_WEBHOOK_URL must be a valid https:// URL without embedded credentials")
        secret = os.getenv("ACA_WEBHOOK_SECRET", "").strip()
        return cls(
            url=raw_url,
            format=fmt,
            secret=secret,
            timeout_seconds=timeout,
            allow_insecure_http=allow_http,
        )


def _format_payload(event: dict[str, Any], fmt: str) -> dict[str, Any]:
    safe_summary = redact_text(str(event.get("summary") or ""))[:500]
    safe_items = [
        {k: redact_text(str(v))[:200] if isinstance(v, str) else v for k, v in item.items()}
        for item in (event.get("items") or [])[:20]
        if isinstance(item, dict)
    ]
    base = {
        "source": "agentic-cloud-assistant",
        "event_type": str(event.get("event_type") or "alert"),
        "severity": str(event.get("severity") or "HIGH"),
        "schedule_id": str(event.get("schedule_id") or ""),
        "schedule_name": redact_text(str(event.get("schedule_name") or ""))[:128],
        "job_id": str(event.get("job_id") or ""),
        "account_id": str(event.get("account_id") or ""),
        "region": str(event.get("region") or ""),
        "summary": safe_summary,
        "items": safe_items,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    if fmt == "slack":
        lines = [
            f"*[{base['severity']}] {base['event_type']}* — AWS `{base['account_id'] or 'default'}` ({base['region']})",
            safe_summary,
        ]
        for item in safe_items[:10]:
            label = item.get("rule") or item.get("budget_name") or item.get("metric") or "item"
            detail = item.get("resource_id") or item.get("status") or item.get("value") or ""
            lines.append(f"• `{label}` {detail}".strip())
        return {"text": "\n".join(lines), "aca_event": base}
    return base


def deliver_webhook(
    event: dict[str, Any],
    *,
    config: WebhookConfig | None = None,
    http_client: httpx.Client | None = None,
    store=None,
) -> dict[str, Any]:
    cfg = config if config is not None else WebhookConfig.from_env()
    payload = _format_payload(event, cfg.format)
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    summary = redact_text(str(event.get("summary") or ""))[:500]

    if not cfg.configured:
        record = {
            "status": "skipped_unconfigured",
            "http_status": None,
            "summary": summary,
        }
        if store is not None:
            return store.record_notification_delivery(
                str(event.get("event_type") or "alert"),
                status="skipped_unconfigured",
                schedule_id=str(event.get("schedule_id") or ""),
                job_id=str(event.get("job_id") or ""),
                account_id=str(event.get("account_id") or ""),
                region=str(event.get("region") or ""),
                severity=str(event.get("severity") or "HIGH"),
                http_status=None,
                summary=summary,
            )
        return record

    headers = {"Content-Type": "application/json", "User-Agent": "agentic-cloud-assistant/4.2"}
    if cfg.secret:
        sig = hmac.new(cfg.secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        headers["X-ACA-Signature"] = f"sha256={sig}"

    status = "failed"
    http_status: int | None = None
    try:
        if http_client is not None:
            response = http_client.post(cfg.url, content=body, headers=headers)
        else:
            with httpx.Client(timeout=cfg.timeout_seconds, follow_redirects=False) as client:
                response = client.post(cfg.url, content=body, headers=headers)
        http_status = int(response.status_code)
        if 200 <= http_status < 300:
            status = "delivered"
    except Exception:
        status = "failed"

    if store is not None:
        return store.record_notification_delivery(
            str(event.get("event_type") or "alert"),
            status=status,
            schedule_id=str(event.get("schedule_id") or ""),
            job_id=str(event.get("job_id") or ""),
            account_id=str(event.get("account_id") or ""),
            region=str(event.get("region") or ""),
            severity=str(event.get("severity") or "HIGH"),
            http_status=http_status,
            summary=summary,
        )
    return {"status": status, "http_status": http_status, "summary": summary}


def evaluate_schedule_notifications(
    schedule: dict[str, Any],
    job: dict[str, Any],
    result: dict[str, Any],
    store,
    *,
    http_client: httpx.Client | None = None,
    webhook_config: WebhookConfig | None = None,
) -> list[dict[str, Any]]:
    """Inspect a completed scheduled read job and emit notifications on new HIGH findings or cost/budget alerts."""
    if not isinstance(result, dict):
        return []
    operation = schedule.get("operation")
    schedule_id = schedule["schedule_id"]
    identity = result.get("aws_identity") or job.get("aws_identity") or {}
    account_id = str(identity.get("account_id") or schedule.get("account_id") or "")
    region = str(identity.get("region") or schedule.get("region") or "")
    job_id = str(job.get("job_id") or "")
    deliveries: list[dict[str, Any]] = []
    notified_at: float | None = None

    if operation == "full_aws_scan":
        from services.scan_coverage import assessment
        finding_states = store.active_finding_states_map()
        assessed = assessment(result, finding_states=finding_states)
        scan_status = assessed.get("status", "failed")
        if scan_status == "failed":
            store.update_schedule_run(schedule_id, last_status="scan_failed")
            return []
        active_high = [
            f for f in (assessed.get("findings") or [])
            if f.get("severity") == "HIGH"
            and f.get("lifecycle_state") != "suppressed"
            and f.get("finding_id")
        ]
        current_ids = sorted({f["finding_id"] for f in active_high})
        previous_ids = set(schedule.get("last_high_finding_ids") or [])
        new_high = [f for f in active_high if f["finding_id"] not in previous_ids]

        if schedule.get("notify_on_new_high") and new_high:
            event = {
                "event_type": "new_high_findings",
                "severity": "HIGH",
                "schedule_id": schedule_id,
                "schedule_name": schedule.get("name", ""),
                "job_id": job_id,
                "account_id": account_id,
                "region": region,
                "summary": f"{len(new_high)} new active HIGH security finding(s) detected in scheduled scan '{schedule.get('name', '')}'.",
                "items": [
                    {
                        "finding_id": f.get("finding_id", ""),
                        "rule": f.get("rule", ""),
                        "resource_type": f.get("resource_type", ""),
                        "resource_id": f.get("resource_id", ""),
                        "title": f.get("title", ""),
                    }
                    for f in new_high
                ],
            }
            delivery = deliver_webhook(event, config=webhook_config, http_client=http_client, store=store)
            deliveries.append(delivery)
            notified_at = time.time()

        store.update_schedule_run(
            schedule_id,
            last_status=scan_status,
            last_notified_at=notified_at,
            last_high_finding_ids=current_ids,
        )
        return deliveries

    if operation == "estimate_costs":
        cost_status = str(result.get("status") or "complete")
        if schedule.get("notify_on_budget_alert"):
            budgets_block = result.get("budgets") if isinstance(result.get("budgets"), dict) else {}
            if budgets_block.get("status") == "ok":
                alert_budgets = [
                    b for b in (budgets_block.get("budgets") or [])
                    if isinstance(b, dict) and b.get("status") in ("exceeded", "forecast_exceeded", "warning")
                ]
                if alert_budgets:
                    has_exceeded = any(b.get("status") in ("exceeded", "forecast_exceeded") for b in alert_budgets)
                    event = {
                        "event_type": "budget_alert",
                        "severity": "HIGH" if has_exceeded else "MEDIUM",
                        "schedule_id": schedule_id,
                        "schedule_name": schedule.get("name", ""),
                        "job_id": job_id,
                        "account_id": account_id,
                        "region": region,
                        "summary": f"{len(alert_budgets)} AWS Budget alert(s) triggered in '{schedule.get('name', '')}'.",
                        "items": [
                            {
                                "budget_name": b.get("name", ""),
                                "status": b.get("status", ""),
                                "actual_percentage": b.get("actual_percentage"),
                                "forecasted_percentage": b.get("forecasted_percentage"),
                            }
                            for b in alert_budgets
                        ],
                    }
                    deliveries.append(deliver_webhook(event, config=webhook_config, http_client=http_client, store=store))
                    notified_at = time.time()

        threshold = schedule.get("cost_anomaly_pct")
        comparison = result.get("comparison") if isinstance(result.get("comparison"), dict) else {}
        pct = comparison.get("percentage_change")
        if threshold is not None and comparison.get("available") is True and isinstance(pct, (int, float)) and pct >= float(threshold):
            event = {
                "event_type": "cost_anomaly",
                "severity": "HIGH",
                "schedule_id": schedule_id,
                "schedule_name": schedule.get("name", ""),
                "job_id": job_id,
                "account_id": account_id,
                "region": region,
                "summary": f"Completed-month AWS spend increased by {pct:.1f}% (threshold {float(threshold):.1f}%) in '{schedule.get('name', '')}'.",
                "items": [
                    {
                        "metric": "completed_month_change_pct",
                        "value": round(float(pct), 2),
                        "threshold_pct": float(threshold),
                    }
                ],
            }
            deliveries.append(deliver_webhook(event, config=webhook_config, http_client=http_client, store=store))
            notified_at = time.time()

        store.update_schedule_run(
            schedule_id,
            last_status=cost_status,
            last_notified_at=notified_at,
        )
        return deliveries

    return deliveries
