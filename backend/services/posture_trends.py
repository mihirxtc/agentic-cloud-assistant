"""Multi-region and multi-account security posture trend aggregation (Phase 5.3).

Aggregates persisted scan snapshots across AWS accounts and regions without
exposing raw resource inventory, IAM ARNs, or credentials.

Safety invariants:
  - Incomplete or failed scans never receive a numeric health score in trends
    (``health_score`` is ``None`` unless ``coverage_status == "complete"``).
  - Aggregate fleet metrics distinguish complete vs. incomplete scopes explicitly
    and never present partial coverage as a complete fleet audit.
  - Multi-region scanning is strictly read-only and verifies AWS STS identity
    separately for every requested region.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
from typing import Any

from services.compliance import compliance_summary
from services.storage import get_execution_store

ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")
MAX_MULTI_REGION_BATCH = 8


def _parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _scan_timestamp(record: dict[str, Any]) -> datetime | None:
    for candidate in (
        record.get("recorded_at"),
        (record.get("aws_identity") or {}).get("verified_at") if isinstance(record.get("aws_identity"), dict) else None,
    ):
        parsed = _parse_utc(candidate)
        if parsed is not None:
            return parsed
    coverage = record.get("coverage") if isinstance(record.get("coverage"), dict) else {}
    services = coverage.get("services") if isinstance(coverage.get("services"), dict) else {}
    stamps = [
        _parse_utc(svc.get("completed_at"))
        for svc in services.values()
        if isinstance(svc, dict)
    ]
    valid = [dt for dt in stamps if dt is not None]
    return max(valid) if valid else None


def _active_severity_counts(record: dict[str, Any]) -> dict[str, int]:
    stored = record.get("active_severity_counts")
    if isinstance(stored, dict):
        return {
            level: int(stored.get(level, 0)) if isinstance(stored.get(level), int) else 0
            for level in ("HIGH", "MEDIUM", "LOW")
        }
    findings = record.get("findings")
    if isinstance(findings, list):
        counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for item in findings:
            if not isinstance(item, dict) or item.get("lifecycle_state") == "suppressed":
                continue
            sev = item.get("severity")
            if sev in counts:
                counts[sev] += 1
        return counts
    fallback = record.get("severity_counts") if isinstance(record.get("severity_counts"), dict) else {}
    return {
        level: int(fallback.get(level, 0)) if isinstance(fallback.get(level), int) else 0
        for level in ("HIGH", "MEDIUM", "LOW")
    }


def _compact_compliance(record: dict[str, Any]) -> dict[str, dict[str, Any]]:
    stored = record.get("compliance_summary")
    if isinstance(stored, dict) and stored:
        return {
            fw_id: {
                "passed": int(fw.get("passed", 0)),
                "failed": int(fw.get("failed", 0)),
                "unknown": int(fw.get("unknown", 0)),
                "not_applicable": int(fw.get("not_applicable", 0)),
                "pass_rate_pct": fw.get("pass_rate_pct") if isinstance(fw.get("pass_rate_pct"), int) else None,
            }
            for fw_id, fw in stored.items()
            if isinstance(fw, dict)
        }
    findings = record.get("findings")
    coverage = record.get("coverage")
    if isinstance(findings, list) and isinstance(coverage, dict):
        rolled = compliance_summary(coverage, findings).get("frameworks", {})
        return {
            fw_id: {
                "passed": fw["passed"],
                "failed": fw["failed"],
                "unknown": fw["unknown"],
                "not_applicable": fw["not_applicable"],
                "pass_rate_pct": fw["pass_rate_pct"],
            }
            for fw_id, fw in rolled.items()
        }
    return {}


def _normalize_scan_point(
    record: dict[str, Any],
    account_names: dict[str, str],
) -> dict[str, Any] | None:
    identity = record.get("aws_identity") if isinstance(record.get("aws_identity"), dict) else {}
    account_id = str(identity.get("account_id") or "").strip()
    region = str(identity.get("region") or "").strip()
    if not account_id or not region:
        return None
    dt = _scan_timestamp(record)
    recorded_iso = dt.isoformat() if dt is not None else None
    coverage = record.get("coverage") if isinstance(record.get("coverage"), dict) else {}
    cov_status = str(coverage.get("status") or "failed")
    raw_score = record.get("health_score") if isinstance(record.get("health_score"), dict) else {}
    score_val = raw_score.get("value") if cov_status == "complete" and isinstance(raw_score.get("value"), int) else None

    sev_counts = _active_severity_counts(record)
    findings_list = record.get("findings") if isinstance(record.get("findings"), list) else None
    total_findings = (
        int(record["total_findings"])
        if isinstance(record.get("total_findings"), int)
        else (len(findings_list) if findings_list is not None else sum(sev_counts.values()))
    )
    if isinstance(record.get("active_findings_count"), int):
        active_findings = int(record["active_findings_count"])
    elif findings_list is not None:
        active_findings = sum(1 for f in findings_list if isinstance(f, dict) and f.get("lifecycle_state") != "suppressed")
    else:
        active_findings = sum(sev_counts.values())
    suppressed_findings = (
        int(record["suppressed_findings_count"])
        if isinstance(record.get("suppressed_findings_count"), int)
        else max(0, total_findings - active_findings)
    )

    return {
        "scan_id": record.get("scan_id"),
        "recorded_at": recorded_iso,
        "_dt": dt,
        "_rowid": record.get("_rowid", 0),
        "account_id": account_id,
        "account_name": account_names.get(account_id) or account_id,
        "region": region,
        "coverage_status": cov_status,
        "health_score": score_val,
        "total_findings": total_findings,
        "active_findings": active_findings,
        "suppressed_findings": suppressed_findings,
        "high_findings": sev_counts["HIGH"],
        "medium_findings": sev_counts["MEDIUM"],
        "low_findings": sev_counts["LOW"],
        "compliance": _compact_compliance(record),
    }


def build_posture_trends(
    store=None,
    *,
    account_id: str = "",
    region: str = "",
    days: int = 30,
    limit: int = 200,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Aggregate multi-account and multi-region posture snapshots into trend series and scope summaries."""
    clean_account = str(account_id or "").strip()
    if clean_account and not ACCOUNT_ID_RE.fullmatch(clean_account):
        raise ValueError("account_id must be a 12-digit AWS account ID")
    clean_region = str(region or "").strip()
    if clean_region and not REGION_RE.fullmatch(clean_region):
        raise ValueError("region must be a valid AWS region identifier (e.g., us-east-1)")
    bounded_days = max(1, min(int(days), 365))
    bounded_limit = max(1, min(int(limit), 500))

    active_store = store or get_execution_store()
    active_store.initialize()

    registered_accounts = active_store.list_aws_accounts()
    account_names: dict[str, str] = {
        str(acct["account_id"]): str(acct.get("display_name") or acct["account_id"])
        for acct in registered_accounts
        if isinstance(acct, dict) and acct.get("account_id")
    }

    current_time = now.astimezone(timezone.utc) if isinstance(now, datetime) else datetime.now(timezone.utc)
    cutoff = current_time - timedelta(days=bounded_days)

    raw_scans = active_store.list_scans(limit=500)
    points: list[dict[str, Any]] = []
    all_seen_accounts: dict[str, str] = dict(account_names)
    all_seen_regions: set[str] = set()

    for rec in raw_scans:
        pt = _normalize_scan_point(rec, account_names)
        if pt is None:
            continue
        all_seen_accounts.setdefault(pt["account_id"], pt["account_name"])
        all_seen_regions.add(pt["region"])
        if pt["_dt"] is not None and pt["_dt"] < cutoff:
            continue
        if clean_account and pt["account_id"] != clean_account:
            continue
        if clean_region and pt["region"] != clean_region:
            continue
        points.append(pt)

    # Sort chronologically oldest -> newest (tie-break by SQLite rowid)
    points.sort(key=lambda p: (p["_dt"].timestamp() if p["_dt"] is not None else 0.0, p["_rowid"]))
    if len(points) > bounded_limit:
        points = points[-bounded_limit:]

    by_scope: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for pt in points:
        by_scope.setdefault((pt["account_id"], pt["region"]), []).append(pt)

    latest_by_scope: list[dict[str, Any]] = []
    for (acct, reg), scope_points in sorted(by_scope.items()):
        latest = scope_points[-1]
        prev = scope_points[-2] if len(scope_points) >= 2 else None
        prev_scored = next(
            (p for p in reversed(scope_points[:-1]) if isinstance(p["health_score"], int)),
            None,
        )
        score_delta = (
            latest["health_score"] - prev_scored["health_score"]
            if isinstance(latest["health_score"], int) and prev_scored is not None
            else None
        )
        findings_delta = (
            latest["active_findings"] - prev["active_findings"]
            if prev is not None
            else None
        )
        latest_by_scope.append({
            "account_id": acct,
            "account_name": latest["account_name"],
            "region": reg,
            "latest_scan_id": latest["scan_id"],
            "recorded_at": latest["recorded_at"],
            "coverage_status": latest["coverage_status"],
            "health_score": latest["health_score"],
            "score_delta": score_delta,
            "active_findings": latest["active_findings"],
            "active_findings_delta": findings_delta,
            "suppressed_findings": latest["suppressed_findings"],
            "high_findings": latest["high_findings"],
            "medium_findings": latest["medium_findings"],
            "low_findings": latest["low_findings"],
            "compliance": latest["compliance"],
            "scan_count": len(scope_points),
        })

    # Per-account rollup across its scanned regions
    acct_scopes: dict[str, list[dict[str, Any]]] = {}
    for scope in latest_by_scope:
        acct_scopes.setdefault(scope["account_id"], []).append(scope)

    account_summaries: list[dict[str, Any]] = []
    for acct_id, scopes in sorted(acct_scopes.items()):
        scores = [s["health_score"] for s in scopes if isinstance(s["health_score"], int)]
        stamps = [s["recorded_at"] for s in scopes if s.get("recorded_at")]
        account_summaries.append({
            "account_id": acct_id,
            "display_name": all_seen_accounts.get(acct_id, acct_id),
            "regions_scanned": sorted(s["region"] for s in scopes),
            "scope_count": len(scopes),
            "incomplete_scopes": sum(1 for s in scopes if s["coverage_status"] != "complete"),
            "worst_health_score": min(scores) if scores else None,
            "average_health_score": round(sum(scores) / len(scores)) if scores else None,
            "total_active_findings": sum(s["active_findings"] for s in scopes),
            "total_high_findings": sum(s["high_findings"] for s in scopes),
            "latest_recorded_at": max(stamps) if stamps else None,
        })

    complete_scopes = [s for s in latest_by_scope if s["coverage_status"] == "complete"]
    complete_scores = [s["health_score"] for s in complete_scopes if isinstance(s["health_score"], int)]
    incomplete_count = len(latest_by_scope) - len(complete_scopes)

    public_series = [
        {k: v for k, v in pt.items() if not k.startswith("_")}
        for pt in points
    ]

    return {
        "filters": {
            "account_id": clean_account or None,
            "region": clean_region or None,
            "days": bounded_days,
            "limit": bounded_limit,
        },
        "generated_at": current_time.isoformat(),
        "summary": {
            "total_snapshots": len(public_series),
            "total_scopes": len(latest_by_scope),
            "complete_scopes": len(complete_scopes),
            "incomplete_scopes": incomplete_count,
            "all_scopes_complete": bool(latest_by_scope) and incomplete_count == 0,
            "total_active_findings": sum(s["active_findings"] for s in latest_by_scope),
            "total_high_findings": sum(s["high_findings"] for s in latest_by_scope),
            "complete_scopes_avg_score": round(sum(complete_scores) / len(complete_scores)) if complete_scores else None,
            "scope_note": (
                "Aggregate posture across latest persisted scan per (account, region). "
                "Incomplete or failed scopes are excluded from numeric score averages."
            ),
        },
        "series": public_series,
        "latest_by_scope": latest_by_scope,
        "accounts": account_summaries,
        "available_accounts": [
            {"account_id": aid, "display_name": name}
            for aid, name in sorted(all_seen_accounts.items())
        ],
        "available_regions": sorted(all_seen_regions),
    }


def validate_regions_batch(regions: list[str] | None) -> list[str]:
    """Validate and deduplicate a bounded list of AWS regions for multi-region posture scans."""
    if not isinstance(regions, list) or not regions:
        raise ValueError("Supply at least one AWS region for multi-region posture scanning")
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in regions:
        if not isinstance(item, str):
            raise ValueError("Each region must be a valid AWS region string")
        reg = item.strip()
        if not REGION_RE.fullmatch(reg):
            raise ValueError(f"Invalid AWS region identifier: {item}")
        if reg not in seen:
            seen.add(reg)
            cleaned.append(reg)
    if len(cleaned) > MAX_MULTI_REGION_BATCH:
        raise ValueError(f"At most {MAX_MULTI_REGION_BATCH} regions may be scanned in a single batch")
    return cleaned


def run_multi_region_scan(
    regions: list[str],
    *,
    account_id: str = "",
    collect_region_scan=None,
    store=None,
    progress_cb=None,
) -> dict[str, Any]:
    """Run read-only posture scans sequentially across multiple regions and return updated trends."""
    validated_regions = validate_regions_batch(regions)
    clean_account = str(account_id or "").strip()
    if clean_account and not ACCOUNT_ID_RE.fullmatch(clean_account):
        raise ValueError("account_id must be a 12-digit AWS account ID")

    active_store = store or get_execution_store()
    if collect_region_scan is None:
        from services.aws_connection import AWSIdentityError, active_connection, verify_connection
        import mcp_server as server

        def _default_collect(reg: str) -> dict[str, Any]:
            conn = verify_connection(reg, account_id=clean_account or None, access="read")
            token = active_connection.set(conn)
            try:
                return server._collect_scan(reg)
            finally:
                active_connection.reset(token)

        collect_region_scan = _default_collect
        identity_exc = AWSIdentityError
    else:
        identity_exc = Exception

    regional_results: list[dict[str, Any]] = []
    completed = 0
    failed = 0

    for idx, reg in enumerate(validated_regions, start=1):
        if callable(progress_cb):
            progress_cb(f"Scanning region {reg} ({idx}/{len(validated_regions)})")
        try:
            result = collect_region_scan(reg)
            cov_status = (result.get("coverage") or {}).get("status") or result.get("status") or "failed"
            if cov_status == "complete":
                completed += 1
            elif cov_status == "failed":
                failed += 1
            regional_results.append({
                "region": reg,
                "scan_id": result.get("scan_id"),
                "status": cov_status,
                "account_id": (result.get("aws_identity") or {}).get("account_id") or clean_account or None,
                "completed_at": result.get("completed_at"),
            })
        except identity_exc as error:
            failed += 1
            regional_results.append({
                "region": reg,
                "scan_id": None,
                "status": "failed",
                "account_id": clean_account or None,
                "error": str(error),
            })
        except Exception:
            failed += 1
            regional_results.append({
                "region": reg,
                "scan_id": None,
                "status": "failed",
                "account_id": clean_account or None,
                "error": f"Scan failed for region {reg}",
            })

    if completed == len(validated_regions):
        overall = "complete"
    elif failed == len(validated_regions):
        overall = "failed"
    else:
        overall = "partial"

    trends = build_posture_trends(active_store, account_id=clean_account, days=30)
    return {
        "status": overall,
        "account_id": clean_account or (regional_results[0].get("account_id") if regional_results else None),
        "regions_requested": validated_regions,
        "regions": regional_results,
        "completed_regions": completed,
        "failed_regions": failed,
        "trends": trends,
    }
