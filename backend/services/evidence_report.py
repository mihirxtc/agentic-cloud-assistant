"""Readable, redacted before/after workflow evidence reports (P1.3).

Exports auditable evidence for a single-operator AWS workflow without including
raw resource inventory, credentials, private CIDRs/IPs, raw HCL, or key files.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
from typing import Any

from services.compliance import compliance_summary, controls_for_rule
from services.health_score import RULE_WEIGHTS
from services.logging_config import redact_text
from services.scan_coverage import SERVICE_ITEMS
from services.storage import get_execution_store

REPORT_SCHEMA = "aca-evidence-report-v1"
MAX_EXCERPT_CHARS = 1800

_REDACTED_PRIVATE_CIDR = "[redacted-private-cidr]"
_REDACTED_PRIVATE_IP = "[redacted-private-ip]"
_REDACTED_SENSITIVE = "[redacted]"

_IPV4_OR_CIDR = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_IPV6_OR_CIDR = re.compile(
    r"(?<![A-Za-z0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:/\d{1,3})?(?![A-Za-z0-9:])"
)
_SSH_PUBLIC_KEY = re.compile(
    r"\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521))\s+[A-Za-z0-9+/=]{16,}(?:\s+\S+)?"
)
_SENSITIVE_FIELD = re.compile(
    r"""(?ix)
    (?P<label>\b(?:
        private_key_pem | public_key_openssh | key_material | user_data(?:_base64)?
        | password | secret_key | access_key | session_token
    )\b["']?\s*[:=]\s*)
    (?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;'"&}\]]+)
    """
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def _iso_utc(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), timezone.utc).isoformat()
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat()
        except ValueError:
            return text
    return None


def _parse_epoch(value: Any) -> float | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            return None
    return None


def _is_private_ip_or_network(token: str) -> bool:
    if token in ("0.0.0.0/0", "::/0"):
        return False
    try:
        if "/" in token:
            net = ipaddress.ip_network(token, strict=False)
            if net.prefixlen == 0:
                return False
            if isinstance(net, ipaddress.IPv4Network) and net.subnet_of(_CGNAT_NET):
                return True
            return bool(net.is_private or net.is_link_local or net.is_loopback or net.is_reserved)
        addr = ipaddress.ip_address(token)
        if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET:
            return True
        return bool(addr.is_private or addr.is_link_local or addr.is_loopback or addr.is_reserved)
    except ValueError:
        return False


def _replace_ip_token(match: re.Match) -> str:
    token = match.group(0)
    if not _is_private_ip_or_network(token):
        return token
    return _REDACTED_PRIVATE_CIDR if "/" in token else _REDACTED_PRIVATE_IP


def redact_sensitive_text(text: Any, *, max_chars: int | None = None) -> str:
    """Scrub credentials, PEM keys, private IPs/CIDRs, SSH keys and sensitive HCL values."""
    if text is None:
        return ""
    rendered = redact_text(str(text))
    rendered = _SSH_PUBLIC_KEY.sub(_REDACTED_SENSITIVE, rendered)
    rendered = _SENSITIVE_FIELD.sub(lambda m: m.group("label") + _REDACTED_SENSITIVE, rendered)
    rendered = _IPV4_OR_CIDR.sub(_replace_ip_token, rendered)
    rendered = _IPV6_OR_CIDR.sub(_replace_ip_token, rendered)
    if max_chars is not None and len(rendered) > max_chars:
        rendered = rendered[:max_chars].rstrip() + "\n... [truncated]"
    return rendered


def _public_identity(identity: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(identity, dict):
        return None
    return {
        "account_id": identity.get("account_id"),
        "region": identity.get("region"),
        "partition": identity.get("partition"),
        "verified_at": _iso_utc(identity.get("verified_at")),
    }


def _identity_key(identity: dict[str, Any] | None) -> tuple[str | None, str | None, str | None]:
    if not isinstance(identity, dict):
        return (None, None, None)
    return (identity.get("partition"), identity.get("account_id"), identity.get("region"))


def _scan_timestamp(record: dict[str, Any]) -> str | None:
    if record.get("recorded_at"):
        return _iso_utc(record["recorded_at"])
    coverage = record.get("coverage") or {}
    services = coverage.get("services") or {}
    completed = [
        svc.get("completed_at")
        for svc in services.values()
        if isinstance(svc, dict) and svc.get("completed_at")
    ]
    if completed:
        return _iso_utc(max(completed))
    identity = record.get("aws_identity") or {}
    return _iso_utc(identity.get("verified_at"))


def _coverage_statement(
    status: str,
    findings_count: int | None,
    *,
    service_count: int | None = None,
    rule_count: int | None = None,
) -> str:
    svc_n = service_count if isinstance(service_count, int) and service_count > 0 else len(SERVICE_ITEMS)
    rule_n = rule_count if isinstance(rule_count, int) and rule_count > 0 else len(RULE_WEIGHTS)
    if status == "complete":
        if findings_count == 0:
            return (
                f"Complete within built-in scope: all {svc_n} AWS services and {rule_n} built-in check "
                "families were inspected with 0 confirmed findings. This limited check set "
                "does not establish that the entire AWS account is secure."
            )
        if findings_count is None:
            return (
                f"Complete within built-in scope: all {svc_n} AWS services and {rule_n} built-in check "
                "families were inspected. Confirmed findings were not stored on this legacy scan record."
            )
        return (
            f"Complete within built-in scope: all {svc_n} AWS services and {rule_n} built-in check "
            f"families were inspected ({findings_count} confirmed finding(s))."
        )
    if status == "partial":
        return (
            "Partial (incomplete) scan coverage: one or more services or resource fields "
            "could not be inspected. Uninspected resources and unknown areas may contain "
            "additional issues; check score is intentionally omitted (not available)."
        )
    return (
        "Failed scan coverage: none of the built-in services completed inspection. "
        "No findings could be confirmed and check score is not available."
    )


def _summarize_scan(record: dict[str, Any] | None) -> dict[str, Any] | None:
    if record is None:
        return None
    coverage = record.get("coverage") if isinstance(record.get("coverage"), dict) else {}
    cov_status = coverage.get("status") or "failed"
    raw_services = coverage.get("services") if isinstance(coverage.get("services"), dict) else {}
    raw_rules = coverage.get("rules") if isinstance(coverage.get("rules"), dict) else {}

    services_summary: dict[str, dict[str, Any]] = {}
    unknown_areas: list[dict[str, Any]] = []

    for name, svc in sorted(raw_services.items()):
        if not isinstance(svc, dict):
            continue
        svc_status = svc.get("status") or "failed"
        raw_errors = svc.get("errors") if isinstance(svc.get("errors"), list) else []
        redacted_errors = [
            redact_sensitive_text(err.get("message") if isinstance(err, dict) else str(err), max_chars=240)
            for err in raw_errors
        ]
        services_summary[name] = {
            "status": svc_status,
            "observed_count": svc.get("observed_count"),
            "inventory_complete": bool(svc.get("inventory_complete", svc_status == "complete")),
            "error_count": len(redacted_errors),
            "errors": redacted_errors,
        }
        if svc_status != "complete":
            unknown_areas.append({
                "kind": "service",
                "name": name,
                "status": svc_status,
                "detail": redacted_errors[0] if redacted_errors else "Service inspection did not complete.",
            })

    rules_summary: dict[str, dict[str, Any]] = {}
    for rule_name, rule_info in sorted(raw_rules.items()):
        if not isinstance(rule_info, dict):
            continue
        rule_status = rule_info.get("status") or "failed"
        unknown_list = rule_info.get("unknown_resources") if isinstance(rule_info.get("unknown_resources"), list) else []
        unknown_count = len(unknown_list)
        rules_summary[rule_name] = {
            "status": rule_status,
            "evaluated_count": rule_info.get("evaluated_count", 0),
            "observed_count": rule_info.get("observed_count", 0),
            "unknown_count": unknown_count,
        }
        if rule_status != "complete":
            unknown_areas.append({
                "kind": "check_family",
                "name": rule_name,
                "status": rule_status,
                "unknown_count": unknown_count,
                "detail": (
                    f"{unknown_count} resource(s) had unknown fields (identifiers redacted)"
                    if unknown_count
                    else f"Check family coverage is {rule_status}."
                ),
            })

    has_findings = isinstance(record.get("findings"), list)
    findings = []
    if has_findings:
        for item in record["findings"]:
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            safe_meta = {
                k: v for k, v in meta.items()
                if k in ("port", "protocol", "from_port", "to_port") and v is not None
            }
            if isinstance(meta.get("sources"), list):
                safe_meta["sources"] = sorted({s for s in meta["sources"] if s in ("0.0.0.0/0", "::/0")})
            findings.append({
                "finding_id": item.get("finding_id"),
                "rule": item.get("rule"),
                "severity": item.get("severity"),
                "title": redact_sensitive_text(item.get("title") or ""),
                "resource_type": item.get("resource_type"),
                "resource_id": redact_sensitive_text(item.get("resource_id") or ""),
                "lifecycle_state": item.get("lifecycle_state") or "active",
                "compliance": controls_for_rule(str(item.get("rule") or "")),
                "metadata": safe_meta,
            })

    severity_counts = record.get("severity_counts") if isinstance(record.get("severity_counts"), dict) else (
        {lvl: sum(1 for f in findings if f.get("severity") == lvl) for lvl in ("HIGH", "MEDIUM", "LOW")}
        if has_findings else None
    )

    raw_score = record.get("health_score") if isinstance(record.get("health_score"), dict) else None
    if raw_score is not None:
        check_score = {
            "value": raw_score.get("value") if cov_status == "complete" else None,
            "method": raw_score.get("method"),
            "scope": raw_score.get("scope"),
            "applicable_rules": raw_score.get("applicable_rules", []),
            "failing_rules": raw_score.get("failing_rules", []),
            "reason": (
                raw_score.get("reason")
                if cov_status == "complete"
                else "Incomplete assessment; unknown checks cannot be scored"
            ),
        }
    else:
        check_score = {
            "value": None,
            "method": None,
            "scope": "Built-in checks on inspected resource types",
            "applicable_rules": [],
            "failing_rules": [],
            "reason": (
                "Incomplete assessment; unknown checks cannot be scored"
                if cov_status != "complete"
                else "Check score was not persisted on this legacy scan record."
            ),
        }

    compliance = compliance_summary(coverage, findings) if has_findings else None

    return {
        "scan_id": record.get("scan_id"),
        "recorded_at": _scan_timestamp(record),
        "aws_identity": _public_identity(record.get("aws_identity")),
        "coverage_status": cov_status,
        "coverage_statement": _coverage_statement(
            cov_status,
            len(findings) if has_findings else None,
            service_count=len(services_summary) or None,
            rule_count=len(rules_summary) or None,
        ),
        "services": services_summary,
        "rules": rules_summary,
        "unknown_areas": unknown_areas,
        "findings_recorded": has_findings,
        "confirmed_findings": findings,
        "total_findings": len(findings) if has_findings else None,
        "severity_counts": severity_counts,
        "check_score": check_score,
        "compliance": compliance,
    }


def _outcome_statement(entry: dict[str, Any], target_locked: bool) -> str:
    status = entry.get("status") or "unknown"
    if status == "complete":
        if entry.get("reconciliation_digest"):
            return (
                "Execution completed (reconciled from durable runner evidence digest "
                f"{entry['reconciliation_digest']} without replaying the saved plan)."
            )
        return "Execution completed within the reviewed action boundary."
    if status == "uncertain":
        lock_note = " The target lock remains held." if target_locked else ""
        return (
            "Outcome UNCERTAIN: remote AWS state could not be confirmed after dispatch. "
            "Automatic retry is blocked; do not assume the mutation succeeded or failed. "
            "Inspect deployment and AWS state before reconciling or performing validated offline recovery."
            + lock_note
        )
    if status == "failed":
        lock_note = " The target lock remains held pending inspection." if target_locked else ""
        return (
            "Execution FAILED: partial remote effects may exist and automatic retry is blocked."
            + lock_note
        )
    if status == "rejected":
        return "Proposal REJECTED by operator: no infrastructure mutation was executed."
    if status == "invalidated":
        return (
            "Proposal INVALIDATED before dispatch: reviewed artifacts or target rules changed "
            "after review. No infrastructure mutation was executed."
        )
    if status == "awaiting_approval":
        return "Awaiting explicit human approval: no infrastructure mutation has been executed."
    if status == "plan_failed":
        return "Planning failed before approval: no infrastructure mutation was executed."
    if status in ("applying", "planning"):
        return (
            f"Action is in '{status}' state (in progress or interrupted before terminal confirmation); "
            "do not assume remote AWS state."
        )
    return f"Action status is '{status}'."


def _extract_actors(events: list[dict[str, Any]]) -> dict[str, dict[str, Any] | None]:
    proposer = None
    approver = None
    rejector = None
    reconciler = None

    for event in events:
        if not isinstance(event, dict):
            continue
        actor_info = event.get("actor") if isinstance(event.get("actor"), dict) else {}
        record = {
            "operator": actor_info.get("operator") or "unknown",
            "role": actor_info.get("role") or "unknown",
            "kind": actor_info.get("kind") or "unknown",
            "at": _iso_utc(event.get("at")),
        }
        src, dst = event.get("from"), event.get("to")
        if src is None and proposer is None:
            proposer = record
        if src == "awaiting_approval" and dst == "applying":
            approver = record
        if src == "awaiting_approval" and dst == "rejected":
            rejector = record
        if src in ("uncertain", "failed", "applying") and dst == "complete":
            # Distinguish explicit reconciliation from normal applying -> complete when reconciled_at exists
            if src in ("uncertain", "failed"):
                reconciler = record

    return {
        "proposer": proposer,
        "approver": approver,
        "rejector": rejector,
        "reconciler": reconciler,
    }


def _summarize_action(
    entry: dict[str, Any],
    events: list[dict[str, Any]],
    *,
    target_locked: bool,
    job_info: dict[str, Any] | None,
) -> dict[str, Any]:
    actors = _extract_actors(events)
    if entry.get("reconciliation_digest") and actors["reconciler"] is None:
        # Handle applying -> complete reconciliation if reconciled directly from applying
        for event in reversed(events):
            if isinstance(event, dict) and event.get("to") == "complete":
                actor_info = event.get("actor") if isinstance(event.get("actor"), dict) else {}
                actors["reconciler"] = {
                    "operator": actor_info.get("operator") or "unknown",
                    "role": actor_info.get("role") or "unknown",
                    "kind": actor_info.get("kind") or "unknown",
                    "at": _iso_utc(event.get("at")),
                }
                break

    sanitized_events = []
    for event in events[-50:]:
        if not isinstance(event, dict):
            continue
        actor_info = event.get("actor") if isinstance(event.get("actor"), dict) else {}
        sanitized_events.append({
            "at": _iso_utc(event.get("at")),
            "from": event.get("from"),
            "to": event.get("to"),
            "operator": actor_info.get("operator") or "unknown",
            "actor_role": actor_info.get("role") or "unknown",
            "actor_kind": actor_info.get("kind") or "unknown",
            "approval_digest": event.get("approval_digest"),
        })

    return {
        "execution_id": entry.get("execution_id"),
        "action_type": entry.get("action_type") or "unknown",
        "status": entry.get("status") or "unknown",
        "description": redact_sensitive_text(entry.get("description") or "", max_chars=400),
        "aws_identity": _public_identity(entry.get("aws_identity")),
        "approval_digest": entry.get("approval_digest"),
        "runner_contract": entry.get("runner_contract"),
        "source_execution_id": entry.get("source_execution_id"),
        "target_resource": redact_sensitive_text(entry.get("sg_id") or entry.get("key_id") or entry.get("resource_id") or "") or None,
        "target_port": entry.get("port"),
        "created_at": _iso_utc(entry.get("timestamp")),
        "approved_at": _iso_utc(entry.get("approved_at")),
        "finished_at": _iso_utc(entry.get("finished_at")),
        "reconciled_at": _iso_utc(entry.get("reconciled_at")),
        "reconciliation_digest": entry.get("reconciliation_digest"),
        "proposer": actors["proposer"],
        "approver": actors["approver"],
        "rejector": actors["rejector"],
        "reconciler": actors["reconciler"],
        "target_locked": bool(target_locked),
        "job_status": job_info.get("status") if isinstance(job_info, dict) else None,
        "job_stage": job_info.get("stage") if isinstance(job_info, dict) else None,
        "resource_changes": {
            "to_add": entry.get("resources_to_add"),
            "to_change": entry.get("resources_to_change"),
            "to_destroy": entry.get("resources_to_destroy"),
        },
        "outcome_statement": _outcome_statement(entry, target_locked),
        "error": redact_sensitive_text(entry.get("error"), max_chars=400) if entry.get("error") else None,
        "plan_output_excerpt": (
            redact_sensitive_text(entry.get("plan_output"), max_chars=MAX_EXCERPT_CHARS)
            if entry.get("plan_output")
            else None
        ),
        "apply_output_excerpt": (
            redact_sensitive_text(entry.get("apply_output"), max_chars=MAX_EXCERPT_CHARS)
            if entry.get("apply_output")
            else None
        ),
        "events": sanitized_events,
    }


def _finding_key(finding: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
    return (finding.get("rule"), finding.get("resource_type"), finding.get("resource_id"))


def _build_comparison(
    before_scan: dict[str, Any] | None,
    action: dict[str, Any] | None,
    after_scan: dict[str, Any] | None,
) -> dict[str, Any]:
    score_before = before_scan["check_score"]["value"] if before_scan else None
    score_after = after_scan["check_score"]["value"] if after_scan else None
    score_delta = (
        score_after - score_before
        if isinstance(score_before, int) and isinstance(score_after, int)
        else None
    )

    resolved: list[dict[str, Any]] = []
    remaining: list[dict[str, Any]] = []
    new_findings: list[dict[str, Any]] = []

    if (
        before_scan
        and after_scan
        and before_scan["findings_recorded"]
        and after_scan["findings_recorded"]
    ):
        before_map = {_finding_key(f): f for f in before_scan["confirmed_findings"]}
        after_map = {_finding_key(f): f for f in after_scan["confirmed_findings"]}
        resolved = [before_map[k] for k in before_map if k not in after_map]
        remaining = [after_map[k] for k in after_map if k in before_map]
        new_findings = [after_map[k] for k in after_map if k not in before_map]

    if action is None:
        cov = (before_scan or after_scan or {}).get("coverage_status", "failed")
        if cov != "complete":
            return {
                "status": "incomplete_coverage",
                "summary": (
                    "Scan-only evidence report with incomplete coverage. Unknown areas and "
                    "uninspected services may contain additional findings; check score is omitted."
                ),
                "resolved_findings": resolved,
                "remaining_findings": remaining,
                "new_findings": new_findings,
                "score_before": score_before,
                "score_after": score_after,
                "score_delta": score_delta,
            }
        return {
            "status": "scan_only",
            "summary": "Scan-only evidence report within built-in check scope (no remediation action included).",
            "resolved_findings": resolved,
            "remaining_findings": remaining,
            "new_findings": new_findings,
            "score_before": score_before,
            "score_after": score_after,
            "score_delta": score_delta,
        }

    act_status = action["status"]
    if act_status in ("uncertain", "failed", "applying", "planning"):
        rescan_caveat = (
            " A post-change rescan was recorded, but because the execution outcome is unresolved "
            "or uncertain, rescan observations alone do NOT prove the original operation terminated "
            "cleanly and do NOT release the target lock."
            if after_scan
            else " No post-change rescan was recorded; inspect live AWS state and runner evidence before any further action."
        )
        return {
            "status": "uncertain_outcome",
            "summary": (
                f"Execution outcome is {act_status.upper()} — remediation is NOT confirmed."
                + rescan_caveat
            ),
            "resolved_findings": resolved,
            "remaining_findings": remaining,
            "new_findings": new_findings,
            "score_before": score_before,
            "score_after": score_after,
            "score_delta": score_delta,
        }

    if act_status in ("rejected", "invalidated", "awaiting_approval", "plan_failed"):
        return {
            "status": "no_mutation",
            "summary": f"No infrastructure mutation was executed (action status: {act_status}).",
            "resolved_findings": resolved,
            "remaining_findings": remaining,
            "new_findings": new_findings,
            "score_before": score_before,
            "score_after": score_after,
            "score_delta": score_delta,
        }

    if after_scan is None:
        return {
            "status": "rescan_missing",
            "summary": (
                "Execution completed, but no post-change rescan was recorded for this account "
                "and region. Run a follow-up scan to verify post-change state."
            ),
            "resolved_findings": resolved,
            "remaining_findings": remaining,
            "new_findings": new_findings,
            "score_before": score_before,
            "score_after": score_after,
            "score_delta": score_delta,
        }

    before_incomplete = before_scan is not None and before_scan["coverage_status"] != "complete"
    after_incomplete = after_scan["coverage_status"] != "complete"
    if before_incomplete or after_incomplete:
        return {
            "status": "incomplete_coverage",
            "summary": (
                "Before/after comparison is INCOMPLETE because one or both scans had partial or "
                "failed coverage. Absence of a finding in an uninspected area does NOT confirm "
                "remediation, and check score delta is omitted."
            ),
            "resolved_findings": resolved,
            "remaining_findings": remaining,
            "new_findings": new_findings,
            "score_before": score_before,
            "score_after": score_after,
            "score_delta": None,
        }

    if before_scan is None or not before_scan["findings_recorded"] or not after_scan["findings_recorded"]:
        return {
            "status": "verified_delta",
            "summary": (
                f"Execution completed and post-change rescan completed ({after_scan['total_findings']} "
                "confirmed finding(s) in built-in scope). Complete before/after diff is unavailable "
                "because a matching pre-change scan summary was not recorded."
            ),
            "resolved_findings": resolved,
            "remaining_findings": remaining,
            "new_findings": new_findings,
            "score_before": score_before,
            "score_after": score_after,
            "score_delta": score_delta,
        }

    delta_note = (
        f" Check score changed from {score_before}/100 to {score_after}/100 ({score_delta:+d})."
        if score_delta is not None
        else ""
    )
    return {
        "status": "verified_delta",
        "summary": (
            f"Execution completed and post-change rescan completed within built-in check scope: "
            f"{len(resolved)} finding(s) resolved, {len(remaining)} remaining, "
            f"{len(new_findings)} newly observed.{delta_note}"
        ),
        "resolved_findings": resolved,
        "remaining_findings": remaining,
        "new_findings": new_findings,
        "score_before": score_before,
        "score_after": score_after,
        "score_delta": score_delta,
    }


def _find_auto_scans(
    store,
    entry: dict[str, Any],
    *,
    explicit_before: str | None,
    explicit_after: str | None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    scans_desc = store.list_scans(limit=500)
    scans_asc = list(reversed(scans_desc))
    scans_by_id = {item["scan_id"]: item for item in scans_asc}
    exec_key = _identity_key(entry.get("aws_identity"))

    before_record = None
    if explicit_before:
        before_record = scans_by_id.get(explicit_before) or store.get_scan(explicit_before)
        if exec_key != (None, None, None) and _identity_key(before_record.get("aws_identity")) != exec_key:
            raise ValueError("Before-scan account/region does not match the execution identity")
    elif entry.get("scan_id"):
        try:
            before_record = scans_by_id.get(entry["scan_id"]) or store.get_scan(entry["scan_id"])
        except KeyError:
            before_record = None
    else:
        exec_created = _parse_epoch(entry.get("timestamp"))
        same_scope = [s for s in scans_asc if _identity_key(s.get("aws_identity")) == exec_key]
        candidates = [
            s for s in same_scope
            if exec_created is None or (_parse_epoch(_scan_timestamp(s)) or 0.0) <= exec_created
        ]
        if candidates:
            before_record = candidates[-1]

    after_record = None
    if explicit_after:
        after_record = scans_by_id.get(explicit_after) or store.get_scan(explicit_after)
        if exec_key != (None, None, None) and _identity_key(after_record.get("aws_identity")) != exec_key:
            raise ValueError("After-scan account/region does not match the execution identity")
    elif entry.get("status") in ("complete", "uncertain", "failed", "applying"):
        anchor = (
            _parse_epoch(entry.get("finished_at"))
            or _parse_epoch(entry.get("reconciled_at"))
            or _parse_epoch(entry.get("approved_at"))
            or _parse_epoch(entry.get("timestamp"))
        )
        before_rowid = before_record.get("_rowid") if before_record else None
        before_id = before_record.get("scan_id") if before_record else None
        for candidate in scans_asc:
            if candidate.get("scan_id") == before_id:
                continue
            if exec_key != (None, None, None) and _identity_key(candidate.get("aws_identity")) != exec_key:
                continue
            if before_rowid is not None and candidate.get("_rowid", 0) <= before_rowid:
                continue
            cand_epoch = _parse_epoch(_scan_timestamp(candidate))
            if anchor is not None and cand_epoch is not None and cand_epoch < anchor:
                continue
            after_record = candidate
            break

    return before_record, after_record


def build_evidence_report(
    store=None,
    *,
    execution_id: str | None = None,
    before_scan_id: str | None = None,
    after_scan_id: str | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Assemble a structured, redacted evidence report from durable SQLite provenance."""
    if not any((execution_id, before_scan_id, after_scan_id)):
        raise ValueError("Specify execution_id, before_scan_id, or after_scan_id")

    store = store or get_execution_store()
    store.initialize()

    action_summary = None
    before_record = None
    after_record = None
    report_identity = None

    if execution_id:
        entry = store.get(execution_id)
        events = store.action_events(execution_id)
        locked = store.has_active_lock(execution_id)
        job_info = None
        if entry.get("job_id"):
            from services.jobs import Jobs
            try:
                raw_job = Jobs(store).get(entry["job_id"])
                job_info = {"status": raw_job.get("status"), "stage": raw_job.get("stage")}
            except KeyError:
                job_info = None
        action_summary = _summarize_action(entry, events, target_locked=locked, job_info=job_info)
        before_record, after_record = _find_auto_scans(
            store, entry, explicit_before=before_scan_id, explicit_after=after_scan_id
        )
        report_identity = action_summary["aws_identity"]
    else:
        if before_scan_id:
            before_record = store.get_scan(before_scan_id)
        if after_scan_id:
            after_record = store.get_scan(after_scan_id)
        if before_record and after_record:
            if _identity_key(before_record.get("aws_identity")) != _identity_key(after_record.get("aws_identity")):
                raise ValueError("Before-scan and after-scan belong to different AWS accounts or regions")
        source_scan = before_record or after_record
        report_identity = _public_identity(source_scan.get("aws_identity") if source_scan else None)

    before_summary = _summarize_scan(before_record)
    after_summary = _summarize_scan(after_record)
    comparison = _build_comparison(before_summary, action_summary, after_summary)

    return {
        "schema": REPORT_SCHEMA,
        "generated_at": _iso_utc(generated_at) or datetime.now(timezone.utc).isoformat(),
        "aws_identity": report_identity,
        "before_scan": before_summary,
        "action": action_summary,
        "after_scan": after_summary,
        "comparison": comparison,
        "redactions": [
            "Raw AWS resource inventory (unflagged EC2 instances, S3 buckets, IAM users, VPCs/subnets, tags) is excluded.",
            "Server credentials, AWS keys, session/CSRF tokens, API keys, password hashes, URL credentials, and PEM private keys are redacted.",
            "Private/internal IPv4/IPv6 addresses and non-public CIDRs are redacted; public 0.0.0.0/0 and ::/0 exposure indicators are preserved.",
            "Raw Terraform HCL, SSH private key files, IAM principal ARNs, and raw background job/LLM blobs are omitted.",
        ],
    }


def _render_scan_markdown(title: str, scan: dict[str, Any] | None) -> list[str]:
    lines = [f"## {title}", ""]
    if scan is None:
        lines.append("_No matching scan record was found for this stage._")
        lines.append("")
        return lines

    score = scan["check_score"]
    score_text = (
        f"**{score['value']}/100** (`{score['method']}`)"
        if isinstance(score.get("value"), int)
        else f"**Not scored (`null`)** — {score.get('reason') or 'Unavailable'}"
    )
    lines.extend([
        f"- **Scan ID:** `{scan['scan_id']}`",
        f"- **Recorded At (UTC):** `{scan['recorded_at'] or 'unrecorded'}`",
        f"- **Coverage Status:** `{scan['coverage_status']}`",
        f"- **Coverage Assessment:** {scan['coverage_statement']}",
        f"- **Check Score:** {score_text}",
        "",
    ])

    if scan["services"]:
        lines.extend([
            "### Service Coverage",
            "",
            "| Service | Status | Observed | Inventory Complete | Errors |",
            "| --- | --- | --- | --- | --- |",
        ])
        for name, svc in scan["services"].items():
            obs = "n/a" if svc["observed_count"] is None else str(svc["observed_count"])
            err = "; ".join(svc["errors"]) if svc["errors"] else "None"
            lines.append(
                f"| `{name}` | `{svc['status']}` | {obs} | {'yes' if svc['inventory_complete'] else 'no'} | {err} |"
            )
        lines.append("")

    if scan["unknown_areas"]:
        lines.append("### Unknown / Uninspected Areas")
        lines.append("")
        for area in scan["unknown_areas"]:
            lines.append(f"- **{area['kind']} `{area['name']}`** (`{area['status']}`): {area['detail']}")
        lines.append("")
    else:
        lines.append("### Unknown / Uninspected Areas")
        lines.append("")
        svc_n = len(scan["services"]) or len(SERVICE_ITEMS)
        rule_n = len(scan["rules"]) or len(RULE_WEIGHTS)
        lines.append(f"None within the {svc_n} inspected AWS services and {rule_n} built-in check families.")
        lines.append("")

    comp = scan.get("compliance")
    if isinstance(comp, dict) and isinstance(comp.get("frameworks"), dict):
        lines.extend([
            "### Compliance Control Rollup (Built-in Check Subset)",
            "",
            "| Framework | Passed | Failed | Unknown | N/A | Pass Rate |",
            "| --- | --- | --- | --- | --- | --- |",
        ])
        for fw in comp["frameworks"].values():
            rate = f"{fw['pass_rate_pct']}%" if isinstance(fw.get("pass_rate_pct"), int) else "n/a"
            lines.append(
                f"| `{fw['short_name']}` | {fw['passed']} | {fw['failed']} | "
                f"{fw['unknown']} | {fw['not_applicable']} | {rate} |"
            )
        lines.append("")

    lines.append("### Confirmed Findings")
    lines.append("")
    if not scan["findings_recorded"]:
        lines.append("_Confirmed findings were not persisted on this legacy scan record._")
    elif not scan["confirmed_findings"]:
        if scan["coverage_status"] == "complete":
            lines.append("0 confirmed findings in the completed built-in checks.")
        else:
            lines.append(
                "0 confirmed findings in inspected data; uninspected services or unknown fields "
                "may still contain issues."
            )
    else:
        counts = scan["severity_counts"] or {}
        lines.append(
            f"Total confirmed findings: **{scan['total_findings']}** "
            f"(HIGH: {counts.get('HIGH', 0)}, MEDIUM: {counts.get('MEDIUM', 0)}, LOW: {counts.get('LOW', 0)})"
        )
        lines.append("")
        lines.extend([
            "| Severity | Rule | Resource Type | Resource ID | Title |",
            "| --- | --- | --- | --- | --- |",
        ])
        for item in scan["confirmed_findings"]:
            lines.append(
                f"| `{item['severity']}` | `{item['rule']}` | `{item['resource_type']}` "
                f"| `{item['resource_id']}` | {item['title']} |"
            )
    lines.append("")
    return lines


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render a structured evidence report as readable Markdown."""
    identity = report.get("aws_identity") or {}
    action = report.get("action")
    comparison = report.get("comparison") or {}

    lines = [
        "# Agentic Cloud Assistant — Workflow Evidence Report",
        "",
        f"- **Report Schema:** `{report.get('schema', REPORT_SCHEMA)}`",
        f"- **Generated At (UTC):** `{report.get('generated_at')}`",
        f"- **AWS Account / Region:** `{identity.get('account_id') or 'unverified'}` / `{identity.get('region') or 'unverified'}` (`{identity.get('partition') or 'unknown'}`)",
    ]
    if action:
        lines.append(f"- **Execution ID:** `{action['execution_id']}`")
    if report.get("before_scan"):
        lines.append(f"- **Before Scan ID:** `{report['before_scan']['scan_id']}`")
    if report.get("after_scan"):
        lines.append(f"- **After Scan ID:** `{report['after_scan']['scan_id']}`")
    lines.extend([
        "",
        "## Summary",
        "",
        f"- **Comparison Status:** `{comparison.get('status')}`",
        f"- **Assessment:** {comparison.get('summary')}",
        "",
    ])

    lines.extend(_render_scan_markdown("Before-Change Scan", report.get("before_scan")))

    if action:
        approver = action.get("approver")
        approver_text = (
            f"`{approver['operator']}` (`{approver['kind']}`) at `{approver['at']}`"
            if approver
            else ("Not approved (rejected)" if action.get("rejector") else "Not approved")
        )
        proposer = action.get("proposer")
        proposer_text = (
            f"`{proposer['operator']}` (`{proposer['kind']}`) at `{proposer['at']}`"
            if proposer
            else "Unrecorded"
        )
        changes = action.get("resource_changes") or {}
        lines.extend([
            "## Reviewed Action & Execution Outcome",
            "",
            f"- **Execution ID:** `{action['execution_id']}`",
            f"- **Action Type:** `{action['action_type']}`",
            f"- **Description:** {action['description'] or '—'}",
            f"- **Status:** `{action['status']}`",
            f"- **Approval Digest:** `{action['approval_digest'] or 'None (unsealed / legacy)'}`",
            f"- **Proposer:** {proposer_text}",
            f"- **Approver:** {approver_text}",
        ])
        if action.get("rejector"):
            rej = action["rejector"]
            lines.append(f"- **Rejected By:** `{rej['operator']}` (`{rej['kind']}`) at `{rej['at']}`")
        if action.get("reconciler"):
            rec = action["reconciler"]
            lines.append(
                f"- **Reconciled By:** `{rec['operator']}` (`{rec['kind']}`) at `{rec['at']}` "
                f"(evidence digest: `{action.get('reconciliation_digest') or 'n/a'}`)"
            )
        lines.extend([
            f"- **Created At (UTC):** `{action['created_at'] or 'unrecorded'}`",
            f"- **Approved At (UTC):** `{action['approved_at'] or 'not approved'}`",
            f"- **Finished At (UTC):** `{action['finished_at'] or 'not finished'}`",
            f"- **Target Lock Held:** `{'yes' if action['target_locked'] else 'no'}`",
            f"- **Planned Resource Changes:** +{changes.get('to_add') or 0} / ~{changes.get('to_change') or 0} / -{changes.get('to_destroy') or 0}",
            f"- **Outcome Assessment:** {action['outcome_statement']}",
        ])
        if action.get("error"):
            lines.append(f"- **Recorded Error (redacted):** {action['error']}")
        lines.append("")

        if action.get("events"):
            lines.extend([
                "### State Transition Timeline",
                "",
                "| Timestamp (UTC) | Transition | Operator | Auth Kind |",
                "| --- | --- | --- | --- |",
            ])
            for ev in action["events"]:
                lines.append(
                    f"| `{ev['at'] or 'n/a'}` | `{ev['from'] or 'new'} -> {ev['to']}` "
                    f"| `{ev['operator']}` | `{ev['actor_kind']}` |"
                )
            lines.append("")

        if action.get("plan_output_excerpt"):
            lines.extend([
                "### Reviewed Plan Excerpt (Redacted)",
                "",
                "```text",
                action["plan_output_excerpt"],
                "```",
                "",
            ])
        if action.get("apply_output_excerpt"):
            lines.extend([
                "### Execution Output Excerpt (Redacted)",
                "",
                "```text",
                action["apply_output_excerpt"],
                "```",
                "",
            ])

    lines.extend(_render_scan_markdown("Post-Change Rescan", report.get("after_scan")))

    if report.get("before_scan") and report.get("after_scan"):
        lines.extend([
            "## Before vs. After Findings Diff",
            "",
            f"- **Resolved Findings:** {len(comparison.get('resolved_findings', []))}",
            f"- **Remaining Findings:** {len(comparison.get('remaining_findings', []))}",
            f"- **Newly Observed Findings:** {len(comparison.get('new_findings', []))}",
        ])
        if comparison.get("score_delta") is not None:
            lines.append(
                f"- **Check Score Change:** {comparison['score_before']}/100 -> "
                f"{comparison['score_after']}/100 ({comparison['score_delta']:+d})"
            )
        else:
            lines.append("- **Check Score Change:** Not scored (incomplete coverage or missing baseline/rescan score)")
        lines.append("")

    lines.extend([
        "## Redactions & Scope Boundaries",
        "",
    ])
    for note in report.get("redactions", []):
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


def _write_private_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
    os.chmod(path, 0o600)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export a redacted before/after workflow evidence report from local SQLite history."
    )
    parser.add_argument("--execution-id", default="", help="Execution ID to build the report around")
    parser.add_argument("--latest", action="store_true", help="Use the most recent execution record")
    parser.add_argument("--before-scan-id", default="", help="Explicit pre-change scan ID")
    parser.add_argument("--after-scan-id", default="", help="Explicit post-change scan ID")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format")
    parser.add_argument("--output", default="", help="Optional output file path (written with 0600 permissions)")
    args = parser.parse_args(argv)

    store = get_execution_store()
    store.initialize()
    execution_id = args.execution_id.strip() or None
    if args.latest and not execution_id:
        history = store.history()
        if not history:
            raise SystemExit("No executions exist in local history")
        execution_id = history[-1]["execution_id"]

    report = build_evidence_report(
        store,
        execution_id=execution_id,
        before_scan_id=args.before_scan_id.strip() or None,
        after_scan_id=args.after_scan_id.strip() or None,
    )
    rendered = json.dumps(report, indent=2) if args.format == "json" else render_markdown_report(report)
    if args.output:
        _write_private_file(Path(args.output), rendered)
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
