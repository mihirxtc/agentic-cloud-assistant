"""Deterministic SARIF 2.1.0, CSV, and compliance audit exports (Phase 6.3).

Exports persisted scan findings for GitHub Code Scanning, SIEMs, and auditors.
Payloads are redacted with the same discipline as workflow evidence reports and
never include credentials, raw tokens, or unredacted private network identifiers.
Incomplete scan coverage is preserved: reports never claim a clean account when
coverage is partial or failed.
"""
from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import json
import re
from typing import Any

from services.compliance import (
    INTENTIONAL_NON_MAPPINGS,
    compliance_summary,
    controls_for_rule,
)
from services.evidence_report import _coverage_statement, _public_identity, redact_sensitive_text
from services.health_score import RULE_WEIGHTS
from services.storage import get_execution_store

SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"
AUDIT_SCHEMA = "aca-compliance-audit-v1"
TOOL_NAME = "Agentic Cloud Assistant"
TOOL_VERSION = "2.0.0"

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SAFE_FILENAME = re.compile(r"[^A-Za-z0-9_.-]+")

_SEVERITY_TO_SARIF = {
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

FINDING_CSV_COLUMNS = (
    "finding_id",
    "rule",
    "severity",
    "lifecycle_state",
    "title",
    "resource_type",
    "resource_id",
    "account_id",
    "region",
    "scan_id",
    "coverage_status",
    "compliance_controls",
    "suppression_reason",
)

COMPLIANCE_CSV_COLUMNS = (
    "framework_id",
    "framework_name",
    "control_id",
    "title",
    "section",
    "status",
    "active_finding_count",
    "suppressed_finding_count",
    "evaluated_resources",
    "unknown_rules",
    "mapped_rules",
    "pass_rate_pct",
    "coverage_status",
    "account_id",
    "region",
    "scan_id",
)


def csv_safe_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection in untrusted CSV cells."""
    if value is None:
        text = ""
    elif isinstance(value, (list, tuple)):
        text = ";".join(csv_safe_cell(item) for item in value)
    else:
        text = str(value)
    stripped = text.lstrip(" ")
    if stripped[:1] in _FORMULA_PREFIXES or text[:1] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def _iso_now(generated_at: str | None = None) -> str:
    if generated_at:
        return generated_at
    return datetime.now(timezone.utc).isoformat()


def _identity_matches(identity: dict[str, Any] | None, account_id: str, region: str) -> None:
    ident = identity if isinstance(identity, dict) else {}
    if account_id and str(ident.get("account_id") or "") != account_id:
        raise ValueError("Scan account_id does not match the requested account")
    if region and str(ident.get("region") or "") != region:
        raise ValueError("Scan region does not match the requested region")


def load_scoped_scan(
    store=None,
    *,
    scan_id: str,
    account_id: str = "",
    region: str = "",
) -> dict[str, Any]:
    """Load a persisted scan and enforce exact account/region scoping."""
    clean_scan = (scan_id or "").strip()
    if not clean_scan:
        raise ValueError("scan_id is required")
    store = store or get_execution_store()
    store.initialize()
    record = store.get_scan(clean_scan)
    _identity_matches(record.get("aws_identity"), (account_id or "").strip(), (region or "").strip())
    return record


def _apply_current_lifecycle(store, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    states = store.active_finding_states_map() if store is not None else {}
    refreshed: list[dict[str, Any]] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        finding = dict(item)
        state_rec = states.get(finding.get("finding_id"))
        if (
            isinstance(state_rec, dict)
            and state_rec.get("state") in ("acknowledged", "suppressed")
            and not state_rec.get("is_expired")
        ):
            finding["lifecycle_state"] = state_rec["state"]
            finding["state_detail"] = {
                "state": state_rec["state"],
                "reason": state_rec.get("reason", ""),
                "actor": state_rec.get("actor", ""),
                "updated_at": state_rec.get("updated_at"),
                "expires_at": state_rec.get("expires_at"),
            }
        else:
            finding["lifecycle_state"] = finding.get("lifecycle_state") or "active"
            if finding["lifecycle_state"] not in ("acknowledged", "suppressed"):
                finding["lifecycle_state"] = "active"
                finding["state_detail"] = None
        finding["compliance"] = controls_for_rule(str(finding.get("rule") or ""))
        refreshed.append(finding)
    return refreshed


def _safe_finding(item: dict[str, Any], identity: dict[str, Any] | None, scan_id: str, coverage_status: str) -> dict[str, Any]:
    detail = item.get("state_detail") if isinstance(item.get("state_detail"), dict) else {}
    ident = identity if isinstance(identity, dict) else {}
    return {
        "finding_id": item.get("finding_id"),
        "rule": item.get("rule"),
        "severity": item.get("severity"),
        "title": redact_sensitive_text(item.get("title") or ""),
        "resource_type": item.get("resource_type"),
        "resource_id": redact_sensitive_text(item.get("resource_id") or ""),
        "lifecycle_state": item.get("lifecycle_state") or "active",
        "suppression_reason": redact_sensitive_text(detail.get("reason") or "") if item.get("lifecycle_state") == "suppressed" else "",
        "account_id": ident.get("account_id"),
        "region": ident.get("region"),
        "scan_id": scan_id,
        "coverage_status": coverage_status,
        "compliance": item.get("compliance") or controls_for_rule(str(item.get("rule") or "")),
    }


def build_scan_export_context(
    store=None,
    *,
    scan_id: str,
    account_id: str = "",
    region: str = "",
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Assemble a redacted, coverage-honest export context from a persisted scan."""
    store = store or get_execution_store()
    record = load_scoped_scan(store, scan_id=scan_id, account_id=account_id, region=region)
    coverage = record.get("coverage") if isinstance(record.get("coverage"), dict) else {}
    coverage_status = coverage.get("status") or "failed"
    raw_findings = record.get("findings") if isinstance(record.get("findings"), list) else []
    findings = [
        _safe_finding(item, record.get("aws_identity"), record.get("scan_id") or scan_id, coverage_status)
        for item in _apply_current_lifecycle(store, raw_findings)
    ]
    identity = _public_identity(record.get("aws_identity"))
    compliance = compliance_summary(coverage, findings)
    active = [item for item in findings if item.get("lifecycle_state") != "suppressed"]
    suppressed = [item for item in findings if item.get("lifecycle_state") == "suppressed"]
    acknowledged = [item for item in findings if item.get("lifecycle_state") == "acknowledged"]
    findings_count = len(findings)
    return {
        "generated_at": _iso_now(generated_at),
        "scan_id": record.get("scan_id") or scan_id,
        "recorded_at": record.get("recorded_at"),
        "aws_identity": identity,
        "coverage": coverage,
        "coverage_status": coverage_status,
        "coverage_statement": _coverage_statement(
            coverage_status,
            findings_count,
            service_count=len(coverage.get("services") or {}) or None,
            rule_count=len(coverage.get("rules") or {}) or None,
        ),
        "findings": findings,
        "active_findings": active,
        "suppressed_findings": suppressed,
        "acknowledged_findings": acknowledged,
        "total_findings": findings_count,
        "active_findings_count": len(active),
        "suppressed_findings_count": len(suppressed),
        "acknowledged_findings_count": len(acknowledged),
        "compliance": compliance,
        "health_score": record.get("health_score") if coverage_status == "complete" else {
            **(record.get("health_score") if isinstance(record.get("health_score"), dict) else {}),
            "value": None,
            "reason": "Incomplete assessment; unknown checks cannot be scored",
        },
        "incomplete_coverage": coverage_status != "complete",
    }


def _rule_help(rule: str) -> str:
    controls = controls_for_rule(rule)
    if not controls:
        return f"ACA built-in deterministic rule {rule}."
    labels = [f"{item['framework']} {item['control_id']}" for item in controls]
    return f"ACA built-in deterministic rule {rule}. Mapped controls: {', '.join(labels)}."


def build_sarif_report(context: dict[str, Any]) -> dict[str, Any]:
    """Render a SARIF 2.1.0 log for GitHub Code Scanning and SIEM ingestion."""
    identity = context.get("aws_identity") or {}
    rules = []
    for rule in sorted(RULE_WEIGHTS):
        tags = ["security", "aws"]
        for item in controls_for_rule(rule):
            tags.append(f"{item['framework']}/{item['control_id']}")
        rules.append({
            "id": rule,
            "name": rule,
            "shortDescription": {"text": rule.replace("_", " ").title()},
            "fullDescription": {"text": _rule_help(rule)},
            "help": {"text": _rule_help(rule)},
            "properties": {
                "tags": tags,
                "precision": "high",
            },
            "defaultConfiguration": {
                "level": "warning",
            },
        })

    results = []
    for finding in context.get("findings") or []:
        rule = str(finding.get("rule") or "UNKNOWN")
        finding_id = str(finding.get("finding_id") or "")
        resource_id = str(finding.get("resource_id") or "unknown")
        resource_type = str(finding.get("resource_type") or "aws_resource")
        account_id = str(finding.get("account_id") or identity.get("account_id") or "unknown")
        region = str(finding.get("region") or identity.get("region") or "unknown")
        uri = f"aws://{account_id}/{region}/{resource_type}/{resource_id}"
        result: dict[str, Any] = {
            "ruleId": rule,
            "level": _SEVERITY_TO_SARIF.get(str(finding.get("severity") or ""), "warning"),
            "message": {"text": finding.get("title") or rule},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                },
                "logicalLocations": [{
                    "name": resource_id,
                    "fullyQualifiedName": f"{resource_type}:{resource_id}",
                    "kind": resource_type,
                }],
            }],
            "partialFingerprints": {
                "acaFindingId/v1": finding_id,
            },
            "fingerprints": {
                "acaFindingId/v1": finding_id,
            },
            "properties": {
                "finding_id": finding_id,
                "severity": finding.get("severity"),
                "lifecycle_state": finding.get("lifecycle_state") or "active",
                "account_id": account_id,
                "region": region,
                "resource_type": resource_type,
                "resource_id": resource_id,
                "scan_id": context.get("scan_id"),
                "coverage_status": context.get("coverage_status"),
                "compliance": finding.get("compliance") or [],
            },
        }
        if finding.get("lifecycle_state") == "suppressed":
            result["suppressions"] = [{
                "kind": "external",
                "status": "accepted",
                "justification": finding.get("suppression_reason") or "Operator suppressed this finding.",
            }]
        results.append(result)

    coverage_status = context.get("coverage_status") or "failed"
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": TOOL_VERSION,
                    "informationUri": "https://github.com/mihirxtc/agentic-cloud-assistant",
                    "rules": rules,
                }
            },
            "invocations": [{
                "executionSuccessful": coverage_status == "complete",
                "properties": {
                    "scan_id": context.get("scan_id"),
                    "coverage_status": coverage_status,
                    "coverage_statement": context.get("coverage_statement"),
                    "incomplete_coverage": coverage_status != "complete",
                },
            }],
            "results": results,
            "properties": {
                "scan_id": context.get("scan_id"),
                "recorded_at": context.get("recorded_at"),
                "generated_at": context.get("generated_at"),
                "aws_identity": identity,
                "coverage_status": coverage_status,
                "coverage_statement": context.get("coverage_statement"),
                "total_findings": context.get("total_findings"),
                "active_findings_count": context.get("active_findings_count"),
                "suppressed_findings_count": context.get("suppressed_findings_count"),
                "acknowledged_findings_count": context.get("acknowledged_findings_count"),
                "compliance": context.get("compliance"),
            },
        }],
    }


def render_findings_csv(context: dict[str, Any]) -> str:
    """Render findings as CSV with formula-injection neutralization."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=FINDING_CSV_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for finding in context.get("findings") or []:
        controls = finding.get("compliance") or []
        control_text = ";".join(
            f"{item.get('framework')}:{item.get('control_id')}"
            for item in controls
            if isinstance(item, dict)
        )
        row = {
            "finding_id": finding.get("finding_id"),
            "rule": finding.get("rule"),
            "severity": finding.get("severity"),
            "lifecycle_state": finding.get("lifecycle_state"),
            "title": finding.get("title"),
            "resource_type": finding.get("resource_type"),
            "resource_id": finding.get("resource_id"),
            "account_id": finding.get("account_id"),
            "region": finding.get("region"),
            "scan_id": finding.get("scan_id"),
            "coverage_status": finding.get("coverage_status"),
            "compliance_controls": control_text,
            "suppression_reason": finding.get("suppression_reason"),
        }
        writer.writerow({key: csv_safe_cell(row.get(key)) for key in FINDING_CSV_COLUMNS})
    return buffer.getvalue()


def build_compliance_audit_report(context: dict[str, Any]) -> dict[str, Any]:
    """Structured compliance audit report with coverage honesty and identity."""
    identity = context.get("aws_identity") or {}
    compliance = context.get("compliance") if isinstance(context.get("compliance"), dict) else {}
    frameworks = compliance.get("frameworks") if isinstance(compliance.get("frameworks"), dict) else {}
    coverage_status = context.get("coverage_status") or "failed"
    clean_claim_allowed = (
        coverage_status == "complete"
        and context.get("active_findings_count") == 0
        and all(
            isinstance(fw, dict) and fw.get("failed") == 0 and fw.get("unknown") == 0
            for fw in frameworks.values()
        )
    )
    return {
        "schema": AUDIT_SCHEMA,
        "generated_at": context.get("generated_at"),
        "scan_id": context.get("scan_id"),
        "recorded_at": context.get("recorded_at"),
        "aws_identity": identity,
        "coverage_status": coverage_status,
        "coverage_statement": context.get("coverage_statement"),
        "incomplete_coverage": coverage_status != "complete",
        "clean_within_builtin_scope": clean_claim_allowed,
        "scope_note": (
            "This report covers only ACA built-in deterministic checks and mapped "
            "framework controls. It is not a full CIS, SOC 2, NIST 800-53, or PCI-DSS audit."
        ),
        "findings_summary": {
            "total": context.get("total_findings"),
            "active": context.get("active_findings_count"),
            "acknowledged": context.get("acknowledged_findings_count"),
            "suppressed": context.get("suppressed_findings_count"),
        },
        "frameworks": frameworks,
        "intentional_non_mappings": INTENTIONAL_NON_MAPPINGS,
        "redactions": [
            "Credentials, tokens, password hashes, and raw secrets are excluded.",
            "Private IPv4/IPv6 addresses and non-public CIDRs are redacted.",
            "Untrusted resource names and notes are formula-neutralized in CSV exports.",
        ],
    }


def render_compliance_csv(report: dict[str, Any]) -> str:
    """Render per-control compliance status as CSV."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=COMPLIANCE_CSV_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    identity = report.get("aws_identity") or {}
    frameworks = report.get("frameworks") if isinstance(report.get("frameworks"), dict) else {}
    for fw_id, fw in frameworks.items():
        if not isinstance(fw, dict):
            continue
        rate = fw.get("pass_rate_pct")
        rate_text = "" if rate is None else str(rate)
        for ctrl in fw.get("controls") or []:
            if not isinstance(ctrl, dict):
                continue
            row = {
                "framework_id": fw_id,
                "framework_name": fw.get("short_name") or fw_id,
                "control_id": ctrl.get("control_id"),
                "title": ctrl.get("title"),
                "section": ctrl.get("section"),
                "status": ctrl.get("status"),
                "active_finding_count": ctrl.get("active_finding_count"),
                "suppressed_finding_count": ctrl.get("suppressed_finding_count"),
                "evaluated_resources": ctrl.get("evaluated_resources"),
                "unknown_rules": ctrl.get("unknown_rules") or [],
                "mapped_rules": ctrl.get("rules") or [],
                "pass_rate_pct": rate_text,
                "coverage_status": report.get("coverage_status"),
                "account_id": identity.get("account_id"),
                "region": identity.get("region"),
                "scan_id": report.get("scan_id"),
            }
            writer.writerow({key: csv_safe_cell(row.get(key)) for key in COMPLIANCE_CSV_COLUMNS})
    return buffer.getvalue()


def render_compliance_markdown(report: dict[str, Any]) -> str:
    """Render a readable compliance audit report."""
    identity = report.get("aws_identity") or {}
    summary = report.get("findings_summary") or {}
    lines = [
        "# Agentic Cloud Assistant — Compliance Audit Report",
        "",
        f"- **Report Schema:** `{report.get('schema', AUDIT_SCHEMA)}`",
        f"- **Generated At (UTC):** `{report.get('generated_at')}`",
        f"- **Scan ID:** `{report.get('scan_id')}`",
        f"- **Recorded At (UTC):** `{report.get('recorded_at') or 'unrecorded'}`",
        f"- **AWS Account / Region:** `{identity.get('account_id') or 'unverified'}` / `{identity.get('region') or 'unverified'}` (`{identity.get('partition') or 'unknown'}`)",
        f"- **Coverage Status:** `{report.get('coverage_status')}`",
        f"- **Coverage Assessment:** {report.get('coverage_statement')}",
        f"- **Active / Acknowledged / Suppressed Findings:** {summary.get('active', 0)} / {summary.get('acknowledged', 0)} / {summary.get('suppressed', 0)}",
        f"- **Clean Within Built-in Scope:** `{'yes' if report.get('clean_within_builtin_scope') else 'no'}`",
        "",
        report.get("scope_note") or "",
        "",
        "## Framework Rollup",
        "",
        "| Framework | Passed | Failed | Unknown | N/A | Pass Rate |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    frameworks = report.get("frameworks") if isinstance(report.get("frameworks"), dict) else {}
    for fw in frameworks.values():
        if not isinstance(fw, dict):
            continue
        rate = f"{fw['pass_rate_pct']}%" if isinstance(fw.get("pass_rate_pct"), int) else "n/a"
        lines.append(
            f"| `{fw.get('short_name') or fw.get('framework_id')}` | {fw.get('passed', 0)} | "
            f"{fw.get('failed', 0)} | {fw.get('unknown', 0)} | {fw.get('not_applicable', 0)} | {rate} |"
        )
    lines.append("")

    if report.get("incomplete_coverage"):
        lines.extend([
            "## Incomplete Coverage",
            "",
            "Pass rates are omitted (`n/a`) because one or more controls are unknown. "
            "Absence of a finding in an uninspected area does not establish compliance.",
            "",
        ])

    for fw in frameworks.values():
        if not isinstance(fw, dict):
            continue
        lines.extend([
            f"## {fw.get('name') or fw.get('framework_id')} Controls",
            "",
            "| Control | Status | Active Findings | Rules |",
            "| --- | --- | --- | --- |",
        ])
        for ctrl in fw.get("controls") or []:
            if not isinstance(ctrl, dict):
                continue
            rules = ", ".join(f"`{rule}`" for rule in (ctrl.get("rules") or []))
            lines.append(
                f"| `{ctrl.get('control_id')}` {ctrl.get('title') or ''} | `{ctrl.get('status')}` | "
                f"{ctrl.get('active_finding_count', 0)} | {rules} |"
            )
        lines.append("")

    lines.extend(["## Intentional Non-Mappings", ""])
    notes = report.get("intentional_non_mappings") if isinstance(report.get("intentional_non_mappings"), dict) else {}
    if not notes:
        lines.append("None.")
    else:
        for rule, mapping in notes.items():
            for fw_id, reason in mapping.items():
                lines.append(f"- `{rule}` is intentionally unmapped to `{fw_id}`: {reason}")
    lines.extend(["", "## Redactions", ""])
    for note in report.get("redactions") or []:
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


def export_sarif(store=None, **kwargs) -> dict[str, Any]:
    return build_sarif_report(build_scan_export_context(store, **kwargs))


def export_findings_csv(store=None, **kwargs) -> str:
    return render_findings_csv(build_scan_export_context(store, **kwargs))


def export_compliance_audit(store=None, *, format: str = "json", **kwargs) -> dict[str, Any] | str:
    report = build_compliance_audit_report(build_scan_export_context(store, **kwargs))
    fmt = (format or "json").strip().lower()
    if fmt == "json":
        return report
    if fmt == "markdown":
        return render_compliance_markdown(report)
    if fmt == "csv":
        return render_compliance_csv(report)
    raise ValueError("format must be 'json', 'markdown', or 'csv'")


def safe_export_filename(scan_id: str, suffix: str) -> str:
    label = _SAFE_FILENAME.sub("_", (scan_id or "scan").strip())[:80] or "scan"
    return f"aca-{label}.{suffix.lstrip('.')}"


def dumps_sarif(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=False)
