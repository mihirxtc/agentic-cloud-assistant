"""Role-Based Access Control (RBAC) definitions and enforcement helpers (Phase 4.1)."""
from __future__ import annotations

from typing import Any

from services.action_identity import actor

ROLES: tuple[str, ...] = ("viewer", "operator", "approver", "admin")

ROLE_LEVEL: dict[str, int] = {
    "viewer": 1,
    "operator": 2,
    "approver": 3,
    "admin": 4,
}

ROLE_PERMISSIONS: dict[str, tuple[str, ...]] = {
    "viewer": ("read",),
    "operator": (
        "read",
        "propose",
        "finding_state",
        "knowledge_write",
        "job_cancel",
    ),
    "approver": (
        "read",
        "propose",
        "finding_state",
        "knowledge_write",
        "job_cancel",
        "approve",
        "reconcile",
        "key_download",
    ),
    "admin": (
        "read",
        "propose",
        "finding_state",
        "knowledge_write",
        "job_cancel",
        "approve",
        "reconcile",
        "key_download",
        "user_admin",
        "audit_read",
    ),
}

# Authoritative minimum role for every MCP tool registered in mcp_server.py.
# Any unmapped tool fails closed by requiring 'admin'.
TOOL_MIN_ROLE: dict[str, str] = {
    # Read-only health, identity, scans, findings, costs, chat, RAG reads, history
    "health_check": "viewer",
    "aws_connection_identity": "viewer",
    "full_aws_scan": "viewer",
    "scan_ec2_instances": "viewer",
    "scan_s3_buckets": "viewer",
    "scan_iam_users": "viewer",
    "scan_security_groups_detail": "viewer",
    "scan_vpc_detail": "viewer",
    "scan_ebs_volumes": "viewer",
    "scan_rds_resources": "viewer",
    "scan_cloudtrail_trails": "viewer",
    "scan_kms_keys": "viewer",
    "scan_lambda_functions": "viewer",
    "scan_eks_clusters": "viewer",
    "scan_secrets_manager_secrets": "viewer",
    "scan_guardduty_detectors": "viewer",
    "scan_sg_usage_tool": "viewer",
    "analyse_security_findings": "viewer",
    "run_security_analysis_with_summary": "viewer",
    "get_compliance_mapping": "viewer",
    "export_findings_sarif": "viewer",
    "export_findings_csv": "viewer",
    "export_compliance_audit_report": "viewer",
    "list_finding_states": "viewer",
    "estimate_costs": "viewer",
    "get_aws_budgets_status": "viewer",
    "get_finops_idle_signals": "viewer",
    "get_cost_with_summary": "viewer",
    "generate_terraform_hcl": "viewer",
    "generate_terraform_from_request": "viewer",
    "validate_terraform_plan": "viewer",
    "summarise_plan_for_human": "viewer",
    "list_jobs": "viewer",
    "get_job": "viewer",
    "get_execution_history_tool": "viewer",
    "export_evidence_report": "viewer",
    "list_remediation_playbooks": "viewer",
    "aws_chat": "viewer",
    "rag_query_tool": "viewer",
    "rag_list_documents": "viewer",
    "ollama_status": "viewer",
    # Operator: proposals, plans, finding lifecycle, KB writes, verification, cancel
    "set_finding_state": "operator",
    "run_terraform_plan_mcp": "operator",
    "agent_run": "operator",
    "propose_remediation_playbook": "operator",
    "revoke_open_ingress_rule": "operator",
    "rollback_execution": "operator",
    "verify_remediation": "operator",
    "mark_execution_resolved": "operator",
    "inspect_interrupted_action": "operator",
    "cancel_job": "operator",
    "rag_add_text_document": "operator",
    "rag_delete_document": "operator",
    "rag_upload_file": "operator",
    # Approver: approve/reject mutations, apply/destroy, reconcile locked actions
    "run_terraform_apply_mcp": "approver",
    "agent_approve": "approver",
    "reconcile_action": "approver",
}


class AuthorizationError(PermissionError):
    """Raised when an authenticated actor lacks the required RBAC role."""


def normalize_role(role: str) -> str:
    if not isinstance(role, str):
        raise ValueError(f"Role must be one of: {', '.join(ROLES)}")
    cleaned = role.strip().lower()
    if cleaned not in ROLE_LEVEL:
        raise ValueError(f"Invalid role '{role}'. Must be one of: {', '.join(ROLES)}")
    return cleaned


def role_allows(actual_role: str | None, required_role: str) -> bool:
    required = normalize_role(required_role)
    if not isinstance(actual_role, str):
        return False
    actual_level = ROLE_LEVEL.get(actual_role.strip().lower(), 0)
    return actual_level >= ROLE_LEVEL[required]


def permissions_for_role(role: str) -> list[str]:
    return list(ROLE_PERMISSIONS[normalize_role(role)])


def required_role_for_tool(tool_name: str) -> str:
    # Fail closed: unknown tools require admin.
    return TOOL_MIN_ROLE.get(tool_name, "admin")


def current_actor() -> dict[str, Any]:
    value = actor.get()
    if not isinstance(value, dict):
        return {"operator": "unknown", "kind": "unknown", "role": "viewer"}
    role = value.get("role")
    if role not in ROLE_LEVEL:
        # Preserve local stdio process boundary if a legacy caller omitted role.
        role = "admin" if value.get("kind") == "stdio" else "viewer"
    return {
        "operator": str(value.get("operator") or "unknown"),
        "kind": str(value.get("kind") or "unknown"),
        "role": role,
    }


def require_role(
    min_role: str,
    *,
    resource: str = "",
    store=None,
    actor_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    required = normalize_role(min_role)
    who = actor_override if actor_override is not None else current_actor()
    actual = str(who.get("role") or "")
    if role_allows(actual, required):
        return who
    detail = f"Role '{actual or 'none'}' lacks required '{required}' permission"
    if resource:
        detail = f"{detail} for {resource}"
    if store is not None:
        try:
            store.record_audit_event(
                "rbac_denied",
                outcome="denied",
                actor_name=str(who.get("operator") or "unknown"),
                actor_role=actual or "none",
                actor_kind=str(who.get("kind") or "unknown"),
                resource=resource,
                detail=f"required={required}",
            )
        except Exception:
            pass
    raise AuthorizationError(detail)


def authorize_tool(tool_name: str, *, store=None) -> dict[str, Any]:
    required = required_role_for_tool(tool_name)
    return require_role(required, resource=f"tool:{tool_name}", store=store)
