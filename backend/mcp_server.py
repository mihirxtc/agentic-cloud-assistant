# MCP server for the Agentic Cloud Assistant — exposes all capabilities as tools over POST /mcp.

import asyncio
import json
import logging
from logging.config import dictConfig
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(__file__))

from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))

if __name__ == "__main__":
    from services.logging_config import configure_logging

    configure_logging()

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse, StreamingResponse
import httpx
import uvicorn

# FastMCP's Rich traceback handler formats exceptions separately from the
# standard logging formatter. Send its records through the process handler.
fastmcp_logger = logging.getLogger("fastmcp")
for handler in fastmcp_logger.handlers[:]:
    fastmcp_logger.removeHandler(handler)
fastmcp_logger.propagate = True

from services.aws_scanner import (
    scan_cloudtrail,
    scan_ebs,
    scan_ec2,
    scan_eks,
    scan_guardduty,
    scan_iam,
    scan_kms,
    scan_lambda,
    scan_rds,
    scan_s3,
    scan_secrets_manager,
    scan_security_groups,
    scan_vpc,
    scan_existing_infra_for_context,
    scan_sg_usage,
)
from services.cost_analyzer import (
    analyze_idle_resources,
    get_budgets_status,
    get_cost_report,
)
from services.execution_service import (
    get_execution_history,
    log_execution_update,
)
from services.llm_service import (
    chat_with_anthropic,
    chat_with_groq,
    chat_with_ollama,
    prompt_llm,
)
from ollama_catalog import MODELS, DEFAULT_MODEL
from services.ollama_service import probe_ollama, stream_ollama_pull
from services.scan_coverage import assessment, scan_coverage
from services.terraform_service import (
    generate_terraform,
    handle_summarise_plan,
    validate_terraform_syntax,
)

mcp = FastMCP("agentic-cloud-assistant")


class _RBACMiddleware(Middleware):
    """Enforce role-based permissions on every MCP tool call (HTTP /mcp and in-process)."""

    async def on_call_tool(self, context, call_next):
        from services.rbac import AuthorizationError, authorize_tool
        try:
            authorize_tool(context.message.name, store=get_execution_store())
        except AuthorizationError as exc:
            raise ToolError(f"Forbidden: {exc}") from None
        return await call_next(context)


mcp.add_middleware(_RBACMiddleware())

from services.action_identity import actor
from services.aws_connection import aws_operation, get_connection, require_record_connection, require_scan_connection
from services.jobs import durable, progress, Jobs, public
from services.aws_cache import cached_context
from services.storage import get_execution_store
from services.action_service import (
    decide,
    propose_destroy,
    propose_ebs_default_encryption,
    propose_eks_restrict_endpoint,
    propose_iam_deactivate_key,
    propose_iam_password_policy,
    propose_ingress,
    propose_ingress_restrict,
    propose_kms_key_rotation,
    propose_lambda_revoke_public,
    propose_rds_snapshot_private,
    propose_terraform,
)
from services.remediation_playbooks import (
    list_playbooks,
    render_playbook,
    select_auto_playbook_for_finding,
    verify_remediation as run_verify_remediation,
)

_SCAN_SERVICES = (
    "ec2",
    "s3",
    "iam",
    "security_groups",
    "vpc",
    "ebs",
    "rds",
    "cloudtrail",
    "kms",
    "lambda",
    "eks",
    "secrets_manager",
    "guardduty",
)


def _collect_scan(region=""):
    connection = get_connection(region)
    started_at = datetime.now(timezone.utc).isoformat()
    services = {}
    for name, scan in (
        ("ec2", lambda: scan_ec2(region=connection.region)),
        ("s3", scan_s3),
        ("iam", scan_iam),
        ("security_groups", lambda: scan_security_groups(region=connection.region)),
        ("vpc", lambda: scan_vpc(region=connection.region)),
        ("ebs", lambda: scan_ebs(region=connection.region)),
        ("rds", lambda: scan_rds(region=connection.region)),
        ("cloudtrail", lambda: scan_cloudtrail(region=connection.region)),
        ("kms", lambda: scan_kms(region=connection.region)),
        ("lambda", lambda: scan_lambda(region=connection.region)),
        ("eks", lambda: scan_eks(region=connection.region)),
        ("secrets_manager", lambda: scan_secrets_manager(region=connection.region)),
        ("guardduty", lambda: scan_guardduty(region=connection.region)),
    ):
        progress('Scanning ' + name.replace('_', ' '))
        services[name] = scan()
    scan_id = get_execution_store().record_scan(connection.identity, services)
    coverage = scan_coverage(services)
    return {**services, "scan_id": scan_id, "aws_identity": connection.identity,
            "status": coverage["status"], "coverage": coverage, "started_at": started_at,
            "completed_at": datetime.now(timezone.utc).isoformat()}


def _resolve_key(model: str, override: str) -> str:
    """Return the API key / URL to use: explicit override → env var fallback."""
    key = (override or "").strip()
    if key:
        # Reject non-URL strings being used as an Ollama base URL
        if model == "ollama" and not key.startswith(("http://", "https://")):
            return os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
        return key
    if model == "anthropic":
        return os.getenv("ANTHROPIC_API_KEY", "")
    if model == "ollama":
        return os.getenv("OLLAMA_BASE_URL", "")
    return os.getenv("GROQ_API_KEY", "")


@mcp.tool()
def health_check() -> dict:
    """Returns server status. Used to verify MCP connection."""
    return {"status": "ok", "server": "agentic-cloud-assistant"}


@mcp.tool()
@aws_operation('region')
@durable
def full_aws_scan(region: str = "", expected_account_id: str = "") -> dict:
    """Run all thirteen AWS service scans and return combined infrastructure data."""
    return _collect_scan(region)


@mcp.tool()
@aws_operation('region')
def aws_connection_identity(region: str = "") -> dict:
    """Verify the current server AWS account and selected region through STS."""
    return {"aws_identity": get_connection().identity}


@mcp.tool()
@aws_operation('region')
@durable
def scan_ec2_instances(region: str = "", expected_account_id: str = "") -> dict:
    """Scan all EC2 instances in the specified AWS region."""
    return scan_ec2(region=region)


@mcp.tool()
@aws_operation('region')
@durable
def scan_s3_buckets(region: str = "", expected_account_id: str = "") -> dict:
    """Scan all S3 buckets and check public-access status."""
    return scan_s3()


@mcp.tool()
@aws_operation('region')
@durable
def scan_iam_users(region: str = "", expected_account_id: str = "") -> dict:
    """Scan all IAM users and check MFA status and last-login date."""
    return scan_iam()


@mcp.tool()
@aws_operation('region')
@durable
def scan_security_groups_detail(region: str = "", expected_account_id: str = "") -> dict:
    """Scan all EC2 security groups and flag dangerous internet-facing rules."""
    return scan_security_groups(region=region)


@mcp.tool()
@aws_operation('region')
@durable
def scan_vpc_detail(region: str = "", expected_account_id: str = "") -> dict:
    """Scan all VPCs including subnet counts."""
    return scan_vpc(region=region)


@mcp.tool()
@aws_operation('region')
@durable
def scan_ebs_volumes(region: str = "", expected_account_id: str = "") -> dict:
    """Scan all EBS volumes and check encryption-at-rest status."""
    return scan_ebs(region=region)


@mcp.tool()
@aws_operation('region')
@durable
def scan_rds_resources(region: str = "", expected_account_id: str = "") -> dict:
    """Scan RDS DB instances and manual DB snapshots for public exposure."""
    return scan_rds(region=region)


@mcp.tool()
@aws_operation('region')
@durable
def scan_cloudtrail_trails(region: str = "", expected_account_id: str = "") -> dict:
    """Scan CloudTrail trails, multi-region logging status, and management event selectors."""
    return scan_cloudtrail(region=region)


@mcp.tool()
@aws_operation('region')
@durable
def scan_kms_keys(region: str = "", expected_account_id: str = "") -> dict:
    """Scan KMS keys and automatic rotation status for enabled customer-managed symmetric keys."""
    return scan_kms(region=region)


@mcp.tool()
@aws_operation('region')
@durable
def scan_lambda_functions(region: str = "", expected_account_id: str = "") -> dict:
    """Scan Lambda functions for public resource policies and deprecated runtimes."""
    return scan_lambda(region=region)


@mcp.tool()
@aws_operation('region')
@durable
def scan_eks_clusters(region: str = "", expected_account_id: str = "") -> dict:
    """Scan EKS clusters for public endpoints, audit logging, and secrets encryption."""
    return scan_eks(region=region)


@mcp.tool()
@aws_operation('region')
@durable
def scan_secrets_manager_secrets(region: str = "", expected_account_id: str = "") -> dict:
    """Scan Secrets Manager secret metadata for automatic rotation status (never reads secret values)."""
    return scan_secrets_manager(region=region)


@mcp.tool()
@aws_operation('region')
@durable
def scan_guardduty_detectors(region: str = "", expected_account_id: str = "") -> dict:
    """Scan GuardDuty detector enablement status in the selected AWS region."""
    return scan_guardduty(region=region)


@mcp.tool()
@aws_operation('region')
@durable
def scan_sg_usage_tool(
    region: str = "",
    expected_account_id: str = "",
) -> dict:
    """Map every security group to the resources currently attached to it."""

    return scan_sg_usage(region=region)


@mcp.tool()
def analyse_security_findings(scan_data: dict) -> dict:
    """Run 28 built-in security rules against raw AWS scan data."""
    return assessment(scan_data, finding_states=get_execution_store().active_finding_states_map())


@mcp.tool()
def list_finding_states(include_expired: bool = False, account_id: str = "") -> dict:
    """List operator acknowledgements and suppressions persisted for findings."""
    states = get_execution_store().list_finding_states(
        include_expired=bool(include_expired),
        account_id=(account_id or "").strip(),
    )
    return {"states": states, "count": len(states)}


@mcp.tool()
def set_finding_state(
    finding_id: str,
    state: str,
    reason: str = "",
    expires_at: str = "",
    account_id: str = "",
    region: str = "",
    rule: str = "",
    resource_id: str = "",
) -> dict:
    """Acknowledge, suppress (with reason and optional ISO-8601 expiry), or reactivate a finding."""
    current_actor = actor.get()
    actor_name = current_actor.get("operator", "") if isinstance(current_actor, dict) else ""
    return get_execution_store().set_finding_state(
        finding_id=finding_id,
        state=state,
        reason=reason,
        actor=actor_name,
        account_id=account_id,
        region=region,
        rule=rule,
        resource_id=resource_id,
        expires_at=expires_at or None,
    )


@mcp.tool()
@aws_operation('region')
@durable
async def run_security_analysis_with_summary(
    region: str = "",
    model: str = "groq",
    api_key: str = "",
    ollama_model_name: str = DEFAULT_MODEL,
    expected_account_id: str = "",
) -> dict:
    """Scan AWS, run security rules, and generate an LLM plain-English summary."""
    scan_data = _collect_scan(region)

    progress('Assessing scan coverage and findings')
    result = assessment(scan_data, finding_states=get_execution_store().active_finding_states_map())
    # Coverage and no-finding wording are deterministic, not delegated to a model.
    unsuppressed = [f for f in result["findings"] if f.get("lifecycle_state") != "suppressed"]
    if result["status"] == "complete" and unsuppressed:
        summary_prompt = (
            "Summarise these built-in AWS security findings. Stay within this limited "
            "scope; do not claim the account is secure or all resources were audited.\n"
            + json.dumps(unsuppressed)
        )
        try:
            progress("Generating findings summary")
            summary = await prompt_llm(
                summary_prompt,
                model,
                _resolve_key(model, api_key),
                model_name=ollama_model_name,
                raise_on_error=True,
            )
            if not isinstance(summary, str) or not summary.strip():
                raise ValueError("Empty model summary")
            result["llm_summary"] = summary
        except Exception:
            result["summary_error"] = "Model summary unavailable; confirmed findings are retained."
    return result


@mcp.tool()
@aws_operation('region')
@durable
def estimate_costs(
    region: str = "",
    time_period_days: int = 30,
    tag_key: str = "",
    expected_account_id: str = "",
) -> dict:
    """Retrieve AWS spend data, budgets, forecast, and breakdowns via Cost Explorer."""
    if not isinstance(time_period_days, int) or not 1 <= time_period_days <= 365:
        raise ValueError('time_period_days must be between 1 and 365')
    # Legacy parameter requests an approximate calendar history horizon, rounded up.
    months = max(2, min(12, (time_period_days + 29) // 30))
    return get_cost_report(months=months, tag_key=tag_key) if tag_key else get_cost_report(months=months)


@mcp.tool()
@aws_operation('region')
@durable
def get_aws_budgets_status(region: str = "", expected_account_id: str = "") -> dict:
    """Retrieve account-level AWS Budgets status without incurring Cost Explorer query charges."""
    return get_budgets_status()


@mcp.tool()
@aws_operation('region')
@durable
def get_finops_idle_signals(region: str = "", expected_account_id: str = "") -> dict:
    """Correlate deterministic idle-resource signals from read-only EC2, EBS, and SG scans."""
    active_region = get_connection().region
    progress('Scanning EC2, EBS, and SG usage for idle signals')
    ec2_data = scan_ec2(region=active_region)
    ebs_data = scan_ebs(region=active_region)
    sg_usage = scan_sg_usage(region=active_region)
    return analyze_idle_resources({'ec2': ec2_data, 'ebs': ebs_data}, sg_usage=sg_usage)


@mcp.tool()
@aws_operation('region')
@durable
async def get_cost_with_summary(
    region: str = "",
    model: str = "groq",
    api_key: str = "",
    ollama_model_name: str = DEFAULT_MODEL,
    tag_key: str = "",
    include_idle_signals: bool = True,
    expected_account_id: str = "",
) -> dict:
    """Retrieve AWS cost, budgets, forecast, breakdowns, idle signals, and an LLM summary."""
    report = get_cost_report(months=3, tag_key=tag_key) if tag_key else get_cost_report(months=3)
    if include_idle_signals:
        try:
            active_region = getattr(get_connection(), 'region', '') or region
            progress('Correlating deterministic idle-resource signals')
            ec2_data = scan_ec2(region=active_region)
            ebs_data = scan_ebs(region=active_region)
            sg_usage = scan_sg_usage(region=active_region)
            idle = analyze_idle_resources({'ec2': ec2_data, 'ebs': ebs_data}, sg_usage=sg_usage)
        except Exception:
            idle = analyze_idle_resources({}, sg_usage=None)
        report['idle_signals'] = idle
        if isinstance(report.get('coverage'), dict):
            report['coverage']['idle_signals'] = idle['status']
    report['llm_summary'] = ('Billing data is incomplete or unavailable. Review the reported periods and errors.'
                             if report['status'] != 'complete' else 'Completed billing periods and month-to-date spend are shown separately.')
    # Do not ask a model to invent conclusions from failed/empty billing responses.
    if report['status'] == 'complete':
        summary_prompt = (
            'Summarise this AWS FinOps report within its reported scope. '
            'Month-to-date is partial; only comparison contains a valid completed-month percentage. '
            'Forecast values are AWS estimates with prediction intervals, never invoiced spend. '
            'Costs may be estimated and UnblendedCost does not establish a final invoice. '
            'Do not fabricate dollar savings for idle-resource signals or infer usage causes from service totals alone.\n'
            + json.dumps(report, default=str)
        )
        try:
            progress('Generating cost summary')
            summary = await prompt_llm(
                summary_prompt,
                model,
                _resolve_key(model, api_key),
                model_name=ollama_model_name,
                raise_on_error=True,
            )
            if not isinstance(summary, str) or not summary.strip():
                raise ValueError("Empty model summary")
            report['llm_summary'] = summary
        except Exception:
            report['summary_error'] = 'Model summary unavailable; billing results are retained'
    return report


@mcp.tool()
@aws_operation('region')
@durable
async def generate_terraform_hcl(resource_type: str, config: dict, region: str = "", expected_account_id: str = "") -> dict:
    """Generate Terraform HCL from a resource type and config dict."""
    model = "anthropic" if os.getenv("ANTHROPIC_API_KEY") else "groq"
    api_key = os.getenv("ANTHROPIC_API_KEY") or os.getenv("GROQ_API_KEY", "")
    config_detail = (
        f" with the following configuration:\n{json.dumps(config, indent=2)}"
        if config
        else ""
    )
    request = f"Create a {resource_type}{config_detail}. Target AWS account {get_connection().account_id}, region {get_connection().region}."
    result = await generate_terraform(request, model, api_key)
    return {
        "hcl": result.get("hcl", ""),
        "explanation": result.get("description", ""),
        "valid": result.get("validation", {}).get("valid", False),
        "validation_message": result.get("validation", {}).get("message", ""),
        "resource_type": result.get("resource_type", "unknown"),
        "error": result.get("error"),
    }


@mcp.tool()
@aws_operation('aws_region')
@durable
async def generate_terraform_from_request(
    request: str,
    model: str = "groq",
    api_key: str = "",
    aws_region: str = "",
    expected_account_id: str = "",
    ollama_model_name: str = DEFAULT_MODEL,
) -> dict:
    """Generate Terraform HCL from a plain-English request string."""
    resolved_model = model or ("anthropic" if os.getenv("ANTHROPIC_API_KEY") else "groq")
    resolved_key = _resolve_key(resolved_model, api_key)

    # Scan existing infra so the LLM knows what already exists
    existing_infra = ""
    try:
        existing_infra = await asyncio.to_thread(scan_existing_infra_for_context, get_connection().region)
    except Exception:
        existing_infra = ""
    existing_infra = f"TARGET AWS ACCOUNT: {get_connection().account_id}; REGION: {get_connection().region}. Use this region.\n" + existing_infra

    # Augment with knowledge base context if available (delimited as untrusted reference data)
    if _RAG_AVAILABLE:
        try:
            rag_result = query_knowledge_base(request, n_results=3)
            if rag_result["chunks_used"] > 0:
                from rag.rag_service import format_untrusted_knowledge_block

                wrapped = format_untrusted_knowledge_block(rag_result["raw_chunks"])
                existing_infra = (
                    f"{wrapped}\n\n"
                    + (existing_infra if existing_infra else "")
                ).strip()
        except Exception:
            pass

    progress('Generating Terraform configuration')
    result = await generate_terraform(
        request,
        resolved_model,
        resolved_key,
        existing_infra,
        model_name=ollama_model_name,
    )

    naming_note = (
        "Resource names include a random suffix to prevent deployment conflicts."
        if result.get("hcl") and "random_id" in result.get("hcl", "")
        else None
    )

    return {
        "hcl": result.get("hcl", ""),
        "validation": result.get("validation", {"valid": False, "message": ""}),
        "resource_type": result.get("resource_type", "unknown"),
        "description": result.get("description", ""),
        "error": result.get("error"),
        "naming_note": naming_note,
    }


@mcp.tool()
def validate_terraform_plan(hcl: str) -> dict:
    """Validate Terraform HCL syntax without touching AWS."""
    result = validate_terraform_syntax(hcl)
    raw_message = result.get("message", "")
    errors, warnings = [], []
    if not result.get("valid", False):
        for line in raw_message.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if "warning" in stripped.lower():
                warnings.append(stripped)
            else:
                errors.append(stripped)
    return {
        "valid": result.get("valid", False),
        "errors": errors,
        "warnings": warnings,
        "message": raw_message,
    }


@mcp.tool()
@aws_operation('aws_region')
@durable
async def run_terraform_plan_mcp(
    hcl_config: str, description: str = "", aws_region: str = "",
    expected_account_id: str = "", idempotency_key: str = "",
) -> dict:
    """Prepare an immutable saved plan for explicit digest-bound approval."""
    return await asyncio.to_thread(propose_terraform, hcl_config, description, idempotency_key)


@mcp.tool()
@aws_operation('aws_region', execution=True, mutating=True)
def run_terraform_apply_mcp(
    execution_id: str, approved: bool, aws_region: str = "", expected_account_id: str = "",
    approval_digest: str = "", idempotency_key: str = "",
) -> dict:
    """Claim and execute the reviewed action once, or reject it without AWS access."""
    result = decide(execution_id, approved, approval_digest, idempotency_key)
    result["key_files"] = [{"name": key["name"], "download_path": f"/terraform/keys/{execution_id}/{key['name']}"}
                           for key in result.get("key_files", [])]
    return result


@mcp.tool()
def list_jobs(limit: int = 50) -> dict:
    """List durable jobs; results remain available after browser/backend restarts."""
    return {'jobs': Jobs().list(limit)}


@mcp.tool()
def get_job(job_id: str) -> dict:
    """Get persisted job progress and its result; never dispatches work."""
    return public(Jobs().get(job_id))


@mcp.tool()
def cancel_job(job_id: str) -> dict:
    """Cancel queued work before worker claim; does not undo dispatched infrastructure changes."""
    return Jobs().cancel(job_id)


@mcp.tool()
@aws_operation('aws_region', execution=True)
def inspect_interrupted_action(execution_id: str, aws_region: str = "", expected_account_id: str = "") -> dict:
    """Read outcome evidence without retrying a mutation or releasing its lock."""
    from services.reconciliation import inspect_action
    return inspect_action(execution_id)


@mcp.tool()
@aws_operation('aws_region', execution=True)
def reconcile_action(execution_id: str, evidence_digest: str, aws_region: str = "", expected_account_id: str = "") -> dict:
    """Confirm reviewed terminal runner evidence; unresolved actions remain locked."""
    from services.reconciliation import reconcile
    return reconcile(execution_id, evidence_digest)


@mcp.tool()
def get_execution_history_tool() -> dict:
    """Return all past Terraform plan/apply executions from the execution log."""
    from services.action_service import action_view
    store = get_execution_store()
    executions = []
    for entry in get_execution_history():
        view = action_view(entry)
        events = store.action_events(entry["execution_id"])
        if events:
            view["events"] = events
        executions.append(view)
    return {"executions": executions}


@mcp.tool()
def export_evidence_report(
    execution_id: str = "",
    before_scan_id: str = "",
    after_scan_id: str = "",
    format: str = "markdown",
) -> dict:
    """Export a redacted before/after workflow evidence report from persisted SQLite history."""
    from services.evidence_report import build_evidence_report, render_markdown_report

    fmt = (format or "markdown").strip().lower()
    if fmt not in ("markdown", "json"):
        raise ValueError("format must be 'markdown' or 'json'")
    report = build_evidence_report(
        get_execution_store(),
        execution_id=execution_id.strip() or None,
        before_scan_id=before_scan_id.strip() or None,
        after_scan_id=after_scan_id.strip() or None,
    )
    if fmt == "json":
        return {"report": report}
    return {"report": report, "markdown": render_markdown_report(report)}


@mcp.tool()
def summarise_plan_for_human(
    plan_output: str,
    issue_being_fixed: str,
    risk_level: str = "medium",
) -> dict:
    """Parse raw terraform plan output and produce a plain-English approval summary."""
    return handle_summarise_plan(plan_output, issue_being_fixed, risk_level)


@mcp.tool()
@aws_operation('region')
async def aws_chat(
    message: str,
    model: str = "groq",
    api_key: str = "",
    history: list = None,
    region: str = "",
    ollama_model_name: str = DEFAULT_MODEL,
    expected_account_id: str = "",
) -> dict:
    """Chat with an LLM about your live AWS infrastructure."""
    history = history or []
    resolved_key = _resolve_key(model, api_key)

    connection = get_connection()
    def build_context():
        report = get_cost_report(months=3)
        return {**_collect_scan(connection.region), 'cost_report': report,
                'cost_current_month': report['current_month'], 'cost_monthly_trend': report['monthly_trend'],
                'cost_by_service': report['by_service'], 'sg_usage': scan_sg_usage(region=connection.region)}
    scan_data = cached_context(connection, build_context)

    augmented_message = message
    if _RAG_AVAILABLE:
        try:
            rag_result = query_knowledge_base(message, n_results=3)
            if rag_result["chunks_used"] > 0:
                from rag.rag_service import format_untrusted_knowledge_block

                rag_prefix = (
                    format_untrusted_knowledge_block(rag_result["raw_chunks"])
                    + "\n\n---\n\nUser question: "
                )
                augmented_message = rag_prefix + message
        except Exception:
            pass

    if model == "anthropic":
        key = resolved_key or os.getenv("ANTHROPIC_API_KEY")
        reply = await chat_with_anthropic(augmented_message, scan_data, history, key)
    elif model == "ollama":
        reply = await chat_with_ollama(augmented_message, scan_data, history, api_key=resolved_key, model_name=ollama_model_name)
    else:
        key = resolved_key or os.getenv("GROQ_API_KEY")
        reply = await chat_with_groq(augmented_message, scan_data, history, key)

    return {"reply": reply}


@mcp.tool()
@aws_operation('region')
@durable
async def agent_run(
    region: str = "",
    model: str = "groq",
    api_key: str = "",
    ollama_model_name: str = DEFAULT_MODEL,
    expected_account_id: str = "",
) -> dict:
    """Autonomous security remediation agent — scan, pick top issue, generate fix, plan."""

    scan_data = _collect_scan(region)

    progress('Assessing scan coverage and findings')
    result = assessment(scan_data, finding_states=get_execution_store().active_finding_states_map())
    if result["status"] != "complete":
        return {**result, "message": result["llm_summary"] + " Remediation was not started."}
    findings = [f for f in result["findings"] if f.get("lifecycle_state") != "suppressed"]
    if not findings:
        return {**result, "status": "no_issues", "message": result["llm_summary"]}

    issue = findings[0]

    fix_request = (
        f"Fix security issue: '{issue['title']}' on "
        f"{issue['resource_type']} {issue['resource_id']}. "
        f"{issue['recommendation']}"
    )
    resolved_model = (model or "").strip() or (
        "anthropic" if os.getenv("ANTHROPIC_API_KEY") else "groq"
    )
    resolved_key = _resolve_key(resolved_model, api_key)

    # Prefer deterministic policy-compliant remediation playbooks over LLM HCL generation
    # when a matching playbook is supported by the server's resource policy.
    auto_playbook = select_auto_playbook_for_finding(issue)
    if auto_playbook:
        pid = auto_playbook["playbook_id"]
        if pid == "sg_revoke_public_ingress":
            proposal = propose_ingress(
                auto_playbook["resource_id"],
                auto_playbook["port"],
                scan_data["scan_id"],
                finding_id=issue["finding_id"],
                resource_id=issue["resource_id"],
                resource_type=issue["resource_type"],
                rule=issue["rule"],
                playbook_id=pid,
            )
            return {
                **proposal,
                "issue": issue,
                "playbook_id": pid,
                "summary": "Review the exact protocols, ranges and public sources below before approving.",
            }
        if pid == "kms_enable_key_rotation":
            proposal = propose_kms_key_rotation(
                auto_playbook["resource_id"],
                scan_data["scan_id"],
                finding_id=issue["finding_id"],
                resource_id=issue["resource_id"],
                resource_type=issue["resource_type"],
                rule=issue["rule"],
                playbook_id=pid,
            )
            return {
                **proposal,
                "issue": issue,
                "playbook_id": pid,
                "summary": "Review the KMS key rotation proposal below before approving.",
            }
        if pid == "rds_make_snapshot_private":
            proposal = propose_rds_snapshot_private(
                auto_playbook["resource_id"],
                scan_data["scan_id"],
                snapshot_type=auto_playbook.get("snapshot_type", "db"),
                finding_id=issue["finding_id"],
                resource_id=issue["resource_id"],
                resource_type=issue["resource_type"],
                rule=issue["rule"],
                playbook_id=pid,
            )
            return {
                **proposal,
                "issue": issue,
                "playbook_id": pid,
                "summary": "Review the RDS/Aurora snapshot privacy proposal below before approving.",
            }
        if pid == "lambda_revoke_public_policy":
            proposal = propose_lambda_revoke_public(
                auto_playbook["resource_id"],
                scan_data["scan_id"],
                finding_id=issue["finding_id"],
                resource_id=issue["resource_id"],
                resource_type=issue["resource_type"],
                rule=issue["rule"],
                playbook_id=pid,
            )
            return {
                **proposal,
                "issue": issue,
                "playbook_id": pid,
                "summary": "Review the Lambda public statement removal proposal below before approving.",
            }
        if pid == "eks_restrict_public_endpoint":
            proposal = propose_eks_restrict_endpoint(
                auto_playbook["resource_id"],
                scan_data["scan_id"],
                admin_cidrs=auto_playbook.get("admin_cidrs"),
                finding_id=issue["finding_id"],
                resource_id=issue["resource_id"],
                resource_type=issue["resource_type"],
                rule=issue["rule"],
                playbook_id=pid,
            )
            return {
                **proposal,
                "issue": issue,
                "playbook_id": pid,
                "summary": "Review the EKS public endpoint CIDR restriction proposal below before approving.",
            }
        if pid == "iam_enforce_password_policy":
            proposal = propose_iam_password_policy(
                scan_data["scan_id"],
                finding_id=issue["finding_id"],
                resource_id=issue["resource_id"],
                resource_type=issue["resource_type"],
                rule=issue["rule"],
                playbook_id=pid,
            )
            return {
                **proposal,
                "issue": issue,
                "playbook_id": pid,
                "summary": "Review the IAM account password policy proposal below before approving.",
            }
        if pid == "iam_deactivate_stale_key":
            proposal = propose_iam_deactivate_key(
                auto_playbook["resource_id"],
                scan_data["scan_id"],
                finding_id=issue["finding_id"],
                resource_type=issue["resource_type"],
                rule=issue["rule"],
                playbook_id=pid,
            )
            return {
                **proposal,
                "issue": issue,
                "playbook_id": pid,
                "summary": "Review the stale IAM access key deactivation proposal below before approving.",
            }
        rendered = render_playbook(
            pid,
            resource_id=auto_playbook["resource_id"],
            region=get_connection().region,
            identity=get_connection().identity,
        )
        progress('Planning deterministic remediation playbook')
        proposal = await asyncio.to_thread(
            propose_terraform,
            rendered["hcl"],
            rendered["description"],
            '',
            scan_data["scan_id"],
            finding_id=issue["finding_id"],
            resource_id=issue["resource_id"],
            resource_type=issue["resource_type"],
            rule=issue["rule"],
            playbook_id=pid,
        )
        return {
            **proposal,
            "issue": issue,
            "hcl": rendered["hcl"],
            "playbook_id": pid,
            "summary": f"Deterministic playbook ({pid}): review the saved Terraform plan before approving.",
        }

    # All other issue types fall back to the LLM Terraform generate → validate → plan flow.
    existing_infra = ""
    try:
        existing_infra = await asyncio.to_thread(scan_existing_infra_for_context, get_connection().region)
    except Exception:
        existing_infra = ""
    existing_infra = f"TARGET AWS ACCOUNT: {get_connection().account_id}; REGION: {get_connection().region}.\n" + existing_infra

    progress('Generating remediation configuration')
    terraform_result = await generate_terraform(
        fix_request,
        resolved_model,
        resolved_key,
        existing_infra,
        model_name=ollama_model_name,
    )
    if terraform_result.get("error"):
        return {"status": "error", "error": terraform_result["error"], "issue": issue}

    hcl = terraform_result.get("hcl", "")
    if not terraform_result.get("validation", {}).get("valid", False):
        return {
            "status": "error",
            "error": terraform_result.get("validation", {}).get("message") or "Generated Terraform HCL failed policy validation.",
            "issue": issue,
            "hcl": hcl,
            "validation": terraform_result.get("validation"),
        }

    progress('Planning proposed remediation')
    proposal = await asyncio.to_thread(
        propose_terraform,
        hcl,
        fix_request,
        '',
        scan_data["scan_id"],
        finding_id=issue["finding_id"],
        resource_id=issue["resource_id"],
        resource_type=issue["resource_type"],
        rule=issue["rule"],
    )
    return {**proposal, "issue": issue, "hcl": hcl, "summary": "Review the saved Terraform plan before approving."}


@mcp.tool()
def get_compliance_mapping(framework: str = "") -> dict:
    """Return the deterministic compliance control catalog (CIS AWS v3.0 / SOC 2 / NIST 800-53 / PCI-DSS v4.0) for all 28 built-in rules."""
    from services.compliance import get_compliance_catalog
    return get_compliance_catalog(framework=framework)


@mcp.tool()
def export_findings_sarif(scan_id: str, account_id: str = "", region: str = "") -> dict:
    """Export persisted scan findings as a redacted SARIF 2.1.0 log."""
    from services.audit_export import export_sarif
    return export_sarif(
        get_execution_store(),
        scan_id=scan_id,
        account_id=account_id,
        region=region,
    )


@mcp.tool()
def export_findings_csv(scan_id: str, account_id: str = "", region: str = "") -> dict:
    """Export persisted scan findings as formula-safe CSV."""
    from services.audit_export import export_findings_csv as render_csv
    csv_text = render_csv(
        get_execution_store(),
        scan_id=scan_id,
        account_id=account_id,
        region=region,
    )
    return {"scan_id": scan_id, "format": "csv", "csv": csv_text}


@mcp.tool()
def export_compliance_audit_report(
    scan_id: str,
    account_id: str = "",
    region: str = "",
    format: str = "json",
) -> dict:
    """Export a structured compliance audit report (JSON, Markdown, or CSV)."""
    from services.audit_export import export_compliance_audit
    fmt = (format or "json").strip().lower()
    payload = export_compliance_audit(
        get_execution_store(),
        scan_id=scan_id,
        account_id=account_id,
        region=region,
        format=fmt,
    )
    if fmt == "json":
        return {"report": payload}
    if fmt == "markdown":
        return {"report_markdown": payload, "format": "markdown"}
    return {"csv": payload, "format": "csv"}


@mcp.tool()
def list_remediation_playbooks(rule: str = "") -> dict:
    """List deterministic, policy-compliant remediation playbooks (no LLM syntax generation)."""
    playbooks = list_playbooks(rule=rule)
    return {"playbooks": playbooks, "count": len(playbooks)}


@mcp.tool()
@aws_operation('region')
@durable
async def propose_remediation_playbook(
    playbook_id: str,
    resource_id: str = "",
    scan_id: str = "",
    finding_id: str = "",
    rule: str = "",
    port: int = 0,
    admin_cidrs: list = None,
    vpc_id: str = "",
    cidr_block: str = "",
    name_prefix: str = "",
    snapshot_type: str = "",
    region: str = "",
    expected_account_id: str = "",
    idempotency_key: str = "",
) -> dict:
    """Render a deterministic remediation playbook and prepare a digest-bound proposal for review."""
    connection = get_connection()
    rendered = render_playbook(
        playbook_id,
        resource_id=resource_id,
        region=connection.region,
        identity=connection.identity,
        port=port if port != 0 else None,
        admin_cidrs=admin_cidrs,
        vpc_id=vpc_id,
        cidr_block=cidr_block,
        name_prefix=name_prefix,
        rule=rule,
        snapshot_type=snapshot_type,
    )
    resolved_rule = (rule or rendered.get("rule") or "").strip()
    resolved_resource = rendered["resource_id"]
    resolved_type = rendered["resource_type"]

    if rendered["action_type"] == "sg_revoke":
        if not scan_id:
            raise ValueError("scan_id is required for direct security group remediation")
        proposal = propose_ingress(
            rendered["parameters"]["sg_id"],
            rendered["parameters"]["port"],
            scan_id,
            idempotency_key,
            finding_id=finding_id,
            resource_id=resolved_resource,
            resource_type=resolved_type,
            rule=resolved_rule,
            playbook_id=rendered["playbook_id"],
        )
        return {**proposal, "playbook_id": rendered["playbook_id"], "mode": rendered["mode"]}

    if rendered["action_type"] == "sg_restrict":
        if not scan_id:
            raise ValueError("scan_id is required for direct security group remediation")
        proposal = propose_ingress_restrict(
            rendered["parameters"]["sg_id"],
            rendered["parameters"]["port"],
            scan_id,
            rendered["parameters"]["admin_cidrs"],
            idempotency_key,
            finding_id=finding_id,
            resource_id=resolved_resource,
            resource_type=resolved_type,
            rule=resolved_rule,
            playbook_id=rendered["playbook_id"],
        )
        return {**proposal, "playbook_id": rendered["playbook_id"], "mode": rendered["mode"]}

    if rendered["action_type"] == "kms_enable_rotation":
        if not scan_id:
            raise ValueError("scan_id is required for direct KMS key rotation remediation")
        proposal = propose_kms_key_rotation(
            rendered["parameters"]["key_id"],
            scan_id,
            idempotency_key,
            finding_id=finding_id,
            resource_id=resolved_resource,
            resource_type=resolved_type,
            rule=resolved_rule,
            playbook_id=rendered["playbook_id"],
        )
        return {**proposal, "playbook_id": rendered["playbook_id"], "mode": rendered["mode"]}

    if rendered["action_type"] == "ebs_default_encryption":
        if not scan_id:
            raise ValueError("scan_id is required for direct regional EBS default encryption remediation")
        proposal = propose_ebs_default_encryption(
            scan_id,
            idempotency_key,
            finding_id=finding_id,
            resource_id=resolved_resource,
            resource_type=resolved_type,
            rule=resolved_rule,
            playbook_id=rendered["playbook_id"],
        )
        return {**proposal, "playbook_id": rendered["playbook_id"], "mode": rendered["mode"]}

    if rendered["action_type"] == "rds_snapshot_private":
        if not scan_id:
            raise ValueError("scan_id is required for direct RDS/Aurora snapshot remediation")
        proposal = propose_rds_snapshot_private(
            rendered["parameters"]["snapshot_id"],
            scan_id,
            snapshot_type=rendered["parameters"]["snapshot_type"],
            idempotency_key=idempotency_key,
            finding_id=finding_id,
            resource_id=resolved_resource,
            resource_type=resolved_type,
            rule=resolved_rule,
            playbook_id=rendered["playbook_id"],
        )
        return {**proposal, "playbook_id": rendered["playbook_id"], "mode": rendered["mode"]}

    if rendered["action_type"] == "lambda_revoke_public":
        if not scan_id:
            raise ValueError("scan_id is required for direct Lambda public policy remediation")
        proposal = propose_lambda_revoke_public(
            rendered["parameters"]["function_name"],
            scan_id,
            idempotency_key,
            finding_id=finding_id,
            resource_id=resolved_resource,
            resource_type=resolved_type,
            rule=resolved_rule,
            playbook_id=rendered["playbook_id"],
        )
        return {**proposal, "playbook_id": rendered["playbook_id"], "mode": rendered["mode"]}

    if rendered["action_type"] == "eks_restrict_endpoint":
        if not scan_id:
            raise ValueError("scan_id is required for direct EKS endpoint remediation")
        proposal = propose_eks_restrict_endpoint(
            rendered["parameters"]["cluster_name"],
            scan_id,
            rendered["parameters"]["admin_cidrs"],
            idempotency_key,
            finding_id=finding_id,
            resource_id=resolved_resource,
            resource_type=resolved_type,
            rule=resolved_rule,
            playbook_id=rendered["playbook_id"],
        )
        return {**proposal, "playbook_id": rendered["playbook_id"], "mode": rendered["mode"]}

    if rendered["action_type"] == "iam_password_policy":
        if not scan_id:
            raise ValueError("scan_id is required for direct IAM password policy remediation")
        proposal = propose_iam_password_policy(
            scan_id,
            idempotency_key,
            finding_id=finding_id,
            resource_id=resolved_resource,
            resource_type=resolved_type,
            rule=resolved_rule,
            playbook_id=rendered["playbook_id"],
        )
        return {**proposal, "playbook_id": rendered["playbook_id"], "mode": rendered["mode"]}

    if rendered["action_type"] == "iam_deactivate_key":
        if not scan_id:
            raise ValueError("scan_id is required for direct IAM access key remediation")
        proposal = propose_iam_deactivate_key(
            rendered["parameters"]["resource_id"],
            scan_id,
            idempotency_key,
            finding_id=finding_id,
            resource_type=resolved_type,
            rule=resolved_rule,
            playbook_id=rendered["playbook_id"],
        )
        return {**proposal, "playbook_id": rendered["playbook_id"], "mode": rendered["mode"]}

    progress('Planning deterministic remediation playbook')
    proposal = await asyncio.to_thread(
        propose_terraform,
        rendered["hcl"],
        rendered["description"],
        idempotency_key,
        scan_id,
        finding_id=finding_id,
        resource_id=resolved_resource,
        resource_type=resolved_type,
        rule=resolved_rule,
        playbook_id=rendered["playbook_id"],
    )
    return {
        **proposal,
        "playbook_id": rendered["playbook_id"],
        "mode": rendered["mode"],
        "hcl": rendered["hcl"],
        "policy_requirements": rendered.get("policy_requirements", []),
    }


@mcp.tool()
@aws_operation('aws_region', execution=True)
@durable
def verify_remediation(
    execution_id: str,
    aws_region: str = "",
    expected_account_id: str = "",
) -> dict:
    """Re-inspect only the target resource of a completed remediation execution."""
    progress('Inspecting remediated target resource', execution_id)
    return run_verify_remediation(execution_id)


@mcp.tool()
@aws_operation('aws_region', execution=True, mutating=True)
def agent_approve(
    execution_id: str, approved: bool, aws_region: str = "", expected_account_id: str = "",
    approval_digest: str = "", idempotency_key: str = "",
) -> dict:
    """Approve/reject an agent proposal through the shared transactional executor."""
    return decide(execution_id, approved, approval_digest, idempotency_key)


@mcp.tool()
@aws_operation('region', scan=True)
@durable
def revoke_open_ingress_rule(
    sg_id: str,
    port: int,
    scan_id: str,
    region: str = "",
    expected_account_id: str = "",
    idempotency_key: str = "",
    finding_id: str = "",
    rule: str = "",
) -> dict:
    """Prepare exact public ingress removal for review. Does not mutate AWS."""
    return propose_ingress(
        sg_id,
        port,
        scan_id,
        idempotency_key,
        finding_id=finding_id,
        rule=rule,
        playbook_id="sg_revoke_public_ingress",
    )


@mcp.tool()
def mark_execution_resolved(execution_id: str) -> dict:
    """Mark a security finding execution as manually resolved in the execution log."""
    log_execution_update(execution_id, {
        "resolved":    True,
        "resolved_at": datetime.now(timezone.utc).isoformat(),
    })
    return {"status": "resolved", "execution_id": execution_id}


@mcp.tool()
@aws_operation('aws_region', execution=True)
@durable
async def rollback_execution(
    execution_id: str, aws_region: str = "", expected_account_id: str = "", idempotency_key: str = "",
) -> dict:
    """Prepare a separate saved destroy plan. Approval is a distinct request."""
    return await asyncio.to_thread(propose_destroy, execution_id, idempotency_key)


try:
    from filelock import FileLock
    from services.storage import data_directory
    startup_dir = data_directory()
    startup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    # A fresh Compose stack imports this module in both API and worker.
    # Serialize Chroma client creation and first seed across those processes.
    with FileLock(str(startup_dir / 'chroma-startup.lock'), timeout=300):
        from rag.knowledge_base import knowledge_base
        from rag.rag_service import query_knowledge_base
        if knowledge_base.get_document_count() == 0:
            from rag.seed_knowledge import seed_all
            seed_all()
    _RAG_AVAILABLE = True
except Exception:
    _RAG_AVAILABLE = False
    logging.getLogger(__name__).exception("Knowledge base initialization failed; /ready will report unavailable")


@mcp.tool()
async def rag_query_tool(
    question: str,
    n_results: int = 3,
    resource_type: str = "",
    model: str = "groq",
    api_key: str = "",
    groq_key: str = "",
) -> dict:
    """Search the security knowledge base and answer with LLM grounding."""
    if not _RAG_AVAILABLE:
        return {
            "answer": "RAG knowledge base is not available.",
            "sources": [],
            "chunks_used": 0,
            "raw_chunks": [],
        }

    result = query_knowledge_base(
        question,
        n_results=n_results,
        resource_filter=resource_type or None,
    )

    resolved_key = _resolve_key(model, api_key or groq_key)
    llm_error = None
    try:
        answer = await prompt_llm(
            result["augmented_prompt"],
            model=model,
            api_key=resolved_key,
            raise_on_error=True,
        )
        if not isinstance(answer, str) or not answer.strip():
            raise ValueError("Model returned an empty response.")
    except Exception as exc:
        llm_error = str(exc) or "Model response unavailable."
        answer = (
            "Model answer unavailable; retrieved knowledge chunks are preserved below. "
            f"({llm_error})"
        )

    response = {
        "answer": answer,
        "sources": result["sources"],
        "chunks_used": result["chunks_used"],
        "raw_chunks": result["raw_chunks"],
    }
    if llm_error is not None:
        response["llm_error"] = llm_error
    return response


@mcp.tool()
def rag_list_documents() -> dict:
    """List all documents currently stored in the ChromaDB knowledge base."""
    if not _RAG_AVAILABLE:
        return {"documents": []}

    try:
        return {"documents": knowledge_base.list_documents()}
    except Exception as e:
        return {"documents": [], "error": str(e)}


@mcp.tool()
def rag_add_text_document(
    doc_id: str,
    text: str,
    resource_type: str = "general",
) -> dict:
    """Add a text document to the ChromaDB knowledge base."""
    if not _RAG_AVAILABLE:
        return {"chunks_added": 0, "doc_id": doc_id, "error": "RAG not available"}

    result = knowledge_base.add_document(
        doc_id=doc_id,
        text=text,
        metadata={"resource_type": resource_type},
    )
    return {"chunks_added": result.get("chunks_added", 0), "doc_id": doc_id}


@mcp.tool()
def rag_delete_document(doc_id: str) -> dict:
    """Delete a document and all its chunks from the knowledge base."""
    if not _RAG_AVAILABLE:
        return {"deleted": False, "message": "RAG not available"}

    try:
        result = knowledge_base.delete_document(doc_id)
        deleted_chunks = result.get("deleted_chunks", 0)
        if not deleted_chunks:
            return {"deleted": False, "message": f"No chunks found for '{doc_id}'"}
        return {
            "deleted": True,
            "message": f"Deleted {deleted_chunks} chunks for '{doc_id}'",
        }
    except Exception as e:
        return {"deleted": False, "message": str(e)}


@mcp.tool()
def rag_upload_file(
    doc_id: str,
    file_content_base64: str,
    filename: str,
    resource_type: str = "general",
) -> dict:
    """Add a file (PDF or plain text) to the knowledge base from base64-encoded content."""
    import base64
    import io

    if not _RAG_AVAILABLE:
        return {"chunks_added": 0, "doc_id": doc_id, "error": "RAG not available"}

    try:
        file_bytes = base64.b64decode(file_content_base64)
    except Exception as e:
        return {"chunks_added": 0, "doc_id": doc_id, "error": f"Base64 decode error: {e}"}

    if filename.lower().endswith(".pdf"):
        try:
            from rag.rag_service import extract_pdf_text

            text = extract_pdf_text(file_bytes)
        except Exception as e:
            return {"chunks_added": 0, "doc_id": doc_id, "error": f"PDF parse error: {e}"}
    else:
        text = file_bytes.decode("utf-8", errors="replace").strip()

    if not text:
        return {
            "chunks_added": 0,
            "doc_id": doc_id,
            "error": "No text could be extracted from the file.",
        }

    result = knowledge_base.add_document(
        doc_id=doc_id,
        text=text,
        metadata={"resource_type": resource_type, "filename": filename},
    )
    return {"chunks_added": result.get("chunks_added", 0), "doc_id": doc_id, "error": None}


@mcp.tool()
async def ollama_status(base_url: str = "http://localhost:11434") -> dict:
    """Probe a local Ollama instance and list installed models."""
    return await probe_ollama(base_url)


@mcp.resource("aws://findings/{region}")
@aws_operation('region')
def aws_findings_resource(region: str) -> dict:
    """Latest security findings for an AWS region, pulled on demand.

    URI pattern: aws://findings/{region}
    Example:     aws://findings/us-east-1
    """
    scan_data = _collect_scan(region)
    return {**assessment(scan_data, finding_states=get_execution_store().active_finding_states_map()), "region": region}


@mcp.resource("aws://cost-summary/{region}")
@aws_operation('region')
def aws_cost_summary_resource(region: str) -> dict:
    """Latest AWS cost summary for the account, pulled on demand.

    URI pattern: aws://cost-summary/{region}
    Note: Cost Explorer is global — region is informational only.
    """
    return {**get_cost_report(months=3), 'region': region}


async def _ollama_status_endpoint(request: Request) -> JSONResponse:
    """GET /api/ollama/status?base_url=..."""
    base_url = request.query_params.get("base_url", "http://localhost:11434")
    return JSONResponse(await probe_ollama(base_url))


_PULL_CATALOG_IDS = {m["id"] for m in MODELS}


async def _ollama_pull_endpoint(request: Request):
    """POST /api/ollama/pull — streams JSONL pull progress from Ollama. Returns 400 if the model is not in the catalog."""
    body = await request.json()
    model = body.get("model", "")
    base_url = body.get("base_url", "http://localhost:11434")

    if model not in _PULL_CATALOG_IDS:
        return JSONResponse({"error": "model_not_in_catalog"}, status_code=400)

    return StreamingResponse(
        stream_ollama_pull(base_url, model),
        media_type="application/x-ndjson",
    )


def create_app():
    """Compatibility entrypoint delegating to the shared HTTP application."""
    from http_app import create_app as build_http_app

    return build_http_app()


if __name__ == "__main__":
    import sys

    # Reuse this module when the shared factory imports mcp_server. Otherwise
    # `python mcp_server.py` would register and seed the tools a second time.
    sys.modules["mcp_server"] = sys.modules[__name__]
    from services.storage import get_execution_store
    get_execution_store().initialize()

    # stdio mode: launched by Claude Desktop as a subprocess.
    # Pass --stdio (or set MCP_TRANSPORT=stdio) to enable.
    if "--stdio" in sys.argv or os.getenv("MCP_TRANSPORT") == "stdio":
        mcp.run()  # FastMCP stdio transport — Claude Desktop reads/writes stdin/stdout
    else:
        # HTTP mode: React frontend connects via JSON-RPC at POST /mcp.
        app = create_app()
        print("MCP server starting on http://localhost:8000")
        print("  MCP endpoint : POST http://localhost:8000/mcp")
        print("  File upload  : POST http://localhost:8000/rag/documents/upload")
        print("  Claude Code  : add url http://localhost:8000/mcp to MCP config")
        print("  Claude Desktop: run with --stdio flag instead")
        dictConfig(uvicorn.config.LOGGING_CONFIG)
        configure_logging()
        uvicorn.run(app, host="0.0.0.0", port=8000, log_config=None)
