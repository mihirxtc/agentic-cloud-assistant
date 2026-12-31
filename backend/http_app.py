"""Shared HTTP app factory for Docker, local development, and MCP HTTP startup."""

from contextlib import asynccontextmanager
import os
from urllib.parse import urlencode

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from docs_generator import register_mcp_docs_routes
from services.auth import (
    AuthConfig,
    AuthService,
    AuthenticationMiddleware,
    password_hash,
)
from services.aws_connection import AWSIdentityError, _call_verify, verify_connection
from services.execution_service import get_key_file
from services.notifications import WebhookConfig
from services.oidc import OIDCAuthorizationError, OIDCConfig, OIDCError, OIDCService
from services.rbac import AuthorizationError, permissions_for_role, require_role
from services.readiness import check_readiness
from services.scheduler import scheduler_enabled
from services.storage import get_execution_store


class LoginInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)


class FindingStateInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    state: str = Field(min_length=1, max_length=32)
    reason: str = Field(default="", max_length=1000)
    expires_at: str | None = Field(default=None, max_length=64)
    account_id: str = Field(default="", max_length=32)
    region: str = Field(default="", max_length=64)
    rule: str = Field(default="", max_length=128)
    resource_id: str = Field(default="", max_length=256)


class CreateUserInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=12, max_length=1024)
    role: str = Field(min_length=1, max_length=32)
    email: str = Field(default="", max_length=256)
    display_name: str = Field(default="", max_length=128)


class UpdateUserInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str | None = Field(default=None, min_length=1, max_length=32)
    password: str | None = Field(default=None, min_length=12, max_length=1024)
    email: str | None = Field(default=None, max_length=256)
    display_name: str | None = Field(default=None, max_length=128)
    disabled: bool | None = Field(default=None)


class CreateAwsAccountInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    account_id: str = Field(min_length=12, max_length=12)
    display_name: str = Field(min_length=1, max_length=128)
    read_role_arn: str = Field(min_length=20, max_length=600)
    write_role_arn: str = Field(default="", max_length=600)
    external_id: str = Field(default="", max_length=256)
    default_region: str = Field(default="us-east-1", max_length=64)
    enabled: bool = Field(default=True)


class UpdateAwsAccountInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str | None = Field(default=None, min_length=1, max_length=128)
    read_role_arn: str | None = Field(default=None, min_length=20, max_length=600)
    write_role_arn: str | None = Field(default=None, max_length=600)
    external_id: str | None = Field(default=None, min_length=8, max_length=256)
    rotate_external_id: bool = Field(default=False)
    default_region: str | None = Field(default=None, max_length=64)
    enabled: bool | None = Field(default=None)


class CreateScheduleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=128)
    operation: str = Field(min_length=1, max_length=64)
    account_id: str = Field(default="", max_length=12)
    region: str = Field(default="us-east-1", max_length=64)
    interval_minutes: int = Field(default=60, ge=5, le=10080)
    enabled: bool = Field(default=True)
    notify_on_new_high: bool = Field(default=True)
    notify_on_budget_alert: bool = Field(default=True)
    cost_anomaly_pct: float | None = Field(default=None, ge=1.0, le=1000.0)
    run_immediately: bool = Field(default=False)


class UpdateScheduleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=128)
    interval_minutes: int | None = Field(default=None, ge=5, le=10080)
    enabled: bool | None = Field(default=None)
    notify_on_new_high: bool | None = Field(default=None)
    notify_on_budget_alert: bool | None = Field(default=None)
    cost_anomaly_pct: float | None = Field(default=None, ge=1.0, le=1000.0)
    clear_cost_anomaly_pct: bool = Field(default=False)


def create_app():
    import mcp_server as server

    mcp_http_app = server.mcp.http_app(path="/")
    store = get_execution_store()
    auth_config = AuthConfig.from_env()
    auth = AuthService(store, auth_config)
    oidc_config = OIDCConfig.from_env(auth_config.origins)
    oidc = OIDCService(store, oidc_config)

    def _require(min_role: str, resource: str):
        try:
            return require_role(min_role, resource=resource, store=store)
        except AuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None

    @asynccontextmanager
    async def lifespan(app):
        store.initialize()
        async with mcp_http_app.lifespan(app):
            yield

    app = FastAPI(
        title="Agentic Cloud Assistant — MCP API",
        description="AWS management tools exposed through MCP and documented REST wrappers.",
        version="2.0.0",
        lifespan=lifespan,
    )
    app.state.auth_service = auth
    app.state.oidc_service = oidc

    app.add_middleware(AuthenticationMiddleware, auth=auth)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(auth.config.origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["*"],
        expose_headers=["mcp-session-id"],
    )
    app.mount("/mcp", mcp_http_app)
    register_mcp_docs_routes(app, server.mcp)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, error):
        # Pydantic's default error includes the rejected input, which can contain
        # passwords or provider credentials. Return locations/messages only.
        details = [{"loc": item["loc"], "msg": item["msg"], "type": item["type"]}
                   for item in error.errors()]
        return JSONResponse({"detail": details}, status_code=422)

    @app.get("/auth/providers", tags=["Authentication"])
    def auth_providers():
        current_oidc = app.state.oidc_service
        return {
            "local": auth.local_login_enabled(),
            "oidc": {
                "enabled": current_oidc.config.enabled,
                "display_name": current_oidc.config.display_name if current_oidc.config.enabled else "",
                "login_path": "/auth/oidc/login" if current_oidc.config.enabled else None,
            },
        }

    @app.get("/auth/oidc/login", tags=["Authentication"])
    def oidc_login():
        current_oidc = app.state.oidc_service
        if not current_oidc.config.enabled:
            raise HTTPException(status_code=404, detail="OIDC login is not enabled on the server")
        try:
            started = current_oidc.start_login()
        except OIDCError as error:
            raise HTTPException(status_code=503, detail=str(error)) from None
        response = RedirectResponse(url=started["authorization_url"], status_code=302)
        response.set_cookie(
            auth.config.oidc_cookie_name,
            started["binding_token"],
            max_age=started["max_age"],
            httponly=True,
            secure=auth.config.secure_cookie,
            samesite="lax",
            path="/",
        )
        return response

    @app.get("/auth/oidc/callback", tags=["Authentication"])
    def oidc_callback(request: Request, code: str = "", state: str = "", error: str = ""):
        current_oidc = app.state.oidc_service
        if not current_oidc.config.enabled:
            raise HTTPException(status_code=404, detail="OIDC login is not enabled on the server")

        def _error_redirect(code_label: str, detail: str):
            store.record_audit_event(
                "oidc_login_failed",
                outcome="denied",
                actor_name="oidc-callback",
                actor_role="none",
                actor_kind="session",
                resource="/auth/oidc/callback",
                detail=detail,
            )
            resp = RedirectResponse(url=f"/?{urlencode({'auth_error': code_label})}", status_code=302)
            resp.delete_cookie(
                auth.config.oidc_cookie_name,
                path="/",
                httponly=True,
                secure=auth.config.secure_cookie,
                samesite="lax",
            )
            return resp

        if error:
            return _error_redirect("oidc_provider_error", f"idp_error={error[:64]}")

        binding = request.cookies.get(auth.config.oidc_cookie_name, "")
        try:
            user = current_oidc.complete_login(code=code, state=state, binding_token=binding)
        except OIDCAuthorizationError:
            return _error_redirect("oidc_role_denied", "no_permitted_role_mapped")
        except PermissionError:
            return _error_redirect("oidc_account_disabled", "account_disabled_or_not_provisioned")
        except OIDCError:
            return _error_redirect("oidc_verification_failed", "state_or_token_verification_failed")

        previous = request.cookies.get(auth.config.cookie_name, "")
        session_data = auth.issue_oidc_session(user, previous_token=previous)
        response = RedirectResponse(url="/", status_code=302)
        response.set_cookie(
            auth.config.cookie_name,
            session_data["token"],
            max_age=auth.config.session_seconds,
            httponly=True,
            secure=auth.config.secure_cookie,
            samesite="strict",
            path="/",
        )
        response.delete_cookie(
            auth.config.oidc_cookie_name,
            path="/",
            httponly=True,
            secure=auth.config.secure_cookie,
            samesite="lax",
        )
        return response

    @app.post("/auth/login", tags=["Authentication"])
    def login(body: LoginInput, request: Request, response: Response):
        result, status = auth.login(
            body.username,
            body.password,
            request.client.host if request.client else "unknown",
            request.cookies.get(auth.config.cookie_name, ""),
        )
        if status != 200:
            messages = {
                401: "Invalid credentials",
                429: "Too many login attempts; retry later",
                503: "Browser login is not configured on the server",
            }
            headers = {"Retry-After": "300"} if status == 429 else None
            raise HTTPException(status_code=status, detail=messages[status], headers=headers)
        response.set_cookie(
            auth.config.cookie_name,
            result["token"],
            max_age=auth.config.session_seconds,
            httponly=True,
            secure=auth.config.secure_cookie,
            samesite="strict",
            path="/",
        )
        role = result.get("role", "admin")
        return {
            "authenticated": True,
            "username": result["username"],
            "role": role,
            "permissions": permissions_for_role(role),
            "auth_source": result.get("auth_source", "env"),
            "require_distinct_approver": auth.config.require_distinct_approver,
            "csrf_token": result["csrf_token"],
            "expires_at": result["expires"],
        }

    @app.get("/auth/session", tags=["Authentication"])
    def session(request: Request):
        identity = request.state.identity
        role = identity.get("role", "viewer")
        return {
            "authenticated": True,
            "username": identity["operator"],
            "role": role,
            "permissions": permissions_for_role(role),
            "auth_source": identity.get("auth_source", "env"),
            "require_distinct_approver": auth.config.require_distinct_approver,
            "csrf_token": identity.get("csrf_token"),
            "expires_at": identity.get("expires"),
        }

    @app.post("/auth/logout", tags=["Authentication"])
    def logout(request: Request, response: Response):
        identity = request.state.identity
        if identity["kind"] != "session":
            raise HTTPException(status_code=400, detail="Logout requires a browser session")
        store.delete_session(identity["token_hash"])
        store.record_audit_event(
            "logout",
            outcome="allowed",
            actor_name=identity["operator"],
            actor_role=identity.get("role", "viewer"),
            actor_kind=identity["kind"],
            resource="/auth/logout",
        )
        response.delete_cookie(
            auth.config.cookie_name,
            path="/",
            httponly=True,
            secure=auth.config.secure_cookie,
            samesite="strict",
        )
        return {"authenticated": False}

    @app.get("/auth/users", tags=["Administration"], summary="List RBAC users (admin only)")
    def list_users():
        _require("admin", "GET /auth/users")
        return {
            "users": store.list_users(),
            "bootstrap_admin": {
                "configured": bool(auth.config.password_hash),
                "username": auth.config.username if auth.config.password_hash else None,
            },
            "require_distinct_approver": auth.config.require_distinct_approver,
        }

    @app.post("/auth/users", tags=["Administration"], status_code=201, summary="Create a local RBAC user (admin only)")
    def create_user(body: CreateUserInput):
        who = _require("admin", "POST /auth/users")
        try:
            encoded = password_hash(body.password)
            created = store.create_user(
                body.username,
                body.role,
                password_hash=encoded,
                email=body.email,
                display_name=body.display_name,
            )
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from None
        store.record_audit_event(
            "user_created",
            outcome="allowed",
            actor_name=who["operator"],
            actor_role=who["role"],
            actor_kind=who["kind"],
            resource=f"user:{created['username']}",
            detail=f"role={created['role']}",
        )
        return created

    @app.patch("/auth/users/{username}", tags=["Administration"], summary="Update user role, status, or password (admin only)")
    def update_user(username: str, body: UpdateUserInput):
        who = _require("admin", f"PATCH /auth/users/{username}")
        if body.role is None and body.password is None and body.email is None and body.display_name is None and body.disabled is None:
            raise HTTPException(status_code=400, detail="Supply at least one field to update")
        if username.strip() == who["operator"] and (
            body.disabled is True or (body.role is not None and body.role.strip().lower() != "admin")
        ):
            raise HTTPException(status_code=400, detail="Admins cannot demote or disable their own account")
        try:
            pw_hash = password_hash(body.password) if body.password is not None else None
            updated = store.update_user(
                username,
                role=body.role,
                password_hash=pw_hash,
                email=body.email,
                display_name=body.display_name,
                disabled=body.disabled,
                env_admin_active=bool(auth.config.password_hash),
            )
        except KeyError:
            raise HTTPException(status_code=404, detail="User does not exist") from None
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from None
        changes = [k for k in ("role", "disabled", "email", "display_name") if getattr(body, k) is not None]
        if body.password is not None:
            changes.append("password_reset")
        store.record_audit_event(
            "user_updated",
            outcome="allowed",
            actor_name=who["operator"],
            actor_role=who["role"],
            actor_kind=who["kind"],
            resource=f"user:{updated['username']}",
            detail=f"role={updated['role']},disabled={updated['disabled']},fields={','.join(changes)}",
        )
        return updated

    @app.delete("/auth/users/{username}", tags=["Administration"], summary="Delete a user and revoke sessions (admin only)")
    def delete_user(username: str):
        who = _require("admin", f"DELETE /auth/users/{username}")
        if username.strip() == who["operator"]:
            raise HTTPException(status_code=400, detail="Admins cannot delete their own account")
        try:
            deleted = store.delete_user(username, env_admin_active=bool(auth.config.password_hash))
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from None
        if not deleted:
            raise HTTPException(status_code=404, detail="User does not exist")
        store.record_audit_event(
            "user_deleted",
            outcome="allowed",
            actor_name=who["operator"],
            actor_role=who["role"],
            actor_kind=who["kind"],
            resource=f"user:{username.strip()}",
        )
        return {"username": username.strip(), "deleted": True}

    @app.get("/auth/audit-events", tags=["Administration"], summary="List role-scoped auth & RBAC audit events (admin only)")
    def list_audit_events(limit: int = 100, event_type: str = "", actor: str = ""):
        _require("admin", "GET /auth/audit-events")
        events = store.list_audit_events(limit=limit, event_type=event_type, actor_name=actor)
        return {"events": events, "count": len(events)}

    @app.get("/auth/config", tags=["Configuration"])
    def configuration_status():
        try:
            sched_on = scheduler_enabled()
        except ValueError:
            sched_on = False
        try:
            wh_cfg = WebhookConfig.from_env()
            wh_on = wh_cfg.configured
            wh_fmt = wh_cfg.format
        except ValueError:
            wh_on, wh_fmt = False, "generic"
        return {
            "providers": {
                "groq": bool(os.getenv("GROQ_API_KEY", "").strip()),
                "anthropic": bool(os.getenv("ANTHROPIC_API_KEY", "").strip()),
                "ollama": True,
            },
            "aws": {
                "credential_source": "server",
                "identity_verified": False,
                "region": os.getenv("AWS_DEFAULT_REGION", "us-east-1"),
                "registered_accounts": len(store.list_aws_accounts(enabled_only=True)),
            },
            "auth": {
                "require_distinct_approver": auth.config.require_distinct_approver,
                "oidc_enabled": app.state.oidc_service.config.enabled,
            },
            "automation": {
                "scheduler_enabled": sched_on,
                "webhook_configured": wh_on,
                "webhook_format": wh_fmt if wh_on else None,
            },
        }

    @app.get("/auth/aws-identity", tags=["Configuration"])
    def aws_identity(region: str = "", account_id: str = ""):
        try:
            conn = _call_verify(verify_connection, region, account_id, "read")
            clean_target = (account_id or "").strip()
            if clean_target and conn.account_id != clean_target:
                raise AWSIdentityError("Verified AWS credentials do not match the requested account_id")
            return {"aws_identity": conn.identity}
        except AWSIdentityError as error:
            raise HTTPException(status_code=503, detail=str(error)) from None

    @app.get("/aws/accounts", tags=["AWS Accounts"], summary="List registered cross-account AssumeRole targets")
    def list_aws_accounts(enabled_only: bool = False):
        accounts = store.list_aws_accounts(enabled_only=bool(enabled_only))
        return {"accounts": accounts, "count": len(accounts)}

    @app.post("/aws/accounts", tags=["AWS Accounts"], status_code=201, summary="Register a cross-account AWS AssumeRole target (admin only)")
    def register_aws_account(body: CreateAwsAccountInput):
        who = _require("admin", "POST /aws/accounts")
        try:
            created = store.register_aws_account(
                body.account_id,
                body.display_name,
                body.read_role_arn,
                write_role_arn=body.write_role_arn,
                external_id=body.external_id,
                default_region=body.default_region,
                enabled=body.enabled,
            )
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from None
        store.record_audit_event(
            "aws_account_registered",
            outcome="allowed",
            actor_name=who["operator"],
            actor_role=who["role"],
            actor_kind=who["kind"],
            resource=f"aws_account:{created['account_id']}",
            detail=f"write_enabled={created['write_enabled']},region={created['default_region']}",
        )
        return created

    @app.patch("/aws/accounts/{account_id}", tags=["AWS Accounts"], summary="Update a registered cross-account AWS target (admin only)")
    def update_aws_account(account_id: str, body: UpdateAwsAccountInput):
        who = _require("admin", f"PATCH /aws/accounts/{account_id}")
        if (
            body.display_name is None
            and body.read_role_arn is None
            and body.write_role_arn is None
            and body.external_id is None
            and not body.rotate_external_id
            and body.default_region is None
            and body.enabled is None
        ):
            raise HTTPException(status_code=400, detail="Supply at least one field to update")
        try:
            updated = store.update_aws_account(
                account_id,
                display_name=body.display_name,
                read_role_arn=body.read_role_arn,
                write_role_arn=body.write_role_arn,
                external_id=body.external_id,
                rotate_external_id=body.rotate_external_id,
                default_region=body.default_region,
                enabled=body.enabled,
            )
        except KeyError:
            raise HTTPException(status_code=404, detail="AWS account does not exist") from None
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from None
        store.record_audit_event(
            "aws_account_updated",
            outcome="allowed",
            actor_name=who["operator"],
            actor_role=who["role"],
            actor_kind=who["kind"],
            resource=f"aws_account:{updated['account_id']}",
            detail=f"enabled={updated['enabled']},write_enabled={updated['write_enabled']}",
        )
        return updated

    @app.delete("/aws/accounts/{account_id}", tags=["AWS Accounts"], summary="Remove a registered cross-account AWS target (admin only)")
    def delete_aws_account(account_id: str):
        who = _require("admin", f"DELETE /aws/accounts/{account_id}")
        try:
            deleted = store.delete_aws_account(account_id)
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from None
        if not deleted:
            raise HTTPException(status_code=404, detail="AWS account does not exist")
        store.record_audit_event(
            "aws_account_deleted",
            outcome="allowed",
            actor_name=who["operator"],
            actor_role=who["role"],
            actor_kind=who["kind"],
            resource=f"aws_account:{account_id.strip()}",
        )
        return {"account_id": account_id.strip(), "deleted": True}

    @app.get("/schedules", tags=["Schedules"], summary="List opt-in scheduled read-only scan and cost jobs")
    def list_schedules():
        try:
            enabled_flag = scheduler_enabled()
        except ValueError:
            enabled_flag = False
        schedules = store.list_schedules()
        return {"scheduler_enabled": enabled_flag, "schedules": schedules, "count": len(schedules)}

    @app.post("/schedules", tags=["Schedules"], status_code=201, summary="Create a scheduled read-only scan or cost job (operator+)")
    def create_schedule(body: CreateScheduleInput):
        who = _require("operator", "POST /schedules")
        try:
            created = store.create_schedule(
                body.name,
                body.operation,
                account_id=body.account_id,
                region=body.region,
                interval_minutes=body.interval_minutes,
                enabled=body.enabled,
                notify_on_new_high=body.notify_on_new_high,
                notify_on_budget_alert=body.notify_on_budget_alert,
                cost_anomaly_pct=body.cost_anomaly_pct,
                run_immediately=body.run_immediately,
                created_by=who["operator"],
            )
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from None
        store.record_audit_event(
            "schedule_created",
            outcome="allowed",
            actor_name=who["operator"],
            actor_role=who["role"],
            actor_kind=who["kind"],
            resource=f"schedule:{created['schedule_id']}",
            detail=f"op={created['operation']},account={created['account_id'] or 'default'},interval={created['interval_minutes']}m",
        )
        return created

    @app.patch("/schedules/{schedule_id}", tags=["Schedules"], summary="Update a scheduled read-only job (operator+)")
    def update_schedule(schedule_id: str, body: UpdateScheduleInput):
        who = _require("operator", f"PATCH /schedules/{schedule_id}")
        try:
            updated = store.update_schedule(
                schedule_id,
                name=body.name,
                interval_minutes=body.interval_minutes,
                enabled=body.enabled,
                notify_on_new_high=body.notify_on_new_high,
                notify_on_budget_alert=body.notify_on_budget_alert,
                cost_anomaly_pct=body.cost_anomaly_pct,
                clear_cost_anomaly_pct=body.clear_cost_anomaly_pct,
            )
        except KeyError:
            raise HTTPException(status_code=404, detail="Schedule does not exist") from None
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from None
        store.record_audit_event(
            "schedule_updated",
            outcome="allowed",
            actor_name=who["operator"],
            actor_role=who["role"],
            actor_kind=who["kind"],
            resource=f"schedule:{updated['schedule_id']}",
            detail=f"enabled={updated['enabled']},interval={updated['interval_minutes']}m",
        )
        return updated

    @app.delete("/schedules/{schedule_id}", tags=["Schedules"], summary="Delete a scheduled job (operator+)")
    def delete_schedule(schedule_id: str):
        who = _require("operator", f"DELETE /schedules/{schedule_id}")
        deleted = store.delete_schedule(schedule_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Schedule does not exist")
        store.record_audit_event(
            "schedule_deleted",
            outcome="allowed",
            actor_name=who["operator"],
            actor_role=who["role"],
            actor_kind=who["kind"],
            resource=f"schedule:{schedule_id.strip()}",
        )
        return {"schedule_id": schedule_id.strip(), "deleted": True}

    @app.get("/notifications", tags=["Schedules"], summary="List recent webhook notification deliveries")
    def list_notifications(limit: int = 50, schedule_id: str = "", account_id: str = ""):
        try:
            wh_cfg = WebhookConfig.from_env()
            wh_on, wh_fmt = wh_cfg.configured, wh_cfg.format
        except ValueError:
            wh_on, wh_fmt = False, "generic"
        deliveries = store.list_notification_deliveries(
            limit=limit,
            schedule_id=schedule_id,
            account_id=account_id,
        )
        return {
            "webhook_configured": wh_on,
            "webhook_format": wh_fmt if wh_on else None,
            "deliveries": deliveries,
            "count": len(deliveries),
        }

    @app.get("/health", tags=["Health"], summary="Process liveness")
    def health():
        return {"status": "ok", "version": "2.0.0", "mcp_endpoint": "POST /mcp"}

    @app.get("/ready", tags=["Health"], summary="Local dependency readiness")
    def ready():
        knowledge_base = getattr(server, "knowledge_base", None) if server._RAG_AVAILABLE else None
        result = check_readiness(store, knowledge_base)
        auth_ok = auth.is_configured()
        result["checks"]["authentication"] = "ok" if auth_ok else "unavailable"
        if not auth_ok:
            result["status"] = "not_ready"
        return JSONResponse(result, status_code=200 if result["status"] == "ready" else 503)

    @app.get("/ready/terraform", tags=["Health"])
    def terraform_readiness():
        from services.runner_client import readiness
        result = readiness()
        return JSONResponse(result, status_code=200 if result["ready"] else 503)

    @app.get('/ready/jobs', tags=['Health'])
    def worker_readiness():
        from services.jobs import Jobs
        ready = Jobs(store).worker_ready()
        return JSONResponse({'ready': ready}, status_code=200 if ready else 503)

    @app.get('/ready/alerts', tags=['Health'])
    def operational_alerts():
        from services.alerts import evaluate_alerts
        report = evaluate_alerts(store)
        return JSONResponse(report, status_code=503 if report['status'] == 'critical' else 200)

    @app.get('/reports/evidence', tags=['Reports'], summary='Export a redacted before/after workflow evidence report')
    def export_evidence(
        execution_id: str = '',
        before_scan_id: str = '',
        after_scan_id: str = '',
        format: str = 'markdown',
        download: bool = False,
    ):
        import re as _re
        from services.evidence_report import build_evidence_report, render_markdown_report

        fmt = (format or 'markdown').strip().lower()
        if fmt not in ('markdown', 'json'):
            raise HTTPException(status_code=400, detail="format must be 'markdown' or 'json'")
        try:
            report = build_evidence_report(
                store,
                execution_id=execution_id.strip() or None,
                before_scan_id=before_scan_id.strip() or None,
                after_scan_id=after_scan_id.strip() or None,
            )
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error).strip("'\"")) from None
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from None

        label = execution_id.strip() or before_scan_id.strip() or after_scan_id.strip() or 'report'
        safe_label = _re.sub(r'[^A-Za-z0-9_.-]+', '_', label)[:80]
        ext = 'json' if fmt == 'json' else 'md'
        headers = {'X-Content-Type-Options': 'nosniff'}
        if download:
            headers['Content-Disposition'] = f'attachment; filename="aca-evidence-{safe_label}.{ext}"'
        if fmt == 'json':
            return JSONResponse(report, headers=headers)
        return Response(
            content=render_markdown_report(report),
            media_type='text/markdown; charset=utf-8',
            headers=headers,
        )

    def _export_scope(scan_id: str, account_id: str, region: str):
        from services.audit_export import load_scoped_scan
        try:
            return load_scoped_scan(
                store,
                scan_id=scan_id,
                account_id=account_id,
                region=region,
            )
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error).strip("'\"")) from None
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from None

    def _download_headers(filename: str, download: bool) -> dict[str, str]:
        headers = {'X-Content-Type-Options': 'nosniff'}
        if download:
            headers['Content-Disposition'] = f'attachment; filename="{filename}"'
        return headers

    @app.get('/reports/sarif', tags=['Reports'], summary='Export persisted scan findings as SARIF 2.1.0')
    def export_sarif_report(
        scan_id: str = '',
        account_id: str = '',
        region: str = '',
        download: bool = False,
    ):
        from services.audit_export import build_sarif_report, build_scan_export_context, safe_export_filename

        _require("viewer", "GET /reports/sarif")
        _export_scope(scan_id, account_id, region)
        try:
            context = build_scan_export_context(
                store,
                scan_id=scan_id,
                account_id=account_id,
                region=region,
            )
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error).strip("'\"")) from None
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from None
        filename = safe_export_filename(scan_id, "sarif.json")
        return JSONResponse(
            build_sarif_report(context),
            media_type='application/sarif+json',
            headers=_download_headers(filename, download),
        )

    @app.get('/reports/findings.csv', tags=['Reports'], summary='Export persisted scan findings as CSV')
    def export_findings_csv_report(
        scan_id: str = '',
        account_id: str = '',
        region: str = '',
        download: bool = False,
    ):
        from services.audit_export import build_scan_export_context, render_findings_csv, safe_export_filename

        _require("viewer", "GET /reports/findings.csv")
        _export_scope(scan_id, account_id, region)
        try:
            context = build_scan_export_context(
                store,
                scan_id=scan_id,
                account_id=account_id,
                region=region,
            )
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error).strip("'\"")) from None
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from None
        filename = safe_export_filename(scan_id, "csv")
        return Response(
            content=render_findings_csv(context),
            media_type='text/csv; charset=utf-8',
            headers=_download_headers(filename, download),
        )

    @app.get('/reports/compliance', tags=['Reports'], summary='Export a structured compliance audit report')
    def export_compliance_audit_report(
        scan_id: str = '',
        account_id: str = '',
        region: str = '',
        format: str = 'json',
        download: bool = False,
    ):
        from services.audit_export import (
            build_compliance_audit_report,
            build_scan_export_context,
            render_compliance_csv,
            render_compliance_markdown,
            safe_export_filename,
        )

        _require("viewer", "GET /reports/compliance")
        fmt = (format or 'json').strip().lower()
        if fmt not in ('json', 'markdown', 'csv'):
            raise HTTPException(status_code=400, detail="format must be 'json', 'markdown', or 'csv'")
        _export_scope(scan_id, account_id, region)
        try:
            context = build_scan_export_context(
                store,
                scan_id=scan_id,
                account_id=account_id,
                region=region,
            )
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error).strip("'\"")) from None
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from None
        report = build_compliance_audit_report(context)
        headers = _download_headers(
            safe_export_filename(scan_id, 'json' if fmt == 'json' else 'md' if fmt == 'markdown' else 'csv'),
            download,
        )
        if fmt == 'json':
            return JSONResponse(report, headers=headers)
        if fmt == 'csv':
            return Response(content=render_compliance_csv(report), media_type='text/csv; charset=utf-8', headers=headers)
        return Response(
            content=render_compliance_markdown(report),
            media_type='text/markdown; charset=utf-8',
            headers=headers,
        )

    @app.get('/jobs', tags=['Jobs'])
    def list_jobs(limit: int = 50):
        from services.jobs import Jobs
        return {'jobs': Jobs(store).list(limit)}

    @app.get('/findings/states', tags=['Security'], summary='List persisted finding acknowledgements and suppressions')
    def get_finding_states(include_expired: bool = False, account_id: str = ''):
        states = store.list_finding_states(
            include_expired=bool(include_expired),
            account_id=(account_id or '').strip(),
        )
        return {'states': states, 'count': len(states)}

    @app.post('/findings/{finding_id}/state', tags=['Security'], summary='Acknowledge, suppress, or reactivate a finding')
    def update_finding_state(finding_id: str, body: FindingStateInput, request: Request):
        _require("operator", f"POST /findings/{finding_id}/state")
        identity = getattr(request.state, 'identity', None) or {}
        operator_name = identity.get('operator', '') if isinstance(identity, dict) else ''
        try:
            return store.set_finding_state(
                finding_id=finding_id,
                state=body.state,
                reason=body.reason,
                actor=operator_name,
                account_id=body.account_id,
                region=body.region,
                rule=body.rule,
                resource_id=body.resource_id,
                expires_at=body.expires_at,
            )
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from None

    @app.delete('/findings/{finding_id}/state', tags=['Security'], summary='Clear a finding acknowledgement or suppression')
    def delete_finding_state(finding_id: str):
        _require("operator", f"DELETE /findings/{finding_id}/state")
        try:
            cleared = store.clear_finding_state(finding_id)
            return {'finding_id': finding_id, 'state': 'active', 'cleared': cleared}
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from None

    @app.get('/jobs/{job_id}', tags=['Jobs'])
    def get_job(job_id: str):
        from services.jobs import Jobs, public
        try:
            return public(Jobs(store).get(job_id))
        except KeyError:
            raise HTTPException(status_code=404, detail='Job does not exist') from None

    @app.post('/jobs/{job_id}/cancel', tags=['Jobs'])
    def cancel_job(job_id: str):
        _require("operator", f"POST /jobs/{job_id}/cancel")
        from services.jobs import Jobs
        try:
            return Jobs(store).cancel(job_id)
        except AuthorizationError as error:
            raise HTTPException(status_code=403, detail=str(error)) from None
        except KeyError:
            raise HTTPException(status_code=404, detail='Job does not exist') from None
        except ValueError as error:
            raise HTTPException(status_code=409, detail=str(error)) from None

    @app.get("/api/ollama/status", tags=["Ollama"])
    async def ollama_status(request: Request):
        return await server._ollama_status_endpoint(request)

    @app.post("/api/ollama/pull", tags=["Ollama"])
    async def ollama_pull(request: Request):
        _require("operator", "POST /api/ollama/pull")
        return await server._ollama_pull_endpoint(request)

    @app.get(
        "/terraform/keys/{execution_id}/{filename}",
        tags=["Terraform"],
        summary="Download a .pem private key generated by a Terraform apply",
    )
    def download_key_file(execution_id: str, filename: str):
        """
        Binary file download — cannot be an MCP tool because MCP returns JSON only.
        This is the one endpoint that must remain as a real REST route.
        """
        _require("approver", f"GET /terraform/keys/{execution_id}/{filename}")
        try:
            key_bytes = get_key_file(execution_id, filename)
            return Response(
                content=key_bytes,
                media_type="application/x-pem-file",
                headers={
                    "Content-Disposition": f'attachment; filename="{filename}"',
                    "X-Content-Type-Options": "nosniff",
                },
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        except (FileNotFoundError, KeyError):
            raise HTTPException(status_code=404, detail="Key artifact not found")

    @app.post(
        "/rag/documents/upload",
        tags=["Knowledge Base"],
        summary="Upload a PDF or plain-text file to the ChromaDB knowledge base",
    )
    async def upload_rag_document(
        file: UploadFile = File(...),
        doc_id: str = Form(...),
        resource_type: str = Form("general"),
    ):
        """
        Multipart file upload — cannot be an MCP tool parameter because MCP is JSON-only.
        This mirrors the rag_upload_file MCP tool but accepts raw bytes via multipart/form-data.
        """
        _require("operator", "POST /rag/documents/upload")
        if not server._RAG_AVAILABLE:
            raise HTTPException(status_code=503, detail="RAG knowledge base is not available.")
        try:
            content = await file.read()
            if file.filename and file.filename.lower().endswith(".pdf"):
                from rag.rag_service import extract_pdf_text
                try:
                    text = extract_pdf_text(content)
                except Exception as pdf_error:
                    raise HTTPException(status_code=422, detail=f"Invalid PDF file: {pdf_error}") from None
            else:
                text = content.decode("utf-8", errors="ignore").strip()
            if not text:
                raise HTTPException(status_code=422, detail="No text could be extracted from the file.")
            result = server.knowledge_base.add_document(
                doc_id=doc_id,
                text=text,
                metadata={"resource_type": resource_type, "filename": file.filename or ""},
            )
            return {"chunks_added": result.get("chunks_added", 0), "doc_id": doc_id}
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

    return app
