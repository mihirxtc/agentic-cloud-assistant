"""Setup and deployment configuration validator for repeatable deployments (P1.2).

Validates auth, origins, AWS account pin, model provider, runner URL/token/image,
Terraform state-backend parity, and retention settings without printing secrets.
Run via: python -m services.deploy_check --mode production [--env-file .env]
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any, Mapping
from urllib.parse import urlsplit

from dotenv import dotenv_values

from runner.policy import policy_config
from runner.protocol import load_token
from services.auth import AuthConfig
from services.jobs import retention_settings

ACCOUNT_RE = re.compile(r"^\d{12}$")
REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")
SHA256_IMAGE_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
PLACEHOLDER_PREFIXES = ("your_", "changeme", "replace_me", "<")

BACKEND_DIR = Path(__file__).resolve().parent.parent
DEFAULT_ENV_FILE = BACKEND_DIR / ".env"
DEFAULT_RUNNER_CONFIG = BACKEND_DIR / "runner" / "config.json"


def _is_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    if not lowered:
        return True
    return any(lowered.startswith(prefix) for prefix in PLACEHOLDER_PREFIXES) or lowered.endswith("_here")


def _valid_http_url(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme in ("http", "https") and bool(parts.hostname) and not parts.username and not parts.password


def _load_env_mapping(env_file: Path | None, base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    merged: dict[str, str] = {}
    if env_file is not None:
        if not env_file.is_file():
            raise FileNotFoundError(f"Environment file not found: {env_file}")
        for key, value in dotenv_values(env_file).items():
            if value is not None:
                merged[key] = value
    if base_env is not None:
        for key, value in base_env.items():
            if key not in merged or not merged[key]:
                merged[key] = value
    return merged


def _auth_from_mapping(env: Mapping[str, str]) -> AuthConfig:
    keys = (
        "ACA_OPERATOR_USERNAME",
        "ACA_OPERATOR_PASSWORD_HASH",
        "ACA_MCP_TOKEN_SHA256",
        "ACA_MCP_TOKEN_ROLE",
        "ACA_COOKIE_SECURE",
        "ACA_SESSION_SECONDS",
        "ACA_ALLOWED_ORIGINS",
        "ACA_REQUIRE_DISTINCT_APPROVER",
        "ACA_OIDC_ENABLED",
    )
    saved = {k: os.environ.get(k) for k in keys}
    try:
        for k in keys:
            if k in env:
                os.environ[k] = env[k]
            else:
                os.environ.pop(k, None)
        return AuthConfig.from_env()
    finally:
        for k, prev in saved.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev


def _oidc_from_mapping(env: Mapping[str, str], origins: tuple[str, ...]):
    from services.oidc import OIDCConfig
    keys = (
        "ACA_OIDC_ENABLED",
        "ACA_OIDC_ISSUER",
        "ACA_OIDC_CLIENT_ID",
        "ACA_OIDC_CLIENT_SECRET",
        "ACA_OIDC_REDIRECT_URI",
        "ACA_OIDC_SCOPES",
        "ACA_OIDC_ROLE_CLAIM",
        "ACA_OIDC_ROLE_MAPPING",
        "ACA_OIDC_DEFAULT_ROLE",
        "ACA_OIDC_AUTO_PROVISION",
        "ACA_OIDC_DISPLAY_NAME",
        "ACA_OIDC_ALLOW_INSECURE_HTTP",
    )
    saved = {k: os.environ.get(k) for k in keys}
    try:
        for k in keys:
            if k in env:
                os.environ[k] = env[k]
            else:
                os.environ.pop(k, None)
        return OIDCConfig.from_env(origins)
    finally:
        for k, prev in saved.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev


def validate_deployment(
    env: Mapping[str, str],
    *,
    runner_config_path: Path | None = None,
    mode: str = "production",
    check_runtime: bool = False,
) -> dict[str, Any]:
    """Validate deployment settings and return a secret-free structured report."""
    if mode not in ("production", "local"):
        raise ValueError("mode must be 'production' or 'local'")

    errors: list[str] = []
    warnings: list[str] = []
    checks: dict[str, str] = {}

    # 1. Authentication, RBAC & optional OIDC
    try:
        auth = _auth_from_mapping(env)
        oidc = _oidc_from_mapping(env, auth.origins)
        if not auth.configured:
            errors.append("Authentication is unconfigured: set ACA_OPERATOR_PASSWORD_HASH, ACA_MCP_TOKEN_SHA256, or ACA_OIDC_ENABLED=true")
        if mode == "production":
            if not auth.secure_cookie:
                errors.append("ACA_COOKIE_SECURE must be true in production mode")
            non_https = [origin for origin in auth.origins if not origin.startswith("https://")]
            if non_https:
                errors.append("All ACA_ALLOWED_ORIGINS must use https:// in production mode")
            if env.get("DEBUG", "").strip().lower() == "true":
                errors.append("DEBUG must be false or unset in production mode")
            if oidc.enabled and oidc.allow_insecure_http:
                errors.append("ACA_OIDC_ALLOW_INSECURE_HTTP must be false in production mode")
        checks["authentication"] = "ok" if not any(
            "Auth" in e or "ACA_COOKIE" in e or "ACA_ALLOWED" in e or "DEBUG" in e or "OIDC" in e
            for e in errors
        ) else "failed"
    except ValueError as exc:
        errors.append(str(exc))
        checks["authentication"] = "failed"

    # 2. AWS account pin & region
    aws_region = (env.get("AWS_REGION") or env.get("AWS_DEFAULT_REGION") or "").strip()
    aws_ok = True
    if not REGION_RE.fullmatch(aws_region):
        errors.append("AWS_DEFAULT_REGION (or AWS_REGION) must be a valid AWS region (e.g. eu-west-1)")
        aws_ok = False
    pinned = env.get("ACA_AWS_ACCOUNT_ID", "").strip()
    if pinned:
        if not ACCOUNT_RE.fullmatch(pinned):
            errors.append("ACA_AWS_ACCOUNT_ID must be a 12-digit AWS account ID")
            aws_ok = False
    elif mode == "production":
        errors.append("ACA_AWS_ACCOUNT_ID must be pinned to a 12-digit AWS account ID in production mode")
        aws_ok = False
    else:
        warnings.append("ACA_AWS_ACCOUNT_ID is unset; pin a 12-digit account ID before any live AWS operations")
    checks["aws_pinning"] = "ok" if aws_ok else "failed"

    # 3. Model provider configuration
    groq_key = env.get("GROQ_API_KEY", "").strip()
    anthropic_key = env.get("ANTHROPIC_API_KEY", "").strip()
    ollama_url = env.get("OLLAMA_BASE_URL", "").strip()
    providers: list[str] = []
    if groq_key and not _is_placeholder(groq_key):
        providers.append("groq")
    elif groq_key:
        warnings.append("GROQ_API_KEY contains a placeholder value and will be ignored")
    if anthropic_key and not _is_placeholder(anthropic_key):
        providers.append("anthropic")
    elif anthropic_key:
        warnings.append("ANTHROPIC_API_KEY contains a placeholder value and will be ignored")
    if ollama_url:
        if _valid_http_url(ollama_url):
            providers.append("ollama")
        else:
            errors.append("OLLAMA_BASE_URL must be a valid http(s):// URL without embedded credentials")
    if not providers:
        errors.append("Configure at least one LLM provider (GROQ_API_KEY, ANTHROPIC_API_KEY, or OLLAMA_BASE_URL)")
        checks["model_provider"] = "failed"
    else:
        checks["model_provider"] = "ok"

    # 4. Runner URL, immutable image digest, token file & policy config
    runner_ok = True
    runner_url = env.get("ACA_RUNNER_URL", "").strip()
    if runner_url:
        parsed_runner = urlsplit(runner_url)
        if (
            parsed_runner.scheme not in ("http", "https")
            or not parsed_runner.hostname
            or parsed_runner.username
            or parsed_runner.password
            or parsed_runner.path not in ("", "/")
        ):
            errors.append("ACA_RUNNER_URL must be a clean http(s)://host[:port] URL without credentials or path")
            runner_ok = False
        elif parsed_runner.scheme == "http" and parsed_runner.hostname not in (
            "terraform-runner", "localhost", "127.0.0.1", "::1"
        ):
            errors.append("Remote ACA_RUNNER_URL requires https://")
            runner_ok = False
    elif mode == "production":
        warnings.append("ACA_RUNNER_URL is unset in .env (expected to be supplied by docker-compose.yml)")

    job_image = env.get("ACA_JOB_IMAGE", "").strip()
    if job_image:
        if not SHA256_IMAGE_RE.fullmatch(job_image):
            errors.append("ACA_JOB_IMAGE must be an immutable sha256:<64-hex> image ID, not a mutable tag")
            runner_ok = False
    elif mode == "production":
        errors.append("ACA_JOB_IMAGE must be pinned to an immutable sha256:<64-hex> digest in production mode")
        runner_ok = False

    if check_runtime:
        token_file = Path(env.get("ACA_RUNNER_TOKEN_FILE", "/run/credentials/token"))
        if not token_file.is_file():
            errors.append(f"Runner token file is missing: {token_file}")
            runner_ok = False
        else:
            file_mode = stat.S_IMODE(token_file.stat().st_mode)
            if file_mode & 0o077:
                errors.append(f"Runner token file {token_file} has overly broad permissions ({oct(file_mode)}); require 0400 or 0600")
                runner_ok = False
            else:
                try:
                    load_token(token_file)
                except Exception:
                    errors.append(f"Runner token file is invalid: {token_file}")
                    runner_ok = False

    runner_state_backend = None
    runner_config_loaded = False
    if runner_config_path is not None:
        if not runner_config_path.is_file():
            errors.append(f"Runner config not found: {runner_config_path} (copy backend/runner/config.example.json)")
            runner_ok = False
        else:
            try:
                raw_cfg = json.loads(runner_config_path.read_text(encoding="utf-8"))
                if not isinstance(raw_cfg, dict):
                    raise ValueError("Runner config must be a JSON object")
                policy_config(raw_cfg.get("resource_policy"))
                runner_state_backend = raw_cfg.get("state_backend")
                if runner_state_backend is not None:
                    if (
                        not isinstance(runner_state_backend, dict)
                        or not BUCKET_RE.fullmatch(str(runner_state_backend.get("bucket", "")))
                        or not REGION_RE.fullmatch(str(runner_state_backend.get("region", "")))
                    ):
                        raise ValueError("Runner config state_backend must be null or {bucket, region}")
                runner_config_loaded = True
            except Exception as exc:
                errors.append(f"Invalid runner config {runner_config_path}: {exc}")
                runner_ok = False
    checks["runner"] = "ok" if runner_ok else "failed"

    # 5. State-backend parity between .env and runner config
    state_ok = True
    tf_bucket = env.get("TF_STATE_BUCKET", "").strip()
    tf_region = env.get("TF_STATE_REGION", "").strip()
    if tf_bucket:
        if not BUCKET_RE.fullmatch(tf_bucket):
            errors.append("TF_STATE_BUCKET is not a valid S3 bucket name")
            state_ok = False
        effective_tf_region = tf_region or aws_region
        if not REGION_RE.fullmatch(effective_tf_region):
            errors.append("TF_STATE_REGION must be a valid AWS region when TF_STATE_BUCKET is set")
            state_ok = False
        if runner_config_loaded:
            if not isinstance(runner_state_backend, dict) or runner_state_backend.get("bucket") != tf_bucket or runner_state_backend.get("region") != effective_tf_region:
                errors.append("TF_STATE_BUCKET/TF_STATE_REGION does not match state_backend in runner config")
                state_ok = False
    elif runner_state_backend is not None:
        errors.append("Runner config enables state_backend, but TF_STATE_BUCKET is unset in environment")
        state_ok = False
    checks["state_backend"] = "ok" if state_ok else "failed"

    # 6. Job retention settings
    try:
        days, max_jobs = retention_settings(
            env.get("ACA_JOB_RETENTION_DAYS") or None,
            env.get("ACA_MAX_STORED_JOBS") or None,
        )
        checks["retention"] = f"ok ({days}d / {max_jobs} read jobs)"
    except ValueError as exc:
        errors.append(str(exc))
        checks["retention"] = "failed"

    # 7. Scheduler & webhook notification settings (Phase 4.2)
    sched_ok = True
    raw_sched = env.get("ACA_SCHEDULER_ENABLED", "false").strip().lower()
    if raw_sched not in ("true", "false"):
        errors.append("ACA_SCHEDULER_ENABLED must be true or false")
        sched_ok = False
    wh_keys = (
        "ACA_WEBHOOK_URL",
        "ACA_WEBHOOK_FORMAT",
        "ACA_WEBHOOK_SECRET",
        "ACA_WEBHOOK_TIMEOUT_SECONDS",
        "ACA_WEBHOOK_ALLOW_INSECURE_HTTP",
    )
    saved_wh = {k: os.environ.get(k) for k in wh_keys}
    try:
        for k in wh_keys:
            if k in env:
                os.environ[k] = env[k]
            else:
                os.environ.pop(k, None)
        from services.notifications import WebhookConfig
        wh = WebhookConfig.from_env()
        if mode == "production" and wh.configured and wh.allow_insecure_http:
            errors.append("ACA_WEBHOOK_ALLOW_INSECURE_HTTP must be false in production mode")
            sched_ok = False
    except ValueError as exc:
        errors.append(str(exc))
        sched_ok = False
    finally:
        for k, prev in saved_wh.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev
    checks["automation"] = "ok" if sched_ok else "failed"

    return {
        "ok": not errors,
        "mode": mode,
        "providers_configured": providers,
        "checks": checks,
        "errors": errors,
        "warnings": warnings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate ACA deployment configuration without printing secrets.")
    parser.add_argument("--mode", choices=("production", "local"), default="production")
    parser.add_argument("--env-file", default=str(DEFAULT_ENV_FILE))
    parser.add_argument("--runner-config", default=str(DEFAULT_RUNNER_CONFIG))
    parser.add_argument("--check-runtime", action="store_true", help="Also verify runner token file permissions on disk")
    args = parser.parse_args(argv)

    try:
        env = _load_env_mapping(Path(args.env_file), os.environ)
    except FileNotFoundError as exc:
        print(json.dumps({"ok": False, "mode": args.mode, "errors": [str(exc)], "warnings": []}, indent=2))
        return 2

    report = validate_deployment(
        env,
        runner_config_path=Path(args.runner_config),
        mode=args.mode,
        check_runtime=args.check_runtime,
    )
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
