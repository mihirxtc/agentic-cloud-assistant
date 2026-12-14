"""Multi-user HTTP authentication (local PBKDF2, env bootstrap, bearer, optional OIDC/SSO).

Stdio retains the local process boundary with admin privileges.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import getpass
import hashlib
import json
import os
import secrets
import sqlite3
import sys
import time
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import JSONResponse

from services.rbac import normalize_role

ITERATIONS = 600_000
_DUMMY_SALT = b"aca-timing-salt!"


def password_hash(password: str) -> str:
    if not 12 <= len(password) <= 1024:
        raise ValueError("Password must contain between 12 and 1024 characters")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return f"pbkdf2_sha256:{ITERATIONS}:{salt.hex()}:{digest.hex()}"


def _parse_hash(encoded: str):
    try:
        algorithm, iterations, salt, digest = encoded.split(":")
        iterations = int(iterations)
        salt, digest = bytes.fromhex(salt), bytes.fromhex(digest)
        if algorithm != "pbkdf2_sha256" or not ITERATIONS <= iterations <= 2_000_000 or len(salt) != 16 or len(digest) != 32:
            raise ValueError
        return iterations, salt, digest
    except (ValueError, TypeError):
        raise ValueError("Invalid password hash; generate it with python -m services.auth hash-password") from None


def verify_password(password: str, encoded: str) -> bool:
    iterations, salt, expected = _parse_hash(encoded)
    actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return secrets.compare_digest(actual, expected)


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _origin(value: str) -> str:
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.netloc or "*" in parts.netloc or parts.username or parts.password or parts.path or parts.query or parts.fragment:
        raise ValueError("ACA_ALLOWED_ORIGINS must contain exact HTTP(S) origins without paths")
    return f"{parts.scheme}://{parts.netloc}"


def _parse_bool_env(name: str, default: str = "false") -> bool:
    raw = os.getenv(name, default).strip().lower()
    if raw not in ("true", "false"):
        raise ValueError(f"{name} must be true or false")
    return raw == "true"


def require_distinct_approver_enabled() -> bool:
    return _parse_bool_env("ACA_REQUIRE_DISTINCT_APPROVER", "false")


@dataclass(frozen=True)
class AuthConfig:
    username: str
    password_hash: str
    bearer_hash: str
    origins: tuple[str, ...]
    secure_cookie: bool
    session_seconds: int
    bearer_role: str = "admin"
    require_distinct_approver: bool = False
    oidc_enabled: bool = False

    @classmethod
    def from_env(cls):
        encoded = os.getenv("ACA_OPERATOR_PASSWORD_HASH", "").strip()
        if encoded:
            _parse_hash(encoded)
        bearer = os.getenv("ACA_MCP_TOKEN_SHA256", "").strip()
        if bearer and (len(bearer) != 64 or any(c not in "0123456789abcdef" for c in bearer)):
            raise ValueError("ACA_MCP_TOKEN_SHA256 must be a lowercase SHA-256 hex digest")
        bearer_role = normalize_role(os.getenv("ACA_MCP_TOKEN_ROLE", "admin"))
        secure = _parse_bool_env("ACA_COOKIE_SECURE", "true")
        distinct = _parse_bool_env("ACA_REQUIRE_DISTINCT_APPROVER", "false")
        oidc_enabled = _parse_bool_env("ACA_OIDC_ENABLED", "false")
        duration = int(os.getenv("ACA_SESSION_SECONDS", "28800"))
        if not 60 <= duration <= 86400:
            raise ValueError("ACA_SESSION_SECONDS must be between 60 and 86400")
        origins = tuple(_origin(x.strip()) for x in os.getenv(
            "ACA_ALLOWED_ORIGINS", "http://localhost,http://localhost:5173,http://localhost:8000"
        ).split(",") if x.strip())
        if not origins:
            raise ValueError("ACA_ALLOWED_ORIGINS cannot be empty")
        username = os.getenv("ACA_OPERATOR_USERNAME", "admin").strip()
        if not username or len(username) > 128:
            raise ValueError("ACA_OPERATOR_USERNAME must contain between 1 and 128 characters")
        return cls(
            username=username,
            password_hash=encoded,
            bearer_hash=bearer,
            origins=origins,
            secure_cookie=secure,
            session_seconds=duration,
            bearer_role=bearer_role,
            require_distinct_approver=distinct,
            oidc_enabled=oidc_enabled,
        )

    @property
    def cookie_name(self) -> str:
        return "__Host-aca_session" if self.secure_cookie else "aca_session"

    @property
    def oidc_cookie_name(self) -> str:
        return "__Host-aca_oidc_state" if self.secure_cookie else "aca_oidc_state"

    @property
    def configured(self) -> bool:
        return bool(self.password_hash or self.bearer_hash or self.oidc_enabled)

    @property
    def tag(self) -> str:
        return _digest(self.username + ":" + self.password_hash)


class AuthService:
    def __init__(self, store, config: AuthConfig):
        self.store = store
        self.config = config

    def is_configured(self) -> bool:
        if self.config.configured:
            return True
        return self.store.has_active_local_users()

    def local_login_enabled(self) -> bool:
        return bool(self.config.password_hash) or self.store.has_active_local_users()

    def authenticate(self, request: Request):
        authorization = request.headers.get("authorization")
        if authorization is not None:
            scheme, _, token = authorization.partition(" ")
            if scheme.lower() == "bearer" and token and self.config.bearer_hash and secrets.compare_digest(_digest(token), self.config.bearer_hash):
                return {
                    "operator": self.config.username,
                    "kind": "bearer",
                    "role": self.config.bearer_role,
                    "auth_source": "bearer",
                }
            return None
        token = request.cookies.get(self.config.cookie_name, "")
        if not token or len(token) > 256:
            return None
        env_tag = self.config.tag if self.config.password_hash else ""
        session = self.store.session(_digest(token), env_tag, time.time())
        if not session:
            return None
        return {
            **session,
            "role": session.get("role") or "admin",
            "auth_source": session.get("auth_source") or "env",
            "kind": "session",
            "token_hash": _digest(token),
        }

    def login(self, username: str, password: str, source: str, previous_token: str = ""):
        if not self.local_login_enabled():
            return None, 503
        source_key = "source:" + _digest(source)
        if not self.store.allow_login_attempt(source_key, time.time()):
            return None, 429

        clean_username = (username or "").strip()
        db_user = self.store.get_user(clean_username, include_secrets=True) if clean_username else None

        authenticated_user: dict | None = None
        if db_user is not None:
            if db_user["auth_source"] == "local" and db_user["password_hash"]:
                valid_pw = verify_password(password, db_user["password_hash"])
                if valid_pw and not db_user["disabled"]:
                    authenticated_user = {
                        "username": db_user["username"],
                        "role": db_user["role"],
                        "auth_source": "local",
                        "tag": db_user["credential_tag"],
                    }
            else:
                # Constant-time work to prevent user/source enumeration via timing.
                hashlib.pbkdf2_hmac("sha256", password.encode(), _DUMMY_SALT, ITERATIONS)
        elif self.config.password_hash:
            valid_pw = verify_password(password, self.config.password_hash)
            valid_user = secrets.compare_digest(clean_username.encode(), self.config.username.encode())
            if valid_pw and valid_user:
                authenticated_user = {
                    "username": self.config.username,
                    "role": "admin",
                    "auth_source": "env",
                    "tag": self.config.tag,
                }
        else:
            hashlib.pbkdf2_hmac("sha256", password.encode(), _DUMMY_SALT, ITERATIONS)

        if authenticated_user is None:
            self.store.record_audit_event(
                "login_failed",
                outcome="denied",
                actor_name=clean_username or "unknown",
                actor_role="none",
                actor_kind="session",
                resource="/auth/login",
                detail="invalid_credentials_or_disabled",
            )
            return None, 401

        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        now = time.time()
        expires = now + self.config.session_seconds
        self.store.create_session(
            _digest(token),
            csrf,
            authenticated_user["username"],
            authenticated_user["tag"],
            expires,
            now,
            _digest(previous_token) if previous_token else None,
            role=authenticated_user["role"],
            auth_source=authenticated_user["auth_source"],
        )
        self.store.clear_login_attempts(source_key)
        self.store.record_audit_event(
            "login_success",
            outcome="allowed",
            actor_name=authenticated_user["username"],
            actor_role=authenticated_user["role"],
            actor_kind="session",
            resource="/auth/login",
            detail=f"auth_source={authenticated_user['auth_source']}",
        )
        return {
            "token": token,
            "csrf_token": csrf,
            "expires": expires,
            "username": authenticated_user["username"],
            "role": authenticated_user["role"],
            "auth_source": authenticated_user["auth_source"],
        }, 200

    def issue_oidc_session(self, user_record: dict, previous_token: str = "") -> dict:
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        now = time.time()
        expires = now + self.config.session_seconds
        self.store.create_session(
            _digest(token),
            csrf,
            user_record["username"],
            user_record["credential_tag"],
            expires,
            now,
            _digest(previous_token) if previous_token else None,
            role=user_record["role"],
            auth_source="oidc",
        )
        self.store.record_audit_event(
            "oidc_login_success",
            outcome="allowed",
            actor_name=user_record["username"],
            actor_role=user_record["role"],
            actor_kind="session",
            resource="/auth/oidc/callback",
            detail=f"issuer={user_record.get('oidc_issuer', '')}",
        )
        return {
            "token": token,
            "csrf_token": csrf,
            "expires": expires,
            "username": user_record["username"],
            "role": user_record["role"],
            "auth_source": "oidc",
        }


class AuthenticationMiddleware:
    """Guard the entire HTTP surface, including mounted MCP and docs wrappers."""

    def __init__(self, app, auth: AuthService):
        self.app = app
        self.auth = auth

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        config = self.auth.config
        path, method = request.url.path, request.method

        async def respond(status, detail):
            headers = {"Cache-Control": "no-store"}
            if status == 401:
                headers["WWW-Authenticate"] = 'Bearer realm="aca"'
            response = JSONResponse({"detail": detail}, status_code=status,
                                    headers=headers)
            await response(scope, receive, send)

        async def private_send(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers = [(k, v) for k, v in headers if k.lower() != b"cache-control"]
                headers.append((b"cache-control", b"no-store"))
                message = {**message, "headers": headers}
            await send(message)

        if path in ("/health", "/ready") or method == "OPTIONS":
            await self.app(scope, receive, send)
            return
        if path in ("/auth/oidc/login", "/auth/oidc/callback") and method == "GET":
            await self.app(scope, receive, private_send)
            return
        origin = request.headers.get("origin")
        if origin is not None and origin not in config.origins:
            await respond(403, "Origin not allowed")
            return
        if path == "/auth/providers" and method == "GET":
            await self.app(scope, receive, private_send)
            return
        if path == "/auth/login" and method == "POST":
            if origin not in config.origins or request.headers.get("x-aca-client") != "browser":
                await respond(403, "Trusted browser login required")
                return
            if request.headers.get("content-type", "").split(";")[0] != "application/json":
                await respond(415, "JSON login required")
                return
            await self.app(scope, receive, private_send)
            return
        try:
            configured = self.auth.is_configured()
        except (sqlite3.Error, OSError):
            await respond(503, "Session storage is unavailable")
            return
        if not configured:
            await respond(503, "Authentication is not configured on the server")
            return
        try:
            identity = self.auth.authenticate(request)
        except (sqlite3.Error, OSError):
            await respond(503, "Session storage is unavailable")
            return
        if identity is None:
            await respond(401, "Authentication required")
            return
        if identity["kind"] == "session" and method not in ("GET", "HEAD", "OPTIONS"):
            supplied = request.headers.get("x-csrf-token", "")
            if not supplied or not secrets.compare_digest(supplied.encode(), identity["csrf_token"].encode()):
                await respond(403, "CSRF validation failed")
                return
        scope.setdefault("state", {})["identity"] = identity
        from services.action_identity import actor
        token = actor.set({
            "operator": identity["operator"],
            "kind": identity["kind"],
            "role": identity.get("role", "viewer"),
        })
        try:
            await self.app(scope, receive, private_send)
        finally:
            actor.reset(token)


def _prompt_new_password(label: str = "Password") -> str:
    password = getpass.getpass(f"{label}: ")
    confirmation = getpass.getpass(f"Repeat {label.lower()}: ")
    if password != confirmation:
        raise SystemExit("Passwords do not match")
    try:
        return password_hash(password)
    except ValueError as error:
        raise SystemExit(str(error)) from None


def main(argv: list[str] | None = None):
    args_list = sys.argv[1:] if argv is None else argv
    if args_list == ["hash-password"]:
        print(_prompt_new_password("Operator password"))
        return
    if args_list == ["generate-token"]:
        token = secrets.token_urlsafe(32)
        print(f"Bearer token (save once): {token}\nACA_MCP_TOKEN_SHA256={_digest(token)}")
        return

    parser = argparse.ArgumentParser(
        prog="python -m services.auth",
        description="Authentication & local RBAC user management CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("hash-password", help="Interactively hash a password with PBKDF2-SHA256")
    sub.add_parser("generate-token", help="Generate a bearer token and its SHA-256 digest")

    create_p = sub.add_parser("create-user", help="Create a local RBAC user in SQLite")
    create_p.add_argument("--username", required=True)
    create_p.add_argument("--role", required=True, choices=("viewer", "operator", "approver", "admin"))
    create_p.add_argument("--email", default="")
    create_p.add_argument("--display-name", default="")
    create_p.add_argument("--password-hash", dest="pw_hash", default="")

    sub.add_parser("list-users", help="List RBAC users without secrets")

    role_p = sub.add_parser("set-role", help="Update a user's RBAC role")
    role_p.add_argument("--username", required=True)
    role_p.add_argument("--role", required=True, choices=("viewer", "operator", "approver", "admin"))

    dis_p = sub.add_parser("disable-user", help="Disable a user and revoke active sessions")
    dis_p.add_argument("--username", required=True)

    en_p = sub.add_parser("enable-user", help="Re-enable a disabled user")
    en_p.add_argument("--username", required=True)

    reset_p = sub.add_parser("reset-password", help="Reset a local user's password and revoke sessions")
    reset_p.add_argument("--username", required=True)
    reset_p.add_argument("--password-hash", dest="pw_hash", default="")

    parsed = parser.parse_args(args_list)
    from services.storage import get_execution_store
    store = get_execution_store()
    env_admin = bool(os.getenv("ACA_OPERATOR_PASSWORD_HASH", "").strip())

    if parsed.command == "create-user":
        encoded = parsed.pw_hash.strip() if parsed.pw_hash else _prompt_new_password("User password")
        _parse_hash(encoded)
        user = store.create_user(
            parsed.username,
            parsed.role,
            password_hash=encoded,
            email=parsed.email,
            display_name=parsed.display_name,
        )
        print(json.dumps(user, indent=2))
    elif parsed.command == "list-users":
        print(json.dumps(store.list_users(), indent=2))
    elif parsed.command == "set-role":
        user = store.update_user(parsed.username, role=parsed.role, env_admin_active=env_admin)
        print(json.dumps(user, indent=2))
    elif parsed.command == "disable-user":
        user = store.update_user(parsed.username, disabled=True, env_admin_active=env_admin)
        print(json.dumps(user, indent=2))
    elif parsed.command == "enable-user":
        user = store.update_user(parsed.username, disabled=False, env_admin_active=env_admin)
        print(json.dumps(user, indent=2))
    elif parsed.command == "reset-password":
        encoded = parsed.pw_hash.strip() if parsed.pw_hash else _prompt_new_password("New password")
        _parse_hash(encoded)
        user = store.update_user(parsed.username, password_hash=encoded, env_admin_active=env_admin)
        print(json.dumps(user, indent=2))


if __name__ == "__main__":
    main()
