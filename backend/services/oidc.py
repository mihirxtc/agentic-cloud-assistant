"""Optional OpenID Connect (OIDC/SSO) Authorization Code + PKCE login (Phase 4.1)."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
import os
import secrets
import time
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx
import jwt

from services.rbac import ROLE_LEVEL, normalize_role

ALLOWED_ID_TOKEN_ALGORITHMS: tuple[str, ...] = (
    "RS256",
    "RS384",
    "RS512",
    "ES256",
    "ES384",
    "ES512",
    "PS256",
    "EdDSA",
)
OIDC_STATE_TTL_SECONDS = 300
DISCOVERY_CACHE_TTL_SECONDS = 300


class OIDCError(ValueError):
    """Raised when OIDC configuration, discovery, token exchange, or verification fails."""


class OIDCAuthorizationError(PermissionError):
    """Raised when an authenticated OIDC identity is denied access (unmapped role or disabled)."""


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _validate_url(url: str, *, name: str, allow_http: bool = False) -> str:
    parts = urlsplit(url)
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if (
        parts.scheme not in allowed_schemes
        or not parts.netloc
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
    ):
        scheme_msg = "http(s)://" if allow_http else "https://"
        raise ValueError(f"{name} must be a valid {scheme_msg} URL without credentials, query, or fragment")
    return url.rstrip("/")


@dataclass(frozen=True)
class OIDCConfig:
    enabled: bool = False
    issuer: str = ""
    client_id: str = ""
    client_secret: str = ""
    redirect_uri: str = ""
    scopes: str = "openid profile email"
    role_claim: str = "groups"
    role_mapping: tuple[tuple[str, str], ...] = ()
    default_role: str = ""
    auto_provision: bool = True
    display_name: str = "SSO"
    allow_insecure_http: bool = False

    @property
    def role_mapping_dict(self) -> dict[str, str]:
        return dict(self.role_mapping)

    @classmethod
    def from_env(cls, allowed_origins: tuple[str, ...] = ()) -> "OIDCConfig":
        raw_enabled = os.getenv("ACA_OIDC_ENABLED", "false").strip().lower()
        if raw_enabled not in ("true", "false"):
            raise ValueError("ACA_OIDC_ENABLED must be true or false")
        if raw_enabled != "true":
            return cls(enabled=False)

        allow_http_raw = os.getenv("ACA_OIDC_ALLOW_INSECURE_HTTP", "false").strip().lower()
        if allow_http_raw not in ("true", "false"):
            raise ValueError("ACA_OIDC_ALLOW_INSECURE_HTTP must be true or false")
        allow_http = allow_http_raw == "true"

        issuer_raw = os.getenv("ACA_OIDC_ISSUER", "").strip()
        if not issuer_raw:
            raise ValueError("ACA_OIDC_ISSUER is required when ACA_OIDC_ENABLED=true")
        issuer = _validate_url(issuer_raw, name="ACA_OIDC_ISSUER", allow_http=allow_http)

        client_id = os.getenv("ACA_OIDC_CLIENT_ID", "").strip()
        if not client_id or len(client_id) > 256:
            raise ValueError("ACA_OIDC_CLIENT_ID is required when ACA_OIDC_ENABLED=true")
        client_secret = os.getenv("ACA_OIDC_CLIENT_SECRET", "").strip()

        redirect_raw = os.getenv("ACA_OIDC_REDIRECT_URI", "").strip()
        if not redirect_raw:
            raise ValueError("ACA_OIDC_REDIRECT_URI is required when ACA_OIDC_ENABLED=true")
        redirect_uri = _validate_url(redirect_raw, name="ACA_OIDC_REDIRECT_URI", allow_http=allow_http)
        redirect_parts = urlsplit(redirect_uri)
        redirect_origin = f"{redirect_parts.scheme}://{redirect_parts.netloc}"
        if allowed_origins and redirect_origin not in allowed_origins:
            raise ValueError("ACA_OIDC_REDIRECT_URI origin must be listed in ACA_ALLOWED_ORIGINS")
        if not redirect_parts.path.endswith("/auth/oidc/callback"):
            raise ValueError("ACA_OIDC_REDIRECT_URI path must end with /auth/oidc/callback")

        scopes = os.getenv("ACA_OIDC_SCOPES", "openid profile email").strip()
        scope_tokens = scopes.split()
        if "openid" not in scope_tokens:
            raise ValueError("ACA_OIDC_SCOPES must include 'openid'")

        role_claim = os.getenv("ACA_OIDC_ROLE_CLAIM", "groups").strip() or "groups"
        raw_mapping = os.getenv("ACA_OIDC_ROLE_MAPPING", "").strip()
        mapping_items: list[tuple[str, str]] = []
        if raw_mapping:
            try:
                parsed = json.loads(raw_mapping)
            except json.JSONDecodeError as exc:
                raise ValueError("ACA_OIDC_ROLE_MAPPING must be a valid JSON object") from exc
            if not isinstance(parsed, dict):
                raise ValueError("ACA_OIDC_ROLE_MAPPING must be a JSON object mapping claim values to ACA roles")
            for claim_val, role_val in parsed.items():
                if not isinstance(claim_val, str) or not claim_val.strip():
                    raise ValueError("ACA_OIDC_ROLE_MAPPING keys must be non-empty strings")
                mapping_items.append((claim_val.strip(), normalize_role(str(role_val))))

        default_role_raw = os.getenv("ACA_OIDC_DEFAULT_ROLE", "").strip()
        default_role = normalize_role(default_role_raw) if default_role_raw else ""

        auto_raw = os.getenv("ACA_OIDC_AUTO_PROVISION", "true").strip().lower()
        if auto_raw not in ("true", "false"):
            raise ValueError("ACA_OIDC_AUTO_PROVISION must be true or false")

        display_name = (os.getenv("ACA_OIDC_DISPLAY_NAME", "SSO").strip() or "SSO")[:64]

        return cls(
            enabled=True,
            issuer=issuer,
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            scopes=" ".join(scope_tokens),
            role_claim=role_claim,
            role_mapping=tuple(mapping_items),
            default_role=default_role,
            auto_provision=(auto_raw == "true"),
            display_name=display_name,
            allow_insecure_http=allow_http,
        )


def _extract_claim(claims: dict[str, Any], claim_path: str) -> Any:
    current: Any = claims
    for part in claim_path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


class OIDCService:
    """Self-hosted OIDC Authorization Code + PKCE service with JWKS verification."""

    def __init__(self, store, config: OIDCConfig, *, http_client: httpx.Client | None = None):
        self.store = store
        self.config = config
        self._injected_client = http_client
        self._discovery: dict[str, Any] | None = None
        self._discovery_expires: float = 0.0
        self._jwks: dict[str, Any] | None = None
        self._jwks_expires: float = 0.0

    def _get(self, url: str) -> dict[str, Any]:
        if self._injected_client is not None:
            response = self._injected_client.get(url)
        else:
            with httpx.Client(timeout=10.0, follow_redirects=False) as client:
                response = client.get(url)
        if response.status_code != 200:
            raise OIDCError(f"OIDC provider returned HTTP {response.status_code}")
        data = response.json()
        if not isinstance(data, dict):
            raise OIDCError("OIDC provider returned invalid JSON metadata")
        return data

    def _post_form(self, url: str, form: dict[str, str]) -> dict[str, Any]:
        headers = {"Accept": "application/json"}
        if self._injected_client is not None:
            response = self._injected_client.post(url, data=form, headers=headers)
        else:
            with httpx.Client(timeout=10.0, follow_redirects=False) as client:
                response = client.post(url, data=form, headers=headers)
        if response.status_code != 200:
            raise OIDCError(f"OIDC token exchange failed with HTTP {response.status_code}")
        data = response.json()
        if not isinstance(data, dict):
            raise OIDCError("OIDC token endpoint returned invalid JSON")
        return data

    def discover(self, *, force_refresh: bool = False) -> dict[str, Any]:
        if not self.config.enabled:
            raise OIDCError("OIDC login is not enabled")
        now = time.time()
        if not force_refresh and self._discovery is not None and now < self._discovery_expires:
            return self._discovery
        url = f"{self.config.issuer}/.well-known/openid-configuration"
        doc = self._get(url)
        doc_issuer = str(doc.get("issuer") or "").rstrip("/")
        if doc_issuer != self.config.issuer.rstrip("/"):
            raise OIDCError("OIDC discovery issuer mismatch")
        for required_key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            val = doc.get(required_key)
            if not isinstance(val, str) or not val.strip():
                raise OIDCError(f"OIDC discovery document missing '{required_key}'")
            _validate_url(val.strip(), name=required_key, allow_http=self.config.allow_insecure_http)
        self._discovery = doc
        self._discovery_expires = now + DISCOVERY_CACHE_TTL_SECONDS
        return doc

    def _fetch_jwks(self, jwks_uri: str, *, force_refresh: bool = False) -> list[dict[str, Any]]:
        now = time.time()
        if not force_refresh and self._jwks is not None and now < self._jwks_expires:
            keys = self._jwks.get("keys")
            if isinstance(keys, list):
                return keys
        data = self._get(jwks_uri)
        keys = data.get("keys")
        if not isinstance(keys, list) or not keys:
            raise OIDCError("OIDC JWKS endpoint returned no signing keys")
        self._jwks = data
        self._jwks_expires = now + DISCOVERY_CACHE_TTL_SECONDS
        return keys

    def _select_jwk(self, jwks_uri: str, kid: str | None) -> dict[str, Any]:
        for attempt in range(2):
            keys = self._fetch_jwks(jwks_uri, force_refresh=(attempt == 1))
            signing_keys = [k for k in keys if isinstance(k, dict) and k.get("use", "sig") == "sig"]
            if kid:
                for key in signing_keys:
                    if key.get("kid") == kid:
                        return key
            elif len(signing_keys) == 1:
                return signing_keys[0]
        raise OIDCError("No matching OIDC JWKS signing key found for ID token")

    def verify_id_token(self, id_token: str, expected_nonce: str, discovery: dict[str, Any]) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError as exc:
            raise OIDCError("Malformed OIDC ID token header") from exc
        alg = str(header.get("alg") or "")
        if alg not in ALLOWED_ID_TOKEN_ALGORITHMS:
            raise OIDCError(f"Unsupported OIDC ID token signing algorithm '{alg}'")
        jwk_dict = self._select_jwk(discovery["jwks_uri"], header.get("kid"))
        try:
            public_key = jwt.PyJWK.from_dict(jwk_dict).key
            claims = jwt.decode(
                id_token,
                key=public_key,
                algorithms=[alg],
                audience=self.config.client_id,
                issuer=discovery["issuer"],
                options={"require": ["exp", "sub", "iss", "aud", "nonce"]},
            )
        except jwt.PyJWTError as exc:
            raise OIDCError(f"Invalid OIDC ID token: {exc}") from exc

        token_nonce = claims.get("nonce")
        if not isinstance(token_nonce, str) or not secrets.compare_digest(token_nonce, expected_nonce):
            raise OIDCError("OIDC ID token nonce mismatch")
        return claims

    def resolve_role(self, claims: dict[str, Any]) -> str:
        raw_value = _extract_claim(claims, self.config.role_claim)
        values: list[str] = []
        if isinstance(raw_value, str) and raw_value.strip():
            values = [raw_value.strip()]
        elif isinstance(raw_value, list):
            values = [str(item).strip() for item in raw_value if isinstance(item, str) and item.strip()]

        mapping = self.config.role_mapping_dict
        matched: list[str] = []
        for item in values:
            if mapping:
                mapped = mapping.get(item)
                if mapped:
                    matched.append(mapped)
            else:
                lowered = item.lower()
                if lowered in ROLE_LEVEL:
                    matched.append(lowered)

        if matched:
            return max(matched, key=lambda r: ROLE_LEVEL[r])
        if self.config.default_role:
            return self.config.default_role
        raise OIDCAuthorizationError("No permitted ACA role was mapped from your SSO claims")

    def start_login(self, *, now: float | None = None) -> dict[str, Any]:
        discovery = self.discover()
        current_time = time.time() if now is None else now
        state = secrets.token_urlsafe(32)
        binding = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        code_verifier = secrets.token_urlsafe(48)
        challenge = _pkce_challenge(code_verifier)

        self.store.create_oidc_state(
            _digest(state),
            _digest(binding),
            nonce,
            code_verifier,
            "/",
            current_time + OIDC_STATE_TTL_SECONDS,
            current_time,
        )
        params = {
            "response_type": "code",
            "client_id": self.config.client_id,
            "redirect_uri": self.config.redirect_uri,
            "scope": self.config.scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        sep = "&" if "?" in discovery["authorization_endpoint"] else "?"
        auth_url = f"{discovery['authorization_endpoint']}{sep}{urlencode(params)}"
        return {
            "authorization_url": auth_url,
            "binding_token": binding,
            "max_age": OIDC_STATE_TTL_SECONDS,
        }

    def complete_login(
        self,
        *,
        code: str,
        state: str,
        binding_token: str,
        now: float | None = None,
    ) -> dict[str, Any]:
        if not code or not state or not binding_token:
            raise OIDCError("Missing OIDC callback parameters")
        current_time = time.time() if now is None else now
        state_record = self.store.consume_oidc_state(
            _digest(state),
            _digest(binding_token),
            current_time,
        )
        if not state_record:
            raise OIDCError("Invalid, expired, or replayed OIDC login state")

        discovery = self.discover()
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.config.redirect_uri,
            "client_id": self.config.client_id,
            "code_verifier": state_record["code_verifier"],
        }
        if self.config.client_secret:
            form["client_secret"] = self.config.client_secret
        token_response = self._post_form(discovery["token_endpoint"], form)
        id_token = token_response.get("id_token")
        if not isinstance(id_token, str) or not id_token.strip():
            raise OIDCError("OIDC token response did not include an id_token")

        claims = self.verify_id_token(id_token, state_record["nonce"], discovery)
        role = self.resolve_role(claims)

        sub = str(claims["sub"]).strip()
        email = str(claims.get("email") or "").strip()
        preferred = str(claims.get("preferred_username") or email or "").strip()
        display_name = str(claims.get("name") or preferred or sub).strip()

        return self.store.upsert_oidc_user(
            issuer=discovery["issuer"],
            sub=sub,
            preferred_username=preferred,
            role=role,
            email=email,
            display_name=display_name,
            auto_provision=self.config.auto_provision,
        )
