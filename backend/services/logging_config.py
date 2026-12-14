"""Redact sensitive values at the process's logging handlers."""

import logging
import os
import re


_REDACTED = "[redacted]"
_SECRET_ENV = (
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
    "ANTHROPIC_API_KEY", "GROQ_API_KEY",
    "ACA_OPERATOR_PASSWORD_HASH", "ACA_MCP_TOKEN_SHA256",
    "ACA_OIDC_CLIENT_SECRET", "ACA_WEBHOOK_SECRET",
)
_LABELED_SECRET = re.compile(
    r"""(?ix)
    (?P<label>\b(?:
        (?:aws[_-]?)?(?:access[_-]?key[_-]?id|secret[_-]?access[_-]?key|
                       session[_-]?token|security[_-]?token)
        | x-amz-security-token | (?:x-|anthropic_|groq_)?api[_-]?key
        | (?:x-)?csrf[_-]token | (?:__host-)?aca_(?:session|oidc_state) | mcp-session-id
        | (?:aca_operator_)?password(?:_hash)? | aca_mcp_token_sha256
        | (?:aca_oidc_)?client[_-]?secret | code[_-]?verifier
        | id[_-]?token | access[_-]?token | refresh[_-]?token
        | external[_-]?id | (?:aca_)?webhook[_-]?secret | x-aca-signature
    )\b["']?\s*[:=]\s*)
    (?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;'"&}\]]+)
    """
)
_TOKEN = re.compile(
    r"(?i)\b(?:Bearer|Basic)\s+[a-z0-9._~+/-]+=*"
    r"|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"
    r"|\b(?:gsk_|sk-ant-)[a-z0-9_-]+"
    r"|\bpbkdf2_sha256:\d+:[0-9a-f]+:[0-9a-f]+"
)
_PEM_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_URL_CREDENTIALS = re.compile(r"(?i)\b(https?://)([^/\s:@]+):([^/\s@]+)@")


def _redact_value(match):
    quote = match["value"][0]
    if quote in ("'", '"'):
        return f'{match["label"]}{quote}{_REDACTED}{quote}'
    return match["label"] + _REDACTED


def configured_secret_pattern():
    secrets = {value for name in _SECRET_ENV if len(value := os.getenv(name, "")) >= 8}
    return re.compile(
        "|".join(re.escape(value) for value in sorted(secrets, key=len, reverse=True))
    ) if secrets else None


def redact_text(text: str, configured_secrets=None) -> str:
    """Scrub PEM keys, URL credentials, labeled secrets, tokens, and env secrets."""
    if not text:
        return text
    rendered = _PEM_PRIVATE_KEY.sub(_REDACTED, str(text))
    rendered = _URL_CREDENTIALS.sub(rf"\1\2:{_REDACTED}@", rendered)
    rendered = _LABELED_SECRET.sub(_redact_value, rendered)
    rendered = _TOKEN.sub(_REDACTED, rendered)
    pattern = configured_secrets if configured_secrets is not None else configured_secret_pattern()
    if pattern:
        rendered = pattern.sub(_REDACTED, rendered)
    return rendered


class RedactingFormatter(logging.Formatter):
    """Keep the handler's presentation and scrub the fully rendered record."""

    def __init__(self, formatter):
        super().__init__()
        self.formatter = formatter or logging.Formatter()
        self.configured_secrets = configured_secret_pattern()

    def format(self, record):
        rendered = self.formatter.format(record)
        return redact_text(rendered, self.configured_secrets)


def configure_logging():
    """Protect the root and Uvicorn sinks without replacing their handlers."""
    logging.basicConfig(format="%(levelname)s %(name)s %(message)s")
    for name in ("", "uvicorn", "uvicorn.error", "uvicorn.access"):
        logger = logging.getLogger(name)
        for handler in logger.handlers:
            if not isinstance(handler.formatter, RedactingFormatter):
                handler.setFormatter(RedactingFormatter(handler.formatter))
