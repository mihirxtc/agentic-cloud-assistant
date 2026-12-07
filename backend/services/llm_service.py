import json
import os

import httpx
from dotenv import load_dotenv

from ollama_catalog import DEFAULT_MODEL

load_dotenv()

DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
MAX_CHAT_CONTEXT_CHARS = 12_000
MAX_HISTORY_TURNS = 8
MAX_HISTORY_MSG_CHARS = 1_500


def get_groq_model() -> str:
    """Return configured Groq chat model (overridable via GROQ_MODEL env var)."""
    return os.getenv("GROQ_MODEL", "").strip() or DEFAULT_GROQ_MODEL


def _compact_scan_context(scan_data: dict, max_chars: int = MAX_CHAT_CONTEXT_CHARS) -> str:
    """Build a compact, deduplicated JSON summary of AWS scan + cost data for LLM chat prompts."""
    if not isinstance(scan_data, dict):
        return "{}"

    ec2 = scan_data.get("ec2") or {}
    s3 = scan_data.get("s3") or {}
    iam = scan_data.get("iam") or {}
    sgs = scan_data.get("security_groups") or {}
    vpc = scan_data.get("vpc") or {}
    sg_usage = scan_data.get("sg_usage") or {}
    cost_report = scan_data.get("cost_report") or {}

    compact = {
        "aws_identity": scan_data.get("aws_identity"),
        "ec2": {
            "status": ec2.get("status"),
            "count": ec2.get("count", 0),
            "instances": [
                {
                    "id": i.get("id") or i.get("instance_id"),
                    "name": i.get("name"),
                    "type": i.get("type") or i.get("instance_type"),
                    "state": i.get("state"),
                    "public_ip": i.get("public_ip"),
                    "private_ip": i.get("private_ip"),
                    "security_groups": i.get("security_group_ids", []),
                }
                for i in (ec2.get("instances") or [])[:50]
            ],
        },
        "s3": {
            "status": s3.get("status"),
            "count": s3.get("count", 0),
            "buckets": [
                {"name": b.get("name"), "is_public": b.get("is_public")}
                for b in (s3.get("buckets") or [])[:100]
            ],
        },
        "iam": {
            "status": iam.get("status"),
            "user_count": iam.get("user_count", 0),
            "users": [
                {
                    "username": u.get("username"),
                    "has_mfa": u.get("has_mfa"),
                    "last_login": u.get("last_login"),
                    "groups": u.get("groups", []),
                    "attached_policies": [
                        p["name"] if isinstance(p, dict) else p
                        for p in (u.get("attached_policies") or [])
                    ],
                }
                for u in (iam.get("users") or [])[:50]
            ],
        },
        "security_groups": {
            "status": sgs.get("status"),
            "count": sgs.get("count", 0),
            "dangerous_count": sum(
                1 for sg in (sgs.get("security_groups") or []) if sg.get("is_dangerous")
            ),
            "items": [
                {
                    "id": sg.get("id") or sg.get("group_id"),
                    "name": sg.get("name") or sg.get("group_name"),
                    "vpc_id": sg.get("vpc_id"),
                    "is_dangerous": sg.get("is_dangerous"),
                    "open_ports": sg.get("open_to_internet", []),
                }
                for sg in (sgs.get("security_groups") or [])[:50]
            ],
        },
        "vpc": {
            "status": vpc.get("status"),
            "count": vpc.get("count", 0),
            "vpcs": [
                {
                    "id": v.get("id") or v.get("vpc_id"),
                    "name": v.get("name"),
                    "cidr": v.get("cidr") or v.get("cidr_block"),
                    "is_default": v.get("is_default"),
                    "subnet_count": v.get("subnet_count"),
                }
                for v in (vpc.get("vpcs") or [])[:30]
            ],
        },
        "sg_usage": {
            "coverage": sg_usage.get("coverage"),
            "unused_count": sg_usage.get("unused_count"),
            "unused_sg_ids": (sg_usage.get("unused_sg_ids") or [])[:50],
            "attached": {
                k: v
                for k, v in (sg_usage.get("sg_usage") or {}).items()
                if v
            },
        },
    }

    if cost_report or scan_data.get("cost_current_month") or scan_data.get("cost_by_service"):
        by_service = cost_report.get("by_service") or scan_data.get("cost_by_service") or []
        if isinstance(by_service, list):
            by_service = by_service[:15]
        compact["cost"] = {
            "status": cost_report.get("status"),
            "current_month": cost_report.get("current_month") or scan_data.get("cost_current_month"),
            "comparison": cost_report.get("comparison"),
            "monthly_trend": cost_report.get("monthly_trend") or scan_data.get("cost_monthly_trend"),
            "by_service": by_service,
        }

    encoded = json.dumps(compact, separators=(",", ":"), default=str)
    if len(encoded) <= max_chars:
        return encoded

    # If an account is unusually large, progressively trim detail lists while preserving counts.
    for section, list_key in (
        ("security_groups", "items"),
        ("ec2", "instances"),
        ("iam", "users"),
        ("s3", "buckets"),
        ("vpc", "vpcs"),
    ):
        items = compact[section].get(list_key)
        if isinstance(items, list) and len(items) > 15:
            compact[section][list_key] = items[:15]
            compact[section]["truncated"] = True
    compact["sg_usage"]["attached"] = dict(list(compact["sg_usage"]["attached"].items())[:15])
    encoded = json.dumps(compact, separators=(",", ":"), default=str)
    if len(encoded) <= max_chars:
        return encoded
    return encoded[: max_chars - 24] + '..."truncated":true}'


def _trim_history(history: list) -> list[dict]:
    cleaned = [
        {
            "role": m["role"],
            "content": str(m.get("content") or m.get("text", ""))[:MAX_HISTORY_MSG_CHARS],
        }
        for m in (history or [])
        if isinstance(m, dict) and m.get("role") in ("user", "assistant")
    ]
    return cleaned[-MAX_HISTORY_TURNS:]


def _chat_system_prompt(scan_data: dict) -> str:
    return (
        "You are a friendly AWS cloud management assistant. "
        "Answer the user's questions in plain, conversational English. "
        "You have been given live data about their AWS account — use it to give accurate, specific answers.\n\n"
        "AWS ACCOUNT DATA:\n"
        f"{_compact_scan_context(scan_data)}\n\n"
        "DATA GUIDE — key fields to know:\n"
        "- sg_usage.attached: maps security group IDs to attached resources.\n"
        "- sg_usage.unused_sg_ids: pre-computed list of security group IDs with zero attached resources.\n"
        "- sg_usage.unused_count: total number of unused security groups.\n"
        "- ec2.instances[].security_groups: which SGs each EC2 instance uses.\n"
        "- cost: month-to-date spend (partial UTC month), completed-month comparison, monthly_trend, and by_service.\n\n"
        "STRICT RULES:\n"
        "- Respond ONLY in natural English sentences — never paste JSON, code blocks, or raw data into your reply\n"
        "- Be specific: mention counts, resource IDs, and names by extracting them from the data above\n"
        "- Be concise — 1 to 4 sentences unless the user asks for detail\n"
        "- If the data does not contain what they asked, say so plainly\n"
        "- Never say 'According to the data' or quote field names like 'count' or 'status'"
    )


class LLMProviderError(RuntimeError):
    """Structured error raised when an LLM provider call fails or returns empty content."""

    def __init__(self, message: str, *, provider: str, reason: str):
        super().__init__(message)
        self.provider = provider
        self.reason = reason


def _safe_json(response: httpx.Response, provider: str) -> dict:
    try:
        payload = response.json()
    except Exception as exc:
        raise LLMProviderError(
            f"{provider} returned an invalid response ({response.status_code}).",
            provider=provider,
            reason="invalid_response",
        ) from exc
    if not isinstance(payload, dict):
        raise LLMProviderError(
            f"{provider} returned an unexpected response payload.",
            provider=provider,
            reason="invalid_response",
        )
    return payload


def _require_text(value: object, provider: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise LLMProviderError(
            f"{provider} returned an empty response.",
            provider=provider,
            reason="empty_response",
        )
    return value


def _extract_groq_text(data: dict) -> str:
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        raise LLMProviderError(
            "Groq returned an empty response.",
            provider="groq",
            reason="empty_response",
        )
    message = choices[0].get("message") if isinstance(choices[0], dict) else None
    content = message.get("content") if isinstance(message, dict) else None
    return _require_text(content, "Groq")


def _extract_anthropic_text(data: dict) -> str:
    blocks = data.get("content")
    if not isinstance(blocks, list) or not blocks:
        raise LLMProviderError(
            "Anthropic returned an empty response.",
            provider="anthropic",
            reason="empty_response",
        )
    texts = [
        block.get("text", "")
        for block in blocks
        if isinstance(block, dict) and isinstance(block.get("text"), str) and block.get("text").strip()
    ]
    return _require_text("\n".join(texts), "Anthropic")


def _ollama_disable_think() -> bool:
    return os.getenv("ACA_OLLAMA_THINK", "").strip().lower() not in ("1", "true", "yes")


async def _post_ollama_chat(client: httpx.AsyncClient, base_url: str, payload: dict) -> httpx.Response:
    """POST to Ollama /api/chat, disabling verbose thinking loops by default with fallback for non-thinking models."""
    request_body = dict(payload)
    sent_think_false = False
    if _ollama_disable_think() and "think" not in request_body:
        request_body["think"] = False
        sent_think_false = True
    response = await client.post(f"{base_url}/api/chat", json=request_body)
    if (
        sent_think_false
        and response.status_code == 400
        and "does not support thinking" in response.text.lower()
    ):
        request_body.pop("think", None)
        response = await client.post(f"{base_url}/api/chat", json=request_body)
    return response


def _extract_ollama_text(data: dict) -> str:
    message = data.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    return _require_text(content, "Ollama")


async def chat_with_groq(
    message: str, scan_data: dict, history: list = None, api_key: str = None
) -> str:
    """Send a message to the Groq API with AWS scan data injected as system context."""

    if history is None:
        history = []

    if api_key and api_key.strip():
        resolved_key = api_key.strip()
    else:
        resolved_key = os.getenv("GROQ_API_KEY")

    if not resolved_key:
        return (
            "Groq is not configured. Ask the operator to configure GROQ_API_KEY on the server."
        )

    system_prompt = _chat_system_prompt(scan_data)
    clean_history = _trim_history(history)

    messages = [{"role": "system", "content": system_prompt}]
    messages = messages + clean_history
    messages.append({"role": "user", "content": message})

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {resolved_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": get_groq_model(),
                    "messages": messages,
                    "temperature": 0.3,
                    "max_tokens": 1024,
                },
            )

            if response.status_code != 200:
                try:
                    data = response.json()
                    error_message = data.get("error", {}).get("message", str(data)) if isinstance(data, dict) else str(data)
                except Exception:
                    error_message = response.text.strip() or f"HTTP {response.status_code}"
                return f"Groq API error ({response.status_code}): {error_message}"

            data = _safe_json(response, "Groq")
            return _extract_groq_text(data)

    except httpx.TimeoutException:
        return "Groq timed out while generating a response. Please try again."
    except httpx.ConnectError:
        return "Cannot connect to Groq API. Check network availability and retry."
    except LLMProviderError as e:
        return str(e)
    except Exception as e:
        return f"Error contacting Groq: {str(e)}"


async def chat_with_ollama(
    message: str,
    scan_data: dict,
    history: list = None,
    api_key: str = None,
    model_name: str = DEFAULT_MODEL,
) -> str:
    """Send a message to a local Ollama instance with AWS scan data injected as system context."""

    if history is None:
        history = []

    system_prompt = _chat_system_prompt(scan_data)
    clean_history = _trim_history(history)

    messages = [{"role": "system", "content": system_prompt}]
    messages = messages + clean_history
    messages.append({"role": "user", "content": message})

    try:
        base_url = (api_key or os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")).rstrip("/")
        async with httpx.AsyncClient(timeout=180.0) as client:
            response = await _post_ollama_chat(
                client,
                base_url,
                {
                    "model": model_name,
                    "messages": messages,
                    "stream": False,
                },
            )

            if response.status_code != 200:
                return f"Ollama API error ({response.status_code}): {response.text}"

            data = _safe_json(response, "Ollama")
            return _extract_ollama_text(data)

    except httpx.ConnectError:
        return (
            f"Cannot connect to Ollama. Make sure Ollama is running "
            f"(run: ollama serve) and {model_name} is installed "
            f"(run: ollama pull {model_name})"
        )

    except httpx.TimeoutException:
        return (
            "Ollama timed out (180s). The model is likely still loading "
            "into memory. Wait 30 seconds and try again."
        )

    except LLMProviderError as e:
        return str(e)

    except Exception as e:
        return f"Ollama error: {type(e).__name__}: {str(e)}"


async def request_llm_text(
    prompt: str,
    model: str = "groq",
    api_key: str = "",
    model_name: str = DEFAULT_MODEL,
) -> str:
    """One-shot prompt that raises LLMProviderError on timeout, empty output, or unavailable provider."""
    key = api_key.strip() if api_key else None

    if model == "anthropic":
        resolved = key or os.getenv("ANTHROPIC_API_KEY", "").strip()
        if not resolved:
            raise LLMProviderError(
                "No Anthropic API key available.",
                provider="anthropic",
                reason="not_configured",
            )
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(
                    "https://api.anthropic.com/v1/messages",
                    headers={
                        "x-api-key": resolved,
                        "anthropic-version": "2023-06-01",
                        "content-type": "application/json",
                    },
                    json={
                        "model": "claude-haiku-4-5-20251001",
                        "max_tokens": 1024,
                        "messages": [{"role": "user", "content": prompt}],
                    },
                )
        except httpx.TimeoutException as exc:
            raise LLMProviderError(
                "Anthropic request timed out.",
                provider="anthropic",
                reason="timeout",
            ) from exc
        except httpx.HTTPError as exc:
            raise LLMProviderError(
                f"Error contacting Anthropic: {exc}",
                provider="anthropic",
                reason="unavailable",
            ) from exc
        if resp.status_code != 200:
            try:
                data = resp.json()
                detail = data.get("error", {}).get("message", str(data)) if isinstance(data, dict) else str(data)
            except Exception:
                detail = resp.text.strip() or f"HTTP {resp.status_code}"
            raise LLMProviderError(
                f"Anthropic error ({resp.status_code}): {detail}",
                provider="anthropic",
                reason="http_error",
            )
        return _extract_anthropic_text(_safe_json(resp, "Anthropic"))

    elif model == "ollama":
        base_url = (key or os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")).rstrip("/")
        try:
            async with httpx.AsyncClient(timeout=180.0) as client:
                resp = await _post_ollama_chat(
                    client,
                    base_url,
                    {
                        "model": model_name,
                        "messages": [{"role": "user", "content": prompt}],
                        "stream": False,
                    },
                )
        except httpx.ConnectError as exc:
            raise LLMProviderError(
                "Cannot connect to Ollama. Make sure Ollama is running (run: ollama serve).",
                provider="ollama",
                reason="unavailable",
            ) from exc
        except httpx.TimeoutException as exc:
            raise LLMProviderError(
                "Ollama request timed out.",
                provider="ollama",
                reason="timeout",
            ) from exc
        except httpx.HTTPError as exc:
            raise LLMProviderError(
                f"Ollama error: {exc}",
                provider="ollama",
                reason="unavailable",
            ) from exc
        if resp.status_code != 200:
            raise LLMProviderError(
                f"Ollama error ({resp.status_code}): {resp.text}",
                provider="ollama",
                reason="http_error",
            )
        return _extract_ollama_text(_safe_json(resp, "Ollama"))

    else:  # groq (default)
        resolved = key or os.getenv("GROQ_API_KEY", "").strip()
        if not resolved:
            raise LLMProviderError(
                "No Groq API key available.",
                provider="groq",
                reason="not_configured",
            )
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(
                    "https://api.groq.com/openai/v1/chat/completions",
                    headers={
                        "Authorization": f"Bearer {resolved}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": get_groq_model(),
                        "messages": [{"role": "user", "content": prompt}],
                        "temperature": 0.3,
                        "max_tokens": 1024,
                    },
                )
        except httpx.TimeoutException as exc:
            raise LLMProviderError(
                "Groq request timed out.",
                provider="groq",
                reason="timeout",
            ) from exc
        except httpx.HTTPError as exc:
            raise LLMProviderError(
                f"Error contacting Groq: {exc}",
                provider="groq",
                reason="unavailable",
            ) from exc
        if resp.status_code != 200:
            try:
                data = resp.json()
                detail = data.get("error", {}).get("message", str(data)) if isinstance(data, dict) else str(data)
            except Exception:
                detail = resp.text.strip() or f"HTTP {resp.status_code}"
            raise LLMProviderError(
                f"Groq error ({resp.status_code}): {detail}",
                provider="groq",
                reason="http_error",
            )
        return _extract_groq_text(_safe_json(resp, "Groq"))


async def prompt_llm(
    prompt: str,
    model: str = "groq",
    api_key: str = "",
    model_name: str = DEFAULT_MODEL,
    *,
    raise_on_error: bool = False,
) -> str:
    """One-shot prompt with no system prompt or scan data; intended for summarisation and RAG answer generation."""
    try:
        return await request_llm_text(prompt, model=model, api_key=api_key, model_name=model_name)
    except LLMProviderError as exc:
        if raise_on_error:
            raise
        return str(exc)


async def chat_with_anthropic(
    message: str, scan_data: dict, history: list = None, api_key: str = None
) -> str:
    """Send a message to the Anthropic API with AWS scan data as context.

    Unlike Groq/Ollama, the system prompt goes in a top-level 'system' field, not inside the messages array.
    """

    if history is None:
        history = []

    if api_key and api_key.strip():
        resolved_key = api_key.strip()
    else:
        resolved_key = os.getenv("ANTHROPIC_API_KEY")

    if not resolved_key:
        return (
            "Anthropic is not configured. Ask the operator to configure ANTHROPIC_API_KEY on the server."
        )

    system_prompt = _chat_system_prompt(scan_data)
    clean_history = _trim_history(history)

    messages = list(clean_history)
    messages.append({"role": "user", "content": message})

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                "https://api.anthropic.com/v1/messages",
                headers={
                    "x-api-key": resolved_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                json={
                    "model": "claude-haiku-4-5-20251001",
                    "max_tokens": 1024,
                    "system": system_prompt,
                    "messages": messages,
                },
            )

            if response.status_code != 200:
                try:
                    data = response.json()
                    error_message = data.get("error", {}).get("message", str(data)) if isinstance(data, dict) else str(data)
                except Exception:
                    error_message = response.text.strip() or f"HTTP {response.status_code}"
                return f"Anthropic API error ({response.status_code}): {error_message}"

            data = _safe_json(response, "Anthropic")
            return _extract_anthropic_text(data)

    except httpx.TimeoutException:
        return "Anthropic timed out while generating a response. Please try again."
    except httpx.ConnectError:
        return "Cannot connect to Anthropic API. Check network availability and retry."
    except LLMProviderError as e:
        return str(e)
    except Exception as e:
        return f"Error contacting Anthropic: {str(e)}"
