import io
import logging

import pytest

from services.logging_config import RedactingFormatter, configure_logging


@pytest.mark.parametrize("name", ["", "uvicorn", "uvicorn.access"])
def test_process_handlers_redact_arguments_and_tracebacks(name, monkeypatch):
    output = io.StringIO()
    handler = logging.StreamHandler(output)
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    logger = logging.getLogger(name)
    monkeypatch.setattr(logger, "handlers", [handler])
    monkeypatch.setattr(logger, "propagate", False)
    monkeypatch.setenv("GROQ_API_KEY", "fake-configured-key")

    configure_logging()
    formatter = handler.formatter
    configure_logging()
    assert handler.formatter is formatter
    assert isinstance(formatter, RedactingFormatter)

    try:
        raise ValueError(
            "Authorization: Bearer fake-bearer-token; "
            "{'AWS_SECRET_ACCESS_KEY': 'fake-aws-secret', "
            "'x-csrf-token': 'fake-csrf-token'}"
        )
    except ValueError:
        logger.exception(
            "job_id=job-123 execution_id=exec-456 key=%s "
            "aws=%s Cookie: __Host-aca_session=%s",
            "fake-configured-key", "ASIA0123456789ABCDEF", "fake-session-cookie",
        )

    rendered = output.getvalue()
    assert "ERROR job_id=job-123 execution_id=exec-456" in rendered
    assert "ValueError" in rendered
    assert rendered.count("[redacted]") >= 6
    for secret in (
        "fake-configured-key", "ASIA0123456789ABCDEF", "fake-session-cookie",
        "fake-bearer-token", "fake-aws-secret", "fake-csrf-token",
    ):
        assert secret not in rendered
