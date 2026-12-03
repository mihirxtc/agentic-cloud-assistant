"""Canonical HTTP entrypoint: uvicorn main:app."""

from dotenv import load_dotenv
from services.logging_config import configure_logging

load_dotenv()
configure_logging()

from http_app import create_app

app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
