"""SEC-03: no wildcard CORS origin for the local API."""
import json
from pathlib import Path


def test_cors_origins_are_explicit():
    config = json.loads(Path("langgraph.json").read_text(encoding="utf-8"))
    origins = config["http"]["cors"]["allow_origins"]

    assert "*" not in origins
    assert "https://smith.langchain.com" in origins
    assert "http://localhost:3000" in origins
    assert "http://127.0.0.1:3000" in origins
