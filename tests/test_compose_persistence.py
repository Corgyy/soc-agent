"""LIM-09: LangGraph state must survive container recreation."""
from pathlib import Path

import yaml


def test_soc_agent_persists_langgraph_state():
    config = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))
    volumes = config["services"]["soc-agent"]["volumes"]

    assert any(".langgraph_api:/app/.langgraph_api" in str(volume) for volume in volumes)
