"""DEAD-02: remove the unused mode router."""
import orchestrator.graph as graph


def test_route_investigation_mode_is_removed():
    assert not hasattr(graph, "route_investigation_mode")
