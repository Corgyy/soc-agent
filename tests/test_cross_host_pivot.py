"""LIM-06: correlate netsh portproxy on a pivot host with the victim service."""
from orchestrator.evidence import extract_portproxy_links
from orchestrator.wazuh_api_client import WazuhLiveClient


def _portproxy_event():
    return {
        "agent": {"id": "005", "name": "windows01", "ip": "10.10.40.10"},
        "data": {"CommandLine": (
            "netsh interface portproxy add v4tov4 "
            "listenport=2222 connectaddress=10.10.20.11 connectport=22"
        )},
        "_evidence": {"index": "wazuh-archives-4.x-2026.11.13", "id": "EPM21KEBeQJcZ7Z3f7Ag"},
    }


def test_extract_portproxy_links():
    links = extract_portproxy_links([_portproxy_event()], victim_ip="10.10.20.11")

    assert len(links) == 1
    link = links[0]
    assert link["listen_port"] == 2222
    assert link["connect_address"] == "10.10.20.11"
    assert link["connect_port"] == 22
    assert link["pivot_host"] == "10.10.40.10"
    assert link["victim_match"] is True
    assert link["technique_id"] == "T1090"


def test_client_searches_portproxy_commands(monkeypatch):
    client = WazuhLiveClient({
        "indexer_url": "https://test.invalid", "indexer_user": "t", "indexer_password": "t",
        "api_url": "https://test.invalid", "api_user": "t", "api_password": "t",
    })
    captured = {}

    def fake(query, index_pattern=None):
        captured["query"] = query
        return []

    monkeypatch.setattr(client, "_query_indexer", fake)
    client.search_portproxy_events()

    assert "portproxy" in str(captured["query"]).lower()


def test_correlation_node_adds_portproxy_links(tmp_path, monkeypatch):
    from orchestrator import nodes

    class FakeClient:
        def discover_sources(self, scope):
            return {"status": "completed", "sources": []}

        def __init__(self, *args, **kwargs):
            self.cfg = {'index_pattern': 'wazuh-alerts-*,wazuh-archives-*'}

        def search_portproxy_events(self, time_range=None, size=200):
            return [_portproxy_event()]

    monkeypatch.setattr("orchestrator.wazuh_api_client.WazuhLiveClient", FakeClient)

    result = nodes.correlation_node({
        "mode": "wazuh_live",
        "output_dir": str(tmp_path),
        "victim_ip": "10.10.20.11",
        "wazuh_search": {"time_range": {"gte": "2026-11-13T00:00:00Z", "lte": "2026-11-13T10:00:00Z"}},
        "evidence_assessment": {
            "lineage": [], "connections": [], "auth_chains": [], "scan_patterns": [],
        },
    })

    links = result["correlation_results"]["portproxy_links"]
    assert len(links) == 1
    assert links[0]["listen_port"] == 2222
    assert result["pivot_manifest"]["portproxy_links"][0]["connect_port"] == 22
