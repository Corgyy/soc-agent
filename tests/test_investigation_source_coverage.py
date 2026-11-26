from pathlib import Path
import json
from orchestrator import nodes, wazuh_api_client
from orchestrator.evidence import normalize_event


def event(identifier, **data):
    return normalize_event({'_index': 'wazuh-archives-test', '_id': identifier,
                            '_source': {'timestamp': '2026-11-01T00:01:00Z',
                                        'agent': {'id': '007', 'ip': '192.0.2.8'}, 'data': data}})


def test_empty_alerts_use_raw_seed_inside_exact_range(monkeypatch, tmp_path):
    client = wazuh_api_client.WazuhLiveClient()
    calls = []
    raw = event('raw', srcip='198.51.100.5', dstip='192.0.2.8')
    monkeypatch.setattr(wazuh_api_client, 'WazuhLiveClient', lambda: client)
    monkeypatch.setattr(client, 'search_alerts_by_time_window', lambda *a, **k: [])
    def fallback(ioc, time_range):
        calls.append((ioc, time_range))
        return [raw]
    monkeypatch.setattr(client, 'search_network_events', fallback)
    monkeypatch.setattr(nodes, 'run_alert_triage', lambda **k: {'matched_records_count': 1, 'timeline': {}})
    monkeypatch.setattr(nodes, 'generate_initial_hypothesis_with_llm', lambda **k: {})
    state = nodes.triage_node({'ioc': '198.51.100.5', 'mode': 'wazuh_live', 'output_dir': str(tmp_path),
                              'start_time': '2026-11-01T00:00:00Z', 'end_time': '2026-11-01T01:00:00Z'})
    assert calls == [('198.51.100.5', {'gte': '2026-11-01T00:00:00Z', 'lte': '2026-11-01T01:00:00Z'})]
    assert state['wazuh_search']['seed_source'] == 'raw_fallback'
    assert state['evidence_assessment']['event_count'] == 1


def test_network_queries_even_when_endpoint_seed_cache_is_present(monkeypatch, tmp_path):
    seed = event('seed', Image='cmd.exe', CommandLine='whoami')
    network = event('flow', srcip='198.51.100.5', dstip='192.0.2.8', dstport='443')
    cache = tmp_path / 'live_case_evidence.json'
    cache.write_text(json.dumps([seed]))
    client = wazuh_api_client.WazuhLiveClient()
    calls = []
    monkeypatch.setattr(wazuh_api_client, 'WazuhLiveClient', lambda: client)
    monkeypatch.setattr(client, 'search_network_events', lambda *a, **k: calls.append(k) or [network])
    monkeypatch.setattr(client, 'search_portproxy_events', lambda **k: [])
    monkeypatch.setattr(client, 'discover_sources', lambda scope: {'status':'completed','sources':[]})
    monkeypatch.setattr(nodes, 'run_network_analyzer', lambda **k: {})
    state = {'ioc': '198.51.100.5', 'attacker_ip': '198.51.100.5', 'mode': 'wazuh_live',
             'output_dir': str(tmp_path), 'wazuh_case_file': str(cache),
             'wazuh_search': {'time_range': {'gte': '2026-11-01T00:00:00Z', 'lte': '2026-11-01T01:00:00Z'}}}
    nodes.network_node(state)
    assert calls[0]['time_range'] == state['wazuh_search']['time_range']
    merged = nodes.correlation_node(state)
    assert merged['evidence_assessment']['event_count'] == 2
    saved = json.loads(cache.read_text())
    assert {e['_evidence']['id'] for e in saved} == {'seed', 'flow'}
