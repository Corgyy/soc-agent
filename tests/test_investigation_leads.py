import json
import pytest

@pytest.fixture(autouse=True)
def no_live_discovery(monkeypatch):
    monkeypatch.setattr(wazuh_api_client.WazuhLiveClient, "discover_sources", lambda self, scope: {"status":"completed", "sources":[]})

from orchestrator import nodes, llm, wazuh_api_client
from orchestrator.evidence import assess_evidence, normalize_event


def seed():
    return normalize_event({'_index': 'wazuh-archives-test', '_id': 'seed',
        '_source': {'timestamp': '2026-11-01T00:01:00Z', 'data': {'srcip': '192.0.2.1'}}})


def test_model_selects_more_than_four_leads_without_new_query_cap(monkeypatch, tmp_path):
    client = wazuh_api_client.WazuhLiveClient()
    monkeypatch.setattr(wazuh_api_client, 'WazuhLiveClient', lambda: client)
    plans, searches = [], []
    def model(context):
        plans.append(context)
        number = len(plans)
        lead = {'id': 'lead-peer', 'description': 'Clarify observed peer', 'status': 'open',
                'evidence_refs': [{'index': 'wazuh-archives-test', 'id': 'seed'}]}
        return {'leads': [lead], 'findings': [], 'next_query': {
            'query': {'query': {'term': {'agent.id': str(number)}}},
            'purpose': 'Clarify source evidence', 'lead_id': 'lead-peer'} if number <= 7 else None,
            'stop_reason': 'No useful remaining evidence in this source'}
    monkeypatch.setattr(llm, 'generate_investigation_followup', model)
    def search(body, index_pattern=None):
        searches.append(body)
        client.last_query = {'query_id': f'query-{len(searches)}', 'query': body, 'results': [], 'status': 'completed'}
        (tmp_path / f'query_execution_{len(searches)}.json').write_text(json.dumps(client.last_query))
        return []
    monkeypatch.setattr(client, '_query_indexer', search)
    records = [seed()]
    state = {'output_dir': str(tmp_path), 'ioc': '192.0.2.1', 'investigation_budget': 4,
             'wazuh_search': {'time_range': {'gte': '2026-11-01T00:00:00Z', 'lte': '2026-11-01T01:00:00Z'}}}
    initial_assessment = assess_evidence(records)
    monkeypatch.setattr(nodes, 'assess_evidence', lambda *args: (_ for _ in ()).throw(AssertionError('Empty results must not re-assess unchanged records')))
    _, _, leads, _ = nodes._investigate_evidence_leads(state, records, initial_assessment)
    assert len(searches) == 7
    assert len(plans[-1]['executions']) == 7
    assert leads[0]['status'] == 'unresolved'
    assert 'No useful remaining' in leads[0]['resolution_reason']
    assert searches[0]['query']['bool']['filter'][0]['range']['timestamp']['gte'].startswith('2026-11-01')
    saved = json.loads((tmp_path / 'investigation_leads.json').read_text())
    assert saved['stop_reason']


def test_query_error_is_returned_to_model_and_evidence_refs_are_real(monkeypatch, tmp_path):
    client = wazuh_api_client.WazuhLiveClient()
    monkeypatch.setattr(wazuh_api_client, 'WazuhLiveClient', lambda: client)
    contexts = []
    def model(context):
        contexts.append(context)
        return {'leads': [], 'findings': [
            {'kind': 'observed_peer', 'detail': 'Source observation', 'evidence_refs': [{'index': 'wazuh-archives-test', 'id': 'seed'}]},
            {'kind': 'invented', 'detail': 'Absent record', 'evidence_refs': [{'index': 'missing', 'id': 'absent'}]}],
            'next_query': {'query': {'query': {'match_all': {}}}} if len(contexts) == 1 else None}
    monkeypatch.setattr(llm, 'generate_investigation_followup', model)
    def search(*a, **k):
        client.last_query = {'query_id': 'actual-failed-query', 'status': 'error', 'results': []}
        raise wazuh_api_client.WazuhQueryError('unavailable')
    monkeypatch.setattr(client, '_query_indexer', search)
    records = [seed()]
    _, _, _, findings = nodes._investigate_evidence_leads({'output_dir': str(tmp_path)}, records, assess_evidence(records))
    assert contexts[-1]['last_outcome']['status'] == 'error'
    assert contexts[-1]['last_outcome']['query_id'] == 'actual-failed-query'
    assert [f['kind'] for f in findings] == ['observed_peer']


def test_malformed_json_returns_to_same_planner_instead_of_abandoning_queue(monkeypatch, tmp_path):
    contexts = []
    def model(context):
        contexts.append(context)
        if len(contexts) == 1:
            raise json.JSONDecodeError('Expecting value', 'bad response', 0)
        return {'leads': [], 'findings': [], 'next_query': None, 'stop_reason': 'No useful query remains'}
    monkeypatch.setattr(llm, 'generate_investigation_followup', model)
    records = [seed()]
    nodes._investigate_evidence_leads({'output_dir': str(tmp_path)}, records, assess_evidence(records))
    assert contexts[-1]['last_outcome']['status'] == 'planner_response_error'
    assert json.loads((tmp_path / 'investigation_leads.json').read_text())['stop_reason'] == 'No useful query remains'
