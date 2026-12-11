"""Long explicit investigations retain bounded transports and honest coverage."""
from datetime import datetime, timedelta
from unittest.mock import Mock, patch

import pytest

from orchestrator.wazuh_api_client import WazuhLiveClient, WazuhQueryError

START, END = '2026-10-29T17:00:00Z', '2026-12-11T02:13:15Z'


def client(**cfg):
    value = WazuhLiveClient({'indexer_url': 'https://indexer.invalid:9200', **cfg})
    value.enable_partitioned_scope()
    return value


def response(identifier=None):
    hits = [] if identifier is None else [{'_id': str(identifier), '_index': 'alerts', '_source': {'timestamp': '2026-11-13T00:00:00Z', 'full_log': str(identifier)}}]
    return Mock(status_code=200, json=lambda: {'_shards': {'total': 1, 'failed': 0}, 'hits': {'total': {'value': len(hits)}, 'hits': hits}})


def bounds(body):
    return body['query']['bool']['filter'][0]['range']['timestamp']


def test_all_disjoint_windows_are_audited_without_losing_source_refs(tmp_path):
    value = client()
    value.audit_directory = str(tmp_path)
    calls = []
    def post(*args, **kwargs):
        calls.append(kwargs['json'])
        return response(len(calls))
    with patch('orchestrator.wazuh_api_client.requests.post', side_effect=post):
        rows = value.search_alerts_by_time_window(START, END, min_level=0)
    assert len(rows) == 4 and len(calls) == 4
    ordered = sorted((bounds(body) for body in calls), key=lambda b: b['gte'])
    assert datetime.fromisoformat(ordered[0]['gte']) == datetime.fromisoformat(START.replace('Z', '+00:00'))
    assert datetime.fromisoformat(ordered[-1]['lte']) == datetime.fromisoformat(END.replace('Z', '+00:00'))
    for i, span in enumerate(ordered):
        end = span.get('lt') or span['lte']
        assert datetime.fromisoformat(end) - datetime.fromisoformat(span['gte']) <= timedelta(days=14)
        if i < len(ordered)-1:
            assert span['lt'] == ordered[i+1]['gte']
    assert len(value.last_query['evidence_refs']) == 4
    assert value.last_query['windows_completed'] == 4
    assert value.last_query['total_candidates_exact'] is True
    from orchestrator.case_store import execution_metadata
    metadata = execution_metadata(next(tmp_path.glob('query_execution_*.json')))
    assert len(metadata['search_windows']) == 4
    assert metadata['search_windows'][0]['time_ranges'][0]['gte'] == bounds(calls[0])['gte']


def test_global_cap_marks_unvisited_windows_and_partial_results():
    value = client(max_events=2)
    with patch('orchestrator.wazuh_api_client.requests.post', side_effect=[response(1), response(2)]) as post:
        assert len(value.search_alerts_by_time_window(START, END, min_level=0)) == 2
    assert post.call_count == 2
    assert value.last_query['window_count'] == 4 and value.last_query['windows_completed'] == 2
    assert value.last_query['partial'] and value.last_query['truncated']
    assert value.last_query['total_candidates_exact'] is False


def test_failed_later_window_preserves_prior_evidence():
    value = client()
    with patch('orchestrator.wazuh_api_client.requests.post', side_effect=[response(1), RuntimeError('offline')]):
        with pytest.raises(WazuhQueryError):
            value.search_alerts_by_time_window(START, END, min_level=0)
    assert value.last_query['status'] == 'error' and value.last_query['partial']
    assert len(value.last_query['results']) == 1


def test_aggregate_counts_are_not_incorrectly_merged_and_negative_filters_stay_intact():
    value = client()
    query = {'size': 0, 'query': {'bool': {'filter': [{'range': {'timestamp': value._time_range({'gte': START, 'lte': END})}}]}}, 'aggs': {'hosts': {'terms': {'field': 'agent.id'}}}}
    assert value._physical_queries(query) == [query]
    del query['aggs']
    query['size'] = 100
    excluded = {'range': {'timestamp': {'gte': '2026-01-01T00:00:00Z', 'lte': '2027-01-01T00:00:00Z'}}}
    query['query']['bool']['must_not'] = [excluded]
    pieces = value._physical_queries(query)
    assert len(pieces) == 4
    assert all(piece['query']['bool']['must_not'] == [excluded] for piece in pieces)
