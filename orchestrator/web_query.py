"""Paged read-only query engine over the existing Wazuh client configuration.

Indexer scroll snapshots preserve source index/document identity. Long ranges
are partitioned into half-open windows of at most 14 days, not widened searches.
No arbitrary DSL, scripts or background job engine are accepted from the Web.
"""
import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone
from uuid import uuid4
import requests
from orchestrator.evidence import normalize_event, assess_evidence
from orchestrator.wazuh_api_client import WazuhLiveClient, WazuhQueryError
from orchestrator.wazuh_query_generator import build_wazuh_query, SCHEMA_DICT

INDEXES = {'alerts': 'wazuh-alerts-*', 'archives': 'wazuh-archives-*', 'all': 'wazuh-alerts-*,wazuh-archives-*'}
FILTERS = {
    'source_ip': ['data.srcip', 'data.SourceIp', 'data.win.eventdata.sourceIp', 'source.ip'],
    'destination_ip': ['data.dstip', 'data.DestinationIp', 'data.win.eventdata.destinationIp', 'destination.ip'],
    'host': ['agent.name', 'predecoder.hostname', 'agent.ip'], 'agent': ['agent.id', 'agent.name'],
    'rule_id': ['rule.id'], 'event_type': ['data.event_type', 'event.category', 'data.win.system.eventID'],
    'source': ['event.dataset', 'event.module', 'decoder.name'], 'rule_group': ['rule.groups'],
    'program': ['predecoder.program_name', 'decoder.name'],
}
GROUPS = {'index': '_index', 'source_ip': 'data.srcip', 'destination_ip': 'data.dstip', 'host': 'agent.name', 'rule': 'rule.id', 'source': 'event.dataset'}


def pack(value):
    return base64.urlsafe_b64encode(json.dumps(value, separators=(',', ':')).encode()).decode()


def unpack(value):
    try:
        return json.loads(base64.urlsafe_b64decode(value))
    except Exception:
        raise ValueError('Invalid cursor; restart this query') from None


def indexer(client, path, body, method='POST'):
    if '/_search' in path and '/_search/scroll' not in path and isinstance(body, dict):
        client._apply_replay_filter(body)
    response = requests.request(method, client.indexer_url + path, auth=client.indexer_auth,
        verify=client.verify_ssl, timeout=client.timeout, json=body)
    if response.status_code != 200:
        raise WazuhQueryError(f'Indexer HTTP {response.status_code}')
    value = response.json()
    if value.get('timed_out') or value.get('_shards', {}).get('failed', 0):
        raise WazuhQueryError('Indexer returned partial shards/time-out; retry with a narrower scope')
    return value


def compile_scope(body):
    source = body.get('source') or ('alerts' if body.get('operation', 'alerts') == 'alerts' else 'all')
    if source not in INDEXES:
        raise ValueError('Unknown data source')
    entity, params = body.get('entityType', 'network'), body.get('params') or {}
    if entity not in SCHEMA_DICT or not isinstance(params, dict) or any(k not in SCHEMA_DICT[entity] for k in params):
        raise ValueError('Unknown structured query field')
    if any(not isinstance(v, (str, int, float, bool)) or len(str(v)) > 256 for v in params.values()):
        raise ValueError('Query parameter must be a scalar, at most 256 characters')
    dsl = build_wazuh_query(entity, params, limit=1)
    clauses = dsl['query'].get('bool', {}).get('filter', [])
    common = body.get('filters') or {}
    if not isinstance(common, dict) or any(k not in FILTERS for k in common):
        raise ValueError('Unsupported advanced filter')
    for key, value in common.items():
        if value is None or value == '':
            continue
        if not isinstance(value, (str, int)) or len(str(value)) > 256:
            raise ValueError('Invalid filter value')
        clauses.append({'bool': {'should': [{'match_phrase': {field: str(value)}} for field in FILTERS[key]], 'minimum_should_match': 1}})
    level = int(body.get('minLevel', 0))
    if not 0 <= level <= 16:
        raise ValueError('Minimum rule level must be 0–16')
    if level:
        clauses.append({'range': {'rule.level': {'gte': level}}})
    if body.get('search'):
        text = str(body['search'])[:512]
        clauses.append({'multi_match': {'query': text, 'type': 'phrase', 'fields': ['full_log', 'rule.description', 'agent.name', 'data.win.eventdata.commandLine']}})
    return INDEXES[source], clauses


def total(payload):
    count = payload.get('hits', {}).get('total', {})
    return count.get('value', 0) if isinstance(count, dict) else count


def summary(body):
    client = WazuhLiveClient({'timeout': 10})
    indexes, filters = compile_scope(body)
    available = indexer(client, f'/{indexes}/_search?ignore_unavailable=true', {
        'size': 0, 'track_total_hits': True, 'aggs': {'first': {'min': {'field': 'timestamp'}}, 'last': {'max': {'field': 'timestamp'}}}})
    first, last = available.get('aggregations', {}).get('first', {}).get('value_as_string'), available.get('aggregations', {}).get('last', {}).get('value_as_string')
    if body.get('range') == 'all' or (not body.get('start') and body.get('range') != 'custom'):
        start, end = first, last
    else:
        start, end = body.get('start'), body.get('end')
    if not start or not end:
        return {'totalAvailable': total(available), 'totalMatching': 0, 'first': first, 'last': last, 'start': None, 'end': None, 'groups': [], 'exact': True, 'checkedAt': datetime.now(timezone.utc).isoformat()}
    begin = datetime.fromisoformat(start.replace('Z', '+00:00'))
    finish = datetime.fromisoformat(end.replace('Z', '+00:00'))
    if begin.tzinfo is None or finish.tzinfo is None or finish < begin:
        raise ValueError('Time range requires offsets and start <= end')
    filters = filters + [{'range': {'timestamp': {'gte': begin.isoformat(), 'lte': finish.isoformat()}}}]
    aggs = {'first': {'min': {'field': 'timestamp'}}, 'last': {'max': {'field': 'timestamp'}}}
    group = body.get('groupBy')
    if group and group not in GROUPS:
        raise ValueError('Unsupported aggregation dimension')
    if group:
        composite = {'size': 100, 'sources': [{'value': {'terms': {'field': GROUPS[group], 'missing_bucket': True}}}]}
        if body.get('groupCursor'):
            composite['after'] = unpack(body['groupCursor'])
        aggs['groups'] = {'composite': composite}
    response = indexer(client, f'/{indexes}/_search?ignore_unavailable=true', {'size': 0, 'track_total_hits': True, 'query': {'bool': {'filter': filters}}, 'aggs': aggs})
    grouped = response.get('aggregations', {}).get('groups', {})
    return {'totalAvailable': total(available), 'totalMatching': total(response), 'exact': True,
        'first': first, 'last': last, 'start': begin.isoformat(), 'end': finish.isoformat(),
        'matchingFirst': response.get('aggregations', {}).get('first', {}).get('value_as_string'),
        'matchingLast': response.get('aggregations', {}).get('last', {}).get('value_as_string'),
        'groups': [{'value': b['key']['value'], 'count': b['doc_count']} for b in grouped.get('buckets', [])],
        'groupCursor': pack(grouped['after_key']) if grouped.get('after_key') and len(grouped.get('buckets', [])) == 100 else None,
        'groupCount': len(grouped.get('buckets', [])), 'groupsComplete': len(grouped.get('buckets', [])) < 100,
        'groupCoverage': f'{GROUPS[group]} only; missing values are an explicit null bucket. Source aliases are not silently combined.' if group else 'No grouping requested.',
        'checkedAt': datetime.now(timezone.utc).isoformat()}


def windows(start, end):
    current = datetime.fromisoformat(start.replace('Z', '+00:00'))
    finish = datetime.fromisoformat(end.replace('Z', '+00:00'))
    result = []
    if current == finish:
        return [(current.isoformat(), finish.isoformat(), True)]
    while current < finish:
        until = min(current + timedelta(days=14), finish)
        result.append((current.isoformat(), until.isoformat(), until == finish))
        current = until
    return result


def page(body):
    size = int(body.get('limit', 100))
    if not 1 <= size <= 500:
        raise ValueError('Batch size must be 1–500; use the next cursor for remaining records')
    client = WazuhLiveClient({'timeout': 10})
    indexes, filters = compile_scope(body)
    spec = {k: v for k, v in body.items() if k not in ('cursor', 'limit', 'question', 'groupCursor')}
    fingerprint = hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()
    cursor = unpack(body['cursor']) if body.get('cursor') else None
    if cursor and cursor.get('scope') != fingerprint:
        raise ValueError('Cursor belongs to a different query scope')
    stats = cursor['stats'] if cursor else summary(body)
    if not stats.get('start') or stats['totalMatching'] == 0:
        return {'id': str(uuid4()), 'mode': 'live', 'snapshotType': 'retrieval', 'events': [], 'assessment': {}, 'coverage': {**stats, 'loaded': 0, 'displayed': 0, 'complete': True, 'partial': False}, 'querySpec': spec, 'nextCursor': None}
    spans = windows(stats['start'], stats['end'])
    part = cursor.get('part', 0) if cursor else 0
    scroll = cursor.get('scroll') if cursor else None
    loaded = cursor.get('loaded', 0) if cursor else 0
    hits, trace = [], []
    # One backend batch per request; an empty time segment returns a continuation,
    # rather than forcing the event loop to scan years in one request.
    start, end, inclusive = spans[part]
    if scroll:
        response = indexer(client, '/_search/scroll', {'scroll': '5m', 'scroll_id': scroll})
    else:
        bounds = {'gte': start, 'lte' if inclusive else 'lt': end}
        client._time_range({'gte': start, 'lte': end}) if start != end else None
        dsl = {'size': size, 'track_total_hits': True, 'sort': ['_doc'], 'query': {'bool': {'filter': filters + [{'range': {'timestamp': bounds}}]}}}
        response = indexer(client, f'/{indexes}/_search?scroll=5m&ignore_unavailable=true', dsl)
        trace.append({'operation': 'scroll-search', 'index_pattern': indexes, 'query': dsl, 'window': part + 1})
    hits = response.get('hits', {}).get('hits', [])
    scroll = response.get('_scroll_id', scroll)
    loaded += len(hits)
    if not hits:
        if scroll:
            try:
                indexer(client, '/_search/scroll', {'scroll_id': [scroll]}, 'DELETE')
            except Exception:
                pass
        part += 1
        scroll = None
    complete = part >= len(spans)
    if complete and scroll:
        try:
            indexer(client, '/_search/scroll', {'scroll_id': [scroll]}, 'DELETE')
        except Exception:
            pass
    next_cursor = None if complete else pack({'scope': fingerprint, 'stats': stats, 'part': part, 'scroll': scroll, 'loaded': loaded})
    events = [normalize_event(h) for h in hits]
    return {'id': str(uuid4()), 'mode': 'live', 'snapshotType': 'retrieval', 'events': events,
        'assessment': assess_evidence(events), 'queries': trace, 'querySpec': spec,
        'coverage': {**stats, 'loaded': loaded, 'batchLoaded': len(events), 'complete': complete, 'partial': not complete,
                     'windowCount': len(spans), 'window': min(part + 1, len(spans)), 'countSnapshotAt': stats.get('checkedAt'), 'identity': '_index + _id (source documents; alerts/archive copies remain distinct)'},
        'nextCursor': next_cursor, 'limitations': ['Count aggregation is a point-in-time measurement. Each 14-day segment uses its own scroll snapshot; concurrent ingestion/retention can change cross-segment coverage. Assessment applies to loaded records only; exact counts use Indexer aggregation. Scroll cursor expires after five idle minutes; rerun if expired.']}


def export_rows(spec):
    body = {**spec, 'limit': 500}
    count = 0
    try:
        while True:
            result = page(body)
            if count == 0:
                yield json.dumps({'_scope': result.get('coverage'), 'query': spec}) + '\n'
            for event in result['events']:
                yield json.dumps(event, ensure_ascii=False) + '\n'
                count += 1
            if not result.get('nextCursor'):
                yield json.dumps({'_export': {'records': count, 'complete': True, 'scope': 'all matching source documents'}}) + '\n'
                break
            body['cursor'] = result['nextCursor']
    except Exception as exc:
        yield json.dumps({'_export': {'records': count, 'complete': False, 'error': type(exc).__name__, 'reason': 'Partial export; source cursor may have expired or service changed.'}}) + '\n'
