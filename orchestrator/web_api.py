"""Local Web adapters for existing retrieval, assessment, reports and LangGraph.

No Case Store, job engine, arbitrary query execution or credential output.
"""
import asyncio
import base64
import json
import logging
import os
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

import httpx
from starlette.applications import Starlette
from starlette.responses import JSONResponse, StreamingResponse, FileResponse
from starlette.routing import Route
from orchestrator import case_qa, case_store, conversation_store
from orchestrator.web_listing_cache import listing, invalidate as invalidate_listing
from orchestrator.evidence import assess_evidence, matches_ioc, source_provenance
from orchestrator.wazuh_api_client import WazuhLiveClient
from orchestrator.wazuh_query_generator import build_wazuh_query, SCHEMA_DICT
from orchestrator.schemas import validate_case_input
from orchestrator.observability import is_langsmith_enabled, remote_trace_status

logger = logging.getLogger(__name__)

REPORTS = Path('reports').resolve()
_cache = None
_cache_time = 0
_lock = asyncio.Lock()


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def public(value):
    if isinstance(value, dict):
        return {k: ('[redacted]' if re.search(r'password|passwd|secret|api.?key|authorization|access.?token|refresh.?token|system_prompt|raw_prompt|private_reasoning|chain_of_thought', str(k), re.I) else public(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [public(v) for v in value]
    return value


def safe_file(path):
    path = Path(path).resolve()
    if not path.is_relative_to(REPORTS):
        raise ValueError('Report path outside reports directory')
    return path


def read_json(path, fallback=None):
    path = safe_file(path)
    if not path.is_file():
        return fallback
    return json.loads(path.read_text(encoding='utf-8'))


def artifact_id(path):
    return base64.urlsafe_b64encode(str(path.relative_to(REPORTS)).encode()).decode().rstrip('=')


def artifact_path(identifier):
    return safe_file(REPORTS / base64.urlsafe_b64decode(identifier + '=' * (-len(identifier) % 4)).decode())


async def graph_api(path, method='GET', payload=None):
    async with httpx.AsyncClient(timeout=15) as client:
        response = await client.request(method, 'http://127.0.0.1:2024' + path, json=payload)
        response.raise_for_status()
        return response.json()


def probe_sources():
    client = WazuhLiveClient({'timeout': 4})
    connection = client.check_connection()
    agents, error = [], None
    if connection.get('manager') and client._jwt_token:
        import requests
        try:
            response = requests.get(client.api_url + '/agents', params={'limit': 100},
                headers={'Authorization': 'Bearer ' + client._jwt_token}, verify=client.verify_ssl, timeout=4)
            response.raise_for_status()
            agents = [{k: a.get(k) for k in ('id', 'name', 'ip', 'status', 'lastKeepAlive', 'os')} for a in response.json().get('data', {}).get('affected_items', [])]
        except Exception as exc:
            error = type(exc).__name__
    return {'indexer': bool(connection.get('indexer')), 'manager': bool(connection.get('manager')), 'agents': agents, 'agent_error': error}


async def capabilities(request):
    global _cache, _cache_time
    async with _lock:
        if _cache is None or time.monotonic() - _cache_time > 30:
            try:
                sources = await asyncio.to_thread(probe_sources)
            except Exception as exc:
                sources = {'indexer': False, 'manager': False, 'agents': [], 'error': type(exc).__name__}
            available = False
            try:
                available = bool(await graph_api('/assistants/search', 'POST', {'graph_id': 'investigation_orchestrator', 'limit': 1}))
            except Exception:
                pass
            checked = utcnow()
            def cap(id, name, ready, operations, source, reason=None):
                return {'id': id, 'name': name, 'available': ready, 'operations': operations, 'source': source, 'version': '1', 'checkedAt': checked, 'reason': reason}
            _cache = {'checkedAt': checked, 'capabilities': [
                cap('wazuh', 'Wazuh Indexer', sources['indexer'], ['alerts', 'events', 'structured-query'], 'WazuhLiveClient', None if sources['indexer'] else 'Indexer check failed'),
                cap('agents', 'Wazuh agents', sources['manager'] and not sources.get('agent_error'), ['list'], 'Wazuh Manager /agents', sources.get('agent_error')),
                cap('query', 'Structured Query', sources['indexer'], list(SCHEMA_DICT), 'build_wazuh_query + WazuhLiveClient'),
                cap('query-agent', 'Case Store Query Agent', REPORTS.is_dir(), ['global-case-qa', 'case-qa'], 'Existing Case Store reader + configured LLM; retrieval fallback when inference unavailable', 'Provider inference is verified only when a question is submitted'),
                cap('langsmith', 'LangSmith tracing configuration', is_langsmith_enabled(), ['trace-linkage'], 'Existing tracing integration', 'Configuration only; remote synchronization not probed' if is_langsmith_enabled() else 'Tracing disabled or key unavailable'),
                cap('investigation', 'Investigation Agent', available, ['ioc', 'time-window', 'start', 'history', 'cancel'], 'investigation_orchestrator / LangGraph'),
                cap('artifacts', 'Saved investigation artifacts', REPORTS.is_dir(), ['list', 'read'], 'reports/*/html_report_context.json'),
                cap('assessment', 'Evidence / MITRE / relationships', True, ['assess'], 'orchestrator.evidence.assess_evidence'),
                cap('case-store', 'Persistent Case Store', REPORTS.is_dir(), ['list', 'get', 'update', 'ask', 'query-plan'], 'reports/*/case.json + artifacts', 'Read-only Q&A; no automatic SIEM query'),
                cap('review', 'Persistent analyst review', False, [], 'No write contract found', 'Live notes remain session-only')],
                'sources': sources, 'model': {'provider': 'DeepSeek' if os.getenv('DEEPSEEK_API_KEY') else 'OpenAI-compatible' if os.getenv('OPENAI_API_KEY') else 'unconfigured', 'model': os.getenv('DEEPSEEK_MODEL', 'deepseek-chat') if os.getenv('DEEPSEEK_API_KEY') else os.getenv('OPENAI_MODEL_NAME', 'gpt-4o-mini') if os.getenv('OPENAI_API_KEY') else None,
                    'configured': bool(os.getenv('DEEPSEEK_API_KEY') or os.getenv('OPENAI_API_KEY')), 'status': 'configuration only; inference not probed'}, 'querySchema': SCHEMA_DICT}
            _cache_time = time.monotonic()
    return JSONResponse(public(_cache))


def retrieve(body):
    limit = int(body.get('limit', 100))
    if not 1 <= limit <= 200:
        raise ValueError('Limit must be 1–200')
    client = WazuhLiveClient({'max_events': limit, 'timeout': 5})
    if body.get('operation') == 'document':
        ref = body.get('reference') or {}
        index, identifier = str(ref.get('index') or ''), str(ref.get('id') or '')
        if not re.fullmatch(r'wazuh-(?:alerts|archives)-[A-Za-z0-9_.-]+', index) or not identifier or len(identifier) > 512:
            raise ValueError('A concrete Wazuh source index/document reference is required')
        events = client._query_indexer({'size': 1, 'query': {'ids': {'values': [identifier]}}}, index_pattern=index)
        return {'id': str(uuid4()), 'mode': 'live', 'snapshotType': 'retrieval', 'createdAt': utcnow(), 'events': events,
                'assessment': {}, 'queries': client.query_audit, 'limitations': ['Exact referenced document read; no historical run state is changed.']}
    window = client._time_range({'gte': body.get('start') or (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(), 'lte': body.get('end') or utcnow()})
    operation = body.get('operation', 'alerts')
    if operation == 'alerts':
        minimum = int(body.get('minLevel', 0))
        if not 0 <= minimum <= 16:
            raise ValueError('Alert level must be 0–16')
        events = client.search_alerts_by_time_window(window['gte'], window['lte'], min_level=minimum, size=limit)
    elif operation in ('events', 'structured'):
        entity, params = body.get('entityType', 'network'), body.get('params') or {}
        if entity not in SCHEMA_DICT or not isinstance(params, dict) or any(k not in SCHEMA_DICT[entity] for k in params):
            raise ValueError('Unknown structured query field; use querySchema')
        if any(not isinstance(v, (str, int, float, bool)) or len(str(v)) > 256 for v in params.values()):
            raise ValueError('Query values must be scalar and at most 256 characters')
        query = build_wazuh_query(entity, params, limit=limit)
        clauses = query['query'].get('bool', {}).get('filter', [])
        clauses.append({'range': {'timestamp': window}})
        query['query'] = {'bool': {'filter': clauses}}
        events = client._query_indexer(query)
        if body.get('ioc'):
            events = [e for e in events if matches_ioc(e, str(body['ioc'])[:256])]
    else:
        raise ValueError('Operations: alerts, events, structured')
    return {'id': str(uuid4()), 'mode': 'live', 'snapshotType': 'retrieval', 'createdAt': utcnow(), 'events': events,
            'assessment': assess_evidence(events), 'queries': client.query_audit, 'window': window,
            'limitations': ['Bounded retrieval, not a natural-language AI answer. Results may be truncated; inspect query activity.']}


async def query(request):
    try:
        started = time.monotonic()
        result = await asyncio.wait_for(asyncio.to_thread(retrieve, await request.json()), timeout=25)
        result['durationMs'] = round((time.monotonic() - started) * 1000)
        return JSONResponse(public(result))
    except (ValueError, TypeError) as exc:
        return JSONResponse({'error': str(exc)}, status_code=400)
    except Exception as exc:
        return JSONResponse({'error': 'Wazuh retrieval unavailable', 'reason': type(exc).__name__}, status_code=503)


def artifacts_sync(request):
    records = []
    paths = sorted(REPORTS.rglob('html_report_context.json'), key=lambda p: p.stat().st_mtime, reverse=True) if REPORTS.is_dir() else []
    for path in paths:
        try:
            state = read_json(path, {})
            records.append({'id': artifact_id(path.parent), 'title': path.parent.name, 'ioc': state.get('ioc'), 'mode': state.get('mode'), 'status': state.get('status'),
                'updatedAt': datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(), 'findingCount': len((state.get('evidence_assessment') or {}).get('findings', []))})
        except (ValueError, OSError):
            continue
    return JSONResponse(public({'items': records, 'kind': 'saved-report-artifacts', 'total': len(records), 'complete': True}))


def saved_snapshot(directory):
    """Shared exact-turn projection; detailed raw/query results stay paginated."""
    limitations, availability = [], {}
    def module(name, fallback):
        value, error = case_store._read_json(directory / name)
        availability[name] = 'error' if error else 'available' if value is not None else 'missing'
        if error:
            limitations.append(error + '; independent saved modules remain available.')
        return value if value is not None else fallback
    context = module('html_report_context.json', {})
    identity = module('investigation.json', {})
    standalone = module('evidence_assessment.json', None)
    assessment = standalone if isinstance(standalone, dict) else context.get('evidence_assessment') or {}
    # Do not serialize the assessment twice, nor historical embedded query results.
    allowed = ('case_id', 'thread_id', 'turn_id', 'objective', 'start_time', 'end_time',
               'ioc', 'mode', 'status', 'victim_ip', 'attacker_ip', 'initial_hypothesis',
               'attack_timeline', 'errors', 'mitre_context', 'investigation_tier',
               'verification_chain', 're_triage_reasoning')
    state = {key: context[key] for key in allowed if key in context}
    state.update({key: value for key, value in identity.items() if key in allowed})
    events, raw_count, evidence_sources = [], 0, {}
    try:
        for event in raw_events(directory / 'live_case_evidence.json'):
            raw_count += 1
            descriptor = source_provenance(event)
            for ref in event.get('_evidence_sources') or [event.get('_evidence') or {'index': event.get('_index'), 'id': event.get('_id') or event.get('id')}]:
                if ref.get('id'):
                    evidence_sources[f"{ref.get('index') or 'source'}/{ref['id']}"] = descriptor
            if len(events) < 500:
                events.append(event)
        availability['live_case_evidence.json'] = 'available' if (directory / 'live_case_evidence.json').is_file() else 'missing'
    except (OSError, ValueError, UnicodeError) as exc:
        availability['live_case_evidence.json'] = 'error'
        limitations.append('Raw evidence incomplete: ' + type(exc).__name__)
    # Modern executions own their metadata; avoid loading a second large triage copy.
    triage = {} if any(directory.glob('query_execution_*.json')) else module('triage_context.json', {})
    queries = case_store._queries(directory, triage, metadata_only=True)
    report = case_store._report(directory, context)
    from orchestrator.case_presentation import load as load_presentation
    presentation = load_presentation(directory, identity)
    return {'id': artifact_id(directory), 'artifactId': artifact_id(directory), 'mode': 'live',
        'snapshotType': 'artifact', 'dataOrigin': 'saved', 'title': case_store.display_title(identity, assessment.get('findings') or []), 'state': state,
        'runId': identity.get('run_id'), 'threadId': identity.get('thread_id'), 'identity': identity,
        'runStatus': identity.get('execution_status'), 'assessment': assessment,
        'evidenceSources': evidence_sources, 'events': events, 'queries': queries,
        'recon': module('recon_result.json', {}), 'report': report.get('markdown'),
        'availability': availability,
        'coverage': {'totalRaw': raw_count, 'loadedRaw': len(events), 'complete': raw_count <= 500 and availability.get('live_case_evidence.json') != 'error'},
        'limitations': limitations + ['Exact saved turn snapshot. Query results and raw evidence remain accessible through existing paginated readers and export.'], **presentation}


def artifact_sync(request):
    try:
        directory = artifact_path(request.path_params['identifier'])
        if not directory.is_dir() or not case_store._has_artifact(directory):
            return JSONResponse({'error': 'Artifact not found'}, status_code=404)
        return JSONResponse(public(saved_snapshot(directory)))
    except (ValueError, OSError, UnicodeError):
        return JSONResponse({'error': 'Invalid or unavailable artifact'}, status_code=400)


def _saved_session_response(directory, identifier, run_id, runs=None, runtime_error=None, scoped=None, recorded_runs=None):
    result = saved_snapshot(directory)
    result.update(id=identifier, runId=run_id, snapshotType='session', runs=runs or recorded_runs or [], execution=_execution_steps(scoped or []))
    actual = next((r for r in runs or [] if r.get('run_id') == run_id), None)
    result['savedRunStatus'] = result['runStatus']
    if actual:
        result['runtimeStatus'] = actual.get('status')
        result['runStatus'] = {'success': 'completed'}.get(actual.get('status'), actual.get('status'))
        result['dataOrigin'] = 'saved with runtime status'
    if runtime_error:
        result['limitations'].append('Runtime unavailable: ' + runtime_error + '; exact recorded saved identity is used.')
    return JSONResponse(public(result))


def _saved_runs(identifier):
    runs = []
    for directory, _, filenames in os.walk(REPORTS):
        if 'investigation.json' not in filenames:
            continue
        identity, _ = case_store._read_json(Path(directory) / 'investigation.json')
        if isinstance(identity, dict) and identity.get('thread_id') == identifier and identity.get('run_id'):
            runs.append({'run_id': identity['run_id'], 'status': identity.get('execution_status'),
                         'created_at': identity.get('created_at'), 'updated_at': identity.get('updated_at')})
    return sorted(runs, key=lambda item: item.get('created_at') or '', reverse=True)


async def sessions(request):
    try:
        # Runtime inventory is independent from the saved Case catalog.
        async def fetch():
            threads, offset = [], 0
            while True:
                batch = await graph_api('/threads/search', 'POST', {'limit': 100, 'offset': offset, 'sort_by': 'created_at', 'sort_order': 'asc', 'metadata': {'graph_id': 'investigation_orchestrator'},
                    'select': ['thread_id','status','created_at','updated_at'],
                    'extract': {'ioc':'values.ioc','result_status':'values.status','mode':'values.mode'}})
                threads.extend(batch)
                if len(batch) < 100: break
                offset += len(batch)
            return [{'thread_id': t['thread_id'], 'status': t.get('status'), 'created_at': t.get('created_at'), 'updated_at': t.get('updated_at'),
                     'values': {'ioc': (t.get('extracted') or {}).get('ioc', (t.get('values') or {}).get('ioc')),
                                'status': (t.get('extracted') or {}).get('result_status', (t.get('values') or {}).get('status')),
                                'mode': (t.get('extracted') or {}).get('mode', (t.get('values') or {}).get('mode'))}} for t in threads]
        threads = await listing(REPORTS, 'sessions', fetch, force=request.query_params.get('refresh') == '1', ttl=15)
        return JSONResponse(public({'items': [{'id': t['thread_id'], 'status': t.get('status'), 'createdAt': t.get('created_at'), 'updatedAt': t.get('updated_at'),
            'ioc': (t.get('values') or {}).get('ioc'), 'resultStatus': (t.get('values') or {}).get('status'), 'mode': (t.get('values') or {}).get('mode')} for t in threads], 'kind': 'LangGraph sessions'}))
    except Exception as exc:
        return JSONResponse({'error': 'Sessions unavailable', 'reason': type(exc).__name__}, status_code=503)


def _execution_steps(scoped):
    return [{'checkpointId': (h.get('checkpoint') or {}).get('checkpoint_id'), 'timestamp': h.get('created_at'), 'step': (h.get('metadata') or {}).get('step'),
        'next': h.get('next'), 'tasks': [{'id':t.get('id'), 'name':t.get('name'), 'error':t.get('error'), 'status':'error' if t.get('error') else 'result recorded' if t.get('result') is not None else 'scheduled', 'resultKeys':list(t.get('result', {}).keys()) if isinstance(t.get('result'),dict) else []} for t in (h.get('tasks') or [])], 'status': (h.get('values') or {}).get('status'),
        'errors': (h.get('values') or {}).get('errors')} for h in reversed(scoped)]


def _session_response(identifier, run_id, state, run, runs, scoped):
    """Project state and read saved provenance off the event loop."""
    steps = _execution_steps(scoped)
    evidence_sources = {}
    cache = state.get('wazuh_case_file')
    if cache and run_id:
        try:
            cache_path = safe_file(cache)
            identity = read_json(cache_path.parent / 'investigation.json', {}) or {}
            if identity.get('run_id') == run_id:
                for event in raw_events(cache_path):
                    for ref in event.get('_evidence_sources') or [event.get('_evidence') or {}]:
                        if ref.get('id'):
                            evidence_sources[f"{ref.get('index') or 'source'}/{ref['id']}"] = source_provenance(event)
        except (ValueError, OSError, UnicodeError):
            pass  # Old runs without a readable exact-run cache retain unknown provenance.
    allowed = ('case_id', 'thread_id', 'turn_id', 'objective', 'start_time', 'end_time', 'ioc', 'mode', 'status', 'victim_ip', 'attacker_ip', 'initial_hypothesis', 'triage_context', 'evidence_assessment', 're_triage_history',
        're_triage_reasoning', 'verification_chain', 'queries_history', 'attack_timeline', 'final_report_md', 'initial_recon', 'correlation_results', 'errors', 'mitre_context', 'investigation_tier')
    return JSONResponse(public({'id': identifier, 'runId': run_id, 'mode': 'live', 'snapshotType': 'session', 'state': {k: state.get(k) for k in allowed},
        'evidenceSources': evidence_sources, 'assessment': state.get('evidence_assessment') or {}, 'events': [], 'runs': [{k: r.get(k) for k in ('run_id', 'status', 'created_at', 'updated_at')} for r in runs],
        'execution': steps, 'queries': state.get('queries_history') or (state.get('triage_context') or {}).get('query_history') or [],
        'runStatus': run.get('status') if run else 'no runs', 'report': state.get('final_report_md'),
        'limitations': ['All accessible checkpoints are scoped to this exact run; raw directory snapshots are not merged into historical runs. Structured evidence retains document refs.']}))


async def session(request):
    try:
        identifier = str(UUID(request.path_params['identifier']))
        requested = request.query_params.get('run_id')
        saved = await asyncio.to_thread(case_store.recorded_run_directory, identifier, requested, REPORTS) if requested else None
        if saved and request.query_params.get('include_execution') != '1':
            identity = await asyncio.to_thread(read_json, saved / 'investigation.json', {})
            if (identity or {}).get('execution_status') in ('completed', 'failed', 'error', 'interrupted', 'cancelled', 'canceled'):
                def recorded():
                    return _saved_session_response(saved, identifier, requested, recorded_runs=_saved_runs(identifier))
                return await asyncio.to_thread(recorded)
        runs, offset = [], 0
        while True:
            try:
                batch = await graph_api(f'/threads/{identifier}/runs?limit=100&offset={offset}')
            except Exception as exc:
                if saved:
                    return await asyncio.to_thread(_saved_session_response, saved, identifier, requested, None, type(exc).__name__)
                raise
            runs.extend(batch)
            if len(batch) < 100:
                break
            offset += len(batch)
        requested = request.query_params.get('run_id')
        run = next((r for r in runs if r['run_id'] == requested), None) if requested else (runs[0] if runs else None)
        if requested and not run and not saved:
            return JSONResponse({'error': 'Run not found in session'}, status_code=404)
        run_id = run['run_id'] if run else requested
        if not saved and run_id:
            saved = await asyncio.to_thread(case_store.recorded_run_directory, identifier, run_id, REPORTS)
        if saved and request.query_params.get('include_execution') != '1':
            return await asyncio.to_thread(_saved_session_response, saved, identifier, run_id, runs)
        history, before = [], None
        while run_id:
            payload = {'limit': 100, 'metadata': {'run_id': run_id}}
            if before:
                payload['before'] = before
            try:
                batch = await graph_api(f'/threads/{identifier}/history', 'POST', payload)
            except Exception as exc:
                if saved:
                    return await asyncio.to_thread(_saved_session_response, saved, identifier, run_id, runs, type(exc).__name__)
                raise
            history.extend(batch)
            if len(batch) < 100:
                break
            following = batch[-1].get('checkpoint')
            if not following or following == before:
                break
            before = following
        scoped = [h for h in history if (h.get('metadata') or {}).get('run_id') == run_id] if run_id else []
        if saved:
            return await asyncio.to_thread(_saved_session_response, saved, identifier, run_id, runs, None, scoped)
        state = (scoped[0].get('values') or {}) if scoped else {}
        return await asyncio.to_thread(_session_response, identifier, run_id, state, run, runs, scoped)
    except ValueError:
        return JSONResponse({'error': 'Invalid session ID'}, status_code=400)
    except Exception as exc:
        logger.exception('Session snapshot failed for recorded identity %s', request.path_params.get('identifier'))
        return JSONResponse({'error': 'Session snapshot unavailable', 'reason': type(exc).__name__}, status_code=503)


async def start(request):
    try:
        body = await request.json()
        ioc, timestamp = str(body.get('ioc') or '').strip(), body.get('timestamp')
        start_time, end_time = body.get('start'), body.get('end')
        if (not ioc and not timestamp and not (start_time and end_time)) or len(ioc) > 256:
            raise ValueError('Supply IOC/host or timestamp (IOC max 256 characters)')
        minutes = int(body.get('windowMinutes', 15))
        if not 1 <= minutes <= 120:
            raise ValueError('Window must be 1–120 minutes')
        if timestamp and datetime.fromisoformat(str(timestamp).replace('Z', '+00:00')).tzinfo is None:
            raise ValueError('Timestamp requires timezone')
        for value in (start_time, end_time):
            if value and datetime.fromisoformat(str(value).replace('Z', '+00:00')).tzinfo is None:
                raise ValueError('Start/end require timezone')
        if start_time and end_time and datetime.fromisoformat(end_time.replace('Z', '+00:00')) <= datetime.fromisoformat(start_time.replace('Z', '+00:00')):
            raise ValueError('End must be after start')
        _, errors = validate_case_input({
            'ioc': ioc or None,
            'target_timestamp': timestamp,
            'mode': 'wazuh_live',
            'time_window_minutes': minutes,
            'start_time': start_time, 'end_time': end_time,
        })
        if errors:
            raise ValueError('; '.join(errors))
        turn_id = str(uuid4())
        continue_case = body.get('caseId')
        if continue_case:
            directory = await asyncio.to_thread(case_store.case_path, str(continue_case), root=REPORTS)
            detail = await asyncio.to_thread(case_store.get_case, str(continue_case), root=REPORTS)
            identity = detail.get('identity') or {}
            if not identity.get('thread_id'):
                raise ValueError('This legacy case has no recorded thread ID; continue through its original runtime or start a new investigation')
            identifier = str(UUID(identity['thread_id']))
            output_dir = str(directory / 'turns' / turn_id)
            case_id = str(continue_case)
        else:
            identifier = str(uuid4())
            output_dir = f'reports/web_{identifier}_{turn_id[:8]}'
            case_id = artifact_id(REPORTS / Path(output_dir).name)
            await graph_api('/threads', 'POST', {'thread_id': identifier, 'metadata': {'origin': 'soc-web', 'graph_id': 'investigation_orchestrator', 'ioc': ioc}})
        inputs = {'mode': 'wazuh_live', 'output_dir': output_dir, 'investigation_budget': 4, 'time_window_minutes': minutes,
                  'case_id': case_id, 'thread_id': identifier, 'turn_id': turn_id, 'objective': str(body.get('objective') or ''),
                  'ioc': ioc or None, 'target_timestamp': timestamp,
                  'rule_id': None, 'document_id': None, 'document_index': None, 'source_ip': None, 'dest_ip': None, 'port': None,
                  'host_evidence': None, 'network_evidence': None, 'evidence_assessment': None,
                  'leads': [], 'agent_findings': [],
                  'triage_context': None, 'wazuh_search': None, 'wazuh_case_file': None,
                  'initial_recon': None, 'correlation_results': None, 'pivot_manifest': None, 'pivot_summary': None,
                  'final_report_path': None, 'final_report_md': None, 'final_report_html_path': None, 'attack_timeline': None}
        if continue_case:
            inputs['continuation_context'] = {'case_id': case_id, 'previous_status': detail.get('resultStatus'),
                                              'previous_findings': detail.get('findings') or [],
                                              'previous_leads': (detail.get('leadTracking') or {}).get('leads') or []}
        if ioc:
            inputs['ioc'] = ioc
        if timestamp:
            inputs['target_timestamp'] = timestamp
        if start_time and end_time:
            inputs.update(start_time=start_time, end_time=end_time)
        run = await graph_api(f'/threads/{identifier}/runs', 'POST', {'assistant_id': 'investigation_orchestrator', 'input': inputs, 'multitask_strategy': 'reject'})
        return JSONResponse({'id': identifier, 'caseId': case_id, 'turnId': turn_id, 'runId': run['run_id'], 'status': run.get('status')}, status_code=202)
    except case_store.CaseNotFound:
        return JSONResponse({'error': 'Case not found'}, status_code=404)
    except (ValueError, TypeError) as exc:
        return JSONResponse({'error': str(exc)}, status_code=400)
    except Exception as exc:
        return JSONResponse({'error': 'Investigation start failed', 'reason': type(exc).__name__}, status_code=503)


async def cancel(request):
    try:
        identifier, run_id = str(UUID(request.path_params['identifier'])), str(UUID(request.path_params['run_id']))
        async with httpx.AsyncClient(timeout=12) as client:
            response = await client.post(f'http://127.0.0.1:2024/threads/{identifier}/runs/{run_id}/cancel?action=interrupt')
            response.raise_for_status()
        return JSONResponse({'status': 'interrupt requested', 'runId': run_id})
    except Exception as exc:
        return JSONResponse({'error': 'Cancel unavailable', 'reason': type(exc).__name__}, status_code=503)


async def artifacts(request):
    return await asyncio.to_thread(artifacts_sync, request)


async def artifact(request):
    return await asyncio.to_thread(artifact_sync, request)


def raw_events(path):
    """Incrementally decode a JSON array; raw evidence is not bound by context size."""
    path = safe_file(path)
    if not path.is_file():
        return
    decoder = json.JSONDecoder()
    with path.open(encoding='utf-8-sig') as stream:
        buffer, started, eof = '', False, False
        while True:
            if not eof:
                chunk = stream.read(65536)
                eof = not chunk
                buffer += chunk
            buffer = buffer.lstrip()
            if not started:
                if not buffer and eof:
                    return
                if not buffer:
                    continue
                if not buffer.startswith('['):
                    raise ValueError('Raw evidence must be a JSON array')
                buffer, started = buffer[1:], True
            while True:
                buffer = buffer.lstrip(' \r\n\t,')
                if buffer.startswith(']'):
                    return
                try:
                    item, end = decoder.raw_decode(buffer)
                except json.JSONDecodeError:
                    if eof:
                        raise ValueError('Incomplete raw evidence array') from None
                    break
                buffer = buffer[end:]
                yield item


async def paged_query(request):
    from orchestrator.web_query import page, summary
    from orchestrator.web_query_agent import natural_query
    try:
        body = await request.json()
        handler = natural_query if request.url.path.endswith('/natural') else summary if request.url.path.endswith('/summary') else page
        result = await asyncio.wait_for(asyncio.to_thread(handler, body), timeout=100 if handler is natural_query else 40)
        return JSONResponse(public(result))
    except (ValueError, TypeError) as exc:
        return JSONResponse({'error': str(exc)}, status_code=400)
    except Exception as exc:
        return JSONResponse({'error': 'Query unavailable; Structured Query remains independently accessible', 'reason': type(exc).__name__}, status_code=503)


async def query_export(request):
    from orchestrator.web_query import unpack, compile_scope, export_rows
    try:
        spec = unpack(request.query_params.get('scope', ''))
        compile_scope(spec)
        def stream():
            for line in export_rows(spec):
                yield json.dumps(public(json.loads(line)), ensure_ascii=False) + '\n'
        return StreamingResponse(stream(), media_type='application/x-ndjson', headers={'Content-Disposition': 'attachment; filename="all-matching-evidence.jsonl"'})
    except (ValueError, TypeError):
        return JSONResponse({'error': 'Invalid export scope'}, status_code=400)


def artifact_events_sync(request):
    directory = artifact_path(request.path_params['identifier'])
    offset = max(0, int(request.query_params.get('offset', 0)))
    limit = max(1, min(500, int(request.query_params.get('limit', 250))))
    search = request.query_params.get('search', '').lower()
    rows, count = [], 0
    for event in raw_events(directory / 'live_case_evidence.json'):
        if search and search not in json.dumps(event, ensure_ascii=False).lower():
            continue
        if offset <= count < offset + limit:
            rows.append(event)
        count += 1
    return JSONResponse(public({'events': rows, 'totalMatching': count, 'offset': offset, 'nextOffset': offset + limit if offset + limit < count else None, 'complete': offset + limit >= count}))


async def artifact_events(request):
    try:
        return await asyncio.to_thread(artifact_events_sync, request)
    except (ValueError, OSError):
        return JSONResponse({'error': 'Artifact evidence unavailable'}, status_code=400)


async def artifact_export(request):
    try:
        directory = await asyncio.to_thread(artifact_path, request.path_params['identifier'])
        if request.query_params.get('original'):
            def original_report():
                report = case_store._report(directory, {})
                path = directory / (report.get('name') or 'missing.md')
                return path if path.parent == directory and path.is_file() and path.suffix == '.md' else None
            path = await asyncio.to_thread(original_report)
            if path is None:
                return JSONResponse({'error': 'Original report unavailable'}, status_code=404)
            return FileResponse(path, filename=directory.name + '.md')
        def stream():
            count = 0
            for event in raw_events(directory / 'live_case_evidence.json'):
                yield json.dumps(public(event), ensure_ascii=False) + '\n'
                count += 1
            yield json.dumps({'_export': {'records': count, 'complete': True, 'scope': 'all saved artifact raw events'}}) + '\n'
        return StreamingResponse(stream(), media_type='application/x-ndjson', headers={'Content-Disposition': 'attachment; filename="artifact-evidence.jsonl"'})
    except (ValueError, OSError):
        return JSONResponse({'error': 'Artifact unavailable'}, status_code=400)


def artifact_html_sync(request):
    directory = artifact_path(request.path_params['identifier'])
    state = read_json(directory / 'html_report_context.json', {}) or {}
    declared = state.get('final_report_html_path')
    if declared:
        try:
            path = safe_file(declared)
        except ValueError:
            return None
        if path.parent == directory and path.is_file() and path.suffix == '.html':
            return path
    for candidate in sorted(directory.glob('*.html')):
        if candidate.is_file():
            return candidate
    return None


async def artifact_html(request):
    try:
        path = await asyncio.to_thread(artifact_html_sync, request)
        if path is None:
            return JSONResponse({'error': 'HTML report unavailable'}, status_code=404)
        return FileResponse(path, filename=path.name, media_type='text/html')
    except (ValueError, OSError):
        return JSONResponse({'error': 'Invalid or unavailable artifact'}, status_code=400)


async def workflow(request):
    try:
        return JSONResponse(public(await graph_api('/assistants/investigation_orchestrator/graph?xray=true')))
    except Exception as exc:
        return JSONResponse({'error': 'Workflow unavailable', 'reason': type(exc).__name__}, status_code=503)


def _case_directory(identifier):
    return case_store.case_path(identifier, root=case_store.REPORTS)


async def _recorded_runtime(identity):
    # Immutable saved terminal runs do not need a live runtime to be readable.
    if identity.get('execution_status') in ('completed', 'error', 'failed', 'cancelled', 'canceled', 'interrupted'):
        return {}
    if not identity.get('thread_id') or not identity.get('run_id'):
        return {}
    try:
        thread, run = str(UUID(identity['thread_id'])), str(UUID(identity['run_id']))
        actual = await graph_api(f'/threads/{thread}/runs/{run}')
        return {'runtime_status': actual.get('status')}
    except Exception as exc:
        return {'runtime_status_error': type(exc).__name__}


def _project_runtime(item, status):
    projected = {**item, 'savedRunStatus': item.get('runStatus'),
                 'runtimeStatus': status.get('runtime_status')}
    if status:
        projected['runtimeCheckedAt'] = utcnow()
    if status.get('runtime_status'):
        projected['runStatus'] = {'success': 'completed'}.get(status['runtime_status'], status['runtime_status'])
    if status.get('runtime_status_error'):
        projected['runtimeStatusError'] = status['runtime_status_error']
    return projected


_case_catalog_cache = {}
_case_catalog_lock = asyncio.Lock()


async def _saved_case_catalog(search='', analyst_status='', root=None):
    """Coalesce readers; saved metadata is at most five seconds old."""
    root = case_store.REPORTS if root is None else root
    key = (str(Path(root).resolve()), search, analyst_status)
    async with _case_catalog_lock:
        cached = _case_catalog_cache.get(key)
        if cached and time.monotonic() - cached[0] < 5:
            return cached[1]
        items = await asyncio.to_thread(case_store.list_cases, search=search, analyst_status=analyst_status, root=root)
        # Bound memory even when clients send many distinct search strings.
        if len(_case_catalog_cache) >= 32:
            _case_catalog_cache.clear()
        _case_catalog_cache[key] = (time.monotonic(), items)
        return items


async def _projected_cases(search='', analyst_status='', root=None, include_runtime=True):
    items = await _saved_case_catalog(search, analyst_status, root)
    if not include_runtime:
        return [_project_runtime(item, {}) for item in items]
    statuses = await asyncio.gather(*(_recorded_runtime(item.get('identity') or {}) for item in items))
    return [_project_runtime(item, status) for item, status in zip(items, statuses)]


async def cases_list(request):
    try:
        # Overview/history show recorded status. Live checks belong to detail/Q&A,
        # so a slow runtime cannot hold the entire saved catalog hostage.
        root = case_store.REPORTS
        items = await listing(root, 'cases', lambda: case_store.list_cases(root=root), force=request.query_params.get('refresh') == '1')
        text, status = request.query_params.get('search', '').lower(), request.query_params.get('status', '')
        items = [_project_runtime(item, {}) for item in items if (not text or text in ' '.join(str(item.get(k) or '') for k in ('id','title','ioc','victimIp','attackerIp','mode','runStatus')).lower()) and (not status or item.get('analystStatus') == status)]
        return JSONResponse(public({'items': items, 'total': len(items), 'kind': 'case-store'}))
    except Exception as exc:
        return JSONResponse({'error': 'Case Store unavailable', 'reason': type(exc).__name__}, status_code=503)


async def case_detail(request):
    try:
        section = request.query_params.get('section')
        if section:
            detail = await asyncio.to_thread(case_store.get_case_section, request.path_params['identifier'], section, root=case_store.REPORTS)
        else:
            detail = await asyncio.to_thread(case_store.get_case, request.path_params['identifier'], root=case_store.REPORTS, include_results=False)
        async def runtime_status(turn):
            return {**turn, **await _recorded_runtime(turn.get('identity') or {})}
        if 'turns' in detail:
            detail['turns'] = await asyncio.gather(*(runtime_status(turn) for turn in detail['turns']))
        if detail.get('turns'):
            detail = _project_runtime(detail, detail['turns'][-1])
        return await asyncio.to_thread(lambda: JSONResponse(public(detail)))
    except case_store.CaseNotFound:
        return JSONResponse({'error': 'Case not found'}, status_code=404)
    except (ValueError, OSError):
        return JSONResponse({'error': 'Invalid case'}, status_code=400)
    except Exception as exc:
        return JSONResponse({'error': 'Case Store unavailable', 'reason': type(exc).__name__}, status_code=503)


async def case_query_results(request):
    try:
        result = await asyncio.to_thread(case_store.query_results, request.path_params['identifier'],
            request.path_params['query_id'], request.query_params.get('offset', 0),
            request.query_params.get('limit', 50), root=case_store.REPORTS)
        return JSONResponse(public(result))
    except case_store.CaseNotFound:
        return JSONResponse({'error': 'Saved query not found'}, status_code=404)
    except (ValueError, OSError) as exc:
        return JSONResponse({'error': 'Saved query result unavailable', 'reason': type(exc).__name__}, status_code=400)


async def case_citation(request):
    try:
        directory = await asyncio.to_thread(_case_directory, request.path_params['identifier'])
        def read():
            reference = request.query_params.get('ref', '')
            return [row for row in case_qa._rows(case_qa.build_bundle(directory)) if reference in row['refs']]
        rows = await asyncio.to_thread(read)
        return JSONResponse(public({'items': rows}))
    except case_store.CaseNotFound:
        return JSONResponse({'error': 'Case not found'}, status_code=404)


async def case_update(request):
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError('JSON object required')
        detail = await asyncio.to_thread(case_store.update_case,
                                         request.path_params['identifier'],
                                         analyst_status=body.get('analystStatus'),
                                         note=body.get('note'),
                                         root=case_store.REPORTS)
        await asyncio.to_thread(invalidate_listing, case_store.REPORTS, 'cases')
        return await asyncio.to_thread(lambda: JSONResponse(public(detail)))
    except case_store.CaseNotFound:
        return JSONResponse({'error': 'Case not found'}, status_code=404)
    except (ValueError, TypeError) as exc:
        return JSONResponse({'error': str(exc)}, status_code=400)
    except Exception as exc:
        return JSONResponse({'error': 'Case update failed', 'reason': type(exc).__name__}, status_code=503)


async def case_ask(request):
    try:
        body = await request.json()
        question = str((body or {}).get('question') or '').strip()
        directory = await asyncio.to_thread(_case_directory, request.path_params['identifier'])
        turns = case_store.case_directories(directory)
        lifecycle, _ = await asyncio.to_thread(case_store._read_json, turns[-1] / 'investigation.json')
        runtime = {**await _recorded_runtime(lifecycle or {}), 'checked_at': utcnow()}
        answer = await asyncio.wait_for(
            asyncio.to_thread(conversation_store.exchange, case_store.REPORTS, 'case:' + request.path_params['identifier'], question,
                lambda history: public(case_qa.answer_question(directory, question, history=history, runtime_snapshot=runtime)), body.get('history'), body.get('conversationId')), timeout=90)
        return JSONResponse(public(answer))
    except case_store.CaseNotFound:
        return JSONResponse({'error': 'Case not found'}, status_code=404)
    except (ValueError, TypeError) as exc:
        return JSONResponse({'error': str(exc)}, status_code=400)
    except asyncio.TimeoutError:
        return JSONResponse({'error': 'Case answer timed out'}, status_code=503)
    except Exception as exc:
        return JSONResponse({'error': 'Case answer unavailable', 'reason': type(exc).__name__}, status_code=503)


async def conversation_history(request):
    try:
        identifier = request.path_params.get('identifier')
        if identifier:
            await asyncio.to_thread(_case_directory, identifier)
        before = request.query_params.get('before')
        if before is not None and (not before.isdigit() or int(before) < 1 or int(before) > 9223372036854775807):
            raise ValueError('Invalid history cursor')
        root = case_store.REPORTS if identifier else REPORTS
        data = await asyncio.to_thread(conversation_store.read, root, 'case:' + identifier if identifier else 'global', int(before) if before else None, conversation_id=request.query_params.get('conversation_id'))
        return JSONResponse(public(data), headers={'Cache-Control': 'no-store'})
    except case_store.CaseNotFound:
        return JSONResponse({'error': 'Case not found'}, status_code=404)
    except (ValueError, TypeError) as exc:
        return JSONResponse({'error': str(exc)}, status_code=400)
    except Exception:
        return JSONResponse({'error': 'Conversation history unavailable'}, status_code=503)


async def conversations(request):
    try:
        identifier = request.path_params.get('identifier')
        if identifier:
            await asyncio.to_thread(_case_directory, identifier)
        root = case_store.REPORTS if identifier else REPORTS
        scope = 'case:' + identifier if identifier else 'global'
        if request.method == 'POST':
            data = await asyncio.to_thread(conversation_store.create, root, scope)
        elif request.method == 'PATCH':
            body = await request.json()
            data = await asyncio.to_thread(conversation_store.rename, root, scope, body.get('id'), body.get('title'))
        else:
            data = await asyncio.to_thread(conversation_store.list_conversations, root, scope, request.query_params.get("q", ""))
        return JSONResponse(public(data), headers={'Cache-Control': 'no-store'})
    except case_store.CaseNotFound:
        return JSONResponse({'error': 'Case not found'}, status_code=404)
    except (ValueError, TypeError) as exc:
        return JSONResponse({'error': str(exc)}, status_code=400)
    except Exception:
        return JSONResponse({'error': 'Conversations unavailable'}, status_code=503)


async def content_language(request):
    from orchestrator.content_language import translate_content
    try:
        body = await request.json()
        translated = await asyncio.wait_for(asyncio.to_thread(translate_content, body.get('texts')), timeout=90)
        return JSONResponse({'translations': translated, 'mode': 'display-only', 'target': 'vi'})
    except (ValueError, TypeError) as exc:
        return JSONResponse({'error': str(exc)}, status_code=400)
    except Exception:
        return JSONResponse({'error': 'Translation unavailable; original content retained'}, status_code=503)


async def global_ask(request):
    try:
        body = await request.json()
        catalog = await _projected_cases(root=REPORTS)
        answer = await asyncio.wait_for(asyncio.to_thread(
            conversation_store.exchange, REPORTS, 'global', str(body.get('question') or ''),
            lambda history: public(case_qa.answer_global(str(body.get('question') or ''), REPORTS, history=history, catalog=catalog)), body.get('history'), body.get('conversationId')), timeout=90)
        return JSONResponse(public(answer))
    except (ValueError, TypeError) as exc:
        return JSONResponse({'error': str(exc)}, status_code=400)
    except Exception as exc:
        return JSONResponse({'error': 'Case Store answer unavailable', 'reason': type(exc).__name__}, status_code=503)


async def case_trace(request):
    try:
        detail = await asyncio.to_thread(case_store.get_case, request.path_params['identifier'], root=REPORTS)
        status = await asyncio.to_thread(remote_trace_status, (detail.get('identity') or {}).get('trace_id'))
        return JSONResponse(status)
    except case_store.CaseNotFound:
        return JSONResponse({'error': 'Case not found'}, status_code=404)


def reports_sync():
    items = []
    if REPORTS.is_dir():
        for folder, _, names in os.walk(REPORTS):
            names = [name for name in names if Path(name).suffix in ('.md','.html') and (Path(name).stem.startswith('IR_REPORT_') or Path(name).stem == 'benign_case_summary')]
            if not names: continue
            directory = Path(folder)
            lifecycle = read_json(directory / 'investigation.json', {}) or {}
            case_id = lifecycle.get('case_id') or artifact_id(directory)
            for name in names:
                path = directory / name
                items.append({'id': artifact_id(path), 'caseId': case_id,
                              'identity': {k: lifecycle.get(k) for k in ('thread_id', 'turn_id', 'run_id', 'trace_id')},
                              'title': path.name, 'format': path.suffix[1:],
                              'generatedAt': datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(),
                              'caseTitle': directory.name})
    return sorted(items, key=lambda item: item['generatedAt'], reverse=True)


async def reports_list(request):
    return JSONResponse({'items': await listing(REPORTS, 'reports', reports_sync, force=request.query_params.get('refresh') == '1')})


def report_file_sync(request):
    try:
        path = artifact_path(request.path_params['identifier'])
        if not path.is_file() or path.suffix not in ('.md', '.html'):
            return JSONResponse({'error': 'Report unavailable'}, status_code=404)
        if request.query_params.get('download'):
            return FileResponse(path, filename=path.name)
        content = path.read_bytes().decode('utf-8')
        return JSONResponse({'name': path.name, 'format': path.suffix[1:], 'content': content})
    except (ValueError, OSError):
        return JSONResponse({'error': 'Report unavailable'}, status_code=404)


async def report_file(request):
    return await asyncio.to_thread(report_file_sync, request)


async def case_query_plan(request):
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError('JSON object required')
        directory = await asyncio.to_thread(_case_directory, request.path_params['identifier'])
        plan = await asyncio.wait_for(asyncio.to_thread(
            case_qa.query_plan, directory, body.get('entity_type'), body.get('params'),
            body.get('time_range'), str(body.get('question') or '')), timeout=20)
        return JSONResponse(public(plan))
    except case_store.CaseNotFound:
        return JSONResponse({'error': 'Case not found'}, status_code=404)
    except (ValueError, TypeError) as exc:
        return JSONResponse({'error': str(exc)}, status_code=400)
    except asyncio.TimeoutError:
        return JSONResponse({'error': 'Query plan timed out'}, status_code=503)
    except Exception as exc:
        return JSONResponse({'error': 'Query plan unavailable', 'reason': type(exc).__name__}, status_code=503)


app = Starlette(routes=[Route('/web/cases/conversations', conversations, methods=['GET', 'POST', 'PATCH']), Route('/web/cases/{identifier}/conversations', conversations, methods=['GET', 'POST', 'PATCH']), Route('/web/cases/conversation', conversation_history), Route('/web/cases/{identifier}/conversation', conversation_history), Route('/web/content-language', content_language, methods=['POST']), Route('/web/cases/{identifier}/citation', case_citation), Route('/web/cases/{identifier}/queries/{query_id}/results', case_query_results), Route('/web/cases/ask', global_ask, methods=['POST']),
    Route('/web/cases/{identifier}/trace', case_trace),
    Route('/web/reports', reports_list), Route('/web/reports/{identifier}', report_file),
    Route('/web/cases', cases_list), Route('/web/cases/{identifier}', case_detail),
    Route('/web/cases/{identifier}', case_update, methods=['PATCH']),
    Route('/web/cases/{identifier}/ask', case_ask, methods=['POST']),
    Route('/web/cases/{identifier}/query-plan', case_query_plan, methods=['POST']),
    Route('/web/capabilities', capabilities), Route('/web/query', query, methods=['POST']),
    Route('/web/query/page', paged_query, methods=['POST']), Route('/web/query/natural', paged_query, methods=['POST']),
    Route('/web/data/summary', paged_query, methods=['POST']), Route('/web/query/export', query_export), Route('/web/workflow', workflow),
    Route('/web/artifacts/{identifier}/events', artifact_events), Route('/web/artifacts/{identifier}/export', artifact_export),
    Route('/web/artifacts/{identifier}/html', artifact_html),
    Route('/web/artifacts', artifacts), Route('/web/artifacts/{identifier}', artifact), Route('/web/sessions', sessions),
    Route('/web/sessions/start', start, methods=['POST']), Route('/web/sessions/{identifier}', session),
    Route('/web/sessions/{identifier}/runs/{run_id}/cancel', cancel, methods=['POST'])])
