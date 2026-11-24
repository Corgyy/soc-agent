"""Local Web adapters for existing retrieval, assessment, reports and LangGraph.

No Case Store, job engine, arbitrary query execution or credential output.
"""
import asyncio
import base64
import json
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
from orchestrator import case_qa, case_store
from orchestrator.evidence import assess_evidence, matches_ioc
from orchestrator.wazuh_api_client import WazuhLiveClient
from orchestrator.wazuh_query_generator import build_wazuh_query, SCHEMA_DICT
from orchestrator.schemas import validate_case_input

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
    if path.stat().st_size > 30_000_000:
        raise ValueError('Report exceeds Web read limit')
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
                cap('query-agent', 'Natural Language Query', sources['indexer'] and bool(os.getenv('DEEPSEEK_API_KEY') or os.getenv('OPENAI_API_KEY')), ['natural-language'], 'Existing LLM provider + schema-constrained query', 'Configuration detected; inference verified only when a question is submitted'),
                cap('investigation', 'Investigation Agent', available, ['ioc', 'time-window', 'start', 'history', 'cancel'], 'investigation_orchestrator / LangGraph'),
                cap('artifacts', 'Saved investigation artifacts', REPORTS.is_dir(), ['list', 'read'], 'reports/*/html_report_context.json'),
                cap('assessment', 'Evidence / MITRE / relationships', True, ['assess'], 'orchestrator.evidence.assess_evidence'),
                cap('case-store', 'Persistent Case Store', REPORTS.is_dir(), ['list', 'get', 'update', 'ask', 'query-plan'], 'reports/*/case.json + artifacts', 'Read-only Q&A; no automatic SIEM query'),
                cap('review', 'Persistent analyst review', False, [], 'No write contract found', 'Live notes remain session-only')],
                'sources': sources, 'model': {'provider': 'LLMBrain / OpenAI-compatible', 'model': os.getenv('DEEPSEEK_MODEL', 'deepseek-chat'),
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


def artifact_sync(request):
    try:
        directory = artifact_path(request.path_params['identifier'])
        state = read_json(directory / 'html_report_context.json')
        if state is None:
            return JSONResponse({'error': 'Artifact not found'}, status_code=404)
        events, raw_count = [], 0
        for event in raw_events(directory / 'live_case_evidence.json'):
            raw_count += 1
            if len(events) < 500:
                events.append(event)
        result = {'id': request.path_params['identifier'], 'mode': 'live', 'snapshotType': 'artifact', 'title': directory.name, 'state': state,
            'assessment': state.get('evidence_assessment') or {}, 'events': events[:500] if isinstance(events, list) else [],
            'coverage': {'totalRaw': raw_count, 'loadedRaw': len(events), 'complete': raw_count <= 500},
            'limitations': ['Saved directory snapshot, event mode: ' + str(state.get('mode')) + '. Not a persistent case. Raw data beyond the initial batch is accessible through Events and Export.']}
        if state.get('final_report_path'):
            try:
                path = safe_file(state['final_report_path'])
                if path.parent == directory and path.is_file() and path.suffix == '.md':
                    result['report'] = path.read_text(encoding='utf-8')
            except (ValueError, OSError):
                result['limitations'].append('Original report path is no longer available; evidence snapshot remains accessible.')
        for key, name in [('recon', 'recon_result.json'), ('queries', 'triage_context.json')]:
            try:
                data = read_json(directory / name, {}) or {}
                result[key] = data.get('query_history', []) if key == 'queries' else data
            except (ValueError, OSError):
                result[key] = [] if key == 'queries' else {}
                result['limitations'].append(name + ' is unavailable; other panels remain usable.')
        return JSONResponse(public(result))
    except (ValueError, OSError, UnicodeError):
        return JSONResponse({'error': 'Invalid or unavailable artifact'}, status_code=400)


async def sessions(request):
    try:
        threads, offset = [], 0
        while True:
            batch = await graph_api('/threads/search', 'POST', {'limit': 100, 'offset': offset, 'sort_by': 'created_at', 'sort_order': 'asc', 'metadata': {'graph_id': 'investigation_orchestrator'}})
            threads.extend(batch)
            if len(batch) < 100:
                break
            offset += len(batch)
        return JSONResponse(public({'items': [{'id': t['thread_id'], 'status': t.get('status'), 'createdAt': t.get('created_at'), 'updatedAt': t.get('updated_at'),
            'ioc': (t.get('values') or {}).get('ioc'), 'resultStatus': (t.get('values') or {}).get('status'), 'mode': (t.get('values') or {}).get('mode')} for t in threads], 'kind': 'LangGraph sessions'}))
    except Exception as exc:
        return JSONResponse({'error': 'Sessions unavailable', 'reason': type(exc).__name__}, status_code=503)


async def session(request):
    try:
        identifier = str(UUID(request.path_params['identifier']))
        runs, offset = [], 0
        while True:
            batch = await graph_api(f'/threads/{identifier}/runs?limit=100&offset={offset}')
            runs.extend(batch)
            if len(batch) < 100:
                break
            offset += len(batch)
        requested = request.query_params.get('run_id')
        run = next((r for r in runs if r['run_id'] == requested), None) if requested else (runs[0] if runs else None)
        if requested and not run:
            return JSONResponse({'error': 'Run not found in session'}, status_code=404)
        run_id = run['run_id'] if run else None
        history, before = [], None
        while run_id:
            payload = {'limit': 100, 'metadata': {'run_id': run_id}}
            if before:
                payload['before'] = before
            batch = await graph_api(f'/threads/{identifier}/history', 'POST', payload)
            history.extend(batch)
            if len(batch) < 100:
                break
            following = batch[-1].get('checkpoint')
            if not following or following == before:
                break
            before = following
        scoped = [h for h in history if (h.get('metadata') or {}).get('run_id') == run_id] if run_id else []
        state = (scoped[0].get('values') or {}) if scoped else {}
        steps = [{'checkpointId': (h.get('checkpoint') or {}).get('checkpoint_id'), 'timestamp': h.get('created_at'), 'step': (h.get('metadata') or {}).get('step'),
            'next': h.get('next'), 'tasks': [{'id':t.get('id'), 'name':t.get('name'), 'error':t.get('error'), 'status':'error' if t.get('error') else 'result recorded' if t.get('result') is not None else 'scheduled', 'resultKeys':list(t.get('result', {}).keys()) if isinstance(t.get('result'),dict) else []} for t in (h.get('tasks') or [])], 'status': (h.get('values') or {}).get('status'),
            'errors': (h.get('values') or {}).get('errors')} for h in reversed(scoped)]
        allowed = ('ioc', 'mode', 'status', 'victim_ip', 'attacker_ip', 'initial_hypothesis', 'triage_context', 'evidence_assessment', 're_triage_history',
            're_triage_reasoning', 'verification_chain', 'queries_history', 'attack_timeline', 'final_report_md', 'initial_recon', 'correlation_results', 'errors', 'mitre_context', 'investigation_tier')
        return JSONResponse(public({'id': identifier, 'runId': run_id, 'mode': 'live', 'snapshotType': 'session', 'state': {k: state.get(k) for k in allowed},
            'assessment': state.get('evidence_assessment') or {}, 'events': [], 'runs': [{k: r.get(k) for k in ('run_id', 'status', 'created_at', 'updated_at')} for r in runs],
            'execution': steps, 'queries': state.get('queries_history') or (state.get('triage_context') or {}).get('query_history') or [],
            'runStatus': run.get('status') if run else 'no runs', 'report': state.get('final_report_md'),
            'limitations': ['All accessible checkpoints are scoped to this exact run; raw directory snapshots are not merged into historical runs. Structured evidence retains document refs.']}))
    except ValueError:
        return JSONResponse({'error': 'Invalid session ID'}, status_code=400)
    except Exception as exc:
        return JSONResponse({'error': 'Session snapshot unavailable', 'reason': type(exc).__name__}, status_code=503)


async def start(request):
    try:
        body = await request.json()
        ioc, timestamp = str(body.get('ioc') or '').strip(), body.get('timestamp')
        if (not ioc and not timestamp) or len(ioc) > 256:
            raise ValueError('Supply IOC/host or timestamp (IOC max 256 characters)')
        minutes = int(body.get('windowMinutes', 15))
        if not 1 <= minutes <= 120:
            raise ValueError('Window must be 1–120 minutes')
        if timestamp and datetime.fromisoformat(str(timestamp).replace('Z', '+00:00')).tzinfo is None:
            raise ValueError('Timestamp requires timezone')
        _, errors = validate_case_input({
            'ioc': ioc or None,
            'target_timestamp': timestamp,
            'mode': 'wazuh_live',
            'time_window_minutes': minutes,
        })
        if errors:
            raise ValueError('; '.join(errors))
        identifier = str(uuid4())
        await graph_api('/threads', 'POST', {'thread_id': identifier, 'metadata': {'origin': 'soc-web', 'graph_id': 'investigation_orchestrator', 'ioc': ioc}})
        inputs = {'mode': 'wazuh_live', 'output_dir': f'reports/web_{identifier}_{uuid4().hex[:8]}', 'investigation_budget': 4, 'time_window_minutes': minutes}
        if ioc:
            inputs['ioc'] = ioc
        if timestamp:
            inputs['target_timestamp'] = timestamp
        run = await graph_api(f'/threads/{identifier}/runs', 'POST', {'assistant_id': 'investigation_orchestrator', 'input': inputs, 'multitask_strategy': 'reject'})
        return JSONResponse({'id': identifier, 'runId': run['run_id'], 'status': run.get('status')}, status_code=202)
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
        directory = artifact_path(request.path_params['identifier'])
        if request.query_params.get('original'):
            state = await asyncio.to_thread(read_json, directory / 'html_report_context.json', {})
            path = safe_file(state.get('final_report_path') or directory / 'missing.md')
            if path.parent != directory or not path.is_file() or path.suffix != '.md':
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


async def cases_list(request):
    try:
        items = await asyncio.to_thread(
            case_store.list_cases,
            search=request.query_params.get('search', ''),
            analyst_status=request.query_params.get('status', ''),
            root=case_store.REPORTS)
        return JSONResponse(public({'items': items, 'total': len(items), 'kind': 'case-store'}))
    except Exception as exc:
        return JSONResponse({'error': 'Case Store unavailable', 'reason': type(exc).__name__}, status_code=503)


async def case_detail(request):
    try:
        detail = await asyncio.to_thread(case_store.get_case,
                                         request.path_params['identifier'],
                                         root=case_store.REPORTS)
        return JSONResponse(public(detail))
    except case_store.CaseNotFound:
        return JSONResponse({'error': 'Case not found'}, status_code=404)
    except (ValueError, OSError):
        return JSONResponse({'error': 'Invalid case'}, status_code=400)
    except Exception as exc:
        return JSONResponse({'error': 'Case Store unavailable', 'reason': type(exc).__name__}, status_code=503)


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
        return JSONResponse(public(detail))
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
        directory = _case_directory(request.path_params['identifier'])
        answer = await asyncio.wait_for(
            asyncio.to_thread(case_qa.answer_question, directory, question), timeout=60)
        return JSONResponse(public(answer))
    except case_store.CaseNotFound:
        return JSONResponse({'error': 'Case not found'}, status_code=404)
    except (ValueError, TypeError) as exc:
        return JSONResponse({'error': str(exc)}, status_code=400)
    except asyncio.TimeoutError:
        return JSONResponse({'error': 'Case answer timed out'}, status_code=503)
    except Exception as exc:
        return JSONResponse({'error': 'Case answer unavailable', 'reason': type(exc).__name__}, status_code=503)


async def case_query_plan(request):
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError('JSON object required')
        directory = _case_directory(request.path_params['identifier'])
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


app = Starlette(routes=[Route('/web/cases', cases_list), Route('/web/cases/{identifier}', case_detail),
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
