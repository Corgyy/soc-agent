import os
import sys
import json
import urllib3
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List, Optional
from pathlib import Path
from uuid import uuid4
from orchestrator.evidence import normalize_event, matches_ioc, deduplicate
from orchestrator.analyst_debugger import debugger
from orchestrator.code_tracer import audit_step

urllib3.disable_warnings()

try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

try:
    import requests
except ImportError:
    requests = None

def query_coverage_uncertain(diagnostics):
    """An ambiguous empty query cannot establish absence of saved telemetry."""
    return any(row.get("mapping_status") == "not_in_discovered_mapping" or
               (row.get("semantics") and row.get("saved_substring_match_count"))
               for row in diagnostics or [])


def query_field_diagnostics(query, field_caps, records):
    """Explain actual indexed semantics; never rewrite or reject a model query."""
    clauses = []
    def walk(node):
        if isinstance(node, list):
            for item in node:
                walk(item)
        elif isinstance(node, dict):
            for operator, value in node.items():
                if operator in ("term", "terms", "match", "match_phrase", "wildcard", "prefix") and isinstance(value, dict):
                    clauses.extend((operator, field, literal) for field, literal in value.items())
                else:
                    walk(value)
    def at(record, path):
        current = record
        while isinstance(current, dict):
            if path in current:
                return current[path]
            head, separator, path = path.partition(".")
            if not separator:
                return None
            current = current.get(head)
        return None
    walk(query)
    diagnostics = []
    for operator, field, literal in clauses:
        types = field_caps.get(field, {})
        value = literal.get("query", literal.get("value")) if isinstance(literal, dict) else literal
        row = {"field": field, "operator": operator, "mapped_types": list(types),
               "mapping_status": "mapped" if types else "not_in_discovered_mapping"}
        if "keyword" in types and operator in ("match", "match_phrase", "term"):
            row["semantics"] = "Keyword matches the whole indexed value; a basename/fragment is not a substring search. Inspect full saved values or choose appropriate DSL."
        if isinstance(value, str):
            matches = [record for record in records if isinstance(at(record, field), str) and value.casefold() in at(record, field).casefold()]
            examples = list({at(record, field): record.get("_evidence") for record in matches}.items())
            row.update(saved_substring_match_count=len(matches),
                       saved_value_examples=[{"value": text, "evidence_ref": ref} for text,ref in (examples if len(examples) <= 2 else [examples[0], examples[-1]])])
        diagnostics.append(row)
    return diagnostics


def load_wazuh_config() -> Dict[str, Any]:
    config_path = "config.json"
    defaults = {
        "enabled": True,
        "api_url": "https://localhost:55000",
        "api_user": "wazuh-wui",
        "api_password": "",
        "indexer_url": "https://localhost:9200",
        "indexer_user": "admin",
        "indexer_password": "",
        "verify_ssl": False,
        "timeout": 5,
        "recent_hours": 1,
        "max_events": 5000,
        "trigger_min_level": 10,
        "correlation_min_level": 5,
        "index_pattern": "wazuh-alerts-*,wazuh-archives-*"
    }
    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
                if "severity_threshold" in cfg:
                    defaults["severity_threshold"] = cfg["severity_threshold"]
                w_cfg = cfg.get("wazuh_config", {})
                for k, v in w_cfg.items():
                    defaults[k] = v
        except Exception:
            pass

    # Ưu tiên các biến môi trường nếu có (đặc biệt hữu ích khi chạy trong mạng Docker chung với Wazuh)
    if os.getenv("WAZUH_API_URL"):
        defaults["api_url"] = os.getenv("WAZUH_API_URL")
    if os.getenv("WAZUH_API_USER"):
        defaults["api_user"] = os.getenv("WAZUH_API_USER")
    if os.getenv("WAZUH_API_PASSWORD"):
        defaults["api_password"] = os.getenv("WAZUH_API_PASSWORD")
    if os.getenv("WAZUH_INDEXER_URL"):
        defaults["indexer_url"] = os.getenv("WAZUH_INDEXER_URL")
    if os.getenv("WAZUH_INDEXER_USER"):
        defaults["indexer_user"] = os.getenv("WAZUH_INDEXER_USER")
    if os.getenv("WAZUH_INDEXER_PASSWORD"):
        defaults["indexer_password"] = os.getenv("WAZUH_INDEXER_PASSWORD")
    if os.getenv("WAZUH_TRIGGER_MIN_LEVEL"):
        try:
            defaults["trigger_min_level"] = int(os.getenv("WAZUH_TRIGGER_MIN_LEVEL"))
        except ValueError:
            pass
    if os.getenv("WAZUH_CORRELATION_MIN_LEVEL"):
        try:
            defaults["correlation_min_level"] = int(os.getenv("WAZUH_CORRELATION_MIN_LEVEL"))
        except ValueError:
            pass

    return defaults

class WazuhQueryError(RuntimeError):
    """A failed or incomplete search must not be treated as zero IOC matches."""


class WazuhLiveClient:
    """
    Client kết nối trực tiếp cụm Live Wazuh SIEM qua REST API (Mode 3):
    - Wazuh Indexer (Port 9200): OpenSearch DSL queries tìm kiếm logs/alerts thời gian thực.
    - Wazuh Manager (Port 55000): Wazuh REST API lấy metadata Agents, Rules, Syscheck.
    """
    def __init__(self, cfg: Optional[Dict[str, Any]] = None):
        base_cfg = load_wazuh_config()
        if cfg:
            base_cfg.update(cfg)
        self.cfg = base_cfg
        self.indexer_url = self.cfg["indexer_url"].rstrip("/")
        self.indexer_auth = (self.cfg["indexer_user"], self.cfg["indexer_password"])
        self.api_url = self.cfg["api_url"].rstrip("/")
        self.api_auth = (self.cfg["api_user"], self.cfg["api_password"])
        self.verify_ssl = self.cfg.get("verify_ssl", False)
        self.timeout = self.cfg.get("timeout", 5)
        self.time_field = (os.getenv("WAZUH_TIME_FIELD") or self.cfg.get("time_field") or "timestamp").strip()
        if self.time_field not in ("timestamp", "soc_time"):
            raise ValueError("time_field must be 'timestamp' or 'soc_time'")
        self.replay_prefix = (
            os.getenv("WAZUH_REPLAY_PREFIX")
            or self.cfg.get("replay_location_prefix")
            or ""
        ).strip()
        self._jwt_token: Optional[str] = None
        self.last_search: Dict[str, Any] = {}
        self.last_query: Dict[str, Any] = {}
        self.query_audit: List[Dict[str, Any]] = []
        self.audit_directory: Optional[str] = None
        self.query_context: Dict[str, Any] = {}

    def _save_query(self, audit):
        """Publish a consistent execution snapshot, including while a run is active."""
        if self.audit_directory:
            from orchestrator.case_store import _write_json_atomic, _read_json
            directory = Path(self.audit_directory)
            directory.mkdir(parents=True, exist_ok=True)
            lifecycle, _ = _read_json(directory / "investigation.json")
            if isinstance(lifecycle, dict):
                audit["identity"] = {key: lifecycle.get(key) for key in ("case_id", "thread_id", "turn_id", "run_id", "trace_id")}
            _write_json_atomic(directory / f"query_execution_{audit['query_id']}.json", audit)

    @audit_step("Phase 1: Khởi tạo & Kiểm tra Kết nối", "Kiểm tra trạng thái sẵn sàng của Wazuh Indexer và Manager")
    def check_connection(self) -> Dict[str, Any]:
        """Kiểm tra tình trạng kết nối tới cả Indexer và Manager."""
        if requests is None:
            return {"error": "Thư viện 'requests' chưa được cài đặt"}

        res = {"indexer": False, "manager": False, "cluster_info": {}, "errors": []}
        
        # 1. Test Indexer
        try:
            r = requests.get(
                self.indexer_url,
                auth=self.indexer_auth,
                verify=self.verify_ssl,
                timeout=self.timeout
            )
            if r.status_code == 200:
                res["indexer"] = True
                res["cluster_info"] = r.json()
            else:
                res["errors"].append(f"Indexer HTTP {r.status_code}")
        except Exception as e:
            res["errors"].append(f"Indexer connection failed: {str(e)}")

        # 2. Test Manager JWT Authentication
        try:
            r = requests.post(
                f"{self.api_url}/security/user/authenticate",
                auth=self.api_auth,
                verify=self.verify_ssl,
                timeout=self.timeout
            )
            if r.status_code == 200:
                res["manager"] = True
                self._jwt_token = r.json().get("data", {}).get("token")
            else:
                res["errors"].append(f"Manager HTTP {r.status_code}")
        except Exception as e:
            res["errors"].append(f"Manager connection failed: {str(e)}")

        return res

    def enable_partitioned_scope(self):
        """Explicit investigation scopes may span multiple bounded searches."""
        self.cfg['partition_time_ranges'] = True
        self._time_range = self._scope_range

    @staticmethod
    def _scope_range(value=None):
        if value is None:
            return WazuhLiveClient._time_range(None)
        start = datetime.fromisoformat(value['gte'].replace('Z', '+00:00'))
        end = datetime.fromisoformat(value['lte'].replace('Z', '+00:00'))
        if start.tzinfo is None or end.tzinfo is None or end <= start:
            raise ValueError('Time scope must be positive and include timezones')
        return {'gte': start.astimezone(timezone.utc).isoformat(), 'lte': end.astimezone(timezone.utc).isoformat()}

    def _physical_queries(self, query):
        # Size-zero/aggregation requests retain one whole-scope measurement;
        # arbitrary aggregations cannot be merged correctly across time slices.
        if not self.cfg.get('partition_time_ranges') or query.get('aggs') or query.get('aggregations') or query.get('size') == 0:
            return [deepcopy(query)]
        ranges = []
        def walk(node):
            if isinstance(node, list):
                for item in node: walk(item)
            elif isinstance(node, dict):
                bounds = (node.get('range') or {}).get(self.time_field)
                if isinstance(bounds, dict) and bounds.get('gte') and (bounds.get('lte') or bounds.get('lt')):
                    try:
                        begin = datetime.fromisoformat(bounds['gte'].replace('Z', '+00:00'))
                        end = datetime.fromisoformat((bounds.get('lte') or bounds['lt']).replace('Z', '+00:00'))
                        if begin.tzinfo and end.tzinfo: ranges.append((end-begin, bounds, begin, end))
                    except (ValueError, TypeError, AttributeError): pass
                for key, child in node.items():
                    if key not in ("must_not", "should"): walk(child)
        walk(query.get('query'))
        if not ranges: return [deepcopy(query)]
        duration, original, begin, end = max(ranges, key=lambda item: item[0])
        if duration <= timedelta(days=14): return [deepcopy(query)]
        spans = []
        cursor = begin
        while cursor < end:
            until = min(cursor + timedelta(days=14), end)
            spans.append({'gte': cursor.isoformat(), 'lte' if until == end and 'lte' in original else 'lt': until.isoformat()})
            cursor = until
        queries = []
        for span in reversed(spans):
            physical = deepcopy(query)
            replaced = False
            def replace(node):
                nonlocal replaced
                if isinstance(node, list):
                    for item in node: replace(item)
                elif isinstance(node, dict):
                    if not replaced and (node.get('range') or {}).get(self.time_field) == original:
                        node['range'][self.time_field] = span
                        replaced = True
                    for key, child in node.items():
                        if key not in ("must_not", "should"): replace(child)
            replace(physical.get('query'))
            queries.append(physical)
        return queries

    def _query_indexer(self, dsl_query: Dict[str, Any], index_pattern: Optional[str] = None) -> List[Dict[str, Any]]:
        """Audited, paginated reads; long investigation scopes use disjoint slices."""
        index_pattern = index_pattern or self.cfg.get('index_pattern', 'wazuh-alerts-*,wazuh-archives-*')
        limit = min(max(1, int(self.cfg.get('max_events', 5000))), 50000)
        query = deepcopy(dsl_query)
        query['size'] = min(query.get('size', 500), limit)
        query['track_total_hits'] = True
        physical_queries = self._physical_queries(query)
        audit = {'query_id': str(uuid4()), 'dedup_policy': 'owner-id-time-data-full_log-v2', 'tool': 'WazuhLiveClient._query_indexer',
                 'purpose': self.query_context.get('purpose') or 'Retrieve SIEM evidence using the recorded DSL',
                 'lead_id': self.query_context.get('lead_id'), 'field_diagnostics': self.query_context.get('field_diagnostics'),
                 'executed_at': datetime.now(timezone.utc).isoformat(), 'index_pattern': index_pattern,
                 'query': query, 'pages': 0, 'returned_count': 0, 'truncated': False, 'status': 'searching',
                 'requests': [], 'results': [], 'evidence_refs': [], 'total_candidates': 0}
        if len(physical_queries) > 1:
            audit.update(window_count=len(physical_queries), windows_completed=0,
                         partition_policy='Disjoint <=14-day windows, newest first; global event cap. query is logical scope; requests contain executed DSL.')
        self.query_audit.append(audit)
        self.last_query = audit
        events, completed_total, scroll_id = [], 0, None
        try:
            if requests is None: raise WazuhQueryError("Wazuh search requires the 'requests' package")
            for number, physical in enumerate(physical_queries):
                before = len(events)
                physical['size'] = min(physical['size'], limit - before)
                params = {'ignore_unavailable': True}
                if physical['size'] != 0: params['scroll'] = '1m'
                path = f'/{index_pattern}/_search'
                audit['requests'].append({'method': 'POST', 'path': path, 'params': params, 'body': deepcopy(physical)})
                self._save_query(audit)
                response = requests.post(f"{self.indexer_url}{path}?" + ('scroll=1m&' if physical['size'] != 0 else '') + 'ignore_unavailable=true',
                    auth=self.indexer_auth, headers={'Content-Type': 'application/json'}, json=physical, verify=self.verify_ssl, timeout=self.timeout)
                window_total = 0
                while True:
                    if response.status_code != 200: raise WazuhQueryError(f'Wazuh Indexer search failed: HTTP {response.status_code}')
                    payload = response.json()
                    if 'aggregations' in payload: audit['aggregations'] = payload['aggregations']
                    audit['shards'] = payload.get('_shards', {})
                    if audit['shards'].get('total') == 0:
                        audit['source_status'] = 'unavailable'
                        raise WazuhQueryError('No available index matched the requested source pattern')
                    audit['source_status'] = 'available'
                    scroll_id = payload.get('_scroll_id', scroll_id)
                    hits = payload['hits']['hits']
                    audit['pages'] += 1
                    total = payload['hits'].get('total', {})
                    total = total.get('value', 0) if isinstance(total, dict) else total
                    window_total = max(window_total, total)
                    audit['total_candidates'] = completed_total + window_total
                    events.extend(normalize_event(hit) for hit in hits[:limit-len(events)])
                    normalized = deduplicate(events)
                    audit.update(returned_count=len(events), agent_result_count=len(normalized), results=normalized,
                                 evidence_refs=[ref for event in normalized for ref in event.get('_evidence_sources') or [event.get('_evidence')]])
                    self._save_query(audit)
                    if payload.get('timed_out') or payload.get('_shards', {}).get('failed', 0):
                        raise WazuhQueryError('Wazuh Indexer search returned incomplete results')
                    if len(events) >= limit:
                        audit['truncated'] = window_total > len(events)-before or number+1 < len(physical_queries) or (bool(scroll_id) and not total)
                        break
                    if not hits or not scroll_id or len(events)-before >= window_total: break
                    body = {'scroll': '1m', 'scroll_id': scroll_id}
                    audit['requests'].append({'method': 'POST', 'path': '/_search/scroll', 'body': body})
                    self._save_query(audit)
                    response = requests.post(f'{self.indexer_url}/_search/scroll', auth=self.indexer_auth,
                                            verify=self.verify_ssl, timeout=self.timeout, json=body)
                completed_total += window_total
                if len(physical_queries) > 1: audit['windows_completed'] = number+1
                if scroll_id:
                    try: requests.delete(f'{self.indexer_url}/_search/scroll', auth=self.indexer_auth, verify=self.verify_ssl, timeout=self.timeout, json={'scroll_id': [scroll_id]})
                    except Exception: pass
                    scroll_id = None
                if len(events) >= limit: break
            if len(physical_queries) > 1:
                audit['total_candidates_exact'] = audit['windows_completed'] == len(physical_queries)
            audit['status'] = 'completed'
            debugger.record_siem_query(endpoint=f'{self.indexer_url}/{index_pattern}/_search', method='POST',
                query_filter=str(dsl_query.get('query', ''))[:120], doc_count=len(events), duration_ms=0.0, actor='WazuhLiveClient')
            return deduplicate(events)
        except WazuhQueryError as exc:
            audit.update(status='error', error=str(exc))
            raise
        except Exception as exc:
            audit.update(status='error', error=type(exc).__name__)
            raise WazuhQueryError(f'Wazuh Indexer search failed ({type(exc).__name__})') from None
        finally:
            audit['finished_at'] = datetime.now(timezone.utc).isoformat()
            audit['partial'] = bool(audit['truncated'] or (events and audit['status'] == 'error'))
            self._save_query(audit)
            if scroll_id:
                try: requests.delete(f'{self.indexer_url}/_search/scroll', auth=self.indexer_auth, verify=self.verify_ssl, timeout=self.timeout, json={'scroll_id': [scroll_id]})
                except Exception: pass

    def discover_sources(self, time_range=None):
        """Discover actual sensor/host coverage in scope; aggregate pages are audited."""
        pattern = self.cfg.get("index_pattern", "wazuh-alerts-*,wazuh-archives-*")
        catalog = {"index_pattern": pattern, "time_range": time_range, "sources": [], "query_ids": [], "status": "searching"}
        try:
            response = requests.get(f"{self.indexer_url}/{pattern}/_field_caps",
                                    params={"fields": "event.*,decoder.*,agent.*,data.*,soc_time,timestamp,location,full_log"},
                                    auth=self.indexer_auth, verify=self.verify_ssl, timeout=self.timeout)
            response.raise_for_status()
            catalog["field_caps"] = {field: {kind: {key: info.get(key) for key in ("searchable", "aggregatable")}
                                                          for kind, info in types.items()}
                                     for field, types in response.json().get("fields", {}).items()}
        except Exception as exc:
            catalog["field_caps_error"] = type(exc).__name__
        fields = catalog.get("field_caps", {})
        grouping = [field for field in ("event.dataset", "decoder.name", "agent.id")
                    if any(info.get("aggregatable") for info in fields.get(field, {}).values())]
        if not grouping:
            catalog["status"] = "unavailable"
            return catalog
        after = None
        try:
            while True:
                composite = {"size": 100, "sources": [{field: {"terms": {"field": field, "missing_bucket": True}}}
                                                       for field in grouping]}
                if after:
                    composite["after"] = after
                query = {"size": 0, "query": {"bool": {"filter": [
                    {"range": {self.time_field: self._time_range(time_range)}}]}},
                    "aggs": {"sources": {"composite": composite,
                        "aggs": {"example": {"top_hits": {"size": 1}}}}}}
                self._apply_replay_filter(query)
                self.query_context = {"purpose": "Discover available source and host coverage in the requested event scope"}
                self._query_indexer(query, index_pattern=pattern)
                catalog["query_ids"].append(self.last_query["query_id"])
                page = self.last_query.get("aggregations", {}).get("sources", {})
                for bucket in page.get("buckets", []):
                    catalog["sources"].append({"identity": bucket["key"], "document_count": bucket["doc_count"],
                                               "examples": bucket.get("example", {}).get("hits", {}).get("hits", [])})
                following = page.get("after_key")
                if not page.get("buckets") or not following or following == after:
                    break
                after = following
            catalog["status"] = "completed"
        except Exception as exc:
            catalog.update(status="error", error=type(exc).__name__)
        return catalog

    def _replay_excluded(self) -> bool:
        """Exclude the configured replay location prefix from live investigations."""
        if not self.replay_prefix:
            return False
        env = os.getenv("WAZUH_INCLUDE_REPLAY", "").strip().lower()
        if env in ("1", "true", "yes", "on"):
            return False
        return not bool(self.cfg.get("include_replay", False))

    def _apply_replay_filter(self, query: Dict[str, Any]) -> Dict[str, Any]:
        if self._replay_excluded():
            clause = {"bool": {"must_not": [{"prefix": {"location": self.replay_prefix}}]}}
            query.setdefault("query", {}).setdefault("bool", {}).setdefault("filter", []).append(clause)
        return query

    @staticmethod
    def _time_range(time_range: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        """All live searches are bounded to at most fourteen days."""
        if time_range is None:
            end = datetime.now(timezone.utc)
            start = end - timedelta(days=14)
        else:
            start = datetime.fromisoformat(time_range["gte"].replace("Z", "+00:00"))
            end = datetime.fromisoformat(time_range["lte"].replace("Z", "+00:00"))
            if start.tzinfo is None or end.tzinfo is None:
                raise ValueError("Wazuh time range must include a timezone")
            if not timedelta(0) < end - start <= timedelta(days=14):
                raise ValueError("Wazuh time range must be positive and at most 14 days")
        return {"gte": start.astimezone(timezone.utc).isoformat(),
                "lte": end.astimezone(timezone.utc).isoformat()}

    def search_alerts_by_time_window(
        self,
        start_time: str,
        end_time: str,
        min_level: Optional[int] = None,
        size: int = 100,
        ioc: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Truy vấn tìm cảnh báo theo khung giờ mà KHÔNG CẦN biết trước IOC (Time-First / Threat Hunting)."""
        threshold = (
            min_level
            if min_level is not None
            else int(os.getenv("WAZUH_TRIGGER_MIN_LEVEL") or os.getenv("WAZUH_MIN_ALERT_LEVEL") or self.cfg.get("trigger_min_level", self.cfg.get("severity_threshold", 7)))
        )
        t_range = self._time_range({"gte": start_time, "lte": end_time})
        query = {
            "size": min(max(1, size), 500),
            "query": {
                "bool": {
                    "filter": [
                        {"range": {self.time_field: t_range}},
                        {"range": {"rule.level": {"gte": threshold}}}
                    ]
                }
            },
            "sort": [{"rule.level": {"order": "desc"}}, {self.time_field: {"order": "desc"}}]
        }
        if ioc and ioc != "unknown_ioc":
            query["query"]["bool"]["should"] = [{"match_phrase": {field: ioc}} for field in
                ("data.srcip", "data.dstip", "agent.ip", "agent.name", "data.win.eventdata.sourceIp", "data.win.eventdata.destinationIp")]
            query["query"]["bool"]["should"].append({"wildcard": {"full_log": "*" + ioc + "*"}})
            query["query"]["bool"]["minimum_should_match"] = 1
        self._apply_replay_filter(query)
        return self._query_indexer(query, index_pattern="wazuh-alerts-*")

    @staticmethod
    def _port_clause(port: int) -> Dict[str, Any]:
        values = [port, str(port)]
        fields = (
            "data.dstport", "data.destinationPort", "data.destport",
            "data.win.eventdata.destinationPort",
        )
        should = [{ "term": {field: value}} for field in fields for value in values]
        return {"bool": {"should": should, "minimum_should_match": 1}}

    def search_alerts_by_rule_id(self, rule_id: str, size: int = 500,
                                 time_range: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
        query = {
            "size": min(max(1, size), 500),
            "query": {"bool": {"filter": [
                {"term": {"rule.id": str(rule_id)}},
                {"range": {self.time_field: self._time_range(time_range)}},
            ]}},
            "sort": [{self.time_field: {"order": "desc"}}],
        }
        self._apply_replay_filter(query)
        return self._query_indexer(query, index_pattern="wazuh-alerts-*")

    def search_by_document_id(self, document_id: str,
                              index_pattern: str = "wazuh-alerts-*,wazuh-archives-*") -> List[Dict[str, Any]]:
        query = {"size": 1, "query": {"ids": {"values": [str(document_id)]}}}
        return self._query_indexer(query, index_pattern=index_pattern)

    def search_portproxy_events(self, time_range: Optional[Dict[str, str]] = None,
                                size: int = 200) -> List[Dict[str, Any]]:
        """Find netsh portproxy commands across hosts (S3 pivot)."""
        query = {
            "size": min(max(1, size), 500),
            "query": {"bool": {"filter": [
                {"range": {self.time_field: self._time_range(time_range)}},
                {"bool": {"should": [
                    {"match_phrase": {"data.win.eventdata.commandLine": "portproxy"}},
                    {"match_phrase": {"data.CommandLine": "portproxy"}},
                    {"match_phrase": {"full_log": "portproxy"}},
                ], "minimum_should_match": 1}},
            ]}},
            "sort": [{self.time_field: {"order": "desc"}}],
        }
        self._apply_replay_filter(query)
        return self._query_indexer(query)

    def search_alerts_by_entities(self, source_ip: Optional[str] = None,
                                  dest_ip: Optional[str] = None,
                                  port: Optional[int] = None,
                                  rule_id: Optional[str] = None,
                                  start_time: Optional[str] = None,
                                  end_time: Optional[str] = None,
                                  size: int = 500) -> List[Dict[str, Any]]:
        filters = []
        if source_ip:
            filters.append({"bool": {"should": [
                {"match_phrase": {"data.srcip": source_ip}},
                {"match_phrase": {"data.SourceIp": source_ip}},
                {"match_phrase": {"data.win.eventdata.sourceIp": source_ip}},
            ], "minimum_should_match": 1}})
        if dest_ip:
            filters.append({"bool": {"should": [
                {"match_phrase": {"data.dstip": dest_ip}},
                {"match_phrase": {"data.DestinationIp": dest_ip}},
                {"match_phrase": {"data.win.eventdata.destinationIp": dest_ip}},
            ], "minimum_should_match": 1}})
        if port is not None:
            filters.append(self._port_clause(port))
        if rule_id:
            filters.append({"term": {"rule.id": str(rule_id)}})
        if start_time and end_time:
            filters.append({"range": {self.time_field: self._time_range(
                {"gte": start_time, "lte": end_time}
            )}})
        else:
            filters.append({"range": {self.time_field: self._time_range(None)}})
        query = {
            "size": min(max(1, size), 500),
            "query": {"bool": {"filter": filters}},
            "sort": [{self.time_field: {"order": "desc"}}],
        }
        self._apply_replay_filter(query)
        return self._query_indexer(query)

    def search_alerts_by_ioc(self, ioc: str, size: int = 500, target_timestamp: Optional[str] = None,
                             window_minutes: Optional[int] = None,
                             port: Optional[int] = None) -> List[Dict[str, Any]]:
        """Search recent alerts first; expand lookback on zero hits. Supports target_timestamp."""
        recent_hours = float(self.cfg.get("recent_hours", 1))
        if not 0 < recent_hours <= 7 * 24:
            raise ValueError("recent_hours must be greater than zero and at most 168")
        size = min(max(1, size), 500)

        is_historical = False
        if target_timestamp and str(target_timestamp).strip() not in ("None", "", "Unknown"):
            try:
                anchor = datetime.fromisoformat(str(target_timestamp).replace("Z", "+00:00"))
                if anchor.tzinfo is None:
                    anchor = anchor.replace(tzinfo=timezone.utc)
                lookback_list = [1, 6, 24]
                is_historical = True
            except Exception:
                anchor = datetime.now(timezone.utc)
                lookback_list = [recent_hours, 7 * 24, 14 * 24]
        else:
            anchor = datetime.now(timezone.utc)
            lookback_list = [recent_hours, 7 * 24, 14 * 24]

        self.last_search = {"attempts": [], "max_lookback_days": 14,
                            "status": "searching", "replay_excluded": self._replay_excluded()}
        query = {
            "size": size,
            "query": {
                "bool": {
                    "should": [
                        {"match": {"data.srcip": ioc}},
                        {"match": {"data.dstip": ioc}},
                        {"match": {"agent.ip": ioc}},
                        {"match_phrase": {"data.win.eventdata.destinationIp": ioc}},
                        {"match_phrase": {"data.win.eventdata.sourceIp": ioc}},
                        {"match_phrase": {"data.win.eventdata.commandLine": ioc}},
                        {"match_phrase": {"data.win.eventdata.targetFilename": ioc}},
                        {"match_phrase": {"data.win.eventdata.hashes": ioc}},
                        {"match_phrase": {"data.url": ioc}},
                        {"wildcard": {"full_log": f"*{ioc}*"}}
                    ],
                    "minimum_should_match": 1
                }
            },
            "sort": [{self.time_field: {"order": "desc"}}]
        }
        self._apply_replay_filter(query)
        if port is not None:
            query["query"]["bool"].setdefault("filter", []).append(self._port_clause(port))
        trigger_threshold = int(
            os.getenv("WAZUH_TRIGGER_MIN_LEVEL")
            or os.getenv("WAZUH_MIN_ALERT_LEVEL")
            or self.cfg.get("trigger_min_level", 10)
        )
        fallback_wave = None
        fallback_search_meta = None
        if window_minutes is not None:
            requested = int(window_minutes)
            if requested <= 0:
                raise ValueError("window_minutes must be greater than zero")
            lookback_minutes = [requested, 60, 360, 1440]
        else:
            lookback_minutes = [int(hours * 60) for hours in lookback_list]
        unique_lookbacks = list(dict.fromkeys(lookback_minutes))

        for idx, minutes in enumerate(unique_lookbacks):
            if is_historical:
                t_gte = (anchor - timedelta(minutes=minutes)).isoformat()
                t_lte = (anchor + timedelta(minutes=minutes)).isoformat()
            else:
                t_gte = (anchor - timedelta(minutes=minutes)).isoformat()
                t_lte = anchor.isoformat()

            time_range = self._time_range({
                "gte": t_gte,
                "lte": t_lte
            })
            bounded_query = deepcopy(query)
            existing_filter = bounded_query["query"]["bool"].get("filter", [])
            bounded_query["query"]["bool"]["filter"] = [
                {"range": {self.time_field: time_range}}
            ] + existing_filter
            attempt = {"lookback_minutes": minutes, "lookback_hours": round(minutes / 60, 6),
                       "time_range": time_range}
            self.last_search["attempts"].append(attempt)
            self.last_search["time_range"] = time_range
            def _parse_ts(e):
                ts = e.get(self.time_field) or e.get("timestamp") or ""
                try:
                    return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
                except Exception:
                    return datetime.min.replace(tzinfo=timezone.utc)

            try:
                candidates = self._query_indexer(bounded_query)
                hits = [h for h in candidates if matches_ioc(h, ioc)]
                if is_historical:
                    # Lọc bỏ các bản ghi bị lệch ingestion/replay quá xa mốc anchor (chống contamination)
                    max_allowed_delta = max(minutes * 60 * 2, 24 * 3600)
                    hits = [h for h in hits if abs((_parse_ts(h) - anchor).total_seconds()) <= max_allowed_delta]
                if not hits and self.last_query.get("truncated"):
                    raise WazuhQueryError("IOC search candidate limit reached; narrow the scope before concluding no matches")
            except WazuhQueryError:
                attempt["status"] = "error"
                self.last_search["status"] = "error"
                raise
            attempt.update({"status": "completed", "returned_count": len(hits),
                            "rejected_candidates": len(candidates) - len(hits),
                            "result_limit_reached": self.last_query.get("truncated", len(hits) >= size)})
            if hits:
                # Attack Wave Clustering: ngắt cụm nếu khoảng cách giữa 2 alert > 24 giờ
                sorted_hits = sorted(hits, key=_parse_ts)
                waves = []
                current_wave = [sorted_hits[0]]
                for prev, curr in zip(sorted_hits[:-1], sorted_hits[1:]):
                    t_prev = _parse_ts(prev)
                    t_curr = _parse_ts(curr)
                    if (t_curr - t_prev).total_seconds() > 24 * 3600:
                        waves.append(current_wave)
                        current_wave = []
                    current_wave.append(curr)
                waves.append(current_wave)

                # Ưu tiên đợt tấn công gần anchor (nếu có target_timestamp) hoặc đợt gần nhất có alert đạt ngưỡng trigger
                if is_historical:
                    def _wave_distance(w):
                        w_ts = _parse_ts(w[0])
                        return abs((w_ts - anchor).total_seconds())

                    close_waves = [w for w in waves if _wave_distance(w) <= 24 * 3600]
                    if close_waves:
                        close_high_sev = [
                            w for w in close_waves
                            if any(isinstance(h.get("rule"), dict) and h.get("rule", {}).get("level", 0) >= trigger_threshold for h in w)
                        ]
                        active_wave = min(close_high_sev, key=_wave_distance) if close_high_sev else min(close_waves, key=_wave_distance)
                    else:
                        active_wave = min(waves, key=_wave_distance)
                else:
                    high_sev_waves = [
                        w for w in waves
                        if any(isinstance(h.get("rule"), dict) and h.get("rule", {}).get("level", 0) >= trigger_threshold for h in w)
                    ]
                    active_wave = high_sev_waves[-1] if high_sev_waves else waves[-1]

                has_alert_levels = any(isinstance(h.get("rule"), dict) and "level" in h["rule"] for h in active_wave)
                has_trigger_severity = (
                    any(isinstance(h.get("rule"), dict) and h.get("rule", {}).get("level", 0) >= trigger_threshold for h in active_wave)
                    if has_alert_levels
                    else True  # Tương thích ngược cho mock events không có trường rule trong unit test
                )

                search_meta = {
                    "status": "matched",
                    "time_range": time_range,
                    "total_waves_detected": len(waves),
                    "active_wave_count": len(active_wave),
                    "waves": [
                        {
                            "wave_index": w_idx + 1,
                            "count": len(w),
                            "first_seen": w[0].get(self.time_field) or w[0].get("timestamp"),
                            "last_seen": w[-1].get(self.time_field) or w[-1].get("timestamp")
                        }
                        for w_idx, w in enumerate(waves)
                    ]
                }

                # Nếu đã có cảnh báo đạt ngưỡng kích hoạt (hoặc đây là cửa sổ cuối cùng) -> Dừng ngay
                is_last_window = (idx == len(unique_lookbacks) - 1)
                if has_trigger_severity or is_last_window:
                    self.last_search.update(search_meta)
                    return active_wave
                else:
                    # Lưu lại làm fallback nếu các cửa sổ sau không tìm thấy gì tốt hơn
                    if fallback_wave is None:
                        fallback_wave = active_wave
                        fallback_search_meta = search_meta

        if fallback_wave is not None:
            self.last_search.update(fallback_search_meta)
            return fallback_wave
        self.last_search["status"] = "not_found"
        if self._replay_excluded():
            self.last_search["warning"] = (
                f"{self.replay_prefix} records were excluded; set WAZUH_INCLUDE_REPLAY=1 "
                "to query a replay export."
            )
        return []

    def enrich_endpoint_telemetry(self, dest_ip: str, size: int = 500,
                                  time_range: Optional[Dict[str, str]] = None,
                                  agent_ids: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        """Truy xuất viễn trắc endpoint toàn diện (Windows Sysmon, Linux Auditd, Auth) theo danh tính máy trạm."""
        return self.search_sysmon_events(dest_ip=dest_ip, size=size, time_range=time_range, agent_ids=agent_ids)

    def search_sysmon_events(self, dest_ip: str, size: int = 500,
                             time_range: Optional[Dict[str, str]] = None,
                             agent_ids: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        """Retrieve endpoint telemetry (Windows, Linux, auth) scoped to its identity."""
        identities = [{"term": {"agent.id": aid}} for aid in (agent_ids or []) if aid != "000"]
        if not identities:
            if not dest_ip or dest_ip == "Unknown":
                return []
            identities = [{"match_phrase": {"agent.ip": dest_ip}}]
        query = {
            "size": min(max(1, size), 500),
            "query": {
                "bool": {
                    "filter": [{"range": {self.time_field: self._time_range(time_range)}}],
                    "should": identities,
                    "minimum_should_match": 1
                }
            },
            "sort": [{self.time_field: {"order": "desc"}}]
        }
        self._apply_replay_filter(query)
        return self._query_indexer(query)

    def search_network_events(self, src_ip: str, size: int = 500,
                              time_range: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
        """Tìm kiếm sự kiện lưu lượng mạng (Firewall / Zeek / Suricata) trên Wazuh Indexer."""
        query = {
            "size": min(max(1, size), 500),
            "query": {
                "bool": {
                    "filter": [{"range": {self.time_field: self._time_range(time_range)}}],
                    "should": [
                        {"match": {"data.srcip": src_ip}},
                        {"match": {"data.dstip": src_ip}},
                        {"match_phrase": {"data.win.eventdata.destinationIp": src_ip}},
                        {"match_phrase": {"data.win.eventdata.sourceIp": src_ip}},
                        {"wildcard": {"full_log": f"*{src_ip}*"}}
                    ],
                    "minimum_should_match": 1
                }
            },
            "sort": [{self.time_field: {"order": "desc"}}]
        }
        self._apply_replay_filter(query)
        return [h for h in self._query_indexer(query) if matches_ioc(h, src_ip)]
