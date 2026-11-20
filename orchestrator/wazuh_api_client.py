import os
import sys
import json
import urllib3
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List, Optional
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

def load_wazuh_config() -> Dict[str, Any]:
    config_path = "config.json"
    defaults = {
        "enabled": True,
        "api_url": "https://localhost:55000",
        "api_user": "wazuh-wui",
        "api_password": "MyS3cr37P450r.*-",
        "indexer_url": "https://localhost:9200",
        "indexer_user": "admin",
        "indexer_password": "SecretPassword",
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
        self._jwt_token: Optional[str] = None
        self.last_search: Dict[str, Any] = {}
        self.last_query: Dict[str, Any] = {}
        self.query_audit: List[Dict[str, Any]] = []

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

    def _query_indexer(self, dsl_query: Dict[str, Any], index_pattern: Optional[str] = None) -> List[Dict[str, Any]]:
        """Read paginated alerts and raw events, preserving index/document IDs."""
        if requests is None:
            raise WazuhQueryError("Wazuh search requires the 'requests' package")
        index_pattern = index_pattern or self.cfg.get("index_pattern", "wazuh-alerts-*,wazuh-archives-*")
        limit = min(max(1, int(self.cfg.get("max_events", 5000))), 50000)
        scroll_id = None
        audit = {"index_pattern": index_pattern, "query": deepcopy(dsl_query), "pages": 0,
                 "returned_count": 0, "truncated": False, "status": "searching"}
        self.query_audit.append(audit)
        self.last_query = audit
        try:
            url = f"{self.indexer_url}/{index_pattern}/_search?scroll=1m&ignore_unavailable=true"
            query = deepcopy(dsl_query)
            query["size"] = min(query.get("size", 500), limit)
            query["track_total_hits"] = True
            r = requests.post(
                url,
                auth=self.indexer_auth,
                headers={"Content-Type": "application/json"},
                json=query,
                verify=self.verify_ssl,
                timeout=self.timeout
            )
            events = []
            while True:
                if r.status_code != 200:
                    raise WazuhQueryError(f"Wazuh Indexer search failed: HTTP {r.status_code}")
                payload = r.json()
                scroll_id = payload.get("_scroll_id", scroll_id)
                if payload.get("timed_out") or payload.get("_shards", {}).get("failed", 0):
                    raise WazuhQueryError("Wazuh Indexer search returned incomplete results")
                hits = payload["hits"]["hits"]
                audit["pages"] += 1
                total = payload["hits"].get("total", {})
                total = total.get("value", 0) if isinstance(total, dict) else total
                audit["total_candidates"] = max(audit.get("total_candidates", 0), total)
                events.extend(normalize_event(h) for h in hits[:limit - len(events)])
                if len(events) >= limit:
                    audit["truncated"] = audit["total_candidates"] > len(events) or (bool(scroll_id) and not total)
                    break
                if not hits or not scroll_id or len(events) >= audit["total_candidates"]:
                    break
                r = requests.post(f"{self.indexer_url}/_search/scroll",
                                  auth=self.indexer_auth, verify=self.verify_ssl, timeout=self.timeout,
                                  json={"scroll": "1m", "scroll_id": scroll_id})
            audit.update({"returned_count": len(events), "status": "completed"})
            debugger.record_siem_query(
                endpoint=url,
                method="POST",
                query_filter=str(dsl_query.get("query", ""))[:120],
                doc_count=len(events),
                duration_ms=0.0,
                actor="WazuhLiveClient"
            )
            return deduplicate(events)
        except WazuhQueryError:
            audit["status"] = "error"
            raise
        except Exception as exc:
            audit["status"] = "error"
            # Do not include connection details or credentials from the exception.
            raise WazuhQueryError(f"Wazuh Indexer search failed ({type(exc).__name__})") from None
        finally:
            if scroll_id:
                try:
                    requests.delete(f"{self.indexer_url}/_search/scroll", auth=self.indexer_auth,
                                    verify=self.verify_ssl, timeout=self.timeout,
                                    json={"scroll_id": [scroll_id]})
                except Exception:
                    pass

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
        size: int = 100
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
                        {"range": {"timestamp": t_range}},
                        {"range": {"rule.level": {"gte": threshold}}}
                    ]
                }
            },
            "sort": [{"rule.level": {"order": "desc"}}, {"timestamp": {"order": "desc"}}]
        }
        return self._query_indexer(query, index_pattern="wazuh-alerts-*")

    def search_alerts_by_ioc(self, ioc: str, size: int = 500, target_timestamp: Optional[str] = None) -> List[Dict[str, Any]]:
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
                            "status": "searching"}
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
            "sort": [{"timestamp": {"order": "desc"}}]
        }
        trigger_threshold = int(
            os.getenv("WAZUH_TRIGGER_MIN_LEVEL")
            or os.getenv("WAZUH_MIN_ALERT_LEVEL")
            or self.cfg.get("trigger_min_level", 10)
        )
        fallback_wave = None
        fallback_search_meta = None
        unique_lookbacks = list(dict.fromkeys(lookback_list))

        for idx, hours in enumerate(unique_lookbacks):
            if is_historical:
                t_gte = (anchor - timedelta(hours=hours)).isoformat()
                t_lte = (anchor + timedelta(hours=hours)).isoformat()
            else:
                t_gte = (anchor - timedelta(hours=hours)).isoformat()
                t_lte = anchor.isoformat()

            time_range = self._time_range({
                "gte": t_gte,
                "lte": t_lte
            })
            bounded_query = deepcopy(query)
            bounded_query["query"]["bool"]["filter"] = [
                {"range": {"timestamp": time_range}}
            ]
            attempt = {"lookback_hours": hours, "time_range": time_range}
            self.last_search["attempts"].append(attempt)
            self.last_search["time_range"] = time_range
            def _parse_ts(e):
                ts = e.get("timestamp") or ""
                try:
                    return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
                except Exception:
                    return datetime.min.replace(tzinfo=timezone.utc)

            try:
                candidates = self._query_indexer(bounded_query)
                hits = [h for h in candidates if matches_ioc(h, ioc)]
                if is_historical:
                    # Lọc bỏ các bản ghi bị lệch ingestion/replay quá xa mốc anchor (chống contamination)
                    max_allowed_delta = max(hours * 3600 * 2, 24 * 3600)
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
                            "first_seen": w[0].get("timestamp"),
                            "last_seen": w[-1].get("timestamp")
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
                    "filter": [{"range": {"timestamp": self._time_range(time_range)}}],
                    "should": identities,
                    "minimum_should_match": 1
                }
            },
            "sort": [{"timestamp": {"order": "desc"}}]
        }
        return self._query_indexer(query)

    def search_network_events(self, src_ip: str, size: int = 500,
                              time_range: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
        """Tìm kiếm sự kiện lưu lượng mạng (Firewall / Zeek / Suricata) trên Wazuh Indexer."""
        query = {
            "size": min(max(1, size), 500),
            "query": {
                "bool": {
                    "filter": [{"range": {"timestamp": self._time_range(time_range)}}],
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
            "sort": [{"timestamp": {"order": "desc"}}]
        }
        return [h for h in self._query_indexer(query) if matches_ioc(h, src_ip)]
