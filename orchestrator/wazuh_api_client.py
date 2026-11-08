import os
import sys
import json
import urllib3
from typing import Dict, Any, List, Optional, Tuple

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
        "timeout": 5
    }
    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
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

    return defaults

class WazuhLiveClient:
    """
    Client kết nối trực tiếp cụm Live Wazuh SIEM qua REST API (Mode 3):
    - Wazuh Indexer (Port 9200): OpenSearch DSL queries tìm kiếm logs/alerts thời gian thực.
    - Wazuh Manager (Port 55000): Wazuh REST API lấy metadata Agents, Rules, Syscheck.
    """
    def __init__(self, cfg: Optional[Dict[str, Any]] = None):
        self.cfg = cfg or load_wazuh_config()
        self.indexer_url = self.cfg["indexer_url"].rstrip("/")
        self.indexer_auth = (self.cfg["indexer_user"], self.cfg["indexer_password"])
        self.api_url = self.cfg["api_url"].rstrip("/")
        self.api_auth = (self.cfg["api_user"], self.cfg["api_password"])
        self.verify_ssl = self.cfg.get("verify_ssl", False)
        self.timeout = self.cfg.get("timeout", 5)
        self._jwt_token: Optional[str] = None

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

    def _query_indexer(self, dsl_query: Dict[str, Any], index_pattern: str = "wazuh-alerts-*") -> List[Dict[str, Any]]:
        """Gửi truy vấn OpenSearch DSL tới Wazuh Indexer."""
        if requests is None:
            return []
        try:
            url = f"{self.indexer_url}/{index_pattern}/_search"
            r = requests.post(
                url,
                auth=self.indexer_auth,
                headers={"Content-Type": "application/json"},
                json=dsl_query,
                verify=self.verify_ssl,
                timeout=self.timeout
            )
            if r.status_code == 200:
                hits = r.json().get("hits", {}).get("hits", [])
                return [h.get("_source", h) for h in hits]
            return []
        except Exception:
            return []

    def search_alerts_by_ioc(self, ioc: str, size: int = 500) -> List[Dict[str, Any]]:
        """Tìm kiếm cảnh báo liên quan đến IOC mục tiêu."""
        query = {
            "size": size,
            "query": {
                "bool": {
                    "should": [
                        {"match": {"data.srcip": ioc}},
                        {"match": {"data.dstip": ioc}},
                        {"match": {"agent.ip": ioc}},
                        {"wildcard": {"full_log": f"*{ioc}*"}}
                    ],
                    "minimum_should_match": 1
                }
            },
            "sort": [{"timestamp": {"order": "desc"}}]
        }
        return self._query_indexer(query)

    def search_sysmon_events(self, dest_ip: str, size: int = 500) -> List[Dict[str, Any]]:
        """Tìm kiếm sự kiện Sysmon Host Forensics trên Wazuh Indexer."""
        query = {
            "size": size,
            "query": {
                "bool": {
                    "should": [
                        {"match": {"data.win.eventdata.DestinationIp": dest_ip}},
                        {"match": {"agent.ip": dest_ip}},
                        {"match": {"rule.groups": "sysmon"}}
                    ],
                    "minimum_should_match": 1
                }
            },
            "sort": [{"timestamp": {"order": "desc"}}]
        }
        return self._query_indexer(query)

    def search_network_events(self, src_ip: str, size: int = 500) -> List[Dict[str, Any]]:
        """Tìm kiếm sự kiện lưu lượng mạng (Firewall / Zeek / Suricata) trên Wazuh Indexer."""
        query = {
            "size": size,
            "query": {
                "bool": {
                    "should": [
                        {"match": {"data.srcip": src_ip}},
                        {"match": {"data.dstip": src_ip}}
                    ],
                    "minimum_should_match": 1
                }
            },
            "sort": [{"timestamp": {"order": "desc"}}]
        }
        return self._query_indexer(query)
