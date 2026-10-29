import pytest
from orchestrator.wazuh_api_client import WazuhLiveClient, load_wazuh_config

def test_load_wazuh_config():
    """Kiểm tra cấu hình Wazuh API client được nạp chuẩn xác từ config.json."""
    cfg = load_wazuh_config()
    assert "indexer_url" in cfg
    assert "api_url" in cfg
    assert cfg["indexer_user"] == "admin"

def test_wazuh_live_client_connection():
    """Kiểm tra kết nối thời gian thực tới cụm Docker Wazuh (Port 9200 và 55000)."""
    client = WazuhLiveClient()
    status = client.check_connection()
    # Kiểm tra Indexer và Manager đều trả về True
    assert status["indexer"] is True
    assert status["manager"] is True
    assert "cluster_info" in status
    assert len(status["errors"]) == 0

def test_wazuh_live_client_query():
    """Kiểm tra khả năng gửi truy vấn OpenSearch DSL tới Wazuh Indexer."""
    client = WazuhLiveClient()
    hits = client._query_indexer({"size": 2, "query": {"match_all": {}}})
    assert isinstance(hits, list)
    assert len(hits) > 0
    assert "rule" in hits[0]
