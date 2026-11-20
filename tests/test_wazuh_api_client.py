import pytest
from orchestrator.wazuh_api_client import WazuhLiveClient, load_wazuh_config


def is_wazuh_live_available() -> bool:
    """Kiểm tra cụm Wazuh Live Docker có đang hoạt động hay không (Zero-Crash)."""
    try:
        client = WazuhLiveClient()
        status = client.check_connection()
        return status.get("indexer") is True and status.get("manager") is True
    except Exception:
        return False


def test_load_wazuh_config():
    """Kiểm tra cấu hình Wazuh API client được nạp chuẩn xác từ config.json."""
    cfg = load_wazuh_config()
    assert "indexer_url" in cfg
    assert "api_url" in cfg
    assert cfg["indexer_user"] == "admin"


@pytest.mark.live
@pytest.mark.skipif(
    not is_wazuh_live_available(),
    reason="Cụm Docker Wazuh Live (Port 9200/55000) không hoạt động; tự động bỏ qua kiểm thử Live Cluster."
)
def test_wazuh_live_client_connection():
    """Kiểm tra kết nối thời gian thực tới cụm Docker Wazuh (Port 9200 và 55000)."""
    client = WazuhLiveClient()
    status = client.check_connection()
    # Kiểm tra Indexer và Manager đều trả về True
    assert status["indexer"] is True
    assert status["manager"] is True
    assert "cluster_info" in status
    assert len(status["errors"]) == 0


@pytest.mark.live
@pytest.mark.skipif(
    not is_wazuh_live_available(),
    reason="Cụm Docker Wazuh Live (Port 9200/55000) không hoạt động; tự động bỏ qua kiểm thử Live Cluster."
)
def test_wazuh_live_client_query():
    """Kiểm tra khả năng gửi truy vấn OpenSearch DSL tới Wazuh Indexer."""
    client = WazuhLiveClient()
    hits = client._query_indexer({"size": 2, "query": {"match_all": {}}})
    assert isinstance(hits, list)
    assert len(hits) > 0
    assert "rule" in hits[0]
