# Hướng dẫn Kết nối Cụm Wazuh SIEM Live trên Docker

> **Tài liệu thuộc phân vùng:** `docs/guides/`  
> **Mục tiêu:** Hướng dẫn cấu hình kết nối mạng giữa container `soc-agent` và cụm máy chủ Wazuh Manager / OpenSearch Indexer đang hoạt động.

---

## 1. Yêu cầu Tiên quyết về Mạng

Cụm Wazuh SIEM chạy trên Docker Desktop thường sử dụng network riêng (ví dụ: `wazuh-docker_default`). Để container `soc-agent` có thể gửi request HTTP(S) sang Wazuh Indexer và Wazuh Manager, cần kết nối chung network:

1. **Kiểm tra tên mạng Docker của Wazuh:**
   ```powershell
   docker network ls
   ```
   *(Tìm mạng có tên tương tự `wazuh-docker_default` hoặc `wazuh_default`).*

2. **Cấu hình `docker-compose.yml` trong `soc-agent`:**
   Mở `docker-compose.yml`, kiểm tra khối `networks:` ở cuối file:
   ```yaml
   networks:
     default:
       name: wazuh-docker_default
       external: true
   ```

---

## 2. Cấu hình Tham số Kết nối qua Doppler

Truy cập [dashboard.doppler.com](https://dashboard.doppler.com/) $\rightarrow$ Project `soc-agent` $\rightarrow$ Config `dev` và cập nhật:

```properties
WAZUH_API_URL=https://wazuh.manager:55000
WAZUH_API_USER=wazuh-wui
WAZUH_API_PASSWORD=<mật_khẩu_wui_của_bạn>
WAZUH_INDEXER_URL=https://wazuh.indexer:9200
WAZUH_INDEXER_USER=admin
WAZUH_INDEXER_PASSWORD=<mật_khẩu_indexer_của_bạn>
```

*(Lưu ý: Agent tự động bỏ qua kiểm tra SSL self-signed certificate khi chạy trong môi trường Lab nội bộ).*

---

## 3. Khởi chạy & Kiểm tra Kết nối

1. **Khởi động lại container với cấu hình mạng mới:**
   ```powershell
   doppler run -- docker compose up -d --force-recreate soc-agent
   ```

2. **Chạy script kiểm tra kết nối Wazuh API:**
   ```powershell
   docker exec -w /app soc-agent-server python scripts/inspect_live_evidence.py
   ```

3. **Chạy điều tra một ca Live:**
   ```powershell
   doppler run -- docker compose run --rm soc-cli --mode wazuh_live --ioc 10.10.50.25 --output-dir ./reports/live_test_01
   ```
