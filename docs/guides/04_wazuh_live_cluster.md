# Hướng dẫn Kết nối Cụm Wazuh SIEM Live trên Docker

> **Tài liệu thuộc phân vùng:** `docs/guides/`  
> **Mục tiêu:** Hướng dẫn cấu hình kết nối mạng giữa container `soc-agent` và cụm máy chủ Wazuh Manager / OpenSearch Indexer đang hoạt động.

---

## 1. Yêu cầu Tiên quyết về Mạng

Cụm Wazuh SIEM chạy trên Docker Desktop dùng network `docker_default`. Để container `soc-agent` gửi request HTTP(S) sang Wazuh Indexer và Manager, cần kết nối chung network:

> **Lab facts đã kiểm chứng (2026-11-24):**
> - Từ Windows host, Manager API publish `15150 -> 55000`; trong Docker network vẫn dùng `https://wazuh.manager:55000`.
> - Custom rules đang mount từ `docker/wazuh_local_rules.xml`, không phải `docker/wazuh_rules/local_rules.xml`.
> - Decoder Dovecot có thể bị bind-mount drift; kiểm tra `docker inspect docker-wazuh.manager-1` và recreate Manager nếu thiếu mount.
> - `soc-agent` mount thêm `./docs`, `./README.md`, `./.agents`; recreate container nếu `docker inspect` không thấy các mount này.

1. **Kiểm tra tên mạng Docker của Wazuh:**
   ```powershell
   docker network ls
   ```
   *(Tìm mạng `docker_default`).*

2. **Cấu hình `docker-compose.yml` trong `soc-agent`:**
   Mở `docker-compose.yml`, kiểm tra khối `networks:` ở cuối file:
   ```yaml
   networks:
     default:
       name: docker_default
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

1. **Khởi động lại container với cấu hình mạng/mount mới:**
   ```powershell
   doppler run -- docker compose up -d --force-recreate soc-agent
   docker inspect soc-agent-server --format '{{json .Mounts}}'
   ```
   *(Nếu thiếu `docs`/`README.md`/`.agents`, container đang chạy compose cũ — recreate lại.)*

2. **Chạy script kiểm tra kết nối Wazuh API:**
   ```powershell
   docker exec -w /app soc-agent-server python scripts/inspect_live_evidence.py
   ```

3. **Chạy điều tra một ca Live:**
   ```powershell
   doppler run -- docker compose run --rm soc-cli --mode wazuh_live --ioc 10.10.50.25 --output-dir ./reports/live_test_01
   ```
