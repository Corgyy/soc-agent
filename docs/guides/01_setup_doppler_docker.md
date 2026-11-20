# Hướng dẫn Thiết lập Doppler & Môi trường Docker

> **Tài liệu thuộc phân vùng:** `docs/guides/`  
> **Mục tiêu:** Cung cấp quy trình từng bước cấu hình quản lý Secret qua Doppler Cloud và khởi chạy dịch vụ qua Docker Compose.

---

## 1. Tổng quan cơ chế Bảo mật Doppler

Hệ thống tuân thủ nghiêm ngặt nguyên tắc **Zero-Secret in Code / Zero-Secret in VCS**:
- Tuyệt đối không lưu API Key trong file `.env`, `config.json` hay mã nguồn Python.
- Toàn bộ secret được cấp phát động trực tiếp vào RAM của tiến trình khi khởi chạy bằng tiền tố `doppler run --`.

### Danh mục biến môi trường trên Doppler (Project: `soc-agent`, Config: `dev`):

| Tên biến | Bắt buộc | Mục đích sử dụng |
| :--- | :---: | :--- |
| `DEEPSEEK_API_KEY` | **Có** | API Key cho mô hình suy luận DeepSeek (Touchpoint Triage & IR Report) |
| `DEEPSEEK_BASE_URL` | Không | Mặc định: `https://api.deepseek.com` |
| `DEEPSEEK_MODEL` | Không | Mặc định: `deepseek-chat` |
| `OPENAI_API_KEY` | Không | Dùng khi muốn chuyển sang gpt-4o-mini |
| `LANGSMITH_TRACING` | Tùy chọn | Bật bắt vết: `true` |
| `LANGSMITH_API_KEY` | Tùy chọn | API Key LangSmith Cloud để vẽ Trace & Latency đồ thị |
| `LANGSMITH_PROJECT` | Tùy chọn | Project name trên LangSmith: `soc-incident-response` |
| `VT_API_KEY` | Tùy chọn | Tra cứu tình báo danh tiếng VirusTotal |
| `ABUSEIPDB_API_KEY`| Tùy chọn | Tra cứu điểm số AbuseIPDB |
| `WAZUH_API_USER` | Tùy chọn | Tài khoản API Wazuh Manager (mặc định: `wazuh-wui`) |
| `WAZUH_INDEXER_URL`| Tùy chọn | URL cụm OpenSearch Indexer (mặc định: `https://wazuh.indexer:9200`) |

---

## 2. Quy trình Cài đặt & Liên kết Doppler CLI (Làm 1 lần)

1. **Cài đặt Doppler CLI trên Windows:**
   ```powershell
   winget install doppler.doppler
   ```
   *(Sau khi cài đặt, mở lại PowerShell mới để cập nhật PATH).*

2. **Đăng nhập và thiết lập liên kết dự án:**
   ```powershell
   cd C:\Users\mcbao\Desktop\soc-agent
   doppler login
   doppler setup
   # Chọn Project: soc-agent
   # Chọn Config: dev
   ```

3. **Kiểm tra kết nối và nạp secret:**
   ```powershell
   doppler secrets
   ```

---

## 3. Khởi chạy Hệ thống qua Docker Compose (Khuyến nghị)

Trong `docker-compose.yml`, dịch vụ chính `soc-agent` đã được cấu hình bind-mount các thư mục mã nguồn (`orchestrator`, `skills`, `resources`, `scripts`, `data`, `reports`) giúp cập nhật code tức thì mà không cần build lại image.

```powershell
# 1. Khởi động Máy chủ LangGraph Studio API (chạy ngầm - daemon):
doppler run -- docker compose up -d soc-agent

# 2. Kiểm tra trạng thái máy chủ đang hoạt động:
docker ps
# Kiểm tra log nếu cần:
docker logs -f soc-agent-server

# 3. Chạy điều tra nhanh qua CLI trong container:
doppler run -- docker compose run --rm soc-cli --ioc 10.10.40.10 --mode wazuh_offline

# 4. Tắt máy chủ khi kết thúc phiên làm việc:
docker compose down
```

---

## 4. Chạy trực tiếp qua Python trên máy Host (Local Development)

Nếu bạn không muốn dùng Docker mà muốn chạy trực tiếp bằng Python trên máy tính:

```powershell
# 1. Kích hoạt môi trường ảo:
cd C:\Users\mcbao\Desktop\soc-agent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. Chạy máy chủ Studio Server:
doppler run -- python run_server.py

# 3. Hoặc chạy CLI trực tiếp:
doppler run -- python main.py --mode wazuh_offline --ioc 10.10.40.10 --alert-file ./data/ossec-alerts-13.json
```
