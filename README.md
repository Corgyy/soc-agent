# SOC Incident Response Multi-Agent Orchestrator

Hệ thống tự động hóa điều tra sự cố an ninh mạng (SOC Incident Response) xây dựng trên **LangGraph StateGraph** kết hợp mô hình suy luận **DeepSeek LLM** (hoặc OpenAI). Hệ thống tiếp nhận đầu vào là chỉ số xâm nhập (**Target IOC**) hoặc mốc thời gian (**Zero-IOC Hunting**), tự động phân tích cảnh báo Wazuh / Suricata IDS, log Sysmon, luồng mạng (Network Streams), trinh sát OSINT và xuất báo cáo sự cố toàn diện theo chuẩn **MITRE ATT&CK**.

Toàn bộ API Key và thông tin bảo mật được quản lý tập trung an toàn qua **Doppler** (không lưu file `.env` chứa secret trong repository).

---

## 📚 Hệ Thống Tài Liệu (Documentation Hub)

Dự án áp dụng cấu trúc tài liệu theo mô hình tiêu chuẩn **Diátaxis**:

* 📘 **Hướng dẫn vận hành chi tiết (How-To Guides)**:
  * [01 - Hướng dẫn Cài đặt Doppler & Docker](docs/guides/01_setup_doppler_docker.md)
  * [02 - Hướng dẫn Điều tra Trực quan trên LangGraph Studio UI](docs/guides/02_studio_interactive_ui.md)
  * [03 - Hướng dẫn Điều tra Wazuh Offline với Logs Thực tế](docs/guides/03_wazuh_offline_mode.md)
  * [04 - Hướng dẫn Tích hợp Wazuh SIEM Live Cluster](docs/guides/04_wazuh_live_cluster.md)
* 📊 **Đánh giá & Kiểm nghiệm (Evaluation)**:
  * [Khung Đánh giá 4 Trụ Cột (Latency, Accuracy, Verification, Cost)](docs/evaluation/evaluation_framework.md)
  * [Tổng hợp 3 Kịch bản Lab & Mốc Thời gian Thực tế](docs/evaluation/lab_scenarios_truth.md)
  * [Hướng dẫn Điều tra Tổng quát & Báo cáo Bằng chứng](docs/evaluation/INVESTIGATION_GUIDE.md)
* 🎓 **Hồ sơ Đồ án & Ground Truth (Academic Dossier)**:
  * Toàn bộ tài liệu học thuật, báo cáo nhóm (`Nhom3.docx`, `thesis_office/`) và bộ đáp án chuẩn được lưu trữ tập trung tại baocao/README.md (workspace baocao bên ngoài; chưa có trong checkout này) và baocao/ground-truth.md (workspace baocao bên ngoài; chưa có trong checkout này).

---

## 🔐 1. Cài đặt & Cấu hình Doppler (Quản lý API Key)

### Bước 1: Chuẩn bị trên Doppler Cloud
1. Truy cập [dashboard.doppler.com](https://dashboard.doppler.com/) và đăng ký/đăng nhập tài khoản.
2. Vào project **`soc-agent`** $\rightarrow$ môi trường **`dev`** (Development).
3. Đảm bảo các secret cần thiết đã được cấu hình:
   * `DEEPSEEK_API_KEY`: API key DeepSeek suy luận điều tra.
   * `DEEPSEEK_BASE_URL`: `https://api.deepseek.com`
   * `DEEPSEEK_MODEL`: `deepseek-chat`
   * `VT_API_KEY`: VirusTotal API key tra cứu OSINT.
   * `LANGSMITH_API_KEY`: LangSmith API key giám sát trace.
   * `LANGSMITH_TRACING`: `true`
   * `LANGSMITH_PROJECT`: `soc-incident-response`
   * `WAZUH_*` *(Tùy chọn khi chạy Live)*: URL, credentials kết nối Indexer & Manager.

> Repo không chứa credential Wazuh mặc định; toàn bộ `WAZUH_API_PASSWORD`/`WAZUH_INDEXER_PASSWORD` phải được cấp qua Doppler hoặc biến môi trường.

### Bước 2: Cài đặt Doppler CLI trên máy tính
Mở PowerShell và chạy lệnh:
```powershell
winget install doppler.doppler
```
*(Sau khi cài xong, khởi động lại PowerShell để nhận lệnh `doppler`).*

### Bước 3: Đăng nhập & Liên kết Dự án (Chỉ làm 1 lần)
Tại thư mục gốc của project `soc-agent`, chạy:
```powershell
# 1. Đăng nhập (trình duyệt sẽ tự mở để xác thực)
doppler login

# 2. Liên kết thư mục với project trên cloud
doppler setup
# Chọn Project: soc-agent
# Chọn Config: dev
```

---

## 🚀 2. Chạy Dự án

Doppler sẽ tự động nạp toàn bộ API key trực tiếp vào bộ nhớ RAM khi chạy lệnh (thông qua tiền tố `doppler run --`).

### Cách A: Chạy bằng Docker (Khuyến nghị)
```bash
# Khởi động Máy chủ Studio giao diện trực quan (cổng 2024):
doppler run -- docker compose up -d soc-agent

# Hoặc chạy điều tra nhanh qua dòng lệnh (CLI):
doppler run -- docker compose run --rm soc-cli --ioc 40.80.148.42

# Mini-SOAR listener (profile listener):
doppler run -- docker compose --profile listener up -d soc-listener

# Dừng dịch vụ khi xong:
docker compose down
```

### Cách B: Chạy trực tiếp bằng Python (Local)
```powershell
# Tạo môi trường ảo và cài đặt thư viện (lần đầu)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Khởi động Máy chủ Studio giao diện trực quan:
doppler run -- python run_server.py

# Hoặc chạy điều tra nhanh qua dòng lệnh (CLI):
doppler run -- python main.py --ioc 40.80.148.42

# Selector nâng cao:
doppler run -- python main.py --ioc 10.10.50.25:4444 --mode wazuh_live   # IP:Port
doppler run -- python main.py --rule-id 100100 --mode wazuh_live
doppler run -- python main.py --document-id Q_M91KEBeQJcZ7Z3k9Fd --mode wazuh_live
doppler run -- python main.py --source-ip 10.10.20.1 --dest-ip 10.10.40.11 --port 22 --mode wazuh_live
```

IOC dạng câu tự nhiên được trích xuất IP/domain/hash đầu tiên; nếu không có IOC hợp lệ, input bị từ chối (`INVALID_INPUT`).

---

## 🖥️ 3. Truy cập LangGraph Studio & Chạy 4 Chế Độ Tương Tác

1. Sau khi khởi động máy chủ (bằng Docker hoặc Python), mở trình duyệt truy cập:  
   👉 **[https://smith.langchain.com/studio/?baseUrl=http://127.0.0.1:2024](https://smith.langchain.com/studio/?baseUrl=http://127.0.0.1:2024)**  
   *(Nếu Chrome báo lỗi kết nối, vào biểu tượng cài đặt bên trái thanh URL $\rightarrow$ chuyển **"Local network access"** hoặc **"Apps on device"** sang **Allow** rồi tải lại trang).*

> **Bảo mật lab:** API `:2024` không có authentication và chỉ bind `127.0.0.1`. CORS đã giới hạn về origin Studio/Web (`http://localhost:8080`, `http://127.0.0.1:8080`; giữ thêm `:3000` cho tương thích). Không mở cổng ra mạng ngoài khi chưa thêm reverse proxy/auth.

2. Tại bảng **Inputs** bên trái, hệ thống hỗ trợ **4 chế độ điều tra chuyên biệt**:

| Chế độ (`mode`) | Mục đích | Nguồn dữ liệu | Payload mẫu (Copy & Paste) |
| :--- | :--- | :--- | :--- |
| **`benchmark`** | Đánh giá độc lập 3 skill (Host, Network, OSINT) | `data/logs_json/` | `{"ioc": "BENCHMARK_TARGET", "mode": "benchmark"}` |
| **`botsv1_offline`** | Điều tra chuỗi tấn công Splunk BOTSv1 | `data/botsv1/` | `{"ioc": "40.80.148.42", "mode": "botsv1_offline"}` |
| **`wazuh_offline`** | Điều tra ngoại tuyến từ file export Wazuh SIEM | `data/wazuh_share/` (`ossec-alerts-13.json`, `ossec-archive-13.json`) | Xem mẫu bên dưới |
| **`wazuh_live`** | Điều tra trực tiếp trên cụm Wazuh SIEM Cluster | Cụm OpenSearch Indexer (9200) & Manager (55000) | Xem mẫu bên dưới |

### Chi tiết Payload cho `wazuh_offline`:
Dựa trên kịch bản thực tế đã kiểm nghiệm (Ground Truth (workspace baocao bên ngoài; chưa có trong checkout này)):
* **Kịch bản 1 - Phishing DOCX & Macro Execution:**
  ```json
  {
    "ioc": "192.168.1.166",
    "mode": "wazuh_offline"
  }
  ```
* **Kịch bản 2 - SSH Brute Force Attacker:**
  ```json
  {
    "ioc": "192.168.1.189",
    "mode": "wazuh_offline"
  }
  ```
* **Kịch bản 3 - Reverse Shell / C2 Callback:**
  ```json
  {
    "ioc": "192.168.1.168",
    "mode": "wazuh_offline"
  }
  ```
* **Săn lùng không cần IOC (Zero-IOC Hunting theo mốc thời gian):**
  ```json
  {
    "target_timestamp": "2026-11-13T16:00:00Z",
    "mode": "wazuh_offline"
  }
  ```

### Chi tiết Payload cho `wazuh_live`:
* **Theo chỉ số IOC:**
  ```json
  {
    "ioc": "192.168.1.166",
    "mode": "wazuh_live"
  }
  ```
* **Săn lùng theo thời gian (Zero-IOC Hunting):**
  ```json
  {
    "target_timestamp": "2026-11-13T10:00:00Z",
    "mode": "wazuh_live"
  }
  ```

3. Nhấn **Submit ▶️** để quan sát đồ thị LangGraph rẽ nhánh song song, kiểm chứng bằng chứng và tổng hợp báo cáo.

---

## 📊 4. Đầu Ra & Báo Cáo Sự Cố (Outputs & Reports)

Sau khi điều tra hoàn tất, hệ thống tự động xuất song song 2 định dạng báo cáo tại thư mục `reports/`:
1. **Báo cáo Markdown (`.md`)**: Phục vụ lưu trữ git, phân tích text, và trích xuất vào báo cáo tốt nghiệp.
2. **Báo cáo HTML Tương tác (`.html`)**: Trình bày trực quan với sơ đồ Timeline, MITRE ATT&CK matrix mapping, và bằng chứng chi tiết.

| Nhánh kết luận | File HTML tương ứng |
| :--- | :--- |
| Điều tra đầy đủ (Live / Offline) | `IR_REPORT_<IOC>.html` |
| Đóng báo động giả (False Positive) | `benign_case_summary.html` |
| Benchmark | `BENCHMARK_SCORECARD.html` |

> Mọi cảnh báo — kể cả dưới ngưỡng mở ca (`INFORMATIONAL_ONLY`) — đều đi qua điều tra đầy đủ. Chỉ đóng sớm khi bằng chứng chứng minh false-positive (`close_benign`).

### Tái tạo lại HTML từ dữ liệu ca điều tra cũ:
Thư mục `scripts/` đã được bind-mount vào container, bạn có thể tái tạo báo cáo HTML mà không cần chạy lại toàn bộ luồng điều tra:

```powershell
# Chạy trên máy Host (Local Python):
python scripts/render_html_report.py --case-dir reports/wazuh_offline_case_192.168.1.166

# Hoặc chạy trong Docker container:
docker exec -w /app soc-agent-server python scripts/render_html_report.py --case-dir /app/reports/wazuh_offline_case_192.168.1.166
```

---

## 🔍 5. Giám sát & Tracing Chuyên Sâu qua LangSmith

Hệ thống tích hợp sẵn mô-đun quan sát [`orchestrator/observability.py`](orchestrator/observability.py) tự động phân loại tag, metadata theo từng mode và bước điều tra:
* **Tự động kích hoạt qua Doppler**: Khi chạy lệnh với `doppler run --`, các biến `LANGSMITH_TRACING=true` và `LANGSMITH_API_KEY` được nạp trực tiếp, mọi trace điều tra tự động hiển thị trên Dashboard LangSmith tại project `soc-incident-response`.
* **Cơ chế Fail-Safe & Zero-Secret**: Khi biến `LANGSMITH_API_KEY` chưa có hoặc mất kết nối mạng, hệ thống tự động fallback an toàn, tuyệt đối không gây crash luồng điều tra chính.

---

## 🔌 6. Tích hợp Wazuh Docker Live Cluster (Tùy chọn)

Để kết nối Agent với cụm Wazuh SIEM đang chạy trên Docker:
1. **Trên Doppler Cloud**: Cấu hình các biến kết nối trong môi trường `dev`:
   * `WAZUH_API_URL=https://wazuh.manager:55000`
   * `WAZUH_API_USER=wazuh-wui`
   * `WAZUH_API_PASSWORD=<mat_khau_wazuh>`
   * `WAZUH_INDEXER_URL=https://wazuh.indexer:9200`
2. **`docker-compose.yml`**: Bỏ chú thích khối `networks:` cuối file để gia nhập chung mạng bridge với Wazuh:
   ```yaml
   networks:
     default:
       name: docker_default
       external: true
   ```
3. Xem hướng dẫn chi tiết tại [docs/guides/04_wazuh_live_cluster.md](docs/guides/04_wazuh_live_cluster.md).

> **Log export/replay:** dữ liệu replay có `location: soc-replay/...` bị loại mặc định khỏi điều tra live. Khi đánh giá export, đặt `WAZUH_INCLUDE_REPLAY=1` hoặc dùng `--mode wazuh_offline`. Nếu client trả 0 kết quả, `wazuh_search.warning` sẽ nhắc điều này.

## SOC Web local

Web tại http://localhost:8080 — xem [Web README](web/README.md) và [kết quả kiểm thử](web/TEST_RESULTS.md).

Khả năng LIVE của Web, API wrapper và hướng dẫn nối module mới: [WEB_INTEGRATION.md](WEB_INTEGRATION.md).
