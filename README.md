# SOC Incident Response Multi-Agent Orchestrator

Hệ thống tự động hóa điều tra sự cố an ninh mạng (SOC Incident Response) xây dựng trên **LangGraph StateGraph** kết hợp mô hình suy luận **DeepSeek LLM**. Hệ thống nhận đầu vào là chỉ số xâm nhập (**Target IOC**), tự động phân tích cảnh báo Suricata IDS, log Sysmon, luồng mạng (Network Streams), trinh sát OSINT và xuất báo cáo sự cố toàn diện theo chuẩn **MITRE ATT&CK**.

Toàn bộ API Key và thông tin bảo mật được quản lý tập trung an toàn qua **Doppler** (không lưu file `.env` chứa secret trong project).

---

## 🔐 1. Cài đặt & Cấu hình Doppler (Quản lý API Key)

### Bước 1: Chuẩn bị trên Doppler Cloud
1. Truy cập [dashboard.doppler.com](https://dashboard.doppler.com/) và đăng ký/đăng nhập tài khoản.
2. Vào môi trường **`dev`** (Development) $\rightarrow$ nhập các API key cần thiết (`DEEPSEEK_API_KEY`, `VT_API_KEY`, v.v.).
3. *(Dành cho nhóm)*: Vào **Settings** $\rightarrow$ **Team** để mời đồng đội cùng truy cập project.

### Bước 2: Cài đặt Doppler CLI trên máy tính
Mở PowerShell và chạy lệnh:
```powershell
winget install doppler.doppler
```
*(Sau khi cài xong, tắt và mở lại PowerShell để hệ thống cập nhật).*

### Bước 3: Đăng nhập & Liên kết Dự án (Chỉ làm 1 lần)
Tại thư mục gốc của project, chạy:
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
# Khởi động Máy chủ Studio giao diện trực quan:
doppler run -- docker compose up -d soc-agent

# Hoặc chạy điều tra nhanh qua dòng lệnh (CLI):
doppler run -- docker compose run --rm soc-cli --ioc 40.80.148.42

# Dừng dịch vụ khi xong:
docker compose down
```

### Cách B: Chạy trực tiếp bằng Python (Local)
```powershell
# Tạo môi trường ảo và cài đặt thư viện (lần đầu)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Chạy điều tra nhanh qua dòng lệnh (CLI):
doppler run -- python main.py --ioc 40.80.148.42

# Khởi động Máy chủ Studio giao diện trực quan:
doppler run -- python run_server.py
```

---

## 🖥️ 3. Truy cập LangGraph Studio & Chạy 3 Chế Độ Tương Tác

1. Sau khi khởi động máy chủ (bằng Docker hoặc Python), mở trình duyệt truy cập:  
   👉 **[https://smith.langchain.com/studio/?baseUrl=http://127.0.0.1:2024](https://smith.langchain.com/studio/?baseUrl=http://127.0.0.1:2024)**  
   *(Nếu Chrome báo lỗi kết nối, vào biểu tượng cài đặt bên trái thanh URL $\rightarrow$ chuyển **"Local network access"** hoặc **"Apps on device"** sang **Allow** rồi tải lại trang).*

2. Tại bảng **Inputs** bên trái, hệ thống hỗ trợ 3 chế độ chạy (tự động gợi ý Dropdown):
   - **Chế độ 1: Skill Benchmark Sandbox** (Đánh giá độc lập từng skill trên `data/logs_json/`):
     ```json
     {
       "ioc": "BENCHMARK_TARGET",
       "mode": "benchmark"
     }
     ```
     *(Kết quả xuất bảng điểm tại `./reports/BENCHMARK_SCORECARD.md` trong < 1 giây).*

   - **Chế độ 2: Điều tra BOTSv1 Ground-Truth** (Phân tích chuỗi tấn công IOC `40.80.148.42`):
     ```json
     {
       "ioc": "40.80.148.42",
       "mode": "botsv1_offline"
     }
     ```
     *(Báo cáo hoàn chỉnh xuất tại `./reports/IR_REPORT_40.80.148.42.md` qua 7 bước kiểm chứng).*

   - **Chế độ 3: Điều tra Live Wazuh SIEM Docker** (Truy vấn trực tiếp OpenSearch Indexer & Manager API):
     ```json
     {
       "ioc": "192.168.1.100",
       "mode": "wazuh_live"
     }
     ```

3. Nhấn **Submit ▶️** để quan sát đồ thị LangGraph rẽ nhánh song song và tổng hợp kết quả.

---

## 🔍 4. Giám sát & Debug Chuyên Sâu qua LangSmith

Hệ thống đã tích hợp sẵn mô-đun giám sát [`orchestrator/observability.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/observability.py) tự động gắn thẻ tags, metadata và run name:
1. **Quản lý an toàn qua Doppler Cloud**: Sau khi LangSmith hoàn tất bảo trì, bạn chỉ cần truy cập [dashboard.doppler.com](https://dashboard.doppler.com/) $\rightarrow$ Project `soc-agent` $\rightarrow$ Config `dev` và thêm các biến:
   - `LANGSMITH_TRACING=true`
   - `LANGSMITH_ENDPOINT=https://api.smith.langchain.com`
   - `LANGSMITH_API_KEY=lsv2_pt_your_real_key_here`
   - `LANGSMITH_PROJECT=soc-incident-response`
2. **Cơ chế Fail-Safe & Zero-Secret**: Tuyệt đối không lưu API Key trong file cấu hình `config.json`. Khi biến `LANGSMITH_API_KEY` chưa được thêm trên Doppler (hoặc khi LangSmith bảo trì), hệ thống tự động nhận diện và chuyển sang chế độ dự phòng an toàn, không phát sinh bất kỳ lỗi sập hay gián đoạn luồng nào.

---

## 🔌 5. Tích hợp Wazuh Docker Local (Tùy chọn)

Nếu bạn muốn kết nối Agent với cụm Wazuh Docker local:
1. **Trên Doppler Cloud**: Thêm các biến kết nối vào môi trường `dev`:
   - `WAZUH_API_URL=https://wazuh.manager:55000`
   - `WAZUH_API_USER=wazuh-wui`
   - `WAZUH_API_PASSWORD=<mat_khau_wazuh>`
   - `WAZUH_INDEXER_URL=https://wazuh.indexer:9200`
2. **`docker-compose.yml`**: Bỏ dấu `#` ở khối `networks:` cuối file để gia nhập mạng của Wazuh:
   ```yaml
   networks:
     default:
       name: wazuh-docker_default
       external: true
   ```
3. **`config.json`**: Bật `"enabled": true` trong mục `wazuh_config`.
