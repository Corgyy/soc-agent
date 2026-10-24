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

## 🖥️ 3. Truy cập LangGraph Studio & Chạy Demo

1. Sau khi khởi động máy chủ (bằng Docker hoặc Python), mở trình duyệt truy cập:  
   👉 **[https://smith.langchain.com/studio/?baseUrl=http://127.0.0.1:2024](https://smith.langchain.com/studio/?baseUrl=http://127.0.0.1:2024)**  
   *(Nếu Chrome báo lỗi kết nối, vào biểu tượng cài đặt bên trái thanh URL $\rightarrow$ chuyển **"Local network access"** hoặc **"Apps on device"** sang **Allow** rồi tải lại trang).*

2. Tại bảng **Inputs** bên trái, nhập:
   ```json
   {
     "ioc": "40.80.148.42"
   }
   ```
3. Nhấn **Submit ▶️** để quan sát đồ thị LangGraph rẽ nhánh song song và tổng hợp kết quả.
4. Báo cáo hoàn chỉnh sẽ tự động xuất ra tại thư mục `./reports/`:
   - `./reports/IR_REPORT_40.80.148.42.md`
   - `./reports/BAO_CAO_IR.md`

---

## 🔌 4. Tích hợp Wazuh Docker Local (Tùy chọn)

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
