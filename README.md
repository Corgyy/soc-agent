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
     - **Cách 3A: Điều tra theo chỉ số IOC (IP / Hash / Domain):**
       ```json
       {
         "ioc": "192.168.1.100",
         "mode": "wazuh_live"
       }
       ```
     - **Cách 3B: Điều tra khi chưa có IOC (Săn lùng theo mốc thời gian - Zero-IOC Hunting):**
       ```json
       {
         "target_timestamp": "2026-11-13T10:00:00Z",
         "mode": "wazuh_live"
       }
       ```
       *(Hệ thống **tự động** áp dụng cửa sổ thời gian mặc định `+/- 15 phút` xung quanh mốc thời gian trên để tìm và gom cụm cảnh báo).*

3. Nhấn **Submit ▶️** để quan sát đồ thị LangGraph rẽ nhánh song song và tổng hợp kết quả.

### 💡 Lưu ý quan trọng khi chạy Live Mode trên giao diện:
1. **Kết nối cụm Wazuh:** Cụm Wazuh phải đang hoạt động và mở các cổng: `9200` (OpenSearch Indexer) và `55000` (Wazuh Manager API).
2. **Quan sát trực quan theo thời gian thực:** Bạn có thể theo dõi trực tiếp các node rẽ nhánh song song (Triage $\rightarrow$ Host / Network / OSINT) và chuỗi kiểm chứng (Verification Chain) chuyển màu trên đồ thị.
3. **Mở rộng thời gian thông minh:** Với chế độ tìm theo `ioc`, agent tự động quét trong **1 giờ gần nhất**; nếu chưa có kết quả, agent sẽ tự động mở rộng dần lên **7 ngày $\rightarrow$ tối đa 14 ngày**.
4. **Xem kết quả & Báo cáo:** Khi đồ thị hoàn tất, mở node kết quả cuối cùng để lấy đường dẫn báo cáo Markdown (`.md`) và HTML đồ họa tương tác (`.html`) được lưu tại thư mục `./reports/`.

Trong `wazuh_live`, hệ thống tìm IOC trong **1 giờ gần nhất** trước. Chỉ khi
truy vấn thành công nhưng không có kết quả, phạm vi mới mở rộng đến **7 ngày**,
rồi **14 ngày**. Có kết quả ở bước nào thì dừng mở rộng ở bước đó. Mốc kết thúc
được cố định theo UTC lúc bắt đầu tìm; không truy vấn quá 14 ngày về trước.
`wazuh_config.recent_hours` trong `config.json` điều chỉnh cửa sổ ban đầu
(lớn hơn 0 và không quá 168 giờ); giới hạn tối đa vẫn là 14 ngày.

Các truy vấn host/network dùng cùng phạm vi đã chọn ở bước tìm IOC. Lịch sử
mở rộng và khoảng thời gian được lưu trong `reports/triage_context.json`
(trường `wazuh_search`) và state của case. Lỗi HTTP, kết nối, timeout hoặc
kết quả không đầy đủ sẽ dừng lượt điều tra với lỗi thay vì kích hoạt mở rộng.
Không thấy IOC trong 14 ngày không đồng nghĩa IOC an toàn. Agent tìm trên
`wazuh-alerts-*,wazuh-archives-*`, kiểm tra IOC chính xác, phân trang từng 500
bản ghi và mặc định giới hạn 5.000 bản ghi ứng viên cho mỗi truy vấn
(`wazuh_config.max_events`). Nếu chạm giới hạn, báo cáo nêu dữ liệu chưa đầy đủ.
Giới hạn thời gian áp dụng cho trường `timestamp` trong Wazuh; nếu Event Time
khác Ingest Time hơn 5 phút, báo cáo yêu cầu xác minh đồng hồ và độ trễ nhập log.

Endpoint được truy vấn theo `agent.id` suy ra từ log; bằng chứng được lưu ở
`live_case_evidence.json`, các quan sát và document IDs ở `evidence_assessment.json`.
Các bước playbook tái sử dụng dữ liệu case và không được đóng báo động giả chỉ
vì không thấy flow. Báo cáo phân biệt quan sát, nghi vấn và điều chưa chứng minh.
Đây là điều tra theo yêu cầu, chưa phải cơ chế giám sát liên tục. Xem
[đánh giá thực nghiệm](docs/evaluation/WAZUH_SCENARIO_EVALUATION.md) và
[hướng dẫn điều tra tổng quát](docs/evaluation/INVESTIGATION_GUIDE.md).

### Báo cáo HTML bổ sung cho tất cả mode

Các mode `wazuh_live`, `botsv1_offline`, `benchmark` và các nhánh đóng ca sớm
đều xuất thêm HTML bên cạnh báo cáo hiện có. Output graph có trường
`final_report_html_path`; CLI cũng hiển thị đường dẫn HTML.

| Nhánh | HTML bổ sung |
|---|---|
| Điều tra live/offline | `IR_REPORT_<IOC>.html` |
| Đóng báo động giả | `benign_case_summary.html` |
| Fast path | `fast_path_summary.html` |
| Benchmark (CLI hoặc graph benchmark_runner) | `BENCHMARK_SCORECARD.html` |

Phần mặc định chỉ hiển thị tổng quan, attack path gộp và timeline graph.
Command, document ID và toàn bộ tiến trình nằm trong phần mở rộng. Attack
path chỉ nối nhóm có liên kết GUID được kiểm chứng; đường timeline chỉ thứ
tự quan sát, không khẳng định nhân quả. Benchmark hiển thị graph skill độc
lập, không tạo một câu chuyện tấn công từ các dataset khác nhau.

File tự chứa CSS/JavaScript, mở ngoại tuyến, không gọi lại LLM/Wazuh.
Nếu dữ liệu offline thiếu GUID hoặc timestamp, HTML nêu thiếu dữ liệu thay
vì dựng cạnh hoặc thời gian giả; tham chiếu `local-result` trỏ vào JSON kết
quả, không phải document ID SIEM. Lỗi xuất HTML không chặn báo cáo gốc.

Để tạo HTML từ một ca đã chạy, không cần điều tra lại:

```powershell
python scripts/render_html_report.py --case-dir reports/phishing_docx_studio_01
```

Nếu dùng container hiện hữu (thư mục scripts chưa được bind mount):

```powershell
Get-Content -Raw scripts/render_html_report.py | docker exec -i -w /app soc-agent-server python - --case-dir /app/reports/phishing_docx_studio_01
```

Lượt chạy mới lưu thêm `html_report_context.json` để có thể dựng lại HTML ở
mọi mode. Ca live cũ vẫn dựng được từ `evidence_assessment.json`,
`triage_context.json` và `llm_triage_trace.json`. HTML chỉ là đầu ra bổ sung;
báo cáo Markdown, JSON và logic điều tra hiện tại vẫn được giữ.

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
