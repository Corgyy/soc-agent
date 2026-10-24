# BÁO CÁO KẾT QUẢ GIAI ĐOẠN 1 & HƯỚNG DẪN TRUY CẬP LANGGRAPH STUDIO

**Dự án:** Network Incident Response Orchestrator (Đề tài: Hỗ trợ truy vấn trên SIEM có sử dụng AI Agent)  
**Nội dung:** Chuyển đổi thành công hệ thống từ Pi Framework sang **LangGraph StateGraph**, chuẩn hóa toàn bộ mã nguồn nghiệp vụ sang `skills/`, tích hợp DeepSeek-V3 LLM Reasoning, chuỗi kiểm chứng Verification Chain và giao diện LangGraph Studio mượt mà.  
**Ngày hoàn thành:** 24/10/2026  

---

## PHẦN 1: TÓM TẮT KẾT QUẢ THỰC HIỆN GIAI ĐOẠN 1

### 1.1. Những việc đã hoàn thành
1. **Khởi tạo môi trường cách ly (`.venv`):**
   - Đã tạo môi trường ảo Python và cài đặt đầy đủ các thư viện hiện đại: `langgraph`, `langchain`, `langchain-core`, `langchain-openai`, `langsmith`, `pydantic` (v2), `langgraph-cli`.
   - Chuẩn bị sẵn sàng file `requirements.txt` sạch sẽ làm tiền đề cho việc đóng gói Docker ở Giai đoạn 2.
2. **Chuẩn hóa và bảo tồn nguyên vẹn 100% các Skill trong `skills/`:**
   - Đưa các kỹ năng ra thư mục gốc `skills/` và bảo toàn trọn vẹn toàn bộ logic thuật toán gốc:
     - `skills/alert-triage/triage_alerts.py` (229 dòng: reverse seek, time drift).
     - `skills/recon-analyzer/analyze_recon.py` & `extract_iocs.py` (OSINT VirusTotal, AbuseIPDB, ThreatFox).
     - `skills/log-collector/collect_logs.py` (236 dòng: Grep-First, giải mã PowerShell Base64 UTF-16LE, bóc tách XML Sysmon Event ID 1, 3, 11, 12, 13, 19, 20, 21, phát hiện persistence).
     - `skills/network-analyzer/analyze_network.py` (335 dòng: Shannon Entropy, phân tích bất thường IQR, beaconing).
     - `skills/correlation-analyzer/correlation_analyzer.py` (356 dòng: lọc nhiễu môi trường, nhân điểm High-Fidelity xác nhận chéo, sinh manifest pivot).
3. **Xây dựng Tầng điều phối LangGraph (`orchestrator/`):**
   - [`orchestrator/state.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/state.py): Định nghĩa `CaseState` đóng vai trò là `Case Store` (đáp ứng đúng Mục 1.4.4 trong tài liệu báo cáo tiến độ). Tích hợp cơ chế reducer `operator.add` cho `verification_chain` để ghi vết không bị đè dữ liệu.
   - [`orchestrator/adapters.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/adapters.py): Các hàm adapter đóng vai trò cầu nối, gọi trực tiếp các script skill bằng Python của `.venv`, đọc và kiểm soát file JSON trả về.
   - [`orchestrator/nodes.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/nodes.py): Định nghĩa các Node trong đồ thị, nạp dữ liệu vào State và lưu vết kiểm chứng (Verification Step).
   - [`orchestrator/graph.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/graph.py): Khởi tạo `StateGraph` hoàn chỉnh gồm luồng tuần tự và **2 nhánh rẽ song song (Fan-out / Fan-in)** giữa Host Forensics và Network Forensics.
4. **Cấu hình Studio & Chạy độc lập:**
   - [`langgraph.json`](file:///c:/Users/mcbao/Desktop/soc-agent/langgraph.json): Đăng ký đồ thị `investigation_orchestrator` phục vụ LangGraph Studio UI.
   - [`main.py`](file:///c:/Users/mcbao/Desktop/soc-agent/main.py): File chạy kiểm thử từ dòng lệnh (CLI).

---

### 1.2. Kết quả Kiểm thử Thực nghiệm trên Dữ liệu Splunk BOTSv1
Hệ thống đã được chạy kiểm thử đầy đủ trên tập dữ liệu thực tế Splunk BOTSv1 (~1.1 GB log) với IOC mục tiêu `40.80.148.42`:
* **Thời gian thực thi toàn bộ pipeline:** **~33.9 giây** (tự động phân tích toàn bộ log alerts, sysmon và network stream).
* **Kết quả nhận diện thực thể:**
  * **Kẻ tấn công (Attacker IP):** `40.80.148.42`
  * **Máy chủ nạn nhân (Victim IP):** `192.168.250.70`
  * **Mốc thời gian phát hiện:** `2016-08-10T15:36:48.130747-0600`
* **Bằng chứng thu thập được:**
  * Phát hiện tiến trình thực thi lệnh CMD độc hại `cmd.exe /c "move 2.jpeg imnotbatman.jpg 2>&1"` (hành vi deface đặc trưng trong kịch bản BOTSv1).
  * Phát hiện các truy vấn DNS, URI đáng ngờ và mã hash độc hại liên quan.
* **Chuỗi kiểm chứng (Verification Chain):** Đạt 7/7 bước kiểm chứng hoàn hảo không phát sinh lỗi.
* **Báo cáo đầu ra:** Được sinh tự động tại [`reports/IR_REPORT_40.80.148.42.md`](file:///c:/Users/mcbao/Desktop/soc-agent/reports/IR_REPORT_40.80.148.42.md) và [`reports/BAO_CAO_IR.md`](file:///c:/Users/mcbao/Desktop/soc-agent/reports/BAO_CAO_IR.md) theo chuẩn cấu trúc Cyber Kill Chain & MITRE ATT&CK.

---

## PHẦN 2: HƯỚNG DẪN KHỞI CHẠY VÀ TRUY CẬP LANGGRAPH STUDIO

Bạn có thể quan sát và tương tác với đồ thị LangGraph trực quan thông qua các cách sau:

### Cách 1: Khởi chạy LangGraph Studio Web UI (Khuyên dùng)

LangGraph CLI đã được cài đặt sẵn trong môi trường ảo `.venv`. Bạn chỉ cần thực hiện 2 lệnh sau trong PowerShell:

1. **Mở PowerShell tại thư mục dự án (`c:\Users\mcbao\Desktop\soc-agent`):**
2. **Khởi chạy máy chủ Studio (Khuyên dùng cờ `--no-reload` để chống nghẽn UI):**
   ```powershell
   $env:PYTHONUTF8="1"
   .\.venv\Scripts\langgraph dev --no-reload
   ```
   *(Cờ `--no-reload` giúp tắt trình theo dõi file của `watchfiles`, ngăn hiện tượng lag giật trình duyệt khi agent ghi các file báo cáo vào ổ cứng).*

3. **Truy cập giao diện Studio trên Trình duyệt:**
   - Mở trình duyệt vào địa chỉ:
     ```text
     https://smith.langchain.com/studio/?baseUrl=http://127.0.0.1:2024
     ```
   - **Lưu ý quan trọng cho Chrome**: Bấm vào icon Cài đặt/Bộ lọc (🎚️) bên trái thanh địa chỉ URL $\rightarrow$ bật mục **"Apps on device"** (hoặc **"Local network access"**) sang **Allow** rồi F5 lại trang để cho phép Chrome kết nối cổng local 2024.
4. **Các tính năng bạn có thể trải nghiệm trên Studio UI:**
   - **Xem sơ đồ Đồ thị trực quan:** Thấy rõ các node: `triage` $\rightarrow$ `recon` $\rightarrow$ rẽ nhánh song song 2 hộp `host_investigation` và `network_investigation` $\rightarrow$ hội tụ tại `correlation` $\rightarrow$ `pivot_recon` $\rightarrow$ `reporting`.
   - **Chạy điều tra trực tiếp trên UI:** Nhập input JSON ở khung bên trái:
     ```json
     {
       "ioc": "40.80.148.42"
     }
     ```
     và bấm nút **Submit / Run**.
   - **Theo dõi tiến trình thời gian thực:** Quan sát từng node sáng đèn khi đang chạy, kiểm tra giá trị của `CaseState` tại bất kỳ thời điểm nào.

---

### Cách 2: Sử dụng LangGraph Studio Desktop App (Nếu có)
Nếu máy bạn đã cài ứng dụng **LangGraph Studio Desktop** của LangChain:
1. Mở ứng dụng LangGraph Studio.
2. Chọn **Open Folder** và trỏ đến thư mục `C:\Users\mcbao\Desktop\soc-agent`.
3. Ứng dụng sẽ tự động đọc tệp `langgraph.json` và hiển thị đồ thị điều tra ngay lập tức.

---

### Cách 3: Chạy nhanh từ dòng lệnh Terminal (Headless Mode)
Nếu bạn chỉ muốn kiểm tra nhanh kết quả mà không cần mở giao diện trình duyệt:
```powershell
.\.venv\Scripts\python.exe main.py --ioc 40.80.148.42
```
Toàn bộ quá trình điều tra sẽ chạy qua LangGraph và lưu kết quả vào thư mục `./reports/`.

---

## PHẦN 3: KẾ HOẠCH BÀN GIAO CHO GIAI ĐOẠN 2

Giai đoạn 1 đã hoàn tất 100% mục tiêu chuyển đổi sang LangGraph và kiểm thử nghiệm thu thành công.
Hệ thống hiện tại đã sẵn sàng để chuyển sang **GIAI ĐOẠN 2: ĐÓNG GÓI DOCKER CONTAINER**:
- Soạn thảo `Dockerfile` tối ưu hóa đa tầng (multi-stage build).
- Tạo `docker-compose.yml` để khởi chạy trọn gói container bao gồm LangGraph server và dữ liệu.
