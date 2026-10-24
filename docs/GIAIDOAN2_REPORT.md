# BÁO CÁO KẾT QUẢ GIAI ĐOẠN 2: ĐÓNG GÓI DOCKER CONTAINER

**Dự án:** Network Incident Response Orchestrator (Đề tài: Hỗ trợ truy vấn trên SIEM có sử dụng AI Agent)  
**Nội dung:** Đóng gói toàn bộ hệ thống SOC Agent sang Docker Container độc lập, cấu hình `Dockerfile`, `docker-compose.yml`, kiểm thử toàn diện thực tế và nghiệm thu thành công.  
**Ngày hoàn thành:** 24/10/2026  

---

## 1. CÁC TỆP TIN ĐÃ XÂY DỰNG

1. **[`Dockerfile`](file:///c:/Users/mcbao/Desktop/soc-agent/Dockerfile)**:
   - Sử dụng base image nhẹ `python:3.11-slim`.
   - Cài đặt các gói hệ thống cần thiết (`grep`, `curl`, `coreutils`).
   - Cài đặt đầy đủ các thư viện (`langgraph`, `langchain`, `langgraph-cli[inmem]`, `langchain-openai`, `pydantic`).
   - Sao chép toàn bộ mã nguồn `skills/`, `orchestrator/`, `config.json`, `langgraph.json`, `main.py`.
   - Expose cổng `2024`.
2. **[`docker-compose.yml`](file:///c:/Users/mcbao/Desktop/soc-agent/docker-compose.yml)**:
   - **Service `soc-agent`**: Khởi chạy LangGraph Studio API server (`langgraph dev --host 0.0.0.0 --port 2024 --no-browser --no-reload`) kèm healthcheck tự động.
   - **Service `soc-cli`**: Hỗ trợ thực thi lệnh điều tra headless từ dòng lệnh (`entrypoint: ["python", "main.py"]`).
   - **Volume Mounts**:
     - `./reports:/app/reports`: Đồng bộ hai chiều báo cáo và bằng chứng JSON ra máy host.
     - `./data:/app/data:ro`: Gắn thư mục dữ liệu BOTSv1 ở chế độ chỉ đọc (**Read-Only**).
   - **Env file**: Tự động nạp `.env` chứa `DEEPSEEK_API_KEY` và `VT_API_KEY`.
3. **[`.dockerignore`](file:///c:/Users/mcbao/Desktop/soc-agent/.dockerignore)**:
   - Bỏ qua `.venv`, `.git`, `reports/`, `data/`, `logs/`, `docs/`, `*.docx` giúp tối ưu hóa thời gian build image siêu nhanh.

---

## 2. KẾT QUẢ KIỂM THỬ THỰC TẾ (VERIFICATION RESULTS)

### Test 1: Kiểm thử Điều tra Trực tiếp qua Container (`soc-cli`)
* **Lệnh thực thi**:
  ```bash
  docker compose run --rm soc-cli --ioc 40.80.148.42
  ```
* **Kết quả**:
  * **Trạng thái**: Hoàn thành thành công (**Exit code 0**).
  * **Tổng thời gian thực thi**: **38.12 giây** (nhanh hơn máy host nhờ cơ chế `grep` tối ưu trên nhân Linux).
  * **Thực thể nhận diện**: Attacker `40.80.148.42`, Victim `192.168.250.70`, Timestamp `2016-08-10T15:36:48.130747-0600`.
  * **DeepSeek LLM**: Gọi thành công và sinh phần phân tích chiến thuật, MITRE ATT&CK và kế hoạch ứng phó SOP.
  * **File báo cáo**: Tự động xuất hiện tại [`reports/IR_REPORT_40.80.148.42.md`](file:///c:/Users/mcbao/Desktop/soc-agent/reports/IR_REPORT_40.80.148.42.md) trên máy host.

### Test 2: Kiểm thử Máy chủ LangGraph Studio qua Container (`soc-agent`)
* **Lệnh thực thi**:
  ```bash
  docker compose up -d soc-agent
  ```
* **Kết quả**:
  * **Trạng thái Container**: `Up 20 seconds (healthy)`.
  * **Cổng mở**: `0.0.0.0:2024 -> 2024/tcp`.
  * **Truy vấn kiểm tra**: `curl http://localhost:2024/ok` trả về `{"ok":true,"services":{}}` (**HTTP 200 OK**).
  * **Dừng container**: `docker compose down` dọn dẹp sạch sẽ.

---

## 3. HƯỚNG DẪN VẬN HÀNH NHANH

### Cách 1: Khởi động giao diện LangGraph Studio
```bash
docker compose up -d soc-agent
```
Truy cập trên trình duyệt: `https://smith.langchain.com/studio/?baseUrl=http://127.0.0.1:2024`

### Cách 2: Chạy điều tra từ dòng lệnh CLI
```bash
docker compose run --rm soc-cli --ioc 40.80.148.42
```
