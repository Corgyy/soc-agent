# Hướng dẫn Thao tác 4 Chế độ trên LangGraph Studio UI

> **Tài liệu thuộc phân vùng:** `docs/guides/`  
> **Mục tiêu:** Hướng dẫn trực quan cách truy cập giao diện LangGraph Studio, chọn và khởi chạy 4 chế độ điều tra sự cố.

---

## 1. Truy cập Giao diện Studio

Sau khi máy chủ được khởi động (bằng Docker hoặc `python run_server.py` đang lắng nghe tại cổng `2024`):

1. Mở trình duyệt Web truy cập đường dẫn:  
   👉 **[https://smith.langchain.com/studio/?baseUrl=http://127.0.0.1:2024](https://smith.langchain.com/studio/?baseUrl=http://127.0.0.1:2024)**

2. *(Xử lý lỗi mạng cục bộ Chrome)*: Nếu trình duyệt báo không kết nối được `127.0.0.1:2024`:
   - Bấm vào biểu tượng ổ khóa / cài đặt bên trái thanh địa chỉ URL.
   - Bật chuyển quyền **"Local network access"** (hoặc **"Insecure content"**) sang **Allow**.
   - Tải lại trang (F5).

---

## 2. Thao tác 4 Chế độ Điều tra (Inputs Payload)

Tại thanh công cụ bên trái giao diện Studio, chọn đồ thị **`investigation_orchestrator`**, sau đó nhập payload JSON tương ứng:

> **Lưu ý chọn đồ thị:** Studio có thể mở mặc định `benchmark_runner` (lựa chọn được ghi nhớ phía trình duyệt). Luôn kiểm tra dropdown đồ thị và chọn `investigation_orchestrator` trước khi Submit.
>
> **Input schema:** từ 2026-11-24, các trường input đều tùy chọn; chỉ cần một trong `ioc`, `target_timestamp`, `rule_id`, `document_id`, structured selectors (`source_ip`/`dest_ip`/`port`), hoặc cặp `start_time` + `end_time`. Các trường nội bộ như `errors`, `verification_chain` không còn bắt buộc. `ioc` hỗ trợ `IP:Port`; câu tự nhiên được trích xuất IOC đầu tiên.

### Chế độ 1: `wazuh_offline` — Điều tra Log Xuất Ngoại tuyến (Được khuyến nghị cho Lab)
Sử dụng tập dữ liệu log thực tế trích xuất từ Wazuh SIEM (`./data/ossec-alerts-13.json` và `./data/ossec-archive-13.json`), không cần mở kết nối cụm Wazuh live:

```json
{
  "ioc": "10.10.40.10",
  "mode": "wazuh_offline",
  "target_timestamp": "2026-11-13T10:00:00Z",
  "time_window_minutes": 30,
  "alert_file": "./data/ossec-alerts-13.json",
  "sysmon_file": "./data/ossec-archive-13.json",
  "network_file": "./data/ossec-archive-13.json"
}
```

### Chế độ 2: `wazuh_live` — Điều tra Trực tiếp trên cụm Wazuh Docker SIEM
Truy vấn trực tiếp qua API OpenSearch Indexer (:9200) và Wazuh Manager (:55000):

* **Cách A — Điều tra theo địa chỉ IP / Hash (Target IOC):**
  ```json
  {
    "ioc": "10.10.50.25",
    "mode": "wazuh_live"
  }
  ```
* **Cách B — Săn lùng theo Mốc thời gian (Zero-IOC Hunting):**
  ```json
  {
    "target_timestamp": "2026-11-13T10:00:00Z",
    "mode": "wazuh_live"
  }
  ```

### Chế độ 3: `botsv1_offline` — Điều tra Chuỗi APT Chuẩn Quốc tế (BOTSv1 Dataset)
Sử dụng tập dữ liệu Splunk BOTSv1 để đối chứng năng lực xâu chuỗi đa nguồn trên IOC `40.80.148.42`:

```json
{
  "ioc": "40.80.148.42",
  "mode": "botsv1_offline"
}
```

### Chế độ 4: `benchmark` — Đánh giá Tốc độ Độc lập từng Skill (< 1.0 giây)
Chạy kiểm thử hiệu năng độc lập của 5 kỹ năng viễn trắc trên tập log chuẩn hóa `data/logs_json/`:

```json
{
  "ioc": "BENCHMARK_TARGET",
  "mode": "benchmark"
}
```

---

## 3. Theo dõi & Đọc Báo cáo Kết quả

1. Bấm **Submit ▶️** để kích hoạt đồ thị StateGraph.
2. Bạn sẽ quan sát các node rẽ nhánh theo thời gian thực:
   - `Triage Node`: Định danh thực thể và lập giả thuyết.
   - `Fan-out song song`: Phân tích Host Forensics và Network Forensics đồng thời.
   - `Correlation & Re-Triage`: Đánh giá lại bằng chứng và kiểm soát chống loop.
   - `Reporting Node`: Sinh báo cáo điều tra Markdown và HTML.
3. Khi ca điều tra kết thúc, mở node cuối cùng `report_node` để lấy đường dẫn tệp báo cáo:
   - Báo cáo HTML đồ họa tương tác: `reports/<case_id>/IR_REPORT_<IOC>.html`
   - Báo cáo Markdown chi tiết: `reports/<case_id>/IR_REPORT_<IOC>.md`

## 4. Xem Trace / Execution

- **Web local (khuyến nghị):** mở `http://localhost:3000` → Investigation/History → chọn session → tab **Agent Execution** hoặc deep link `#investigation/{session|artifact}/{id}/execution`. Dữ liệu lấy từ checkpoint thật, không cần LangSmith Cloud.
- **Studio:** tab `Trace` và URL thread trực tiếp có thể yêu cầu đăng nhập LangSmith Cloud. Workaround: mở Studio đã kết nối localhost, dùng **Open thread via ID** rồi dán `thread_id`.
- Báo cáo HTML đã lưu có thể tải qua Web: `GET /api/web/artifacts/{id}/html` (route backend: `/web/artifacts/{id}/html`).
