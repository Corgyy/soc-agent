# Hướng dẫn Điều tra Sự cố Chế độ Ngoại tuyến (Wazuh Offline Mode)

> **Tài liệu thuộc phân vùng:** `docs/guides/`  
> **Mục tiêu:** Hướng dẫn sử dụng chế độ `wazuh_offline` để phân tích các tệp log xuất từ SIEM (`ossec-alerts-13.json` và `ossec-archive-13.json`) phục vụ kiểm thử, demo và bảo vệ đồ án tốt nghiệp mà không phụ thuộc vào kết nối hạ tầng mạng máy chủ.

---

## 1. Bối cảnh & Giá trị của Chế độ `wazuh_offline`

Trong thực tế vận hành SOC và thực nghiệm đề tài:
- Việc duy trì toàn bộ hạ tầng máy chủ ảo (pfSense, Ubuntu Sensor, Wazuh Manager, OpenSearch Indexer, Windows, Linux) tiêu tốn từ 16GB - 32GB RAM.
- Khi cần demo trước hội đồng hoặc kiểm thử độc lập các thuật toán suy luận của Agent, chế độ **`wazuh_offline`** cho phép Agent nạp trực tiếp bản chụp viễn trắc (Log Snapshot) đã được xuất từ Wazuh Manager.
- Dữ liệu đầu vào:
  - `data/ossec-alerts-13.json` (4.05 MB): Chứa các cảnh báo đạt ngưỡng phát hiện luật của Wazuh.
  - `data/ossec-archive-13.json` (128.8 MB): Chứa toàn bộ viễn trắc chi tiết (Sysmon Event ID 1, 3, 11; Linux PAM/SSH auth.log; Suricata flows).

---

## 2. Cú pháp Khởi chạy

### Cách 1: Chạy qua giao diện LangGraph Studio UI
Truy cập `http://127.0.0.1:2024` và nạp Input:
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

### Cách 2: Chạy trực tiếp qua dòng lệnh CLI (Docker)
```powershell
doppler run -- docker compose run --rm soc-cli \
  --mode wazuh_offline \
  --ioc 10.10.40.10 \
  --target-timestamp "2026-11-13T10:00:00Z" \
  --time-window 30 \
  --alert-file ./data/ossec-alerts-13.json \
  --sysmon-file ./data/ossec-archive-13.json \
  --output-dir ./reports/offline_investigation_01
```

### Cách 3: Chạy trực tiếp bằng Python trên máy tính
```powershell
doppler run -- python main.py \
  --mode wazuh_offline \
  --ioc 10.10.40.10 \
  --target-timestamp "2026-11-13T10:00:00Z" \
  --alert-file ./data/ossec-alerts-13.json \
  --sysmon-file ./data/ossec-archive-13.json
```

---

## 3. Cơ chế Xử lý & Phân tích của Agent trong `wazuh_offline`

1. **Khử nhiễm đa nạn nhân & Định danh Thực thể (`orchestrator/evidence.py`):**
   - Agent phân tích địa chỉ IP nguồn và đích trong log.
   - Nhận diện đúng máy trạm Windows `10.10.40.10` (`windows01`, Agent `005`) là nạn nhân chính.
   - Nhận diện đúng kẻ tấn công là `10.10.50.25` (dù cả hai đều thuộc dải mạng nội bộ RFC1918).
2. **Lọc nhiễu mạng tự động (`skills/network-analyzer/analyze_network.py`):**
   - Tự động bỏ qua lưu lượng Multicast LLMNR `224.0.0.252:5355` và Subnet Broadcast.
3. **Phân tích Tiến trình & Dòng lệnh (`skills/log-collector/collect_logs.py`):**
   - Bóc tách lệnh LOLBin `mshta.exe` thực thi `SecurityPatch_KB504991.hta`.
   - Bóc tách lệnh PowerShell trích xuất tệp nhạy cảm `thoong tin quan trong.txt` qua cổng `9999`.
4. **Đối soát với Ground Truth:**
   - Sau khi báo cáo được sinh ra tại `reports/<output_dir>/IR_REPORT_10.10.40.10.md`, người đánh giá sử dụng tài liệu chuẩn baocao/ground-truth.md (workspace baocao bên ngoài; chưa có trong checkout này) để chấm điểm theo 4 trụ cột.
