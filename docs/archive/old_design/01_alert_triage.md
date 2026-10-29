# Thiết Kế Chi Tiết Skill 01: Sàng Lọc Cảnh Báo (`alert-triage`)
*(Skill Design Document: alert-triage)*

- **Đường dẫn mã nguồn:** [`skills/alert-triage/triage_alerts.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/alert-triage/triage_alerts.py)
- **Tài liệu hướng dẫn:** [`skills/alert-triage/SKILL.md`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/alert-triage/SKILL.md)
- **Quy mô:** 229 dòng code (LOC)
- **Giai đoạn trong đồ thị:** Phase 0 (Bước 0 - Khởi tạo ngữ cảnh điều tra)

---

## 🎯 1. Mục Đích & Trách Nhiệm Kỹ Thuật

Skill `alert-triage` là mắt xích đầu tiên tiếp nhận chỉ số nghi vấn (`--ioc`) từ người dùng hoặc hệ thống giám sát. Trách nhiệm của skill:
1. Tìm kiếm toàn bộ cảnh báo liên quan đến IOC trong tệp cảnh báo IDS (`alerts_trigger_botsv1.json`) hoặc fallback sang tệp log máy chủ (`sysmon_logs_botsv1.json`).
2. Suy luận vai trò các thực thể tham gia sự cố: đâu là IP kẻ tấn công (`attacker_ip`), đâu là IP nạn nhân bị nhắm đến (`victim_ip`).
3. Xác định mốc thời gian phát hiện đầu tiên (`first_seen`) và tính toán khoảng thời gian điều tra tối ưu (`recommended_window_minutes`).
4. **Phát hiện lệch múi thời gian (Time Drift Detection)**: Cảnh báo ngay lập tức nếu mốc thời gian của Alert nằm ngoài phạm vi lưu trữ của tệp Sysmon.

---

## ⚙️ 2. Các Thuật Toán Cốt Lõi

### 2.1. Thuật toán Đọc Nhanh Mốc Thời Gian Tệp GB Bằng Reverse Seek (`get_file_timerange`)
Đối với tệp Sysmon có kích thước lớn ($> 500\text{ MB}$), việc đọc tuần tự toàn bộ tệp để lấy mốc thời gian bắt đầu và kết thúc sẽ làm cạn kiệt RAM và gây lag. Thuật toán sử dụng cơ chế con trỏ file (`seek`):
- **Lấy mốc thời gian đầu (`first_ts`)**: Đọc duy nhất dòng đầu tiên (`f.readline()`).
- **Lấy mốc thời gian cuối (`last_ts`)**: 
  1. Nhảy con trỏ tới cuối file: `f.seek(0, os.SEEK_END)`.
  2. Lùi lại tối đa 4,096 bytes: `offset = min(filesize, 4096); f.seek(filesize - offset)`.
  3. Đọc chunk cuối cùng, tách dòng và duyệt ngược (`reversed(lines)`) để tìm bản ghi JSON hợp lệ cuối cùng.
- **Độ phức tạp thời gian:** $\mathcal{O}(1)$ - thực thi trong $< 5\text{ ms}$ bất kể file nặng bao nhiêu GB.

### 2.2. Thuật toán Suy Luận Vai Trò Thực Thể (`inferred_entities`)
Duyệt qua danh sách các bản ghi cảnh báo khớp với IOC:
1. Khởi tạo 2 bộ đếm tần suất: `src_ips = Counter()`, `dest_ips = Counter()`.
2. Trích xuất trường IP nguồn (`src_ip`, `SourceIp`, `src`) và IP đích (`dest_ip`, `DestinationIp`, `dest`).
3. Nếu IOC truyền vào trùng với `src_ip` xuất hiện nhiều nhất $\implies$ `attacker_ip = IOC`, `victim_ip = dest_ips.most_common(1)[0]`.
4. Nếu IOC truyền vào trùng với `dest_ip` xuất hiện nhiều nhất $\implies$ `victim_ip = IOC`, `attacker_ip = src_ips.most_common(1)[0]`.

### 2.3. Thuật toán Phát Hiện Lệch Thời Gian (Time Drift Detection)
- Lấy `first_seen_obj` từ các cảnh báo khớp.
- Lấy `sysmon_min` và `sysmon_max` từ hàm `get_file_timerange()`.
- Kiểm tra điều kiện:
  $$\text{sysmon\_min.date()} \le \text{first\_seen\_obj.date()} \le \text{sysmon\_max.date()}$$
- Nếu không thỏa mãn: Bổ sung cảnh báo nghiêm trọng `CRITICAL TIME MISMATCH` vào mảng `warnings`, ngăn chặn agent rơi vào bẫy "tìm kiếm không ra kết quả mà không hiểu nguyên nhân".

### 2.4. Thuật toán Tính Bán Kính Thời Gian Động (Dynamic Time Window)
- Thời lượng diễn ra cảnh báo: $\Delta t = t_{last} - t_{first}$ (phút).
- Bán kính đề xuất cho các bước sau:
  $$\text{recommended\_window\_minutes} = \Delta t + 10$$

---

## 🔌 3. Giao Diện Dòng Lệnh (CLI Interface)

| Tham số | Kiểu dữ liệu | Mặc định | Ý nghĩa |
| :--- | :---: | :--- | :--- |
| `--ioc` | `string` | *(Bắt buộc)* | Chỉ số xâm nhập mục tiêu (IP, Domain, Hash) |
| `--alert-file` | `string` | `./data/alerts_trigger_botsv1.json` | Đường dẫn tệp log Suricata IDS |
| `--sysmon-file` | `string` | `./data/sysmon_logs_botsv1.json` | Đường dẫn tệp log Windows Sysmon |
| `--output-file` | `string` | `./reports/triage_context.json` | Đường dẫn xuất kết quả JSON |

---

## 📦 4. Hợp Đồng Dữ Liệu Đầu Ra (`triage_context.json`)

```json
{
  "ioc_investigated": "40.80.148.42",
  "source_data": "Alerts",
  "matched_records_count": 52,
  "warnings": [],
  "inferred_entities": {
    "attacker_ip": "40.80.148.42",
    "victim_ip": "192.168.250.70"
  },
  "timeline": {
    "first_seen": "2016-08-24T11:15:17.014122-0600",
    "duration_minutes": 23,
    "recommended_window_minutes": 33
  },
  "next_steps_guide": {
    "log_collector_args": "--dest-ip 192.168.250.70 --target-timestamp \"2016-08-24T11:15:17.014122-0600\" --window 33 --output-file ./reports/log_collector_result.json",
    "network_analyzer_args": "--src-ip 40.80.148.42 --target-timestamp \"2016-08-24T11:15:17.014122-0600\" --window 33 --output-file ./reports/network_analyzer_result.json"
  }
}
```

---

## ⚠️ 5. Các Điểm Hạn Chế Cần Nâng Cấp Khi Sang Chuẩn Wazuh
1. **Phụ thuộc NDJSON đọc từng dòng (`for line in f:` + `json.loads(line)`)**: Khi đọc tệp Standard JSON Array (`[ {...} ]`), `readline()` chỉ đọc ký tự `[` và văng lỗi `JSONDecodeError`.
2. **Cấu trúc trường Alert của Wazuh khác biệt**:
   - Splunk: `data.get('alert', {}).get('signature')`
   - Wazuh: `data.get('rule', {}).get('description')` và `data.get('rule', {}).get('id')` (ví dụ ID 86600 cho Suricata).
