---
name: telemetry-normalizer
description: Project Skill tiền xử lý và chuẩn hóa các nguồn log mẫu thô (pfSense, Zeek, Sysmon, EVTX, Linux) sang định dạng Standard JSON tuân thủ 100% Wazuh Document Schema.
parameters:
  input:
    type: string
    description: "Đường dẫn thư mục chứa log mẫu thô."
    default: "data/logs_example"
  output:
    type: string
    description: "Đường dẫn thư mục lưu trữ các tệp Standard JSON."
    default: "data/logs_json"
outputs:
  normalized_files:
    type: array
    description: "Danh sách các tệp Standard JSON đã được sinh ra."
---

# Telemetry Normalizer (Project Skill)

## 1. Tổng Quan & Trách Nhiệm
Đây là **Project Skill độc lập** (không nằm trong đồ thị LangGraph runtime của SOC Agent). Kỹ năng này đóng vai trò là tầng tiền xử lý dữ liệu (Data Normalization Layer), giải quyết bài toán đồng nhất hóa đa định dạng:
- `.evtx` (Binary Windows Event Log)
- `.log` (Zeek TSV & Linux Syslog)
- `filterlog` (pfSense CSV Syslog)
- `.json` (Suricata EVE & Mordor Sysmon)

Toàn bộ dữ liệu được chuẩn hóa về **Standard JSON Array (`[ {...}, ... ]`)** tuân thủ cấu trúc Document của Wazuh Indexer (`_source: { timestamp, agent, rule, data }`).

## 2. Cú Pháp Thực Thi
```bash
python skills/telemetry_normalizer/normalize_telemetry.py --input data/logs_example --output data/logs_json
```

## 3. Ràng Buộc Kỹ Thuật
- **Không dùng Git:** Quá trình chuẩn hóa chỉ thao tác qua Python File System API, tuyệt đối không dùng Git CLI.
- **Định dạng:** 100% Standard JSON hợp lệ, nạp được bằng `json.load()`. Tuyệt đối không dùng NDJSON.

## 4. Trạng thái Runtime
Skill độc lập, được kiểm thử bởi `tests/test_telemetry_normalizer.py`. Investigation graph dùng `orchestrator/evidence.py` và `orchestrator/telemetry_engine.py`; skill này được giữ cho pipeline chuẩn hóa dữ liệu offline (không xóa).
