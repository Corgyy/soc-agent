# Thiết Kế Chi Tiết Skill 06: Chuẩn Hóa Telemetry Đa Nguồn (`telemetry_normalizer`)
*(Skill Design Document: telemetry_normalizer)*

- **Đường dẫn mã nguồn:** [`skills/telemetry_normalizer/normalize_telemetry.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/telemetry_normalizer/normalize_telemetry.py)
- **Tài liệu hướng dẫn:** [`skills/telemetry_normalizer/SKILL.md`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/telemetry_normalizer/SKILL.md)
- **Bộ kiểm thử TDD:** [`tests/test_telemetry_normalizer.py`](file:///c:/Users/mcbao/Desktop/soc-agent/tests/test_telemetry_normalizer.py)
- **Quy mô:** 469 dòng code (LOC)
- **Vai trò trong hệ thống:** Project Skill độc lập - Tầng tiền xử lý dữ liệu (Data Normalization Layer)

---

## 🎯 1. Mục Đích & Trách Nhiệm Kỹ Thuật

Skill `telemetry_normalizer` đóng vai trò là cầu nối kỹ thuật giữa kho dữ liệu log mẫu thô đa dạng (`data/logs_example/`) và kho tệp **Standard JSON** (`data/logs_json/`):
1. **Mô phỏng bộ giải mã Wazuh Decoders & Ruleset**: Tái hiện chính xác các quy tắc bóc tách trường của Wazuh (`0540-pfsense_rules.xml`, `0095-sshd_rules.xml`, `0475-suricata_rules.xml`, `0800-sysmon_id_1.xml`).
2. **Bóc tách tệp nhị phân `.evtx`**: Sử dụng thư viện chuyên dụng `python-evtx` để đọc cấu trúc nhị phân Windows Event Log và trích xuất `EventID` cùng `EventData`.
3. **Bóc tách Zeek TSV**: Đọc các tệp log mạng Zeek (`conn.log`, `dns.log`, `http.log`, `ssl.log`) có header `#fields` phân tách bằng tab `\t`.
4. **Bóc tách pfSense CSV Syslog**: Phân tách chuỗi filterlog của pfSense, ánh xạ các trường IP, Port, Protocol và Action (`block` / `pass`).
5. **Xuất bản chuẩn 100% Standard JSON**: Ghi dữ liệu thành mảng JSON (`[ {...}, ... ]`) tuân thủ cấu trúc Document của Wazuh Indexer OpenSearch.

---

## ⚙️ 2. Các Bộ Giải Mã (Decoders) Cốt Lõi

```mermaid
flowchart LR
    subgraph RawInputs ["Các Định Dạng Log Thô"]
        EVTX[".evtx Binary"]
        CSV["pfSense filterlog CSV"]
        TSV["Zeek *.log TSV"]
        Syslog["Linux auth_sshd.log"]
        Suri["Suricata eve.json"]
        Mordor["Mordor Sysmon NDJSON"]
    end

    subgraph NormalizerFunctions ["Hàm Chuẩn Hóa Chuyên Biệt"]
        direction TB
        FnEVTX["normalize_evtx_file()"]
        FnpfSense["normalize_pfsense_line()"]
        FnZeek["normalize_zeek_line()"]
        FnLinux["normalize_linux_auth_line()"]
        FnSuri["normalize_suricata_event()"]
        FnMordor["normalize_mordor_event()"]
    end

    subgraph StandardOutput ["Kho Tệp Standard JSON (data/logs_json/)"]
        OutDocs["Wazuh Document JSON Array:<br/>{ timestamp, agent, rule, data }"]
    end

    EVTX --> FnEVTX
    CSV --> FnpfSense
    TSV --> FnZeek
    Syslog --> FnLinux
    Suri --> FnSuri
    Mordor --> FnMordor

    FnEVTX & FnpfSense & FnZeek & FnLinux & FnSuri & FnMordor ==> OutDocs
```

### 2.1. Giải Mã pfSense Firewall Filterlog (`normalize_pfsense_line`)
- Log pfSense có định dạng CSV Syslog: `Jul 3 19:10:14 pfSense filterlog: 146,,,1535324496,igb1.12,match,block,in,4,0x0,,64,...`
- Hàm bóc tách:
  - `action`: Vị trí chỉ mục 6 (`block` hoặc `pass`).
  - `direction`: Vị trí chỉ mục 7 (`in` hoặc `out`).
  - Giao thức IPv4: Vị trí 16 (`tcp`, `udp`, `icmp`).
  - Cổng và IP: `srcip` (chỉ mục 18), `dstip` (chỉ mục 19), `srcport` (chỉ mục 20), `dstport` (chỉ mục 21).
- Ánh xạ Wazuh Rule:
  - Nếu `action == "block"` $\implies$ Rule ID `87701` (Level 5, "pfSense firewall drop event.", MITRE T1110).
  - Nếu `action == "pass"` $\implies$ Rule ID `87700` (Level 3, "pfSense firewall pass event.").

### 2.2. Giải Mã Linux SSH Syslog (`normalize_linux_auth_line`)
- Bóc tách dòng Syslog `auth_sshd.log`: `Dec 10 09:32:20 lab-server sshd[12345]: Failed password for invalid user admin from 40.80.148.42 port 51234 ssh2`.
- Sử dụng Regex bóc tách `srcuser`, `srcip`, `srcport`.
- Ánh xạ Wazuh Rule: ID `5710` (Level 5, "sshd: Attempt to login using a non-existent user or failed password.", Group `authentication_failed`).

### 2.3. Giải Mã Zeek TSV (`normalize_zeek_line`)
- Đọc dòng định nghĩa cột bắt đầu bằng `#fields`: `ts  uid  id.orig_h  id.orig_p  id.resp_h  id.resp_p  proto  service...`
- Ghép cặp `headers` và giá trị dòng thành `row: dict`.
- Ánh xạ Wazuh Rule: ID `87600` (Level 3, "Zeek network flow event", Group `zeek`, `network_stream`).

### 2.4. Bóc Tách Nhị Phân Windows `.evtx` (`normalize_evtx_file`)
- Sử dụng `import Evtx.Evtx as evtx` mở tệp nhị phân.
- Duyệt qua từng bản ghi: `record.xml()`.
- Parse cây XML bằng `xml.etree.ElementTree` với namespace chuẩn Microsoft `http://schemas.microsoft.com/win/2004/08/events/event`.
- Lấy `EventID` và gom toàn bộ thẻ `<Data Name="Name">Value</Data>` vào `eventdata`.
- Ánh xạ Wazuh Rule: ID `09010` ("Windows Event Log Execution").

### 2.5. Giải Mã Windows Mordor Sysmon (`normalize_mordor_event`)
- Bóc tách cấu trúc Sysmon từ Mordor JSON (hoặc NDJSON).
- Đưa vào cấu trúc lồng `data.win.system.eventID` và `data.win.eventdata`.
- Ánh xạ Rule ID động theo EventID: Ví dụ EventID 1 $\implies$ Rule `08001`, EventID 11 $\implies$ Rule `0811`.

---

## 🔌 3. Giao Diện Dòng Lệnh (CLI Interface)

```bash
python skills/telemetry_normalizer/normalize_telemetry.py \
  --input "data/logs_example" \
  --output "data/logs_json"
```

---

## 📦 4. Hợp Đồng Dữ Liệu Đầu Ra (Wazuh Document Schema)

Mỗi sự kiện được ghi thành một phần tử trong mảng JSON tại `data/logs_json/*.json`:
```json
[
  {
    "timestamp": "2026-10-27T11:43:05.828241+00:00",
    "agent": {
      "id": "000",
      "name": "pfsense-firewall",
      "ip": "127.0.0.1"
    },
    "rule": {
      "id": "87701",
      "level": 5,
      "description": "pfSense firewall drop event.",
      "groups": ["firewall_block", "pfsense"],
      "mitre": {
        "id": "T1110"
      }
    },
    "data": {
      "action": "block",
      "interface": "igb1.12",
      "direction": "in",
      "srcip": "10.170.12.50",
      "dstip": "175.16.199.1",
      "srcport": 49652,
      "dstport": 853,
      "protocol": "tcp"
    }
  }
]
```

---

## ⚠️ 5. Điểm Khiếm Khuyết Đã Phát Hiện Cần Khắc Phục
Trong hàm `normalize_suricata_event()` (dòng 194), code hiện tại đang đọc:
```python
"srcip": event.get("src_ip"),
"dstip": event.get("dest_ip"),
```
Khi đọc file mẫu `eve_alerts_sample.json`, do file này là log Splunk bọc `{"result": {...}}`, hàm chưa unwrap `event = event.get("result", event)`, dẫn đến tệp `suricata_alerts_standard.json` bị mất toàn bộ IP (mang giá trị `null`). Lỗi này đã được đưa vào danh mục Task 1 trong Kế hoạch nâng cấp để xử lý dứt điểm.
