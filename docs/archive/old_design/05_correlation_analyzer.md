# Thiết Kế Chi Tiết Skill 05: So Khớp Chéo Bằng Chứng (`correlation-analyzer`)
*(Skill Design Document: correlation-analyzer)*

- **Đường dẫn mã nguồn:** [`skills/correlation-analyzer/correlation_analyzer.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/correlation-analyzer/correlation_analyzer.py)
- **Tài liệu hướng dẫn:** [`skills/correlation-analyzer/SKILL.md`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/correlation-analyzer/SKILL.md)
- **Quy mô:** 356 dòng code (LOC)
- **Giai đoạn trong đồ thị:** Phase 3 (Hội tụ Fan-in: Tổng hợp bằng chứng máy chủ & mạng)

---

## 🎯 1. Mục Đích & Trách Nhiệm Kỹ Thuật

Skill `correlation-analyzer` là "bộ não suy luận" trung tâm của SOC Agent:
1. Nhận đồng thời hai nguồn bằng chứng từ hai nhánh điều tra độc lập: Bằng chứng máy chủ (`log_collector_result.json`) và Bằng chứng luồng mạng (`network_analyzer_result.json`).
2. **Khử nhiễu môi trường bằng thuật toán động (Algorithmic Baseline Whitelisting)**: Loại bỏ các tên miền hoặc tiến trình phổ biến mà không cần hardcode danh sách whitelist tĩnh.
3. **Thực thi các luật so khớp chéo (Cross-Evidence Correlation Rules)**: Tự động nhân hệ số tin cậy (Confidence Boosting) đột biến ($+3,000$ đến $+8,000$ điểm) cho các thực thể xuất hiện đồng thời trên cả hai tầng Máy chủ và Mạng.
4. **Lập ngân sách trinh sát (Quota-Aware Recon Budgeting)**: Tạo ra tệp `pivot_manifest.json` giới hạn tối đa 12 lệnh trinh sát chất lượng cao nhất cho Phase 4, bảo vệ quota API của người dùng.

---

## ⚙️ 2. Các Thuật Toán Cốt Lõi

### 2.1. Lớp Đối Tượng `CorrelationEngine`
Quản lý trạng thái và 3 nhóm bể thực thể (Entity Pools):
- `pools["ip"]`: Danh sách địa chỉ IP kèm điểm số và ngữ cảnh.
- `pools["hash"]`: Danh sách mã băm tệp MD5/SHA256.
- `pools["domain"]`: Danh sách tên miền và tệp khả nghi.

### 2.2. Thuật Toán Lọc Nhiễu Môi Trường Tự Động (Dynamic Noise Whitelisting)
Thay vì duy trì danh sách trắng cố định (dễ bị lỗi thời), hệ thống tính toán tần suất xuất hiện của tên miền trong toàn bộ văn bản bóc tách:
1. Thu thập tất cả các lần trích xuất tên miền: `self.total_domain_extractions`.
2. Tính tỷ lệ xuất hiện của từng tên miền:
   $$R(dom) = \frac{\text{count}(dom)}{\text{total\_domain\_extractions}}$$
3. **Ngưỡng lọc nhiễu**: Nếu $R(dom) > 0.05$ (chiếm hơn 5% tổng số lần xuất hiện trong hệ thống) $\implies$ Coi là tên miền hạ tầng nội bộ hoặc môi trường, tự động đưa vào `environmental_noise` và loại bỏ khỏi bể IOC.

### 2.3. Ba Quy Tắc So Khớp Chéo Tương Quan (Cross-Evidence Rules)

```mermaid
flowchart TD
    subgraph HostEvidence ["Bằng Chứng Máy Chủ (Host)"]
        SysmonEID3["Sysmon EID 3: Kết nối mạng<br/>(destination_ip, destination_port)"]
        SysmonEID11["Sysmon EID 11: Tạo tệp trên đĩa<br/>(target_filename)"]
        DecodedCMD["Lệnh PowerShell Giải Mã<br/>(IP/Domain trong script)"]
    end

    subgraph NetworkEvidence ["Bằng Chứng Mạng (Network)"]
        NetAnomaly["Network Anomaly Findings<br/>(C2 Beaconing, Volume Outlier)"]
        DiskMatch["Tên tệp xuất hiện trong CMD"]
    end

    SysmonEID3 <==>|Quy tắc 1: Khớp IP/Port luồng bất thường| NetAnomaly
    SysmonEID11 <==>|Quy tắc 2: Tệp tạo ra khớp lệnh thực thi| DiskMatch
    DecodedCMD <==>|Quy tắc 3: Khớp Payload giải mã & Mạng| NetAnomaly
```

#### Quy tắc 1: Tương quan Tiến trình - Luồng mạng (Process-Network Correlation)
- Khi một tiến trình trên máy chủ tạo kết nối (Sysmon EventID 3) tới một `destination_ip` hoặc `destination_port` trùng với phát hiện bất thường của `network-analyzer` (như C2 Beaconing hoặc Port Outlier):
  - **Cộng $+5,000$ điểm** vào `score`.
  - Đánh dấu `correlation_confirmed = True`.
  - Gắn nhãn ngữ cảnh: `MATCH: {proc_name} -> {dest_ip}:{dest_port} (Anomalous Flow)`.

#### Quy tắc 2: Tương quan Chuỗi Lệnh - Tạo tệp Dropper (Command-File Creation Linkage)
- Khi tên một tệp vừa được tạo ra trên đĩa (Sysmon EventID 11) trùng với tên tệp xuất hiện trong chuỗi dòng lệnh của tiến trình cha (EventID 1):
  - **Cộng $+3,000$ điểm**.
  - Đánh dấu `correlation_confirmed = True`.
  - Gắn nhãn: `MATCH: Command-referenced file '{val}' was created on disk`.

#### Quy tắc 3: Tương quan Payload Giải Mã - Hoạt động mạng (Decoded Payload Match)
- Khi một IP hoặc Domain xuất hiện trong chuỗi lệnh PowerShell sau khi giải mã (`host_decoded_regex`), đồng thời IP/Domain đó cũng có luồng kết nối thực tế trong `network_analyzer_result.json`:
  - **Cộng $+8,000$ điểm** (Mức độ khẳng định cao nhất).
  - Đánh dấu `correlation_confirmed = True`.
  - Gắn nhãn: `MATCH: IOC in Decoded Payload + Network Activity`.

### 2.4. Thuật Toán Lập Ngân Sách Trinh Sát (Smart Recon Command Budgeting)
Để bảo vệ hạn ngạch API VirusTotal (chuẩn là 4 req/phút):
- **Giới hạn số lượng**: Tối đa 4 mục cho mỗi loại (4 IP, 4 Hash, 4 Domain) $\implies \le 12$ lệnh trinh sát.
- **Thứ tự ưu tiên**:
  1. Các thực thể đã được xác nhận tương quan (`confirmed == True`).
  2. Các thực thể có điểm số thống kê cao nhất.
- **Loại trừ an toàn**: Tuyệt đối không gửi truy vấn cho IP mạng nội bộ (Private/Broadcast IP).

---

## 🔌 3. Giao Diện Dòng Lệnh (CLI Interface)

```bash
python3 skills/correlation-analyzer/correlation_analyzer.py \
  --log-file ./reports/log_collector_result.json \
  --net-file ./reports/network_analyzer_result.json \
  --triage-file ./reports/triage_context.json \
  --output ./reports/pivot_manifest.json
```

---

## 📦 4. Hợp Đồng Dữ Liệu Đầu Ra (`pivot_manifest.json`)

```json
{
  "metadata": {
    "engine": "Algorithmic Correlation Engine V2.3",
    "status": "Dynamic Threshold Mode",
    "timestamp": "2026-10-27T12:00:00+00:00",
    "manifest_count": 8,
    "recon_command_count": 5
  },
  "iocs": [
    {
      "type": "ip",
      "value": "40.80.148.42",
      "score": 10000.0,
      "context": "MATCH: powershell.exe -> 40.80.148.42:80 (Anomalous Flow) | C2 Beaconing",
      "sources": ["host_cmd_regex", "host_event_id_3", "net_anomaly"],
      "confirmed": true
    },
    {
      "type": "hash",
      "value": "2A5F8E9C7D4B3A1F0E8C7D6B5A4F3E2D",
      "score": 200.0,
      "context": "Executed via powershell.exe",
      "sources": ["host_log_MD5"],
      "confirmed": false
    }
  ],
  "commands": [
    "python3 ./skills/recon-analyzer/analyze_recon.py --ioc 40.80.148.42 --output ./reports/recon_pivot_ip_40.80.148.42.json",
    "python3 ./skills/recon-analyzer/analyze_recon.py --ioc 2A5F8E9C7D4B3A1F0E8C7D6B5A4F3E2D --output ./reports/recon_pivot_hash_2A5F8E9C7D4B3A1F0E8C7D6B5A4F3E2D.json"
  ]
}
```

---

## ⚠️ 5. Các Điểm Hạn Chế Cần Nâng Cấp Khi Sang Chuẩn Wazuh
1. `correlation_analyzer.py` hoạt động dựa trên đầu ra của `log-collector` và `network-analyzer`. Khi các skill cấp dưới sập hoặc không đọc được Wazuh JSON, `CorrelationEngine` nhận dữ liệu rỗng và không thể so khớp.
2. Cần bổ sung quy tắc tương quan mới cho kiến trúc đa thiết bị của Wazuh:
   - **Tương quan Firewall Drop $\leftrightarrow$ Host Execution**: Khi một IP bị pfSense chặn nhiều lần trên cổng quản trị, nhưng sau đó xuất hiện sự kiện đăng nhập SSH thành công trên Linux hoặc tạo tiến trình trên Windows.
