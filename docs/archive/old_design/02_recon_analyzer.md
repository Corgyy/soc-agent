# Thiết Kế Chi Tiết Skill 02: Trinh Sát & Bóc Tách IOC (`recon-analyzer`)
*(Skill Design Document: recon-analyzer)*

- **Đường dẫn mã nguồn:**
  - `skills/recon-analyzer/analyze_recon.py` (123 LOC - OSINT Query Engine)
  - `skills/recon-analyzer/extract_iocs.py` (214 LOC - Dynamic IOC Extraction & Ranking)
- **Tài liệu hướng dẫn:** [`skills/recon-analyzer/SKILL.md`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/recon-analyzer/SKILL.md)
- **Tổng quy mô:** 337 dòng code (LOC)
- **Giai đoạn trong đồ thị:** Phase 1 (Recon ban đầu) & Phase 4 (Pivot Recon mở rộng)

---

## 🎯 1. Mục Đích & Trách Nhiệm Kỹ Thuật

Skill `recon-analyzer` phụ trách mảng Tình báo Mối đe dọa (Threat Intelligence / OSINT) và Bóc tách chỉ số xâm nhập động:
1. **Module `analyze_recon.py`**: Nhận vào một IOC (IP, Tên miền, Mã băm tệp), tự động phân loại cú pháp và gửi truy vấn đồng thời tới 3 dịch vụ tình báo hàng đầu: **VirusTotal (v3)**, **AbuseIPDB (v2)**, và **ThreatFox**.
2. **Module `extract_iocs.py` (Zero-Hardcode Extraction Engine)**: Đọc tổng hợp các tệp kết quả từ các bước trước (`triage_context.json`, `log_collector_result.json`, `network_analyzer_result.json`), quét tự động bằng Regex và áp dụng thuật toán chấm điểm độ hiếm (Rarity Score) và Entropy để chọn ra danh sách Top IOC độc hại nhất.

---

## ⚙️ 2. Các Thuật Toán Cốt Lõi

### 2.1. Phân Loại Cú Pháp IOC Tự Động (`detect_ioc_type`)
Sử dụng các biểu thức chính quy (Regex) tối ưu:
- **IPv4**: `^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$`
- **Mã băm (MD5, SHA1, SHA256)**: `^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$`
- **Tên miền (FQDN)**: `^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$`

### 2.2. Thuật Toán Đánh Giá Mức Độ Độc Hại Hợp Nhất (Multi-Source OSINT Aggregation)
Một đối tượng được gắn cờ `is_malicious = True` khi thỏa mãn ít nhất một trong ba điều kiện:
1. VirusTotal: `malicious_count > 0` (ít nhất 1 security vendor gắn cờ).
2. AbuseIPDB (chỉ áp dụng cho IP): `abuse_score > 50%` (điểm tự tin lạm dụng vượt 50).
3. ThreatFox: `malicious_count > 0` (được ghi nhận trong database IOC mã độc).

### 2.3. Thuật Toán Chấm Điểm Độ Hiếm (Rarity Score) Trong `extract_iocs.py`
Để tránh việc người điều tra bị ngập trong hàng ngàn tiến trình Windows phổ biến, hệ thống tính độ hiếm của đường dẫn thư mục và mối quan hệ cha-con (`ParentImage -> Image`):
$$\text{Rarity Score} = \left(1.0 - \frac{\text{count}(x)}{\sum \text{count}}\right) \times 100$$
- Tiến trình hệ thống phổ biến (`svchost.exe` trong `system32`): Xuất hiện nhiều $\implies \text{Rarity} \to 0$.
- Tiến trình lạ chạy từ `AppData` hoặc `Temp`: Xuất hiện 1 lần $\implies \text{Rarity} \to 100$.

### 2.4. Thuật Toán Trích Xuất Văn Bản Động & Tính Entropy (Shannon Entropy)
- Bóc tách IP và Domain từ chuỗi dòng lệnh (`command_line`) và giải mã PowerShell.
- Lọc bỏ nhiễu mở rộng tệp (`.exe`, `.dll`, `.tmp`, `.php`...) và các tên miền thông dụng (`google.com`, `microsoft.com`).
- Tính Shannon Entropy cho tên miền trích xuất:
  $$H(X) = - \sum_{i=1}^{n} P(x_i) \log_2 P(x_i)$$
- Điểm số cho tên miền:
  $$\text{Score} = 150 + (H(X) \times 40)$$
  Tên miền DGA (thuật toán sinh ngẫu nhiên như `qwe123asd.xyz`) có Entropy $> 3.8$ sẽ nhận điểm đột biến $> 300$.

### 2.5. Thuật Toán Lựa Chọn Cân Bằng (Balanced 5:5:5 Selection)
Tránh việc 1 loại IOC (ví dụ IP bị quét cổng) chiếm trọn toàn bộ báo cáo, thuật toán chia đều ngân sách theo 3 nhóm:
- **Top 5 IP công cộng** có điểm cao nhất.
- **Top 5 Mã băm tệp (MD5)** có điểm cao nhất (ưu tiên tiến trình có quan hệ cha-con bất thường).
- **Top 5 Tên miền** có điểm Entropy cao nhất.

---

## 🔌 3. Giao Diện Dòng Lệnh (CLI Interface)

### `analyze_recon.py`:
```bash
python3 skills/recon-analyzer/analyze_recon.py \
  --ioc "40.80.148.42" \
  --output "./reports/recon_result.json" \
  [--vt_key KEY] [--abuseip_key KEY] [--threatfox_key KEY]
```

### `extract_iocs.py`:
```bash
python3 skills/recon-analyzer/extract_iocs.py \
  --log-file ./reports/log_collector_result.json \
  --net-file ./reports/network_analyzer_result.json \
  --triage-file ./reports/triage_context.json \
  --recon-file ./reports/recon_result.json \
  --output ./reports/pivot_manifest.json
```

---

## 📦 4. Hợp Đồng Dữ Liệu Đầu Ra

### `recon_result.json` (Trích xuất từ `analyze_recon.py`):
```json
{
  "ioc": "40.80.148.42",
  "type": "ip",
  "sources": {
    "virustotal": {
      "malicious_count": 12,
      "reputation": -35,
      "status": "success"
    },
    "abuseipdb": {
      "abuse_score": 100,
      "total_reports": 452,
      "status": "success"
    },
    "threatfox": {
      "malicious_count": 1,
      "malware": "Cobalt Strike",
      "status": "success"
    }
  },
  "is_malicious": true
}
```

---

## ⚠️ 5. Các Điểm Hạn Chế Cần Nâng Cấp Khi Sang Chuẩn Wazuh
1. `extract_iocs.py` sinh ra chuỗi lệnh hardcode đường dẫn `.pi`:
   `python3 ./.pi/skills/recon-analyzer/analyze_recon.py ...` (cần chuẩn hóa sang đường dẫn `skills/`).
2. Chưa hỗ trợ bóc tách danh sách tài khoản Linux bị tấn công brute-force từ log Wazuh Rule 5710.
