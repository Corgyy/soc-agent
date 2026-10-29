# Thiết Kế Chi Tiết Skill 04: Phân Tích Bất Thường Mạng (`network-analyzer`)
*(Skill Design Document: network-analyzer)*

- **Đường dẫn mã nguồn:** [`skills/network-analyzer/analyze_network.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/network-analyzer/analyze_network.py)
- **Tài liệu hướng dẫn:** [`skills/network-analyzer/SKILL.md`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/network-analyzer/SKILL.md)
- **Quy mô:** 335 dòng code (LOC)
- **Giai đoạn trong đồ thị:** Phase 2b (Nhánh rẽ song song Fan-out: Phân tích luồng mạng)

---

## 🎯 1. Mục Đích & Trách Nhiệm Kỹ Thuật

Skill `network-analyzer` là công cụ phân tích lưu lượng mạng dựa trên **100% mô hình thống kê toán học (Statistical Anomaly Detection)**, không sử dụng danh sách chữ ký tĩnh (No Hardcoded Signatures):
1. Quét toàn bộ luồng mạng giao tiếp với IP mục tiêu (`src_ip`) trong khoảng thời gian $\pm \text{window}$ phút.
2. Phát hiện các kênh điều khiển ẩn (C2 Beaconing) dựa trên độ biến thiên chu kỳ kết nối.
3. Nhận diện các bất thường về lưu lượng dữ liệu (Data Exfiltration), cổng dịch vụ hiếm (Rare Ports), và tỷ lệ lỗi giao thức (Error Rate).
4. Phân tích cấu trúc URI và Tên miền: Tính toán độ hỗn loạn Shannon Entropy và mật độ ký tự đặc biệt (Symbol Density) để gắn cờ các đường dẫn độc hại hoặc tên miền DGA.

---

## ⚙️ 2. Tám Thuật Toán Thống Kê Cốt Lõi

Skill thực thi qua quy trình 3 lượt (3-Pass Processing Architecture):
- **Lượt 1 (Collection Pass)**: Gom luồng dữ liệu, tính tần suất phân bố cổng, URI, domain, extension.
- **Lượt 2 (Global Baseline Calculation)**: Tính ngưỡng Outlier IQR theo từng giao thức và độ lệch chuẩn trung bình quần thể.
- **Lượt 3 (Dynamic Scoring Pass)**: Chấm điểm bất thường và phân cấp phát hiện (Critical vs Contextual).

```
   [Pass 1: Stream Collection]
               │
               ▼
   [Pass 2: Global Statistics] ──► IQR Thresholds & Mean Global StdDev
               │
               ▼
   [Pass 3: 8 Scoring Algorithms]
   ├── 1. C2 Beaconing (Z-Score Timing Consistency)
   ├── 2. Protocol Volume Outlier (IQR Threshold)
   ├── 3. Dynamic HTTP Error Rate (> 70%)
   ├── 4. Rare Port Detection (< 1% Frequency)
   ├── 5. Subdomain Entropy (> 3.8 & < 2% Frequency)
   ├── 6. URI Statistical Scoring (Entropy > 4.2 & Density > 0.1)
   ├── 7. Basename Randomness Entropy (> 3.5)
   └── 8. Extremely Rare File Extension (< 0.05% Frequency)
```

### 2.1. Thuật toán Phát hiện Kênh Điều Khiển C2 Beaconing
Kẻ tấn công sử dụng mã độc (như Cobalt Strike, Meterpreter) thường gửi tín hiệu kiểm tra (beacon) về máy chủ C2 theo chu kỳ đều đặn (ví dụ cứ 30 giây một lần).
1. Với mỗi IP đích `dip` có từ 5 kết nối trở lên:
   - Sắp xếp mốc thời gian: $T = [t_1, t_2, \dots, t_n]$.
   - Tính khoảng cách giữa các kết nối: $\Delta t_i = t_i - t_{i-1}$.
   - Tính độ lệch chuẩn của IP: $\sigma_{ip} = \text{stdev}(\Delta t)$.
2. Tính độ lệch chuẩn trung bình của toàn mạng: $\mu_{global} = \text{mean}(\sigma_{all\_ips})$.
3. **Phát hiện C2**: Nếu độ biến thiên thời gian của IP đó cực thấp so với quần thể:
   $$\sigma_{ip} < 0.2 \times \mu_{global}$$
   IP này phát tín hiệu đều đặn bất thường $\implies$ Gắn cờ `C2_Beaconing` với điểm:
   $$\text{Score} = \min\left(100 + \frac{\mu_{global}}{\sigma_{ip} + 0.1}, 250\right)$$

### 2.2. Thuật toán Ngưỡng Lưu Lượng Theo Giao Thức (IQR-Based Volume Outlier)
Không dùng ngưỡng cố định (ví dụ 10MB) vì các giao thức có đặc tính khác nhau (DNS thường nhỏ, HTTP thường lớn). Thuật toán sử dụng **Khoảng Tứ Phân Vị (Interquartile Range - IQR)**:
1. Sắp xếp mảng lưu lượng `bytes_out` của từng giao thức.
2. Xác định $Q_1$ (Phần vị 25%) và $Q_3$ (Phần vị 75%).
3. Tính khoảng tứ phân vị: $IQR = Q_3 - Q_1$.
4. Ngưỡng Outlier: $\text{Threshold} = Q_3 + 1.5 \times IQR$.
5. Mọi luồng có `bytes_out > Threshold` và $> 1024\text{ bytes}$ đều bị gắn cờ `Protocol_Volume_Outlier`.

### 2.3. Thuật toán Tỷ Lệ Lỗi Giao Thức (Dynamic Error Rate)
- Đếm số lần phản hồi HTTP trả về mã lỗi `4xx` hoặc `5xx`.
- Tính tỷ lệ: $\text{Error Rate} = \frac{N_{error}}{N_{total}}$.
- Nếu $\text{Error Rate} > 70\%$ (với $N \ge 5$) $\implies$ Dấu hiệu web scanning, fuzzing hoặc credential stuffing.

### 2.4. Thuật toán Cổng Dịch Vụ Hiếm (Rare Port Detection)
- Tính tần suất xuất hiện của từng cổng: $P(port) = \frac{\text{count}(port)}{N_{total\_flows}}$.
- Nếu $P(port) < 0.01$ (xuất hiện ít hơn 1% tổng số luồng) $\implies$ Gắn cờ `Rare_Port` với điểm:
  $$\text{Score} = 50 + \frac{1.0}{P(port) + 0.001}$$

### 2.5. Thuật toán Entropy Tên Miền Con (Subdomain Entropy)
- Trích xuất subdomain từ URI hoặc truy vấn DNS.
- Loại trừ các subdomain xuất hiện phổ biến ($> 5\%$ luồng) bằng bộ lọc tần suất (Dynamic Whitelist).
- Nếu độ dài $> 8$ ký tự và $P(sub) < 0.02$:
  - Tính Shannon Entropy $H(sub)$.
  - Nếu $H(sub) > 3.8 \implies$ Gắn cờ `High_Entropy_Subdomain` (Dấu hiệu DNS Tunneling hoặc DGA).

### 2.6. Thuật toán Cấu Trúc URI (Entropy & Symbol Density)
- Chỉ xét các URI có độ hiếm cao ($\text{Rarity} > 95\%$).
- Tính Shannon Entropy của URI: $H(uri)$.
- Tính mật độ ký tự đặc biệt (Symbol Density):
  $$\text{Density} = \frac{\text{Tổng ký tự không phải chữ/số/dấu gạch}}{\text{Độ dài URI}}$$
- Nếu $H(uri) > 4.2$ hoặc $\text{Density} > 0.1 \implies$ Gắn cờ `Suspicious_URI` (Dấu hiệu webshell, SQLi, XSS hoặc mã hóa payload trên URL).

### 2.7. Thuật toán Tên Tệp Dị Biệt (Basename Entropy)
- Trích xuất tên tệp từ URI (bỏ phần mở rộng).
- Nếu độ dài $> 5$ ký tự và $H(basename) > 3.5 \implies$ Gắn cờ `Anomalous_Filename` (Mã độc ngẫu nhiên như `a8f9b2c.exe`).

### 2.8. Thuật toán Đuôi Tệp Cực Hiếm (Rare File Extension)
- Tính tần suất đuôi tệp: $P(ext) = \frac{\text{count}(ext)}{N_{total\_flows}}$.
- Nếu $0 < P(ext) < 0.0005$ (ít hơn 0.05%) $\implies$ Gắn cờ `Rare_File_Extension`.

---

## 🔌 3. Giao Diện Dòng Lệnh (CLI Interface)

```bash
python3 skills/network-analyzer/analyze_network.py \
  --src-ip "40.80.148.42" \
  --target-timestamp "2016-08-24T11:15:17.014122-0600" \
  --window 30 \
  --input-file "./data/network_streams_botsv1.json" \
  --output-file "./reports/network_analyzer_result.json"
```

---

## 📦 4. Hợp Đồng Dữ Liệu Đầu Ra (`network_analyzer_result.json`)

```json
{
  "feature_vector": {
    "flow_count": 3412,
    "total_volume_mb": 45.82,
    "critical_artifact_count": 3,
    "contextual_artifact_count": 18,
    "max_suspicion_score": 195.4
  },
  "critical_findings": [
    {
      "type": "C2_Beaconing",
      "value": "192.168.250.70",
      "score": 195.4,
      "context": "Highly regular timing (IP StdDev: 0.124 vs Global Mean: 18.52)"
    },
    {
      "type": "Suspicious_URI",
      "value": "/portal/setup.php?cmd=powershell%20-enc...",
      "score": 178.2,
      "context": "Anomalous URI structure (Entropy: 4.82, Density: 0.142, Pop: 0.029%)"
    }
  ],
  "contextual_findings": [],
  "distinct_dest_ips": ["192.168.250.70", "40.80.148.42"]
}
```

---

## ⚠️ 5. Các Điểm Hạn Chế Cần Nâng Cấp Khi Sang Chuẩn Wazuh
1. **Lệch tên trường IP**: Lọc cứng `data.get('src_ip')` và `data.get('dest_ip')`. Khi đọc Wazuh Network JSON (`data.srcip`, `data.dstip`), các trường này trả về `None` khiến luồng phân tích bị rỗng.
2. **Không hiểu các trường tường lửa pfSense**: Chưa có logic đọc `data.action: "block"` / `"pass"` từ `pfsense_standard.json` để đếm số gói tin bị firewall drop.
3. **Không hiểu các trường luồng của Zeek**: Cấu trúc của Zeek Wazuh đưa thông tin vào `data.protocol`, `data.service`, `data.conn_state` thay vì các trường Splunk Stream cũ.
