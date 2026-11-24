# Tóm Tắt 3 Kịch Bản Tấn Công Lab & Trục Thời Gian Thực Tế

> **Tài liệu thuộc phân vùng:** `docs/evaluation/`  
> **Căn cứ đối soát chi tiết:** Toàn văn Bảng Đáp Án Chuẩn tại baocao/ground-truth.md (workspace baocao bên ngoài; chưa có trong checkout này).

---

## 1. Bản Đồ 3 Kịch Bản Thực Nghiệm trong SIEM LAB

```
[ KẺ TẤN CÔNG: Kali Linux 10.10.50.25 ]
         │
         ├───────────────────────────────┬───────────────────────────────┐
         ▼                               ▼                               ▼
   [ KỊCH BẢN 1: PHISHING ]     [ KỊCH BẢN 2: RECON ]          [ KỊCH BẢN 3: BRUTE-FORCE ]
   • Target: windows01           • Target: app (10.10.20.11)    • Target: app (10.10.20.11:22)
   • mshta.exe chạy .hta         • Đọc quan_tri_linux_app.txt   • Windows Pivot: port 2222
   • C2 Shell: :4444             • Nmap & PowerShell TCP scan   • 169x failed logins (5760)
   • Exfil data: :9999           • cURL HTTP probe (80, 8080)   • Thỏa hiệp user: soc (40112)
```

### Kịch bản 1: Phishing, Thực thi HTA, C2 Reverse Shell & Đánh cắp Dữ liệu
* **Mục tiêu:** Máy trạm Windows `windows01` (Wazuh Agent `005`, IP `10.10.40.10` / `10.10.10.11`, user `Thanh`).
* **Kẻ tấn công:** `10.10.50.25` (Kali Linux).
* **Chuỗi MITRE ATT&CK:** `T1566.001` (Phishing) $\rightarrow$ `T1218.005` (Mshta) $\rightarrow$ `T1071.001` (C2 Port 4444) $\rightarrow$ `T1033` (whoami /groups) $\rightarrow$ `T1083` (dir C:\*.txt) $\rightarrow$ `T1048` (Exfiltration qua socket :9999).
* **Quy tắc Wazuh phát hiện:** `100100`, `100120`, `100102`, `100104`, `100108`, `100105`, `100121`.

### Kịch bản 2: Trinh sát Mạng và Dò quét Dịch vụ Linux Application Server
* **Mục tiêu:** Linux Server `app` (Wazuh Agent `004`, IP `10.10.20.11` / `10.10.40.11`).
* **Máy nguồn trinh sát:** Máy Windows `windows01` (bị chiếm quyền điều khiển) và Kali `10.10.50.25`.
* **Hành vi then chốt:**
  - Đọc file cấu hình quản trị: `type "C:\Program Files\quan_tri_linux_app.txt"` $\rightarrow$ Lộ IP `10.10.20.11` và user `soc`.
  - Quét cổng bằng Nmap: `nmap.exe -sV -p 21,22,80,443,3306,8080,139,445 10.10.20.11` $\rightarrow$ Mở cổng 22, 80, 8080.
  - Vòng lặp quét cổng bằng PowerShell TCP Socket (Rule `100134`).
  - Dò quét HTTP Header bằng cURL: cổng 80 (302 Found) và 8080 (200 OK).

### Kịch bản 3: Dò quét Mật khẩu SSH thông qua Windows Pivot (SSH Brute-Force)
* **Mục tiêu:** Dịch vụ SSH trên Linux Server `10.10.20.11:22` (User `soc`).
* **Trạm trung chuyển (Pivot):** Máy Windows `windows01` (Port Proxy TCP `2222`).
* **IP nguồn thấy trên `app`:** `10.10.20.1` là gateway/NAT, **không** phải Kali gốc `10.10.50.25`; cần liên kết với portproxy trên `windows01` để tìm nguồn thật.
* **Chuỗi MITRE ATT&CK:** `T1090` (Proxy Portproxy) $\rightarrow$ `T1110.001` (Hydra Brute-Force) $\rightarrow$ `T1021.004` (SSH) $\rightarrow$ `T1078` (Valid Account `soc`).
* **Dấu vết log thực tế:**
  - Cấu hình portproxy: `netsh interface portproxy add v4tov4 listenport=2222 ...` (Rule `100140`).
  - 169 lần xác thực thất bại liên tiếp (Rule `5760`).
  - Đạt ngưỡng brute-force (Rule `5763`).
  - Đăng nhập thành công và mở phiên PAM: Rule `40112` và Rule `5501` lúc **09:30:12 UTC**.

---

## 2. Trục Thời Gian Log Thực Tế trong Tệp `ossec-alerts-13.json`

Toàn bộ sự kiện trong tệp export SIEM diễn ra vào ngày **13/11/2026** và phân tách thành 2 đợt:

1. **Làn sóng 1 — Buổi sáng (`07:23:00` – `09:43:00` UTC):**
   - `07:23 UTC`: Khởi động Wazuh Manager và Agent.
   - `07:39 – 07:47 UTC`: Tìm kiếm tệp nhạy cảm và đọc `quan_tri_linux_app.txt`.
   - `07:49 – 07:51 UTC`: Nmap quét dải cổng máy Linux `10.10.20.11`.
   - `08:00 – 09:30 UTC`: Hydra dò quét mật khẩu SSH cổng 22.
   - **`09:30:12 UTC`**: Thỏa hiệp thành công tài khoản `soc` trên máy `app`.

2. **Làn sóng 2 — Buổi chiều (`15:52:00` – `18:03:00` UTC):**
   - `15:52:03 UTC`: Thực thi mã độc `mshta.exe SecurityPatch_KB504991.hta`.
   - `15:52:08 UTC`: Kết nối Reverse Shell về C2 Kali `10.10.50.25:4444`.
   - `15:54:55 UTC`: Trích xuất tệp `thoong tin quan trong.txt` qua socket `10.10.50.25:9999`.
   - `15:59:16 UTC`: Thiết lập Windows Port Proxy port `2222` và kết nối SSH Pivot sang `10.10.20.11:22`.
