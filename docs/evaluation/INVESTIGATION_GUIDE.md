# Cẩm Nang Điều Tra Dựa Trên Bằng Chứng (Evidence-Based Investigation Guide)

> **Tài liệu thuộc phân vùng:** `docs/evaluation/`  
> **Mục tiêu:** Cung cấp hướng dẫn tổng quát về nguyên tắc điều tra dựa trên bằng chứng viễn trắc (Evidence Trail), các tiêu chuẩn nghiệm thu và các giới hạn kết luận khoa học của AI Agent.

---

## 1. Khởi động một Ca Điều tra

### Chế độ Live (Wazuh Live Mode)
Truy vấn trực tiếp OpenSearch Indexer và Manager API:
```powershell
python main.py --mode wazuh_live --ioc <IOC> --output-dir ./reports/<ma-ca-rieng>
```
*(Trong môi trường Docker)*:
```powershell
docker exec -w /app soc-agent-server python main.py --mode wazuh_live --ioc <IOC> --output-dir /app/reports/<ma-ca-rieng>
```

### Chế độ Ngoại tuyến (Wazuh Offline Mode)
Điều tra trực tiếp từ file export snapshot SIEM mà không cần kết nối mạng:
```powershell
python main.py --mode wazuh_offline --ioc 10.10.40.10 --alert-file ./data/ossec-alerts-13.json --sysmon-file ./data/ossec-archive-13.json --output-dir ./reports/<ma-ca-rieng>
```

---

## 2. Quy trình 10 Bước Điều tra Chuẩn của AI Agent

1. **Tìm kiếm IOC trên cả Alerts và Archives:** Bắt đầu từ cửa sổ thời gian hẹp (hoặc 1 giờ), mở rộng đến 7 ngày rồi 14 ngày khi truy vấn ban đầu chưa có bản ghi khớp chính xác. IP hoặc hash xuất hiện như một phần chuỗi con khác không được tính là match.
2. **Cố định mốc kết thúc UTC:** Toàn bộ phạm vi truy vấn áp dụng theo chuẩn thời gian `timestamp` của Wazuh. Giữ thời gian tiếp nhận (Ingest Time) và thời gian endpoint riêng để phát hiện độ lệch đồng hồ.
3. **Xác định vai trò Thực thể từ Ngữ cảnh:** Sử dụng `agent.id`, thông tin endpoint sở hữu sự kiện và hướng kết nối (Inbound/Outbound) để xác định Attacker và Victim. Tuyệt đối không dùng địa chỉ IP private làm căn cứ duy nhất để quy chụp vai trò.
4. **Thu thập Viễn trắc có trọng tâm (Scoping):** Thu thập Sysmon và Network của đúng endpoint có liên quan mạnh nhất. Không mở rộng quét cạn toàn bộ mạng để tránh làm đơ cụm SIEM.
5. **Phân trang với Ngân sách hữu hạn:** Mặc định mỗi trang 500 bản ghi, tối đa 5.000 ứng viên cho mỗi lượt truy vấn. Nếu chạm ngưỡng trần, báo cáo ghi rõ dữ liệu chưa đầy đủ.
6. **Chuẩn hóa đa nguồn:** Chuẩn hóa trường dữ liệu Windows/Sysmon, Linux auth.log, Suricata EVE và pfSense về cấu trúc thống nhất. Giữ nguyên Document ID gốc để làm bằng chứng đối soát.
7. **Bóc tách Quan sát Hành vi:** Thực thi script, quan hệ tiến trình cha-con (Process Lineage), trinh sát đặc quyền, đọc tệp, chuyển tệp, chuỗi xác thực.
8. **Chọn Playbook động theo chuẩn MITRE ATT&CK:** Khớp quy trình điều tra phù hợp từ `resources/playbooks/`. Không đóng báo động giả chỉ vì thiếu log mạng.
9. **Thẩm định Re-Triage đa tầng:** Phân biệt rõ giữa *Quan sát* (Observed), *Hành vi đáng ngờ* (Suspicious) và *Tác động đã xác minh* (Confirmed).
10. **Xuất báo cáo kèm Chuỗi kiểm chứng (Verification Chain):** Mọi kết luận đều phải gắn kèm Document ID và Rule ID thực tế.

---

## 3. Ma trận Giới hạn Bằng chứng (Anti-Hallucination Boundaries)

| Quan sát thực tế trong Log | Kết luận ĐỦ CĂN CỨ | Kết luận CHƯA ĐỦ CĂN CỨ (Cấm tự suy diễn) |
| :--- | :--- | :--- |
| Process Create ghi `whoami /groups` | Lệnh được ghi nhận dưới tài khoản cụ thể | Đã nâng quyền Administrators thành công |
| `mshta.exe` chạy tệp `.hta` | Có hành vi thực thi mã độc qua LOLBin | Email phishing đã được giao cho người dùng |
| Lệnh PowerShell chứa `ReadAllBytes` và socket :9999 | Có lệnh yêu cầu đọc và gửi dữ liệu | Lệnh thành công, số byte hoặc nội dung bên nhận |
| Sysmon EID 3 có IP/port ngoại vi | Có kết nối mạng được ghi nhận | C2 được xác nhận hoặc khẳng định giao thức Web |
| Nhiều `Failed Password` rồi 1 `Accepted` | Chuỗi xác thực brute-force đáng nghi vấn | Tài khoản chắc chắn bị chiếm quyền hoàn toàn |
| pfSense firewall log ghi `PASS` | Tường lửa cho phép gói tin đi qua | Dịch vụ trên cổng đó khai thác thành công |

---

## 4. Danh mục Tệp Đầu Ra Sau Mỗi Ca Điều tra

Mỗi ca điều tra được lưu trữ trong một thư mục riêng biệt tại `./reports/<case_name>/`:

| Tệp tin | Mục đích nghiệp vụ |
| :--- | :--- |
| `IR_REPORT_<IOC>.html` | Báo cáo đồ họa tương tác trực quan (Attack path, Timeline, Process Lineage) |
| `IR_REPORT_<IOC>.md` | Báo cáo văn bản điều tra sự cố chi tiết kèm mã kỹ thuật MITRE ATT&CK |
| `live_case_evidence.json` | Toàn bộ dữ liệu sự kiện thô kèm Index Pattern và Document ID gốc |
| `evidence_assessment.json` | Tổng hợp phát hiện, danh mục tiến trình, kết nối và liên kết GUID |
| `triage_context.json` | Ngữ cảnh Triage ban đầu, khoảng thời gian điều tra và lịch sử truy vấn |
| `pivot_manifest.json` | Danh sách các liên kết thực thể được phát hiện trong quá trình mở rộng |
