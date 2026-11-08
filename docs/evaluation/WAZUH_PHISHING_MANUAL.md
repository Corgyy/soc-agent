# Query điều tra thủ công kịch bản phishing — mục 3.2

Mỗi khối bên dưới là một câu query: sao chép toàn bộ nội dung trong khối rồi dán vào **thanh tìm kiếm Wazuh**, chọn ngôn ngữ **DQL** và bấm Search/Refresh.

Để tìm cả sự kiện chưa sinh cảnh báo, vào **Explore → Discover**, chọn index pattern `wazuh-archives-*`. Chạy lại các query cần đối chiếu trên `wazuh-alerts-*`. Nếu chỉ tìm trong Threat hunting/Security events đang dùng alerts, kết quả có thể thiếu sự kiện ở archives. Index pattern được chọn trên giao diện, không nhập vào câu query.

Chọn thời gian **Absolute**, múi giờ **Asia/Saigon (UTC+7)**:

- From: **25/10/2026 20:52:55.147**.
- To: **08/11/2026 20:52:55.147**.

Đây là cửa sổ 14 ngày của lần chạy agent trước. Giữ nguyên thời gian này khi đối chiếu; không dùng Last 15 minutes/Last 24 hours. Xóa các bộ lọc cũ không liên quan. Wildcard trên trường `keyword` có thể phân biệt chữ hoa/thường; khi pivot tên tiến trình, giữ đúng cách viết trong log. Các query theo endpoint dùng `agent.id: "005"`, tương ứng `windows01` trong dữ liệu hiện tại.

## 1. Kiểm tra dữ liệu nền và xác định phạm vi

### Q01 — Toàn bộ log trong khoảng thời gian đã chọn

```text
*
```

### Q02 — Toàn bộ log của máy Windows nạn nhân

```text
agent.id: "005"
```

### Q03 — Các nguồn log Windows có Event ID

```text
agent.id: "005" and data.win.system.eventID: *
```

### Q04 — IOC IP ở các trường mạng có cấu trúc, trên toàn hệ thống

```text
data.win.eventdata.destinationIp: "10.10.50.25" or data.win.eventdata.sourceIp: "10.10.50.25" or data.srcip: "10.10.50.25" or data.dstip: "10.10.50.25"
```

### Q05 — IOC IP trong nội dung log, để mở rộng tìm kiếm

Đọc IP đầy đủ trong kết quả; không gộp IP gần giống hoặc suy ra mọi hoạt động của IP đều thuộc kịch bản này.

```text
full_log: "10.10.50.25" or data.win.eventdata.commandLine: *10.10.50.25* or data.win.eventdata.scriptBlockText: *10.10.50.25*
```

### Q06 — Các dấu vết có tên gói phishing, trên toàn hệ thống

```text
full_log: *SecurityPatch_KB504991* or data.win.eventdata.commandLine: *SecurityPatch_KB504991* or data.win.eventdata.targetFilename: *SecurityPatch_KB504991* or syscheck.path: *SecurityPatch_KB504991*
```

### Q07 — Đối chiếu IP quản lý agent với IP nguồn mạng

Các IP dưới đây là các mốc để kiểm tra trong log/báo cáo; không mặc định chúng là cùng một máy nếu chưa xác minh NAT và topology.

```text
agent.ip: "10.10.40.10" or agent.ip: "10.10.10.11" or data.win.eventdata.sourceIp: "192.168.204.131" or data.srcip: "10.10.50.1" or data.dstip: "10.10.50.1"
```

## 2. Email phishing, tải tệp và giải nén

### Q08 — Tài khoản nhận email được nêu trong báo cáo

```text
full_log: "infrastructure_admin"
```

### Q09 — Log email nhắc tới gói đính kèm

```text
full_log: *SecurityPatch_KB504991* and (full_log: smtp or full_log: postfix or full_log: exim or full_log: attachment or full_log: mail)
```

### Q10 — SMTP server và các kết nối tới dịch vụ email

```text
agent.ip: "10.10.50.13" or data.srcip: "10.10.50.13" or data.dstip: "10.10.50.13" or data.win.eventdata.destinationIp: "10.10.50.13" or data.win.eventdata.destinationPort: ("25" or "465" or "587")
```

### Q11 — Trạng thái gửi/nhận mail và Message ID

```text
(full_log: "infrastructure_admin" or full_log: *SecurityPatch_KB504991*) and (full_log: delivered or full_log: "status=sent" or full_log: queued or full_log: rejected or full_log: deferred or full_log: bounced or full_log: "message-id")
```

### Q12 — Tạo/xóa ZIP, HTA hoặc README trên Windows

```text
agent.id: "005" and data.win.system.eventID: ("11" or "15" or "23" or "26") and (data.win.eventdata.targetFilename: *SecurityPatch_KB504991* or data.win.eventdata.targetFilename: *Readme.txt or full_log: *SecurityPatch_KB504991*)
```

### Q13 — Tiến trình mở hoặc giải nén gói phishing

```text
agent.id: "005" and data.win.system.eventID: ("1" or "4688") and data.win.eventdata.commandLine: *SecurityPatch_KB504991* and (data.win.eventdata.image: *WinRAR.exe or data.win.eventdata.image: *7z.exe or data.win.eventdata.image: *7zG.exe or data.win.eventdata.image: *explorer.exe or data.win.eventdata.image: *powershell.exe)
```

### Q14 — Dấu vết trình duyệt liên quan gói phishing

```text
agent.id: "005" and (full_log: *SecurityPatch_KB504991* or data.win.eventdata.commandLine: *SecurityPatch_KB504991*) and (data.win.eventdata.image: *chrome.exe or data.win.eventdata.image: *msedge.exe or data.win.eventdata.image: *firefox.exe)
```

### Q15 — Mark of the Web / Zone.Identifier của gói phishing

```text
agent.id: "005" and (full_log: *SecurityPatch_KB504991* or data.win.eventdata.targetFilename: *SecurityPatch_KB504991*) and (full_log: *Zone.Identifier* or full_log: *ZoneId* or full_log: *HostUrl* or full_log: *ReferrerUrl*)
```

## 3. HTA → biên dịch C# → chạy payload

### Q16 — Tiến trình mshta

```text
agent.id: "005" and data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.image: *mshta.exe or data.win.eventdata.commandLine: *SecurityPatch_KB504991.hta*)
```

### Q17 — Tạo/xóa update.cs và update.exe

```text
agent.id: "005" and data.win.system.eventID: ("11" or "15" or "23" or "26") and (data.win.eventdata.targetFilename: *update.cs or data.win.eventdata.targetFilename: *update.exe)
```

### Q18 — Biên dịch payload bằng csc.exe

```text
agent.id: "005" and data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.image: *csc.exe or data.win.eventdata.commandLine: *update.cs*)
```

### Q19 — Payload có tên update.exe

Kiểm tra trường `image` có tên tệp đúng là `update.exe`; wildcard theo đuôi có thể khớp tên dài hơn. Query đã loại `gpupdate.exe` thường gặp.

```text
agent.id: "005" and data.win.system.eventID: ("1" or "4688") and data.win.eventdata.image: *update.exe and not data.win.eventdata.image: *gpupdate.exe
```

### Q20 — Tiến trình con của mshta, csc và payload

```text
agent.id: "005" and data.win.system.eventID: "1" and (data.win.eventdata.parentImage: *mshta.exe or data.win.eventdata.parentImage: *csc.exe or (data.win.eventdata.parentImage: *update.exe and not data.win.eventdata.parentImage: *gpupdate.exe))
```

### Q21 — Tổng hợp tiến trình ứng viên để dựng chuỗi thực thi

```text
agent.id: "005" and data.win.system.eventID: "1" and (data.win.eventdata.image: *mshta.exe or data.win.eventdata.image: *csc.exe or (data.win.eventdata.image: *update.exe and not data.win.eventdata.image: *gpupdate.exe) or data.win.eventdata.parentImage: *mshta.exe or (data.win.eventdata.parentImage: *update.exe and not data.win.eventdata.parentImage: *gpupdate.exe))
```

## 4. Kết nối shell tới Kali

### Q22 — Sysmon Event ID 3 tới 10.10.50.25:4444

```text
agent.id: "005" and data.win.system.eventID: "3" and data.win.eventdata.destinationIp: "10.10.50.25" and data.win.eventdata.destinationPort: "4444"
```

### Q23 — Kết nối tới port 4444 từ các nguồn mạng khác

```text
(data.dstip: "10.10.50.25" and data.dstport: "4444") or (data.dest_ip: "10.10.50.25" and data.dest_port: "4444") or (data.win.eventdata.destinationIp: "10.10.50.25" and data.win.eventdata.destinationPort: "4444")
```

### Q24 — Toàn bộ kết nối mạng/DNS của payload ứng viên

```text
agent.id: "005" and data.win.system.eventID: ("3" or "22") and data.win.eventdata.image: *update.exe and not data.win.eventdata.image: *gpupdate.exe
```

## 5. Tài khoản, nhóm, quyền và thông tin hệ thống

### Q25 — Thực thi whoami

```text
agent.id: "005" and data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.image: *whoami.exe or data.win.eventdata.commandLine: *whoami*)
```

### Q26 — whoami /groups

```text
agent.id: "005" and data.win.system.eventID: ("1" or "4688") and data.win.eventdata.commandLine: *whoami* and data.win.eventdata.commandLine: */groups*
```

### Q27 — whoami /priv

```text
agent.id: "005" and data.win.system.eventID: ("1" or "4688") and data.win.eventdata.commandLine: *whoami* and data.win.eventdata.commandLine: */priv*
```

### Q28 — Ngữ cảnh người dùng và token trong chuỗi tiến trình

```text
agent.id: "005" and data.win.system.eventID: "1" and (data.win.eventdata.image: *mshta.exe or data.win.eventdata.image: *whoami.exe or data.win.eventdata.image: *powershell.exe or (data.win.eventdata.image: *update.exe and not data.win.eventdata.image: *gpupdate.exe))
```

### Q29 — Security log đăng nhập, đặc quyền và tạo tiến trình

```text
agent.id: "005" and data.win.system.eventID: ("4624" or "4672" or "4688")
```

### Q30 — Thêm/xóa thành viên nhóm bảo mật

```text
agent.id: "005" and data.win.system.eventID: ("4728" or "4729" or "4732" or "4733" or "4756" or "4757")
```

### Q31 — Ứng viên bằng chứng về nhóm/quyền trong Windows event

Đọc nội dung, tài khoản/SID và phiên đăng nhập. Việc thấy lệnh `whoami /groups` hoặc `/priv` không có nghĩa đã thu được output hoặc chứng minh nâng quyền. Không dùng phần mô tả khuyến nghị SCA làm bằng chứng tài khoản thuộc Administrators.

```text
agent.id: "005" and data.win.system.eventID: * and (full_log: "S-1-5-32-544" or full_log: Administrators or full_log: SeDebugPrivilege or full_log: SeImpersonatePrivilege or full_log: SeBackupPrivilege)
```

### Q32 — Thực thi systeminfo

```text
agent.id: "005" and data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.image: *systeminfo.exe or data.win.eventdata.commandLine: *systeminfo*)
```

### Q33 — Khám phá host, IP và tài khoản bằng công cụ khác

```text
agent.id: "005" and data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.image: *hostname.exe or data.win.eventdata.image: *ipconfig.exe or data.win.eventdata.image: *net.exe or data.win.eventdata.image: *net1.exe or data.win.eventdata.commandLine: *Get-ComputerInfo* or data.win.eventdata.commandLine: *Get-CimInstance*)
```

## 6. Tìm kiếm và đọc tệp dữ liệu

### Q34 — Lệnh tìm kiếm tệp/thư mục

```text
agent.id: "005" and data.win.system.eventID: ("1" or "4688" or "4103" or "4104") and (data.win.eventdata.commandLine: *dir* or data.win.eventdata.commandLine: *Get-ChildItem* or data.win.eventdata.commandLine: *forfiles* or data.win.eventdata.commandLine: *findstr* or data.win.eventdata.image: *where.exe or data.win.eventdata.scriptBlockText: *Get-ChildItem*)
```

### Q35 — Mọi dấu vết tên tệp mục tiêu, gồm các cách viết trong báo cáo

```text
agent.id: "005" and (full_log: "thoong tin quan trong.txt" or full_log: "thong tin quan trong.txt" or full_log: "thông tin quan trọng.txt")
```

### Q36 — Lệnh hoặc script có ý định đọc tệp mục tiêu

```text
agent.id: "005" and (full_log: "thoong tin quan trong.txt" or full_log: "thong tin quan trong.txt" or full_log: "thông tin quan trọng.txt") and (data.win.eventdata.commandLine: *ReadAllBytes* or data.win.eventdata.commandLine: *ReadAllText* or data.win.eventdata.commandLine: *Get-Content* or data.win.eventdata.commandLine: *type* or data.win.eventdata.scriptBlockText: *ReadAllBytes* or data.win.eventdata.scriptBlockText: *Get-Content*)
```

### Q37 — Security audit truy cập tệp mục tiêu, nếu đã bật audit/SACL

```text
agent.id: "005" and data.win.system.eventID: ("4656" or "4663" or "4658") and (full_log: "thoong tin quan trong.txt" or full_log: "thong tin quan trong.txt" or full_log: "thông tin quan trọng.txt")
```

### Q38 — FIM của tệp mục tiêu

FIM phản ánh trạng thái/thay đổi tệp; không mặc định là bằng chứng đọc tệp. Khi có dữ liệu, lấy đường dẫn và hash để đối chiếu với phía nhận.

```text
agent.id: "005" and syscheck.path: * and (full_log: "thoong tin quan trong.txt" or full_log: "thong tin quan trong.txt" or full_log: "thông tin quan trọng.txt")
```

## 7. Đọc và chuyển dữ liệu qua 9999

### Q39 — PowerShell Script Block Logging

```text
agent.id: "005" and data.win.system.eventID: "4104" and (data.win.eventdata.scriptBlockText: *TcpClient* or data.win.eventdata.scriptBlockText: *ReadAllBytes* or data.win.eventdata.scriptBlockText: *stream.Write* or data.win.eventdata.scriptBlockText: *10.10.50.25* or full_log: *9999*)
```

### Q40 — PowerShell Module Logging

```text
agent.id: "005" and data.win.system.eventID: "4103" and (full_log: *TcpClient* or full_log: *ReadAllBytes* or full_log: "10.10.50.25" or full_log: "9999")
```

### Q41 — Process Create chứa lệnh đọc và gửi tệp

```text
agent.id: "005" and data.win.system.eventID: ("1" or "4688") and data.win.eventdata.commandLine: *ReadAllBytes* and data.win.eventdata.commandLine: *TcpClient* and data.win.eventdata.commandLine: *9999*
```

### Q42 — Sysmon kết nối tới 10.10.50.25:9999

```text
agent.id: "005" and data.win.system.eventID: "3" and data.win.eventdata.destinationIp: "10.10.50.25" and data.win.eventdata.destinationPort: "9999"
```

### Q43 — Kết nối tới 9999 từ các nguồn mạng khác

```text
(data.dstip: "10.10.50.25" and data.dstport: "9999") or (data.dest_ip: "10.10.50.25" and data.dest_port: "9999") or (data.win.eventdata.destinationIp: "10.10.50.25" and data.win.eventdata.destinationPort: "9999")
```

### Q44 — Tìm nguồn log ở máy nhận Kali

```text
agent.ip: "10.10.50.25" or agent.name: *kali* or agent.name: *Kali* or predecoder.hostname: *kali* or predecoder.hostname: *Kali*
```

### Q45 — Dấu vết tệp ở phía nhận

Kết nối tới 9999 và lệnh gửi chỉ chứng minh các phần tương ứng. Muốn xác nhận nhận đúng dữ liệu, cần log/tệp phía nhận và đối chiếu nội dung hoặc hash.

```text
full_log: "thong_tin.txt" or syscheck.path: *thong_tin.txt or full_log: "thong tin.txt"
```

### Q46 — Dấu vết listener nc/ncat trên Kali, nếu được thu thập

```text
(agent.ip: "10.10.50.25" or agent.name: *kali* or agent.name: *Kali* or predecoder.hostname: *kali*) and full_log: "9999" and (full_log: nc or full_log: ncat or full_log: netcat)
```

## 8. Kiểm tra thất bại hoặc hành vi bị chặn

### Q47 — Lỗi liên quan gói phishing hoặc tệp mục tiêu

```text
agent.id: "005" and (full_log: *SecurityPatch_KB504991* or full_log: "thoong tin quan trong.txt" or full_log: "thong tin quan trong.txt" or data.win.eventdata.commandLine: *ReadAllBytes*) and (full_log: "Access is denied" or full_log: *UnauthorizedAccessException* or full_log: *FileNotFoundException* or full_log: "cannot find" or full_log: "connection refused" or full_log: "timed out" or full_log: blocked or full_log: failed or full_log: error)
```

### Q48 — Defender / AppLocker / Code Integrity liên quan payload

```text
agent.id: "005" and data.win.system.eventID: ("1116" or "1117" or "1121" or "1122" or "8004" or "8007" or "3077" or "255") and (full_log: *SecurityPatch_KB504991* or full_log: *mshta* or full_log: *update.exe* or full_log: *update.cs* or full_log: *powershell*)
```

## 9. Pivot để nối attack path

Các query dưới đây cần thay giá trị `THAY_...` bằng giá trị thực tế trong kết quả trước. Giữ nguyên dấu `{}` nếu GUID thực tế có dấu này. Dùng GUID và agent để nối tiến trình; không chỉ dựa vào tên hoặc PID vì PID có thể được tái sử dụng.

### Q49 — Một tiến trình: tạo, mạng, tệp, kết thúc và các con

```text
agent.id: "005" and (data.win.eventdata.processGuid: "THAY_PROCESS_GUID" or data.win.eventdata.parentProcessGuid: "THAY_PROCESS_GUID")
```

### Q50 — Tìm tiến trình cha và các tiến trình con cùng cha

```text
agent.id: "005" and (data.win.eventdata.processGuid: "THAY_PARENT_PROCESS_GUID" or data.win.eventdata.parentProcessGuid: "THAY_PARENT_PROCESS_GUID")
```

### Q51 — Nối các sự kiện trong cùng phiên Logon ID

```text
agent.id: "005" and (data.win.eventdata.logonId: "THAY_LOGON_ID" or data.win.eventdata.subjectLogonId: "THAY_LOGON_ID" or data.win.eventdata.targetLogonId: "THAY_LOGON_ID")
```

### Q52 — Truy vết Message ID của email

```text
full_log: "THAY_MESSAGE_ID"
```

### Q53 — Đối chiếu Event Record ID trong cùng máy và channel

Chạy trên archives và alerts để xác định cùng một sự kiện xuất hiện ở cả hai nơi. Không tính hai bản sao thành hai hành vi.

```text
agent.id: "005" and data.win.system.channel: "THAY_CHANNEL" and data.win.system.eventRecordID: "THAY_EVENT_RECORD_ID"
```

## 10. Timeline và đối chiếu với agent

### Q54 — Timeline ứng viên của toàn kịch bản

```text
agent.id: "005" and (data.win.eventdata.commandLine: *SecurityPatch_KB504991* or data.win.eventdata.commandLine: *update.cs* or data.win.eventdata.image: *mshta.exe or data.win.eventdata.image: *csc.exe or (data.win.eventdata.image: *update.exe and not data.win.eventdata.image: *gpupdate.exe) or (data.win.eventdata.parentImage: *update.exe and not data.win.eventdata.parentImage: *gpupdate.exe) or data.win.eventdata.image: *whoami.exe or data.win.eventdata.image: *systeminfo.exe or data.win.eventdata.destinationIp: "10.10.50.25" or full_log: "thoong tin quan trong.txt" or full_log: "thong tin quan trong.txt")
```

### Q55 — Cùng phạm vi nhưng chỉ bản ghi alerts

Query này dùng được trong index pattern có cả hai loại log; nếu đang chọn riêng archives thì sẽ không có kết quả. Cách đơn giản là chọn `wazuh-alerts-*` trên giao diện rồi chạy lại Q54.

```text
_index: wazuh-alerts-* and (agent.id: "005" and (data.win.eventdata.commandLine: *SecurityPatch_KB504991* or data.win.eventdata.commandLine: *update.cs* or data.win.eventdata.image: *mshta.exe or data.win.eventdata.image: *csc.exe or (data.win.eventdata.image: *update.exe and not data.win.eventdata.image: *gpupdate.exe) or (data.win.eventdata.parentImage: *update.exe and not data.win.eventdata.parentImage: *gpupdate.exe) or data.win.eventdata.image: *whoami.exe or data.win.eventdata.image: *systeminfo.exe or data.win.eventdata.destinationIp: "10.10.50.25" or full_log: "thoong tin quan trong.txt" or full_log: "thong tin quan trong.txt"))
```

### Q56 — Cùng phạm vi nhưng chỉ bản ghi archives

Query này dùng được trong index pattern có archives; nếu đang chọn riêng alerts thì sẽ không có kết quả. Có thể chọn `wazuh-archives-*` rồi chạy lại Q54 để so sánh cùng một câu tìm kiếm.

```text
_index: wazuh-archives-* and (agent.id: "005" and (data.win.eventdata.commandLine: *SecurityPatch_KB504991* or data.win.eventdata.commandLine: *update.cs* or data.win.eventdata.image: *mshta.exe or data.win.eventdata.image: *csc.exe or (data.win.eventdata.image: *update.exe and not data.win.eventdata.image: *gpupdate.exe) or (data.win.eventdata.parentImage: *update.exe and not data.win.eventdata.parentImage: *gpupdate.exe) or data.win.eventdata.image: *whoami.exe or data.win.eventdata.image: *systeminfo.exe or data.win.eventdata.destinationIp: "10.10.50.25" or full_log: "thoong tin quan trong.txt" or full_log: "thong tin quan trong.txt"))
```

Sau Q54, thêm các cột cần đối chiếu trong Discover: `timestamp`, `data.win.eventdata.utcTime`, `data.win.system.systemTime`, `data.win.system.eventID`, `data.win.eventdata.image`, `data.win.eventdata.commandLine`, `data.win.eventdata.processGuid`, `data.win.eventdata.parentProcessGuid`, `data.win.eventdata.user`, `data.win.eventdata.destinationIp`, `data.win.eventdata.destinationPort`, `rule.id`. Sắp xếp `timestamp` tăng dần; mở JSON của bản ghi để xem đủ trường.

`timestamp` và thời gian sự kiện bên trong log có thể lệch nhau. Thanh chọn thời gian thường lọc theo trường thời gian của index pattern, nên cần ghi cả hai mốc khi so sánh với agent. Các query timeline là tập ứng viên; xác nhận quan hệ bằng GUID, phiên đăng nhập và nội dung log trước khi ghép thành một chuỗi tấn công.

Query trả 0 kết quả nghĩa là chưa tìm thấy log phù hợp trong nguồn và thời gian đang chọn. Không tự động kết luận bước tấn công không xảy ra. Query tìm thấy lệnh thực thi cũng chưa mặc định chứng minh lệnh thành công hoặc thu được output.

Tham khảo cú pháp: [OpenSearch DQL](https://docs.opensearch.org/latest/dashboards/dql/). Cách xem archives: [Wazuh event logging](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html).
