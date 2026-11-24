# Query Wazuh điều tra thủ công ba kịch bản

Bản rút gọn gồm 11 query chính và 1 query pivot tùy chọn. Dán từng query vào thanh tìm kiếm Wazuh, chọn **DQL**. Bắt đầu ở Discover với `wazuh-archives-*`, sau đó chạy lại trên `wazuh-alerts-*` nếu cần đối chiếu cảnh báo. Xóa filter cũ khi đổi máy.

Chọn thời gian Absolute bao phủ lần thực hiện kịch bản. Khi so với agent, dùng đúng `wazuh_search.time_range` của lần chạy đó. Ghi cả `timestamp` và thời gian sự kiện trong Windows vì dữ liệu đã có dấu hiệu lệch hai mốc. Các agent hiện dùng: Windows `005`, Linux app `004`.

## 1. Phishing Windows và chuyển dữ liệu

### P1. Email và gói phishing

```text
full_log: "infrastructure_admin" or full_log: *SecurityPatch_KB504991* or data.win.eventdata.commandLine: *SecurityPatch_KB504991* or data.win.eventdata.targetFilename: *SecurityPatch_KB504991*
```

Ghi nguồn email nếu có, tên ZIP/HTA, đường dẫn, tiến trình giải nén và người dùng. Nếu chỉ có endpoint log thì ghi rõ chưa xác minh gửi/nhận email.

### P2. Chuỗi thực thi HTA, biên dịch C# và payload

```text
agent.id: "005" and data.win.system.eventID: "1" and (data.win.eventdata.image: *mshta.exe or data.win.eventdata.image: *csc.exe or data.win.eventdata.commandLine: *update.cs* or (data.win.eventdata.image: *update.exe and not data.win.eventdata.image: *gpupdate.exe) or (data.win.eventdata.parentImage: *update.exe and not data.win.eventdata.parentImage: *gpupdate.exe))
```

Ghi image, commandLine, user, processGuid, parentProcessGuid. Kiểm tra tên tệp đúng là update.exe, rồi nối các cạnh cha-con; không mặc định mọi tiến trình trả về cùng một lần chạy.

### P3. Khám phá tài khoản, hệ thống và đọc/chuyển tệp

```text
agent.id: "005" and (data.win.eventdata.commandLine: *whoami* or data.win.eventdata.commandLine: *systeminfo* or (data.win.eventdata.commandLine: *dir* and data.win.eventdata.commandLine: */s*) or full_log: "thoong tin quan trong.txt" or full_log: "thong tin quan trong.txt" or full_log: "thông tin quan trọng.txt" or data.win.eventdata.scriptBlockText: *ReadAllBytes* or data.win.eventdata.scriptBlockText: *TcpClient*)
```

Ghi các lệnh khám phá, đường dẫn tệp và lệnh đọc/gửi thực tế. Loại các hit thuộc recon Linux hoặc tác vụ quản trị khác bằng GUID và thời gian. Lệnh whoami /groups không chứng minh output Administrators; lệnh đọc không tự chứng minh đã lấy được nội dung.

### P4. Hai kết nối quan trọng của kịch bản

```text
agent.id: "005" and data.win.system.eventID: "3" and data.win.eventdata.destinationIp: "10.10.50.25" and data.win.eventdata.destinationPort: ("4444" or "9999")
```

Ghi process, GUID, source/destination và port. Đối chiếu 4444 với shell, 9999 với lệnh gửi tệp. Muốn kết luận nhận đủ dữ liệu cần chứng cứ phía Kali như tệp nhận, nội dung hoặc hash; kết nối tới 9999 chưa đủ.

## 2. Recon dịch vụ Linux từ Windows

### R1. Đọc thông tin quản trị, kiểm tra công cụ và tìm SSH key

```text
agent.id: "005" and (data.win.eventdata.commandLine: *quan_tri_linux_app.txt* or (data.win.eventdata.commandLine: *where* and (data.win.eventdata.commandLine: *nmap* or data.win.eventdata.commandLine: *curl*)) or data.win.eventdata.commandLine: *id_rsa* or data.win.eventdata.scriptBlockText: *id_rsa*)
```

Ghi đường dẫn tệp quản trị, lệnh type/Get-Content, where nmap/curl và tìm id_rsa. Có lệnh tìm key nhưng không có output thì chưa kết luận không có key.

### R2. Quét dịch vụ bằng Nmap và PowerShell

```text
agent.id: "005" and ((data.win.eventdata.commandLine: *10.10.20.11* and (data.win.eventdata.commandLine: *nmap* or data.win.eventdata.commandLine: *BeginConnect*)) or (data.win.eventdata.scriptBlockText: *10.10.20.11* and data.win.eventdata.scriptBlockText: *BeginConnect*) or (data.win.system.eventID: "3" and data.win.eventdata.destinationIp: "10.10.20.11"))
```

Ghi đích scan, danh sách cổng yêu cầu, GUID và cổng thực sự quan sát trong network event. Kết quả có thể chứa SSH/pivot khác; giữ lại các flow khớp tiến trình scan. Không lấy danh sách cổng đầu vào làm danh sách cổng mở.

### R3. Probe HTTP và log web phía Linux

```text
(agent.id: "005" and data.win.eventdata.commandLine: *curl* and data.win.eventdata.commandLine: *10.10.20.11*) or (agent.id: "004" and (decoder.name: web-accesslog or location: *access.log* or location: *error.log*))
```

Ghi URL/port, method, HTTP status và nguồn client trong log web. Thu hẹp thời gian quanh curl, kiểm tra NAT/lệch đồng hồ trước khi ghép request. Có curl command nhưng thiếu response thì chưa xác nhận dịch vụ trả thành công.

## 3. Pivot Windows và brute force SSH Linux

### B1. Cấu hình portproxy, firewall và kiểm tra cổng

```text
agent.id: "005" and data.win.eventdata.commandLine: *2222* and (data.win.eventdata.commandLine: *portproxy* or data.win.eventdata.commandLine: *advfirewall* or data.win.eventdata.commandLine: *netstat*)
```

Ghi listenport, connectaddress, connectport, firewall action và user thực thi. Phân biệt tạo/xóa/xem cấu hình; command line chưa chứng minh cấu hình áp dụng thành công hoặc cổng LISTENING.

### B2. Dấu vết đường chuyển tiếp SSH

```text
(agent.id: "005" and data.win.system.eventID: "3" and (data.win.eventdata.destinationPort: "2222" or data.win.eventdata.sourcePort: "2222" or (data.win.eventdata.destinationIp: "10.10.20.11" and data.win.eventdata.destinationPort: "22"))) or (data.dstip: "10.10.10.11" and data.dstport: "2222") or (data.dstip: "10.10.20.11" and data.dstport: "22")
```

Ghi hai chân kết nối nếu có, process, interface/NAT/session ID và thời gian. Không mặc định các flow gần nhau là cùng phiên; source sau NAT chưa phải máy Kali gốc.

### B3. Thất bại rồi thành công của tài khoản soc

```text
agent.id: "004" and (full_log: "Failed password for soc" or full_log: "Accepted password for soc" or full_log: "Invalid user" or full_log: "authentication failure")
```

Sắp xếp thời gian tăng dần, thu hẹp quanh một Accepted password; ghi source IP/port, user và sshd PID. Gom các bản sao và thông báo PAM cùng lần xác thực trước khi đếm. Có chuỗi thất bại → thành công là bằng chứng hỗ trợ brute force; chưa tự xác định công cụ Hydra hoặc password đã thử.

### B4. Mở phiên và hoạt động sau đăng nhập Linux

```text
agent.id: "004" and (full_log: "session opened for user soc" or full_log: "session closed for user soc" or full_log: "Disconnected from user soc" or data.audit.type: "EXECVE" or full_log: "type=EXECVE" or predecoder.program_name: "sudo")
```

Ghi phiên mở/đóng; nếu có auditd thì nối auid/session và command sau SSH. Không có audit/command log thì chưa xác nhận được lệnh hostname trong ảnh tài liệu bằng Wazuh.

## Query tùy chọn để nối tiến trình

### X1. Tìm một tiến trình và các con của nó

Thay THAY_PROCESS_GUID bằng GUID thật lấy từ P2/P3/R2/B1, giữ nguyên dấu ngoặc nhọn nếu giá trị thực có dấu đó.

```text
agent.id: "005" and (data.win.eventdata.processGuid: "THAY_PROCESS_GUID" or data.win.eventdata.parentProcessGuid: "THAY_PROCESS_GUID")
```

## Mẫu ghi ngắn trong báo cáo thủ công

Với mỗi kịch bản, ghi: phạm vi thời gian và index → query đã dùng → diễn biến có bằng chứng → kết luận và phần chưa xác minh. Lưu ít nhất một `_index`/`_id` đại diện cho mỗi bước quan trọng.

| Bước | Bằng chứng và thời gian | Nhận định | Chưa xác minh |
|---|---|---|---|
| Điền tên bước | Query ID, host, command/flow, index và document ID | Đã quan sát điều gì | Output, trạng thái, NAT hoặc nguồn log thiếu |

Đối chiếu với agent theo ba câu hỏi: log này có được thu vào case không; agent có nhận diện đúng hành vi không; kết luận có vượt quá bằng chứng không? Dùng cùng phạm vi thời gian/nguồn log. Query trả 0 không tự chứng minh hành vi không xảy ra.
