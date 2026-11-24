# Query DQL điều tra ba kịch bản trên Wazuh

Tài liệu dùng để điều tra thủ công trên log đã có và đối chiếu với AI agent. Ba kịch bản gồm phishing Windows ở mục 3.2 của Nhom3.docx, recon dịch vụ Linux từ Windows đã có shell, và brute force SSH qua Windows port forwarding trong tài liệu bổ sung. Portproxy và firewall là các bước của kịch bản thứ ba.

## Cách nhập query

1. Vào Wazuh Dashboard → **Explore → Discover**; tên menu có thể khác nhẹ theo phiên bản. Chọn **DQL** ở cạnh thanh tìm kiếm. Mỗi khối `text` là **một query hoàn chỉnh** để sao chép vào thanh tìm kiếm rồi Search/Refresh.
2. Bắt đầu bằng index pattern **`wazuh-archives-*`** để xem sự kiện thô đã được index. Chạy lại query cần đối chiếu trên **`wazuh-alerts-*`**. Chọn pattern trên giao diện, không nhập tên pattern thay cho query. Nếu archives chưa được index thì phải ghi nhận thiếu nguồn này; query không tạo được log chưa thu thập.
3. Xóa bộ lọc cũ không liên quan; kiểm tra không còn filter chỉ một agent khi chuyển từ Windows sang Linux hoặc mail. Không dán các query này vào LangGraph hay terminal.
4. Chọn **Absolute**, múi giờ **Asia/Saigon UTC+7**. Để rà soát lịch sử của cả ba kịch bản, có thể bắt đầu **25/10/2026 00:00:00 → 14/11/2026 23:59:59.999**, sau đó thu hẹp theo bằng chứng. Đây là phạm vi thủ công, không phải cấu hình giới hạn 14 ngày của agent.
5. Khi đối chiếu một lần chạy agent, lấy đúng `wazuh_search.time_range` trong `triage_context.json` làm khoảng thời gian, chọn cùng nguồn log và ghi lại filter. Không lấy kết quả thủ công 20 ngày để tính agent bỏ sót trong một lần chỉ tìm 7 ngày. Có thể so sánh thêm một lượt mở rộng, nhưng phải ghi riêng phạm vi.
6. Các lượt ngày 13/11 đã tìm được nhiều lệnh Windows có **event time 30/10 nhưng ingest 13/11**. Thanh thời gian thường lọc theo `timestamp` của index pattern; phải đọc thêm `data.win.eventdata.utcTime` và `data.win.system.systemTime`. Chưa xác định nguyên nhân lệch thì không ghép thời gian chính xác giữa các máy.
7. Wildcard `*` trên trường keyword có thể phân biệt hoa/thường. Giữ cách viết thực tế của tên image/lệnh trong log. Không đặt wildcard vào trong chuỗi có dấu ngoặc kép để tìm substring; ví dụ đúng là `data.win.eventdata.commandLine: *ReadAllBytes*`.
8. Query nhiều cổng hoặc nhiều Event ID là bước tìm ứng viên. Đọc đúng provider/channel, nội dung, đối tượng và GUID trước khi kết luận. Một Event ID có thể mang ý nghĩa khác ở provider khác.

## Tài sản và chỉ dấu để đối chiếu

| Vai trò trong tài liệu/log đã kiểm tra | Giá trị |
|---|---|
| Wazuh agent Windows | `005`, `windows01`, agent.ip `10.10.40.10` |
| Wazuh agent Linux app | `004`, `app`, agent.ip `10.10.40.11` |
| IP dịch vụ Linux được recon và được portproxy trỏ đến | `10.10.20.11` |
| IP Windows được Kali kết nối tới trong tài liệu | `10.10.10.11` |
| IP nguồn Windows trong nhiều Sysmon event | `192.168.204.131` |
| IP Kali được nêu trong kịch bản | `10.10.50.25` |
| IP nguồn trong SSH log Linux đã quan sát | `10.10.20.1`; chưa mặc định là Kali |
| Mail recipient được nêu trong báo cáo | `infrastructure_admin`; khác Windows execution user |
| Tài khoản Linux mục tiêu | `soc` |
| Cổng shell / chuyển dữ liệu / SSH proxy | `4444` / `9999` / `2222 → 22` |

IP quản lý agent, IP dịch vụ, IP trong VM và địa chỉ sau NAT không được tự đồng nhất. Nếu agent ID/IP thay đổi sau đăng ký lại thì thay điều kiện trong query theo inventory hiện tại.

## Cột nên hiển thị và cách lưu chứng cứ

Trong Discover, dùng các cột có ích cho bước đang xem: `timestamp`, `agent.id`, `agent.name`, `agent.ip`, `rule.id`, `rule.description`, `data.win.system.eventID`, `data.win.eventdata.image`, `data.win.eventdata.commandLine`, `data.win.eventdata.processGuid`, `data.win.eventdata.parentProcessGuid`, `data.win.eventdata.user`, `data.win.eventdata.destinationIp`, `data.win.eventdata.destinationPort`, `data.srcip`, `data.dstuser`, `full_log`. Mở JSON để đọc các trường dài. Sắp xếp thời gian tăng dần khi dựng timeline.

Với mỗi bằng chứng, lưu query ID, query, nguồn index, khoảng thời gian/múi giờ, filter, tổng số hit, `_index`, `_id`, agent, event time, ingest time và nội dung hỗ trợ kết luận. Xuất dữ liệu nếu giao diện cho phép; kiểm tra giới hạn số dòng xuất. Không coi trang đang hiển thị là toàn bộ kết quả. Một sự kiện có thể nằm ở cả alerts và archives; không đếm hai lần.

Đối với Sysmon, nối `processGuid`/`parentProcessGuid` cùng agent. Đối với Security audit, kiểm tra PID, Logon ID, SID và thời gian vì không phải event nào cũng có Process GUID. Đối với SSH, dùng host, user, source, sshd PID, source port và thời gian để nhóm lần xác thực.


## A. Kiểm tra nguồn log và phạm vi

Chạy các query nền trước; xác nhận Windows và Linux đều có dữ liệu trong khoảng đang chọn.

### A01 — Tất cả sự kiện

```text
*
```

**Đọc kết quả:** Xem histogram thời gian và tổng hit; xác định khoảng có dữ liệu.

**Giới hạn:** Kết quả 0 trước hết yêu cầu kiểm tra time picker và index pattern.

### A02 — Hai endpoint của chuỗi tấn công

```text
agent.id: ("005" or "004")
```

**Đọc kết quả:** Tách histogram/bảng theo agent; xác nhận agent name và IP hiện tại.

### A03 — Windows có nguồn event nào

```text
agent.id: "005" and (data.win.system.eventID: *)
```

**Đọc kết quả:** Xem providerName, channel và Event ID; tìm Sysmon, PowerShell, Security, Defender.

### A04 — Linux có log xác thực SSH

```text
agent.id: "004" and (predecoder.program_name: "sshd" or decoder.name: sshd* or full_log: sshd)
```

**Đọc kết quả:** Xem location có auth.log/secure/journal, dòng Failed/Accepted và user.

**Giới hạn:** Thiếu sshd log không chứng minh không có SSH.

### A05 — Tìm IOC Kali trong các trường IP có cấu trúc

```text
data.srcip: "10.10.50.25" or data.dstip: "10.10.50.25" or data.win.eventdata.sourceIp: "10.10.50.25" or data.win.eventdata.destinationIp: "10.10.50.25"
```

**Đọc kết quả:** Xem chiều kết nối và agent sở hữu log.

**Giới hạn:** Không suy IP này gây ra mọi hoạt động chỉ vì xuất hiện trong phạm vi rộng.

### A06 — Tìm đích Linux trên mọi nguồn

```text
data.srcip: "10.10.20.11" or data.dstip: "10.10.20.11" or data.win.eventdata.destinationIp: "10.10.20.11" or data.win.eventdata.commandLine: *10.10.20.11*
```

**Đọc kết quả:** Phân biệt Linux là đích recon với máy chạy công cụ.

**Giới hạn:** Wildcard trong command line chỉ là tìm ứng viên; kiểm tra IP đầy đủ trong kết quả.

### A07 — Kiểm tra log nền SCA để tránh dùng nhầm làm attack evidence

```text
agent.id: ("005" or "004") and (location: sca or rule.groups: sca)
```

**Đọc kết quả:** Dùng để nhận ra các lệnh kiểm tra cấu hình và mô tả khuyến nghị, rồi đối chiếu với process evidence.

**Giới hạn:** Không lấy từ Administrators trong phần khuyến nghị làm bằng chứng người dùng thuộc nhóm đó.

## B. Kịch bản 1 — phishing, shell Windows và chuyển dữ liệu

Đi lần lượt từ email và tệp đính kèm đến tiến trình, kết nối, khám phá, truy cập tệp và phía nhận. Thiếu mail log không làm mất giá trị bằng chứng thực thi HTA, nhưng chưa chứng minh nguồn gửi email.

### P01 — Tài khoản nhận phishing

```text
(full_log: "infrastructure_admin")
```

**Đọc kết quả:** Xem mail sender, recipient, message ID và delivery status.

**Giới hạn:** Mailbox recipient không tự là Windows execution user.

### P02 — Tìm tên gói phishing trên mọi nguồn

```text
full_log: *SecurityPatch_KB504991* or data.win.eventdata.commandLine: *SecurityPatch_KB504991* or data.win.eventdata.targetFilename: *SecurityPatch_KB504991* or syscheck.path: *SecurityPatch_KB504991*
```

**Đọc kết quả:** Xác định host, đường dẫn và thời điểm xuất hiện ZIP/HTA.

### P03 — Email có attachment hoặc dấu vết SMTP

```text
full_log: *SecurityPatch_KB504991* and (full_log: smtp or full_log: postfix or full_log: exim or full_log: attachment or full_log: mail)
```

**Đọc kết quả:** Lấy Message ID và recipient để pivot; đọc cả lỗi/reject.

**Giới hạn:** Tên tệp trong endpoint log không phải bằng chứng email đã giao thành công.

### P04 — SMTP server trong báo cáo

```text
agent.ip: "10.10.50.13" or data.srcip: "10.10.50.13" or data.dstip: "10.10.50.13" or data.win.eventdata.destinationIp: "10.10.50.13"
```

**Đọc kết quả:** Kiểm tra đúng SMTP flow và máy chủ; tìm port 25/465/587 khi có trường port.

### P05 — Delivery thành công hoặc thất bại

```text
(full_log: "infrastructure_admin") and (full_log: delivered or full_log: "status=sent" or full_log: queued or full_log: rejected or full_log: deferred or full_log: bounced)
```

**Đọc kết quả:** Giữ nguyên Message ID và server trả trạng thái.

**Giới hạn:** Queued chưa chứng minh thư đã đến mailbox.

### P06 — Tạo hoặc xóa ZIP, HTA, README

```text
agent.id: "005" and (data.win.system.eventID: ("11" or "15" or "23" or "26") and (data.win.eventdata.targetFilename: *SecurityPatch_KB504991* or data.win.eventdata.targetFilename: *Readme.txt))
```

**Đọc kết quả:** Xem targetFilename, processGuid, image và thời gian; Event 15 có thể chứa Zone.Identifier.

**Giới hạn:** Xóa tệp cũng có thể khớp query; đọc Event ID trước khi gọi là tạo tệp.

### P07 — Mở và giải nén ZIP

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.commandLine: *SecurityPatch_KB504991*) and (data.win.eventdata.image: *WinRAR.exe or data.win.eventdata.image: *7z.exe or data.win.eventdata.image: *7zG.exe or data.win.eventdata.image: *explorer.exe or data.win.eventdata.image: *powershell.exe or data.win.eventdata.image: *PowerShell.exe))
```

**Đọc kết quả:** Xem command line giải nén, input ZIP, output directory và parent process.

**Giới hạn:** Lệnh giải nén không tự chứng minh đã tạo đủ hai tệp.

### P08 — Mark of the Web

```text
agent.id: "005" and (full_log: *SecurityPatch_KB504991* and (full_log: *Zone.Identifier* or full_log: *ZoneId* or full_log: *HostUrl* or full_log: *ReferrerUrl*))
```

**Đọc kết quả:** Tìm nguồn URL/referrer và ADS liên quan chính tệp đó.

**Giới hạn:** Không thấy ADS chưa chứng minh tệp có nguồn nội bộ.

### P09 — Thực thi HTA bằng mshta

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.image: *mshta.exe or data.win.eventdata.commandLine: *SecurityPatch_KB504991.hta*))
```

**Đọc kết quả:** Lấy Process GUID, Parent GUID, user, integrityLevel và đường dẫn HTA.

### P10 — Tiến trình con trực tiếp của mshta

```text
agent.id: "005" and (data.win.system.eventID: ("1") and data.win.eventdata.parentImage: *mshta.exe)
```

**Đọc kết quả:** Xem cmd/PowerShell/csc hoặc tiến trình khác được tạo; dùng GUID để xác nhận cạnh cha-con.

### P11 — Tạo mã nguồn hoặc payload

```text
agent.id: "005" and (data.win.system.eventID: ("11" or "15" or "23" or "26") and (data.win.eventdata.targetFilename: *update.cs or data.win.eventdata.targetFilename: *update.exe))
```

**Đọc kết quả:** Kiểm tra tên tệp đúng và process tạo tệp; tìm hash nếu có.

**Giới hạn:** Đuôi *update.exe có thể khớp tên dài hơn; đọc basename đầy đủ.

### P12 — Biên dịch bằng csc

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.image: *csc.exe or data.win.eventdata.commandLine: *update.cs*))
```

**Đọc kết quả:** Xem input source, output exe, compiler path, GUID và parent command.

**Giới hạn:** Có compiler process chưa chứng minh biên dịch thành công.

### P13 — Chạy update.exe

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.image: *update.exe and not data.win.eventdata.image: *gpupdate.exe))
```

**Đọc kết quả:** Kiểm tra basename đúng update.exe, đường dẫn Temp, hash, user và parent.

**Giới hạn:** Đã loại gpupdate.exe nhưng vẫn cần kiểm tra các tên có đuôi update.exe khác.

### P14 — Shell tới Kali port 4444

```text
agent.id: "005" and (data.win.system.eventID: ("3") and data.win.eventdata.destinationIp: "10.10.50.25" and data.win.eventdata.destinationPort: "4444")
```

**Đọc kết quả:** Nối Process GUID với P13; xem image, initiated, source/destination.

**Giới hạn:** Kết nối mạng không tự chứng minh shell tương tác đã nhận lệnh.

### P15 — Cùng cổng shell trên các nguồn mạng khác

```text
(data.dstip: "10.10.50.25" and data.dstport: "4444") or (data.dest_ip: "10.10.50.25" and data.dest_port: "4444")
```

**Đọc kết quả:** Đọc firewall action, interface và direction.

**Giới hạn:** Allow/pass không tự chứng minh phiên được thiết lập thành công.

### P16 — Các lệnh con của payload

```text
agent.id: "005" and (data.win.system.eventID: ("1") and data.win.eventdata.parentImage: *update.exe and not data.win.eventdata.parentImage: *gpupdate.exe)
```

**Đọc kết quả:** Tìm whoami, systeminfo, dir, type, PowerShell; xác nhận Parent GUID trỏ tới đúng payload.

### P17 — whoami và nhận diện tài khoản

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.image: *whoami.exe or data.win.eventdata.commandLine: *whoami*))
```

**Đọc kết quả:** Đọc user thực thi và logon context; phân biệt lệnh thường với /groups, /priv.

### P18 — whoami /groups

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.commandLine: *whoami*) and (data.win.eventdata.commandLine: */groups*))
```

**Đọc kết quả:** Tìm output tương ứng nếu có nguồn thu output.

**Giới hạn:** Command line không chứng minh tài khoản thuộc Administrators.

### P19 — whoami /priv

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.commandLine: *whoami*) and (data.win.eventdata.commandLine: */priv*))
```

**Đọc kết quả:** So sánh token/integrity giữa tiến trình cha và con.

**Giới hạn:** Không kết luận nâng quyền từ việc chạy /priv.

### P20 — systeminfo và khám phá hệ thống

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.image: *systeminfo.exe or data.win.eventdata.commandLine: *systeminfo* or data.win.eventdata.image: *hostname.exe))
```

**Đọc kết quả:** Xem command, user, parent và thời gian; output cần nguồn bổ sung.

### P21 — Security event xác minh logon và quyền

```text
agent.id: "005" and (data.win.system.eventID: ("4624" or "4672" or "4688" or "4728" or "4732" or "4756") and data.win.system.channel: "Security")
```

**Đọc kết quả:** Đọc SID, Logon ID, group SID và loại event. Nếu thay đổi nhóm, xác định member/target group.

**Giới hạn:** 4672 không tự chứng minh vừa khai thác nâng quyền; membership hiện tại không suy ra từ event thêm nhóm trong thời điểm khác.

### P22 — Tìm tệp/thư mục

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688" or "4104") and ((data.win.eventdata.commandLine: *Get-ChildItem* or data.win.eventdata.commandLine: *forfiles* or data.win.eventdata.commandLine: *findstr*) or (data.win.eventdata.scriptBlockText: *Get-ChildItem*) or (full_log: dir and full_log: "/s")))
```

**Đọc kết quả:** Tìm đúng thư mục và loại tệp được liệt kê; nối về phiên shell.

**Giới hạn:** Query rộng có thể khớp quản trị hợp lệ; dựa vào lineage và thời gian.

### P23 — Mọi dấu vết tệp dữ liệu mục tiêu

```text
agent.id: "005" and ((full_log: "thoong tin quan trong.txt" or full_log: "thong tin quan trong.txt" or full_log: "thông tin quan trọng.txt"))
```

**Đọc kết quả:** Xem biến thể tên, đường dẫn đầy đủ và tiến trình liên quan.

### P24 — Lệnh có ý định đọc tệp mục tiêu

```text
agent.id: "005" and ((full_log: "thoong tin quan trong.txt" or full_log: "thong tin quan trong.txt" or full_log: "thông tin quan trọng.txt") and ((data.win.eventdata.commandLine: *ReadAllBytes* or data.win.eventdata.commandLine: *ReadAllText* or data.win.eventdata.commandLine: *Get-Content* or data.win.eventdata.commandLine: *type*) or (data.win.eventdata.scriptBlockText: *ReadAllBytes* or data.win.eventdata.scriptBlockText: *Get-Content*)))
```

**Đọc kết quả:** Xác nhận đường dẫn được đọc trong command/script và GUID.

**Giới hạn:** Không tự chứng minh nội dung tệp đã được trả về thành công.

### P25 — Audit truy cập tệp mục tiêu

```text
agent.id: "005" and (data.win.system.eventID: ("4656" or "4663" or "4658") and data.win.system.channel: "Security" and (full_log: "thoong tin quan trong.txt" or full_log: "thong tin quan trong.txt" or full_log: "thông tin quan trọng.txt"))
```

**Đọc kết quả:** Đọc ObjectName, ProcessName, AccessMask, subject và event outcome.

**Giới hạn:** Phụ thuộc audit policy/SACL; 4656 là yêu cầu handle, không mặc định hoàn tất đọc.

### P26 — FIM của tệp mục tiêu

```text
agent.id: "005" and (syscheck.path: * and (full_log: "thoong tin quan trong.txt" or full_log: "thong tin quan trong.txt" or full_log: "thông tin quan trọng.txt"))
```

**Đọc kết quả:** Ghi hash/size/path trước và sau, nếu có.

**Giới hạn:** FIM thay đổi tệp không phải bằng chứng đọc tệp.

### P27 — PowerShell script block đọc và gửi dữ liệu

```text
agent.id: "005" and (data.win.system.eventID: ("4104") and ((data.win.eventdata.scriptBlockText: *ReadAllBytes* or data.win.eventdata.scriptBlockText: *TcpClient* or data.win.eventdata.scriptBlockText: *stream.Write* or data.win.eventdata.scriptBlockText: *10.10.50.25*) or full_log: "9999"))
```

**Đọc kết quả:** Kiểm tra scriptBlockId, messageNumber/messageTotal; gom đủ các đoạn của cùng script trước khi diễn giải.

**Giới hạn:** Một fragment có thể thiếu phần đọc hoặc phần gửi.

### P28 — Process Create chứa ý định đọc và gửi

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.commandLine: *ReadAllBytes*) and (data.win.eventdata.commandLine: *TcpClient*) and (data.win.eventdata.commandLine: *9999*))
```

**Đọc kết quả:** Đọc đường dẫn file, đích socket và stream.Write; nối parent shell.

**Giới hạn:** Đây là ý định trong lệnh, chưa là xác nhận phía nhận.

### P29 — Kết nối tới cổng chuyển dữ liệu 9999

```text
agent.id: "005" and (data.win.system.eventID: ("3") and data.win.eventdata.destinationIp: "10.10.50.25" and data.win.eventdata.destinationPort: "9999")
```

**Đọc kết quả:** Nối GUID của network event với process create. Nếu thiếu process create, ghi thiếu mắt xích.

**Giới hạn:** Không coi GUID của cmd cha là GUID của PowerShell con.

### P30 — Bằng chứng nhận tệp ở Kali

```text
full_log: "thong_tin.txt" or syscheck.path: *thong_tin.txt
```

**Đọc kết quả:** Tìm host sở hữu tệp, thời gian tạo, nội dung/hash và receiver log.

**Giới hạn:** Không có Kali agent/log tương ứng thì chưa xác nhận nhận đủ dữ liệu từ Wazuh.

### P31 — Thất bại và chặn liên quan phishing

```text
agent.id: "005" and ((full_log: *SecurityPatch_KB504991* or (full_log: "thoong tin quan trong.txt" or full_log: "thong tin quan trong.txt" or full_log: "thông tin quan trọng.txt")) and (full_log: "Access is denied" or full_log: *FileNotFoundException* or full_log: *UnauthorizedAccessException* or full_log: "connection refused" or full_log: blocked or full_log: quarantine or full_log: failed))
```

**Đọc kết quả:** Đọc lỗi gắn với đúng process/đường dẫn; tách các lần thử thành công và thất bại.

## C. Kịch bản 2 — recon dịch vụ Linux từ Windows

Tập trung chuỗi đọc thông tin quản trị → phát hiện công cụ → scan → probe HTTP → tìm SSH key. Không gán IP đích 10.10.20.11 thành attacker chỉ vì đó là IOC đầu vào.

### R01 — Tệp quản trị Linux app

```text
agent.id: "005" and (full_log: "quan_tri_linux_app.txt" or (data.win.eventdata.commandLine: *quan_tri_linux_app.txt*) or data.win.eventdata.targetFilename: *quan_tri_linux_app.txt)
```

**Đọc kết quả:** Xác định đường dẫn C:\Program Files và các lần tạo/đọc/xóa liên quan.

### R02 — Lệnh liệt kê các tệp txt

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.commandLine: *dir*) and (data.win.eventdata.commandLine: */s*) and (data.win.eventdata.commandLine: */b*))
```

**Đọc kết quả:** Đọc command đầy đủ để xác nhận tìm C:\*.txt, sau đó nối lệnh đọc tệp.

**Giới hạn:** Substring dir có thể khớp chuỗi khác; cần đọc lại command, không chỉ đếm hit.

### R03 — Đọc tệp quản trị

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688" or "4104") and (full_log: "quan_tri_linux_app.txt" or (data.win.eventdata.commandLine: *quan_tri_linux_app.txt*)) and ((data.win.eventdata.commandLine: *type* or data.win.eventdata.commandLine: *Get-Content*) or (data.win.eventdata.scriptBlockText: *Get-Content*)))
```

**Đọc kết quả:** Xem parent shell và user thực thi.

**Giới hạn:** Không mặc định nội dung host/password trong tệp đã được thu; không ghi mật khẩu vào bảng đối chiếu.

### R04 — Kiểm tra vị trí Nmap và curl

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.commandLine: *where*) and (data.win.eventdata.commandLine: *nmap* or data.win.eventdata.commandLine: *curl*))
```

**Đọc kết quả:** Đọc command của where và process where.exe nếu có; kiểm tra cả hai công cụ.

### R05 — Nmap service scan có đích Linux

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.commandLine: *nmap*) and (data.win.eventdata.commandLine: *10.10.20.11*) and (data.win.eventdata.commandLine: *-sV*))
```

**Đọc kết quả:** Đối chiếu danh sách cổng 21,22,80,443,3306,8080,139,445; lấy Process GUID và parent.

**Giới hạn:** Nmap command chứng minh yêu cầu scan, không tự chứng minh tất cả probe đã gửi hoặc port mở.

### R06 — Mọi lệnh Nmap trên Windows

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and ((data.win.eventdata.image: *nmap.exe or data.win.eventdata.image: *Nmap.exe) or (data.win.eventdata.commandLine: *nmap*)))
```

**Đọc kết quả:** Tách where nmap, cmd wrapper và nmap executable thật; tìm các lần scan khác.

**Giới hạn:** Không đếm wrapper cmd và nmap con thành hai phiên scan nếu cùng lineage.

### R07 — Network event của Nmap tới Linux

```text
agent.id: "005" and (data.win.system.eventID: ("3") and data.win.eventdata.destinationIp: "10.10.20.11" and (data.win.eventdata.image: *nmap.exe or data.win.eventdata.image: *Nmap.exe))
```

**Đọc kết quả:** Nhóm theo Process GUID; ghi cổng đích và thời gian.

**Giới hạn:** Sysmon có thể không bao phủ mọi packet/probe; ít port trong log không phủ nhận lệnh scan.

### R08 — Mọi kết nối Windows tới Linux trong nhóm cổng được quét

```text
agent.id: "005" and (data.win.system.eventID: ("3") and data.win.eventdata.destinationIp: "10.10.20.11" and data.win.eventdata.destinationPort: ("21" or "22" or "80" or "443" or "3306" or "8080" or "139" or "445"))
```

**Đọc kết quả:** So sánh nguồn process, GUID và độ tập trung thời gian.

**Giới hạn:** Query nhiều port không tự là bằng chứng temporal scan; phải nhóm cùng process/nguồn và cửa sổ ngắn.

### R09 — Curl probe máy Linux

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.commandLine: *curl*) and (data.win.eventdata.commandLine: *10.10.20.11*))
```

**Đọc kết quả:** Đọc -I/URL/port để phân biệt HTTP 80 và 8080; lấy GUID và parent.

### R10 — Curl network event tới Linux

```text
agent.id: "005" and (data.win.system.eventID: ("3") and data.win.eventdata.destinationIp: "10.10.20.11" and (data.win.eventdata.image: *curl.exe))
```

**Đọc kết quả:** Kiểm tra GUID với R09 và port đích.

**Giới hạn:** Một kết nối không đủ xác nhận HTTP response 200 hoặc ứng dụng hoạt động đúng.

### R11 — Web access log trên app trong thời gian recon

```text
agent.id: "004" and (decoder.name: web-accesslog or location: *access.log* or full_log: "HEAD / HTTP/1.1")
```

**Đọc kết quả:** Xem client IP, method HEAD/GET, URI, response code và thời gian. Tìm cùng thời điểm curl sau khi xử lý lệch đồng hồ.

**Giới hạn:** Đừng gắn mọi access log trong 7 ngày với lần recon; NAT có thể thay client IP.

### R12 — HTTP error và request bất thường quanh recon

```text
agent.id: "004" and (location: *error.log* or (decoder.name: web-accesslog and data.id: ("400" or "401" or "403" or "404" or "500" or "502")))
```

**Đọc kết quả:** Phân biệt lỗi service/URL với thành công; xem sự kiện trước/sau trong cửa sổ hẹp.

**Giới hạn:** Tên trường status có thể khác decoder; mở JSON kiểm tra khi query không có kết quả.

### R13 — Tìm SSH private key trên Windows

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688" or "4104") and ((data.win.eventdata.commandLine: *id_rsa*) or (data.win.eventdata.scriptBlockText: *id_rsa*)))
```

**Đọc kết quả:** Xem Get-ChildItem, path C:\Users, recurse và filter; tìm follow-up đọc/copy key.

**Giới hạn:** Không có output chưa đủ kết luận máy không có private key.

### R14 — Dấu vết tạo hoặc truy cập các tệp key

```text
agent.id: "005" and (full_log: *id_rsa* or data.win.eventdata.targetFilename: *id_rsa* or syscheck.path: *id_rsa*)
```

**Đọc kết quả:** Xem event loại gì, user nào và đường dẫn thực tế.

**Giới hạn:** Tên trong lệnh tìm kiếm không đồng nghĩa tệp tồn tại.

### R15 — PowerShell scan có BeginConnect

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688" or "4104") and ((data.win.eventdata.commandLine: *BeginConnect*) or (data.win.eventdata.scriptBlockText: *BeginConnect*)) and ((data.win.eventdata.commandLine: *10.10.20.11*) or (data.win.eventdata.scriptBlockText: *10.10.20.11*)))
```

**Đọc kết quả:** Đọc target, danh sách port, WaitOne, vòng lặp và socket close; lấy GUID/scriptBlockId.

### R16 — PowerShell scan trong Script Block Logging

```text
agent.id: "005" and (data.win.system.eventID: ("4104") and (data.win.eventdata.scriptBlockText: *TcpClient*) and (data.win.eventdata.scriptBlockText: *BeginConnect* or data.win.eventdata.scriptBlockText: *WaitOne*))
```

**Đọc kết quả:** Ghép đủ messageNumber/messageTotal của scriptBlockId; phân biệt scan với TcpClient gửi tệp.

**Giới hạn:** TcpClient riêng lẻ không đủ gọi là scan.

### R17 — Network event của PowerShell tới Linux

```text
agent.id: "005" and (data.win.system.eventID: ("3") and data.win.eventdata.destinationIp: "10.10.20.11" and (data.win.eventdata.image: *powershell.exe or data.win.eventdata.image: *PowerShell.exe or data.win.eventdata.image: *pwsh.exe))
```

**Đọc kết quả:** Liệt kê cổng quan sát được và GUID; đối chiếu script/process tương ứng.

**Giới hạn:** Connected/output port OPEN cần bằng chứng phù hợp; không dùng danh sách port đầu vào làm kết quả scan.

### R18 — Recon nhìn từ firewall/sensor

```text
(data.dstip: "10.10.20.11" or data.dest_ip: "10.10.20.11") and not agent.id: "005"
```

**Đọc kết quả:** Xem rule, action, source, ports và interface; tìm dấu vết hỗ trợ từ nguồn khác.

**Giới hạn:** Nguồn sensor khác không mặc định chính là endpoint Linux.

### R19 — Network hoặc dịch vụ sshd trên app quanh probe

```text
agent.id: "004" and (full_log: "Connection closed" or full_log: "Did not receive identification" or full_log: "Invalid SSH identification" or full_log: "Unable to negotiate")
```

**Đọc kết quả:** Xem có probe port 22 cùng khoảng thời gian hay không.

**Giới hạn:** Các thông báo này cũng có nguyên nhân khác; cần đối chiếu với Nmap GUID/flow và thời gian.

### R20 — Tiến trình theo ngữ cảnh recon

```text
agent.id: "005" and (data.win.system.eventID: ("1") and ((data.win.eventdata.commandLine: *quan_tri_linux_app.txt* or data.win.eventdata.commandLine: *nmap* or data.win.eventdata.commandLine: *curl* or data.win.eventdata.commandLine: *id_rsa* or data.win.eventdata.commandLine: *BeginConnect*)))
```

**Đọc kết quả:** Dựng các cạnh riêng bằng GUID; xác định chúng có cùng tổ tiên shell.

**Giới hạn:** Các lệnh cùng host nhưng cách nhau nhiều ngày không tự là cùng phiên.

## D. Kịch bản 3 — pivot Windows và brute force SSH Linux

Đầu tiên tìm cấu hình forwarding/firewall, sau đó tìm các flow và chuỗi đăng nhập trên Linux. Không gọi auth log đơn lẻ là bằng chứng Hydra, không lấy source sau NAT làm attacker gốc.

### B01 — Lệnh tạo portproxy

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.commandLine: *netsh*) and (data.win.eventdata.commandLine: *portproxy*))
```

**Đọc kết quả:** Đọc v4tov4, add/delete/reset, listenaddress, listenport, connectaddress và connectport; phân biệt thao tác tạo với xem/xóa.

### B02 — Đúng đường chuyển tiếp trong tài liệu

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.commandLine: *portproxy*) and (data.win.eventdata.commandLine: *2222*) and (data.win.eventdata.commandLine: *10.10.20.11*))
```

**Đọc kết quả:** Xác nhận listenport=2222 và connectport=22, user/integrity, parent shell.

**Giới hạn:** Lệnh đã được ghi không tự chứng minh netsh trả thành công.

### B03 — Rule firewall Pivot 2222

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.commandLine: *netsh*) and (data.win.eventdata.commandLine: *advfirewall*) and (data.win.eventdata.commandLine: *2222*))
```

**Đọc kết quả:** Xem add/delete, action=allow, direction, protocol và localport; lấy GUID.

**Giới hạn:** Rule name không chứng minh trạng thái cấu hình đã tồn tại.

### B04 — Event xác nhận thay đổi Windows Firewall

```text
agent.id: "005" and (data.win.system.eventID: ("4946" or "4947" or "4948" or "2004" or "2005" or "2006") and (full_log: "2222" or full_log: "Pivot 2222"))
```

**Đọc kết quả:** Kiểm tra provider/channel, rule và loại thay đổi thực tế; Security và Firewall Operational dùng Event ID khác nhau.

**Giới hạn:** Phụ thuộc policy và collection; không suy từ ID một mình.

### B05 — Audit registry liên quan portproxy

```text
agent.id: "005" and (data.win.system.eventID: ("12" or "13" or "14" or "4657") and (full_log: *PortProxy* or full_log: *portproxy*))
```

**Đọc kết quả:** Đọc TargetObject/value/destination, process và user; xác nhận thao tác set/delete.

**Giới hạn:** Chỉ có dữ liệu nếu Sysmon/registry auditing đã cấu hình phù hợp.

### B06 — Kiểm tra listener bằng netstat

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.commandLine: *netstat*) and (data.win.eventdata.commandLine: *2222*))
```

**Đọc kết quả:** Tìm command, parent process và output nếu có.

**Giới hạn:** Command netstat không chứng minh LISTENING khi không có output.

### B07 — Lệnh xem trạng thái portproxy

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.commandLine: *portproxy*) and (data.win.eventdata.commandLine: *show*))
```

**Đọc kết quả:** Tìm output/config inventory nếu nguồn thu được.

**Giới hạn:** Chỉ lệnh show chưa chứng minh trạng thái được hiển thị.

### B08 — Kết nối có cổng 2222 trên Windows

```text
agent.id: "005" and (data.win.system.eventID: ("3") and (data.win.eventdata.destinationPort: "2222" or data.win.eventdata.sourcePort: "2222"))
```

**Đọc kết quả:** Đọc initiated, image, source/destination và GUID; tìm inbound leg.

**Giới hạn:** Sysmon không luôn ghi đủ mọi leg của forwarded session; không thấy không phủ định listener.

### B09 — Outbound từ Windows tới SSH Linux

```text
agent.id: "005" and (data.win.system.eventID: ("3") and data.win.eventdata.destinationIp: "10.10.20.11" and data.win.eventdata.destinationPort: "22")
```

**Đọc kết quả:** Xem svchost.exe/ssh.exe/process khác; đối chiếu thời điểm netsh và auth trên app.

**Giới hạn:** Một svchost connection chưa tự chứng minh portproxy nếu chưa có cấu hình/quan hệ flow.

### B10 — Hai chân proxy trong firewall/sensor

```text
(data.dstip: "10.10.10.11" and data.dstport: "2222") or (data.dstip: "10.10.20.11" and data.dstport: "22") or (data.dest_ip: "10.10.10.11" and data.dest_port: "2222") or (data.dest_ip: "10.10.20.11" and data.dest_port: "22")
```

**Đọc kết quả:** So sánh thời gian, interfaces, session/connection/NAT ID và ports dịch.

**Giới hạn:** Chỉ gần thời gian chưa xác nhận hai flow là cùng phiên.

### B11 — Tất cả SSH log của Linux app

```text
agent.id: "004" and (predecoder.program_name: "sshd" or decoder.name: sshd* or full_log: sshd)
```

**Đọc kết quả:** Lập timeline để tránh chỉ nhìn các cảnh báo mức cao.

**Giới hạn:** Agent IP quản lý 10.10.40.11 khác IP dịch vụ 10.10.20.11.

### B12 — Failed password trên app

```text
agent.id: "004" and full_log: "Failed password"
```

**Đọc kết quả:** Ghi username, nguồn, source port, sshd PID và thời gian; loại trùng cùng một dòng log.

### B13 — Failed password đúng user soc

```text
agent.id: "004" and full_log: "Failed password for soc"
```

**Đọc kết quả:** Phân biệt người dùng tồn tại với invalid user.

**Giới hạn:** Số dòng Failed password khác số bản ghi authentication_failed/PAM và khác số ứng viên password trong wordlist.

### B14 — Invalid user và lỗi xác thực PAM

```text
agent.id: "004" and (full_log: "Invalid user" or full_log: "authentication failure" or full_log: "maximum authentication attempts")
```

**Đọc kết quả:** Đối chiếu với Failed password theo PID/port, tránh đếm một lần thử nhiều lần.

### B15 — Thất bại từ nguồn Linux đã quan sát

```text
agent.id: "004" and (data.srcip: "10.10.20.1" or full_log: "10.10.20.1") and full_log: "Failed password"
```

**Đọc kết quả:** Xác định burst trong cửa sổ ngắn và cùng user.

**Giới hạn:** 10.10.20.1 là nguồn được app nhìn thấy; cần xác minh NAT trước khi quy nó cho Kali.

### B16 — Accepted password của soc

```text
agent.id: "004" and full_log: "Accepted password for soc"
```

**Đọc kết quả:** Bằng chứng SSH server chấp nhận password; lấy source port/PID/time để nối phiên.

**Giới hạn:** Không xác định password thật từ auth log và không mặc định mọi lần thành công đều là brute force.

### B17 — Accepted publickey để tách khỏi password brute force

```text
agent.id: "004" and full_log: "Accepted publickey"
```

**Đọc kết quả:** Xem user, nguồn, fingerprint nếu có; tách phương thức xác thực khác.

### B18 — Mở phiên soc sau đăng nhập

```text
agent.id: "004" and full_log: "session opened for user soc"
```

**Đọc kết quả:** Nối sshd PID và thời gian với Accepted password; đọc đúng user/uid.

### B19 — Đóng phiên soc

```text
agent.id: "004" and (full_log: "session closed for user soc" or full_log: "Disconnected from user soc")
```

**Đọc kết quả:** Ghép với phiên mở để xác định khoảng thao tác.

**Giới hạn:** Không có dòng đóng không chứng minh phiên còn hoạt động.

### B20 — Timeline failure và success của nguồn cần kiểm tra

```text
agent.id: "004" and (data.srcip: "10.10.20.1" or full_log: "10.10.20.1") and (full_log: "Failed password for soc" or full_log: "Accepted password for soc")
```

**Đọc kết quả:** Sắp xếp tăng dần; thu hẹp 15 phút quanh success đang xem; ghi riêng từng chuỗi.

**Giới hạn:** Đây là tìm log để analyst tương quan, không tự chạy phép đếm hoặc sequence trong DQL.

### B21 — Các rule cảnh báo SSH authentication

```text
agent.id: "004" and (rule.groups: authentication_failed or rule.groups: authentication_success or rule.description: *authentication* or rule.description: *SSH* or rule.description: *sshd*)
```

**Đọc kết quả:** Đối chiếu cảnh báo với dòng sshd gốc và khoảng correlation; lưu rule ID.

**Giới hạn:** Rule firedtimes không mặc định là tổng số lần đoán password của vụ việc.

### B22 — Tìm dấu vết Hydra trên nguồn đã được thu log

```text
full_log: hydra or full_log: *hydra* or data.win.eventdata.commandLine: *hydra*
```

**Đọc kết quả:** Xác định agent sở hữu log, executable thực sự và output success nếu có nguồn Kali.

**Giới hạn:** Tên Hydra trong tài liệu/chú thích không tự là chứng cứ chạy tool. Không thu log Kali thì thiếu là bình thường.

### B23 — SSH/proxychains port 2222 trong command log Windows

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.commandLine: *ssh*) and (data.win.eventdata.commandLine: *2222*))
```

**Đọc kết quả:** Đọc chính xác executable và parent; phân biệt lệnh thử sai, wrapper và process thật.

**Giới hạn:** Không mặc định command được dán trên Windows đã chạy thành công; proxychains có thể không tồn tại trên máy đó.

### B24 — Command sau SSH trên Linux qua audit EXECVE

```text
agent.id: "004" and (data.audit.type: "EXECVE" or full_log: "type=EXECVE" or full_log: "type=SYSCALL" or data.audit.type: "SYSCALL")
```

**Đọc kết quả:** Lấy audit serial, auid, uid, ses, tty, exe và argv; gom record theo serial.

**Giới hạn:** Cần auditd/exec collection; auth.log đơn thuần không chứa mọi lệnh tương tác.

### B25 — Bằng chứng hostname trên app

```text
agent.id: "004" and (data.audit.exe: *hostname or full_log: "hostname" or data.command: hostname)
```

**Đọc kết quả:** Nếu có EXECVE thì đối chiếu auid/session với soc; nếu là nội dung trong SCA phải loại ra.

**Giới hạn:** Một chuỗi hostname trong log nền không chứng minh người tấn công đã chạy lệnh này.

### B26 — Sudo và hoạt động đặc quyền sau SSH

```text
agent.id: "004" and (predecoder.program_name: "sudo" or full_log: "sudo:" or full_log: "COMMAND=" or full_log: "session opened for user root")
```

**Đọc kết quả:** Xác định user gốc, command, outcome và phiên; tìm audit EXECVE bổ sung.

**Giới hạn:** Root session có thể là quản trị hợp lệ; không gọi là nâng quyền trái phép chỉ từ dòng này.

### B27 — FIM hoặc audit liên quan wordlist nếu có nguồn thu

```text
syscheck.path: *pass.txt or full_log: "pass.txt"
```

**Đọc kết quả:** Xác định tệp thuộc Kali hay host nào; chỉ lưu metadata/hash cần thiết.

**Giới hạn:** Không cần đưa nội dung mật khẩu vào báo cáo điều tra hoặc file đối chiếu.

### B28 — Các lần sửa/xóa cấu hình forwarding và firewall

```text
agent.id: "005" and (data.win.system.eventID: ("1" or "4688") and (data.win.eventdata.commandLine: *netsh*) and (data.win.eventdata.commandLine: *portproxy* or data.win.eventdata.commandLine: *advfirewall*) and (data.win.eventdata.commandLine: *delete* or data.win.eventdata.commandLine: *reset*))
```

**Đọc kết quả:** Phân biệt dọn lab với hành vi xóa dấu vết; kiểm tra thời gian và người thực hiện.

## E. Pivot bằng bằng chứng và dựng attack path

Thay các giá trị THAY_... bằng dữ liệu thực lấy từ event. Không dán cả đoạn mô tả vào query. Các truy vấn này không tự mở rộng sang host chưa nằm trong index pattern đang chọn.

### X01 — Một process và các tiến trình con

```text
agent.id: "005" and (data.win.eventdata.processGuid: "THAY_PROCESS_GUID" or data.win.eventdata.parentProcessGuid: "THAY_PROCESS_GUID")
```

**Đọc kết quả:** Giữ nguyên dấu ngoặc nhọn của GUID thực tế nếu có; lấy cả process, network, file, terminate event.

### X02 — Tìm tiến trình cha và các con cùng cha

```text
agent.id: "005" and (data.win.eventdata.processGuid: "THAY_PARENT_GUID" or data.win.eventdata.parentProcessGuid: "THAY_PARENT_GUID")
```

**Đọc kết quả:** Đi ngược tới shell và tiếp tục pivot từng GUID; không dựa duy nhất tên image.

### X03 — Chỉ network event của đúng process

```text
agent.id: "005" and (data.win.system.eventID: ("3") and data.win.eventdata.processGuid: "THAY_PROCESS_GUID")
```

**Đọc kết quả:** Xác nhận process nào liên lạc với IP/port nào.

### X04 — Windows Logon ID

```text
agent.id: "005" and (data.win.eventdata.logonId: "THAY_LOGON_ID" or data.win.eventdata.subjectLogonId: "THAY_LOGON_ID" or data.win.eventdata.targetLogonId: "THAY_LOGON_ID")
```

**Đọc kết quả:** Đối chiếu cùng host và khoảng thời gian; đọc type/subtype để biết trường nào là actor/target.

### X05 — Cùng script block nhiều fragment

```text
agent.id: "005" and (data.win.system.eventID: ("4104") and data.win.eventdata.scriptBlockId: "THAY_SCRIPTBLOCK_ID")
```

**Đọc kết quả:** Sắp xếp messageNumber, kiểm tra messageTotal và đoạn bị thiếu.

**Giới hạn:** Trường có thể khác cách viết decoder; xem JSON trước khi thay placeholder.

### X06 — Email Message ID

```text
(full_log: "THAY_MESSAGE_ID")
```

**Đọc kết quả:** Nối các trạng thái gửi, chuyển tiếp và nhận trên mail servers; không chỉ tìm subject.

### X07 — Cùng Windows Event Record ID trong channel

```text
agent.id: "005" and (data.win.system.channel: "THAY_CHANNEL" and data.win.system.eventRecordID: "THAY_EVENT_RECORD_ID")
```

**Đọc kết quả:** Đối chiếu computer/provider và cùng khoảng lịch sử log; so alerts với archives.

**Giới hạn:** Event Record ID có thể được dùng lại sau khi xóa/reset log; không phải khóa toàn cục vĩnh viễn.

### X08 — Dòng sshd cùng PID

```text
agent.id: "004" and full_log: "THAY_SSHD_PID"
```

**Đọc kết quả:** Thay bằng biểu thức sshd[PID] nguyên văn được thấy, ví dụ có cả sshd và dấu ngoặc; đọc lại PID/port trong kết quả.

**Giới hạn:** Phrase search trên text có thể được phân tích thành token; phải kiểm tra chuỗi gốc chính xác.

### X09 — SSH session theo IP nguồn và source port

```text
agent.id: "004" and data.srcip: "THAY_SOURCE_IP" and data.srcport: "THAY_SOURCE_PORT"
```

**Đọc kết quả:** Nếu decoder có srcport, dùng cùng thời gian/PID để gom một kết nối.

**Giới hạn:** Nếu không có trường srcport, tìm port trong full_log và kiểm tra thủ công; không đổi 0 hit thành kết luận không có phiên.

### X10 — Một bản ghi gốc theo ID và index

```text
_index: "THAY_INDEX" and _id: "THAY_DOC_ID"
```

**Đọc kết quả:** Giữ nguyên index và document ID đã lưu; xem JSON đầy đủ.

**Giới hạn:** Index pattern và time picker vẫn áp dụng; cần chọn nguồn/thời gian bao phủ bản ghi.

### X11 — Cùng hash payload trên nhiều endpoint

```text
data.win.eventdata.hashes: *THAY_HASH* or syscheck.sha256_after: "THAY_HASH" or syscheck.sha256_before: "THAY_HASH"
```

**Đọc kết quả:** Thay bằng SHA256 đã lấy từ event; xác định đúng trường chứa hash.

**Giới hạn:** Cùng hash không tự chứng minh đã chạy hoặc cùng tác nhân.

## F. Timeline và đối chiếu kết quả agent

DQL lọc các bản ghi; không tự nối các cạnh graph, khử mọi bản sao hoặc thực hiện sequence detection. Dùng các kết quả và GUID/session để lập bảng liên kết, giữ mức chắc chắn cho mỗi cạnh.

### T01 — Timeline ứng viên phishing

```text
agent.id: "005" and (full_log: *SecurityPatch_KB504991* or (data.win.eventdata.commandLine: *update.cs*) or (data.win.eventdata.image: *update.exe and not data.win.eventdata.image: *gpupdate.exe) or data.win.eventdata.image: *mshta.exe or data.win.eventdata.destinationIp: "10.10.50.25" or (full_log: "thoong tin quan trong.txt" or full_log: "thong tin quan trong.txt" or full_log: "thông tin quan trọng.txt"))
```

**Đọc kết quả:** Tách payload/lần chạy theo GUID; lọc các hoạt động khác cũng tới Kali.

### T02 — Timeline ứng viên recon

```text
agent.id: "005" and ((data.win.eventdata.commandLine: *quan_tri_linux_app.txt* or data.win.eventdata.commandLine: *nmap* or data.win.eventdata.commandLine: *curl* or data.win.eventdata.commandLine: *id_rsa* or data.win.eventdata.commandLine: *BeginConnect*) or data.win.eventdata.destinationIp: "10.10.20.11")
```

**Đọc kết quả:** Nối lệnh với network event bằng GUID; tách recon cũ khỏi các lần thử sau.

### T03 — Timeline ứng viên pivot và SSH trên hai host

```text
(agent.id: "005" and ((data.win.eventdata.commandLine: *portproxy* or data.win.eventdata.commandLine: *advfirewall* or data.win.eventdata.commandLine: *2222*) or (data.win.eventdata.destinationIp: "10.10.20.11" and data.win.eventdata.destinationPort: "22"))) or (agent.id: "004" and (full_log: "Failed password for soc" or full_log: "Accepted password for soc" or full_log: "session opened for user soc"))
```

**Đọc kết quả:** So sánh riêng event time/ingest time; mỗi cạnh cross-host cần NAT/flow hoặc bằng chứng bổ sung.

**Giới hạn:** Không ghép chỉ vì hai bản ghi đứng cạnh nhau trong bảng.

### T04 — Chỉ bản ghi alerts của hai endpoint

```text
agent.id: ("005" or "004") and _index: wazuh-alerts-*
```

**Đọc kết quả:** Dùng index pattern bao phủ alerts; so với archives cùng khoảng thời gian.

**Giới hạn:** Nếu đang chọn riêng archives, điều kiện này không thể tìm ra alerts.

### T05 — Chỉ bản ghi archives của hai endpoint

```text
agent.id: ("005" or "004") and _index: wazuh-archives-*
```

**Đọc kết quả:** Tìm hành vi không sinh cảnh báo; giữ `_index` và `_id` làm nguồn.

**Giới hạn:** Nếu đang chọn riêng alerts, điều kiện này không thể tìm ra archives.

### T06 — Các lệnh recon có event time cũ nhưng được lưu trong phạm vi đang chọn

```text
agent.id: "005" and (data.win.eventdata.utcTime >= "2026-10-30 00:00:00" and data.win.eventdata.utcTime <= "2026-10-30 23:59:59.999" and (data.win.eventdata.commandLine: *nmap* or data.win.eventdata.commandLine: *BeginConnect* or data.win.eventdata.commandLine: *quan_tri_linux_app.txt*))
```

**Đọc kết quả:** Xem đồng thời timestamp và utcTime; query range này dùng dạng utcTime có dấu cách trong dữ liệu hiện tại, thường là UTC.

**Giới hạn:** Time picker vẫn lọc ingest timestamp. Không suy cause là replay hay clock sai khi chưa kiểm chứng; kiểm tra mapping nếu định dạng khác.

## Mẫu bảng kết luận để so với AI agent

| Bước kịch bản | Query đã dùng | Có log trong Wazuh | Có trong dữ liệu agent | Agent đã giải thích | Đã xác nhận kết quả | Evidence index/ID | Thiếu gì |
|---|---|---|---|---|---|---|---|
| Phishing ZIP/HTA | P01–P13 | Điền | Điền | Điền | Điền | Điền | Email/output/tệp |
| Shell và khám phá Windows | P14–P22 | Điền | Điền | Điền | Điền | Điền | Lineage/output/token |
| Đọc và chuyển tệp | P23–P31 | Điền | Điền | Điền | Điền | Điền | File access/receiver/hash |
| Recon Linux | R01–R20 | Điền | Điền | Điền | Điền | Điền | Scan output/HTTP response |
| Tạo đường pivot | B01–B10 | Điền | Điền | Điền | Điền | Điền | State/listener/NAT |
| Brute force và SSH thành công | B11–B23 | Điền | Điền | Điền | Điền | Điền | Dedup/session/tool source |
| Lệnh sau đăng nhập | B24–B28 | Điền | Điền | Điền | Điền | Điền | auditd/TTY/session |

Nên chấm theo ba lớp riêng:

- **Thu thập:** log đã có trong Wazuh có xuất hiện trong `live_case_evidence.json` không? Chỉ đối chiếu log nằm trong cùng nguồn, thời gian và filter. Kiểm tra `query_history`, số ứng viên, số trả về, pages và truncated.
- **Nhận diện:** log đã có trong dữ liệu agent nhưng có được chuyển thành finding, timeline và cạnh attack path phù hợp không? Ví dụ có Nmap command nhưng chưa có phát hiện scan là thiếu phân tích, không phải thiếu log.
- **Kết luận:** agent có phân biệt intent với success, có dùng đúng nguồn bằng chứng và có giữ các giới hạn về output, NAT, quyền và thời gian không?

Với brute force, đếm riêng số dòng log phân biệt, số lần xác thực đã gom và số chuỗi thất bại → thành công. Không cộng Failed password, PAM authentication failure, alert tổng hợp và các bản sao alerts/archives thành số mật khẩu đã thử.

## Nếu không có kết quả

Kiểm tra lần lượt: index pattern, Absolute time/múi giờ, filter cũ, agent ID hiện tại, trường có thực sự tồn tại trong JSON, chữ hoa/thường của keyword, rồi nguồn log có được thu/index không. Chạy lại query rộng hơn của cùng nhóm để tìm tên trường đúng. Không tự thêm `.keyword` nếu field gốc đã là keyword hoặc subfield không tồn tại.

Không có hit không tự chứng minh hành vi không xảy ra. Có process event không tự chứng minh output; có kết nối không tự chứng minh truyền đủ file; có rule allow không tự chứng minh session thành công; có Accepted password cần đối chiếu ngữ cảnh mới kết luận là tài khoản bị chiếm quyền trong lab.

## Tài liệu cú pháp và nguồn log

Kiểm tra ngày 14/11/2026: cả 103 query được parse và chuyển sang DSL bằng bộ DQL trong container Wazuh Dashboard hiện tại. Các truy vấn tương ứng được chạy chỉ đọc trên Indexer, giới hạn `timestamp` từ 25/10 đến hết 14/11 theo UTC+7: 103/103 HTTP 200, không timeout và không shard thất bại. Trong đó 92 query cố định có thể chạy ngay; 11 query pivot X01–X11 cần thay placeholder bằng giá trị thật. Với các placeholder chưa thay, kết quả 0 chỉ kiểm tra khả năng xử lý câu truy vấn, không xác minh quan hệ bằng chứng.

Các query dùng quy tắc field, Boolean, wildcard, existence và range của [OpenSearch DQL](https://docs.opensearch.org/latest/dashboards/dql/). Archives chỉ xem được khi đã thu và index theo cấu hình tương ứng; xem [Wazuh event logging](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html).

Kiểm tra cú pháp không chứng minh mỗi nguồn log đều có dữ liệu hoặc mỗi query đều có hit. Các query mở rộng về mail, registry, firewall, receiver và auditd được giữ để chỉ rõ chỗ cần bằng chứng; một số nguồn có thể chưa được cấu hình trong lab.
