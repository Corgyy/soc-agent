# Nhận định lượt điều tra LangGraph Studio

Đã đọc thư mục reports/phishing_docx_studio_01 do người dùng tạo qua giao diện web, kiểm tra báo cáo, trace, dữ liệu canonical, assessment và query history. Lượt này truy xuất và phân tích được các bằng chứng giống lượt CLI sau sửa. Trace xác nhận vẫn dùng rule_based_fallback; chưa có cơ sở chấm chất lượng suy luận LLM từ lượt này.

## Nhận định chính

Có một chuỗi hành vi đáng ngờ phù hợp với phần hậu thực thi của kịch bản HTA: mshta chạy tệp, có tiến trình con, quan sát các lệnh discovery, đọc tệp và yêu cầu gửi dữ liệu, kèm kết nối đến peer ở các cổng liên quan. Mức ưu tiên HIGH để analyst kiểm tra là hợp lý. Các bằng chứng hiện tại chưa xác nhận đầy đủ đường giao email, kết quả quyền nhóm và nội dung phía nhận. Không đóng báo động giả là quyết định phù hợp; không nên nâng thành kết luận đã chứng minh mọi giai đoạn tấn công.

## So sánh với lượt CLI sau sửa

| Tiêu chí | CLI đối chứng | Studio vừa chạy |
|---|---|---|
| Thư mục | reports/scenario_evaluation/final | reports/phishing_docx_studio_01 |
| Nguồn giả thuyết | rule_based_fallback | rule_based_fallback |
| Mức ưu tiên | HIGH | HIGH |
| Kỹ thuật chính của giả thuyết | T1218.005 | T1218.005 |
| Endpoint | windows01, agent 005, IP quản trị 10.10.40.10 | Giống CLI |
| Sự kiện sau khử trùng lặp hiện tại | 1.003 | 1.003 |
| Quan sát tiến trình / kết nối | 421 / 49 | 421 / 49 |
| Liên kết lineage / process-network | 153 / 16 | 153 / 16 |
| Findings | 30, gồm 6 nhãn suspicious | 30, gồm 6 nhãn suspicious |
| Phạm vi tìm | 1 giờ, 7 ngày, 14 ngày | Giống CLI |
| Query logic / trang | 4 / 8 | 4 / 8 |
| Query bị cắt ngân sách | 0 | 0 |
| Rubric quan sát | 13/16 | 13/16 |
| Chênh Event/Ingest Time trên 5 phút | 167 sự kiện | 167 sự kiện |
| Diễn giải tổng hợp LLM | Không có | Không có |

Đã so sánh trực tiếp các trường event_count, processes, connections, lineage, findings và clock_skew giữa hai evidence_assessment.json: bằng nhau. Báo cáo văn bản khác một số ngữ cảnh lượt chạy; không có thêm bằng chứng mới hoặc cải thiện độ bao phủ trong lượt Studio.

Các số 1.003/421/49/153/16 không phải số sự kiện độc hại. Chúng gồm ngữ cảnh của endpoint và hoạt động bình thường. 13/16 là độ bao phủ các mục quan sát trong rubric riêng của ca, không phải precision hoặc độ chính xác tổng quát.

## Các bước thực thi có thể kiểm chứng

1. Tìm kiếm IOC: 1 giờ và 7 ngày đều không có match. Ở 14 ngày, đọc 72 ứng viên, sau khử trùng lặp có 26 match chính xác và 11 ứng viên bị loại. Các số này ở các giai đoạn xử lý khác nhau, không cộng thành số bằng chứng độc lập.
2. Xác định endpoint: suy ra agent 005, windows01. IP quản trị 10.10.40.10 khác SourceIp 192.168.204.131 trong các EID 3 liên quan. Vai trò peer tiếp tục là giả thuyết cần kiểm chứng bằng ngữ cảnh.
3. Thu thập: query theo endpoint đọc 2.217 bản ghi ứng viên qua 5 trang trên alerts và archives, không bị cắt ở ngân sách 5.000.
4. Triage: các quan sát hành vi hỗ trợ giả thuyết mshta/HTA, mức HIGH. Trace ghi Rule_Based_Fallback; tên loại event LLM_REASONING không có nghĩa đã gọi model.
5. Playbook: trace rẽ step_executor; bước thẩm định kết luận INCONCLUSIVE và chuyển điều tra đa nguồn vì còn hành vi đáng ngờ. Đây là cách diễn giải hợp lý, không phải một node bị lỗi.
6. Host/network và correlation: có phân tích tiến trình, kết nối và GUID linkage. Network analyzer được gọi ở bước kiểm chứng rồi gọi lại trên trục điều tra; vẫn còn thao tác phân tích lặp dù không gửi lại query SIEM cho cache đã có.
7. Báo cáo: nêu cần analyst kiểm chứng, kèm nguồn và khoảng trống, không có phần diễn giải tổng hợp từ LLM.

## Những bằng chứng mạnh của ca

- Process Create của mshta chứa đường dẫn HTA trong Desktop của Thanh; các sự kiện ghi parent/child và lệnh biên dịch giúp điều tra tiếp chuỗi thực thi.
- Các lệnh whoami /groups, whoami /priv, systeminfo và các lệnh tìm tệp đều có nguồn. Chúng chứng minh hoạt động yêu cầu thực thi, chưa chứng minh stdout.
- Lệnh tại Event Time 2026-10-30 18:49:27.781 UTC yêu cầu PowerShell đọc tệp bằng ReadAllBytes và ghi lên stream đến peer cổng 9999. Document alert: wazuh-alerts-4.x-2026.10.30/ACIljqEBnSPGCoethZcg.
- EID 3 tại Event Time 2026-10-30 18:49:30.175 UTC ghi PowerShell kết nối 10.10.50.25:9999. Document archive: wazuh-archives-4.x-2026.10.30/HiIljqEBnSPGCoetiJf2.
- Hai EID 3 của update.exe đến cổng 4444 được quan sát. Một trong hai có liên kết trực tiếp đến Process Create trong tập đã lấy.

Các thời điểm trên là Event Time đã chuẩn hóa; chênh lệch với thời gian nhận/index phải được xem xét khi xác nhận trình tự.

## Những điểm chưa đạt và nguyên nhân

### LLM chưa được đánh giá

llm_triage_trace.json ghi llm_provider=rule_based_fallback. cognitive_reasoning_audit ghi provider=Rule_Based_Fallback. Báo cáo kết thúc bằng thông báo LLM chưa cung cấp diễn giải. Công cụ check_llm kiểm tra container hiện hữu trả về missing_api_key và probe_attempted=false; không gửi request khi không có key.

Đây là bằng chứng process/container hiện tại chưa nhận key cần thiết. Nó không chứng minh project Doppler của người dùng không có key. Cần cấp secret cho đúng server phục vụ Studio rồi chạy lại để so sánh nhánh LLM. Xem HUONG_DAN_PHISHING_DOPPLER.md.

### Ba mục rubric chưa xác nhận

| Mục | Hiện có | Còn thiếu |
|---|---|---|
| Email giao đúng attachment | ZIP/HTA và một số dữ liệu mail/kết nối | Delivery/Message-ID/attachment metadata liên kết đúng thư và người nhận |
| Kết quả Administrators hoặc nâng quyền | User, whoami /groups và integrity metadata | stdout/token/group evidence tại thời điểm đó; sự thay đổi quyền nếu kết luận nâng quyền |
| Máy đích nhận đúng nội dung | Command read/send và EID 3 cổng 9999 | Receiver-side artifact, hash/capture hoặc bằng chứng tương đương |

Ba mục là giới hạn bằng chứng, không phải chứng minh hành vi không xảy ra. LLM không thể tạo bằng chứng còn thiếu.

### Chuỗi exfiltration chưa nối đầy đủ bằng GUID

Process Create chứa command read/send hiện thuộc cmd.exe, ProcessGuid kết thúc ef00. Kết nối cổng 9999 thuộc powershell.exe, ProcessGuid kết thúc f100. Tập assessment chưa có Process Create của powershell với GUID đó để nối trực tiếp. Cùng endpoint/user, quan hệ command và khoảng thời gian gần nhau là các yếu tố hỗ trợ, nhưng không nên viết rằng đã có một chuỗi GUID hoàn chỉnh từ HTA đến chính kết nối gửi tệp.

### Báo cáo còn nhiều ngữ cảnh và thiếu ưu tiên trình bày

Báo cáo dài khoảng 77.375 ký tự, liệt kê nhiều tiến trình bình thường và các script bảo trì Windows. Các mục PowerShell được gắn observed, không có nghĩa chúng đều độc hại. Bảng process chỉ hiển thị 200 mục đầu trong 421 mục; các bước quan trọng về sau cần được ưu tiên trong phần tóm tắt thay vì để người đọc tự tìm giữa log nền.

Khử trùng lặp hiện cũng còn hai bản ghi command read/send cùng ProcessGuid và timestamp nhưng khác định danh nguồn. Vì thế 2 file_transfer_command không được diễn giải là đã chuyển tệp hai lần.

### OSINT không đủ dữ liệu

recon_result.json ghi VirusTotal và AbuseIPDB missing_api_key, ThreatFox error_401. Trường is_malicious=false trong kết quả này không chứng minh IP lành tính. Với địa chỉ lab private, dữ liệu danh tiếng bên ngoài cũng không quyết định bản chất chuỗi hành vi endpoint. Kết quả truy vấn nguồn phải được đọc cùng trạng thái khả dụng của nguồn.

### Tính đầy đủ của timeline

Có 167 sự kiện lệch thời gian tiếp nhận và Event Time hơn 5 phút. Các quan sát rải trên nhiều thời điểm và có nhiều lần HTA; không tự ghép toàn bộ thành một phiên tấn công liên tục hoặc coi ngày trên tên index là ngày xảy ra hành vi.

## Ưu tiên tiếp theo

1. Cấp secret Doppler cho đúng server Studio, dùng check_llm --probe và xác nhận provider của lượt mới là LLMBrain. Giữ lượt hiện tại làm đối chứng fallback.
2. So sánh nhánh LLM với cùng corpus và cùng rubric: nội dung có thêm căn cứ không, có bịa thêm IOC/nhóm quyền/tác động không, thời gian và số request thay đổi thế nào.
3. Bổ sung Process Create/ScriptBlock hoặc nguồn phù hợp cho tiến trình PowerShell liên quan, nếu dữ liệu đó thực sự được thu thập và còn lưu giữ. Không giả định cứ truy vấn rộng hơn là sẽ có.
4. Đối chiếu ba nguồn thiếu của rubric và kiểm tra đồng hồ/delay trước khi khẳng định hoàn tất chuỗi tác động.
5. Tinh chỉnh presentation, dedup theo định danh sự kiện endpoint và trace để ưu tiên bằng chứng quan trọng. Đây là các hướng cải thiện chung; không thêm điều kiện IP/tên file/cổng riêng của ca vào detector.

Lượt Studio cho thấy hệ thống sau sửa có kết quả thu thập và phân tích Python tái lập được trên cùng dữ liệu. Chưa có căn cứ tuyên bố đã kiểm chứng LLM, đã chứng minh nhận dữ liệu thành công, hoặc đạt khả năng phân tích mọi kịch bản.
