# Đánh giá điều tra kịch bản Wazuh và các tinh chỉnh tổng quát

Đã chạy agent trên Wazuh hiện hữu trước và sau khi sửa. Trước sửa, agent nhầm IOC với địa chỉ broadcast, suy ra sai vai trò và đóng ca là báo động giả. Sau sửa, agent truy xuất được bằng chứng từ alert và archive, phát hiện các hành vi của chuỗi HTA đến lệnh chuyển tệp và giữ ca ở trạng thái cần analyst thẩm định.

Phần đánh giá này sử dụng báo cáo Nhom3 mục 3.2 làm nguồn tham chiếu, không dùng nội dung báo cáo làm lệnh thực thi hoặc bộ đáp án đưa vào pipeline. Không triển khai hoặc chạy lại hành vi tấn công.

## Phạm vi và độ tin cậy

- Ngày đánh giá: 08/11/2026, múi giờ người dùng Asia/Saigon. Các mốc trong log và query được trình bày bằng UTC.
- Nguồn tham chiếu: `D:\D\TLCN\Nhom3.docx`, phần 2.3.2, 2.6 và 3.2. Đã đọc các đoạn liên quan và 15 ảnh minh chứng của phần 3.2.
- SHA256 của tài liệu: `C1F67EED4097CB1D296C3EF63DFB75A43C5C0B3BD58E7534C01DAFC9B983EEC1`. Không sửa tài liệu gốc.
- Chỉ kịch bản phishing Windows và chuyển dữ liệu tại 3.2 được xem là đã thực hiện. Port scan, SSH brute-force và SQLi tại 2.3.2 được xem là thiết kế/ý tưởng theo yêu cầu người dùng.
- Snapshot đối chứng độc lập xuất 18.031 document từ alert và archive trong phạm vi tìm kiếm. Corpus chứa cả hoạt động bình thường và bản sao của cùng sự kiện; không phải 18.031 bằng chứng tấn công.
- Lượt điều tra thực tế chạy với `rule_based_fallback`: container và cấu hình .env hiện không có DEEPSEEK_API_KEY hoặc OPENAI_API_KEY khả dụng. Chỉ kiểm tra sự hiện diện, không in giá trị credential. Kết quả này kiểm chứng truy xuất, phân tích Python, điều phối và báo cáo; chưa kiểm chứng chất lượng suy luận của một LLM đang hoạt động.
- Giới hạn kiểm tra credential trên chỉ áp dụng cho môi trường của lượt chạy đối chứng. Không chứng minh project Doppler của người dùng thiếu key: secret trong Doppler cần được đưa vào process/container bằng đường khởi chạy phù hợp. Xem mẫu HUONG_DAN_PHISHING_DOPPLER.md để chạy và kiểm chứng LLM.

## Kịch bản đã thực hiện

Diễn biến tham chiếu là email giả cập nhật Windows, gói ZIP chứa HTA, người dùng thực thi HTA, thiết lập shell, chạy lệnh khám phá tài khoản/hệ thống, tìm và đọc tệp rồi dùng PowerShell gửi dữ liệu về máy Kali. Các ảnh minh chứng thể hiện mã HTA tạo tiến trình và kết nối TCP, shell dưới tài khoản Thanh, lệnh whoami và systeminfo, thao tác tìm tệp và phần dữ liệu nhận được trên Kali.

Không chuyển các chi tiết này thành điều kiện nhận diện cố định. IP, tên tệp, tài khoản và các cổng của kịch bản chỉ xuất hiện trong bộ đối soát tại `phishing_rubric.json`, dữ liệu thực nghiệm và báo cáo; chúng không được import vào mã nhận diện.

### Các điểm trong tài liệu cần đối chiếu lại

1. `infrastructure_admin` là tài khoản email mục tiêu trong mô tả. Ảnh shell và telemetry Windows ghi `DESKTOP-00OJS0K\Thanh`. Không thể dùng tài khoản email làm đáp án cho tài khoản thực thi Windows.
2. Bảng thiết kế ghi victim `10.10.10.11`, trong khi Wazuh agent 005 là `windows01` tại `10.10.40.10`; EID 3 liên quan ghi SourceIp `192.168.204.131`. Ảnh bên Kali thấy nguồn `10.10.50.1`. Đây là các lớp địa chỉ khác nhau được quan sát; cần kiểm tra cấu hình mạng/NAT và thời điểm thực nghiệm để giải thích quan hệ, không tự đồng nhất chúng.
3. Bảng tiêu chí gắn T1071.001 cho shell cổng 4444, nhưng raw TCP không đủ chứng minh HTTP/HTTPS. Agent giữ kết nối là quan sát, không gán Web Protocols chỉ từ cổng. Tham khảo [MITRE Web Protocols](https://attack.mitre.org/techniques/T1071/001/).
4. Tệp được gửi qua một kết nối khác ở cổng 9999. Không tự xác nhận T1041 chỉ vì có một phiên shell trước đó. Lệnh read/send được gắn như nghi vấn chuyển dữ liệu với ánh xạ T1048 cần xác minh ngữ cảnh; không khẳng định tác động đã hoàn tất.
5. Có log thể hiện IntegrityLevel High và có ảnh stdout nhóm Administrators. Chúng không tự chứng minh đã có một bước nâng quyền. Cần dữ liệu trước/sau, token/quyền và hành vi tương ứng nếu muốn kết luận privilege escalation.
6. Có 167 sự kiện trong tập phân tích lệch Event Time và thời gian tiếp nhận hơn 5 phút. Cần kiểm tra lệch đồng hồ hoặc độ trễ/replay. Ngày trên index không tự là thời điểm hành vi endpoint xảy ra.

## Kết quả trước khi tinh chỉnh

Lệnh đối chứng dùng `--mode wazuh_live --ioc 10.10.50.25` và thư mục output riêng `reports/scenario_evaluation/baseline`.

| Bước | Kết quả trước sửa | Nguyên nhân |
|---|---|---|
| Tìm IOC | Nhận 7 log pfSense có đích 10.10.50.255 | Wildcard khớp chuỗi con .25 trong .255, không kiểm tra biên IOC |
| Nguồn tìm kiếm | Chỉ wazuh-alerts-* | Không truy cập archives, bỏ qua EID 3 và nhiều Process Create liên quan |
| Vai trò | Attacker Unknown, victim 10.10.50.25 | Dựa trên RFC1918, trong khi peer và endpoint của lab đều có thể private |
| Giả thuyết | T1190 | Chỉ thấy rule tổng quát và fallback theo chữ ký, không có ngữ cảnh hành vi thật |
| Thu thập host | Không chứng minh được chuỗi | Trường Sysmon thực có camelCase; bộ đọc cũ chủ yếu dùng tên viết hoa |
| Thẩm định | BENIGN, đóng false positive | Tiêu chí playbook xem 0 flows là dấu hiệu vô hại |
| Báo cáo | benign_case_summary.md | Bỏ qua các giai đoạn có thật trong snapshot và kết luận quá mức |

Lượt sai này hoàn thành khoảng 1,06 giây. Không dùng thời gian đó để chứng minh hiệu năng tốt: nó nhanh vì bỏ sót bằng chứng và kết thúc sai.

## Kết quả sau khi tinh chỉnh

Lượt điều tra mới tìm thấy IOC ở cửa sổ 14 ngày, sau hai lượt 1 giờ và 7 ngày không có match. Có 4 query logic, 8 trang tìm kiếm: 72 ứng viên ban đầu và 2.217 bản ghi ứng viên thuộc endpoint được đọc; không query nào chạm giới hạn 5.000. Đây là số candidate trước khử trùng lặp, không cộng như số bằng chứng độc lập.

Tập cuối có 1.003 sự kiện sau khử trùng lặp, 421 quan sát tiến trình, 49 quan sát kết nối, 153 liên kết lineage và 16 liên kết process/connection bằng GUID cùng endpoint. Phần lớn có thể là ngữ cảnh bình thường; các số này không phải số phát hiện độc hại. Các findings của ca gồm thao tác archive, HTA/mshta, PowerShell, khám phá tài khoản/hệ thống/tệp, lệnh đọc tệp và lệnh chuyển tệp.

Trạng thái cuối là `REQUIRES_REVIEW`. Agent không xác nhận toàn bộ kịch bản tấn công chỉ từ một command hoặc một kết nối.

Lượt cuối hoàn thành khoảng 7,44 giây. Đây là một lượt chạy, không phải trung bình N=5 theo phương pháp dự kiến trong báo cáo. Chưa có số liệu đối chứng analyst thủ công hoặc thí nghiệm suy luận LLM để tuyên bố lợi thế hiệu năng.

### Đối soát từng mục

Bộ đối soát độc lập có 16 mục. Sau sửa, 13 mục có quan sát và tham chiếu document ID tồn tại trong snapshot độc lập. Ba mục còn lại thiếu chứng cứ tương ứng từ tập đã truy xuất. Đây là độ bao phủ quan sát theo rubric của ca, không phải precision, tỉ lệ thành công tấn công, điểm theo chuẩn quốc tế hay cam kết chính xác 81,25% cho mọi kịch bản.

| Mục | Sau sửa | Vì sao được hoặc chưa được |
|---|---|---|
| Giao email kèm đúng attachment | Chưa xác minh | Có dấu hiệu mail kết nối/xác thực nhưng chưa có bằng chứng giao chính attachment này |
| Thao tác gói ZIP | Quan sát được | Process Create của WinRAR chứa đường dẫn gói nén và document ID |
| mshta chạy HTA | Quan sát được | Image, CommandLine, User và ProcessGuid; phù hợp [MITRE Mshta](https://attack.mitre.org/techniques/T1218/005/) |
| Tiến trình con và lệnh csc từ mshta | Quan sát được | ParentImage/ParentProcessGuid và command biên dịch; không dùng tên update.exe làm dấu hiệu cố định |
| Kết nối đến peer cổng 4444 | Quan sát được | EID 3 của tiến trình trên endpoint có destination IP/port |
| Tài khoản thực thi Windows | Quan sát được | User là Thanh trên các tiến trình liên quan, khác tài khoản mailbox |
| Lệnh whoami /groups | Quan sát được | CommandLine và nguồn cụ thể; xử lý được khoảng trắng khác nhau |
| Kết quả nhóm Administrators | Chưa xác minh bằng telemetry | Process Create không chứa stdout; ảnh trong báo cáo là nguồn tham chiếu khác |
| Lệnh whoami /priv | Quan sát được | Có command và document ID, không suy ra đầy đủ kết quả quyền |
| Lệnh systeminfo | Quan sát được | Có Image/CommandLine, tài khoản và timestamp |
| Lệnh tìm tệp | Quan sát được | Lệnh discovery được trích theo hành vi, không dựa tên tệp bài lab |
| Lệnh đọc tệp mục tiêu | Quan sát được | Có command type/ReadAllBytes liên quan; không suy ra nội dung đã đọc chỉ từ lệnh |
| PowerShell đọc rồi gửi tệp | Quan sát được | File-read và stream write trong command; có IP/port và source IDs |
| Kết nối đến peer cổng 9999 | Quan sát được | EID 3 gắn PowerShell với đích TCP; số byte chưa được xác minh từ EID 3 |
| Bên nhận có đúng nội dung | Chưa xác minh bằng telemetry đã lấy | Cần log/capture/hash hoặc bằng chứng phía nhận. Ảnh Kali xác nhận phần tham chiếu, không tự được dùng làm dữ liệu agent |
| Truy nguyên các finding | Đạt kiểm tra nguồn | Mọi reference của finding tồn tại trong corpus snapshot và được đưa vào báo cáo |

Ví dụ document có thể kiểm tra trên Wazuh:

- HTA Process Create: archive 2026.10.30, document `ECIajqEBnSPGCoet-Ydb`.
- Lệnh chuyển tệp: alert 2026.10.30, document `ACIljqEBnSPGCoethZcg`.
- whoami /groups: archive 2026.10.30, document `aSIsjqEBnSPGCoetHJvH`.
- Kết nối chuyển tệp: archive 2026.10.30, document `HiIljqEBnSPGCoetiJf2`.

Các ID đầy đủ, mọi bản sao được khử trùng lặp và mức bằng chứng nằm trong `reports/scenario_evaluation/scorecard.json` và thư mục `final`.

## Những thay đổi mang tính tổng quát

| Vấn đề | Cơ chế mới | Ý nghĩa với ca khác |
|---|---|---|
| Khớp nhầm IOC dạng chuỗi con | Post-filter kiểm tra biên IP/domain/hash | Không nhầm các IP gần giống hoặc IOC nằm trong token dài hơn |
| Chỉ đọc alert | Alerts và archives cùng phạm vi thời gian | Thu thập được cả sự kiện chưa phát alert |
| Chỉ có một trang 500 kết quả | Scroll, ngân sách, cờ truncated, cleanup context | Không âm thầm xem trang đầu là toàn bộ lịch sử |
| Mất bằng chứng do kiểu tên trường | Canonical aliases Windows, auditd, Zeek và pfSense | Thích ứng camelCase/PascalCase, log JSON và filterlog CSV |
| Tự gán vai trò từ private IP | Endpoint ownership, agent.id và đầu kết nối | Phù hợp lab, lưu lượng outbound và các lớp mạng khác nhau |
| OR toàn bộ nhóm Sysmon | Ràng buộc endpoint bằng identity | Không bị log máy khác chiếm đầy trang kết quả |
| Lặp truy vấn và mất nguồn | Cache case và source refs | Playbook tái dùng dữ liệu; vẫn đối chiếu được từng kết luận |
| Chọn một mẫu benign để đóng ca | Xem cả findings và tình trạng thiếu dữ liệu | Không xóa ảnh hưởng của hành vi khác hoặc ngân sách chưa đủ |
| Coi 0 flow là benign | INCONCLUSIVE khi không có bằng chứng | Thiếu telemetry không bị diễn giải là an toàn |
| Ghép mọi login thành takeover | Cùng host/source/user và trong 15 phút | Tránh ghép đăng nhập của user khác hoặc nhiều giờ sau |
| Xem các port nhiều ngày là scan | Fan-out nhiều cổng trong 5 phút | Giảm báo động sai từ hoạt động bình thường rải rác |
| Tạo Rare_Port None:None | Không tính rare-port khi thiếu trường | Không sinh IOC giả từ application record thiếu port |
| Co-occurrence thành IOC confirmed | Correlation live dùng GUID và chuỗi temporal | Peer quan sát được không tự biến thành IOC độc hại |
| Lỗi đường dẫn Windows trên Linux | ntpath cho basename khi tương quan file | Chạy trong Docker vẫn khớp artifact cùng tên |
| Ép câu chuyện hoàn chỉnh | Báo cáo observations, gaps và nguồn riêng | Không cần biết trước kịch bản để trình bày điều chưa xác minh |

## Ba kịch bản còn ở ý tưởng

Đã kiểm thử pipeline đầy đủ bằng telemetry giả lập, với IP, cổng, tên file và tài khoản khác bộ đáp án. Không tạo event tấn công hoặc sửa cấu hình SIEM để làm đẹp kết quả.

| Nhóm | Đã kiểm tra bằng test | Chưa được xác nhận live |
|---|---|---|
| Network scan | pfSense block/pass; 6 cổng trong 5 phút; giữ riêng action theo port; không coi pass là service open | Kịch bản Nmap đúng nguồn/đích/phạm vi trong tài liệu |
| SSH brute-force | 3 failures rồi success cùng user/source/host; không ghép user khác, peer khác hoặc success quá muộn | Chuỗi labuser từ peer trong kịch bản thiết kế |
| SQLi | Injection/sqlmap là attempt; HTTP 500 không xác nhận khai thác; shell con từ web service là quan sát riêng; audit execve được đọc | Kịch bản SQLi/RCE thật trên ứng dụng mục tiêu và tương quan application/DB/audit |

Snapshot có một số log SSH và Web bình thường hoặc thuộc hoạt động khác. Không xem chúng là bằng chứng rằng ba ý tưởng đã được thực hiện. Không chấm đạt live cho các kịch bản này.

## Kiểm thử và khả năng tái lập

- Toàn bộ suite chạy trong Python của container với pytest ở thư mục tạm, không thay requirements của ứng dụng.
- Kết quả cuối: **79 passed, 2 skipped**, cùng **19 subtests passed**. Có 3 cảnh báo TLS do cấu hình lab đang dùng verify_ssl=false. Kiểm tra diff không có lỗi whitespace.
- Hai bài tích hợp yêu cầu BOTSv1 và các bộ benchmark được skip khi dữ liệu không được cài. Đã sửa kiểm thử cũ vốn yêu cầu đóng false positive khi IOC không có bằng chứng; yêu cầu đó đi ngược cơ chế thẩm định an toàn.
- Test mới kiểm tra IOC gần giống, mở rộng thời gian, dừng đúng bước, lỗi HTTP/timeout, phân trang, ngân sách, source IDs, khử trùng lặp nhiều lần, Unicode, IP private, GUID linkage, chuỗi auth, scan temporal, SQLi attempt, negative controls và các luồng graph giả lập.
- Bộ rubric và script chấm điểm ở ngoài pipeline. Chạy `scripts/score_case_evidence.py --help` để xem đầu vào. Không import rubric vào orchestrator hoặc skills.

Tệp đầu ra để đối chiếu trong workspace:

- `reports/scenario_evaluation/baseline/benign_case_summary.md`: quyết định sai ban đầu.
- `reports/scenario_evaluation/live_inventory.json`: corpus snapshot độc lập, chỉ đọc.
- `reports/scenario_evaluation/final/IR_REPORT_10.10.50.25.md`: báo cáo sau sửa.
- `reports/scenario_evaluation/final/run_summary.json`: trạng thái, query history, thời gian và vòng thẩm định.
- `reports/scenario_evaluation/final/evidence_assessment.json`: mọi quan sát, GUID links, gaps và clock skew.
- `reports/scenario_evaluation/scorecard.json`: đối soát 16 mục và các reference.

## Giới hạn còn lại

Không thể bảo đảm mọi kịch bản đều được phân tích đầy đủ. Hiện agent mở rộng một endpoint ưu tiên từ IOC seed; chuỗi đa host cần các ca liên quan hoặc mở rộng quản lý tài sản. Các hành vi mới ngoài bộ quan sát, log nguồn chưa được thu thập, schema/decoder lạ, encrypted traffic, dữ liệu quá 14 ngày hoặc ngân sách bị cắt đều có thể làm thiếu bằng chứng. Không được khắc phục sự thiếu log bằng cách đoán kết quả.

LLM khi được cấu hình vẫn cần đánh giá riêng về chất lượng suy luận, trích dẫn và tính ổn định. Lượt hiện tại xác nhận nhánh dự phòng có thể làm điều tra có nguồn, không chứng minh LLM đã phân tích đúng. Các khuyến nghị ưu tiên tiếp theo là kiểm tra mail delivery, output/audit và bằng chứng phía nhận, đồng bộ đồng hồ, sau đó thực hiện thật từng kịch bản ý tưởng và đối soát bằng cùng phương pháp.
