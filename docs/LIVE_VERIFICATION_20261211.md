# Kiểm chứng thực tế SOC Trace — 11/12/2026

## Điều tra mới và tên theo nội dung

Đã chạy IOC `10.10.50.25`, từ **30/10/2026 00:00 đến 11/12/2026 09:13:15 Asia/Saigon**. Mốc cuối được chốt lúc bắt đầu kiểm tra, không trượt theo thời gian trong lúc thực hiện. Run `01a262e7-0c11-7596-a4c6-7a05d7996216`, thread `cb6f4e5c-a857-4e62-8542-4e94497e24a8`, turn `bb79e3b6-3489-4688-8448-21e5eb0d2840` đã kết thúc thành công ở runtime. Điều này không đồng nghĩa xác nhận xâm nhập thành công.

Tên cuối: **Chuỗi update.exe tải pivot.hta, dựng portproxy 2222 và SQLi nhắm DVWA**. Model `deepseek-flash` đọc nội dung hồ sơ đã lưu qua `saved-investigation-synthesis`; không có bảng ánh xạ IOC/run thành tên. Input và nguyên văn response nằm trong `logs/live-validation-20261211/title-request-final.txt` và `title-response-final.txt`; metadata lưu trong `title-final.json`. Tên cuối được giữ nguyên từ response model, không viết tay theo bốn cuộc điều tra mẫu.

Trong kiểm tra, tên đầu còn chung chung và chứa seed IP; một lần khác nhắc sqlmap khi nguồn chưa đủ chắc. Đã siết prompt mô tả hành vi, không suy công cụ từ User-Agent; validator từ chối seed IP, ID lưu trữ và placeholder chung. Tên cuối được tạo lại bằng retry kiểm chứng tường minh. Không đảm bảo mọi đầu ra model tương lai đều hoàn hảo; thiếu model/dữ liệu phải lưu trạng thái thất bại thay vì giả tên. Sửa thêm category tùy chọn quá dài: giới hạn trường hiển thị đó, không loại bỏ cả tên/tóm tắt hợp lệ.

Lần đầu triage lỗi do phạm vi vượt 14 ngày; hồ sơ lỗi được giữ. Investigation clients nay opt-in chia truy vấn bản ghi thành cửa sổ <=14 ngày, cap tổng và audit từng DSL, giữ partial nếu thiếu cửa sổ/lỗi. Aggregation không cộng các kết quả từng cửa sổ thành cardinality giả.

## Mở lại chat và hỏi tiếp

Conversation `0d3952eb-bb1c-47d7-b530-bdf5b07fdc27`, tên tự sinh **Portproxy 2222 chưa chứng minh chuyển tiếp SSH**, scope riêng của Case mới. Đã gửi câu đầu bằng Enter, đóng tab, mở tab mới, chọn lại từ sidebar và nhìn thấy đầy đủ câu hỏi/câu trả lời/nguồn. Sau đó hỏi “Tiếp chủ đề vừa trao đổi: vậy thao tác đó đã thành công chưa…” mà không nhắc lại IOC hay portproxy; hệ thống vẫn hiểu đúng chủ đề. Khởi động lại backend, mở lại lịch sử và hỏi tiếp lần nữa cũng thành công.

Ba trao đổi có ID 3, 4, 5 đều lưu answer, không lỗi. SQLite nằm trong reports bind mount, không phụ thuộc sessionStorage. `context.json` xác nhận contextOnly=true và activeConversation=true. `restored.json`, `qa1.json`–`qa3.json` giữ nội dung kiểm chứng tại `logs/live-validation-20261211/`. Đây là bộ nhớ có giới hạn: 8 lượt gần nhất và tối đa 6 phân tích cũ khớp từ khóa, không phải nhớ vô hạn mọi nội dung.

## Đối chiếu query và bằng chứng gốc

Phát hiện hai lượt đầu chỉ dùng finding/metadata đã lưu dù trích đúng document ID. Đã sửa bước kết thúc Q&A: nguồn trích ở finding/preview phải được đọc lại dưới dạng event/query đầy đủ trước khi model chốt; ưu tiên citation primary record. Không có bản gốc phải thêm điểm thiếu. Kiểm tra hồi quy cho finding nói thành công nhưng raw record chỉ ghi lệnh cấu hình buộc câu trả lời dùng raw record.

Lượt cuối (`qa3.json`) ghi một read **preview=false**, **total=10**, **next_offset=null**: 5 query và 5 event gốc, chỉ thuộc run/Case mới. Đã đối chiếu thủ công:

- Event `wazuh-archives-4.x-2026.11.13/EPM21KEBeQJcZ7Z3f7Ag`: Sysmon EID1, parent update.exe PID1684, lệnh `netsh interface portproxy add v4tov4 listenport=2222 ... connectport=22 connectaddress=10.10.20.11`. Event chứng minh tiến trình/lệnh, không có output hay exit code.
- Event `EfM21KEBeQJcZ7Z3f7Ag` ghi netsh.exe; `E_M21KEBeQJcZ7Z3j7DD` ghi lệnh firewall; `G_M21KEBeQJcZ7Z3nrBh` ghi gọi netstat. Không phải chứng cứ cổng đã listen hay phiên SSH đã chuyển tiếp.
- Query `67991ec1-0e1b-47ae-a52b-ef5a68cee7f1` tìm port2222/HTA/update.exe, completed, 0 kết quả, 4/4 cửa sổ; audit chứa cả phạm vi điều tra bao ngoài và bộ lọc 13/11 09:00–14/11 00:00 UTC. Query `92323664-d37c-4b45-a133-2d2f345d4b1a` cũng 0 nhưng có field diagnostics cần thận trọng. Query `e19b9fe5-b766-4e63-bb73-24decc2cdaaa` trả 8 bản ghi.
- Query `5877a240-8315-48a9-9a0d-945807d958dc` lỗi ConnectionError; `f576765d-3964-4bd1-8d78-6ec6926d4023` là snapshot searching, 1800/8220 candidates, 2/4 cửa sổ sau gián đoạn. Không diễn giải lỗi/chưa hoàn tất thành không có hành vi.

Kết luận trả lời cuối: **chưa đủ bằng chứng xác nhận thành công hoặc thất bại**. Hồ sơ có hai luồng Windows/SQLi, chưa chứng minh liên kết chung. Truy vấn enrichment rộng chạm cap5000, 3/4 cửa sổ được thăm, partial=true; alerts3567 hoàn tất4/4. Vì vậy đây không phải thu thập toàn bộ mọi log trong 42 ngày. Hỏi đáp đọc lại query và kết quả đã lưu; không tự chạy SIEM mới mỗi câu hỏi. Chứng cứ chọn ra ở `cited-events.json`, audit15 query ở `query-audit.json`.

## Logo và giao diện

Docker web đã build/deploy với tên SOC Trace, logo SVG mạng chứng cứ/kính quan sát và favicon. Bỏ LIVE WORKSPACE/Existing agents, badge/footer kỹ thuật thừa, sparkle, tên trợ lý lặp lại, nhãn “Tên AI…” và hướng dẫn phím dưới ô nhập. Provenance còn trong “Thông tin tiêu đề”. EN/VI nằm góc trên, không đè nút gửi. Browser xác nhận sidebar hội thoại, tìm kiếm, transcript và ô nhập cố định phía dưới; Enter gửi, Shift+Enter xuống dòng.

## Kiểm thử

- 67 tests presentation/conversation/API/Q&A/reader đạt sau sửa đọc nguồn gốc.
- 56 tests và 19 subtests phạm vi thời gian/client/case store đạt; 35 frontend tests và TypeScript/Vite/Docker web build đạt trong tác vụ.
- Doc drift bắt buộc chạy lại sau cập nhật tài liệu: **6 tests đạt**. `git diff --check` không báo lỗi whitespace.
- Không tuyên bố toàn bộ live suite đạt: bài live match_all không giới hạn có một lần timeout5s, trong khi truy vấn điều tra có phạm vi đã chạy. Việc kiểm chứng không sửa/xóa log nguồn.
