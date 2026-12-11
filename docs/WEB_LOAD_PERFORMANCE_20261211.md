# Tối ưu tải History, Cases và Reports — 11/12/2026

Phạm vi: tối ưu đọc/hiển thị hồ sơ đã lưu. Không đổi giới hạn query, timeout Wazuh, dữ liệu bằng chứng hay quyết định điều tra.

## History và danh sách

Các danh sách dùng index nhỏ, có thể tạo lại, trong `reports/.web-list-cache`. Cache mới trong 30 giây (runtime15 giây); hết khoảng này trả bản hiện có và một tác vụ refresh nền. Sau5 phút bắt buộc chờ đọc lại. Các request đồng thời chia sẻ lần xây index đầu; index còn mới có thể dùng sau restart. Refresh tường minh chờ dữ liệu nguồn mới; thay đổi analyst vô hiệu hóa Case index. Hồ sơ mới/đổi từ bên ngoài có thể cần một chu kỳ refresh/poll mới xuất hiện. Không dùng cache danh sách làm bằng chứng Q&A.

History mở card gọi `section=turns`, không tải findings/query/report. Runtime inventory dùng `select` và `extract` được xác minh trên OpenAPI/runtime đang chạy, chỉ lấy thông tin cần hiển thị thay vì toàn bộ graph state. Reports dùng os.walk, lọc tên trước khi stat và đọc lifecycle một lần cho mỗi thư mục. Summary cache v3 được giữ tương thích để không buộc phân tích lại toàn bộ hồ sơ khi nâng cấp.

## Case và các tab liên quan

Case tải `section=overview` trước. Queries/Findings/Leads/Report tải khi chọn tab, giữ dữ liệu khi chuyển qua lại; active Case vẫn cập nhật. Nguồn liên quan chéo chỉ tải khi mở details “Linked finding groups”/“Source queries”, không hiển thị số0 giả khi chưa đọc. Lỗi tab có thể thử lại. API không có section vẫn trả cấu trúc đầy đủ như cũ.

Đối chiếu trên Case mới của IOC10.10.50.25: arrays Queries/Findings/Turns và Report của từng section giống hệt API đầy đủ; có SHA256 trong `logs/web-load-20261211/fidelity.json`. Không cắt raw event, DSL, citation, findings hay report để đạt thời gian đo.

## Đo lại trên Docker

Đo HTTP nội bộ container, đọc hết response; đây là độ trễ API, không bao gồm thời gian browser render. Các lần đo không phải benchmark tải đồng thời và sẽ thay đổi theo tài nguyên host. Kết quả cuối ở `logs/web-load-20261211/after.json`.

| Thao tác | Trước | Sau |
|---|---:|---:|
| Danh sách34 Case khi đọc lại nguồn | ~4,3s | 1,20–1,42s |
| Danh sách34 Case đã có index/cache | ~0,008s | 0,008s; refresh định kỳ chạy nền |
| Mở Case: phần cần cho overview | 1,7–5,1s, response5,77MB | 0,100s, response27.582bytes |
| Mở card History | Tải API đầy đủ5,77MB | 0,017s, response1.311bytes |
| Danh sách67 runtime sessions, đọc nguồn mới | ~5,2s | 0,043s; cached0,0025s |
| Danh sách52 Reports, đọc nguồn mới | ~2,3s | 0,546s; cached0,0034s |

Phần nặng chỉ lấy khi xem: Queries1,073s/1.125.067bytes; Findings0,428s/3.515.715bytes; Report0,050s/1.071.168bytes trong lần đo cuối. Lần đầu hoàn toàn thiếu index vẫn cần tạo index; raw timeline/graph đầy đủ nằm ngoài phép đo overview và có thể tốn thời gian riêng.

## Kiểm chứng

- Backend: 34 tests lazy-loading/catalog/performance/Case API/store đạt; kiểm tra cache đồng thời, refresh nền, restart, tương thích summary cũ, field extraction runtime và tránh stat file không phải report.
- Frontend: 35 tests đạt; TypeScript/Vite và Docker web build đạt.
- Browser: History hiển thị danh sách, mở card có lượt và link run; Case có đủ15 query/28 nhóm findings, báo cáo và chuyển lại tab đã đọc giữ dữ liệu; Reports hiển thị danh sách và export links.
- Doc drift sau cập nhật: **6 tests đạt**; git diff --check không báo lỗi whitespace. Bundle cuối kiểm tra Findings mở trước Queries vẫn tải được2 source queries khi yêu cầu, console không lỗi.
