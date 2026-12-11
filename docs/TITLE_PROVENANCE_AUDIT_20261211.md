# Kiểm tra nguồn đặt tên — 2026-12-11

## Kết luận đã kiểm chứng

Có ba nguồn khác nhau trong ảnh: metadata đã tổng hợp/hiệu đính; nhãn ghép từ loại Finding; placeholder viết sẵn. Không thể mô tả cả danh sách là tên do AI vừa phân tích lại mỗi khi mở trang.

## Bốn tên tiếng Việt trong ảnh

Bản nháp model và tên sau hiệu đính được lưu riêng. Bảng dưới lấy trực tiếp từ `logs/presentation-pilot-v21/<run>.json` (`output.title`) và `reviewed-presentations.json`. Các file này là dữ liệu runtime cục bộ, không phải bảng lookup kịch bản trong luồng sản phẩm.

| Run | Bản nháp model | Tên sau hiệu đính |
| --- | --- | --- |
| `01a216c2-5b6a-7056-9754-f6083975d7b5` | Điều tra chuỗi thực thi HTA và kết nối đáng ngờ trên windows01 | Thực thi HTA và lệnh truyền tệp trên windows01 |
| `01a216f8-eb38-7137-97f0-c718baa9d599` | Điều tra chuỗi hoạt động đáng ngờ trên windows01 liên quan IOC nội bộ | Tải tệp, thực thi HTA và trinh sát trên windows01 |
| `01a216cb-46c7-72c1-aaf5-8f6bd8d5b7db` | Điều tra hoạt động nghi vấn trên windows01 và app | Lệnh portproxy trên Windows và xác thực SSH trên app |
| `01a216db-fe73-7135-807e-d50317891c07` | Điều tra hoạt động SQL Injection nhắm vào ứng dụng web nội bộ | Yêu cầu SQL Injection tới ứng dụng web nội bộ |

Metadata đã lưu ghi `method=saved-query-agent-evidence-review`, `reviewed=true`, model, run/turn/thread, thời gian và source_fingerprint. Tên thực tế khác bản nháp model: không được dùng trường model để tuyên bố đó là đầu ra nguyên bản chưa chỉnh sửa. Không có định danh người hiệu đính trong metadata hiện tại.

## Luồng tạo tên

- `orchestrator/llm.py`: yêu cầu model xuất title/case_summary/investigation_summary trong cùng response tổng hợp báo cáo, bằng block `<case-presentation>`.
- `orchestrator/report_data.py`: tách và lưu metadata với method `report-synthesis`, không cần gọi model thêm lần thứ hai.
- `orchestrator/case_presentation.py`: kiểm tra cấu trúc, run identity và source signature. Nếu nguồn thay đổi, metadata bị đánh dấu stale và tên tổng hợp không còn được áp dụng.
- `saved_input()` của pilot đọc Findings/báo cáo/leads đã chọn, giới hạn đầu vào; đây không phải việc đọc toàn bộ raw log. File `*-input.json` ghi đầu vào thực sự. Script review riêng đọc một số bản ghi nguồn từ query đã lưu.
- `orchestrator/case_store.py`: ưu tiên presentation hợp lệ; nếu không có thì dùng title đã lưu, hoặc ghép tối đa hai Finding kind thành `Review · …`, hoặc placeholder `Investigation review`/`Unresolved investigation`.
- Các request GET chỉ đọc metadata; không có model chạy lại để đặt tên trên từng lần mở. Không tìm thấy bảng ánh xạ IP/kịch bản sang bốn tên trong luồng đặt tên được kiểm tra.

## Ý nghĩa và giới hạn

Tên là mô tả hồ sơ, không phải bằng chứng khẳng định khai thác, C2 hay truyền dữ liệu thành công. Metadata model/presentation cũng không tự chứng minh nội dung đúng hoặc đã đọc hết mọi nguồn. Trường title có sẵn nhưng thiếu provenance được hiển thị là không rõ cách tạo, không được suy ra là tên AI.

Giao diện History/Case detail hiện công khai nguồn đặt tên và các trường audit đã ghi nhận. Hội thoại có tên riêng: lấy từ câu hỏi đầu tiên hoặc người dùng đổi tên; không giả danh là tên model tổng hợp.

## Kiểm thử

`tests/test_case_presentation.py`: provenance đúng run; GET không gọi model; stale/invalid metadata bị loại; nhãn tự ghép hoạt động với loại Finding tùy ý, không phụ thuộc bộ kịch bản mẫu.


## Cập nhật cơ chế chung sau kiểm tra

`ensure_run_presentation` hiện chạy tại hook kết thúc investigation graph, bao gồm reporting, benign closure và failure có dữ liệu. Report metadata hợp lệ được dùng lại; nếu thiếu thì model nhận saved report/Findings/leads/query metadata của đúng run để tạo presentation. Không phụ thuộc bốn Run pilot. Nguồn hoặc run thay đổi giữa lúc gọi model thì kết quả bị loại. GET không gọi model. Thiếu dữ liệu/model lỗi được ghi trạng thái rõ thay vì giả lập tên phù hợp.

Đã chạy script chung trên 23 hồ sơ có lifecycle terminal: 4 metadata đã hiệu đính được giữ; 19 hồ sơ được model tạo tên mới với method `saved-investigation-synthesis`. Chín hồ sơ còn lại không có lifecycle terminal phù hợp nên không được backfill. Kết quả trong `logs/title-refresh/result.json`; input fingerprint/model/run/thời gian trong metadata từng case. Việc tạo tên không chạy lại cuộc điều tra hay query SIEM.
