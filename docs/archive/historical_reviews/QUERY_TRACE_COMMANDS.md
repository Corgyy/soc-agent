# Lệnh điều tra log đã có và xuất query trace

Áp dụng cho kịch bản mục 3.2, IOC 10.10.50.25. Các lệnh dưới đây chỉ điều tra log hiện hữu và xuất kết quả. Chúng không tái hiện hành vi tấn công, không thay đổi endpoint và không sửa log SIEM.

## Xuất query của lượt Studio đã chạy

Chạy PowerShell trong thư mục dự án:

```powershell
cd D:\D\TLCN\soc-agent
Get-Content -Raw .\scripts\export_query_trace.py | docker exec -i -w /app soc-agent-server python - --case-dir /app/reports/phishing_docx_studio_02
```

Lệnh chỉ đọc các trace đã lưu; không gọi Wazuh hay LLM. Tạo thêm hai file trong `reports/phishing_docx_studio_02`:

- `query_trace.json`: DSL và trạng thái từng query thực tế đã ghi nhận, số trang, số kết quả và cờ truncated.
- `wazuh_queries.http`: các lệnh GET có thể dán vào Wazuh Dev Tools.

Lượt `_02` hiện ghi 4 query logic: IOC trong 1 giờ, 7 ngày, 14 ngày, rồi telemetry của endpoint. Các bước phân tích hành vi tiếp theo tái sử dụng dữ liệu case, nên không phải mỗi giai đoạn tấn công đều có một query SIEM riêng.

Đây là trace phía agent, không phải cơ chế audit query phía server Wazuh. File HTTP chứa query tìm kiếm ban đầu, không tái hiện tất cả request scroll từng trang. Khi replay, khoảng thời gian được giữ nguyên như lượt gốc; một request GET chỉ lấy số kết quả theo size của DSL.

## Chạy một lượt điều tra mới bằng Doppler

Thử LLM trong container CLI mới, nhận secret qua Doppler:

```powershell
Get-Content -Raw .\scripts\check_llm.py | doppler run -- docker compose run --rm -T --entrypoint python soc-cli - --probe
```

Chỉ khi muốn kiểm thử nhánh LLM thì yêu cầu `status=ready`. Xuất query từ trace cũ không cần LLM.

Chọn thư mục mới cho mỗi lượt và chạy điều tra:

```powershell
$caseName = 'phishing_trace_' + (Get-Date -Format 'yyyyMMdd_HHmmss')
$containerCase = '/app/reports/' + $caseName
$caseFolder = Join-Path (Get-Location) ('reports/' + $caseName)

Get-Content -Raw .\scripts\run_live_case.py | doppler run -- docker compose run --rm -T --entrypoint python soc-cli - --ioc 10.10.50.25 --output-dir $containerCase
```

Agent tự tìm trong 1 giờ, mở rộng 7 rồi 14 ngày khi không có match chính xác. Không thấy log ở ngoài phạm vi 14 ngày không chứng minh không có sự cố.

Kiểm tra nguồn giả thuyết và các query đã ghi:

```powershell
$run = Get-Content -Raw (Join-Path $caseFolder 'run_summary.json') | ConvertFrom-Json
$run.initial_hypothesis.llm_provider
$run.status
$run.queries_history | Select-Object index_pattern, pages, returned_count, status, truncated
```

`LLMBrain` là bước giả thuyết có phản hồi LLM hợp lệ. `rule_based_fallback` là nhánh dự phòng. Nếu mục tiêu là so sánh LLM, không xem lượt fallback là kết quả suy luận LLM.

Xuất các query của lượt mới:

```powershell
Get-Content -Raw .\scripts\export_query_trace.py | docker exec -i -w /app soc-agent-server python - --case-dir $containerCase
```

Đọc query trong PowerShell:

```powershell
Get-Content -Raw (Join-Path $caseFolder 'wazuh_queries.http')
```

## Replay trên Wazuh

1. Mở Wazuh Dashboard, vào Dev Tools/Console của Indexer nếu tài khoản có quyền truy vấn.
2. Dán một block từ `wazuh_queries.http`, gồm dòng `GET /.../_search` và JSON bên dưới. Chạy từng block để đối chiếu kết quả.
3. Ghi nhận `_index`, `_id`, timestamp, agent.id và dữ liệu nguồn của từng bằng chứng.
4. So sánh với `evidence_assessment.json` và `IR_REPORT_10.10.50.25.html`.

Không dán các lệnh OpenSearch DSL vào API Console của Wazuh Manager: hai dịch vụ có API khác nhau. Nếu giao diện không có Dev Tools thì kiểm tra khả năng truy cập Indexer của tài khoản, không tự mở thêm quyền hoặc công bố dịch vụ.

## Các mục cần kiểm tra trong kịch bản

Đối chiếu từng bước từ dữ liệu truy xuất: ZIP/HTA, mshta và tiến trình con; tài khoản thực thi; kết nối peer cổng 4444; các lệnh whoami/systeminfo/tìm tệp; command đọc-gửi tệp và kết nối cổng 9999. Các tên và cổng là thông tin đối soát riêng của kịch bản, không thêm vào detector tổng quát.

Giữ riêng ba điều chưa xác minh: giao đúng attachment qua email, stdout/nhóm quyền, nội dung tệp thực sự ở bên nhận. Trace query chứng minh cách agent tìm kiếm, không tự chứng minh ba kết luận đó.
