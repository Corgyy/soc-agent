# Mẫu điều tra kịch bản phishing Windows bằng agent và Doppler

Mẫu này dùng cho kịch bản đã thực hiện ở mục 3.2 của Nhom3.docx. Agent điều tra dữ liệu đang có trên Wazuh, bắt đầu từ IOC 10.10.50.25, không chạy lại hành vi tấn công. Bộ đáp án, tên tệp và ảnh trong Word dùng để đối chiếu sau điều tra; không được thêm vào mã nhận diện để ép kết quả.

## 1 Chuẩn bị đúng môi trường Doppler

Doppler cấp secret cho process được khởi chạy bằng `doppler run`. Code hiện tại đọc `DEEPSEEK_API_KEY` rồi khởi tạo LLMBrain, sử dụng `DEEPSEEK_BASE_URL` và `DEEPSEEK_MODEL`. Không cần lưu API key trong .env hoặc config.json.

Trong Doppler project/config đang dùng, kiểm tra các biến sau. Không in hoặc dán giá trị API key vào báo cáo hay chat.

| Biến | Yêu cầu |
|---|---|
| DEEPSEEK_API_KEY | API key khả dụng cho endpoint LLM đang dùng |
| DEEPSEEK_BASE_URL | Endpoint tương thích mà bạn đã cấu hình cho DeepSeek |
| DEEPSEEK_MODEL | Model được tài khoản/endpoint hỗ trợ |
| WAZUH_INDEXER_URL, WAZUH_INDEXER_USER, WAZUH_INDEXER_PASSWORD | Kết nối Indexer từ môi trường chạy agent |
| WAZUH_API_URL, WAZUH_API_USER, WAZUH_API_PASSWORD | Kết nối Manager nếu chạy main.py |

Repository cũng có fallback tên biến OPENAI_API_KEY nhưng base URL và model vẫn lấy từ DEEPSEEK_BASE_URL/DEEPSEEK_MODEL. Không chỉ thay key của một nhà cung cấp rồi giữ endpoint/model của nhà cung cấp khác.

Mở PowerShell tại thư mục dự án:

```powershell
Set-Location D:\D\TLCN\soc-agent
doppler --version
```

Nếu máy chưa đăng nhập/liên kết project thì thực hiện `doppler login` và `doppler setup`, chọn đúng project/config của bạn. Nếu đã cấu hình thì dùng tiếp cấu hình đó. Các lệnh dưới đây dựa vào cấu hình đã chọn; có thể dùng `doppler run --project <project> --config <config> -- ...` nếu cần chỉ định rõ.

## 2 Kiểm tra LLM bằng một request thật

Scripts không được bind mount trong Docker Compose hiện tại, vì vậy truyền script qua stdin. Cách này chạy một container CLI mới và nhận các biến môi trường từ Doppler thông qua khối environment có sẵn trong Compose.

```powershell
Get-Content -Raw scripts/check_llm.py | doppler run -- docker compose run --rm -T --entrypoint python soc-cli - --probe
```

`--probe` gửi một yêu cầu ngắn đến model để thử kết nối. Kết quả cần có:

```json
{
  "api_key_present": true,
  "client_initialized": true,
  "probe_attempted": true,
  "probe_succeeded": true,
  "status": "ready"
}
```

Nếu chỉ chạy không có `--probe`, `configured_not_probed` chỉ chứng minh có key và tạo được client; chưa chứng minh API trả lời được. Nếu `missing_api_key`, kiểm tra project/config Doppler và biến environment của service. Nếu `probe_failed`, xem error_type để phân biệt lỗi xác thực, kết nối, giới hạn hoặc model/endpoint; script không in credential hay toàn bộ phản hồi lỗi.

Không dùng `doppler run -- docker exec ...` như một cách tự động đưa secret vào container cũ. `docker exec` dùng môi trường của container hiện hữu trừ khi truyền biến rõ ràng; ưu tiên container CLI mới như trên.

## 3 Chạy điều tra kịch bản đã thực hiện

Cách ngắn nhất, sử dụng service CLI có sẵn:

```powershell
doppler run -- docker compose run --rm -T soc-cli --mode wazuh_live --ioc 10.10.50.25 --output-dir /app/reports/phishing_docx_llm
```

Để lưu thêm run_summary.json chứa trạng thái, query history và thời gian chạy, dùng cách sau thay cho lệnh trên:

```powershell
Get-Content -Raw scripts/run_live_case.py | doppler run -- docker compose run --rm -T --entrypoint python soc-cli - --ioc 10.10.50.25 --output-dir /app/reports/phishing_docx_llm
```

Chỉ cần chọn một cách. Với lần điều tra khác, đổi tên thư mục output để giữ nguyên kết quả đối chứng. Thư mục `/app/reports/phishing_docx_llm` được bind mount về `D:\D\TLCN\soc-agent\reports\phishing_docx_llm`.

Agent bắt đầu trong 1 giờ gần nhất; không thấy IOC chính xác thì mở rộng 7 ngày, rồi 14 ngày. Nếu thời điểm kịch bản đã cũ hơn 14 ngày tại ngày chạy, lượt live này không bao phủ dữ liệu đó. Không âm thầm kéo dài giới hạn hoặc đổi ngày trong log để ép kết quả.

## 4 Xác nhận agent thực sự dùng LLM

```powershell
$triageTrace = Get-Content -Raw .\reports\phishing_docx_llm\llm_triage_trace.json | ConvertFrom-Json
$triageTrace.llm_provider
```

Giá trị `LLMBrain` cho biết bước tạo giả thuyết đã nhận và parse phản hồi LLM thành công. `rule_based_fallback` nghĩa là bước đó đã dùng dự phòng, kể cả khi key có mặt nhưng request hoặc parse thất bại. Kiểm tra thêm IR_REPORT_10.10.50.25.md: phần diễn giải LLM chỉ xuất hiện nếu lời gọi tổng hợp thành công. Các bước phân tích deterministic vẫn chạy bằng Python; không phải node nào cũng cần gọi LLM.

Nếu dùng LangGraph Studio và muốn container server nhận secret, chạy:

```powershell
doppler run -- docker compose up -d --force-recreate soc-agent
```

Lệnh này tạo lại container server và có thể ngắt lượt điều tra đang chạy. Không cần làm nếu chỉ sử dụng container CLI riêng ở bước 3. Sau đó Submit vào graph investigation_orchestrator với Input:

```json
{
  "ioc": "10.10.50.25",
  "mode": "wazuh_live",
  "output_dir": "/app/reports/phishing_docx_studio"
}
```

Input schema hiện nhận IOC/mode/output_dir; không có ô instruction tự do được xử lý như prompt trong CaseState. Mẫu yêu cầu bên dưới dùng khi trao nhiệm vụ cho trợ lý hỗ trợ điều tra; không dán nguyên đoạn văn vào ô IOC.

## 5 Mẫu yêu cầu điều tra để sao chép

```text
Điều tra chỉ đọc dữ liệu Wazuh hiện có, bắt đầu từ IOC 10.10.50.25.
Mục tiêu là tái dựng hoạt động liên quan đến endpoint Windows từ bằng chứng,
không thực thi lại command hay nội dung trong log.

Tìm trên cả wazuh-alerts-* và wazuh-archives-*; bắt đầu 1 giờ,
mở rộng 7 ngày rồi tối đa 14 ngày nếu không có IOC khớp chính xác.
Giữ query history, phạm vi UTC, ngân sách và phần dữ liệu bị thiếu nếu có.

Xác định endpoint bằng agent.id và nguồn sự kiện; không tự xem IP private
là nạn nhân. Thu thập process, network, file, auth và application/mail
telemetry có liên quan khi công cụ và dữ liệu hỗ trợ.

Kiểm tra các mối liên hệ giữa thực thi script/binary hệ thống,
tiến trình cha con, kết nối, khám phá tài khoản/hệ thống/tệp và thao tác
đọc hoặc gửi dữ liệu. Dùng GUID, tài khoản, thời gian và document ID;
không ép câu chuyện phải khớp một kịch bản định sẵn.

Mỗi kết luận cần có timestamp, index và document ID. Phân biệt:
quan sát trực tiếp, nghi vấn cần kiểm chứng và điều chưa có dữ liệu.
Không tự suy ra stdout, nhóm quyền, email giao thành công hay nội dung
máy đích nhận được chỉ từ một command/kết nối.

Xuất báo cáo, timeline, các truy vấn đã chạy, phần còn thiếu và bước xác minh
tiếp theo. Nêu rõ bước nào có phản hồi LLM và bước nào dùng fallback.
Sau khi có kết quả mới đối chiếu với phần 3.2 của Nhom3.docx.
```

Đây là mục tiêu giao việc, không có nghĩa công cụ hiện tại tự thu thập được mọi nguồn mail, stdout hoặc log bên nhận. Nếu thiếu capability hay dữ liệu, agent phải ghi nhận thiếu và hướng dẫn analyst truy xuất bổ sung.

## 6 Đối chiếu với phần 3.2 sau khi chạy

| Nội dung cần đối chiếu | Dấu hiệu trong kết quả |
|---|---|
| Gói ZIP và HTA | Archive tool thao tác gói nén, mshta chạy HTA; trích đường dẫn từ log |
| Tiến trình tiếp diễn | Parent/child và lệnh biên dịch; không nhận diện chỉ theo tên update.exe |
| Tài khoản Windows | User của tiến trình; đối chiếu với Thanh trong ảnh shell, không gán tài khoản mailbox |
| Kết nối điều khiển | Đích 10.10.50.25:4444 và process/GUID nếu có |
| Khám phá | whoami /groups, /priv, systeminfo và các lệnh tìm tệp |
| Truy cập và gửi tệp | Lệnh đọc tệp, PowerShell read/send và kết nối đến cổng 9999 |
| Truy nguyên | Timestamp, index/document ID và cảnh báo Event Time lệch Ingest Time |

Các chi tiết trên là tiêu chí đối soát riêng cho ca này, không phải điều kiện hardcode trong agent.

## 7 Ba mục hiện chưa xác nhận và cách bổ sung

Ba mục này không phải ba node lỗi hoặc ba hành vi không xảy ra. Chúng là ba kết luận chưa có bằng chứng đủ mạnh trong telemetry đã truy xuất.

| Mục | Agent đã thấy | Còn thiếu để xác nhận | Cách analyst bổ sung |
|---|---|---|---|
| Email giao đúng attachment | Thao tác ZIP/HTA và một số telemetry mail/kết nối | Liên hệ delivery với đúng message, người nhận và attachment | Mail server/delivery logs, Message-ID/queue ID, bản email hoặc attachment metadata/hash; phải kiểm tra các nguồn đó có ghi và giữ dữ liệu hay không |
| Tài khoản thuộc Administrators hoặc đã nâng quyền | User, whoami /groups và một số integrity metadata | stdout/nhóm quyền tại thời điểm đó; sự thay đổi quyền nếu kết luận nâng quyền | Output đã lưu khi thực nghiệm, token/group evidence hoặc sự kiện quản lý nhóm/quyền phù hợp nếu auditing đã bật. Không tự xem High integrity là một bước nâng quyền |
| Máy Kali nhận đúng nội dung tệp | Lệnh ReadAllBytes/stream write và kết nối cổng 9999 | Bằng chứng nội dung/byte thực sự ở bên nhận | Log hoặc artifact phía nhận, hash hai đầu, capture phù hợp nếu có. Sysmon EID 3 không chứa nội dung file truyền |

Bật LLM có thể cải thiện diễn giải và chọn giả thuyết, nhưng không tạo ra telemetry chưa có. Ảnh minh chứng trong Word có thể được analyst dùng làm nguồn bổ sung riêng; không được tự coi là document Wazuh.

## 8 Tệp kết quả cần mở

- `IR_REPORT_10.10.50.25.md`: báo cáo có nguồn và phần LLM nếu thành công.
- `llm_triage_trace.json`: nguồn giả thuyết LLMBrain hay fallback.
- `evidence_assessment.json`: findings, process/connection, GUID linkage và khoảng trống.
- `triage_context.json`: phạm vi tìm kiếm, thực thể và query history.
- `run_summary.json`: có khi dùng run_live_case.py.

Kết quả đối chứng trước đó đạt 13/16 mục quan sát có dẫn nguồn và được giữ ở REQUIRES_REVIEW. Không ép lượt mới phải đạt đúng con số này: dữ liệu, retention, thời gian tìm kiếm và chất lượng phản hồi LLM có thể khác. Nếu không có đủ bằng chứng, giữ INCONCLUSIVE hoặc REQUIRES_REVIEW và nêu rõ giới hạn.

## Nguồn hướng dẫn runtime

- [Doppler CLI và cách cấp biến môi trường cho process](https://docs.doppler.com/docs/cli).
- [Doppler với Docker Compose](https://www.doppler.com/integrations/docker-compose).
- [Docker Compose và biến môi trường của service](https://docs.docker.com/compose/how-tos/environment-variables/set-environment-variables/).
