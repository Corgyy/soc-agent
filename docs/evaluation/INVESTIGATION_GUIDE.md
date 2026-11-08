# Hướng dẫn điều tra Wazuh bằng bằng chứng

Agent nhận IOC hoặc thực thể nghi vấn, thu thập dữ liệu và giải thích những gì log thực sự chứng minh. Một quy trình dùng chung không bảo đảm tìm được mọi cuộc tấn công: độ bao phủ còn phụ thuộc nguồn log, thời gian lưu giữ, cấu hình decoder, ngữ cảnh tài sản và ngân sách truy vấn.

Nếu dùng secret qua Doppler, bọc lệnh khởi chạy bằng `doppler run --`.
Với kịch bản mục 3.2 của báo cáo Word, xem [mẫu điều tra qua Doppler](HUONG_DAN_PHISHING_DOPPLER.md), gồm kiểm tra gọi LLM thật và ba mục cần thêm bằng chứng.

## Khởi động một ca

Chạy trong môi trường Python của dự án:

```powershell
python main.py --mode wazuh_live --ioc <IOC> --output-dir ./reports/<ma-ca-rieng>
```

Với container đang chạy và các bind mount trong docker-compose.yml:

```powershell
docker exec -w /app soc-agent-server python main.py --mode wazuh_live --ioc <IOC> --output-dir /app/reports/<ma-ca-rieng>
```

Để lưu cả kết quả điều phối, truy vấn và thời gian chạy, dùng `scripts/run_live_case.py`. Thư mục scripts không được bind mount trong Compose hiện tại; có thể truyền script qua stdin:

```powershell
Get-Content -Raw scripts/run_live_case.py | docker exec -i -w /app soc-agent-server python - --ioc <IOC> --output-dir /app/reports/<ma-ca-rieng>
```

Mỗi ca dùng thư mục riêng. Không đưa bộ đáp án, nội dung báo cáo tham chiếu, IP hoặc tên tệp mong đợi vào mã nhận diện. Không thực thi command thu được từ log.

## Quy trình dùng chung

1. Tìm IOC trên cả alerts và archives. Bắt đầu 1 giờ, mở rộng đến 7 ngày rồi 14 ngày khi truy vấn thành công nhưng không có IOC khớp chính xác. IP hoặc hash xuất hiện như một phần chuỗi khác không được tính là match.
2. Cố định mốc kết thúc UTC. Phạm vi truy vấn áp dụng cho `timestamp` của Wazuh. Giữ thời gian tiếp nhận và thời gian endpoint riêng để phát hiện độ trễ hoặc lệch đồng hồ.
3. Dùng endpoint sở hữu sự kiện, `agent.id`, các đầu kết nối và ngữ cảnh thực thi để xác định thực thể. Không dùng địa chỉ private/public làm bằng chứng duy nhất về vai trò attacker/victim. IP quản trị của agent có thể khác IP nguồn của kết nối; không tự suy ra quan hệ NAT.
4. Thu thập viễn trắc của endpoint có liên quan mạnh nhất. Không mở rộng bằng điều kiện OR với toàn bộ nhóm Sysmon của mọi máy. Lưu cache của case trước khi phân tích playbook.
5. Phân trang với ngân sách hữu hạn. Mặc định mỗi trang 500 bản ghi, mỗi truy vấn tối đa 5.000 ứng viên. Nếu chạm giới hạn, giữ nhãn dữ liệu chưa đầy đủ; thu hẹp cửa sổ hoặc tách thực thể trong lần điều tra tiếp theo.
6. Chuẩn hóa trường Windows/Sysmon, auditd, Linux auth, Zeek và pfSense khi định dạng được hỗ trợ. Giữ dữ liệu gốc, Unicode, index, document ID và các tham chiếu của bản sao alert/archive.
7. Trích xuất các quan sát: thực thi script, process lineage, discovery, đọc tệp, lệnh chuyển tệp, kết nối, chuỗi xác thực và mẫu quét. Chỉ liên kết GUID cùng agent; chỉ nối xác thực cùng host, source IP, user và thứ tự thời gian trong cửa sổ hữu hạn.
8. Chọn playbook từ bằng chứng. Một playbook thiên về host không được làm mất nhánh network đã quan sát. Các bước tái dùng cache; không chỉ chọn một mẫu benign rồi đóng toàn bộ ca.
9. Phân biệt quan sát, hành vi đáng ngờ, tác động đã xác minh và phần còn thiếu. Có hành vi đáng ngờ thì `REQUIRES_REVIEW`; thiếu bằng chứng thì `INCONCLUSIVE`. Không tự biến 0 flow, truy vấn lỗi hoặc giới hạn thu thập thành báo động giả.
10. Xuất báo cáo kèm document IDs, giới hạn thời gian, nguồn giả thuyết và bước xác minh tiếp theo. LLM có thể diễn giải khi khả dụng; phân tích Python và trích dẫn nguồn vẫn hoạt động độc lập.

## Những kết luận cần bằng chứng bổ sung

| Quan sát | Có thể kết luận | Chưa đủ để kết luận |
|---|---|---|
| Process Create ghi `whoami /groups` | Lệnh được ghi nhận dưới tài khoản cụ thể | stdout, nhóm Administrators, nâng quyền thành công |
| mshta chạy HTA, archive tool mở ZIP | Thực thi HTA hoặc thao tác gói nén | Email phishing đã được giao cho người dùng |
| File-read và send trong cùng command | Có lệnh yêu cầu đọc và gửi dữ liệu | Lệnh thành công, số byte hoặc nội dung bên nhận |
| Sysmon EID 3 có IP/port | Có kết nối được ghi nhận | C2 được xác nhận hoặc giao thức HTTP chỉ dựa vào port |
| Nhiều failed rồi accepted | Chuỗi xác thực đáng điều tra nếu cùng user/source/host | Tài khoản chắc chắn bị chiếm đoạt, chưa xác minh thẩm quyền |
| pfSense pass | Firewall cho phép gói/kết nối | Dịch vụ trên cổng đó đang mở hoặc khai thác thành công |
| HTTP 500, sqlmap hoặc injection pattern | Yêu cầu đáng ngờ hoặc thăm dò | RCE thành công; cần audit/process/DB/application evidence |

## Tệp cần kiểm tra sau một ca

| Tệp trong thư mục output | Mục đích |
|---|---|
| `triage_context.json` | Khoảng tìm IOC, thực thể, query history, chữ ký và ngữ cảnh |
| `live_case_evidence.json` | Dữ liệu canonical với nguồn index/document ID |
| `evidence_assessment.json` | Findings, process/flow/auth, lineage, khoảng trống và chênh lệch thời gian |
| `pivot_manifest.json` | Liên kết đã quan sát; không xác nhận IOC độc hại chỉ từ co-occurrence |
| `IR_REPORT_<IOC>.md` | Kết quả điều tra có thể đọc và đối chiếu |
| `run_summary.json` | Có khi dùng run_live_case.py; trạng thái, thời gian và các query thực thi |

## Đánh giá kịch bản mới

Giữ bộ đáp án ngoài pipeline. Đánh giá hai tầng riêng: (1) dữ liệu thực sự có trên SIEM có đủ để chứng minh yêu cầu không; (2) agent có truy xuất, chuẩn hóa, liên kết và báo cáo được dữ liệu đó không. Không chấm thành công cho một suy đoán đúng đáp án nhưng thiếu nguồn.

Với kịch bản mới, đổi IP, tên tệp, user, cổng và đường dẫn trong test; giữ hành vi làm tiêu chí. Thêm negative controls như một lệnh quản trị đơn lẻ, IP gần giống, login thành công từ user khác và các cổng truy cập rải rác nhiều giờ. Chỉ gọi là thực nghiệm live khi đã chạy trên dữ liệu thật. Synthetic tests chỉ xác nhận logic trên dữ liệu giả lập.

Các giới hạn hiện tại gồm tối đa một endpoint ưu tiên được mở rộng tự động từ seed, ngân sách hữu hạn, các định dạng telemetry chưa được hỗ trợ, khoảng thời gian tối đa 14 ngày và chưa có listener realtime. Những chuỗi đa host hoặc hành vi mới ngoài bộ quan sát hiện có cần bổ sung khả năng hoặc các lượt điều tra liên quan. Không có cơ sở để cam kết nhận diện mọi kịch bản với độ chính xác tuyệt đối.
