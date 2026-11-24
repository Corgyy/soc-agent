# Prompt triển khai SOC Web — dành cho Codex / AGY

Dán toàn bộ nội dung dưới đây vào coding agent đang mở repository `soc-agent`. Thư mục `SOC_WEB_BUILD_KIT/` phải nằm trong repository để agent đọc được các reference. Đây là yêu cầu thực thi, không chỉ lập kế hoạch.

---

Bạn là coding agent làm việc trực tiếp trên repository `soc-agent` hiện tại. Hãy triển khai Web SOC AI Investigation Studio chạy local cùng Docker Compose hiện có. Mục tiêu của lượt này là **hoàn thành Web có giao diện đẹp, tương tác thật, hoạt động độc lập với các backend chưa sẵn sàng, và có điểm tích hợp rõ ràng để nối backend sau**.

## 1. Đọc trước khi sửa

Đọc `SOC_WEB_BUILD_KIT/WEB_ARCHITECTURE.md` đầy đủ. Đọc `SOC_WEB_BUILD_KIT/reference/Home_SOC_AI_Studio_V3_Refined.html` (đặc biệt dữ liệu CASES, các hàm render query/cases/investigation, graphData, timelineSvg, findings, report, wire). Đây là mẫu UX và nghiệp vụ, không phải mã nguồn production phải sao chép từng dòng. Đọc các phần về Wazuh, AI, evidence, deployment trong 3 tài liệu Markdown ở `reference/` theo hướng dẫn kiến trúc.

Sau đó tự khảo sát repository hiện tại: README/AGENTS.md nếu có; Compose thực sự dùng để chạy nhóm `soc-agent`; Dockerfile, dependency manifest, config mẫu, entrypoint, API routes, DTO/schema, Query Agent, Investigation Agent, runtime trace, Wazuh client, Case Store nếu có, test liên quan. Tìm theo tên và nội dung thay vì giả định đường dẫn. Kiểm tra git status và thay đổi đang có của người khác. Không in hoặc sao chép secrets, `.env` thật, token, credentials. Không yêu cầu file backend đang thiếu như điều kiện build Web.

Thứ tự ưu tiên khi có mâu thuẫn: yêu cầu phạm vi này > kiến trúc Web đã chốt > contract/backend thật đã xác minh > HTML V3 về UX > tài liệu lab baseline cũ. Không biến đề xuất UI thành mô tả giả về backend đang hoạt động.

## 2. Phạm vi và quyết định kỹ thuật

- Dựng Web trong `soc-agent` (ưu tiên `web/` nếu chưa có frontend), thêm một service `web` vào chính Compose hiện có. Không tạo stack Compose thứ hai, không rebuild Wazuh, không đổi topology hay container khác chỉ để Web chạy.
- Nếu đã có frontend phù hợp, tận dụng stack đó. Nếu chưa có, dùng React + TypeScript + Vite, CSS đơn giản, icon Lucide hoặc bộ icon sẵn có; build static assets bằng Node và phục vụ bằng Nginx. Không thêm Next.js, database, Redis, queue, auth server, microservice hoặc framework không cần thiết. Không chạy dev server làm runtime mặc định.
- Attack Path: ưu tiên React Flow (`@xyflow/react`) với custom node/edge và Dagre nếu cần auto-layout. Timeline: ưu tiên `vis-timeline` hoặc thư viện tương đương đã có; không thêm hai thư viện cho cùng chức năng. Dùng package lockfile, dependency tương thích; không CDN runtime.
- Một lớp adapter nhỏ, typed models và fixture data tách khỏi UI. Có thể thay đổi endpoint mapping sau này mà không phải sửa tất cả component. Tận dụng backend API thật nếu đã xác minh contract và truy cập được; không tạo API giả trông như backend thật.
- Web phải hoạt động khi Wazuh/LLM/Agent/Case Store không có, không được phụ thuộc health check của chúng để startup. Không dùng `depends_on: condition: service_healthy` cho module tùy chọn. Chưa có Case Store: dùng demo riêng hoặc empty state, ghi rõ; không tạo DB hoặc viết lại Case Store của đồng đội.
- Không thêm middleware bảo mật, auth/RBAC nhiều lớp, reverse proxy phức tạp, feature flag framework hoặc validation framework chỉ để hoàn thành prototype local. Tuy nhiên giữ bind loopback, không gửi credential vào browser, không render raw log bằng HTML không escape, không cấp quyền thực thi/response, không công khai API ra mạng lab. Không tắt các cơ chế bảo vệ hiện có của backend.

## 3. Chức năng bắt buộc

Triển khai đầy đủ 4 mục sidebar: Overview, AI Query, Cases, Investigation. Architecture/System Info ở vị trí phụ. Không tái tạo Wazuh Dashboard.

- Overview: prompt bắt đầu query, recent cases, trạng thái nguồn/module thật hoặc not configured, shortcuts tối giản.
- AI Query: nhập câu hỏi, khoảng thời gian (preset và custom), kết quả, evidence, trace mở rộng, retry và chuyển sang investigation nếu contract hỗ trợ. Không tạo kết luận AI khi chưa gọi được backend; demo chỉ là fixture minh họa có nhãn.
- Cases: danh sách, tìm theo ID/tên/IP/host, lọc trạng thái, mở case. Intake alert chỉ hiển thị nếu đã có contract thật hoặc trong demo có nhãn; không build pipeline mới. Demo không được ghi đè dữ liệu live.
- Investigation: một workspace theo `case_id` và nếu có `run_id`, có Overview/Evidence, Attack Path, Timeline, Findings & Review, Report. Evidence inspector mở được từ graph, timeline, findings. Có history/run trace nếu API có; nếu không, để trạng thái chưa tích hợp. Review lưu backend chỉ khi API thật hỗ trợ; demo lưu local có nhãn. Report xuất từ đúng snapshot đang xem; ghi rõ demo hoặc live và trạng thái review.
- Attack Path và Timeline là **bắt buộc**, không chuyển thành placeholder. Thực hiện đầy đủ thiết kế ở WEB_ARCHITECTURE.md. Đây là ưu tiên chất lượng giao diện.

## 4. Tiến hành thực thi

1. Khảo sát repo ngắn, ghi lại stack, Compose/service name, port, API nào có thật và module nào chưa có. Không dừng lại chỉ để hỏi về Case Store thiếu.
2. Tạo Web shell, shared components, typed data contract, demo adapter, các màn hình. Hoàn thành luồng case/query và graph/timeline trước khi thêm tích hợp.
3. Nối từng API xác minh được qua adapter riêng; nếu chưa rõ contract, không đoán endpoint. Xử lý loading/empty/error/unavailable riêng từng panel. Không tự chuyển sang demo khi live lỗi mà không thông báo; cho phép người dùng chủ động chọn demo. Không build lại backend để khớp UI.
4. Thêm Dockerfile, Nginx config nếu dùng static server, Compose service, port mapping loopback, `restart: unless-stopped`. Sử dụng port 3000 nếu trống. Kiểm tra network/port/service name thật. Nếu cần proxy cùng origin tới backend tùy chọn, thiết kế để backend vắng mặt không làm Nginx crash lúc startup (hoặc không bật proxy cho đến khi cấu hình đúng). Không hardcode container IP. Không expose secrets.
5. Build, chạy Compose và smoke test bằng browser thực tế. Fix lỗi thuộc phạm vi Web. Nếu một API không có hoặc lỗi ngoài phạm vi, ghi lại và tiếp tục; không sửa các module của đồng đội chỉ để mọi thứ trông xanh. Không nói test đã pass khi chưa chạy được.

## 5. Điều kiện hoàn thành

- Web mở được từ Windows qua `http://localhost:3000` hoặc port đã chọn, thuộc Compose project `soc-agent`. Reload route không trắng trang; không lỗi JS trong các luồng chính; không cần internet runtime để render UI demo.
- Chạy được với Case Store và backend tùy chọn offline; lỗi API không làm trắng trang, không retry vô hạn. Mọi fixture có nhãn DEMO; live unavailable hiển thị trung thực. Không trộn case, run, query hay nguồn dữ liệu.
- Graph tương tác thật: click node/edge, zoom/pan/fit, filter, evidence inspector; layout rõ không đè nhau; 2 chế độ Attack Chain và Network Route tách biệt. Timeline có trục thời gian thật, swimlane, chọn event, filter, zoom/pan, xử lý timestamps trùng và empty case.
- Các màn hình/chức năng bắt buộc dùng được với fixture SSH, Recon, Web khác nhau; query không khớp fixture không được trả SSH mặc định; case Web không hiện evidence SSH; note và report đúng case.
- Compose config hợp lệ; build Web thành công; container restart policy đúng; kiểm tra localhost trả trang. Kiểm tra restart Docker nếu được phép và không làm gián đoạn công việc khác; nếu chưa thực hiện thì ghi lệnh/cách kiểm tra, không tuyên bố đã test.
- Không chỉnh sửa phá vỡ Wazuh, agent, data volume, cấu hình hoặc code của đồng đội. Không `docker compose down -v`, `docker system prune`, reset/force git, hoặc restart stack khác. Không mở rộng scope để chạy test không liên quan.

## 6. Bàn giao

Tạo `web/README.md` hoặc tài liệu tương đương: URL, cách build/up/stop/start, port, service name, cấu trúc code, API adapter mapping, cách thêm Case Store thật sau này, chế độ demo/live, giới hạn. Liệt kê các file đã thay đổi, test đã chạy và kết quả thật; bảng chức năng Connected / Not configured / Demo / Error. Nêu rõ backend nào chưa có và thông tin cần để nối (endpoint, payload, auth, run/evidence IDs); không yêu cầu xây module mới trong lượt này.

Hãy bắt đầu khảo sát và thực hiện ngay. Ưu tiên Web chạy được và đúng kiến trúc, sau đó tinh chỉnh graph, kiểm thử, bàn giao. Không dừng ở bản plan, không thêm chức năng ngoài phạm vi, không tự commit/push khi chưa được yêu cầu.
