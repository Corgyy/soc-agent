# SOC AI Investigation Studio — đặc tả kiến trúc Web V3 → implementation

**Mục đích:** Web local phục vụ AI-assisted SOC investigation, không thay thế SIEM. Đây là đặc tả triển khai đề xuất, không phải mô tả API hoặc cấu trúc repo đã được xác minh. Repository hiện tại là căn cứ xác định contract thực tế. Phạm vi: frontend, service phục vụ frontend, adapter tích hợp tối thiểu, test và tài liệu vận hành.

## 1. Đọc tài liệu theo đúng mục đích

| Tài liệu | Phần cần đọc | Ý nghĩa |
|---|---|---|
| `reference/Home_SOC_AI_Studio_V3_Refined.html` | CASES, graphData, chainNodes, LAB_NETWORK, timelineSvg, queryPage/queryResult, casesPage, investigation, findings, report, modal, wire | UX đã chọn: 4 mục chính, 5 tab investigation, case-specific fixtures, demo query, Attack Chain/Network Route, timeline, review/export. Không copy cứng dữ liệu vào component. |
| `reference/00_HOME_SOC_LAB_MASTER_ARCHITECTURE.md` | 2, 4–5, 9–10 | Phân vai network, SIEM, AI và luồng evidence. Đây là baseline cũ, không áp dụng nguyên placement SOC01 nếu repo hiện tại dùng Docker. |
| `reference/02_LOGGING_VALIDATION_OPERATIONS_AND_AI_RUNBOOK.md` | 2–5, 11–12, 17, 22 | Nguồn evidence, quy trình điều tra, fact/inference, read-only, giới hạn AI, yêu cầu tái lập. |
| `reference/04_DOCKER_DESKTOP_AND_UBUNTU_VM_DEPLOYMENT_GUIDE.md` | 2, 4–5, 7–8 | Phân biệt host ports và container networking. Tài liệu có nhiều deployment profile, không phải tất cả đang triển khai. |
| Repo `soc-agent` | Compose, Dockerfile, README/AGENTS.md, dependency, config mẫu, route, schema, client, agents, test | Nguồn xác thực về endpoint, service, dữ liệu, tính năng và stack thật. |

Ảnh Docker Desktop cho thấy hai nhóm `docker` và `soc-agent` đang chạy; không suy ra tên từng container/port từ ảnh. Wazuh trước đây được truy cập qua Windows host `10.10.40.1` với published ports, nhưng phải kiểm tra config hiện tại. Web chạy localhost, không cần đặt IP riêng trong vùng LOG.

## 2. Ranh giới kiến trúc

```text
Windows browser: http://localhost:3000 (đề xuất)
        │ HTTP, same origin nếu có proxy API
        ▼
Web service trong Compose project soc-agent
        │ UI → typed service/adapters
        ├── Demo fixtures (local, rõ nhãn DEMO)
        └── Live API client (optional, endpoint đã xác minh)
                   │
                   ▼
          Backend/AI Agent hiện có
          ├── Query Agent / Investigation Agent
          ├── Case Store / run trace (nếu có)
          └── Wazuh client / Indexer / nguồn evidence cho phép
                         │
                         ▼
             Wazuh stack hiện có (project docker)
```

Đây là luồng logic, không khẳng định tất cả module có API độc lập. Web không nằm trên đường truyền packet, không xử lý detection rules, không poll tất cả log để dựng SIEM mới, không tạo active response, không trực tiếp gọi LLM với API key trong browser. Wazuh Manager API và Indexer có nhiệm vụ khác nhau; dùng đúng đường truy vấn hiện có trong backend. Không thêm data view/index, thay đổi rule hoặc retention để phục vụ frontend. Không coi việc thiếu alert là không có tấn công; raw evidence chỉ được hiển thị khi thực sự truy vấn được. Case Store vẫn thuộc backend/đồng đội; adapter chỉ đọc/ghi qua contract đã xác nhận.

## 3. Stack và cấu trúc tối giản

Ưu tiên stack hiện có; mặc định cho repo chưa có Web: React + TypeScript + Vite, CSS tokens, Lucide, React Flow (Attack Path), vis-timeline (Timeline). Không cần state library ngoài React nếu state nhỏ. Dùng router sẵn có hoặc hash routing đơn giản. Nếu dùng BrowserRouter cần server fallback cho deep link. Node build stage + Nginx runtime, pin dependency/lockfile, không tải font/icons qua CDN runtime. Giữ nguyên công nghệ backend.

```text
soc-agent/
  <existing compose file>          # chỉ thêm web service cần thiết
  <existing backend code>          # không rewrite
  web/                             # gợi ý, dùng frontend có sẵn nếu có
    Dockerfile
    nginx.conf                     # khi cần, static + optional API proxy
    package.json / lockfile
    src/
      app/                         # shell, router, theme
      pages/                       # Overview, Query, Cases, Investigation
      components/                  # shared UI, evidence inspector
      features/investigation/      # graph, timeline, findings, report
      data/                        # types, demo fixtures, adapter contracts
        adapters/                  # demo, live module mappings
      styles/
    README.md
  SOC_WEB_BUILD_KIT/                # reference, không dùng làm runtime
```

Không tạo 10 tầng abstraction; một interface/adapter module đơn giản đủ. Không hardcode payload trong UI. Không bắt buộc tạo API mới để phù hợp với tên interface frontend.

## 4. Data contract phía Web (không phải backend API contract)

Tên field gợi ý; map từ schema thật. ID không được tự chế để biểu diễn live evidence.

```ts
type DataState = 'loading' | 'ready' | 'empty' | 'unavailable' | 'error';
type DataMode = 'demo' | 'live';
type EvidenceKind = 'source_event' | 'siem_alert' | 'derived';
type ClaimType = 'observed' | 'correlated' | 'hypothesis' | 'unknown';
interface Evidence {
  id: string; source: string; timestamp: string; // ISO 8601 + timezone
  kind: EvidenceKind; title: string; description?: string;
  reference?: string; // source/index/document ID or verified link
  fields?: Record<string, unknown>;
}
interface CaseSummary {
  id: string; title: string; status: string; severity?: string;
  host?: string; ip?: string; start?: string; end?: string;
}
interface Finding {
  id: string; type: ClaimType; text: string; evidenceIds: string[];
  limitations?: string; confidence?: string;
}
interface GraphNode {
  id: string; label: string; kind: string; status: ClaimType;
  evidenceIds: string[]; subtitle?: string;
}
interface GraphEdge {
  id: string; source: string; target: string;
  relation: string; status: ClaimType; evidenceIds: string[];
}
interface Investigation {
  caseId: string; runId?: string; mode: DataMode;
  summary?: string; evidence: Evidence[]; findings: Finding[];
  nodes: GraphNode[]; edges: GraphEdge[];
  missingEvidence?: string[]; nextQueries?: string[];
}
```

Adapter operations, chỉ implement khi nguồn hỗ trợ: listCases, getCase, runQuery, getInvestigation, getRunTrace, saveReview, getCapabilities. Phương thức chưa có trả unavailable/unsupported; không dựng endpoint giả. Nếu backend đã có async jobs, map job status/run ID, bounded polling/cancel frontend nếu thích hợp; không tự xây job engine. Timeout hữu hạn (ví dụ 10–15s với read request, thời gian chạy AI theo contract thực tế), retry thủ công, ngăn kết quả cũ ghi đè khi đổi case/query. Không tự lặp vô hạn hoặc gọi LLM khi người dùng chỉ mở page.

Demo: fixtures riêng SSH/Recon/Web từ V3, graph/timeline sinh từ fixture theo case, giữ demo mode xuyên suốt UI. Live: adapter map đúng field và case/run IDs; null/missing không biến thành 0, success hay dữ liệu demo. Nếu live lỗi, hiển thị lỗi tại panel và nút retry/chọn demo tường minh. Không trộn data demo vào case live. Mặc định demo nếu chưa cấu hình integration, ghi nhãn cố định. Case Store offline không chặn Query nếu Query endpoint vẫn hoạt động. Không coi demo review là review đã lưu backend.

## 5. Information architecture / UX

| Vị trí | Chức năng cần triển khai |
|---|---|
| Overview | Prompt, recent cases, trạng thái module, lối vào nhanh. Không chart hardcode. |
| AI Query | Question, time range preset/custom, run, answer, evidence results, trace dạng expandable. Open/create investigation nếu contract thật hỗ trợ; không tự tạo case live nếu thiếu. |
| Cases | Search ID/title/IP/host, filter status, list/detail navigation. Alert intake chỉ khi có contract hoặc demo có nhãn. |
| Investigation | Header case/run/time/status; tabs Overview/Evidence, Attack Path, Timeline, Findings & Review, Report. Shared evidence inspector. |
| System Info (phụ) | Kết nối, mode, topology reference, không chỉnh network từ UI. |

Overview/Evidence của case: summary, entity, alert seed nếu có, evidence table, run history nếu có, trạng thái missing evidence. Findings: observed, correlated, hypothesis, missing evidence, recommended next query, analyst review. Follow-up query truyền đúng case context khi API hỗ trợ. Export TXT/Markdown đơn giản từ snapshot đúng case/run, ghi mode/time/references/review; không cần PDF generator. Notes demo lưu localStorage theo namespace + case/run, live chỉ persist khi contract hỗ trợ; không giả thành công. Query trace và LangGraph execution là panel mở rộng, chỉ hiển thị node/tool/status thật nếu có; không tạo animation giả hoặc bắt buộc resume/checkpoint.

## 6. Attack Path — yêu cầu chất lượng cao

Graph V3 là bản tham khảo chức năng. Cần thay canvas SVG định vị thủ công thành graph component dựa trên dữ liệu. Ưu tiên React Flow với custom nodes, custom edges, controls, minimap tùy độ lớn, fitView, auto-layout Dagre hoặc công cụ đã có. Không bắt buộc thêm ELK/D3/Cytoscape cùng lúc.

Hai mode khác bản chất:

- **Attack Chain (mặc định):** các hành vi/đối tượng có evidence, luồng trái → phải hoặc top → bottom tùy không gian. Ví dụ fixture SSH: network contact → failed authentication → detection; hypothesis là nhánh riêng nếu có. Không tự thêm bước thành công, compromise, lateral movement hoặc ATT&CK technique khi thiếu căn cứ. Nếu chỉ có một event thì hiện một node, không ép thành chuỗi đầy đủ.
- **Network Route:** topology tham khảo Kali → pfSense → Sensor → protected host khi phù hợp case. Tách packet path, telemetry path, passive observation. Zeek không là hop; Wazuh không chuyển tiếp packet. Thiết kế topology không phải bằng chứng đường đi; label “Designed topology / unverified” cho link chưa xác minh. Không dùng topology để suy ra attack causality.

Thiết kế visual (không làm kiểu graph nhựa): nền slate/ink trung tính, dot grid rất mờ, node phẳng viền mảnh, bo góc 6–10px, icon line nhỏ, nhãn ngắn và typography rõ. Không gradient dày, neon, glow, đổ bóng nặng, pill tràn lan. Node phân loại actor/host/service/behavior/detection/hypothesis qua icon + màu nhấn nhỏ; màu đỏ chỉ dùng khi phù hợp severity, không phải mọi node. Edge mảnh có mũi tên, smoothstep/orthogonal hoặc bezier có kiểm soát, label quan hệ ngắn; nét liền cho liên kết có evidence, nét đứt cho inferred, kiểu riêng cho telemetry/topology. Legend ngắn luôn thấy. Không sử dụng màu làm tín hiệu duy nhất.

Layout: tự tính tọa độ theo node/edge, rank spacing phù hợp, tránh đè text/node/edge labels. Canvas rộng, tối thiểu khoảng 440–560px trên desktop; inspector bên phải dạng drawer hoặc bên dưới, không ép graph nhỏ. Responsive, fit view mặc định, zoom +/−, pan, reset, fullscreen nếu dễ, select node/edge, highlight liên kết, ẩn hypothesis, lọc nếu hữu ích. Minimap chỉ khi graph lớn. Chọn node/edge hiển thị ID, type/status, relation, evidence refs; click evidence mở cùng inspector với timeline. Không cho phép user vẽ/sửa cạnh như thể thay đổi sự thật. Kéo node chỉ thay layout hiển thị. Không dùng hoạt ảnh làm giả progression. Đổi case/run phải reset selection/layout và chỉ nạp graph tương ứng.

Tham khảo implementation (đọc nếu cần): https://reactflow.dev/examples/nodes/custom-node ; https://reactflow.dev/examples/layout/dagre ; https://reactflow.dev/examples/overview .

## 7. Timeline — yêu cầu chất lượng cao

Timeline là forensic chronology, không phải danh sách log trang trí. Ưu tiên vis-timeline grouped timeline hoặc component tương đương đã có. Một axis thời gian thật dùng timestamp đầy đủ, sort chính xác; hiển thị timezone rõ (UTC hoặc local có offset). Không gán x tọa độ thủ công bằng số giả hoặc giả timezone cho dữ liệu live. Với fixture V3, ghi rõ quy ước timezone demo nếu nguồn không có timezone.

- Swimlane theo nguồn thực sự có dữ liệu: pfSense, Suricata, Zeek, Windows/Sysmon, Linux, Nginx/Mail, Wazuh. Derived/AI run là lane riêng hoặc toggle, không đánh đồng với source event. Chỉ hiện source có dữ liệu hoặc empty có chủ đích.
- Trục time ticks thích ứng range; event point/range nếu timestamp thật hỗ trợ. Marker nhỏ, label ngắn, nguồn màu nhất quán với graph. Nhiều event cùng timestamp thì stack/group; zoom, pan, fit range, filter nguồn, click marker mở evidence, list đồng bộ bên dưới. Tránh cắt label, không kéo x vượt khung khi zoom.
- Empty state nếu không có event, một event vẫn hiển thị tốt; timestamp lỗi/thiếu không được tự tạo. Phân biệt thời điểm event và ingestion/AI run khi có.
- Evidence inspector: source, timestamp, ID, host/IP/fields nếu có, raw event khi thực sự có, copy/link tới bản ghi gốc nếu URL đã xác minh. Không render log HTML trực tiếp. Không dùng `innerHTML` với raw log.
- Graph và Timeline dùng cùng evidence IDs của case/run. Khi click finding/graph node có evidence refs, cho phép mở event hoặc list evidence tương ứng. Không dựng đường nối nhân quả chỉ vì các timestamps gần nhau.

Tham khảo: https://visjs.github.io/vis/docs/timeline/ ; https://visjs.github.io/vis-timeline/examples/timeline/ .

## 8. Docker local deployment

Đọc Compose đang chạy trước. Ví dụ nếu repo root là build context và service chưa có:

```yaml
# THÊM vào services của Compose hiện tại, không ghi đè file
services:
  web:
    build:
      context: ./web
    ports:
      - "127.0.0.1:3000:80"
    restart: unless-stopped
```

Đây là ví dụ; tên service, port và đường dẫn phải được xác minh. Không đặt `container_name` nếu Compose có thể quản lý tên. Không dùng profile làm service không tự được tạo trong lệnh up mặc định. Không mount Docker socket. Không thêm depends_on bắt buộc cho backend tùy chọn. Docker network default/service DNS chỉ dùng khi cùng mạng; browser không resolve Compose service name. Nếu nối API qua Nginx same-origin `/api/`, đảm bảo proxy lỗi riêng không làm static server startup fail (không hardcode DNS upstream chưa tồn tại; dùng cấu hình runtime phù hợp hoặc chỉ bật mapping khi endpoint có thật). Nếu backend chạy ngoài Compose, xác minh đường truy cập từ container, không tự đoán localhost bên trong container là Windows host. CORS chỉ xử lý khi cần, không mở rộng policy toàn backend.

Lần đầu (PowerShell tại repo, dùng đúng `-f`, `-p`, env-file nếu project cần):

```powershell
docker compose config --quiet
docker compose up -d --build --no-deps web
docker compose ps web
docker compose logs --tail 80 web
Invoke-WebRequest http://localhost:3000 -UseBasicParsing
```

Các lần sau, giữ container đã tạo và chạy. `restart: unless-stopped` khởi động lại container khi Docker Engine khởi động nếu không bị dừng thủ công. Không tự build image mới khi Docker mở; muốn cập nhật code thì `docker compose up -d --build --no-deps web`. Docker Desktop > Settings > General > Start Docker Desktop when you sign in to your computer nếu muốn Docker tự mở khi login. `docker compose down` xóa container nên lần sau cần `up`; `stop web` có thể ngăn auto restart tới khi start lại. Không tự mở browser khi Docker chạy (không cần scheduled task).

Tham khảo: https://docs.docker.com/engine/containers/start-containers-automatically/ ; https://docs.docker.com/desktop/settings-and-maintenance/settings/ .

## 9. Acceptance / kiểm thử tối thiểu

| Test | Mong đợi |
|---|---|
| Build + Compose config | Thành công; không đổi stack Wazuh hoặc service ngoài phạm vi |
| Web localhost, reload route | HTTP OK, không trắng trang, không lỗi JS |
| Backend/Case Store chưa cấu hình | Web demo hoạt động, live module unavailable rõ ràng |
| API lỗi/timeout | Panel báo lỗi, không retry vô hạn, không giả demo là live |
| Đổi SSH → Recon → Web | Data, graph, timeline, review, report đúng case; không giữ stale selection |
| Query khác fixture | Empty/no demo match; không trả kết luận SSH giả |
| Graph | Node/edge select, evidence inspector, pan/zoom/fit, mode switch, no overlap |
| Timeline | Filter, event select, timezone, zoom, same-time events, empty/single case |
| Report / review | Đúng case/run/mode; demo note local, live save chỉ khi API hỗ trợ |
| Restart | Policy inspect đúng; nếu được phép thử Docker restart, web lên lại sau khi engine sẵn sàng |
| Visual | Desktop khoảng 1440×900 và 1280×800, mobile responsive; graph đọc được, không overflow toàn trang |

Không yêu cầu full enterprise E2E suite. Ưu tiên smoke test thật, thêm vài test adapter/state nếu stack hỗ trợ. Không thay đổi SIEM, detection rules, dữ liệu log, quyền AI hoặc module Case Store của đồng đội. Phần đánh giá detection rule và SIEM vs AI vẫn thuộc đồ án nhưng không thêm module analytics trong lượt build Web này.

## 10. Quy tắc bàn giao cho tích hợp về sau

Ghi bảng module → adapter → endpoint thật (nếu có) → trạng thái → thiếu gì; chỉ ra file cấu hình/mapping. Case Store về sau nối vào adapter và map schema, không viết lại UI. Nếu backend thay đổi, sửa adapter và types/mapping liên quan, không đổi graph/timeline renderer nếu contract Web vẫn giữ. Chỉ ghi những test thực sự đã chạy. Không dùng mock success cho API chưa kết nối. Ưu tiên sản phẩm chạy được trước, tích hợp từng phần sau.
