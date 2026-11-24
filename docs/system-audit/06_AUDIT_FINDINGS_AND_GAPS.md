# 06 — Tổng hợp Phát hiện Kiểm toán, Sai lệch & Giới hạn (`Findings & Gaps`)

> **Phân loại tài liệu:** Technical System Audit (Read-Only)  
> **Nguyên tắc phân loại:** Mọi hạng mục dưới đây được gắn nhãn chính xác theo mức bằng chứng thu được trong phiên kiểm toán ngày `2026-11-22`:
> `VERIFIED` | `CODE-ONLY` | `DOCUMENTED` | `INFERRED` | `NOT VERIFIED` | `CONFIGURATION MISMATCH`.

---

## 1. Hạng mục Đã Xác minh Hoạt động (`VERIFIED`)

1. **Hạ tầng Docker Desktop & Mạng nội bộ:**
   - 4 container Wazuh (`docker-wazuh.manager-1`, `docker-wazuh.indexer-1`, `docker-wazuh.dashboard-1`, `docker-logs.bootstrap-1`) và 1 container SOC Agent (`soc-agent-server`) đang chạy ổn định trên mạng `docker_default` (`172.18.0.0/16`).
   - OpenSearch Indexer ở trạng thái **`green`** (`1` node, `94` active primary shards, `0` unassigned shards).
   - `soc-agent-server` kết nối thành công tới `https://wazuh.indexer:9200` (HTTP `200`) và xác thực JWT tới `https://wazuh.manager:55000` (HTTP `200`, Wazuh `v4.9.0`).
   - LangGraph Dev Server (`langgraph_api` `0.17.1`, `langgraph` `1.2.20`) lắng nghe trên `127.0.0.1:2024` (`/ok` -> `{"ok": true}`, đã đăng ký 2 graph `investigation_orchestrator` và `benchmark_runner`).
   - Wazuh Dashboard phản hồi HTTP `200` tại `https://127.0.0.1:443/app/login`.
2. **Cấu hình Lưu trữ & Pipeline Wazuh:**
   - `ossec.conf` bật `<logall>yes</logall>`, `<logall_json>yes</logall_json>`, `<log_alert_level>3</log_alert_level>`; Filebeat bật đồng thời `alerts.enabled: true` và `archives.enabled: true`.
   - Đang nạp **66 custom rules** (`100100–101321`) tại `/var/ossec/etc/rules/incident_response_rules.xml` và custom decoder Dovecot tại `/var/ossec/etc/decoders/soc_mail_decoders.xml`.
   - Dữ liệu đã index thực tế: **`8,104` documents** trong `wazuh-alerts-4.x-*` (`13` index) và **`443,490` documents** trong `wazuh-archives-4.x-*` (`12` index), bao gồm Zeek, Suricata, Windows EventChannel, Linux auditd/journald/nginx, và pfSense syslog.
   - `logs.bootstrap` đã cài các pipeline chuẩn hóa (`soc-network-normalize-v1`, `soc-source-classify-v1`, `soc-unified-time-v1`, `soc-unified-final-v1`), gắn vào Filebeat pipeline, duy trì alias `logs-all` và cấu hình pattern mặc định `logs-*` (`soc_time`) trên Dashboard.
3. **Kiến trúc Mã nguồn SOC Agent:**
   - Toàn bộ đồ thị `investigation_orchestrator` (`10` nodes) và luồng `triage` -> `step_executor`/`re_triage_router` -> `recon` -> (`host_investigation` || `network_investigation`) -> `correlation` -> `pivot_recon`/`reporting` được xác minh trực tiếp qua [graph.py](file:///d:/D/TLCN/soc-agent/orchestrator/graph.py) và [nodes.py](file:///d:/D/TLCN/soc-agent/orchestrator/nodes.py).
   - Doppler CLI (`doppler.exe`) tồn tại trên Windows Host và không nằm trong container `soc-agent-server`; container nhận env vars (`DEEPSEEK_API_KEY`, `LANGSMITH_API_KEY`, `VT_API_KEY`, `WAZUH_*` đều `<SET>`).

---

## 2. Sai lệch Cấu hình & Tài liệu (`CONFIGURATION MISMATCH`)

| STT | Thành phần / Tài liệu | Mô tả trong Tài liệu / Compose | Thực tế Kiểm chứng | Tác động & Bằng chứng |
|---|---|---|---|---|
| **M-01** | **Port Wazuh Manager API** | [soc-home-lab/README.md](file:///d:/D/TLCN/soc-home-lab/README.md#L40) ghi `https://localhost:55000`; `1514` ghi `TCP/UDP` (`L41`) | Docker host publish **`15150->55000/tcp`** và **`1514/tcp`** only ([docker-compose.yml](file:///d:/D/TLCN/soc-home-lab/docker/docker-compose.yml#L17,L20), `docker ps`) | Gọi API từ Windows Host qua `:55000` sẽ lỗi; phải dùng `15150` trên Host (trong Docker network vẫn là `:55000`). |
| **M-02** | **Đường dẫn Custom Rules** | [soc-home-lab/README.md](file:///d:/D/TLCN/soc-home-lab/README.md#L101) chỉ sửa `docker/wazuh_rules/local_rules.xml`; [RULES-VALIDATION.md](file:///d:/D/TLCN/soc-home-lab/docker/RULES-VALIDATION.md#L7) nêu `wazuh_rules/incident_response_rules.xml` | Compose mount trực tiếp **`docker/wazuh_local_rules.xml`** -> `/wazuh-config-mount/etc/rules/incident_response_rules.xml` (`docker inspect`). Ngoài ra [soc-agent/resources/wazuh_local_rules.xml](file:///d:/D/TLCN/soc-agent/resources/wazuh_local_rules.xml) chỉ dài 6KB (cũ) | Sửa nhầm file trong `wazuh_rules/` sẽ không có hiệu lực trong Wazuh Manager. |
| **M-03** | **Bind-mount drift trên `soc-agent-server`** | [soc-agent/docker-compose.yml](file:///d:/D/TLCN/soc-agent/docker-compose.yml#L21-L23) khai báo mount `./docs`, `./README.md`, `./.agents` | `docker inspect soc-agent-server` cho thấy container đang chạy **không có 3 mount này** | Container chạy từ phiên bản compose trước khi thêm 3 mount này (không ảnh hưởng code trong `orchestrator/`/`skills/`). |
| **M-04** | **Bind-mount drift trên `docker-wazuh.manager-1`** | [soc-home-lab/docker/docker-compose.yml](file:///d:/D/TLCN/soc-home-lab/docker/docker-compose.yml#L48) khai báo mount `./config/rules/dovecot_4.9_compat_decoders.xml` | `docker inspect docker-wazuh.manager-1` **không có bind mount này** | File `/var/ossec/etc/decoders/soc_mail_decoders.xml` hiện đang đọc bản cũ lưu trong volume `docker_wazuh_etc`; chỉnh sửa file trên host sẽ chưa tự cập nhật vào container hiện tại. |
| **M-05** | **Tên Docker Network trong Guide** | [04_wazuh_live_cluster.md](file:///d:/D/TLCN/soc-agent/docs/guides/04_wazuh_live_cluster.md#L10-L24) ghi tên mạng là `wazuh-docker_default` | Thực tế tên mạng Docker là **`docker_default`** (`docker network ls`, [soc-agent/docker-compose.yml](file:///d:/D/TLCN/soc-agent/docker-compose.yml#L163)) | Nếu cấu hình theo guide cũ sẽ lỗi không tìm thấy network. |
| **M-06** | **Thiếu `--mode wazuh_offline` ở `main.py`** | [01_setup_doppler_docker.md](file:///d:/D/TLCN/soc-agent/docs/guides/01_setup_doppler_docker.md#L70,L93) hướng dẫn `main.py --mode wazuh_offline`; [state.py](file:///d:/D/TLCN/soc-agent/orchestrator/state.py#L6) có kiểu `"wazuh_offline"` | [main.py](file:///d:/D/TLCN/soc-agent/main.py#L75) chỉ cho phép `choices=["benchmark", "botsv1_offline", "wazuh_live"]` | Gọi CLI với `--mode wazuh_offline` sẽ bị `argparse` từ chối (tuy nhiên truyền `--mode botsv1_offline` kèm file Wazuh JSON thì `triage_node` vẫn tự nhận diện được ở `nodes.py:L106-L115`). |
| **M-07** | **Kiến trúc v3 Guide vs Source Code** | [SOC_AGENT_ADAPTIVE_ARCHITECTURE_GUIDE.md](file:///d:/D/TLCN/soc-agent/docs/architecture/SOC_AGENT_ADAPTIVE_ARCHITECTURE_GUIDE.md#L56,L194,L197,L207) mô tả: (1) sinh Sigma Rule YAML; (2) `step_executor` dùng `dsl_builder` + `check_case_first`; (3) Guardrail check `\Temp\`, `\AppData\`, `C:\Users\` | Trong code thực tế: (1) **không sinh Sigma Rule** (`llm.py:L35-L146`); (2) **`dsl_builder` & `check_case_first` không được gọi** (`nodes.py`); (3) Guardrail chỉ check danh sách LOLBin/indicator (`llm.py:L280-L288`) | Tài liệu kiến trúc phản ánh mục tiêu thiết kế v3 chưa đồng bộ hoàn toàn với bản triển khai thực tế; [agent-workflow.md](file:///d:/D/TLCN/soc-agent/docs/architecture/agent-workflow.md) cũng vẫn mô tả đồ thị 7 node cũ. |
| **M-08** | **Fallback `OPENAI_API_KEY` trong `llm.py`** | [.env.example](file:///d:/D/TLCN/soc-agent/.env.example#L7-L8) và [01_setup_doppler_docker.md](file:///d:/D/TLCN/soc-agent/docs/guides/01_setup_doppler_docker.md#L21) mô tả `OPENAI_API_KEY` + `OPENAI_MODEL_NAME=gpt-4o-mini` | [llm.py](file:///d:/D/TLCN/soc-agent/orchestrator/llm.py#L13-L18) lấy key fallback `OPENAI_API_KEY` nhưng **không đọc `OPENAI_MODEL_NAME`** và giữ nguyên `base_url=https://api.deepseek.com`, `model=deepseek-chat` | Nếu bỏ trống `DEEPSEEK_API_KEY` và chỉ cấp `OPENAI_API_KEY`, request sẽ gửi OpenAI key vào endpoint DeepSeek. |
| **M-09** | **Chính sách Zero-Secret vs Mặc định trong Repo** | [01_setup_doppler_docker.md](file:///d:/D/TLCN/soc-agent/docs/guides/01_setup_doppler_docker.md#L10-L12) và [soc-home-lab/README.md](file:///d:/D/TLCN/soc-home-lab/README.md#L5) cấm lưu mật khẩu/key trong file | Workspace có `.env`; các file `config.json`, `docker-compose.yml` (cả 2 repo), `wazuh_api_client.py`, `wazuh.yml`, `wazuh_manager.conf` (`cluster.key`), `internal_users.yml` vẫn chứa chuỗi credential mặc định của lab | Cần lưu ý khi public repo hoặc dùng ngoài môi trường lab cách ly. |
| **M-10** | **Ground-truth Topology cũ vs Kịch bản thực tế** | [lab_scenarios_truth.md](file:///d:/D/TLCN/soc-agent/docs/evaluation/lab_scenarios_truth.md) mô tả `labuser`, `infrastructure_admin`, Kali scan `20-25`; bảng cũ ghi nhầm gateway Internal `.11` | [PHAN-TICH-BA-KICH-BAN.md](file:///d:/D/TLCN/soc-home-lab/docker/analysis/scenarios-2026-11-13/PHAN-TICH-BA-KICH-BAN.md#L56,L306-L318) xác nhận gateway Internal là `.10`, SSH user là `soc`, Windows user là `Thanh`, recon từ Windows qua 8 cổng và pivot qua `2222->22` | Phải đối chiếu theo bộ thực nghiệm mới nhất khi đánh giá kết quả điều tra. |
| **M-11** | **Trường thời gian truy vấn** | Dashboard (`logs.bootstrap`) chuẩn hóa dùng `soc_time` (`logs-*`) | `WazuhLiveClient` (`wazuh_api_client.py`) lọc mọi truy vấn theo trường `timestamp` | Nếu dữ liệu chỉ có `soc_time` hoặc thiếu `timestamp` ở một nguồn log tương lai, `WazuhLiveClient` sẽ không khớp. |

---

## 3. Thành phần Chỉ Tồn tại ở Mức Mã nguồn (`CODE-ONLY`)

1. **Module truy vấn DSL & Cache (`orchestrator/wazuh_query_generator.py` & `skills/wazuh-query-generator/`):** Có đủ `build_wazuh_query()`, `check_case_first()`, `schema_dictionary.json`, `time_window.py`, nhưng **không được import/gọi** bởi bất kỳ node hay client nào.
2. **Hàm router chết `route_investigation_mode` ([graph.py:L19-L38](file:///d:/D/TLCN/soc-agent/orchestrator/graph.py#L19-L38)):** Có viết nhưng không được gắn vào `create_investigation_graph()`.
3. **Wazuh Manager API JWT client ([wazuh_api_client.py:L132-L145](file:///d:/D/TLCN/soc-agent/orchestrator/wazuh_api_client.py#L132-L145)):** Có hàm lấy JWT tại `check_connection()` nhưng `self._jwt_token` chưa được dùng cho bất kỳ API nào của Wazuh Manager (như `/agents`, `/syscheck`, `/rules`).
4. **Dịch vụ Docker Compose ở trạng thái inactive/profile:**
   - `soc-cli` và `soc-listener` ([soc-agent/docker-compose.yml](file:///d:/D/TLCN/soc-agent/docker-compose.yml#L61-L152)) hiện không chạy nền.
   - Toàn bộ các lab cục bộ trong [soc-home-lab/apps](file:///d:/D/TLCN/soc-home-lab/apps) (`soc-database`, `soc-web-app`, `soc-mail-server`, `soc-mail-app`, `soc-vuln-web-*`) hiện không chạy.
5. **Skill `telemetry_normalizer` (`skills/telemetry_normalizer/`):** Chưa được tích hợp vào `orchestrator/nodes.py` (hệ thống dùng `orchestrator/evidence.py` và `orchestrator/telemetry_engine.py`).

---

## 4. Lỗ hổng Visibility, Vận hành & Điểm Giới hạn Đã Quan sát

1. **Toàn bộ 4 VM Agents đều Offline tại thời điểm Audit (`[VERIFIED]`):**
   - `002 SENSOR` (`Never connected`), `003 soc` (`Disconnected`), `004 app` (`Disconnected`), `005 windows01` (`Disconnected`). Hiện tại SIEM chỉ nhận dữ liệu nội bộ của `wazuh.manager` (`000`) trừ khi bật lại các VM.
2. **Lỗ hổng `nftables` / Suricata trên Ubuntu Sensor (`[DOCUMENTED]`):**
   - Rule `nftables` `FORWARD` chụp được thiếu subnet `10.10.50.0/24` (External), có nguy cơ bỏ sót inline inspection đối với luồng từ Kali đi vào nếu không có NAT đổi source trước khi tới Sensor; đồng thời ảnh chụp `eve.json` trước đó chỉ có `event_type=stats`.
   - Mặt phẳng quản trị `10.10.40.0/24` đi thẳng tới Host, không qua Sensor.
3. **Thiếu Sysmon Event ID 11 (FileCreate) trên Windows (`[DOCUMENTED]`):**
   - XPath thu thập chụp được chỉ có Sysmon `1, 3, 22`, PowerShell `4104`, Security `4624/4625` — làm giảm khả năng chứng minh việc drop payload (như `update.cs` hay `.exe`) ở tầng endpoint nếu không bật EID 11.
4. **Không có OpenSearch ISM Retention Policy (`[VERIFIED]`):**
   - `/_plugins/_ism/policies` trả về `0` policies, trong khi `wazuh-archives-*` đã tích lũy `443,490` bản ghi (`~304 MB+`). Về dài hạn cần lưu ý dung lượng đĩa và RAM JVM `-Xmx1g`.
5. **Thư mục `soc-agent/data/` trống (`[VERIFIED]`):**
   - `data/` không chứa bộ file `botsv1` hay `data/logs_json/` trên disk nên các chế độ `botsv1_offline` và `benchmark` mặc định sẽ báo thiếu file input nếu không tải/mount dữ liệu trước.
6. **Rủi ro vận hành của `soc-agent-server` (`[VERIFIED]`):**
   - Chạy `langgraph dev` (chế độ development hot-reload) với `watchfiles` log `"8 changes detected"` mỗi ~10 giây và lưu thread state trong RAM (mất khi restart).
   - `adapters._run_subprocess()` gọi `proc.communicate()` không có timeout.
   - `soc-agent/docker-compose.yml` thiếu `depends_on` hoặc cơ chế retry kết nối ban đầu nếu `wazuh.indexer` chưa kịp sẵn sàng (ảnh hưởng chủ yếu tới `soc-listener`).
7. **Dữ liệu lẫn `soc-replay/` trong `wazuh-alerts-*` (`[VERIFIED]`):**
   - Trong OpenSearch đang tồn tại cả alert từ các VM thực lẫn các bản ghi replay/kiểm thử tổng hợp có `location: soc-replay/correlation-...` ngày `2026-11-13`/`14`/`19`. Khi đánh giá điều tra Live cần kiểm tra kỹ trường `location` và `_ingest_timestamp` vs `timestamp`.

---

## 5. Tài liệu & Suy luận (`DOCUMENTED` / `INFERRED`) vs Chưa Kiểm chứng (`NOT VERIFIED`)

### 5.1. Thuộc nhóm `DOCUMENTED` / `INFERRED`
- Toàn bộ địa chỉ IP, interface, routing, NAT port-forward trên **pfSense**, **Ubuntu Sensor**, **Windows Endpoint**, **Linux App Server**, và **Kali Linux** được tổng hợp từ [PHAN-TICH-BA-KICH-BAN.md](file:///d:/D/TLCN/soc-home-lab/docker/analysis/scenarios-2026-11-13/PHAN-TICH-BA-KICH-BAN.md) (kèm bằng chứng gián tiếp là các bucket `agent.name` và `location` lịch sử trong OpenSearch Indexer).
- Việc các VMware NAT interface (`192.168.204.x`) dùng cho truy cập Internet không làm thay đổi đường đi nội bộ `10.10.0.0/16` là suy luận từ cấu hình route được mô tả trong tài liệu.

### 5.2. Danh sách Hạng mục Chưa Thể Kiểm chứng (`NOT VERIFIED`)
1. **Trạng thái và cấu hình live bên trong 5 máy ảo VMware** (`Kali`, `pfSense`, `Ubuntu Sensor`, `Windows Endpoint`, `Linux App Server`): không có `vmrun`, không SSH/RDP vào VM, các Wazuh Agent đang `Disconnected`. Cụ thể chưa kiểm chứng được trực tiếp:
   - Tập rule `nftables` đầy đủ, file `suricata.yaml`, và `zeekctl status` hiện tại trên `Ubuntu Sensor`.
   - Cấu hình `ossec.conf` và Sysmon XML config thực tế đang áp dụng trên `windows01` và `app`.
   - Bảng NAT/Firewall rules đầy đủ và cài đặt Syslog server trên `pfSense`.
2. **Lời gọi thực tế ra bên ngoài tới DeepSeek LLM API (`https://api.deepseek.com`), LangSmith Cloud (`https://api.smith.langchain.com`) và VirusTotal API:** Do tuân thủ nguyên tắc **read-only audit không gọi API bên ngoài hoặc phát sinh token/alert**, mới xác minh được biến môi trường là `<SET>` trong `soc-agent-server`, **chưa** kiểm chứng response thực tế từ DeepSeek/LangSmith/VT.
3. **Quá trình thực thi end-to-end 1 ca live hoàn chỉnh trên `soc-agent-server`:** Chưa gửi `POST /runs` kích hoạt điều tra mới trong phiên này để tránh ghi thay đổi vào `./reports` hoặc gọi LLM ngoài.
4. **Cơ sở dữ liệu nội dung thực tế trong `.env` và Doppler Cloud Project `soc-agent`:** Không truy xuất secrets theo nguyên tắc bảo mật.
