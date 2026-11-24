# 02 — Kiến trúc Chi tiết SOC Agent

> **Phân loại tài liệu:** Technical System Audit (Read-Only)  
> **Phạm vi:** [d:\D\TLCN\soc-agent](file:///d:/D/TLCN/soc-agent) + container `soc-agent-server`  
> **Mức độ ưu tiên:** Chi tiết mức source code, runtime configuration, schema và module.

---

## 1. Kiến trúc Ứng dụng & Runtime Container

### 1.1. Ngôn ngữ, Framework & Dependencies (`[VERIFIED]`)

- **Runtime container:** `Python 3.11.18` (image base `python:3.11-slim` trong [Dockerfile](file:///d:/D/TLCN/soc-agent/Dockerfile#L1)), `langgraph_api` `0.17.1`, `langgraph` `1.2.20` (`[VERIFIED]` qua `GET http://127.0.0.1:2024/info` và `docker exec`).
- **Dependencies ([requirements.txt](file:///d:/D/TLCN/soc-agent/requirements.txt#L1-L13)):**
  - Orchestration & API Server: `langgraph>=0.2.0`, `langgraph-cli[inmem]>=0.1.60` (cung cấp HTTP server Starlette/Uvicorn qua `langgraph dev`, **không có app FastAPI riêng**).
  - LLM & Observability: `langchain>=0.3.0`, `langchain-core>=0.3.0`, `langchain-openai>=0.2.0`, `langsmith>=0.1.0`.
  - Hỗ trợ: `pydantic>=2.0`, `requests>=2.28.0`, `python-dotenv>=1.0.0`, `pyyaml>=6.0`, `python-evtx>=0.7.4`, `colorama>=0.4.6`.

### 1.2. Container Runtime, Bind Mounts & Sai lệch Compose (`[VERIFIED]` + `[CONFIGURATION MISMATCH]`)

| Thuộc tính | Giá trị thực tế của `soc-agent-server` (`docker inspect`) | Đối chiếu với [docker-compose.yml](file:///d:/D/TLCN/soc-agent/docker-compose.yml) |
|---|---|---|
| **Image** | `soc-agent-soc-agent` | Build từ [Dockerfile](file:///d:/D/TLCN/soc-agent/Dockerfile) (`EXPOSE 2024`, `CMD ["python", "run_server.py"]`). |
| **Trạng thái & Healthcheck** | `Up (healthy)`, `restart: unless-stopped` | `curl -f http://localhost:2024/ok` mỗi `10s`, timeout `5s`, `retries: 3`, `start_period: 10s`. |
| **Network & Port** | `docker_default` (`172.18.0.4`), host `127.0.0.1:2024->2024/tcp` | Khớp [docker-compose.yml](file:///d:/D/TLCN/soc-agent/docker-compose.yml#L9-L10,L161-L164). |
| **Bind Mounts** | Mounts `config.json`, `data` (`:ro`), `langgraph.json`, `logs`, `main.py`, `orchestrator`, `reports`, `resources`, `run_server.py`, `scripts`, `skills` | **[CONFIGURATION MISMATCH]:** [docker-compose.yml](file:///d:/D/TLCN/soc-agent/docker-compose.yml#L21-L23) còn khai báo 3 mount `./docs:/app/docs:ro`, `./README.md:/app/README.md:ro`, `./.agents:/app/.agents:ro`, nhưng container `soc-agent-server` đang chạy **không có 3 mount này** (chưa được `--force-recreate` sau khi sửa compose). |
| **Dịch vụ khác trong Compose** | Chỉ `soc-agent-server` đang chạy | `soc-cli` (profile `cli`, entrypoint `python main.py`) và `soc-listener` (profile `listener`, cmd `python scripts/wazuh_alert_listener.py --interval 30 --min-level 10`) đang ở trạng thái `[CODE-ONLY]` / không chạy thường trực. |

### 1.3. Cơ chế Khởi tạo Server & API Endpoints (`[VERIFIED]`)

- **Entrypoint 1 — LangGraph Studio Server ([run_server.py](file:///d:/D/TLCN/soc-agent/run_server.py#L12-L80)):**
  1. Gọi `load_dotenv()`.
  2. Hàm `patch_starlette_cors()` (`L12-L28`) ghi đè trực tiếp file `starlette/middleware/cors.py` trong site-packages của container để đổi `allow_private_network: bool = False` thành `True` (cho phép trình duyệt từ `https://smith.langchain.com` gọi `http://127.0.0.1:2024` mà không bị CORS Private Network Access chặn).
  3. Spawn tiến trình con `langgraph dev --host 0.0.0.0 --port 2024 --no-browser` (`L42`), lọc stdout thay `0.0.0.0:2024` thành `127.0.0.1:2024`.
  4. **Lưu ý log runtime (`[VERIFIED]` qua `docker logs`):** `langgraph dev` chạy chế độ reload với `watchfiles.main` ghi nhận `"8 changes detected"` liên tục mỗi ~10 giây do các file/mount thay đổi hoặc polling file trên Windows host bind mount.
- **Đồ thị & Assistants đã đăng ký ([langgraph.json](file:///d:/D/TLCN/soc-agent/langgraph.json#L3-L6), `VERIFIED` qua `POST /assistants/search`):**
  1. `investigation_orchestrator` (`assistant_id`: `bf4592b2-e8c4-5aa6-8f43-7b5e2b926aea`) -> `./orchestrator/graph.py:graph`
  2. `benchmark_runner` (`assistant_id`: `44ea7664-eba5-585f-adf4-4ae4edcf0339`) -> `./orchestrator/graph.py:benchmark_graph`
- **API Endpoints thực tế (`[VERIFIED]` qua `GET /openapi.json`):**
  - Health & Info: `/ok`, `/info`, `/metrics`, `/docs`
  - Assistants: `/assistants`, `/assistants/search`, `/assistants/count`, `/assistants/{assistant_id}`, `.../graph`, `.../subgraphs`, `.../schemas`, `.../versions`, `.../latest`
  - Threads & State: `/threads`, `/threads/search`, `/threads/count`, `/threads/prune`, `/threads/{thread_id}/{state,history,copy,stream,stream/events,commands}`
  - Runs & Crons: `/runs`, `/runs/wait`, `/runs/stream`, `/runs/batch`, `/runs/cancel`, `/threads/{thread_id}/runs/{wait,stream,crons}`, `/runs/crons/...`
  - Store / A2A / MCP: `/store/items`, `/store/namespaces`, `/a2a/{assistant_id}`, `/mcp/`
  - **Request/Response Schema:** Tự động sinh từ `CaseState(TypedDict)` trong [orchestrator/state.py](file:///d:/D/TLCN/soc-agent/orchestrator/state.py#L12-L81).
- **Entrypoint 2 — Headless CLI ([main.py](file:///d:/D/TLCN/soc-agent/main.py#L64-L220)):**
  - Nhận `--ioc`, `--target-timestamp`, `--time-window` (default `15`), `--min-level`, `--trigger-min-level`, `--correlation-min-level`, `--mode` (`benchmark`, `botsv1_offline`, `wazuh_live` — **[CONFIGURATION MISMATCH]: thiếu `wazuh_offline`** dù `CaseState` và tài liệu có hỗ trợ), `--skill`, `--dataset-mode` (`standard`, `lab_isolated`), `--alert-file`, `--sysmon-file`, `--network-file`, `--output-dir`.
  - Gọi `debugger.reset()`, `get_run_config()`, `graph.invoke(initial_state, config=run_config)`.
- **Entrypoint 3 — Mini-SOAR Daemon ([scripts/wazuh_alert_listener.py](file:///d:/D/TLCN/soc-agent/scripts/wazuh_alert_listener.py#L257-L301)):**
  - Quét `wazuh-alerts-*` mỗi `30s` (configurable) tìm alert `rule.level >= trigger_min_level` (mặc định `10` trong compose command, hoặc đọc từ `WAZUH_MIN_ALERT_LEVEL` / `config.json`).
  - Gom nhóm theo `(agent.id, src_ip)` trong cửa sổ trượt `+/- 15m` với `corr_level = 5`, `max_cap = 50`, lọc `Multi-Attacker Bleeding Guard`, khóa race condition bằng `ACTIVE_CASES` trong RAM, sau đó gọi `graph.invoke(initial_state)`.

---

## 2. Inventory Các Module Trong Repository (`[VERIFIED]`)

### 2.1. Gói `orchestrator/` (20 files)

| File | Dòng | Thành phần chính | Trách nhiệm thực tế |
|---|---|---|---|
| [state.py](file:///d:/D/TLCN/soc-agent/orchestrator/state.py) | 81 | `CaseState(TypedDict)`, các `Literal` types | Khai báo state dùng chung cho cả đồ thị (47 keys), với 4 append-only reducers (`operator.add`): `re_triage_history`, `queries_history`, `verification_chain`, `errors`. |
| [graph.py](file:///d:/D/TLCN/soc-agent/orchestrator/graph.py) | 191 | `create_investigation_graph()`, `create_benchmark_graph()`, `route_after_triage()`, `route_after_correlation()`, `route_investigation_mode()` | Biên dịch 2 LangGraph `StateGraph`: `graph` (10 nodes) và `benchmark_graph` (1 node). *(Hàm `route_investigation_mode` ở `L19-L38` là dead code, không được nối vào graph).* |
| [nodes.py](file:///d:/D/TLCN/soc-agent/orchestrator/nodes.py) | 1749 | 10 node functions + `re_triage_router` + `_report_live_case` + `benchmark_node` | Chứa toàn bộ logic điều phối từng giai đoạn từ Triage, Re-Triage Loop, Recon, Host/Network song song, Correlation, Pivot đến Reporting. |
| [adapters.py](file:///d:/D/TLCN/soc-agent/orchestrator/adapters.py) | 264 | `run_alert_triage`, `run_initial_recon`, `run_log_collector`, `run_network_analyzer`, `run_correlation_analyzer`, `run_pivot_recon` | Bao bọc gọi các script Python trong `skills/` qua `subprocess.Popen` (không đặt timeout) và đọc JSON đầu ra. |
| [wazuh_api_client.py](file:///d:/D/TLCN/soc-agent/orchestrator/wazuh_api_client.py) | 485 | `WazuhLiveClient`, `WazuhQueryError`, `load_wazuh_config()` | Client kết nối Wazuh Indexer (`:9200` Scroll API) và kiểm tra kết nối Wazuh Manager (`:55000` JWT); thực thi expanding lookback, Attack Wave Clustering và tracking `query_audit`. |
| [evidence.py](file:///d:/D/TLCN/soc-agent/orchestrator/evidence.py) | 449 | `normalize_event`, `matches_ioc`, `deduplicate`, `infer_entities`, `assess_evidence`, `assessment_markdown` | Chuẩn hóa đa nguồn (Win Sysmon, Auditd, pfSense CSV, Zeek/Suricata), khử trùng lặp alerts/archives, suy luận attacker/victim, dựng chuỗi GUID lineage / auth chain / portscan và phát hiện clock skew. |
| [llm.py](file:///d:/D/TLCN/soc-agent/orchestrator/llm.py) | 606 | `get_deepseek_llm()`, `generate_initial_hypothesis_with_llm()`, `evaluate_re_triage_evidence()`, `code_sanity_guardrail()`, `generate_mitre_technique_mapping()`, `generate_ai_analysis()` | Khởi tạo `LLMBrain`, xây dựng prompt cho các điểm chạm LLM, parse JSON/Markdown, áp dụng Veto Guardrail và cung cấp fallback tất định. |
| [playbook_engine.py](file:///d:/D/TLCN/soc-agent/orchestrator/playbook_engine.py) | 162 | `PlaybookEngine` (Singleton) | Nạp 37 YAML trong `resources/playbooks/`, phân giải 3 cấp (`Exact/Parent Technique` -> `Tactic Framework` -> `Dynamic STIX Synthesis`). |
| [mitre_provider.py](file:///d:/D/TLCN/soc-agent/orchestrator/mitre_provider.py) | 105 | `MitreAttckProvider` (Singleton), `MitreTechnique` | Nạp STIX offline từ [mitre_enterprise_full.json](file:///d:/D/TLCN/soc-agent/resources/mitre/mitre_enterprise_full.json) (hoặc compact fallback). |
| [lolbas_provider.py](file:///d:/D/TLCN/soc-agent/orchestrator/lolbas_provider.py) | 112 | `LolbasProvider` (Singleton) | Nạp [lolbas_cache.json](file:///d:/D/TLCN/soc-agent/resources/knowledge/lolbas_cache.json) để đối chiếu LOLBins theo tên binary và cờ lệnh. |
| [analyst_debugger.py](file:///d:/D/TLCN/soc-agent/orchestrator/analyst_debugger.py) | 596 | `LLMBrain(ChatOpenAI)`, `AnalystDebugger` (Singleton) | Bọc `ChatOpenAI` với tên trung lập `LLMBrain`; ghi nhận timeline thực thi, file access, skill runs, LLM CoT, SIEM queries, và xuất `ANALYST_EXECUTION_TRACE.md`, `soc_analyst_debug_trace.json`, `EXECUTION_ARCHITECTURE_AUDIT.md`. |
| [code_tracer.py](file:///d:/D/TLCN/soc-agent/orchestrator/code_tracer.py) | 59 | `@audit_step`, `get_code_metadata()` | Decorator dùng `inspect` ghi lại file path, dải dòng code, docstring của các node/method khi chạy. |
| [observability.py](file:///d:/D/TLCN/soc-agent/orchestrator/observability.py) | 92 | `is_langsmith_enabled()`, `get_run_config()`, `format_cognitive_metadata()` | Kiểm tra placeholder LangSmith key và tạo `RunnableConfig` (`run_name`, `tags`, `metadata`) cho LangGraph. |
| [html_report.py](file:///d:/D/TLCN/soc-agent/orchestrator/html_report.py) + [report_template.html](file:///d:/D/TLCN/soc-agent/orchestrator/report_template.html) | 531 | `render_html_report()`, `build_attack_graph()`, `render_case_folder()` | Sinh báo cáo HTML tương tác offline với đồ thị SVG dựa hoàn toàn trên same-host `ProcessGuid` (không đoán cạnh), escape HTML an toàn. |
| [report_data.py](file:///d:/D/TLCN/soc-agent/orchestrator/report_data.py) | 106 | `assessment_from_results()`, `attach_html_output()` | Adapter gắn kết xuất HTML non-fatal cho mọi nhánh kết thúc (`_report_live_case`, `report_node`, `fast_path_node`, `close_benign_node`, `benchmark_runner`). |
| [telemetry_engine.py](file:///d:/D/TLCN/soc-agent/orchestrator/telemetry_engine.py) | 255 | `TelemetryEngine`, `load_telemetry()`, `extract_generic_entities()` | Bộ đọc JSON Array (<50MB) / NDJSON streaming và trích xuất thực thể đa nguồn. |
| [benchmark_runner.py](file:///d:/D/TLCN/soc-agent/orchestrator/benchmark_runner.py) | 228 | `run_benchmark()` | Chạy đánh giá từng skill độc lập trên `./data/logs_json/` (tuy nhiên thư mục `data/` hiện đang trống trên workspace). |
| [wazuh_query_generator.py](file:///d:/D/TLCN/soc-agent/orchestrator/wazuh_query_generator.py) | 21 | Re-export `build_wazuh_query`, `check_case_first` | **[CODE-ONLY]:** Wrapper trỏ vào `skills/wazuh-query-generator/scripts/` nhưng **không được bất kỳ module nào import/gọi** trong runtime. |

### 2.2. Thư mục `skills/`, `resources/` và `scripts/` (`[VERIFIED]`)

- **Skills thực thi qua subprocess (`skills/`):**
  - `alert-triage/triage_alerts.py`: Lọc cảnh báo theo IOC, phân vai Attacker/Victim dựa trên RFC1918 & agent IP, trích top signatures và khung giờ.
  - `recon-analyzer/analyze_recon.py`: Tra cứu VirusTotal v3 (`VT_API_KEY`), AbuseIPDB v2 (`ABUSEIPDB_API_KEY`), ThreatFox v1 (`THREATFOX_API_KEY`). Có anti-false-positive guard: VT `malicious >= 2` hoặc `(malicious >= 1 and reputation <= -20)` (`L119`).
  - `log-collector/collect_logs.py`: Dùng `findstr`/`grep` (nếu NDJSON >50MB) hoặc `json.load`, giải mã PowerShell Base64 (`-enc`/`-encodedcommand`, UTF-16LE), làm giàu LOLBAS qua `LolbasProvider`, thu EID 1/3/11, Registry/WMI persistence, auth anomalies.
  - `network-analyzer/analyze_network.py`: Phân tích luồng mạng với Shannon Entropy URI/domain, phát hiện volume outlier theo IQR, C2 beaconing theo độ lệch chuẩn khoảng thời gian, cổng hiếm, HTTP error ratio, và đếm firewall block/drop.
  - `correlation-analyzer/correlation_analyzer.py`: Chỉ dùng trong chế độ BOTSv1 offline — tính điểm tương quan có trọng số (`process_network_match=5000`, `command_dropper_match=3000`, `decoded_payload_match=8000` từ [config.json](file:///d:/D/TLCN/soc-agent/config.json#L17-L21)) và xuất `pivot_manifest.json`.
  - `wazuh-query-generator/` (`dsl_builder.py`, `time_window.py`, `schema_dictionary.json`) & `telemetry_normalizer/`: Có sẵn code nhưng **không nằm trong luồng chạy graph hiện tại** (`[CODE-ONLY]`).
- **Tài nguyên (`resources/`):** `37` playbooks YAML (`22` technique `pb_t*.yaml`, `14` tactic `pb_tactic_*.yaml`, `1` `pb_tactic_default.yaml`), `mitre_enterprise_full.json`, `mitre_enterprise_compact.json`, `lolbas_cache.json`, và `wazuh_local_rules.xml` (bản cũ 6KB).
- **Scripts (`scripts/`):** `wazuh_alert_listener.py`, `check_llm.py`, `run_live_case.py`, `inspect_live_evidence.py`, `score_case_evidence.py`, `render_html_report.py`, `export_query_trace.py`, `download_telemetry_dataset.py`, `check_doc_sync.py`.

---

## 3. Kiến trúc AI Agent Thực tế

### 3.1. Xác minh Sự tồn tại của "Query Agent" và "Investigation Agent" (`[VERIFIED]`)

- **Kết luận từ source code ([graph.py](file:///d:/D/TLCN/soc-agent/orchestrator/graph.py), [nodes.py](file:///d:/D/TLCN/soc-agent/orchestrator/nodes.py), [llm.py](file:///d:/D/TLCN/soc-agent/orchestrator/llm.py)):**
  - **KHÔNG tồn tại** `Query Agent` hay `Investigation Agent` tách biệt như một LLM agent tự chủ (không dùng `bind_tools()`, không có ReAct loop, không cho LLM tự chọn tool).
  - Toàn bộ hệ thống là một **LangGraph `StateGraph` lai (Neuro-Symbolic Workflow)** gồm **10 node** trong `investigation_orchestrator` và **1 node** trong `benchmark_runner`.
  - Việc truy vấn dữ liệu Wazuh và chạy công cụ forensic hoàn toàn do **mã Python xác định** thực hiện trong từng node; LLM chỉ đóng vai trò **bộ suy luận không có tool** nhận dữ liệu tóm tắt ở **3 điểm chạm cố định** (`Initial Hypothesis`, `Re-Triage Arbiter`, `Final AI Analysis` + `MITRE Mapping` cho chế độ offline).

### 3.2. Danh sách 10 Node, Vai trò và Công cụ được phép gọi (`investigation_orchestrator`)

| Node ID | Hàm Python ([nodes.py](file:///d:/D/TLCN/soc-agent/orchestrator/nodes.py)) | Vai trò | Công cụ / Hàm được gọi thực tế |
|---|---|---|---|
| `triage` | `triage_node` (`L71`) | Phase 0: Thu thập alert đầu vào, phân vai thực thể, chuẩn hóa `assess_evidence`, sinh giả thuyết & chọn Playbook/Tier | `WazuhLiveClient`, `evidence.{infer_entities,assess_evidence}`, `run_alert_triage()`, `generate_initial_hypothesis_with_llm()`, `MitreAttckProvider`, `PlaybookEngine` |
| `fast_path` | `fast_path_node` (`L784`) | Đóng nhanh ngoại vi/dưới ngưỡng (`closed_noise`, 0 LLM token) | Ghi `fast_path_summary.md`, `attach_html_output()` |
| `step_executor` | `step_executor_node` (`L588`) | Thực thi 1 bước kiểm chứng theo `investigation_chain` của Playbook | Gọi trực tiếp `host_node(state)` hoặc `network_node(state)` tùy `query_slot.entity_type`, sau đó gọi `evaluate_re_triage_evidence()` + `code_sanity_guardrail()` |
| `close_benign` | `close_benign_node` (`L537`) | Đóng case False Positive khi Re-Triage xác nhận vô hại (`closed_false_positive`) | Ghi `benign_case_summary.md`, `attach_html_output()` |
| `recon` | `recon_node` (`L875`) | Phase 1: OSINT danh tiếng IP nguồn ngoại vi | `run_initial_recon()` -> `analyze_recon.py` (bỏ qua nếu IP thuộc RFC1918 hoặc `target_domains == ["host"]`) |
| `host_investigation` | `host_node` (`L941`) | Phase 2a (song song): Bổ sung và phân tích telemetry Endpoint | `WazuhLiveClient.enrich_endpoint_telemetry()` (live), cập nhật `live_case_evidence.json` & `evidence_assessment.json`, gọi `run_log_collector()` -> `collect_logs.py` |
| `network_investigation` | `network_node` (`L1096`) | Phase 2b (song song): Phân tích luồng mạng | Đọc `live_case_evidence.json` (có retry đọc file tối đa 10 lần x `0.05s` khi chạy song song với `host_node`), fallback `WazuhLiveClient.search_network_events()`, gọi `run_network_analyzer()` -> `analyze_network.py` |
| `correlation` | `correlation_node` (`L1202`) | Phase 3 (hội tụ): Tương quan chéo Host-Network | Live/Wazuh: đọc `evidence_assessment` (`lineage`, `process_network_links`, `auth_chains`, `scan_patterns`), ép `needs_pivot = False`. Offline BOTSv1: gọi `run_correlation_analyzer()` |
| `pivot_recon` | `pivot_node` (`L1276`) | Phase 4: OSINT mở rộng IOC thứ cấp (tối đa 1 vòng) | `run_pivot_recon()` -> `analyze_recon.py` (tối đa 12 IOC; không chạy trong `wazuh_live`) |
| `reporting` | `report_node` (`L1395`) / `_report_live_case` (`L1332`) | Phase 5: Tổng hợp timeline, báo cáo Markdown/HTML & nhận định AI | Live: `assessment_markdown()`, `generate_ai_analysis()`, `render_html_report()`. Offline: thêm `generate_mitre_technique_mapping()` |

### 3.3. State, Memory, Checkpointer & Giới hạn Xử lý (`[VERIFIED]`)

- **Checkpointer / Session Memory:** `builder.compile()` trong [graph.py](file:///d:/D/TLCN/soc-agent/orchestrator/graph.py#L175,L186) **không truyền checkpointer** (không dùng SQLite/Postgres). Khi chạy qua CLI (`main.py`), trạng thái nằm hoàn toàn trong 1 lần gọi `graph.invoke()`; khi chạy qua `langgraph dev`, `langgraph-cli[inmem]` lưu thread/state tạm thời trong bộ nhớ RAM của server.
- **Cơ chế Anti-Bloat State:** `host_node` chỉ giữ lại tối đa `10` tiến trình (`L1081`) và `5` sự kiện file (`L1082`) trong `CaseState`; `network_node` chỉ giữ tối đa `10` findings/URIs (`L1190-L1192`); dữ liệu đầy đủ được lưu xuống đĩa tại `output_dir` (`./reports` hoặc `./reports/<CASE-ID>`).
- **Giới hạn & Timeout:**
  - `investigation_budget = 4` (tối đa 4 vòng lặp Re-Triage tại `step_executor`).
  - `pivot_count < 1` (tối đa 1 vòng Pivot).
  - `WazuhLiveClient`: HTTP timeout `5s` (`wazuh_api_client.py:L36`), cửa sổ truy vấn tối đa `14 ngày` (`L232`), `max_events` mặc định `5000` (trần `50000`, `L154`), size mỗi trang scroll tối đa `500`.
  - `LLMBrain`: `timeout = 90` giây (`llm.py:L29`), không có vòng lặp retry tự động.
  - `adapters._run_subprocess`: gọi `proc.communicate()` **không đặt timeout** (`adapters.py:L22`).
  - LangGraph `recursion_limit`: dùng mặc định `25` của LangGraph (không ghi đè).

---

## 4. Tích hợp Wazuh Trong SOC Agent ([wazuh_api_client.py](file:///d:/D/TLCN/soc-agent/orchestrator/wazuh_api_client.py) & [evidence.py](file:///d:/D/TLCN/soc-agent/orchestrator/evidence.py))

### 4.1. Cơ chế Kết nối & Xác thực (`[VERIFIED]`)

- **Wazuh Indexer (`WAZUH_INDEXER_URL`, mặc định `https://wazuh.indexer:9200` trong Docker):** Dùng HTTP Basic Auth (`WAZUH_INDEXER_USER` / `WAZUH_INDEXER_PASSWORD`), `verify_ssl=False` (tắt cảnh báo via `urllib3.disable_warnings()`). **Toàn bộ truy vấn tìm kiếm cảnh báo và sự kiện thô đều gửi tới Indexer.**
- **Wazuh Manager API (`WAZUH_API_URL`, mặc định `https://wazuh.manager:55000` trong Docker):** Gọi `POST /security/user/authenticate` bằng Basic Auth (`WAZUH_API_USER` / `WAZUH_API_PASSWORD`) để lấy JWT token trong `check_connection()` (`L132-L145`). **Điểm đáng chú ý (`[VERIFIED]`):** ngoài `check_connection()` (được gọi bởi `main.py` ở chế độ `--mode wazuh_live`), `self._jwt_token` và Manager API **không được gọi ở bất kỳ bước điều tra nào** trong đồ thị.

### 4.2. Index được truy vấn, Query DSL & Pagination (`[VERIFIED]`)

- **Index patterns:**
  - Mặc định của `WazuhLiveClient._query_indexer`: **`wazuh-alerts-*,wazuh-archives-*`** (`config.json:L42`, `wazuh_api_client.py:L153`) — truy vấn đồng thời cả alert lẫn archive raw events.
  - `search_alerts_by_time_window` (`L263`) và `wazuh_alert_listener.py` (`L79,L152`): chỉ truy vấn **`wazuh-alerts-*`**.
- **Pagination (`_query_indexer`, `L149-L219`):**
  - Sử dụng OpenSearch **Scroll API** (`POST /{index_pattern}/_search?scroll=1m&ignore_unavailable=true`, `track_total_hits=True`, `size <= 500`), lặp `POST /_search/scroll` cho tới khi hết hits hoặc đạt `max_events` (mặc định `5000`), và luôn gọi `DELETE /_search/scroll` trong khối `finally`.
  - Nếu `status_code != 200`, `timed_out == True` hoặc `_shards.failed > 0` -> ném ngoại lệ `WazuhQueryError` để **ngăn hệ thống hiểu nhầm lỗi truy vấn là "0 sự kiện"**.
- **Khoảng thời gian & Mở rộng Lookback (`search_alerts_by_ioc`, `L265-L435`):**
  - Mọi truy vấn live đều đi qua `_time_range()` (`L222-L235`), ép múi giờ UTC và giới hạn tối đa **14 ngày**.
  - Khi không có `target_timestamp`: quét bậc thang **`[1h, 7d, 14d]`** tính ngược từ thời điểm hiện tại.
  - Khi có `target_timestamp`: quét đối xứng **`+/- [1h, 6h, 24h]`** quanh mốc thời gian đó và loại bỏ bản ghi lệch quá `max(hours*2, 24h)`.
  - Nếu lần quét chạm `limit` mà không có match sau `matches_ioc()` -> ném `WazuhQueryError("IOC search candidate limit reached...")` (`L353`).
- **Cấu trúc Query DSL (`L289-L309`):**
  - Dùng `bool.filter` cho `range.timestamp` (lưu ý: truy vấn trường `timestamp`, không truy vấn `soc_time` của `logs.bootstrap`).
  - Dùng `bool.should` (`minimum_should_match: 1`) trên 10 trường: `data.srcip`, `data.dstip`, `agent.ip`, `data.win.eventdata.{destinationIp,sourceIp,commandLine,targetFilename,hashes}`, `data.url`, và `wildcard` trên `full_log`.
  - Lọc hậu kỳ bằng `matches_ioc()` (`evidence.py:L120-L128` — regex ranh giới IP/token để tránh `.25` khớp nhầm `.255`).

### 4.3. Chuẩn hóa, Phân cụm Đợt tấn công & Tương quan Evidence (`[VERIFIED]`)

1. **Attack Wave Clustering (`wazuh_api_client.py:L362-L424`):** Sắp xếp toàn bộ hits theo thời gian; nếu khoảng cách giữa hai hit liên tiếp > `24 giờ` sẽ tách thành các wave độc lập, ưu tiên chọn wave gần `target_timestamp` nhất hoặc wave gần nhất đạt ngưỡng `trigger_min_level` (mặc định `10`).
2. **Entity Inference & Victim Scoping (`evidence.py:L163-L240`, `nodes.py:L244-L260`):** Tính điểm sở hữu endpoint (`agent.id != "000"`, ưu tiên event có `win` hoặc `EventID` x3 trọng số) để xác định `victim_ip` và `agent_ids`, sau đó lọc bỏ sự kiện của các máy trạm khác tránh nhiễu môi trường nhiều host.
3. **Deduplication & Evidence Citation (`evidence.py:L40-L147`):** `normalize_event()` parse JSON trong `full_log`, chuẩn hóa trường Sysmon, Linux `auditd` (`execve`), và `filterlog` CSV thô của pfSense; `deduplicate()` gộp trùng giữa `wazuh-alerts-*` và `wazuh-archives-*` theo `(agent.id, event.id)` nhưng vẫn giữ đủ danh sách `_evidence_sources: [{index, id}]`.
4. **Correlation & Telemetry Gaps (`evidence.py:L243-L429`):**
   - Nối cây tiến trình cha-con theo `(agent_id, ParentProcessGuid -> ProcessGuid)`.
   - Nối kết nối mạng với tiến trình theo `(agent_id, ProcessGuid)`.
   - Phát hiện chuỗi brute-force -> thành công (`>= 3` lần fail trong `15 phút` cùng `(agent_id, host, src_ip, user)`).
   - Phát hiện mẫu quét cổng (`>= 5` cổng đích khác nhau trong `5 phút` cùng `(src_ip, dest_ip)`).
   - Tự động cảnh báo các khoảng trống dữ liệu (`telemetry_gaps`: thiếu network, thiếu auth, thiếu mail delivery, lệch đồng hồ event/ingest `> 5 phút`, hoặc chạm ngân sách truy vấn `truncated`).
5. **Xử lý khi không có dữ liệu (`nodes.py:L295-L303`, `llm.py:L268-L277`):** Không bao giờ kết luận hoạt động vô hại từ việc không tìm thấy log; trả về cảnh báo *"This does not establish that the IOC is benign"*, gắn `status = "INCONCLUSIVE"`, và `code_sanity_guardrail()` sẽ phủ quyết mọi quyết định `BENIGN` nếu các bộ đếm đều bằng `0` hoặc `coverage_incomplete == True`.
