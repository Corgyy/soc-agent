# 05 — Luồng Dữ liệu End-to-End (End-to-End Data Flow)

> **Phân loại tài liệu:** Technical System Audit (Read-Only)  
> **Mục tiêu:** Dựng lại toàn bộ chuỗi luồng dữ liệu từ hành vi tấn công/kiểm thử trong Lab cho tới kết quả điều tra trả về cho Analyst, ghi rõ định dạng, giao thức, mã nguồn/cấu hình chịu trách nhiệm, mức độ kiểm chứng và điểm mờ ở từng chặng.

---

## 1. Sơ đồ Tổng quan Luồng Dữ liệu End-to-End

```mermaid
flowchart LR
    S1["1. Attack / Test Activity\nKali 10.10.50.25 / Win 10.10.10.11"] --> S2["2. Firewall / Sensor / Endpoint\npfSense | Ubuntu Sensor | Windows | Linux App"]
    S2 --> S3["3. Log Generation\nSyslog | Suricata EVE | Zeek JSON | Sysmon XML | Auditd"]
    S3 -->|"UDP 514 / TCP 1514"| S4["4. Wazuh Collection\nwazuh-remoted (wazuh.manager)"]
    S4 --> S5["5. Decoder & Rules\nwazuh-analysisd + 66 Custom Rules"]
    S5 -->|"level >= 3"| S6A["6a. alerts.json -> Filebeat ->\nwazuh-alerts-4.x-* (8,104 docs)"]
    S5 -->|"logall_json=yes"| S6B["6b. archives.json -> Filebeat ->\nwazuh-archives-4.x-* (443,490 docs)"]
    S6A --> P["logs.bootstrap Pipelines\nsoc-unified-final-v1 + logs-all"]
    S6B --> P
    P --> S7["7. Wazuh Indexer\nOpenSearch :9200"]
    S7 <-->|"OpenSearch Scroll API\n(wazuh-alerts-*, wazuh-archives-*)"| S8["8. SOC Agent\nWazuhLiveClient + StateGraph (:2024)"]
    S8 <-->|"HTTPS OpenAI-compat\n(4 Touchpoints / 3 Live)"| S9["9. DeepSeek LLM\ndeepseek-chat"]
    S8 --> S10["10. Investigation Outputs\nMD / HTML / Debug Traces / Studio UI"]
    S10 --> S11["11. SOC Analyst"]
```

---

## 2. Sơ đồ Tuần tự Luồng Truy vấn & Điều tra Live (SOC Agent <-> Wazuh <-> LLM)

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as SOC Analyst / Mini-SOAR
    participant Studio as LangGraph API (:2024)
    participant Graph as CaseState / Nodes
    participant Wazuh as Wazuh Indexer (:9200)
    participant Skills as Deterministic Skills
    participant LLM as DeepSeek LLM (LLMBrain)

    Analyst->>Studio: POST /runs/wait (ioc / target_timestamp, mode="wazuh_live")
    Studio->>Graph: Khởi chạy triage_node (Phase 0)
    Graph->>Wazuh: POST /wazuh-alerts-*,wazuh-archives-*/_search?scroll=1m (1h -> 7d -> 14d)
    Wazuh-->>Graph: Hits + _index/_id (Scroll cleanup DELETE /_search/scroll)
    Graph->>Graph: infer_entities() + Victim Scoping + assess_evidence()
    Graph->>LLM: [Touchpoint 1] Top signatures + entities -> JSON Hypothesis
    LLM-->>Graph: suspected_intent + mitre_technique_hypothesis + threat_level
    Graph->>Graph: PlaybookEngine.resolve_playbook() -> investigation_chain

    alt status == INFORMATIONAL_ONLY hoặc fast_path (không có endpoint)
        Graph-->>Analyst: fast_path_summary.md + HTML (closed_noise)
    else Có investigation_chain
        loop Tối đa budget=4 bước (step_executor <-> re_triage_router)
            Graph->>Wazuh: enrich_endpoint_telemetry() hoặc search_network_events()
            Wazuh-->>Graph: Raw/Alert telemetry
            Graph->>Skills: collect_logs.py hoặc analyze_network.py (subprocess)
            Skills-->>Graph: Extracted JSON evidence
            Note over Graph,LLM: Nếu requires_investigation=True -> bỏ qua Touchpoint 2, escalate thẳng
            opt requires_investigation == False
                Graph->>LLM: [Touchpoint 2] Hypothesis + step_evidence -> JSON Verdict
                LLM-->>Graph: verdict + action
                Graph->>Graph: code_sanity_guardrail() (Veto Power)
            end
        end
    end

    par Nhánh song song (Phase 2)
        Graph->>Wazuh: enrich_endpoint_telemetry (agent.id / agent.ip)
        Wazuh-->>Graph: Cập nhật live_case_evidence.json & evidence_assessment.json
        Graph->>Skills: collect_logs.py (LOLBAS + Base64 decode)
    and
        Graph->>Graph: Đọc live_case_evidence.json (fallback search_network_events)
        Graph->>Skills: analyze_network.py (Entropy/IQR/Beaconing)
    end

    Graph->>Graph: correlation_node (GUID lineage + auth chains + scan patterns; needs_pivot=False)
    Graph->>LLM: [Touchpoint 3] generate_ai_analysis() (tóm tắt findings + gaps)
    LLM-->>Graph: Markdown AI Executive Assessment & SOP
    Graph-->>Analyst: IR_REPORT_<IOC>.md + .html + Debug Traces (REQUIRES_REVIEW / INCONCLUSIVE)
```

---

## 3. Phân tích Chi tiết Từng Chặng Trong Chuỗi End-to-End

| Bước | Thành phần chịu trách nhiệm | Input | Output | Data Format | Protocol / API | Source / Config liên quan | Bằng chứng xác minh | Giới hạn / Điểm chưa rõ |
|---|---|---|---|---|---|---|---|---|
| **1. Attack / Test Activity** | Kali Linux (`10.10.50.25`), hoặc Windows bị xâm nhập (`10.10.10.11`) | Tác vụ phishing HTA, recon Nmap/PS/cURL, `netsh portproxy`, SSH Hydra brute-force | Gói tin mạng, syscalls tạo process/socket, phiên đăng nhập | TCP/UDP/HTTP/SSH/SMTP/IMAP | L3/L4/L7 trên VMware VMnet1-5 | [PHAN-TICH-BA-KICH-BAN.md](file:///d:/D/TLCN/soc-home-lab/docker/analysis/scenarios-2026-11-13/PHAN-TICH-BA-KICH-BAN.md) | `[DOCUMENTED]` qua ảnh & mô tả kịch bản | Trạng thái VM runtime `[NOT VERIFIED]`; không chạy tấn công trong audit |
| **2. Firewall / Sensor / Endpoint** | pfSense (`10.10.40.13`), Ubuntu Sensor (`10.10.40.12`), Windows (`windows01`), Linux App (`app`) | Traffic qua router/FW và hành vi trên OS | Sự kiện nhân hệ điều hành, gói tin bị chặn/chuyển tiếp, NSM inspection | Kernel netfilter, ETW/Sysmon, Auditd, libpcap/NFQUEUE | Inline NFQUEUE (Suricata), AF_PACKET/workers (Zeek), ETW | [local.zeek](file:///d:/D/TLCN/soc-home-lab/docker/config/network/local.zeek), [agent.conf](file:///d:/D/TLCN/soc-home-lab/docker/config/network/agent.conf) | `[DOCUMENTED]` (VM config), `[VERIFIED]` có dữ liệu cũ trong Indexer | `nftables` thiếu subnet `10.10.50.0/24`; Windows thiếu Sysmon EID 11; 4 VM đang offline |
| **3. Log Generation** | Syslogd (pfSense), Suricata, Zeek, Sysmon/WinEvent, Auditd/Nginx/Postfix/Dovecot | Sự kiện từ bước 2 | File log cục bộ / dòng syslog | Syslog (`filterlog`), JSON (`eve.json`, Zeek `*.log`), Windows EventChannel XML, Linux text/syslog | Local Disk I/O / Windows Event Log | [agent.conf](file:///d:/D/TLCN/soc-home-lab/docker/config/network/agent.conf#L3-L10) | `[VERIFIED]` qua `location` buckets trong `wazuh-archives-*` | Một số `eve.json` chụp lại chỉ có `event_type=stats`; luồng `10.10.40.0/24` né Sensor |
| **4. Wazuh Collection** | Wazuh Agent (`003`,`004`,`005`) -> `wazuh-remoted` (`docker-wazuh.manager-1`) | Log cục bộ / syslog stream | Event buffer đưa vào `wazuh-analysisd` | Wazuh OSSEC encrypted agent protocol / RFC syslog | TCP `1514` (agent), UDP `514` (pfSense syslog, `allowed-ips`) | [wazuh_manager.conf](file:///d:/D/TLCN/soc-home-lab/docker/config/wazuh_cluster/wazuh_manager.conf#L27-L39), [docker-compose.yml](file:///d:/D/TLCN/soc-home-lab/docker/docker-compose.yml#L17-L19) | `[VERIFIED]` port & `wazuh-remoted` running; `[VERIFIED]` 4 agent hiện offline | Docker NAT khiến syslog từ host/ngoài xuất hiện dưới IP `172.18.0.1` (`1,814` alerts / `2,256` archives) |
| **5. Decoder & Detection Rules** | `wazuh-analysisd` với default decoders + `soc_mail_decoders.xml` + `incident_response_rules.xml` | Event thô từ `remoted` | Event đã decode (`data.*`); ghi `archives.json` (mọi event) & `alerts.json` (`rule.level >= 3`) | JSON lines (`alerts.json`, `archives.json`) | In-process daemon + Local Disk (`/var/ossec/logs/`) | [wazuh_local_rules.xml](file:///d:/D/TLCN/soc-home-lab/docker/wazuh_local_rules.xml), [wazuh_manager.conf](file:///d:/D/TLCN/soc-home-lab/docker/config/wazuh_cluster/wazuh_manager.conf#L5-L19,L257-L270) | `[VERIFIED]` 66 custom rules & `logall_json=yes` | Rule `100310–100313` đọc `id.orig_h`/`id.resp_p` (trước khi pipeline đổi sang `zeek_id`), hoạt động đúng ở tầng manager trước Indexer |
| **6. Alerts / Archives -> Indexer** | Filebeat (trong `wazuh.manager`) + `logs.bootstrap` pipelines | `alerts.json`, `archives.json` | Index `wazuh-alerts-4.x-*` (`8,104` docs) & `wazuh-archives-4.x-*` (`443,490` docs) dưới alias `logs-all` | JSON + ECS-like normalized fields (`soc_time`, `source.ip`, `data.zeek_id`, `soc_mail.*`) | HTTPS REST (`POST _bulk`) với mTLS (`/etc/ssl/{root-ca,filebeat}.pem`) tới `wazuh.indexer:9200` | `/etc/filebeat/filebeat.yml`, [enable-archives.sh](file:///d:/D/TLCN/soc-home-lab/docker/config/logs/enable-archives.sh), [bootstrap.py](file:///d:/D/TLCN/soc-home-lab/docker/config/logs/bootstrap.py) | `[VERIFIED]` `docs.count`, pipelines & `logs-all` trong OpenSearch | Không có ISM retention policy (`total_policies: 0`); cảnh báo lịch sử còn chứa dữ liệu `soc-replay/` |
| **7. SOC Agent Trigger & Wazuh Query** | `soc-agent-server` (`run_server.py`), `main.py`, hoặc `wazuh_alert_listener.py`; `WazuhLiveClient` | IOC / `target_timestamp` / `case_data` từ Studio UI (:2024), CLI, hoặc polling 30s | `live_case_evidence.json` (đã normalize & deduplicate kèm `_evidence.{index,id}`) | JSON (OpenSearch Scroll DSL request & hits response) | HTTPS REST `POST /{index_pattern}/_search?scroll=1m` + Basic Auth tới `https://wazuh.indexer:9200` | [wazuh_api_client.py](file:///d:/D/TLCN/soc-agent/orchestrator/wazuh_api_client.py), [evidence.py](file:///d:/D/TLCN/soc-agent/orchestrator/evidence.py) | `[VERIFIED]` kết nối HTTPS 200 từ `soc-agent-server` tới Indexer & Manager | `WazuhLiveClient` lọc theo `timestamp` chứ không phải `soc_time`; Manager API `:55000` chỉ dùng để check auth; `dsl_builder.py` chưa nối dây |
| **8. Deterministic Skills & Evidence Engine** | `evidence.py`, `nodes.py`, `adapters.py`, `skills/*` | `live_case_evidence.json` + JSON tạm (`live_wazuh_sysmon.json`, `live_wazuh_network.json`) | `evidence_assessment.json`, `log_collector_result.json`, `network_analyzer_result.json`, `pivot_manifest.json` | JSON chuẩn hóa trên `output_dir` + tóm tắt trong `CaseState` | Python in-process calls + `subprocess.Popen` (stdio/file JSON) | [nodes.py](file:///d:/D/TLCN/soc-agent/orchestrator/nodes.py), [adapters.py](file:///d:/D/TLCN/soc-agent/orchestrator/adapters.py), [evidence.py](file:///d:/D/TLCN/soc-agent/orchestrator/evidence.py) | `[VERIFIED]` qua đọc toàn bộ source code | `subprocess.Popen` không đặt timeout; `correlation_node` bỏ qua `pivot_recon` trong mọi mode Wazuh |
| **9. LLM Processing** | `LLMBrain(ChatOpenAI)` (`orchestrator/llm.py`) | Tóm tắt signatures, `step_evidence`, `evidence_assessment.findings` (max 48) và `telemetry_gaps` | Giả thuyết JSON (Touchpoint 1), Phán quyết Re-Triage JSON qua `code_sanity_guardrail` (Touchpoint 2), Báo cáo Markdown (Touchpoint 3) | OpenAI-compatible Chat Completions JSON over HTTPS | HTTPS `POST` tới `DEEPSEEK_BASE_URL` (`https://api.deepseek.com`), model `deepseek-chat`, `timeout=90s` | [llm.py](file:///d:/D/TLCN/soc-agent/orchestrator/llm.py), [analyst_debugger.py](file:///d:/D/TLCN/soc-agent/orchestrator/analyst_debugger.py), Doppler env | `[VERIFIED]` code & env `<SET>` trong container | Gọi API thực tế tới DeepSeek chưa test live (`[NOT VERIFIED]` trong audit read-only); nếu dùng `OPENAI_API_KEY` sẽ vướng bug `base_url` |
| **10. Investigation Results -> Analyst** | `_report_live_case()` / `report_node()`, `html_report.py`, `AnalystDebugger` | `CaseState` hoàn chỉnh + Markdown AI review | `IR_REPORT_<IOC>.md`, `.html`, `html_report_context.json`, `ANALYST_EXECUTION_TRACE.md`, `soc_analyst_debug_trace.json`, `EXECUTION_ARCHITECTURE_AUDIT.md`, `llm_triage_trace.json` | Markdown, HTML/SVG offline, JSON, LangSmith Run Tree | Local Disk (`./reports/`) + HTTP/SSE (`127.0.0.1:2024`) tới LangGraph Studio | [nodes.py](file:///d:/D/TLCN/soc-agent/orchestrator/nodes.py#L1332-L1391), [html_report.py](file:///d:/D/TLCN/soc-agent/orchestrator/html_report.py), [run_server.py](file:///d:/D/TLCN/soc-agent/run_server.py) | `[VERIFIED]` endpoints `/ok`, `/info`, `/assistants/search` hoạt động trên `:2024` | Không có checkpointer bền vững ngoài in-memory thread store khi server chạy `langgraph dev` |
