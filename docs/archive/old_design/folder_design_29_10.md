# Bản Thiết Kế Cấu Trúc Thư Mục & Bản Đồ Kiến Trúc Codebase (SOC Agent)

- **Ngày ghi nhận**: 29/10/2026
- **Dự án**: SOC Incident Response Multi-Agent Orchestrator (`soc-agent`)
- **Phương pháp khảo sát**: Phân tích tĩnh cú pháp AST (Static AST Scanner) & Kiểm tra cấu trúc thực tế

---

## 1. Tổng Quan Kiến Trúc & Số Liệu Tổng Thể

- **Tổng số tệp Python**: 38 tệp
- **Tổng số dòng code (LOC)**: 6.337 dòng
- **Framework điều phối chính**: LangGraph StateGraph (Adaptive Tiered Architecture)
- **Mô hình suy luận (LLM)**: DeepSeek Chat (qua OpenAI-compatible client)
- **Quản lý cấu hình & Secrets**: Doppler CLI
- **Giao diện trực quan**: LangGraph Studio (Port 2024)
- **Hệ thống kiểm thử**: 34 unit & integration test cases (`pytest`)

---

## 2. Sơ Đồ Luồng Hoạt Động (Architecture Flowchart)

```mermaid
flowchart TD
    START([Bắt đầu: Target IOC / Alert]) --> Triage["Phase 0: Triage Node<br/>(Phân loại mức độ, thời gian, RFC1918)"]
    
    Triage -->|Tier 1: Fast-Path<br/>0 token LLM, &lt;1s| FastPath["Fast-Path Node<br/>Đóng ticket ngay"]
    FastPath --> END1([Kết thúc: Đóng Ticket])
    
    Triage -->|Tier 2: Single-Domain| DomainRouter{Chỉ định miền}
    DomainRouter -->|Chỉ Host| HostNode["Phase 2a: Host Node<br/>(Sysmon / EVTX)"]
    DomainRouter -->|Chỉ Network| NetNode["Phase 2b: Network Node<br/>(Zeek / Suricata)"]
    
    Triage -->|Tier 3: Full-IR<br/>Đa nguồn nguy cơ cao| Fork[Kích hoạt song song]
    Fork --> ReconNode["Phase 1: Recon Node<br/>(OSINT Threat Intel)"]
    Fork --> HostNode
    Fork --> NetNode
    
    ReconNode --> CorrNode["Phase 3: Correlation Node<br/>(Đối soát chéo, tính điểm độ tin cậy)"]
    HostNode --> CorrNode
    NetNode --> CorrNode
    
    CorrNode --> PivotRouter{Cần Pivot &amp;<br/>Lặp &lt; 1?}
    PivotRouter -->|Có IOC mới| PivotNode["Phase 4: Pivot Recon Node<br/>(Đào sâu IOC phụ)"]
    PivotNode --> ReportNode["Phase 5: Reporting Node<br/>(DeepSeek LLM Tổng hợp Báo cáo)"]
    PivotRouter -->|Không| ReportNode
    
    ReportNode --> END2([Kết thúc: Báo cáo IR Markdown])

    %% Benchmark Graph riêng biệt
    subgraph Sandbox [Đồ thị Benchmark Độc Lập]
        B_START([Start Benchmark]) --> BenchNode["Benchmark Runner Node<br/>(Đánh giá từng skill trên data/logs_json/)"]
        BenchNode --> B_END([Xuất BENCHMARK_SCORECARD.md])
    end
```

---

## 3. Hợp Đồng Dữ Liệu Cốt Lõi & Điểm Khởi Chạy

- **Hợp đồng dữ liệu trung tâm**: `CaseState` tại [`orchestrator/state.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/state.py) (kế thừa `TypedDict`), lưu trữ toàn bộ trạng thái tiến trình: `ioc`, `mode`, `investigation_tier`, `triage_context`, `initial_recon`, `host_evidence`, `network_evidence`, `correlation_results`, `pivot_manifest`, `attack_timeline`, `verification_chain`.
- **Điểm khởi chạy (Entry Points)**:
  - CLI Runner: [`main.py`](file:///c:/Users/mcbao/Desktop/soc-agent/main.py)
  - Studio Server: [`run_server.py`](file:///c:/Users/mcbao/Desktop/soc-agent/run_server.py)
  - Đồ thị điều phối: [`orchestrator/graph.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/graph.py)
  - Runner Benchmark: [`orchestrator/benchmark_runner.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/benchmark_runner.py)

---

## 4. Danh Mục Chi Tiết Toàn Bộ Tệp Tin & Chú Thích Mục Đích

### 4.1. Thư mục gốc (`/`): Cấu hình & Khởi chạy

| Tệp tin | Mục đích kỹ thuật |
| :--- | :--- |
| [`.env.example`](file:///c:/Users/mcbao/Desktop/soc-agent/.env.example) | File mẫu khai báo các biến môi trường cấu hình (Doppler token, LangSmith, API keys). |
| [`.gitignore`](file:///c:/Users/mcbao/Desktop/soc-agent/.gitignore) | Khai báo các tệp và thư mục bị bỏ qua không lưu trữ vào Git (môi trường ảo, cache, báo cáo tạm). |
| [`.dockerignore`](file:///c:/Users/mcbao/Desktop/soc-agent/.dockerignore) | Quy tắc loại trừ tệp và thư mục khi đóng gói Docker container image. |
| [`Dockerfile`](file:///c:/Users/mcbao/Desktop/soc-agent/Dockerfile) | Đặc tả môi trường container hóa (Python 3.9, LangGraph API server, dependencies). |
| [`docker-compose.yml`](file:///c:/Users/mcbao/Desktop/soc-agent/docker-compose.yml) | Cấu hình triển khai đa container cho SOC Studio Server (cổng 2024) và SOC CLI runner. |
| [`config.json`](file:///c:/Users/mcbao/Desktop/soc-agent/config.json) | Cấu hình tham số mặc định của hệ thống: đường dẫn dataset BOTSv1, ngưỡng chấm điểm, thời gian timeout. |
| [`langgraph.json`](file:///c:/Users/mcbao/Desktop/soc-agent/langgraph.json) | File cấu hình LangGraph CLI/Studio chỉ định nạp 2 đồ thị `investigation_graph` và `benchmark_graph`. |
| [`requirements.txt`](file:///c:/Users/mcbao/Desktop/soc-agent/requirements.txt) | Danh sách các thư viện Python phụ thuộc cần cài đặt. |
| [`main.py`](file:///c:/Users/mcbao/Desktop/soc-agent/main.py) | **Entry Point CLI chính**: Nhận tham số `--ioc`, `--mode`, nạp cấu hình và kích hoạt điều tra. |
| [`run_server.py`](file:///c:/Users/mcbao/Desktop/soc-agent/run_server.py) | **Entry Point Server**: Khởi động LangGraph Studio dev server trên cổng cục bộ `http://127.0.0.1:2024`. |
| [`README.md`](file:///c:/Users/mcbao/Desktop/soc-agent/README.md) | Tài liệu hướng dẫn sử dụng, tích hợp Doppler, chạy Docker, chạy CLI và LangGraph Studio. |
| [`fix_now.png`](file:///c:/Users/mcbao/Desktop/soc-agent/fix_now.png) | Ảnh chụp màn hình hỗ trợ kiểm tra và đối soát giao diện đồ thị điều tra. |

---

### 4.2. Module Điều phối trung tâm (`orchestrator/`)

| Tệp tin | Mục đích kỹ thuật |
| :--- | :--- |
| [`orchestrator/__init__.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/__init__.py) | Khởi tạo module `orchestrator` thành Python package. |
| [`orchestrator/state.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/state.py) | Định nghĩa cấu trúc trạng thái trung tâm `CaseState` (`TypedDict`) cho toàn bộ quy trình điều tra. |
| [`orchestrator/graph.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/graph.py) | Xây dựng đồ thị LangGraph StateGraph, định nghĩa các router phân luồng và biên dịch đồ thị. |
| [`orchestrator/nodes.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/nodes.py) | Mã nguồn thực thi 8 node điều tra và 1 node benchmark. |
| [`orchestrator/adapters.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/adapters.py) | Lớp Adapter cầu nối cách ly, gọi các skill độc lập qua subprocess hoặc hàm trực tiếp. |
| [`orchestrator/llm.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/llm.py) | Quản lý kết nối LLM DeepSeek, sinh phân tích nguyên nhân gốc và báo cáo Incident Response. |
| [`orchestrator/telemetry_engine.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/telemetry_engine.py) | Động cơ đọc, lọc và xử lý dữ liệu viễn trắc (telemetry), trích xuất thực thể và chuẩn hóa thời gian. |
| [`orchestrator/playbook_engine.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/playbook_engine.py) | Động cơ nạp và ánh xạ kịch bản phản ứng sự cố (Playbooks) từ YAML theo Tactic/Technique MITRE. |
| [`orchestrator/mitre_provider.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/mitre_provider.py) | Module tra cứu danh mục kỹ thuật và chiến thuật MITRE ATT&CK Enterprise từ JSON STIX. |
| [`orchestrator/wazuh_api_client.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/wazuh_api_client.py) | Client giao tiếp REST API và OpenSearch Indexer của Wazuh SIEM cho chế độ `wazuh_live`. |
| [`orchestrator/wazuh_query_generator.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/wazuh_query_generator.py) | Module tự động sinh câu truy vấn OpenSearch DSL cho Wazuh theo trường dữ liệu và mốc thời gian. |
| [`orchestrator/benchmark_runner.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/benchmark_runner.py) | Trình chạy đánh giá độc lập tốc độ và độ chính xác của các skill trên tập log chuẩn hóa `data/logs_json/`. |
| [`orchestrator/observability.py`](file:///c:/Users/mcbao/Desktop/soc-agent/orchestrator/observability.py) | Tiện ích hỗ trợ cấu hình LangSmith tracing và ghi log quan sát hoạt động của Agent. |

---

### 4.3. Kỹ năng chuyên môn độc lập (`skills/`)

#### 4.3.1. Kỹ năng chung
- [`skills/__init__.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/__init__.py): Đánh dấu thư mục kỹ năng là Python package.

#### 4.3.2. Alert Triage (`skills/alert-triage/`)
- [`skills/alert-triage/SKILL.md`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/alert-triage/SKILL.md): Đặc tả kỹ thuật phân loại và định tuyến cảnh báo ban đầu.
- [`skills/alert-triage/triage_alerts.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/alert-triage/triage_alerts.py): Phân loại mức độ nghiêm trọng, xác định vai trò máy tấn công/nạn nhân theo chuẩn RFC1918 và mốc thời gian sự cố từ log IDS/Suricata.

#### 4.3.3. Correlation Analyzer (`skills/correlation-analyzer/`)
- [`skills/correlation-analyzer/SKILL.md`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/correlation-analyzer/SKILL.md): Đặc tả kỹ thuật đối soát tương quan chéo đa nguồn (Cross-Telemetry Correlation).
- [`skills/correlation-analyzer/correlation_analyzer.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/correlation-analyzer/correlation_analyzer.py): Xâu chuỗi bằng chứng giữa Host và Network, tính toán điểm tin cậy (Confidence Score) và trích xuất IOC phục vụ Pivot điều tra mở rộng.

#### 4.3.4. Log Collector (`skills/log-collector/`)
- [`skills/log-collector/SKILL.md`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/log-collector/SKILL.md): Đặc tả kỹ thuật thu thập viễn trắc máy trạm (Host Telemetry).
- [`skills/log-collector/collect_logs.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/log-collector/collect_logs.py): Trích xuất sự kiện tiến trình khả nghi từ Sysmon/Windows EVTX/Linux auth, tự động giải mã Base64 PowerShell và phát hiện dấu hiệu Persistence/Injection.

#### 4.3.5. Network Analyzer (`skills/network-analyzer/`)
- [`skills/network-analyzer/SKILL.md`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/network-analyzer/SKILL.md): Đặc tả kỹ thuật phân tích viễn trắc mạng (Network Telemetry).
- [`skills/network-analyzer/analyze_network.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/network-analyzer/analyze_network.py): Phân tích luồng mạng, tính toán Shannon Entropy tên miền phát hiện DGA, nhận diện C2 Beaconing và lọc dữ liệu HTTP/DNS.

#### 4.3.6. Recon Analyzer (`skills/recon-analyzer/`)
- [`skills/recon-analyzer/SKILL.md`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/recon-analyzer/SKILL.md): Đặc tả kỹ thuật trinh sát tình báo mối đe dọa (Threat Recon OSINT).
- [`skills/recon-analyzer/extract_iocs.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/recon-analyzer/extract_iocs.py): Bóc tách và phân loại định dạng các thực thể IOC (Public IP, Domain FQDN, File Hash) từ văn bản thô.
- [`skills/recon-analyzer/analyze_recon.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/recon-analyzer/analyze_recon.py): Tra cứu danh tiếng IOC từ các nguồn Threat Intel trực tuyến (VirusTotal, AbuseIPDB).

#### 4.3.7. Telemetry Normalizer (`skills/telemetry_normalizer/`)
- [`skills/telemetry_normalizer/__init__.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/telemetry_normalizer/__init__.py): Đánh dấu package.
- [`skills/telemetry_normalizer/SKILL.md`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/telemetry_normalizer/SKILL.md): Đặc tả cấu trúc JSON chuẩn hóa chung.
- [`skills/telemetry_normalizer/normalize_telemetry.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/telemetry_normalizer/normalize_telemetry.py): Chuyển đổi các định dạng log không đồng nhất (pfSense syslog, Linux SSH auth, Zeek TSV) về định dạng JSON chuẩn.

#### 4.3.8. Wazuh Query Generator (`skills/wazuh-query-generator/`)
- [`skills/wazuh-query-generator/SKILL.md`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/wazuh-query-generator/SKILL.md): Đặc tả kỹ năng sinh truy vấn cho Wazuh SIEM.
- [`skills/wazuh-query-generator/resources/schema_dictionary.json`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/wazuh-query-generator/resources/schema_dictionary.json): Từ điển ánh xạ trường dữ liệu giữa chuẩn chung và schema thực tế của Wazuh / OpenSearch.
- [`skills/wazuh-query-generator/scripts/__init__.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/wazuh-query-generator/scripts/__init__.py): Đánh dấu package scripts.
- [`skills/wazuh-query-generator/scripts/dsl_builder.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/wazuh-query-generator/scripts/dsl_builder.py): Xây dựng truy vấn OpenSearch Query DSL (bool, must, range, wildcard).
- [`skills/wazuh-query-generator/scripts/time_window.py`](file:///c:/Users/mcbao/Desktop/soc-agent/skills/wazuh-query-generator/scripts/time_window.py): Tiện ích tính toán khoảng thời gian theo chuẩn ISO 8601 phục vụ lọc log trong Wazuh.

---

### 4.4. Kiểm thử tự động (`tests/`)

| Tệp tin | Mục đích kỹ thuật |
| :--- | :--- |
| [`tests/test_adaptive_graph.py`](file:///c:/Users/mcbao/Desktop/soc-agent/tests/test_adaptive_graph.py) | Unit test kiểm thử định tuyến thích ứng (Tier 1 Fast-Path, Tier 2 Single-Domain, Tier 3 Full-IR) và nạp MITRE Playbook. |
| [`tests/test_benchmark_runner.py`](file:///c:/Users/mcbao/Desktop/soc-agent/tests/test_benchmark_runner.py) | Unit test kiểm thử bộ máy chạy benchmark đánh giá kỹ năng trên log chuẩn hóa. |
| [`tests/test_correlation_wazuh.py`](file:///c:/Users/mcbao/Desktop/soc-agent/tests/test_correlation_wazuh.py) | Unit test kiểm thử logic tương quan đa nguồn, luật chấm điểm và giải quyết vai trò IP RFC1918. |
| [`tests/test_log_collector.py`](file:///c:/Users/mcbao/Desktop/soc-agent/tests/test_log_collector.py) | Unit test kiểm thử bóc tách log Sysmon, giải mã Base64 PowerShell và nhận diện tiến trình độc hại. |
| [`tests/test_network_analyzer.py`](file:///c:/Users/mcbao/Desktop/soc-agent/tests/test_network_analyzer.py) | Unit test kiểm thử các hàm toán học (entropy, symbol density) và phân tích luồng mạng pfSense/Zeek. |
| [`tests/test_phase2_e2e.py`](file:///c:/Users/mcbao/Desktop/soc-agent/tests/test_phase2_e2e.py) | Test tích hợp End-to-End (E2E) toàn bộ pipeline điều tra từ Triage đến Báo cáo trong môi trường giả lập cô lập. |
| [`tests/test_studio_routing.py`](file:///c:/Users/mcbao/Desktop/soc-agent/tests/test_studio_routing.py) | Unit test kiểm thử tính năng định tuyến cho 3 chế độ tương tác trên LangGraph Studio. |
| [`tests/test_telemetry_engine.py`](file:///c:/Users/mcbao/Desktop/soc-agent/tests/test_telemetry_engine.py) | Unit test kiểm thử bộ máy xử lý telemetry, trích xuất thực thể và lọc mốc thời gian. |
| [`tests/test_telemetry_normalizer.py`](file:///c:/Users/mcbao/Desktop/soc-agent/tests/test_telemetry_normalizer.py) | Unit test kiểm thử chuyển đổi định dạng log pfSense và Linux SSH về chuẩn JSON. |
| [`tests/test_wazuh_api_client.py`](file:///c:/Users/mcbao/Desktop/soc-agent/tests/test_wazuh_api_client.py) | Unit test kiểm thử client kết nối Wazuh API, xử lý xác thực và mock response. |

---

### 4.5. Tài nguyên tri thức an ninh (`resources/`)

#### 4.5.1. Dữ liệu MITRE ATT&CK (`resources/mitre/`)
- [`resources/mitre/enterprise-attack.json`](file:///c:/Users/mcbao/Desktop/soc-agent/resources/mitre/enterprise-attack.json): Cơ sở tri thức MITRE ATT&CK Enterprise STIX 2.1 đầy đủ.
- [`resources/mitre/mitre_enterprise_compact.json`](file:///c:/Users/mcbao/Desktop/soc-agent/resources/mitre/mitre_enterprise_compact.json): Bản rút gọn tối ưu dung lượng chứa mã kỹ thuật, chiến thuật và tên kỹ thuật.
- [`resources/mitre/mitre_enterprise_full.json`](file:///c:/Users/mcbao/Desktop/soc-agent/resources/mitre/mitre_enterprise_full.json): Bản chi tiết trung gian chứa đầy đủ mô tả, biện pháp giảm thiểu và phát hiện.

#### 4.5.2. Kịch bản phản ứng sự cố (`resources/playbooks/` - 33 tệp YAML)
Chứa các quy trình điều tra chuẩn hóa theo từng kỹ thuật và chiến thuật MITRE:
- **19 Playbook kỹ thuật cụ thể**: `pb_t1003_lsass_dump.yaml`, `pb_t1021_rdp.yaml`, `pb_t1021_smb_shares.yaml`, `pb_t1027_obfuscation.yaml`, `pb_t1046_network_service_discovery.yaml`, `pb_t1047_wmi.yaml`, `pb_t1053_scheduled_task.yaml`, `pb_t1055_process_injection.yaml`, `pb_t1059_cmd.yaml`, `pb_t1059_powershell.yaml`, `pb_t1071_web_c2.yaml`, `pb_t1082_system_info_discovery.yaml`, `pb_t1105_ingress_tool_transfer.yaml`, `pb_t1110_bruteforce.yaml`, `pb_t1136_create_account.yaml`, `pb_t1190_exploit_public_app.yaml`, `pb_t1486_ransomware.yaml`, `pb_t1490_inhibit_recovery.yaml`, `pb_t1505_webshell.yaml`, `pb_t1547_registry_persistence.yaml`, `pb_t1562_impair_defenses.yaml`, `pb_t1595_portscan.yaml`.
- **14 Playbook chiến thuật bao quát**: `pb_tactic_collection.yaml`, `pb_tactic_command_and_control.yaml`, `pb_tactic_credential_access.yaml`, `pb_tactic_defense_evasion.yaml`, `pb_tactic_discovery.yaml`, `pb_tactic_execution.yaml`, `pb_tactic_exfiltration.yaml`, `pb_tactic_impact.yaml`, `pb_tactic_initial_access.yaml`, `pb_tactic_lateral_movement.yaml`, `pb_tactic_persistence.yaml`, `pb_tactic_privilege_escalation.yaml`, `pb_tactic_reconnaissance.yaml`, `pb_tactic_resource_development.yaml`, và `pb_tactic_default.yaml`.

---

### 4.6. Dữ liệu viễn trắc mẫu (`data/`)

- **Dữ liệu kịch bản BOTSv1**:
  - `alerts_trigger_botsv1.json`: Log cảnh báo IDS Suricata đầu vào.
  - `network_streams_botsv1.json`: Log luồng mạng chi tiết.
  - `sysmon_logs_botsv1.json`: Log máy trạm Sysmon tương ứng.
- **Dữ liệu chuẩn hóa Benchmark (`data/logs_json/`)**:
  - `linux_auth_standard.json`: Log xác thực SSH máy chủ Linux.
  - `mordor_sysmon_standard.json`: Log tấn công APT Sysmon từ dự án Mordor.
  - `pfsense_standard.json`: Log tường lửa pfSense (Pass/Drop).
  - `suricata_alerts_standard.json`: Cảnh báo IDS Suricata chuẩn hóa.
  - `windows_evtx_standard.json`: Log sự kiện Windows EVTX chuẩn hóa.
  - `zeek_flows_standard.json`: Log kết nối mạng Zeek CTU-13.
- **Kho log mẫu thô đa nguồn (`data/logs_example/`)**:
  - `01_host_telemetry/`: Log Apache, SSH Linux và các mẫu file Windows EVTX theo từng chiến thuật MITRE.
  - `02_network_telemetry/`: Log thô pfSense, Suricata EVE JSON và Zeek log (`conn.log`, `dns.log`, `http.log`, `ssl.log`).
  - `03_detection_rules/`: 15 tệp luật XML của Wazuh Ruleset.

---

### 4.7. Kịch bản bổ trợ (`scripts/`)

- [`scripts/download_telemetry_dataset.py`](file:///c:/Users/mcbao/Desktop/soc-agent/scripts/download_telemetry_dataset.py): Tự động tải xuống các bộ dữ liệu telemetry lớn từ kho mã nguồn mở (Mordor, EVTX-Attack-Samples).

---

### 4.8. Tài liệu kỹ thuật dự án (`docs/`)

- [`docs/README.md`](file:///c:/Users/mcbao/Desktop/soc-agent/docs/README.md): Hướng dẫn điều hướng danh mục tài liệu.
- **Kiến trúc hệ thống (`docs/architecture/`)**:
  - [`agent-workflow.md`](file:///c:/Users/mcbao/Desktop/soc-agent/docs/architecture/agent-workflow.md): Luồng hoạt động và tương tác giữa các node.
  - [`CODEBASE_SKILLS_ASSESSMENT_AND_WAZUH_COMPATIBILITY.md`](file:///c:/Users/mcbao/Desktop/soc-agent/docs/architecture/CODEBASE_SKILLS_ASSESSMENT_AND_WAZUH_COMPATIBILITY.md): Báo cáo đánh giá tương thích giữa các skill và Wazuh SIEM.
  - [`DE_XUAT_KIEN_TRUC_ADAPTIVE_STATEGRAPH_VA_WAZUH_QUERY_SKILL.md`](file:///c:/Users/mcbao/Desktop/soc-agent/docs/architecture/DE_XUAT_KIEN_TRUC_ADAPTIVE_STATEGRAPH_VA_WAZUH_QUERY_SKILL.md): Đề xuất thiết kế đồ thị thích ứng 3 tầng và kỹ năng sinh truy vấn Wazuh.
  - [`SOC_AGENT_ADAPTIVE_ARCHITECTURE_GUIDE.md`](file:///c:/Users/mcbao/Desktop/soc-agent/docs/architecture/SOC_AGENT_ADAPTIVE_ARCHITECTURE_GUIDE.md): Cẩm nang hướng dẫn chi tiết kiến trúc điều tra thích ứng.
- **Kế hoạch triển khai (`docs/plans/`)**:
  - `KE_HOACH_CHI_TIET.md`, `KE_HOACH_LANGSMITH_VA_STUDIO_3MODE.md`, `PLAN_LANGGRAPH_MIGRATION.md`, `PLAN_TELEMETRY_STANDARDIZATION_AND_INGESTION.md`.
- **Báo cáo tiến độ & Luận văn (`docs/reports/`, `docs/thesis_office/`, `docs/references/`)**:
  - `TELEMETRY_DATASETS.md`: Tổng hợp các nguồn dataset viễn trắc đã tích hợp.
  - `BAO_CAO_TIEN_DO_27_10.md`, `GIAIDOAN1_REPORT.md`, `GIAIDOAN2_REPORT.md`: Báo cáo kết quả theo từng mốc thời gian.
  - `Baocaotiendo1.docx`, `tai_lieu_chi_tiet.docx`: Các bản tài liệu Word phục vụ đồ án tốt nghiệp.
- **Tài liệu lưu trữ cũ (`docs/archive/`)**:
  - `legacy_pi/` và `old_design/`: Bản thiết kế nguyên mẫu ban đầu trước khi di trú lên StateGraph.

---

### 4.9. Báo cáo kết quả đầu ra & Nhật ký (`reports/` & `logs/`)

- [`reports/BENCHMARK_SCORECARD.md`](file:///c:/Users/mcbao/Desktop/soc-agent/reports/BENCHMARK_SCORECARD.md): Bảng điểm đánh giá tốc độ xử lý và độ chính xác của các skill trên log chuẩn hóa.
- [`reports/BAO_CAO_IR.md`](file:///c:/Users/mcbao/Desktop/soc-agent/reports/BAO_CAO_IR.md), [`reports/IR_REPORT_40.80.148.42.md`](file:///c:/Users/mcbao/Desktop/soc-agent/reports/IR_REPORT_40.80.148.42.md), [`reports/IR_REPORT_192.168.1.100.md`](file:///c:/Users/mcbao/Desktop/soc-agent/reports/IR_REPORT_192.168.1.100.md): Báo cáo điều tra sự cố toàn diện sinh ra bởi hệ thống.
- `reports/*.json`: Kết quả trích xuất và điều tra trung gian (`triage_context.json`, `recon_result.json`, `network_analyzer_result.json`, `log_collector_result.json`, `pivot_manifest.json`, `pivot_summary.json` và các pivot IOC log).
- [`logs/langsmith_logs.txt`](file:///c:/Users/mcbao/Desktop/soc-agent/logs/langsmith_logs.txt): Nhật ký ghi nhận kết nối và tracing của LangSmith.
