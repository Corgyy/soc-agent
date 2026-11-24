# 03 — Luồng Xử lý & Điều tra của SOC Agent (Investigation Workflow)

> **Phân loại tài liệu:** Technical System Audit (Read-Only)  
> **Căn cứ mã nguồn:** [orchestrator/graph.py](file:///d:/D/TLCN/soc-agent/orchestrator/graph.py), [orchestrator/nodes.py](file:///d:/D/TLCN/soc-agent/orchestrator/nodes.py), [orchestrator/evidence.py](file:///d:/D/TLCN/soc-agent/orchestrator/evidence.py), [orchestrator/llm.py](file:///d:/D/TLCN/soc-agent/orchestrator/llm.py), [orchestrator/playbook_engine.py](file:///d:/D/TLCN/soc-agent/orchestrator/playbook_engine.py).

---

## 1. Sơ đồ StateGraph Thực tế trong Source Code

Đồ thị `investigation_orchestrator` được biên dịch tại [create_investigation_graph()](file:///d:/D/TLCN/soc-agent/orchestrator/graph.py#L98-L175) gồm **10 node**, **3 điểm rẽ nhánh có điều kiện** và **1 cặp fan-out/fan-in song song**:

```mermaid
flowchart TD
    START(["START (CaseState Input)"]) --> triage["triage\n(triage_node - Phase 0)"]

    triage -->|"route_after_triage"| R1{"Điều kiện phân tầng"}
    R1 -->|"INFORMATIONAL_ONLY hoặc\nfast_path không có endpoint"| fast_path["fast_path\n(fast_path_node - 0 Token)"]
    R1 -->|"Playbook có investigation_chain"| step_exec["step_executor\n(step_executor_node - OODA Loop)"]
    R1 -->|"Endpoint alert không có chain\nhoặc fallback full_ir"| recon["recon\n(recon_node - Phase 1 OSINT)"]

    fast_path --> END1(["END (closed_noise)"])

    step_exec -->|"re_triage_router\n(LLM Touchpoint 2 + Guardrail)"| R2{"Phán quyết Re-Triage"}
    R2 -->|"BENIGN / CLOSE_FALSE_POSITIVE"| close_benign["close_benign\n(close_benign_node)"]
    R2 -->|"INCONCLUSIVE & step < chain & step < budget(4)"| step_exec
    R2 -->|"CONFIRMED_MALICIOUS / ESCALATE_FULL_IR\nhoặc hết step ở tier full_ir/single_domain"| recon
    R2 -->|"Hết step & không escalate"| reporting

    close_benign --> END2(["END (closed_false_positive)"])

    recon -->|"Fan-out song song"| host_inv["host_investigation\n(host_node - Phase 2a)"]
    recon -->|"Fan-out song song"| net_inv["network_investigation\n(network_node - Phase 2b)"]

    host_inv -->|"Fan-in"| corr["correlation\n(correlation_node - Phase 3)"]
    net_inv -->|"Fan-in"| corr

    corr -->|"route_after_correlation"| R3{"needs_pivot and pivot_count < 1?"}
    R3 -->|"True (chỉ botsv1_offline)"| pivot["pivot_recon\n(pivot_node - Phase 4)"]
    R3 -->|"False (luôn False ở wazuh_live/offline)"| reporting["reporting\n(report_node / _report_live_case - Phase 5)"]
    pivot --> reporting

    reporting --> END3(["END (REQUIRES_REVIEW / INCONCLUSIVE / COMPLETED)"])
```

*(Đồ thị thứ hai `benchmark_runner` là một node đơn độc lập `START -> benchmark_runner -> END`, dùng cho [benchmark_runner.py](file:///d:/D/TLCN/soc-agent/orchestrator/benchmark_runner.py)).*

---

## 2. Chi tiết Luồng Thực thi Từng Giai đoạn (Từ Request đến Kết quả)

### Bước 1: Tiếp nhận Yêu cầu (3 Kênh Đầu vào)
1. **LangGraph Studio UI / HTTP REST API (`127.0.0.1:2024`):** Analyst gửi POST tới `/runs/wait`, `/threads/{id}/runs/stream` hoặc thao tác trên LangSmith Studio UI với payload `CaseState` (`ioc`, `mode`, `target_timestamp`, `time_window_minutes`, `output_dir`, v.v.).
2. **CLI (`main.py`):** Truyền `--ioc` và/hoặc `--target-timestamp` cùng `--mode` (`wazuh_live`, `botsv1_offline`, `benchmark`). Nếu `--mode wazuh_live`, `main.py` gọi `WazuhLiveClient().check_connection()` trước khi invoke graph (`main.py:L126-L132`).
3. **Mini-SOAR Daemon (`scripts/wazuh_alert_listener.py`):** Định kỳ quét `wazuh-alerts-*`, đóng gói `case_data` (`trigger_alert` + tối đa 50 `child_alerts` cùng `(agent.id, src_ip)` trong `+/- 15m` với `rule.level >= 5`) và gọi `graph.invoke(initial_state)` ở `mode="wazuh_live"`.

### Bước 2: Phase 0 — Triage & Khởi tạo Giả thuyết (`triage_node`, [nodes.py:L71-L535](file:///d:/D/TLCN/soc-agent/orchestrator/nodes.py#L71-L535))
1. **Phân tích đầu vào & Tương thích Studio:** Nếu `ioc` nhận chuỗi JSON lồng nhau, tự động giải nén ghi đè các trường còn thiếu của `state` (`L82-L91`). Tự nhận diện chế độ `wazuh_offline` nếu tệp `alert_file` có trường `"rule"` hoặc `"agent"` (`L106-L117`).
2. **Truy vấn / Nạp cảnh báo khởi điểm (`L120-L225`):**
   - Nếu `case_data` có sẵn (từ Mini-SOAR): dùng trực tiếp `trigger_alert` + `child_alerts`.
   - Nếu `wazuh_live` không có IOC nhưng có `target_timestamp` (**Time-First / Zero-IOC Hunting**): gọi `search_alerts_by_time_window(ts - window, ts + window, min_level)` trên `wazuh-alerts-*`, lấy IP nguồn/agent đầu tiên làm `ioc`.
   - Nếu `wazuh_live` có `ioc`: gọi `search_alerts_by_ioc(ioc, target_timestamp=target_ts)` trên `wazuh-alerts-*,wazuh-archives-*` (quét `[1h, 7d, 14d]` hoặc `+/- [1h, 6h, 24h]` và gom Attack Wave).
   - Nếu `botsv1_offline`: chạy subprocess `skills/alert-triage/triage_alerts.py`.
3. **Kiểm tra ngưỡng Tier 1 & Đánh giá bằng chứng (`L226-L295`):**
   - Nếu có trường `rule.level` nhưng `max_alert_level < trigger_threshold` (mặc định `10`) -> gán `status = "INFORMATIONAL_ONLY"` -> chuẩn bị đóng nhanh ở `fast_path`.
   - Ngược lại trong các mode Wazuh: chạy `infer_entities(live_hits, ioc)` xác định `victim_ip`, `attacker_ip`, `agent_ids`, áp dụng **Victim Scoping Filter** (`L249-L260`), lưu toàn bộ event đã khử trùng lặp vào `live_case_evidence.json`, chạy `assess_evidence(case_events)` lưu `evidence_assessment.json`, và vẫn gọi `run_alert_triage()` để chuẩn hóa `triage_context.json`.
4. **LLM Touchpoint 1 (`L386-L403`):** Gọi `generate_initial_hypothesis_with_llm()` nhận về `suspected_intent`, `mitre_technique_hypothesis`, `threat_level`, `what_to_verify_next`. Nếu rơi vào `rule_based_fallback` nhưng `evidence_assessment` đã có finding cụ thể thì ưu tiên lấy finding mức `suspicious`/`critical` cao nhất làm giả thuyết.
5. **Phân giải Playbook 3 Cấp & Phân tầng (`L408-L460`):**
   - `MitreAttckProvider().get_technique(tech_id)` lấy chi tiết kỹ thuật MITRE.
   - `PlaybookEngine().resolve_playbook(tech_id)` trả về `investigation_chain` theo 3 cấp (Exact/Parent Technique -> Tactic -> Dynamic Synthesis).
   - Gán `investigation_tier` (`full_ir` nếu có cả victim cụ thể lẫn attacker IP, hoặc nếu `evidence_assessment.requires_investigation == True`; `single_domain` nếu chỉ có một vế).
   - Ghi dấu vết XAI ra `reports/llm_triage_trace.json`.

### Bước 3: Phân tầng sau Triage (`route_after_triage`, [graph.py:L40-L74](file:///d:/D/TLCN/soc-agent/orchestrator/graph.py#L40-L74))
- `status == "INFORMATIONAL_ONLY"` -> `fast_path`.
- Có `investigation_chain` (`len > 0`) -> `step_executor` (vào vòng lặp Re-Triage).
- `tier == "fast_path"` và không có `agent_id` -> `fast_path`.
- Ngược lại -> nhảy thẳng vào `recon`.

### Bước 4: Vòng lặp State Machine Re-Triage (`step_executor_node` <-> `re_triage_router`)
1. `step_executor_node` (`nodes.py:L588-L782`) đọc bước `current_step_index` trong `investigation_chain`, xem `query_slot.entity_type`:
   - `process`/`host`/`file`/`auth` -> gọi trực tiếp `host_node(state)` (nếu chưa có dữ liệu tương ứng trong state) và lọc khớp `evaluation_criteria`.
   - `network`/`c2`/`flow`/`waf` -> gọi trực tiếp `network_node(state)` (nếu chưa có `total_flows_analyzed`).
   - Ở mode Wazuh: nhúng thêm `case_findings`, `telemetry_gaps`, `requires_investigation`, `coverage_incomplete` từ `evidence_assessment` vào `step_evidence` (`L718-L726`).
   - **Lưu ý quan trọng (`[VERIFIED]`):** Khi `step_executor` gọi `host_node`/`network_node` trong hàm, việc truy vấn Wazuh Indexer thực chất chạy qua `WazuhLiveClient.enrich_endpoint_telemetry()` / `search_network_events()`, **không** dùng `skills/wazuh-query-generator/scripts/dsl_builder.py` như tài liệu kiến trúc v3 mô tả.
2. Gọi **LLM Touchpoint 2 (`evaluate_re_triage_evidence`)** kết hợp **`code_sanity_guardrail()`**:
   - Chú ý: Nếu `step_evidence.get("requires_investigation")` là `True`, `evaluate_re_triage_evidence()` (`llm.py:L323-L326`) trả về ngay `verdict="INCONCLUSIVE", action="ESCALATE_FULL_IR"` **mà không gọi LLM**, ép chuyển sang điều tra đa nguồn.
3. `re_triage_router` (`nodes.py:L831-L872`) quyết định:
   - `CLOSE_FALSE_POSITIVE` / `BENIGN` -> `close_benign` -> xuất `benign_case_summary.md` + HTML -> `END`.
   - `ESCALATE_FULL_IR` / `CONFIRMED_MALICIOUS` -> `recon`.
   - `INCONCLUSIVE` và `current_step_index < len(chain)` và `< budget (4)` -> quay lại `step_executor`.
   - Hết bước -> đi `recon` (nếu `tier in ("full_ir", "single_domain")`) hoặc `reporting`.

### Bước 5: Phase 1 — Trinh sát OSINT (`recon_node`, [nodes.py:L875-L938](file:///d:/D/TLCN/soc-agent/orchestrator/nodes.py#L875-L938))
- Bỏ qua nếu `target_domains == ["host"]` hoặc `attacker_ip` là địa chỉ Private RFC1918 (`10.x`, `172.16-31.x`, `192.168.x`) (`L882-L917`). Trong môi trường Lab nội bộ (ví dụ `10.10.50.25` hay `10.10.10.11`), bước này sẽ **tự động skip** và ghi `is_private_ip: true`.
- Với IP Public (như BOTSv1 `40.80.148.42`), gọi `analyze_recon.py` truy vấn VirusTotal, AbuseIPDB, ThreatFox.

### Bước 6: Phase 2 — Thu thập Song song Host & Network (`host_node` + `network_node`)
LangGraph chạy song song hai nhánh xuất phát từ `recon`:
- **Nhánh 2a (`host_node`, [nodes.py:L941-L1093](file:///d:/D/TLCN/soc-agent/orchestrator/nodes.py#L941-L1093)):**
  - Ở `wazuh_live`: gọi `WazuhLiveClient.enrich_endpoint_telemetry(victim_ip, time_range=search_range, agent_ids=agent_ids)` trên `wazuh-alerts-*,wazuh-archives-*` (lấy toàn bộ telemetry của máy nạn nhân theo `agent.id` hoặc `agent.ip`).
  - Gộp và khử trùng lặp với `live_case_evidence.json` (ghi atomic qua file `.tmp` + `os.replace`), chạy lại `assess_evidence(live_sysmon)` và cập nhật `evidence_assessment.json`.
  - Xuất `live_wazuh_sysmon.json` và gọi subprocess `collect_logs.py` (giải mã PowerShell Base64, tra cứu `LolbasProvider`, xuất `log_collector_result.json`).
- **Nhánh 2b (`network_node`, [nodes.py:L1096-L1199](file:///d:/D/TLCN/soc-agent/orchestrator/nodes.py#L1096-L1199)):**
  - Ở `wazuh_live`/`wazuh_offline`: thử đọc `live_case_evidence.json` (tối đa 10 lần chờ `0.05s` phòng race condition ghi file từ `host_node`); nếu rỗng và đang ở `wazuh_live` thì gọi `WazuhLiveClient.search_network_events(attacker_ip, time_range=search_range)`.
  - Xuất `live_wazuh_network.json` và gọi subprocess `analyze_network.py` (xuất `network_analyzer_result.json`).

### Bước 7: Phase 3 & 4 — Tương quan (`correlation_node`) & Pivot (`pivot_node`)
- **Trong `wazuh_live` / `wazuh_offline` ([nodes.py:L1206-L1223](file:///d:/D/TLCN/soc-agent/orchestrator/nodes.py#L1206-L1223)):**
  - Không chạy `correlation_analyzer.py`. Sử dụng kết quả từ `evidence_assessment` (`lineage`, `process_network_links`, `auth_chains`, `scan_patterns`) ghi ra `pivot_manifest.json` và **cố định `needs_pivot = False`** — do đó nhánh `pivot_recon` **không bao giờ chạy** trong chế độ Wazuh.
- **Trong `botsv1_offline` ([nodes.py:L1224-L1273](file:///d:/D/TLCN/soc-agent/orchestrator/nodes.py#L1224-L1273)):**
  - Chạy `correlation_analyzer.py` tính điểm tương quan đa nguồn, xuất danh sách IOC mới vào `pivot_manifest.json`.
  - Nếu có IOC mới và `pivot_count < 1` và `investigation_tier == "full_ir"` -> rẽ sang `pivot_node` (tối đa 12 IOC, chỉ 1 vòng lặp) -> sinh `pivot_summary.json`.

### Bước 8: Phase 5 — Dựng Timeline, Đánh giá & Xuất Báo cáo (`_report_live_case` / `report_node`)
1. **Cách dựng Timeline:**
   - **Live/Wazuh (`_report_live_case`, `L1332-L1391`):** Dùng trực tiếp các `findings` và `processes` từ `evidence_assessment` (đã sắp xếp UTC kèm `index/id` của OpenSearch), gán `attack_timeline = assessment.get("findings", [])`.
   - **BOTSv1 Offline (`report_node`, `L1427-L1474`):** Gom 3 nguồn: `triage_context.timeline.first_seen`, top 10 `suspicious_processes`, và top 5 `recent_flows`, sau đó sort theo chuỗi timestamp.
2. **Cơ chế Độ tin cậy / Confidence (`[VERIFIED]`):**
   - **Hệ thống KHÔNG tính điểm confidence dạng phần trăm (0–100%).**
   - Thay vào đó, ở chế độ Wazuh, `evidence.py:L250-L260` gán **mức bằng chứng phân loại (`status`)** cho mỗi finding dựa theo `rule.level` (`>= 10`: `critical`, `>= 7`: `suspicious`, `>= 5`: `informational`, `< 5` hoặc raw archive: `observed`/`suspicious`), còn kết luận cấp hồ sơ dùng trạng thái phân loại:
     - `REQUIRES_REVIEW` (khi có ít nhất 1 finding `suspicious` hoặc `critical`), hoặc `INCONCLUSIVE` (khi thiếu bằng chứng — không tự đóng false positive).
     - Các nhánh kết thúc sớm: `closed_noise` (`fast_path_node`), `closed_false_positive` (`close_benign_node`), `COMPLETED` (`botsv1_offline`).
3. **LLM Touchpoint 3 & Kết xuất File:**
   - Gọi `generate_ai_analysis()` viết phần diễn giải chuyên sâu (ở Live nhấn mạnh là *"Diễn giải bổ sung từ LLM cần analyst thẩm định"* tại `L1373`; ở BOTSv1 gọi thêm `generate_mitre_technique_mapping()`).
   - Xuất các file vào `output_dir`:
     - `IR_REPORT_<IOC>.md` (và `BAO_CAO_IR.md` nếu là BOTSv1)
     - `<report_stem>.html` + `html_report_context.json` (từ `attach_html_output()` -> `html_report.py`, dựng đồ thị SVG strictly từ `ProcessGuid`/`ParentProcessGuid`)
     - `ANALYST_EXECUTION_TRACE.md`, `soc_analyst_debug_trace.json`, `EXECUTION_ARCHITECTURE_AUDIT.md` (từ `AnalystDebugger.export_debug_reports()`).

---

## 3. Ghi chú Xử lý Ngoại lệ & Trường hợp Thiếu dữ liệu

- **0 cảnh báo trong `wazuh_live`:** Trả về cảnh báo không đủ bằng chứng (`INCONCLUSIVE`), giữ nguyên quy trình tạo báo cáo có phần `telemetry_gaps` thay vì crash hoặc kết luận sạch.
- **Truncated Indexer Search (`max_events` đạt trần):** `triage_node` chèn cảnh báo vào `telemetry_gaps` và `warnings`; `step_executor_node` đặt `coverage_incomplete = True`; `code_sanity_guardrail` chặn đóng False Positive.
- **LLM API lỗi hoặc thiếu key:** Toàn bộ các hàm trong `orchestrator/llm.py` đều bắt exception hoặc kiểm tra `get_deepseek_llm() is None` để chuyển sang fallback tất định (`rule_based_fallback` hoặc `Playbook_Criteria_Guardrail` hoặc `None` ở Touchpoint 3), không làm sập pipeline điều tra.
