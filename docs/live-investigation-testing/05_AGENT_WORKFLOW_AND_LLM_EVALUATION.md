# 05 — Đánh giá Workflow Điều phối, Skills & LLM (`Agent Workflow & LLM Evaluation`)

> **Bằng chứng kiểm chứng:** [ANALYST_EXECUTION_TRACE.md (TC-TS-01)](file:///d:/D/TLCN/soc-agent/reports/qa_test_TC-TS-01/ANALYST_EXECUTION_TRACE.md), [ANALYST_EXECUTION_TRACE.md (TC-TS-05)](file:///d:/D/TLCN/soc-agent/reports/qa_test_TC-TS-05/ANALYST_EXECUTION_TRACE.md), [llm_triage_trace.json](file:///d:/D/TLCN/soc-agent/reports/qa_test_TC-TS-01/llm_triage_trace.json), [analyst_debugger.py](file:///d:/D/TLCN/soc-agent/orchestrator/analyst_debugger.py#L52-L90), [TC-REP-01.json](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/test-records/TC-REP-01.json), [TC-REP-02.json](file:///d:/D/TLCN/soc-agent/docs/live-investigation-testing/test-records/TC-REP-02.json).

---

## 1. Thực thi Đồ thị StateGraph (`investigation_orchestrator`) Trong Runtime

Kiểm tra checkpoint thực tế qua `GET /threads/01a203ce-c4f3-71da-a70c-d32c1f212339/history` và UI `Interact`:

```text
__start__ (step -1)
  └─> triage (step 0)
        ├── [matched=0 hoặc T1046/T1595 max_level>=10] ──> step_executor (step 1)
        │      ├── [LLM/Guardrail: CONTINUE_NEXT_STEP (khi matched=0) hoặc ESCALATE_FULL_IR]
        │      │      └─> recon (step 2) ─> [host_investigation || network_investigation] (step 3) ─> correlation (step 4) ─> reporting (step 5)
        └── [matched>0 & 0 < max_alert_level < trigger_min_level] ──> fast_path (closed_noise, ~2.6–6.4s)
```

### 1.1. Những điểm hoạt động tốt của Workflow
1. **Song song thật ở Tier 3 (`step 3`):** Checkpoint LangGraph xác nhận `host_investigation` và `network_investigation` chạy cùng superstep (`next: host_investigation,network_investigation`) sau `recon`, rồi hội tụ về `correlation`.
2. **Fast-Path & Triage Guardrail hoạt động ổn định về luồng:** Các ca `not_found` (`0` bản ghi) không bị chuyển sang `close_benign` mà đi qua `step_executor` -> `reporting` -> kết thúc `INCONCLUSIVE` và giữ nguyên thông điệp *không có log không đồng nghĩa vô hại*.

### 1.2. Các Bất cập Workflow Đã Quan sát Trực tiếp Trong Trace
1. **Thực thi trùng lặp `host_investigation` (`log-collector`) trên cùng 1 ca (`TC-TS-01`):**
   - Trong [ANALYST_EXECUTION_TRACE.md (`TC-TS-01`)](file:///d:/D/TLCN/soc-agent/reports/qa_test_TC-TS-01/ANALYST_EXECUTION_TRACE.md#L17-L25): `log-collector` chạy lần 1 tại `step #5` (`15:10:18.227Z`, trong `step_executor`) và chạy lại lần 2 y hệt tại `step #12` (`15:10:19.345Z`, trong `host_investigation`), cùng ghi đè `log_collector_result.json` (`13,046 B`). Tương tự trong `TC-NL-01/03`, `network-analyzer` chạy lặp lại ở `#24` và `#31`.
2. **`step_executor` khi `matched = 0` vẫn gọi full pipeline (Recon OSINT + Network Analyzer + AI Report) tốn `13.5–18.8s`:**
   - Trong `TC-NL-01`, `TC-NL-02`, `TC-NL-04`, `TC-BND-01`, `TC-BND-03`, `TC-TS-08`, `TC-NET-02`: dù `0` bản ghi Wazuh, hệ thống vẫn chạy VirusTotal trên cả câu tiếng Việt (`TC-NL-01`) hoặc `_id` (`TC-NL-04`), chạy `network-analyzer` (`42 B`), và gọi DeepSeek LLM 2–3 lần (`triage`, `step_executor`, `reporting`).
3. **Lỗi nghiêm trọng `AnalystDebugger` Singleton Rò rỉ Trace Xuyên Ca (`BUG-02`):**
   - Trong [analyst_debugger.py:L52-L90](file:///d:/D/TLCN/soc-agent/orchestrator/analyst_debugger.py#L52-L90), `AnalystDebugger` dùng pattern Singleton `_instance`, và server API (`langgraph dev`) không gọi `.reset()` khi bắt đầu mỗi thread/run.
   - Bằng chứng trực tiếp: tệp `reports/qa_test_TC-TS-05/ANALYST_EXECUTION_TRACE.md` dài **`1,148` dòng** (trong đó dòng `1–108` chứa nguyên văn query, prompt và kết quả của `TC-TS-01`, `TC-NL-01..05` trước đó!); `qa_test_TC-TS-06/ANALYST_EXECUTION_TRACE.md` dài **`1,288` dòng**; `EXECUTION_ARCHITECTURE_AUDIT.md` phình dần từ `4,702 B` (`#15`) lên `19,810 B` (`#107`). Đây là lỗ hổng **cô lập dữ liệu (multi-case data contamination)** rất nguy hiểm trong chế độ API server chạy dài hạn.
4. **Hành vi `fast_path` tự bịa kịch bản T1595:**
   - Ở `TC-TS-07` (real S1 Oct 30) và `TC-BND-02` (`ioc="   "`), cả hai đều xuất cùng một mẫu văn bản cố định trong `fast_path_summary.md` khẳng định *"Reconnaissance - T1595 ... Đã bị Tường lửa/IDS chặn đứng (False Alarm)"*, bất kể log thực chất là Sysmon C2/Exfil hay alert nội bộ `level 3`.

---

## 2. Đánh giá Chất lượng `LLMBrain` & Guardrail Chống Ảo giác

| Điểm chạm LLM | Quan sát thực nghiệm tốt (`PASS`) | Vấn đề phát hiện (`FAIL` / `PARTIAL`) |
|---|---|---|
| **Touchpoint 1: `generate_initial_hypothesis_with_llm`** (`triage_node`) | Với tập alert hợp lệ (`TC-TS-01`, `TC-NET-01`, `TC-LIVE-S1`), nhận diện sát kịch bản (`T1110`+`T1078` hoặc `T1218.005`+`T1105`). Với `203.0.113.99`, `100100`, `Q_M91...`, LLM tự chỉ ra "không có dữ liệu cảnh báo thực chất". | **Suy diễn từ văn bản IOC (`TC-NL-01`, `TC-NET-03`):** Dù `matched_count=0`, thấy chuỗi tiếng Việt `"phishing HTA"` hay `":4444"` trong `Target IOC`, LLM vẫn tạo hypothesis **`HIGH` (`T1218.005`)** (`TC-NL-01`) hoặc `MEDIUM` (`T1071`, `TC-NET-03`), khiến `triage` gắn nhãn kỹ thuật như thể có sự cố thật dù chỉ là input string. |
| **Touchpoint 2: `evaluate_re_triage_evidence`** (`step_executor_node`) | `code_sanity_guardrail()` ngăn chặn thành công việc đóng nhầm `BENIGN` ở tất cả các ca `0` matches (`INCONCLUSIVE`) và short-circuit đúng lên `ESCALATE_FULL_IR` ở các ca có `findings` đáng ngờ. | Ở các ca `0` matches vẫn mất thêm `~1–2s` LLM reasoning lặp lại nguyên văn hypothesis ban đầu. |
| **Touchpoint 3: `generate_ai_analysis`** (`_report_live_case`) | Tuân thủ khá tốt quy tắc **không tự bịa bằng chứng**: ở `TC-NL-01` viết *"Không có bản ghi nào đủ để ánh xạ — Bảng ATT&CK để trống có chủ đích"*; ở `TC-TS-05` chủ động cảnh báo Python gán nhầm `attacker_ip = 10.10.40.12`; ở `TC-LIVE-S1` nêu đầy đủ giới hạn command line không chứng minh nhận file. | **Mất dữ liệu do cắt prompt (`15` processes / `48` findings):** Cắt bỏ S1 `:9999`, `update.exe->:4444`, S2 `nmap`/`quan_tri`, S3 `portproxy` trong `TC-LIVE-S1`. **Ảo giác quy kết rule (`TC-TS-01`):** Ghi nhầm rule `Multiple auth failures followed by success` là **"cảnh báo Suricata T1078"**, dù log là `sshd`/`syslog` trên `app`. Ngoài ra phần LLM là text tách biệt nên không sửa được các trường structured JSON (`attacker_ip`, `status`). |

---

## 3. Kiểm chứng Tính Lặp lại (`Repeatability`): `TC-TS-01` vs `TC-REP-01` vs `TC-REP-02`

Cả 3 lần chạy gửi chính xác cùng một JSON payload (`ioc="10.10.20.1"`, `target_timestamp="2026-11-13T08:57:06Z"`, `time_window_minutes=15`, `mode="wazuh_live"`):

| Chỉ số so sánh | `TC-TS-01` (`15:10:12Z`) | `TC-REP-01` (`15:22:08Z`) | `TC-REP-02` (`15:22:27Z`) | Đánh giá ổn định |
|---|---:|---:|---:|---|
| **HTTP / Run Status / Verdict** | `200` / `success` / `REQUIRES_REVIEW` | `200` / `success` / `REQUIRES_REVIEW` | `200` / `success` / `REQUIRES_REVIEW` | **100% Nhất quán** |
| **Thời gian chạy** | `25.31s` | `18.18s` | `21.36s` | Dao động `~7.1s` (do độ trễ DeepSeek API) |
| **OpenSearch `returned_count` / `rejected`** | `141` / `11` | `141` / `11` | `141` / `11` | **100% Nhất quán** |
| **Inferred `attacker_ip` / `victim_ip` / `time_window`** | `10.10.20.1` / `10.10.40.11` / `101` | `10.10.20.1` / `10.10.40.11` / `101` | `10.10.20.1` / `10.10.40.11` / `101` | **100% Nhất quán** |
| **`event_count` / `findings` / `auth` / `auth_chains`** | `219` / `78` / `73` / `4` | `219` / `78` / `73` / `4` | `219` / `78` / `73` / `4` | **100% Nhất quán** |
| **MITRE Techniques (`evidence_assessment`)** | `T1078,T1110,T1110.001,T1562.001` | `T1078,T1110,T1110.001,T1562.001` | `T1078,T1110,T1110.001,T1562.001` | **100% Nhất quán** |
| **LLM `initial_hypothesis.threat_level`** | **`CRITICAL`** | **`HIGH`** *(trôi)* | **`CRITICAL`** | **Dao động không tất định (`CRITICAL` <-> `HIGH`)** |
| **Độ dài `IR_REPORT_10.10.20.1.md` (chars)** | `32,736` | `29,242` (`-10.7%`) | `31,071` | Thay đổi câu chữ, cấu trúc & heading ở phần LLM |
| **Độ dài `IR_REPORT_10.10.20.1.html` (bytes)** | `99,303` | `95,721` | `97,631` | Thay đổi tương ứng phần narrative |

**Kết luận Repeatability:** Tầng xác định bằng chứng (`WazuhLiveClient` + `evidence.py` + `code_sanity_guardrail`) đạt độ tái hiện **100%**. Ngược lại, tầng phân loại mức độ nghiêm trọng khởi tạo của LLM (`temperature=0.2` theo cấu hình `llm.py`) bị dao động giữa **`CRITICAL`** và **`HIGH`** ngay trên cùng 10 chữ ký cảnh báo giống hệt nhau (`TC-TS-03` cùng dữ liệu đầu vào cũng ra `HIGH`, trong khi `TC-TS-02`/`04` ra `CRITICAL`).
