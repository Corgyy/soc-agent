import operator
from typing_extensions import TypedDict
from typing import List, Dict, Any, Optional, Annotated, Literal

# Định nghĩa các chế độ chạy được hỗ trợ (tự động render dropdown menu trên LangGraph Studio)
InvestigateMode = Literal["benchmark", "botsv1_offline", "wazuh_live", "wazuh_offline"]
DatasetMode = Literal["standard", "lab_isolated"]
InvestigationTier = Literal["single_domain", "full_ir"]
ReTriageVerdict = Literal["BENIGN", "INCONCLUSIVE", "CONFIRMED_MALICIOUS"]
ReTriageAction = Literal["CLOSE_FALSE_POSITIVE", "CONTINUE_NEXT_STEP", "ESCALATE_FULL_IR"]

class CaseState(TypedDict, total=False):
    """
    CaseState: Quản lý trạng thái vụ việc (LangGraph State) cho toàn bộ quy trình điều tra.
    Hỗ trợ State Machine Re-Triage Loop, Adaptive Tiering và MITRE Playbook.
    Lưu vết toàn bộ Alert, Entities, Threat Intel, Host/Network Evidence, Timeline,
    và Verification Chain (chuỗi kiểm chứng Alert -> Query -> Tool -> Evidence -> Finding).
    """
    # 1. Đầu vào kích hoạt (Hỗ trợ Dropdown UI trên LangGraph Studio & Mini-SOAR)
    ioc: Optional[str]                                  # Chỉ số xâm nhập mục tiêu (ví dụ 40.80.148.42 hoặc None nếu kích hoạt tự động theo Case)
    ioc_port: Optional[int]                             # Port nếu input là IP:Port
    rule_id: Optional[str]                              # Truy vấn theo rule.id
    document_id: Optional[str]                          # Truy vấn theo OpenSearch _id
    document_index: Optional[str]                       # Index cụ thể cho document_id
    source_ip: Optional[str]                            # Structured query: source IP
    dest_ip: Optional[str]                              # Structured query: destination IP
    port: Optional[int]                                 # Structured query: destination port
    case_data: Optional[Dict[str, Any]]                 # Cấu trúc Case Object từ Mini-SOAR Aggregator (kích hoạt tự động)
    mode: Optional[InvestigateMode]                     # Chế độ chạy: botsv1_offline (mặc định), wazuh_live, wazuh_offline, hoặc benchmark
    dataset_mode: Optional[DatasetMode]                 # Chế độ dataset: standard hoặc lab_isolated
    alert_file: Optional[str]                           # Đường dẫn log Suricata alerts
    sysmon_file: Optional[str]                          # Đường dẫn log Sysmon
    network_file: Optional[str]                         # Đường dẫn log Network streams
    output_dir: Optional[str]                           # Thư mục lưu kết quả (mặc định ./reports)
    case_id: Optional[str]
    thread_id: Optional[str]
    turn_id: Optional[str]
    objective: Optional[str]
    continuation_context: Optional[Dict[str, Any]]
    leads: Optional[List[Dict[str, Any]]]
    agent_findings: Optional[List[Dict[str, Any]]]

    # BỔ SUNG: State Machine Re-Triage Loop & Cognitive Observability
    current_step_index: Optional[int]                   # Vị trí bước trong investigation_chain của Playbook
    investigation_budget: Optional[int]                 # Ngân sách bước tối đa (chống infinite loop, mặc định 4)
    initial_hypothesis: Optional[Dict[str, Any]]        # Giả thuyết điều tra ban đầu từ LLM (Touchpoint 1)
    re_triage_verdict: Optional[ReTriageVerdict]        # Phán quyết: BENIGN, INCONCLUSIVE, CONFIRMED_MALICIOUS
    re_triage_action: Optional[ReTriageAction]          # Hành động: CLOSE_FALSE_POSITIVE, CONTINUE_NEXT_STEP, ESCALATE_FULL_IR
    re_triage_reasoning: Optional[str]                  # Diễn giải lý luận của LLM (CoT)
    re_triage_history: Annotated[List[Dict[str, Any]], operator.add] # Lịch sử thẩm định qua từng bước

    # Phân tầng thích ứng & MITRE Context
    investigation_tier: Optional[InvestigationTier]     # single_domain hoặc full_ir (không còn fast_path)
    target_domains: Optional[List[str]]                 # ["host"], ["network"], hoặc ["host", "network"]
    mitre_context: Optional[Dict[str, Any]]             # Tactic, Technique ID, Playbook metadata
    pivot_count: Optional[int]                          # Đếm số lần lặp pivot (chặn loop vô hạn, max=1)
    needs_pivot: Optional[bool]                         # Cờ báo hiệu phát hiện IOC mới cần truy vấn tiếp
    queries_history: Annotated[List[Dict[str, Any]], operator.add] # Lịch sử query OpenSearch đã chạy (Case-First)

    # 2. Dữ liệu ngữ cảnh Triage (Phase 0)
    attacker_ip: Optional[str]                # IP kẻ tấn công
    victim_ip: Optional[str]                  # IP máy nạn nhân
    target_timestamp: Optional[str]           # Mốc thời gian xảy ra sự cố
    start_time: Optional[str]                 # Khoảng thời gian tường minh (ISO-8601), thay cho target_timestamp
    end_time: Optional[str]                   # Khoảng thời gian tường minh (ISO-8601)
    time_window_minutes: Optional[int]        # Bán kính thời gian điều tra (+/- phút, mặc định 15)
    min_severity_level: Optional[int]         # Ngưỡng mức độ cảnh báo tối thiểu (mặc định đọc từ config)
    trigger_min_level: Optional[int]          # TIER 1: Ngưỡng kích hoạt mở ca (mặc định 10)
    correlation_min_level: Optional[int]      # TIER 2: Ngưỡng gom sự kiện liên đới (mặc định 5)
    triage_context: Optional[Dict[str, Any]]  # Toàn bộ ngữ cảnh Triage
    wazuh_search: Optional[Dict[str, Any]]   # Bounded live search attempts and selected UTC range
    wazuh_case_file: Optional[str]          # Case-first raw event cache with index/document IDs
    evidence_assessment: Optional[Dict[str, Any]]  # Reusable behavioral observations and coverage gaps

    # 3. Tình báo mối đe dọa ban đầu (Phase 1)
    initial_recon: Optional[Dict[str, Any]]   # Kết quả OSINT từ VirusTotal/AbuseIPDB

    # 4. Bằng chứng thu thập song song (Phase 2 - chạy song song không ghi đè key của nhau)
    host_evidence: Optional[Dict[str, Any]]   # Bằng chứng Sysmon (Process, CMD, Persistence, Hashes)
    network_evidence: Optional[Dict[str, Any]]# Bằng chứng Network (DNS, HTTP URI, Beaconing, Flow)

    # 5. Phân tích tương quan & Pivot (Phase 3 & 4)
    correlation_results: Optional[Dict[str, Any]] # Bằng chứng High-Fidelity đã so khớp chéo
    pivot_manifest: Optional[Dict[str, Any]]      # Danh sách lệnh và IOC pivot
    pivot_summary: Optional[Dict[str, Any]]       # Kết quả OSINT mở rộng

    # 6. Dòng thời gian & Báo cáo cuối (Phase 5)
    attack_timeline: Optional[List[Dict[str, Any]]] # Trục thời gian diễn biến sự cố
    final_report_path: Optional[str]                # Đường dẫn file báo cáo Markdown
    final_report_md: Optional[str]                  # Nội dung báo cáo Markdown
    final_report_html_path: Optional[str]           # Additional offline HTML viewer; Markdown remains primary
    architecture_audit_path: Optional[str]          # Đường dẫn file kiểm toán kiến trúc mã nguồn tất định EXECUTION_ARCHITECTURE_AUDIT.md

    # 7. Trạng thái & Chuỗi kiểm chứng (Verification Chain)
    verification_chain: Annotated[List[Dict[str, Any]], operator.add]
    status: str
    errors: Annotated[List[str], operator.add]
