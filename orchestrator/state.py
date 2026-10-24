import operator
from typing import TypedDict, List, Dict, Any, Optional, Annotated

class CaseState(TypedDict):
    """
    CaseState: Quản lý trạng thái vụ việc (LangGraph State) cho toàn bộ quy trình điều tra.
    Tuân thủ Mục 1.4.4 trong tài liệu Báo cáo tiến độ:
    Lưu vết toàn bộ Alert, Entities, Threat Intel, Host/Network Evidence, Timeline,
    và Verification Chain (chuỗi kiểm chứng Alert -> Query -> Tool -> Evidence -> Finding).
    """
    # 1. Đầu vào kích hoạt
    ioc: str                                            # Chỉ số xâm nhập mục tiêu (ví dụ 40.80.148.42)
    alert_file: Optional[str]                           # Đường dẫn log Suricata alerts (mặc định ./data/alerts_trigger_botsv1.json)
    sysmon_file: Optional[str]                          # Đường dẫn log Sysmon (mặc định ./data/sysmon_logs_botsv1.json)
    network_file: Optional[str]                         # Đường dẫn log Network streams (mặc định ./data/network_streams_botsv1.json)
    output_dir: Optional[str]                           # Thư mục lưu kết quả (mặc định ./reports)

    # 2. Dữ liệu ngữ cảnh Triage (Phase 0)
    attacker_ip: Optional[str]                # IP kẻ tấn công
    victim_ip: Optional[str]                  # IP máy nạn nhân
    target_timestamp: Optional[str]           # Mốc thời gian xảy ra sự cố
    time_window_minutes: int                  # Bán kính thời gian điều tra (+/- phút)
    triage_context: Optional[Dict[str, Any]]  # Toàn bộ ngữ cảnh Triage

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

    # 7. Trạng thái & Chuỗi kiểm chứng (Verification Chain)
    verification_chain: Annotated[List[Dict[str, Any]], operator.add]
    status: str
    errors: Annotated[List[str], operator.add]
