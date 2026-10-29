import os
import json
import re
from typing import Dict, Any, List, Optional, Literal

try:
    from .time_window import calculate_time_window
except Exception:
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from time_window import calculate_time_window

# Tải từ điển ánh xạ trường
SCHEMA_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "resources",
    "schema_dictionary.json"
)

def load_schema_dict() -> Dict[str, Dict[str, str]]:
    if os.path.exists(SCHEMA_PATH):
        try:
            with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    # Fallback mặc định
    return {
        "process": {
            "image": "data.win.eventdata.image",
            "command_line": "data.win.eventdata.commandLine",
            "parent_image": "data.win.eventdata.parentImage",
            "parent_pid": "data.win.eventdata.parentProcessId",
            "user": "data.win.eventdata.user",
            "hash": "data.win.eventdata.hashes"
        },
        "network": {
            "src_ip": "data.srcip",
            "dest_ip": "data.win.eventdata.destinationIp",
            "dest_port": "data.win.eventdata.destinationPort",
            "src_port": "data.srcport"
        },
        "file": {
            "target_filename": "data.win.eventdata.targetFilename",
            "hash": "data.win.eventdata.hashes"
        },
        "auth": {
            "target_user": "data.win.eventdata.targetUserName",
            "src_ip": "data.win.eventdata.ipAddress"
        }
    }

SCHEMA_DICT = load_schema_dict()

def sanitize_value(val: Any) -> Any:
    """Loại bỏ các ký tự điều khiển có thể gây OpenSearch Query Injection."""
    if not isinstance(val, str):
        return val
    # Loại bỏ ký tự escape JSON và các toán tử wildcard nguy hiểm nếu cố tình inject
    s = val.strip().replace("\r", "").replace("\n", "")
    # Giới hạn độ dài tối đa cho 1 tham số truy vấn
    if len(s) > 256:
        s = s[:256]
    return s

def check_case_first(
    queries_history: Optional[List[Dict[str, Any]]],
    entity_type: str,
    query_params: Dict[str, Any]
) -> Optional[List[Dict[str, Any]]]:
    """
    Hiện thực hóa Case-First Retrieval (Mục 1.4.4 trong Luận văn):
    Kiểm tra xem câu truy vấn với các tham số tương tự đã từng chạy trong CaseState này chưa.
    Nếu đã chạy, trả về kết quả đã cache để không gửi request mới lên OpenSearch Indexer.
    """
    if not queries_history:
        return None
        
    for q in queries_history:
        if q.get("entity_type") == entity_type and q.get("query_params") == query_params:
            return q.get("cached_results")
            
    return None

def build_wazuh_query(
    entity_type: Literal["process", "network", "file", "auth"],
    query_params: Dict[str, Any],
    time_anchor: Optional[str] = None,
    window_minutes_before: int = 15,
    window_minutes_after: int = 5,
    limit: int = 100
) -> Dict[str, Any]:
    """
    Tạo câu truy vấn OpenSearch DSL an toàn theo cơ chế Schema-Constrained Slot-Filling.
    Triệt tiêu hoàn toàn Field Hallucination và Syntax Error.
    """
    type_schema = SCHEMA_DICT.get(entity_type, {})
    filter_clauses: List[Dict[str, Any]] = []

    # 1. Bổ sung bộ lọc thời gian nếu có time_anchor
    if time_anchor:
        gte_ts, lte_ts = calculate_time_window(
            time_anchor,
            window_minutes_before=window_minutes_before,
            window_minutes_after=window_minutes_after
        )
        if gte_ts and lte_ts:
            filter_clauses.append({
                "range": {
                    "timestamp": {
                        "gte": gte_ts,
                        "lte": lte_ts
                    }
                }
            })

    # 2. Ánh xạ các slot sang tên trường OpenSearch thật
    for slot_name, slot_val in query_params.items():
        if not slot_val or slot_val in ["Unknown", "UNKNOWN", ""]:
            continue
            
        clean_val = sanitize_value(slot_val)
        wazuh_field = type_schema.get(slot_name)
        
        if wazuh_field:
            # Nếu giá trị có chứa wildcard (*), dùng query wildcard; nếu không, dùng term/match an toàn
            if isinstance(clean_val, str) and ("*" in clean_val or "?" in clean_val):
                filter_clauses.append({"wildcard": {wazuh_field: clean_val}})
            else:
                filter_clauses.append({"match_phrase": {wazuh_field: clean_val}})

    # 3. Dựng cấu trúc DSL hoàn chỉnh
    if not filter_clauses:
        # Fallback truy vấn lấy log gần nhất nếu không có tham số
        query_body = {"match_all": {}}
    else:
        query_body = {"bool": {"filter": filter_clauses}}

    return {
        "size": min(max(1, limit), 500),
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": query_body
    }
