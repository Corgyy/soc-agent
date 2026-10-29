import re
from datetime import datetime, timedelta, timezone
from typing import Tuple, Optional

def parse_iso_or_custom_timestamp(ts_str: Optional[str]) -> Optional[datetime]:
    """Parse linh hoạt các định dạng timestamp thông dụng trong log Wazuh/Sysmon/Suricata."""
    if not ts_str or ts_str in ["Unknown", "UNKNOWN", ""]:
        return None
    s = str(ts_str).strip()
    
    # Chuẩn hóa nếu có khoảng trắng thay vì T
    s_iso = s.replace(" ", "T")
    
    # 1. Thử format ISO chuẩn có timezone
    try:
        if s_iso.endswith("Z"):
            return datetime.fromisoformat(s_iso.replace("Z", "+00:00"))
        return datetime.fromisoformat(s_iso)
    except Exception:
        pass
        
    # 2. Thử các định dạng datetime không có timezone
    formats = [
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%d"
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(s, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except Exception:
            continue
            
    return None

def calculate_time_window(
    time_anchor: Optional[str],
    window_minutes_before: int = 15,
    window_minutes_after: int = 5
) -> Tuple[Optional[str], Optional[str]]:
    """
    Tính toán cửa sổ thời gian (Dynamic Time Windowing) trả về cặp timestamp ISO 8601: (gte, lte).
    Nếu không có time_anchor hoặc không parse được, trả về (None, None).
    """
    dt = parse_iso_or_custom_timestamp(time_anchor)
    if not dt:
        return None, None
        
    start_dt = dt - timedelta(minutes=max(1, window_minutes_before))
    end_dt = dt + timedelta(minutes=max(1, window_minutes_after))
    
    gte_str = start_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    lte_str = end_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return gte_str, lte_str
