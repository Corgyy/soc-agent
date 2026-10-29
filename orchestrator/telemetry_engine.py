import os
import json
import re
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple, Iterator, Iterable

def parse_event_time(value: Any) -> Optional[datetime]:
    """Chuẩn hóa mọi định dạng thời gian về datetime UTC timezone-aware."""
    if not value:
        return None
    val_str = str(value).strip().replace("Z", "+00:00")
    
    # Hỗ trợ định dạng offset Splunk (+0700 -> +07:00)
    if len(val_str) > 5 and (val_str[-5] in ['+', '-']) and val_str[-3] != ':':
        val_str = val_str[:-2] + ":" + val_str[-2:]
        
    try:
        dt = datetime.fromisoformat(val_str)
        if dt.tzinfo:
            return dt.astimezone(timezone.utc)
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        for fmt in [
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S"
        ]:
            try:
                dt = datetime.strptime(val_str[:26] if '.' in val_str else val_str[:19], fmt)
                return dt.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None

def extract_generic_entities(record: Dict[str, Any]) -> Dict[str, Any]:
    """
    Bản đặc tả 2.4: Generic Entity Resolver.
    Bóc tách thực thể bảo mật theo hình thái dữ liệu (Data Shape),
    hoàn toàn không hardcode bất kỳ Rule ID hay tên luật nào.
    """
    # Hỗ trợ unwrap Splunk record nếu có
    data = record.get("data", record)
    result = record.get("result", data)
    if isinstance(result, dict) and "data" in result:
        data = result["data"]
    elif isinstance(result, dict) and "_raw" in result and not record.get("data"):
        data = result

    win_sys = data.get("win", {}).get("system", {})
    win_evdata = data.get("win", {}).get("eventdata", {})

    # 1. Thực thể Danh tính / Người dùng (User Entity)
    user = (
        data.get("srcuser") or data.get("dstuser") or data.get("user") or data.get("User") or
        win_evdata.get("TargetUserName") or win_evdata.get("User") or
        win_evdata.get("SubjectUserName")
    )

    # 2. Thực thể Mạng (Network Entity)
    src_ip = (
        data.get("srcip") or data.get("src_ip") or data.get("SourceIp") or
        win_evdata.get("IpAddress") or win_evdata.get("SourceIp") or
        data.get("id.orig_h")
    )
    dst_ip = (
        data.get("dstip") or data.get("dest_ip") or data.get("DestinationIp") or
        win_evdata.get("DestinationIp") or data.get("id.resp_h")
    )
    src_port = (
        data.get("srcport") or data.get("src_port") or data.get("SourcePort") or
        win_evdata.get("IpPort") or win_evdata.get("SourcePort") or
        data.get("id.orig_p")
    )
    dst_port = (
        data.get("dstport") or data.get("dest_port") or data.get("DestinationPort") or
        win_evdata.get("DestinationPort") or data.get("id.resp_p")
    )
    protocol = (
        data.get("protocol") or data.get("proto") or data.get("app") or
        data.get("service") or "tcp"
    )

    # 3. Thực thể Tiến trình & Thực thi (Execution Entity)
    command = (
        data.get("commandLine") or data.get("command") or data.get("CommandLine") or
        win_evdata.get("CommandLine") or win_evdata.get("commandLine") or
        win_evdata.get("ScriptBlockText")
    )
    process_image = (
        data.get("image") or data.get("Image") or
        win_evdata.get("Image") or win_evdata.get("image")
    )
    parent_image = (
        data.get("parent_image") or data.get("ParentImage") or
        win_evdata.get("ParentImage") or win_evdata.get("parentImage")
    )

    # 4. Mã băm tệp (Hashes)
    hashes = {}
    raw_hashes = data.get("hashes") or data.get("Hashes") or win_evdata.get("Hashes") or win_evdata.get("hashes")
    if isinstance(raw_hashes, dict):
        hashes = raw_hashes
    elif isinstance(raw_hashes, str) and raw_hashes:
        for part in raw_hashes.split(','):
            if '=' in part:
                k, v = part.split('=', 1)
                hashes[k.strip().upper()] = v.strip()

    # 5. Quyết định tường lửa / Hệ thống
    action = data.get("action") or data.get("Action")
    if not action and isinstance(data.get("alert"), dict):
        action = data.get("alert", {}).get("action")

    # 6. Event ID (Ép kiểu an toàn về chuỗi)
    raw_eid = (
        win_sys.get("eventID") or win_evdata.get("EventID") or
        data.get("EventID") or data.get("EventCode")
    )
    event_id = str(raw_eid).strip() if raw_eid is not None else None

    # 7. Metadata từ SIEM Rule
    rule = record.get("rule", {})
    rule_level = rule.get("level", 0) if isinstance(rule, dict) else 0
    rule_id = str(rule.get("id", "")) if isinstance(rule, dict) and rule.get("id") else None
    rule_desc = rule.get("description", "") if isinstance(rule, dict) else ""

    # 8. Mốc thời gian
    ts_str = (
        record.get("timestamp") or data.get("timestamp") or data.get("UtcTime") or
        data.get("_time") or win_evdata.get("UtcTime") or win_evdata.get("TimeCreated")
    )
    parsed_time = parse_event_time(ts_str)

    return {
        "timestamp": parsed_time,
        "raw_timestamp": ts_str,
        "src_ip": str(src_ip).strip() if src_ip else None,
        "dst_ip": str(dst_ip).strip() if dst_ip else None,
        "src_port": int(src_port) if src_port and str(src_port).isdigit() else None,
        "dst_port": int(dst_port) if dst_port and str(dst_port).isdigit() else None,
        "protocol": str(protocol).lower() if protocol else "tcp",
        "action": str(action).lower() if action else None,
        "user": str(user).strip() if user else None,
        "command": str(command).strip() if command else None,
        "process_image": str(process_image).strip() if process_image else None,
        "parent_image": str(parent_image).strip() if parent_image else None,
        "hashes": hashes,
        "event_id": event_id,
        "rule_level": int(rule_level) if str(rule_level).isdigit() else 0,
        "rule_id": rule_id,
        "rule_description": rule_desc,
        "raw_record": record
    }

def load_telemetry(file_path: str, max_memory_mb: int = 150) -> Iterator[Dict[str, Any]]:
    """
    Chiến lược nạp Lưỡng phân (Hybrid Ingestion Strategy):
    - Tệp < 50MB (Standard JSON Array): nạp trực tiếp qua json.load() (< 50ms).
    - Tệp > 50MB hoặc NDJSON: đọc stream theo dòng để giữ RAM luôn < 150MB.
    """
    if not os.path.exists(file_path):
        return

    file_size_mb = os.path.getsize(file_path) / (1024 * 1024)

    # Đọc thử ký tự đầu tiên để xác định định dạng
    first_char = ""
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line_s = line.strip()
            if line_s:
                first_char = line_s[0]
                break

    # Nếu là Standard JSON Array và dung lượng < 50MB
    if first_char == '[' and file_size_mb < 50:
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                docs = json.load(f)
                if isinstance(docs, list):
                    for doc in docs:
                        yield doc
                    return
        except Exception:
            pass

    # Chế độ Streaming (Dành cho NDJSON hoặc file lớn)
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line_s = line.strip()
            if not line_s or line_s in [',', '[', ']']:
                continue
            if line_s.endswith(','):
                line_s = line_s[:-1].strip()
            try:
                doc = json.loads(line_s)
                yield doc
            except json.JSONDecodeError:
                continue

def query_events(
    records: Iterable[Dict[str, Any]],
    ioc: Optional[str] = None,
    time_window: Optional[Tuple[datetime, datetime]] = None
) -> List[Dict[str, Any]]:
    """
    Truy vấn sự kiện tốc độ cao theo IOC và Cửa sổ thời gian.
    """
    matches = []
    ioc_low = ioc.lower().strip() if ioc else None
    start_t, end_t = time_window if time_window else (None, None)

    for rec in records:
        # 1. Lọc theo thời gian nếu có yêu cầu
        if start_t and end_t:
            entities = extract_generic_entities(rec)
            ev_time = entities.get("timestamp")
            if not ev_time or not (start_t <= ev_time <= end_t):
                continue

        # 2. Lọc theo IOC
        if ioc_low:
            rec_str = json.dumps(rec, ensure_ascii=False).lower()
            if ioc_low not in rec_str:
                continue

        matches.append(rec)

    return matches

class TelemetryEngine:
    """Bộ máy quản lý bộ nhớ đệm và truy vấn tập trung cho SOC Agent."""
    def __init__(self, cache_enabled: bool = True):
        self.cache_enabled = cache_enabled
        self._cache: Dict[str, List[Dict[str, Any]]] = {}

    def get_records(self, file_path: str) -> List[Dict[str, Any]]:
        norm_path = os.path.normpath(file_path)
        if self.cache_enabled and norm_path in self._cache:
            return self._cache[norm_path]
        
        records = list(load_telemetry(norm_path))
        if self.cache_enabled and len(records) < 10000:
            self._cache[norm_path] = records
        return records

    def search(
        self,
        file_path: str,
        ioc: Optional[str] = None,
        time_window: Optional[Tuple[datetime, datetime]] = None
    ) -> List[Dict[str, Any]]:
        records = self.get_records(file_path)
        return query_events(records, ioc=ioc, time_window=time_window)
